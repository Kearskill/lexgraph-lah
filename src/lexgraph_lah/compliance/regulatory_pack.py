"""Drafts the notices that follow an incident and the checklists for a signed agreement.

An item is included only if a law sets this party a deadline for it. Each draft says what is
still missing; the organisation completes, checks and sends it.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

from lexgraph_lah.attestation.bundle import build_lexpack_bundle
from lexgraph_lah.compliance.sla_cascade import (
    _parse_discovery_timestamp,
    compile_incident_playbook,
)
from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.core import rules as _rl
from lexgraph_lah.drafting.regulatory_dossier import build_regulatory_dossier_docx
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.middleware.pii_scrubber import (
    default_pii_session_store,
    scrub_malaysian_pii,
)
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    default_attestation_ledger,
)
from lexgraph_lah.telemetry.tracer import measure_latency_ms

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_MONTHS = (
    ("January", "Januari"),
    ("February", "Februari"),
    ("March", "Mac"),
    ("April", "April"),
    ("May", "Mei"),
    ("June", "Jun"),
    ("July", "Julai"),
    ("August", "Ogos"),
    ("September", "September"),
    ("October", "Oktober"),
    ("November", "November"),
    ("December", "Disember"),
)
_SELF_ASSESSMENT_FROM = date(2026, 1, 1)
_SINGLE_INVOICE_RULE_FROM = date(2026, 1, 1)
_SINGLE_INVOICE_ABOVE_MYR = 10_000.0
# Yearly turnover below which no e-invoices are needed (IRBM e-Invoice Guideline para. 1.6).
_EINVOICE_EXEMPT_BELOW = (
    (date(2026, 9, 1), 3_000_000),
    (date(2025, 12, 7), 1_000_000),
    (date(2025, 6, 5), 500_000),
    (date.min, 150_000),
)

_Group = Literal["pdpd", "cyber", "closing"]


class _Draft(NamedTuple):
    artifact_id: str
    group: _Group
    regulator: str
    basis: str
    title: tuple[str, str]  # English, Malay; so are the fields below
    applies: tuple[str, str]
    body: tuple[str, str]
    missing: tuple[str, str]
    # The deadline this draft is for. Without one, the draft is added separately.
    due: tuple[str, str] | None = None


_PDPA_NOT_FOR_GOVERNMENT = (
    "Act 709 does not apply to the Federal and State Governments (s. 3(1)).",
    "Akta 709 tidak terpakai bagi Kerajaan Persekutuan dan Kerajaan Negeri (s. 3(1)).",
)

_DRAFTS = (
    _Draft(
        "PDPD-72H-COMMISSIONER-NOTICE",
        "pdpd",
        "Personal Data Protection Commissioner (JPDP)",
        "Act 709 s. 12B(1); Commissioner's Circular No. 2/2025 para. 4(4); Data Breach Notification Guideline paras 5 to 7",
        (
            "Breach notification to the Commissioner (72 hours)",
            "Pemberitahuan pelanggaran data kepada Pesuruhjaya (72 jam)",
        ),
        (
            "Needed if the breach causes or is likely to cause significant harm, such as financial loss, misuse, identity fraud, exposure of sensitive data, or more than 1,000 people affected (Guideline paras 5.1 to 5.3). The 72 hours start when the data controller learns of the breach or confirms it (examples in para. 6.2 and the form in Annex B). {government}",
            "Diperlukan jika pelanggaran mengakibatkan atau berkemungkinan mengakibatkan kemudaratan yang ketara, seperti kerugian kewangan, penyalahgunaan, penipuan identiti, pendedahan data peribadi sensitif, atau lebih 1,000 subjek data terjejas (Garis Panduan perenggan 5.1 hingga 5.3). Tempoh 72 jam bermula apabila pengawal data menyedari atau mengesahkan pelanggaran itu (contoh dalam perenggan 6.2 dan borang dalam Lampiran B). {government}",
        ),
        (
            "To: Personal Data Protection Commissioner. Data controller: {org}. Contact person: {contact}. Personal data breach detected on: {found}. What happened: {summary}",
            "Kepada: Pesuruhjaya Perlindungan Data Peribadi. Pengawal data: {org}. Pegawai untuk dihubungi: {contact}. Pelanggaran data peribadi dikesan pada: {found}. Butiran kejadian: {summary}",
        ),
        (
            "Type of data and of breach; how it was found and its suspected cause; number of people and estimated number of records affected; system affected; likely consequences; order of events; steps taken or planned. Details not yet known may follow within 30 days of this notice (Guideline para. 7.5). A late notice must give the reasons, with evidence (para. 7.7). Send it with the form on www.pdp.gov.my, or Annex B of the Guideline to dbnpdp@pdp.gov.my (para. 7.1).",
            "Jenis data dan jenis pelanggaran; cara dikesan dan punca yang disyaki; bilangan subjek data dan anggaran bilangan rekod yang terjejas; sistem yang terjejas; kemungkinan akibat; kronologi kejadian; langkah yang diambil atau dicadangkan. Butiran yang belum diketahui boleh menyusul dalam tempoh 30 hari dari tarikh pemberitahuan ini (Garis Panduan perenggan 7.5). Pemberitahuan yang lewat mesti disertakan sebab dan bukti (perenggan 7.7). Hantar melalui borang di www.pdp.gov.my, atau Lampiran B Garis Panduan ke dbnpdp@pdp.gov.my (perenggan 7.1).",
        ),
        ("ACT_709", "INITIAL_NOTICE"),
    ),
    _Draft(
        "PDPD-7D-DATA-SUBJECT-NOTICE",
        "pdpd",
        "People affected",
        "Act 709 s. 12B(2); Commissioner's Circular No. 2/2025 para. 5(2); Data Breach Notification Guideline paras 8 to 10",
        (
            "Notice to the people affected (7 days after the Commissioner is told)",
            "Pemberitahuan kepada subjek data yang terjejas (7 hari selepas Pesuruhjaya dimaklumkan)",
        ),
        (
            "Needed if the breach causes or is likely to cause significant harm to the people affected; the number of people does not matter here (Guideline paras 8.1 and 8.2). The 7 days run from the notice to the Commissioner. If that notice is sent on the day the breach is found, this one is due by {people_first}; if it is sent at the last moment, by {people_last}.",
            "Diperlukan jika pelanggaran mengakibatkan atau berkemungkinan mengakibatkan kemudaratan yang ketara kepada subjek data; bilangan subjek data tidak diambil kira di sini (Garis Panduan perenggan 8.1 dan 8.2). Tempoh 7 hari dikira dari pemberitahuan kepada Pesuruhjaya. Jika pemberitahuan itu dibuat pada hari pelanggaran dikesan, notis ini perlu dihantar selewat-lewatnya pada {people_first}; jika dibuat pada saat akhir, pada {people_last}.",
        ),
        (
            "{org} informs you that a personal data breach was detected on {found}. What happened: {summary} For more information, contact: {contact}.",
            "{org} ingin memaklumkan bahawa pelanggaran data peribadi telah dikesan pada {found}. Butiran kejadian: {summary} Untuk maklumat lanjut, hubungi: {contact}.",
        ),
        (
            "Likely consequences; what has been done or is planned; what people can do to protect themselves. Write to each person directly, in plain language. A public notice is allowed only if that is not practicable or would take disproportionate effort (Guideline paras 10.1 to 10.3).",
            "Kemungkinan akibat; langkah yang diambil atau dicadangkan; langkah yang boleh diambil oleh subjek data untuk melindungi diri. Maklumkan setiap subjek data secara terus dalam bahasa yang mudah difahami. Komunikasi awam hanya dibenarkan jika cara itu tidak praktikal atau memerlukan usaha yang tidak setimpal (Garis Panduan perenggan 10.1 hingga 10.3).",
        ),
        ("ACT_709", "DATA_SUBJECT_NOTICE"),
    ),
    _Draft(
        "BNM-2H-CYBER-INCIDENT-NOTICE",
        "cyber",
        "Bank Negara Malaysia (BNM)",
        "Business Continuity Management policy document [BNM/RH/PD 028-126] paras 10.5 to 10.10",
        (
            "Cyber incident notice to Bank Negara Malaysia (2 hours after confirmation)",
            "Pemberitahuan insiden siber kepada Bank Negara Malaysia (2 jam selepas pengesahan)",
        ),
        (
            "Needed for every cyber incident at a financial institution. The 2 hours start when a first check confirms that the disruption is a cyber incident (para. 10.5). The time given here counts from detection, because the time of confirmation is not known.",
            "Diperlukan bagi setiap insiden siber di institusi kewangan. Tempoh 2 jam bermula apabila siasatan awal mengesahkan bahawa gangguan itu ialah insiden siber (perenggan 10.5). Masa yang dinyatakan di sini dikira dari masa insiden dikesan kerana masa pengesahan tidak diketahui.",
        ),
        (
            "To: Bank Negara Malaysia (mylod@bnm.gov.my). Financial institution: {org}. Contact person: {contact}. Cyber incident detected on: {found}. What happened: {summary}",
            "Kepada: Bank Negara Malaysia (mylod@bnm.gov.my). Institusi kewangan: {org}. Pegawai untuk dihubungi: {contact}. Insiden siber dikesan pada: {found}. Butiran kejadian: {summary}",
        ),
        (
            "Time of confirmation; the completed Cyber Incident Scoring System form (Attachment 2 of the policy document, para. 10.10); updates as more becomes known (para. 10.9).",
            "Masa pengesahan; borang Cyber Incident Scoring System yang lengkap (Lampiran 2 dokumen dasar, perenggan 10.10); maklumat terkini dari semasa ke semasa (perenggan 10.9).",
        ),
        ("BNM_RMIT", "INITIAL_NOTICE"),
    ),
    _Draft(
        "NACSA-6H-INITIAL-ALERT",
        "cyber",
        "National Cyber Security Agency (NACSA) and the sector lead",
        "Act 854 s. 23; P.U. (A) 220/2024 reg. 2(1) and (2)",
        (
            "Cyber security incident: first details to NACSA (6 hours)",
            "Insiden keselamatan siber: butiran awal kepada NACSA (6 jam)",
        ),
        (
            "Only for an organisation designated as a national critical information infrastructure entity. Its authorised person must notify NACSA's Chief Executive and the sector lead immediately, by electronic means, and submit these details within 6 hours of learning of the incident.",
            "Hanya bagi organisasi yang ditetapkan sebagai entiti infrastruktur maklumat kritikal negara. Orang yang diberi kuasa mesti memberitahu Ketua Eksekutif NACSA dan ketua sektor dengan segera melalui cara elektronik, dan mengemukakan butiran ini dalam tempoh 6 jam selepas mengetahui insiden itu.",
        ),
        (
            "To: Chief Executive of NACSA; sector lead. Entity: {org}. Contact person: {contact}. We learned of the incident on: {found}. Description: {summary}",
            "Kepada: Ketua Eksekutif NACSA; ketua sektor. Entiti: {org}. Pegawai untuk dihubungi: {contact}. Insiden diketahui pada: {found}. Keterangan: {summary}",
        ),
        (
            "Details of the authorised person; the entity's sector and sector lead; type and severity of the incident; date and time it occurred; how it was discovered. Submit through the National Cyber Coordination and Command Centre System (reg. 3).",
            "Butiran orang yang diberi kuasa; sektor dan ketua sektor entiti; jenis dan keseriusan insiden; tarikh dan masa kejadian; kaedah penemuan insiden. Kemukakan melalui Sistem Pusat Penyelarasan dan Kawalan Siber Negara (peraturan 3).",
        ),
        ("ACT_854", "INITIAL_NOTICE"),
    ),
    _Draft(
        "NACSA-14D-SUPPLEMENTARY-INFORMATION",
        "cyber",
        "National Cyber Security Agency (NACSA) and the sector lead",
        "Act 854 s. 23; P.U. (A) 220/2024 reg. 2(3)",
        (
            "Cyber security incident: supplementary information to NACSA (14 days)",
            "Insiden keselamatan siber: maklumat tambahan kepada NACSA (14 hari)",
        ),
        (
            "Only for an organisation designated as a national critical information infrastructure entity. Due within 14 days after the first notification, as fully as is practicable.",
            "Hanya bagi organisasi yang ditetapkan sebagai entiti infrastruktur maklumat kritikal negara. Perlu dikemukakan dalam tempoh 14 hari selepas pemberitahuan pertama, selengkap yang praktikal.",
        ),
        (
            "To: Chief Executive of NACSA; sector lead. Entity: {org}. Contact person: {contact}. This adds to our notification of the incident we learned of on {found}.",
            "Kepada: Ketua Eksekutif NACSA; ketua sektor. Entiti: {org}. Pegawai untuk dihubungi: {contact}. Maklumat ini melengkapkan pemberitahuan kami tentang insiden yang diketahui pada {found}.",
        ),
        (
            "Critical infrastructure and estimated number of hosts affected; threat actor; artefacts; related incidents; tactics, techniques and procedures; impact; action taken.",
            "Infrastruktur kritikal dan anggaran bilangan hos yang terjejas; pelaku ancaman; artifak; insiden berkaitan; taktik, teknik dan tatacara; kesan; tindakan yang diambil.",
        ),
        ("ACT_854", "FULL_REPORT"),
    ),
)
_REGISTER = _Draft(
    "PDPD-2Y-BREACH-REGISTER",
    "pdpd",
    "Internal record, shown to the Commissioner on request",
    "Commissioner's Circular No. 2/2025 para. 4(7) and (8); Data Breach Notification Guideline para. 14",
    (
        "Entry in the data breach register (keep at least 2 years)",
        "Catatan dalam daftar pelanggaran data (disimpan sekurang-kurangnya 2 tahun)",
    ),
    (
        "Every personal data breach is recorded, also one that need not be notified. The 2 years run from the notice to the Commissioner; the date here assumes that it is sent on the last day allowed.",
        "Setiap pelanggaran data peribadi direkodkan, termasuk yang tidak perlu diberitahu. Tempoh 2 tahun dikira dari pemberitahuan kepada Pesuruhjaya; tarikh di sini mengandaikan pemberitahuan dibuat pada hari terakhir yang dibenarkan.",
    ),
    (
        "Case: {doc_id}. Organisation: {org}. Breach detected on: {found}. Commissioner to be told by: {commissioner_due}. What happened: {summary} Keep this entry until at least {keep_until}.",
        "Kes: {doc_id}. Organisasi: {org}. Pelanggaran dikesan pada: {found}. Pesuruhjaya perlu dimaklumkan selewat-lewatnya: {commissioner_due}. Butiran kejadian: {summary} Simpan catatan ini sekurang-kurangnya sehingga {keep_until}.",
    ),
    (
        "Root cause; type of data; estimated number of people and records affected; system affected; likely consequences; order of events; containment and recovery measures; notices sent, or the reasons for not sending them.",
        "Punca; jenis data; anggaran bilangan subjek data dan rekod yang terjejas; sistem yang terjejas; kemungkinan akibat; kronologi kejadian; langkah pembendungan dan pemulihan; pemberitahuan yang dibuat, atau sebab pemberitahuan tidak dibuat.",
    ),
)
_STAMPING = _Draft(
    "ACT378-STAMPING-30D-SHEET",
    "closing",
    "Inland Revenue Board of Malaysia (LHDN), e-Duti Setem",
    "Stamp Act 1949 [Act 378] ss 35A, 36, 40, 47, 47A and 52",
    (
        "Stamping of the signed agreement (30 days)",
        "Penyeteman perjanjian yang ditandatangani (30 hari)",
    ),
    (
        "Needed if the agreement is chargeable with stamp duty. The 30 days run from signing in Malaysia, or from first receipt in Malaysia if it was signed abroad (s. 47).",
        "Diperlukan jika perjanjian itu boleh dikenakan duti setem. Tempoh 30 hari dikira dari tarikh tandatangan di Malaysia, atau dari tarikh pertama kali diterima di Malaysia jika ditandatangani di luar negara (s. 47).",
    ),
    (
        "Signed on: {signed}. Present the agreement for stamping by {stamp_due}. {stamp_payment}Until the duty and any penalty are paid, the agreement cannot be used as evidence in civil proceedings (s. 52).",
        "Ditandatangani pada: {signed}. Kemukakan perjanjian untuk disetem selewat-lewatnya pada {stamp_due}. {stamp_payment}Selagi duti dan apa-apa penalti belum dibayar, perjanjian itu tidak boleh diterima sebagai keterangan dalam prosiding sivil (s. 52).",
    ),
    (
        "Type of instrument and its duty; any exemption or relief; who pays, as agreed in the contract.",
        "Jenis surat cara dan dutinya; apa-apa pengecualian atau pelepasan; pihak yang membayar duti menurut kontrak.",
    ),
)
_STAMP_PAYMENT = (
    "This is done with an electronic return. Where self-assessment applies (leases, securities and general stamping since 1 January 2026, land transfers without JPPH valuation from 1 January 2027, other instruments from 1 January 2028), the duty is due within 30 days of the return; otherwise the Board assesses it and it is due within 14 days of the notice. ",
    "Ini dibuat melalui penyata elektronik. Jika taksiran sendiri terpakai (pajakan, sekuriti dan penyeteman am sejak 1 Januari 2026, pindah milik harta tanah tanpa penilaian JPPH mulai 1 Januari 2027, surat cara lain mulai 1 Januari 2028), duti perlu dibayar dalam tempoh 30 hari dari tarikh penyata; jika tidak, LHDN membuat taksiran dan duti perlu dibayar dalam tempoh 14 hari dari tarikh notis. ",
)
_EINVOICE = _Draft(
    "ACT53-MYINVOIS-CHECKLIST",
    "closing",
    "Inland Revenue Board of Malaysia (LHDN), MyInvois",
    "Income Tax Act 1967 [Act 53] ss 82C and 120(1)(d); IRBM e-Invoice Guideline and e-Invoice Specific Guideline para. 3.7",
    ("E-invoice for the transaction", "e-Invois bagi transaksi"),
    (
        "Needed unless the supplier is exempt. A supplier with a yearly turnover below RM {exempt_below} is exempt, unless a shareholder that is not an individual, its holding company, a related company or a joint venture reaches that amount.",
        "Diperlukan melainkan pembekal dikecualikan. Pembekal dengan jualan tahunan kurang daripada RM {exempt_below} dikecualikan, melainkan pemegang saham bukan individu, syarikat induk, syarikat berkaitan atau usaha samanya mencapai jumlah itu.",
    ),
    (
        "Transaction value: RM {value}. {invoice_rule} For 72 hours after validation the buyer can ask for rejection and the supplier can cancel; later corrections need a credit, debit or refund note.",
        "Nilai transaksi: RM {value}. {invoice_rule} Dalam tempoh 72 jam selepas pengesahan, pembeli boleh memohon penolakan dan pembekal boleh membatalkan e-Invois; pembetulan selepas itu memerlukan nota kredit, nota debit atau nota bayaran balik.",
    ),
    (
        "Buyer's tax identification number and, where registered, its SST number; the date from which the supplier must issue e-invoices.",
        "Nombor pengenalan cukai pembeli dan nombor pendaftaran SST jika berdaftar; tarikh pembekal mula diwajibkan mengeluarkan e-Invois.",
    ),
)
_INVOICE_RULE = {
    True: (
        "Above RM 10,000, so it needs its own e-invoice and may not go into a consolidated one. Suppliers with a yearly turnover of up to RM 5 million may still consolidate until 31 December 2027.",
        "Melebihi RM 10,000, jadi e-Invois individu diperlukan dan transaksi ini tidak boleh dimasukkan dalam e-Invois disatukan. Pembekal dengan jualan tahunan sehingga RM 5 juta masih boleh menyatukannya sehingga 31 Disember 2027.",
    ),
    False: (
        "It may go into the supplier's monthly consolidated e-invoice, unless the buyer asks for its own.",
        "Transaksi ini boleh dimasukkan dalam e-Invois disatukan bulanan pembekal, melainkan pembeli meminta e-Invois sendiri.",
    ),
}
_BLANKS = {
    "org": ("[name of the organisation]", "[nama organisasi]"),
    "contact": ("[name and contact details]", "[nama dan maklumat perhubungan]"),
    "summary": ("[what happened].", "[butiran kejadian]."),
}


def _day(value: date, malay: int = 0) -> str:
    return f"{value.day} {_MONTHS[value.month - 1][malay]} {value.year}"


def _moment(value: datetime, malay: int = 0) -> str:
    zone = "waktu Malaysia" if malay else "Malaysia time"
    return f"{_day(value.date(), malay)}, {value:%H:%M} ({zone})"


def _two_years_after(day: date) -> date:
    try:
        return day.replace(year=day.year + 2)
    except ValueError:  # 29 February
        return date(day.year + 2, 3, 1)


def _holiday_note(meta: dict[str, Any] | None, malay: int) -> str:
    """Says why a deadline that ends on a weekend is shown as the next working day."""
    if not meta or not meta.get("rolled_from_weekly_holiday"):
        return ""
    ends = date.fromisoformat(meta["unadjusted_expiry_date"])
    moved = date.fromisoformat(meta["effective_expiry_date"])
    if malay:
        return f" Hari terakhir, {_day(ends, 1)}, ialah hujung minggu, jadi tempoh itu berakhir pada {_day(moved, 1)} jika Akta 388 s. 54 terpakai. Semak juga cuti umum serta negeri yang bercuti pada hari Jumaat dan Sabtu."
    return f" The last day, {_day(ends)}, falls on a weekend, so the period ends on {_day(moved)} where Act 388 s. 54 applies. Check public holidays too, and states with a Friday and Saturday weekend."


def _build_pack_docx_bytes(pack: _d.RegulatoryPackResponse) -> bytes:
    """Renders structured RegulatoryPackResponse sections via deterministic OOXML assembler."""
    return build_regulatory_dossier_docx(pack)


class _Pack:
    """Fills in the drafts for one request."""

    def __init__(
        self,
        req: _d.RegulatoryPackRequest,
        playbook: _d.IncidentPlaybookResponse,
        found: datetime,
        texts: dict[str, str],
        vault: dict[str, str],
    ) -> None:
        self.req, self.vault = req, vault if req.rehydrate_pii else {}
        self.restored = 0
        self.items: list[tuple[_Group, _d.RegulatoryArtifactSection]] = []
        if (summary := texts["summary"]) and summary[-1] not in ".!?":
            texts = {**texts, "summary": f"{summary}."}
        government = req.party_role == "PUBLIC_SECTOR_AGENCY_ACT_864"
        self.words: tuple[dict[str, str], dict[str, str]] = ({}, {})
        for malay, words in enumerate(self.words):
            words.update({k: texts[k] or _BLANKS[k][malay] for k in _BLANKS})
            words["doc_id"] = req.document_id
            words["found"] = _moment(found, malay)
            words["government"] = _PDPA_NOT_FOR_GOVERNMENT[malay] if government else ""
        self.due = {(m.regime_id, m.notice_stage): m for m in playbook.milestones}

    def _fill(self, texts: tuple[str, str], malay: int) -> str:
        filled = " ".join(texts[malay].format(**self.words[malay]).split())
        filled, hits = _ox.rehydrate_with_count(filled, self.vault)
        self.restored += hits
        return filled

    def tell(self, **dates: date | datetime | tuple[str, str] | str) -> None:
        """Adds dates and phrases that the drafts can refer to by name."""
        for name, value in dates.items():
            for malay, words in enumerate(self.words):
                if isinstance(value, datetime):
                    words[name] = _moment(value, malay)
                elif isinstance(value, date):
                    words[name] = _day(value, malay)
                else:
                    words[name] = value if isinstance(value, str) else value[malay]

    def add(
        self,
        draft: _Draft,
        fields: dict[str, Any],
        milestone: _d.IncidentTimelineMilestone | None = None,
        deadline: str | None = None,
        holiday: dict[str, Any] | None = None,
    ) -> None:
        if milestone:
            deadline, holiday = milestone.deadline_myt, milestone.act_388_s54_metadata
            fields = {"deadline_myt": deadline, **fields}
        en, bm = 0, 1
        self.items.append(
            (
                draft.group,
                _d.RegulatoryArtifactSection(
                    artifact_id=draft.artifact_id,
                    regulator=draft.regulator,
                    statutory_basis=draft.basis,
                    deadline_myt=deadline,
                    deadline_utc=milestone.deadline_utc if milestone else None,
                    act_388_s54_metadata=holiday,
                    title_en=draft.title[en],
                    title_bm=draft.title[bm],
                    applies_en=self._fill(draft.applies, en)
                    + _holiday_note(holiday, en),
                    applies_bm=self._fill(draft.applies, bm)
                    + _holiday_note(holiday, bm),
                    body_en=self._fill(draft.body, en),
                    body_bm=self._fill(draft.body, bm),
                    missing_en=draft.missing[en],
                    missing_bm=draft.missing[bm],
                    structured_fields=fields,
                ),
            )
        )

    def group(self, name: _Group) -> list[_d.RegulatoryArtifactSection]:
        return [section for group, section in self.items if group == name]


def _add_notices(pack: _Pack, found: datetime) -> None:
    contact = pack.words[0]["contact"]
    for draft in _DRAFTS:
        milestone = pack.due.get(draft.due) if draft.due else None
        if milestone is None:
            continue
        window = {
            f"window_{milestone.statutory_window_unit}": milestone.statutory_window_value
        }
        if draft.artifact_id == "PDPD-7D-DATA-SUBJECT-NOTICE":
            days = timedelta(days=milestone.statutory_window_value)
            told = pack.due.get(("ACT_709", "INITIAL_NOTICE"))
            last = datetime.fromisoformat(told.deadline_myt) if told else found
            pack.tell(
                people_first=(found + days).date(), people_last=(last + days).date()
            )
            window["latest_date"] = (last + days).date().isoformat()  # type: ignore[assignment]
        pack.add(draft, {**window, "contact": contact}, milestone)


def _add_register(pack: _Pack) -> None:
    told = pack.due.get(("ACT_709", "INITIAL_NOTICE"))
    if told is None:
        return
    due = datetime.fromisoformat(told.deadline_myt)
    keep_until = _two_years_after(due.date())
    pack.tell(commissioner_due=due, keep_until=keep_until)
    summary, _ = _ox.rehydrate_with_count(pack.words[0]["summary"], pack.vault)
    pack.add(
        _REGISTER,
        {
            "retention_years": 2,
            "retention_until": keep_until.isoformat(),
            "incident_ref": pack.req.document_id,
            "summary": summary,
        },
    )


def _add_stamping(pack: _Pack, signed: date) -> None:
    ends, due = _rl.roll_act_388_s54(signed, 30)
    pack.tell(
        signed=signed,
        stamp_due=due,
        stamp_payment=_STAMP_PAYMENT if signed >= _SELF_ASSESSMENT_FROM else "",
    )
    pack.add(
        _STAMPING,
        {"execution_date": signed.isoformat(), "stamping_due_date": due.isoformat()},
        deadline=due.isoformat(),
        holiday={
            "statute": "Interpretation Acts 1948 and 1967 [Act 388] s. 54",
            "node_id": "ACT-388-SEC-54-V1",
            "start_date_excluded": signed.isoformat(),
            "period_days": 30,
            "unadjusted_expiry_date": ends.isoformat(),
            "effective_expiry_date": due.isoformat(),
            "rolled_from_weekly_holiday": ends != due,
        },
    )


def _add_einvoice(pack: _Pack, value: float, on: date) -> None:
    exempt_below = next(
        amount for since, amount in _EINVOICE_EXEMPT_BELOW if on >= since
    )
    single = value > _SINGLE_INVOICE_ABOVE_MYR and on >= _SINGLE_INVOICE_RULE_FROM
    pack.tell(
        value=f"{value:,.2f}",
        exempt_below=f"{exempt_below:,}",
        invoice_rule=_INVOICE_RULE[single],
    )
    pack.add(
        _EINVOICE,
        {
            "transaction_value_myr": value,
            "individual_einvoice_required": single,
            "exempt_below_turnover_myr": exempt_below,
            "cancellation_window_hours_after_validation": 72,
        },
    )


def compile_regulatory_pack(
    req: _d.RegulatoryPackRequest,
    *,
    tenant_id: str = "default-tenant",
    store: TemporalGraphStore | None = None,
    ledger: AttestationLedger | None = None,
) -> tuple[_d.RegulatoryPackResponse, bytes | None]:
    """Drafts the notices an incident calls for, and the checklists for a signed agreement."""
    gs, att_l = (
        store or get_default_temporal_store(),
        ledger or default_attestation_ledger,
    )
    sess = req.audit_session_id or f"regpack-{uuid.uuid4().hex[:10]}"
    with measure_latency_ms() as el:
        disc_u, disc_m = _parse_discovery_timestamp(req.discovery_timestamp)
        eff_d = req.as_of_date or disc_m.date()
        scrubbed = {
            key: scrub_malaysian_pii(text.strip())
            for key, text in (
                ("summary", req.incident_summary),
                ("contact", req.dpo_contact),
                ("org", req.organization_name),
            )
        }
        vault = dict(default_pii_session_store.load_session(tenant_id, sess) or {})
        found_pii = {k: v for s in scrubbed.values() for k, v in s.placeholders.items()}
        if found_pii:
            vault.update(found_pii)
            default_pii_session_store.save_session(tenant_id, sess, vault)
        pb = compile_incident_playbook(
            _d.IncidentPlaybookRequest(
                document_id=req.document_id,
                discovery_timestamp=req.discovery_timestamp,
                party_role=req.party_role,
                triggered_regimes=req.triggered_regimes,
                territorial_scope=req.territorial_scope,
                as_of_date=eff_d,
                contract_text=req.contract_text,
            ),
            store=gs,
            ledger=att_l,
            tenant_id=tenant_id,
        )
        pack = _Pack(
            req, pb, disc_m, {k: s.masked_text for k, s in scrubbed.items()}, vault
        )
        _add_notices(pack, disc_m)
        _add_register(pack)
        if req.execution_date:
            _add_stamping(pack, req.execution_date)
        if req.transaction_value_myr is not None:
            # The agreement is invoiced after it is signed.
            invoiced = max(eff_d, req.execution_date or eff_d)
            _add_einvoice(pack, req.transaction_value_myr, invoiced)
        pid = f"REGPACK-{_rl.sha256_hex(f'{req.document_id}|{disc_u.isoformat()}|{tenant_id}')[:10].upper()}"
        in_sha = _rl.sha256_hex(
            _rl.canonical_json(
                {
                    "pack_id": pid,
                    "document_id": req.document_id,
                    "items": [
                        [section.artifact_id, section.deadline_myt]
                        for _, section in pack.items
                    ],
                }
            )
        )
        pm = pb.attestation_manifest
        man, tel, att = _rl.record_zero_token_attestation(
            ledger=att_l,
            store=gs,
            document_id=req.document_id,
            input_doc_sha256=in_sha,
            graph_state_hash=pm.graph_state_hash if pm else in_sha,
            as_of_date=eff_d,
            regimes=pb.triggered_regimes,
            territorial_scope=req.territorial_scope.value,
            latency_ms=el[0],
            citation_span_ids=pm.citation_span_ids if pm else [],
            tenant_id=tenant_id,
            trace_prefix="regp",
            active_statute_count=len(pb.milestones),
            extra_attributes={
                "regulatory_pack.format": req.format,
                "regulatory_pack.pdpd_count": len(pack.group("pdpd")),
                "regulatory_pack.nacsa_bnm_count": len(pack.group("cyber")),
                "regulatory_pack.closing_count": len(pack.group("closing")),
            },
        )
        resp = _d.RegulatoryPackResponse(
            pack_id=pid,
            document_id=req.document_id,
            as_of_date=eff_d,
            discovery_timestamp_utc=disc_u.isoformat(),
            discovery_timestamp_myt=disc_m.isoformat(),
            party_role=req.party_role,
            triggered_regimes=pb.triggered_regimes,
            pdpd_pack=pack.group("pdpd"),
            nacsa_bnm_pack=pack.group("cyber"),
            closing_tax_stamp_sheet=pack.group("closing"),
            playbook_snapshot=pb,
            pii_rehydrated_count=pack.restored,
            audit_session_id=sess,
            output_sha256=in_sha,
            attestation_manifest=man,
            attestation_record=att,
            telemetry=tel,
            disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
        )
        art: bytes | None = None
        if req.format in {"docx", "lexpack"}:
            dx = _build_pack_docx_bytes(resp)
            art = (
                dx
                if req.format == "docx"
                else build_lexpack_bundle(
                    man.manifest_id,
                    ledger=att_l,
                    store=gs,
                    docx_bytes=dx,
                    tenant_id=tenant_id,
                )
            )
            resp.output_sha256 = _rl.sha256_hex(art)
        return resp, art

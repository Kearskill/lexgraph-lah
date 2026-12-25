"""Checks one contract clause against the data-protection and incident duties in force on a date.

The compliance check, the audit command, the negotiation critic and the editor
diagnostics all use `clause_issues`, so the same clause gets the same answer everywhere.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from datetime import date
from typing import NamedTuple

from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.ingestion.clause_facts import mentions_personal_data
from lexgraph_lah.ingestion.clause_split import clause_name
from lexgraph_lah.ingestion.text_canonicalizer import is_malay
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.schemas.citation import provision_label, short_citation

_HIGH, _MEDIUM, _CRITICAL = (
    _d.RiskSeverity.HIGH,
    _d.RiskSeverity.MEDIUM,
    _d.RiskSeverity.CRITICAL,
)
_SEC_9 = ("PDPA-2010-SEC-9-V2", "PDPA-2010-SEC-9-V1")
_WORTH_REVIEW_RE = re.compile(
    r"\b(?:unlimited|waiv\w*|sole discretion|without (?:any |prior )?notice|exclud\w*|without consent"
    r"|mengetepikan|budi bicara mutlak|mengecualikan|tanpa (?:notis|persetujuan))\b"
)
_NOT_THAT_RE = re.compile(r"\b(?:not|nothing|never|no|cannot|tidak|tiada)\b[^.;]*$")
# What to do when no statutory deadline is in force: 72 hours is already slow.
_SLOW_WITHOUT_LAW_HOURS = 72.0
# Who must report an incident to whom. The deadline is the customer's, so its contract
# must give the vendor less time than the law gives the customer.
_WHO_REPORTS = {
    "ACT_709": (
        "a data controller must notify the Commissioner within {en}",
        "pengawal data mesti memaklumkan Pesuruhjaya dalam tempoh {bm}",
    ),
    "ACT_854": (
        "an entity that runs critical information infrastructure (NCII) must notify NACSA, with the first details within {en}",
        "entiti infrastruktur maklumat kritikal negara (NCII) mesti memaklumkan NACSA, dengan butiran awal dalam tempoh {bm}",
    ),
    "BNM_RMIT": (
        "a financial institution must notify Bank Negara Malaysia within {en} of confirming a cyber incident",
        "institusi kewangan mesti memaklumkan Bank Negara Malaysia dalam tempoh {bm} selepas mengesahkan insiden siber",
    ),
}
_SOMEONE_REPORTS = (
    "the law gives {en} to report an incident",
    "undang-undang memberi {bm} untuk melaporkan insiden",
)


class NoticeTarget(NamedTuple):
    """The incident-notice terms to recommend, and the law behind them."""

    hours: float
    report_days: float | None
    node_id: str
    limit_hours: float | None  # None when no statutory limit is in force
    regime: str = ""  # whose limit it is


class ClauseIssue(NamedTuple):
    """One problem in a clause, worded for practitioners and laypeople in EN and BM."""

    metric: str  # the clause metric that shows the problem
    category: str
    severity: _d.RiskSeverity
    node_ids: list[str]
    texts: tuple[str, str, str, str]
    redlines: tuple[str, str]  # wording to put in the contract, in EN and BM
    # The period the clause allows and the one to put instead, in hours.
    periods: tuple[float, float] | None = None

    def redline_for(self, clause_text: str) -> str:
        """The wording to put in the contract, in the language of the clause."""
        return self.redlines[is_malay(clause_text)]


class _Law(NamedTuple):
    """Provisions in force, and how to refer to them in EN and BM."""

    ids: list[str]
    en: str
    bm: str


def _law(store: TemporalGraphStore, ids: list[str]) -> _Law:
    """Names provisions as "Act 709 s. 6 and s. 8 [PDPA-2010-SEC-6-V1, PDPA-2010-SEC-8-V1]"."""
    codes: dict[str, list[str]] = {}
    for node_id in ids:
        node = store.nodes[node_id]
        codes.setdefault(node.act_number, []).append(node.section_code)
    names = []
    for malay, joint in ((False, " and "), (True, " dan ")):
        acts = []
        for act, sections in codes.items():
            labels = (provision_label(c, malay=malay) for c in sections)
            named = joint.join(dict.fromkeys(label for label in labels if label))
            acts.append(f"{short_citation(act, '', malay=malay)} {named}".strip())
        names.append(f"{joint.join(acts)} [{', '.join(ids)}]")
    return _Law(ids, names[0], names[1])


def hours_text(hours: float, *, malay: bool = False) -> str:
    """ "24 hours", or "240 hours (10 days)" for longer periods."""
    text = f"{hours:g} {'jam' if malay else 'hour' if hours == 1 else 'hours'}"
    if hours > _SLOW_WITHOUT_LAW_HOURS and hours % 24 == 0:
        text += f" ({hours / 24:g} {'hari' if malay else 'days'})"
    return text


class _DataRule(NamedTuple):
    """A clause that lets someone do with personal data what the Act does not allow."""

    metric: str
    category: str
    severity: _d.RiskSeverity
    node_ids: tuple[str, ...]  # every version; only the one in force is cited
    texts: tuple[str, str, str, str]  # `{law}` becomes the provisions in force
    redlines: tuple[str, str]


_DATA_RULES = (
    _DataRule(
        "personal_data_unencrypted",
        "Unencrypted Personal Data",
        _HIGH,
        _SEC_9,
        (
            "Lets personal data be kept or sent unencrypted. {law} requires practical steps against loss, misuse and unauthorised access, which are hard to show without encryption.",
            "Anyone who gets into the system could read your personal data.",
            "Membenarkan data peribadi disimpan atau dihantar tanpa penyulitan. {law} menghendaki langkah praktikal terhadap kehilangan, salah guna dan akses tanpa kebenaran, yang sukar dibuktikan tanpa penyulitan.",
            "Sesiapa yang berjaya memasuki sistem boleh membaca data peribadi anda.",
        ),
        (
            "Personal data shall be encrypted in transit and at rest, and only authorised personnel shall have access to it.",
            "Data peribadi hendaklah disulitkan semasa dihantar dan disimpan, dan hanya kakitangan yang diberi kuasa boleh mengaksesnya.",
        ),
    ),
    _DataRule(
        "personal_data_disclosed_without_consent",
        "Disclosure Without Consent",
        _CRITICAL,
        ("PDPA-2010-SEC-6-V1", "PDPA-2010-SEC-8-V1"),
        (
            "Lets personal data be sold or disclosed without the data subject's consent, contrary to {law}.",
            "Your personal data could be sold or shared without your permission.",
            "Membenarkan data peribadi dijual atau didedahkan tanpa persetujuan subjek data, bercanggah dengan {law}.",
            "Data peribadi anda boleh dijual atau dikongsi tanpa kebenaran anda.",
        ),
        (
            "Personal data shall not be sold, and shall be disclosed to third parties only with the data subject's consent or where the law requires it.",
            "Data peribadi tidak boleh dijual, dan hanya boleh didedahkan kepada pihak ketiga dengan persetujuan subjek data atau jika dikehendaki oleh undang-undang.",
        ),
    ),
    _DataRule(
        "personal_data_kept_indefinitely",
        "Indefinite Retention",
        _HIGH,
        ("PDPA-2010-SEC-10-V1",),
        (
            "Keeps personal data without a time limit, contrary to {law}: data may be kept only as long as its purpose requires.",
            "The company could keep your personal data forever, even after you stop using its service.",
            "Menyimpan data peribadi tanpa had masa, bercanggah dengan {law}: data hanya boleh disimpan selama yang diperlukan bagi tujuannya.",
            "Syarikat boleh menyimpan data peribadi anda selama-lamanya, walaupun selepas anda berhenti menggunakan perkhidmatannya.",
        ),
        (
            "Personal data shall be kept only as long as its purpose requires and shall then be destroyed or permanently deleted.",
            "Data peribadi hendaklah disimpan hanya selama yang diperlukan bagi tujuannya dan kemudiannya hendaklah dimusnahkan atau dipadam secara kekal.",
        ),
    ),
    _DataRule(
        "dpo_refused",
        "Data Protection Officer",
        _MEDIUM,
        ("PDPA-2010-SEC-12A-V1",),
        (
            "Refuses a data protection officer. {law} requires one where processing covers more than 20,000 data subjects, sensitive data of more than 10,000, or regular and systematic monitoring.",
            "There may be nobody at the company responsible for protecting your personal data.",
            "Menolak pelantikan pegawai perlindungan data. {law} menghendaki pelantikan jika pemprosesan melibatkan lebih 20,000 subjek data, data sensitif lebih 10,000 subjek data, atau pemantauan yang kerap dan sistematik.",
            "Mungkin tiada sesiapa di syarikat yang bertanggungjawab melindungi data peribadi anda.",
        ),
        (
            "Each party shall appoint a data protection officer where Section 12A of the Personal Data Protection Act 2010 requires one, and the data controller shall notify the Commissioner of the appointment.",
            "Setiap pihak hendaklah melantik pegawai perlindungan data jika Seksyen 12A Akta Perlindungan Data Peribadi 2010 menghendakinya, dan pengawal data hendaklah memaklumkan pelantikan itu kepada Pesuruhjaya.",
        ),
    ),
    _DataRule(
        "personal_data_sent_abroad_unprotected",
        "Cross-Border Data Transfer",
        _MEDIUM,
        ("PDPA-2010-SEC-129-V2", "PDPA-2010-SEC-129-V1"),
        (
            "Lets personal data leave Malaysia without the safeguards or consent that {law} requires.",
            "Your personal data could be sent abroad without protection or your consent.",
            "Membenarkan data peribadi dihantar ke luar Malaysia tanpa perlindungan atau persetujuan yang dikehendaki oleh {law}.",
            "Data peribadi anda mungkin dihantar ke luar negara tanpa perlindungan atau persetujuan anda.",
        ),
        (
            "Personal data may be transferred outside Malaysia only with the prior written consent of the party that controls it, and only where Section 129 of the Personal Data Protection Act 2010 permits the transfer.",
            "Data peribadi hanya boleh dipindahkan ke luar Malaysia dengan persetujuan bertulis terlebih dahulu daripada pihak yang mengawalnya, dan hanya jika Seksyen 129 Akta Perlindungan Data Peribadi 2010 membenarkan pemindahan itu.",
        ),
    ),
)


def phrase_to_review(text: str) -> str | None:
    """Returns a phrase in a data-protection clause that a person should look at."""
    low = text.lower()
    if mentions_personal_data(low):
        for m in _WORTH_REVIEW_RE.finditer(low):
            if not _NOT_THAT_RE.search(low[: m.start()]):
                return m[0]
    return None


def notice_target(
    envelope: _d.CompositeDeonticEnvelope | None, active_ids: Collection[str]
) -> NoticeTarget:
    """Picks the incident-notice terms to recommend from the strictest limit in force."""
    hours, report_days, limit, regime = 24.0, None, None, ""
    node_id = _SEC_9[0] if _SEC_9[0] in active_ids else _SEC_9[1]
    bounds = envelope.resolved_bounds if envelope else {}
    if b := bounds.get("incident_notice_max_hours"):
        node_id, limit = b.dominating_node_id, float(b.strictest_value)
        regime = b.dominating_regime
        # Leaves the customer time of its own before its deadline.
        hours = 1.0 if limit <= 2.0 else (4.0 if limit <= 6.0 else min(24.0, limit))
    if rb := bounds.get("full_report_max_days"):
        report_days = float(rb.strictest_value)
    return NoticeTarget(hours, report_days, node_id, limit, regime)


def clause_issues(
    metrics: Mapping[str, float | str | bool],
    envelope: _d.CompositeDeonticEnvelope,
    as_of_date: date,
    store: TemporalGraphStore,
    *,
    active_ids: Collection[str] | None = None,
    trap: _d.ShadowOverrideTrap | None = None,
) -> list[ClauseIssue]:
    """Finds what conflicts with the law in force on `as_of_date` in a clause's metrics."""
    issues: list[ClauseIssue] = []
    active = set(envelope.active_node_ids if active_ids is None else active_ids)
    bounds = {
        k: b
        for k, b in envelope.resolved_bounds.items()
        if b.modality != "PRE_COMMENCEMENT_ADVISORY"
    }
    notice = notice_target(envelope, active)

    def in_force(*node_ids: str) -> list[str]:
        return [n for n in store.in_force(node_ids, as_of_date) if n in active]

    def sources(metric: str) -> list[str]:
        """Active provisions that set the bound on `metric`."""
        return in_force(*(c.node_id for c in bounds[metric].provenance_chain))

    def law(ids: list[str]) -> _Law:
        return _law(store, ids)

    pdpa = in_force(_SEC_9[0])
    if waived := metrics.get("processor_direct_liability"):
        key = "processor_direct_liability"
        direct = sources(key) if key in bounds else []
        # The PDPA duty binds every data processor, so it leads the citations.
        direct.sort(key=lambda n: not n.startswith("PDPA"))
        bank = [n for n in direct if n.startswith("BNM-")]
        direct = [n for n in direct if n not in bank]
        statutory = waived == "zero_statutory_liability_waiver"
        issue = (
            _liability_issue(law(direct), law(pdpa), statutory=statutory)
            if direct or pdpa
            else None
        )
        if bank:
            issue = _bank_liability_issue(law(bank), issue)
        if issue:
            issues.append(issue)

    hours, limit = metrics.get("incident_notice_max_hours"), notice.limit_hours
    late = isinstance(hours, float) and hours > (limit or _SLOW_WITHOUT_LAW_HOURS)
    refused = metrics.get("incident_notice_refused")
    if (late or refused) and (
        nodes := sources("incident_notice_max_hours") if limit else pdpa
    ):
        issues.append(
            _notice_issue(
                float(hours) if late and isinstance(hours, float) else None,
                law(nodes),
                law([notice.node_id]),
                notice,
                deferred=refused == "deferred",
            )
        )

    days, max_days = metrics.get("full_report_max_days"), notice.report_days
    if isinstance(days, float) and max_days and days > max_days:
        issues.append(
            ClauseIssue(
                "full_report_max_days",
                "Incident Full Report Deadline",
                _HIGH,
                sources("full_report_max_days"),
                (
                    f"Allows {days:g} days for the full incident report, but the statutory limit is {max_days:g} days.",
                    f"The full report on an incident could arrive after the legal {max_days:g}-day limit.",
                    f"Membenarkan {days:g} hari untuk laporan penuh insiden, tetapi had berkanun ialah {max_days:g} hari.",
                    f"Laporan penuh insiden mungkin melepasi had undang-undang {max_days:g} hari.",
                ),
                (
                    f"Vendor shall submit a full incident report within {max_days:g} days.",
                    f"Vendor hendaklah mengemukakan laporan penuh insiden dalam tempoh {max_days:g} hari.",
                ),
                (days * 24, max_days * 24),
            )
        )

    told, told_bound = (
        metrics.get("subject_notice_max_days"),
        bounds.get("data_subject_breach_notice_max_days"),
    )
    if told_bound:
        max_told = float(told_bound.strictest_value)
        too_late = isinstance(told, float) and told > max_told
        untold = metrics.get("subject_notice_refused")
        if too_late or untold:
            issues.append(
                _subject_notice_issue(
                    float(told) if too_late and isinstance(told, float) else None,
                    max_told,
                    law(sources("data_subject_breach_notice_max_days")),
                    deferred=untold == "deferred",
                )
            )

    if (
        metrics.get("regulator_audit_access") is False
        and "regulator_audit_access" in bounds
    ):
        audit = law(sources("regulator_audit_access"))
        issues.append(
            ClauseIssue(
                "regulator_audit_access",
                "Regulator Audit Access",
                _HIGH,
                audit.ids,
                (
                    f"Removes the regulator audit access required by {audit.en}.",
                    "Regulators could be blocked from checking how your data is protected.",
                    f"Menghapuskan akses audit pengawal selia yang dikehendaki oleh {audit.bm}.",
                    "Pengawal selia mungkin dihalang daripada memeriksa cara data anda dilindungi.",
                ),
                (
                    "Vendor shall grant regulators, including BNM and NACSA, unrestricted audit access.",
                    "Vendor hendaklah memberikan akses audit tanpa sekatan kepada pengawal selia, termasuk BNM dan NACSA.",
                ),
            )
        )

    for rule in _DATA_RULES:
        if metrics.get(rule.metric) and (nodes := in_force(*rule.node_ids)):
            cited = law(nodes)
            en, en_plain, bm, bm_plain = rule.texts
            issues.append(
                ClauseIssue(
                    rule.metric,
                    rule.category,
                    rule.severity,
                    nodes,
                    (
                        en.format(law=cited.en),
                        en_plain,
                        bm.format(law=cited.bm),
                        bm_plain,
                    ),
                    rule.redlines,
                )
            )

    if trap:
        by, phrase = trap.overriding_clause_id, trap.trigger_phrase
        name = clause_name(by, trap.overriding_quote)
        name_bm = clause_name(by, trap.overriding_quote, malay=True)
        issues.append(
            ClauseIssue(
                "shadow_override",
                "Overridden Protection",
                _CRITICAL,
                in_force(notice.node_id) or pdpa,
                (
                    f"{by} ('{phrase}') cancels the protections in this clause.",
                    f"Another clause ({by}) cancels the protection that this clause gives you.",
                    f"{by} ('{phrase}') membatalkan perlindungan dalam klausa ini.",
                    f"Klausa lain ({by}) membatalkan perlindungan yang diberikan oleh klausa ini.",
                ),
                (
                    f"This clause prevails over {name} notwithstanding any limitation or cap.",
                    f"Klausa ini mengatasi {name_bm} walau apa pun had atau sekatan di dalamnya.",
                ),
            )
        )
    return issues


def _liability_issue(direct: _Law, pdpa: _Law, *, statutory: bool) -> ClauseIssue:
    """`direct` holds the provisions that bind processors themselves, if any are in force."""
    metric = "processor_direct_liability"
    if not direct.ids:
        return ClauseIssue(
            metric,
            "Statutory Liability Exclusion",
            _MEDIUM,
            pdpa.ids,
            (
                f"Undermines the security guarantees that {pdpa.en} requires a data user to obtain from its processor. Data processors were not yet directly liable on this date.",
                "The company that collected your data stays legally responsible for it, even if its vendor leaks it.",
                f"Melemahkan jaminan keselamatan yang perlu diperoleh pengguna data daripada pemprosesnya di bawah {pdpa.bm}. Pemproses data belum bertanggungan secara langsung pada tarikh ini.",
                "Syarikat yang mengumpul data anda kekal bertanggungjawab di sisi undang-undang walaupun vendornya yang membocorkannya.",
            ),
            (
                "The Data Processor shall provide the security guarantees required by Section 9 of the Personal Data Protection Act 2010 and no contractual liability cap shall limit statutory duties.",
                "Pemproses Data hendaklah memberikan jaminan keselamatan yang dikehendaki oleh Seksyen 9 Akta Perlindungan Data Peribadi 2010 dan tiada had liabiliti kontrak boleh mengehadkan kewajipan berkanun.",
            ),
        )
    if not statutory:
        return ClauseIssue(
            metric,
            "Data Incident Liability Exclusion",
            _HIGH,
            direct.ids,
            (
                f"Frees a party from liability for data incidents. The processor's own duties under {direct.en} cannot be excluded, and the other party loses its recourse.",
                "If the vendor leaks your personal data, the company that hired it may be unable to hold it responsible.",
                f"Melepaskan satu pihak daripada liabiliti bagi insiden data. Kewajipan pemproses sendiri di bawah {direct.bm} tidak boleh diketepikan, dan pihak yang satu lagi kehilangan hak tuntutannya.",
                "Jika vendor membocorkan data peribadi anda, syarikat yang mengupahnya mungkin tidak dapat menuntut pertanggungjawabannya.",
            ),
            (
                "Nothing in this Agreement limits the Data Processor's liability for a personal data breach caused by its failure to comply with Section 9 of the Personal Data Protection Act 2010.",
                "Tiada apa-apa dalam Perjanjian ini mengehadkan liabiliti Pemproses Data bagi pelanggaran data peribadi yang berpunca daripada kegagalannya mematuhi Seksyen 9 Akta Perlindungan Data Peribadi 2010.",
            ),
        )
    fine = _SEC_9[0] in direct.ids
    return ClauseIssue(
        metric,
        "Statutory Liability Exclusion",
        _CRITICAL,
        direct.ids,
        (
            f"Directly contravenes {direct.en}: data processors bear these security duties themselves{', with penalties up to RM 1,000,000 under Act 709' if fine else ''}.",
            "A vendor cannot avoid legal responsibility if your personal data is leaked.",
            f"Bercanggah secara langsung dengan {direct.bm}: pemproses data sendiri menanggung kewajipan keselamatan ini{', dengan penalti sehingga RM 1,000,000 di bawah Akta 709' if fine else ''}.",
            "Vendor tidak boleh melepaskan tanggungjawab undang-undang jika data peribadi anda bocor.",
        ),
        (
            "The Data Processor shall comply with all direct statutory obligations under Section 9 of the Personal Data Protection Act 2010 (as amended) and no contractual liability cap shall limit statutory duties.",
            "Pemproses Data hendaklah mematuhi semua kewajipan berkanunnya di bawah Seksyen 9 Akta Perlindungan Data Peribadi 2010 (sebagaimana dipinda) dan tiada had liabiliti kontrak boleh mengehadkan kewajipan berkanun.",
        ),
    )


def _bank_liability_issue(bank: _Law, issue: ClauseIssue | None) -> ClauseIssue:
    """Adds what Bank Negara Malaysia asks of a financial institution's agreement."""
    texts = (
        f"A financial institution's outsourcing agreement must make the provider compensate it for losses from a security breach that the provider caused: {bank.en}.",
        "If the customer is a bank, its vendor must pay for the losses from a security breach that the vendor caused.",
        f"Perjanjian penyumberan luar institusi kewangan mesti mewajibkan penyedia membayar pampasan bagi kerugian akibat pelanggaran keselamatan yang berpunca daripada penyedia: {bank.bm}.",
        "Jika pelanggan ialah bank, vendornya mesti membayar kerugian akibat pelanggaran keselamatan yang berpunca daripada vendor itu.",
    )
    redlines = (
        "The Service Provider shall compensate the Financial Institution for losses arising from a security breach attributable to the Service Provider.",
        "Penyedia Perkhidmatan hendaklah membayar pampasan kepada Institusi Kewangan bagi kerugian akibat pelanggaran keselamatan yang berpunca daripada Penyedia Perkhidmatan.",
    )
    if issue is None:
        return ClauseIssue(
            "processor_direct_liability",
            "Data Incident Liability Exclusion",
            _HIGH,
            bank.ids,
            texts,
            redlines,
        )
    en, en_plain, bm, bm_plain = issue.texts
    return issue._replace(
        severity=_CRITICAL if issue.severity == _CRITICAL else _HIGH,
        node_ids=[*issue.node_ids, *bank.ids],
        texts=(
            f"{en} {texts[0]}",
            f"{en_plain} {texts[1]}",
            f"{bm} {texts[2]}",
            f"{bm_plain} {texts[3]}",
        ),
        redlines=(
            f"{issue.redlines[0]} {redlines[0]}",
            f"{issue.redlines[1]} {redlines[1]}",
        ),
    )


def _notice_issue(
    hours: float | None,
    laws: _Law,
    strictest: _Law,
    notice: NoticeTarget,
    *,
    deferred: bool,
) -> ClauseIssue:
    """`hours` is None when the clause removes the duty to give notice altogether, or
    puts notice off (`deferred`) until something else happens."""
    limit, target = notice.limit_hours, notice.hours
    says_en, says_bm = (
        (
            "Sets no deadline for reporting incidents",
            "Tidak menetapkan had masa untuk melaporkan insiden",
        )
        if deferred
        else (
            "Removes the duty to report incidents",
            "Menghapuskan kewajipan melaporkan insiden",
        )
    )
    could_en, could_bm = (
        (
            "The vendor could take as long as it likes to tell you about a data leak",
            "Vendor boleh mengambil seberapa lama masa untuk memaklumkan kebocoran data",
        )
        if deferred
        else (
            "The vendor could stay silent about a data leak",
            "Vendor boleh berdiam diri tentang kebocoran data",
        )
    )
    texts: tuple[str, str, str, str]
    if limit:
        en, bm = hours_text(limit), hours_text(limit, malay=True)
        duty_en, duty_bm = (
            t.format(en=en, bm=bm)
            for t in _WHO_REPORTS.get(notice.regime, _SOMEONE_REPORTS)
        )
        if hours is not None:
            says_en = f"Allows {hours_text(hours)}"
            says_bm = f"Membenarkan {hours_text(hours, malay=True)}"
            plain_en = f"The company you deal with may have only {en} to report a data leak, so its vendor should raise the alarm within {hours_text(target)}, not {hours_text(hours)} later."
            plain_bm = f"Syarikat yang berurusan dengan anda mungkin hanya mempunyai {bm} untuk melaporkan kebocoran data, jadi vendornya perlu memaklumkannya dalam tempoh {target:g} jam, bukan {hours_text(hours, malay=True)}."
        else:
            plain_en = f"{could_en}, although the company it works for may have only {en} to report one."
            plain_bm = f"{could_bm}, walaupun syarikat yang menggunakan khidmatnya mungkin hanya mempunyai {bm} untuk melaporkannya."
        texts = (
            f"{says_en}, but {duty_en}: {strictest.en}. A {target:g}-hour limit for the vendor is recommended.",
            plain_en,
            f"{says_bm}, tetapi {duty_bm}: {strictest.bm}. Had {target:g} jam bagi vendor disyorkan.",
            plain_bm,
        )
    else:
        delay_en, delay_bm = "staying silent", "tidak melaporkan insiden"
        if hours is not None:
            delay_en = f"a delay of {hours_text(hours)}"
            delay_bm = f"kelewatan {hours_text(hours, malay=True)}"
        elif deferred:
            delay_en = "putting notice off without a deadline"
            delay_bm = "menangguhkan notis tanpa had masa"
        texts = (
            f"No statutory breach-notification deadline was in force on this date, but {delay_en} weakens the practical security steps required by {laws.en}.",
            "No law set a deadline for data leak alerts on this date, but a long delay leaves your personal data at risk.",
            f"Tiada had masa pemberitahuan berkanun berkuat kuasa pada tarikh ini, tetapi {delay_bm} melemahkan langkah keselamatan praktikal yang dikehendaki oleh {laws.bm}.",
            "Tiada undang-undang menetapkan had masa notis kebocoran data pada tarikh ini, tetapi kelewatan mendedahkan data peribadi anda kepada risiko.",
        )
    report_en = report_bm = ""
    if notice.report_days:
        report_en = f", followed by a full report within {notice.report_days:g} days,"
        report_bm = f", diikuti laporan penuh dalam tempoh {notice.report_days:g} hari,"
    if limit:
        report_en += " to satisfy all statutory deadlines"
        report_bm += " bagi memenuhi semua had masa berkanun"
    return ClauseIssue(
        "incident_notice_refused" if hours is None else "incident_notice_max_hours",
        "Data Breach Notification",
        _HIGH if limit else _MEDIUM,
        laws.ids,
        texts,
        (
            f"Notification of a personal data or cyber security incident shall be provided within {hours_text(target)}{report_en}, notwithstanding any conflicting limitation clause.",
            f"Notis tentang insiden data peribadi atau keselamatan siber hendaklah diberikan dalam tempoh {target:g} jam{report_bm}, walau apa pun klausa pengehadan yang bercanggah.",
        ),
        (hours, target) if hours is not None else None,
    )


def _subject_notice_issue(
    days: float | None, max_days: float, law: _Law, *, deferred: bool
) -> ClauseIssue:
    """`days` is None when affected individuals need not be told, or only at some later
    time that is left open (`deferred`)."""
    says_en = "Removes the duty to tell affected data subjects"
    says_bm = "Menghapuskan kewajipan memaklumkan subjek data yang terjejas"
    if days is not None:
        says_en = f"Allows {days:g} days to tell affected data subjects"
        says_bm = (
            f"Membenarkan {days:g} hari untuk memaklumkan subjek data yang terjejas"
        )
    elif deferred:
        says_en = "Sets no deadline for telling affected data subjects"
        says_bm = (
            "Tidak menetapkan had masa untuk memaklumkan subjek data yang terjejas"
        )
    return ClauseIssue(
        "subject_notice_refused" if days is None else "subject_notice_max_days",
        "Dual-Recipient Data Breach Notification",
        _HIGH,
        law.ids,
        (
            f"{says_en}, but a breach likely to cause significant harm must reach them within {max_days:g} days of the first notice to the Commissioner: {law.en}.",
            "You might not be told in time if your personal data is leaked.",
            f"{says_bm}, tetapi pelanggaran yang mungkin menyebabkan kemudaratan ketara mesti dimaklumkan kepada mereka dalam tempoh {max_days:g} hari selepas notis pertama kepada Pesuruhjaya: {law.bm}.",
            "Anda mungkin tidak dimaklumkan tepat pada masanya jika data peribadi anda bocor.",
        ),
        (
            f"The Data Controller shall notify the Commissioner within 72 hours and the affected data subjects within {max_days:g} days of that notice, and shall keep a breach register for 2 years.",
            f"Pengawal Data hendaklah memaklumkan Pesuruhjaya dalam tempoh 72 jam dan subjek data yang terjejas dalam tempoh {max_days:g} hari selepas notis itu, serta menyimpan daftar pelanggaran selama 2 tahun.",
        ),
        (days * 24, max_days * 24) if days is not None else None,
    )


__all__ = [
    "ClauseIssue",
    "NoticeTarget",
    "clause_issues",
    "hours_text",
    "notice_target",
    "phrase_to_review",
]

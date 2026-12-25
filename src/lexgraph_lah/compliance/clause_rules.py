"""What Malaysian business laws say about contract clauses, one rule for each problem.

A rule looks at what a clause says (`ingestion.business_facts`), names the provisions
behind it, and offers wording to use instead. A rule has no dates of its own: it applies
once a provision in `rests_on` is in force in the legal corpus, and gives notice while one
is published but has not started.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import date
from typing import Literal, NamedTuple

from lexgraph_lah.schemas.domain import RiskSeverity

Modality = Literal["OBLIGATION", "PROHIBITION", "PERMISSION"]
_CRITICAL, _HIGH, _MEDIUM = (
    RiskSeverity.CRITICAL,
    RiskSeverity.HIGH,
    RiskSeverity.MEDIUM,
)


class Facts(dict[str, float | str | bool]):
    """What a clause says. A thing it does not mention counts as not said."""

    def says(self, *facts: str) -> bool:
        """True when the clause says at least one of these things."""
        return any(self.get(f) is True for f in facts)

    def number(self, fact: str) -> float | None:
        value = self.get(fact)
        return (
            float(value)
            if isinstance(value, (int, float)) and not isinstance(value, bool)
            else None
        )

    def over(self, fact: str, limit: float) -> bool:
        return (value := self.number(fact)) is not None and value > limit

    def under(self, fact: str, limit: float) -> bool:
        return (value := self.number(fact)) is not None and value < limit


class ClauseRule(NamedTuple):
    """One problem a clause can have under one law."""

    rule_id: str
    law: str  # the regime code
    title: str
    severity: RiskSeverity
    when: Callable[[Facts], bool]
    rests_on: tuple[str, ...]  # the provisions that make the rule, newest version first
    why: str  # may quote a fact: "{stamp_duty_payment_days:g} days"
    wording: str  # "<English> | BM: <Malay>"
    see_also: tuple[str, ...] = ()
    modality: Modality = "PROHIBITION"
    # A topic that decides whether the law applies, and what to add when it is not clear.
    depends_on: tuple[str, str] | None = None
    # From this date on the finding is graver.
    worse_from: tuple[date, RiskSeverity] | None = None
    # The limit that the clause misses: (fact, limit, unit, what the limit is about).
    limit: tuple[str, float, str, str] | None = None
    # Rests on these versions of the provisions, not on earlier ones.
    from_this_version: bool = False


def _says(*facts: str) -> Callable[[Facts], bool]:
    return lambda f: f.says(*facts)


_FOREIGN_SUPPLIER = (
    "foreign_supplier_present",
    "This applies only if the supplier is outside Malaysia.",
)
_CONSUMER = (
    "consumer_contract",
    "This applies only if the customer is a consumer.",
)
_NOT_ALLOWED_BY_OWNER = (
    "This is an offence only if whoever runs the system has not allowed it."
)
_ACCESS_WORDING = (
    "Neither party shall get into a computer system or data of the other party, or of"
    " anyone else, without authority, or bypass its access controls."
    " | BM: Mana-mana pihak tidak boleh mencapai sistem komputer atau data pihak yang satu"
    " lagi, atau orang lain, tanpa kuasa, atau memintas kawalan aksesnya."
)
_PASSWORD_WORDING = (
    "No person shall give a password, digital identity or signing key to anyone who is not"
    " authorised to have it, or use one that belongs to another person."
    " | BM: Tiada sesiapa boleh memberikan kata laluan, identiti digital atau kunci"
    " tandatangan kepada orang yang tidak diberi kuasa untuk memilikinya, atau menggunakan"
    " milik orang lain."
)
_IN_CONSUMER_CASES = (
    "A court or the Tribunal for Consumer Claims may declare an unfair term unenforceable"
    " or void (s. 24G), and using one is an offence (s. 24I)."
)

_HOURS_WORDING = (
    "The Employee's normal hours of work shall not exceed 45 hours a week and 8 hours a day."
    " Work beyond them is overtime and is paid at one and a half times the hourly rate."
    " | BM: Waktu kerja biasa Pekerja tidak boleh melebihi 45 jam seminggu dan 8 jam sehari."
    " Kerja yang melebihi waktu itu ialah kerja lebih masa dan dibayar pada satu setengah kali"
    " kadar gaji sejam."
)
# The Limitation Act 1953 gives six years for claims under a contract.
_YEARS_TO_SUE = 6

RULES: tuple[ClauseRule, ...] = (
    # --- Personal data (the other duties are in `clause_checks`) --------------------------
    ClauseRule(
        "ACT709-BREACH-REGISTER",
        "ACT_709",
        "Record Of Data Breaches Kept Under Two Years",
        _MEDIUM,
        lambda f: f.under("breach_register_years", 2),
        rests_on=("PDPD-DBN-2025-02",),
        why=(
            "Keeps the record of data breaches for less than two years, or keeps none. A data"
            " controller must keep it for at least two years from the date of the breach"
            " (Commissioner's Circular No. 2/2025 para. 4(7))."
        ),
        wording=(
            "The Data Controller shall keep a record of every personal data breach for at least"
            " two years from the date of the breach."
            " | BM: Pengawal data hendaklah menyimpan rekod setiap pelanggaran data peribadi"
            " selama sekurang-kurangnya dua tahun dari tarikh pelanggaran itu berlaku."
        ),
        modality="OBLIGATION",
    ),
    # --- Stamp Act 1949 ---------------------------------------------------------------
    ClauseRule(
        "ACT378-UNSTAMPED",
        "ACT_378",
        "Agreement Not To Be Stamped",
        _HIGH,
        _says("stamp_duty_excluded"),
        rests_on=("ACT-378-SEC-52-V1",),
        see_also=("ACT-378-SEC-33-V1", "ACT-378-SEC-47A-V1"),
        why=(
            "Says that the agreement will not be stamped or that nobody pays the duty. If the"
            " agreement is chargeable, a court will not look at it until the duty is paid"
            " (Stamp Act 1949 s. 52), and stamping late costs a penalty on top (s. 47A)."
        ),
        wording=(
            "The party liable under the Third Schedule to the Stamp Act 1949 shall pay the"
            " stamp duty on this Agreement and have it stamped within 30 days of signing."
            " | BM: Pihak yang bertanggungan di bawah Jadual Ketiga Akta Setem 1949 hendaklah"
            " membayar duti setem atas Perjanjian ini dan menyetemkannya dalam tempoh 30 hari"
            " selepas ditandatangani."
        ),
        modality="OBLIGATION",
    ),
    ClauseRule(
        "ACT378-LATE",
        "ACT_378",
        "Stamping Later Than 30 Days",
        _HIGH,
        lambda f: f.over("stamp_duty_payment_days", 30) or f.says("stamping_put_off"),
        rests_on=("ACT-378-SEC-35A-V1",),
        see_also=("ACT-378-SEC-36-2-V1", "ACT-378-SEC-47A-V1"),
        why=(
            "Puts stamping off for more than 30 days or until a later event. The return goes to the"
            " Collector within 30 days of signing in Malaysia (Stamp Act 1949 ss 35A and 47),"
            " and the duty is due within 30 days of the assessment (s. 36(2)). Later stamping"
            " costs a penalty (s. 47A)."
        ),
        wording=(
            "The stamp duty return shall be filed and the duty paid within 30 days of the"
            " signing of this Agreement."
            " | BM: Penyata duti setem hendaklah difailkan dan duti dibayar dalam tempoh 30"
            " hari selepas Perjanjian ini ditandatangani."
        ),
        modality="OBLIGATION",
        limit=("stamp_duty_payment_days", 30, "days", "to pay stamp duty"),
    ),
    ClauseRule(
        "ACT378-FOREIGN-BUYER",
        "ACT_378",
        "Stamp Duty Of A Foreign Home Buyer Below 8%",
        _HIGH,
        lambda f: f.under("foreign_residential_stamp_duty_pct", 8),
        rests_on=("ACT-378-FOREIGN-RES-8PCT-V1",),
        why=(
            "States {foreign_residential_stamp_duty_pct:g}% stamp duty for a foreign buyer of"
            " a home. Since 1 January 2026 it is 8% of the price or the market value,"
            " whichever is greater (Stamp Act 1949, First Schedule item 32(ab))."
        ),
        wording=(
            "The Purchaser shall pay stamp duty at the rate in item 32(ab) of the First"
            " Schedule to the Stamp Act 1949, which is 8%."
            " | BM: Pembeli hendaklah membayar duti setem pada kadar dalam butiran 32(ab)"
            " Jadual Pertama Akta Setem 1949, iaitu 8%."
        ),
        modality="OBLIGATION",
    ),
    ClauseRule(
        "ACT378-WAGE-LIMIT",
        "ACT_378",
        "Outdated Stamp Duty Exemption For Employment",
        _MEDIUM,
        lambda f: f.under("stamp_duty_exempt_claimed_myr", 3000),
        rests_on=("ACT-378-EMP-EXEMPT-V2",),
        why=(
            "Limits the stamp duty exemption to wages of RM{stamp_duty_exempt_claimed_myr:,.0f}"
            " a month. Since 1 January 2026 employment contracts are exempt up to RM3,000 a"
            " month (Stamp Act 1949, First Schedule item 4)."
        ),
        wording=(
            "An employment contract with wages of up to RM3,000 a month is exempt from stamp"
            " duty under item 4 of the First Schedule to the Stamp Act 1949."
            " | BM: Kontrak pekerjaan dengan gaji sehingga RM3,000 sebulan dikecualikan"
            " daripada duti setem di bawah butiran 4 Jadual Pertama Akta Setem 1949."
        ),
        modality="PERMISSION",
        from_this_version=True,
    ),
    ClauseRule(
        "ACT378-WAGE-LIMIT-HIGH",
        "ACT_378",
        "Stamp Duty Exemption That Does Not Exist",
        _HIGH,
        lambda f: f.over("stamp_duty_exempt_claimed_myr", 3000),
        rests_on=("ACT-378-EMP-EXEMPT-V2",),
        why=(
            "Claims that employment contracts with wages of up to"
            " RM{stamp_duty_exempt_claimed_myr:,.0f} a month are exempt from stamp duty. The"
            " exemption ends at RM3,000 a month. Above that the duty is RM10 (Stamp Act 1949,"
            " First Schedule item 4)."
        ),
        wording=(
            "An employment contract with wages above RM3,000 a month shall be stamped with a"
            " duty of RM10 within 30 days of signing."
            " | BM: Kontrak pekerjaan dengan gaji melebihi RM3,000 sebulan hendaklah"
            " disetemkan dengan duti RM10 dalam tempoh 30 hari selepas ditandatangani."
        ),
        modality="OBLIGATION",
        from_this_version=True,
    ),
    # --- e-Invoices (Income Tax Act 1967) ------------------------------------------------
    ClauseRule(
        "ACT53-CONSOLIDATED",
        "ACT_53",
        "Sale Above RM10,000 In A Consolidated e-Invoice",
        _HIGH,
        lambda f: (
            f.says("myinvois_consolidated_billing")
            and (
                f.over("myinvois_max_single_tx_myr", 10_000)
                or f.says("myinvois_consolidated_any_amount")
            )
        ),
        rests_on=("ACT-53-MYINVOIS-10K-V1",),
        see_also=("ACT-53-SEC-120-1D-V1",),
        why=(
            "Puts single transactions above RM10,000 into a consolidated e-invoice. Since 1"
            " January 2026 a single transaction above RM10,000 needs an"
            " e-invoice of its own (IRBM e-Invoice Specific Guideline para. 3.7.2). Taxpayers"
            " with a yearly turnover of up to RM5 million may still consolidate until 31"
            " December 2027."
        ),
        wording=(
            "Supplier shall issue a separate e-invoice, validated through MyInvois, for every"
            " transaction above RM10,000. A consolidated e-invoice may only cover transactions"
            " of RM10,000 or less."
            " | BM: Pembekal hendaklah mengeluarkan e-Invois berasingan yang disahkan melalui"
            " MyInvois bagi setiap transaksi melebihi RM10,000. e-Invois disatukan hanya boleh"
            " meliputi transaksi RM10,000 atau kurang."
        ),
    ),
    ClauseRule(
        "ACT53-CANCEL-72H",
        "ACT_53",
        "e-Invoice Cancelled After 72 Hours",
        _MEDIUM,
        lambda f: (
            f.over("myinvois_cancellation_hours", 72)
            or f.says("myinvois_unilateral_post72h_cancel")
        ),
        rests_on=("ACT-53-EINV-72H-V1",),
        why=(
            "Lets an e-invoice be cancelled or rejected more than 72 hours after it was"
            " validated. MyInvois no longer allows that; a credit note, debit note or refund"
            " note has to correct it (IRBM e-Invoice Guideline para. 2.3.6)."
        ),
        wording=(
            "An e-invoice may be rejected or cancelled only within 72 hours of its validation."
            " After that it shall be corrected by a credit note, debit note or refund note"
            " e-invoice."
            " | BM: e-Invois hanya boleh ditolak atau dibatalkan dalam tempoh 72 jam selepas"
            " disahkan. Selepas itu pembetulan hendaklah dibuat melalui e-Invois nota kredit,"
            " nota debit atau nota bayaran balik."
        ),
        modality="PERMISSION",
        limit=("myinvois_cancellation_hours", 72, "hours", "to cancel an e-invoice"),
    ),
    ClauseRule(
        "ACT53-NOT-VALIDATED",
        "ACT_53",
        "Invoices Without A Validated e-Invoice",
        _HIGH,
        _says("myinvois_validation_omitted"),
        rests_on=("ACT-53-SEC-82C-P1-V1",),
        see_also=("ACT-53-SEC-120-1D-V1",),
        why=(
            "Does without an e-invoice or its validation. An e-invoice must be sent to and"
            " validated by the Inland Revenue Board (Income Tax Act 1967 s. 82C). Failing to"
            " issue one costs RM200 to RM20,000 each time, up to six months in prison, or both"
            " (s. 120(1)(d)). Businesses below the turnover threshold are exempt."
        ),
        wording=(
            "Supplier shall issue an e-invoice for each transaction and have it validated"
            " through MyInvois before payment is due."
            " | BM: Pembekal hendaklah mengeluarkan e-Invois bagi setiap transaksi dan"
            " mendapatkan pengesahannya melalui MyInvois sebelum bayaran perlu dibuat."
        ),
        modality="OBLIGATION",
    ),
    ClauseRule(
        "ACT53-TIN",
        "ACT_53",
        "Tax Number For The e-Invoice Refused",
        _MEDIUM,
        _says("myinvois_tin_refused"),
        rests_on=("ACT-53-SEC-82C-P1-V1",),
        why=(
            "Lets a party withhold its tax identification number (TIN). The other side needs"
            " it to have the e-invoice for the transaction validated (Income Tax Act 1967"
            " s. 82C)."
        ),
        wording=(
            "Each party shall give the other its tax identification number (TIN), its SST"
            " registration number, if any, and the other details needed for a validated"
            " e-invoice."
            " | BM: Setiap pihak hendaklah memberikan nombor pengenalan cukai (TIN), nombor"
            " pendaftaran SST, jika ada, dan butiran lain yang diperlukan untuk e-Invois yang"
            " disahkan."
        ),
        modality="OBLIGATION",
    ),
    ClauseRule(
        "ACT53-SELF-BILLED",
        "ACT_53",
        "No Self-Billed e-Invoice For A Foreign Supplier",
        _HIGH,
        _says("myinvois_self_billed_omitted"),
        rests_on=("ACT-53-SEC-82C-P1-V1",),
        see_also=("ACT-53-SEC-120-1D-V1",),
        depends_on=_FOREIGN_SUPPLIER,
        why=(
            "Says that no self-billed e-invoice will be issued. A Malaysian buyer who must"
            " issue e-invoices has to issue a self-billed one for goods or services from a"
            " foreign supplier (Income Tax Act 1967 s. 82C(6))."
        ),
        wording=(
            "For goods or services from a foreign supplier, the Malaysian buyer shall issue a"
            " self-billed e-invoice, and the supplier shall give it the details it needs."
            " | BM: Bagi barang atau perkhidmatan daripada pembekal asing, pembeli di Malaysia"
            " hendaklah mengeluarkan e-Invois bil kendiri, dan pembekal hendaklah memberikan"
            " butiran yang diperlukan."
        ),
        modality="OBLIGATION",
    ),
    ClauseRule(
        "ACT53-EXEMPTION",
        "ACT_53",
        "e-Invoice Exemption Claimed Above The Threshold",
        _HIGH,
        lambda f: f.over(
            "myinvois_claimed_exemption_myr",
            f.number("einvoice_exemption_limit_myr") or float("inf"),
        ),
        rests_on=("ACT-53-MYINVOIS-EXEMPT-V4",),
        see_also=("ACT-53-SEC-82C-P1-V1",),
        why=(
            "Claims an exemption from e-invoices for a yearly turnover of up to"
            " RM{myinvois_claimed_exemption_myr:,.0f}. On this date only businesses with a"
            " turnover below RM{einvoice_exemption_limit_myr:,.0f} are exempt (IRBM e-Invoice"
            " Guideline para. 1.6.1(e))."
        ),
        wording=(
            "A party whose yearly turnover reaches the exemption threshold set by the Inland"
            " Revenue Board shall issue e-invoices validated through MyInvois."
            " | BM: Pihak yang perolehan tahunannya mencapai ambang pengecualian yang"
            " ditetapkan oleh Lembaga Hasil Dalam Negeri hendaklah mengeluarkan e-Invois yang"
            " disahkan melalui MyInvois."
        ),
        modality="OBLIGATION",
    ),
    ClauseRule(
        "ACT53-GROUP-COMPANY",
        "ACT_53",
        "e-Invoice Exemption Claimed By A Group Company",
        _MEDIUM,
        _says("myinvois_related_company_flag"),
        rests_on=("ACT-53-MYINVOIS-EXEMPT-V4",),
        why=(
            "Claims the exemption from e-invoices for a company that belongs to a group. The"
            " exemption is lost when its holding company, a related company, a corporate"
            " shareholder or a joint venture has a yearly turnover of"
            " RM{einvoice_exemption_limit_myr:,.0f} or more (IRBM e-Invoice Guideline"
            " para. 1.6.10)."
        ),
        wording=(
            "A company of a group is exempt from issuing e-invoices only if its own turnover"
            " and that of its holding, related and shareholder companies are each below the"
            " exemption threshold."
            " | BM: Syarikat dalam sesuatu kumpulan dikecualikan daripada mengeluarkan e-Invois"
            " hanya jika perolehannya sendiri serta perolehan syarikat pemegangan, syarikat"
            " berkaitan dan pemegang saham korporatnya masing-masing di bawah ambang"
            " pengecualian."
        ),
        modality="OBLIGATION",
    ),
    # --- Bank Negara Malaysia, technology risk and outsourcing -----------------------------
    ClauseRule(
        "BNM-KEYS",
        "BNM_RMIT",
        "Vendor Owns The Bank's Encryption Keys",
        _HIGH,
        _says("bnm_crypto_key_owned_by_vendor"),
        rests_on=("BNM-RMIT-KEYS-V2",),
        why=(
            "Gives the vendor the encryption keys. Bank Negara Malaysia requires a financial"
            " institution to keep ownership and control of its encryption keys, itself or with"
            " an independent key custodian (RMiT para. 10.21(a); para. 10.52 for data on the"
            " cloud)."
        ),
        wording=(
            "The Financial Institution shall retain ownership and control of all encryption"
            " keys, itself or through an independent key custodian, and Vendor shall use them"
            " only as the Financial Institution instructs."
            " | BM: Institusi Kewangan hendaklah mengekalkan pemilikan dan kawalan semua kunci"
            " penyulitan, sendiri atau melalui penjaga kunci bebas, dan Vendor hendaklah"
            " menggunakannya hanya mengikut arahan Institusi Kewangan."
        ),
        modality="OBLIGATION",
    ),
    ClauseRule(
        "BNM-SUBCONTRACTOR",
        "BNM_RMIT",
        "Sub-Contractors Without Notice To The Bank",
        _HIGH,
        _says("bnm_subcontractor_unrestricted"),
        rests_on=("BNM-OUTSOURCING-2019-V1",),
        why=(
            "Lets the vendor engage sub-contractors and requires no notice to the financial"
            " institution. Bank Negara Malaysia requires sufficient notice before a"
            " sub-contractor is engaged, and the vendor must stay accountable for it"
            " (Outsourcing para. 9.6(l) and footnote 16)."
        ),
        wording=(
            "Vendor shall give the Financial Institution sufficient written notice before it"
            " engages a sub-contractor, shall remain accountable for the sub-contractor's"
            " performance and conduct, and shall bind it to the audit and confidentiality terms"
            " of this Agreement."
            " | BM: Vendor hendaklah memberi notis bertulis yang mencukupi kepada Institusi"
            " Kewangan sebelum mengambil subkontraktor, kekal bertanggungjawab atas prestasi"
            " dan tindakan subkontraktor itu, dan mengikatnya dengan terma audit dan"
            " kerahsiaan Perjanjian ini."
        ),
        modality="OBLIGATION",
    ),
    # --- Gig Workers Act 2025 ---------------------------------------------------------------
    ClauseRule(
        "ACT872-CONTENTS",
        "ACT_872",
        "Gig Worker Not Told The Terms",
        _MEDIUM,
        _says("gig_service_schedule_omitted"),
        rests_on=("ACT-872-SEC-3-V1",),
        why=(
            "Leaves the gig worker without the terms of the work. Every service agreement,"
            " written or oral, must state the parties, the period, the services, the"
            " obligations, the rate and details of earnings, the method of payment and any"
            " benefits or tips (Gig Workers Act 2025 s. 3)."
        ),
        wording=(
            "The Platform shall give each gig worker a service agreement that states the"
            " parties, the period, the services, the obligations of both sides, the rate and"
            " details of earnings, the method of payment and any benefits or tips."
            " | BM: Platform hendaklah memberi setiap pekerja gig suatu perjanjian perkhidmatan"
            " yang menyatakan pihak-pihak, tempoh, perkhidmatan, kewajipan kedua-dua pihak,"
            " kadar dan butiran pendapatan, kaedah pembayaran serta apa-apa faedah atau tip."
        ),
        modality="OBLIGATION",
    ),
    ClauseRule(
        "ACT872-DEACTIVATION",
        "ACT_872",
        "Gig Worker Deactivated Without Notice Or Hearing",
        _HIGH,
        _says("access_ended_without_process"),
        rests_on=("ACT-872-SEC-14-V1",),
        see_also=("ACT-872-SEC-8-2-V1", "ACT-872-SEC-9-V1"),
        why=(
            "Lets the platform end or suspend a gig worker's access without the steps the law"
            " requires: written notice of a suspension, a hearing before access ends, and a"
            " written explanation of the decision (Gig Workers Act 2025 s. 14). Breach is an"
            " offence."
        ),
        wording=(
            "The Platform shall give the gig worker written notice of any suspension, hear the"
            " gig worker before ending access, and explain its decision in writing."
            " | BM: Platform hendaklah memberi pekerja gig notis bertulis tentang apa-apa"
            " penggantungan, mendengar pekerja gig sebelum menamatkan akses, dan menerangkan"
            " keputusannya secara bertulis."
        ),
        modality="OBLIGATION",
    ),
    ClauseRule(
        "ACT872-PAY-CHANGE",
        "ACT_872",
        "Gig Worker's Pay Changed Without Consultation",
        _MEDIUM,
        _says("pay_changed_without_say"),
        rests_on=("ACT-872-SEC-8-1-V1",),
        why=(
            "Lets the platform change rates or fees on its own. A gig worker has the right to"
            " be consulted and informed before a term of the service agreement changes (Gig"
            " Workers Act 2025 s. 8(1)(f))."
        ),
        wording=(
            "The Platform shall inform and consult the gig worker before it changes any rate,"
            " fee or other term of the service agreement."
            " | BM: Platform hendaklah memaklumkan dan berunding dengan pekerja gig sebelum"
            " mengubah apa-apa kadar, bayaran atau terma lain perjanjian perkhidmatan."
        ),
        modality="OBLIGATION",
    ),
    ClauseRule(
        "ACT872-WAIVER",
        "ACT_872",
        "Gig Worker Gives Up Legal Rights",
        _HIGH,
        _says("gig_rights_waiver"),
        rests_on=("ACT-872-SEC-8-3-V1",),
        why=(
            "Makes the gig worker give up rights or the way to a dispute body. Such a term is"
            " void (Gig Workers Act 2025 s. 8(3))."
        ),
        wording=(
            "Nothing in this agreement limits the gig worker's rights under the Gig Workers Act"
            " 2025, including the right to take a dispute through the dispute resolution"
            " mechanism and on to the Gig Workers Tribunal."
            " | BM: Tiada apa-apa dalam perjanjian ini mengehadkan hak pekerja gig di bawah"
            " Akta Pekerja Gig 2025, termasuk hak untuk membawa pertikaian melalui mekanisme"
            " penyelesaian pertikaian dan seterusnya ke Tribunal Pekerja Gig."
        ),
    ),
    ClauseRule(
        "ACT872-PERKESO",
        "ACT_872",
        "No PERKESO Deduction For Gig Workers",
        _HIGH,
        _says("gig_perkeso_omitted"),
        rests_on=("ACT-872-SEC-83-V1",),
        why=(
            "Leaves social security contributions out or to the worker alone. A platform"
            " provider must deduct 1.25% from the gig worker's earnings and pay it to PERKESO"
            " (Gig Workers Act 2025 s. 83(c) and (d))."
        ),
        wording=(
            "The Platform shall deduct the PERKESO contribution of 1.25% from the gig worker's"
            " earnings and pay it to PERKESO on the gig worker's behalf."
            " | BM: Platform hendaklah memotong caruman PERKESO sebanyak 1.25% daripada"
            " pendapatan pekerja gig dan membayarnya kepada PERKESO bagi pihak pekerja gig."
        ),
        modality="OBLIGATION",
    ),
    ClauseRule(
        "ACT872-EXCLUSIVITY",
        "ACT_872",
        "Gig Worker Barred From Working For Others",
        _HIGH,
        _says("gig_exclusivity"),
        rests_on=("ACT-872-SEC-9-V1",),
        why=(
            "Stops the gig worker from working for others. A contracting entity may not bar a"
            " gig worker from making agreements with others (Gig Workers Act 2025 s. 9(a))."
        ),
        wording=(
            "The gig worker is free to provide services to others, including other platforms."
            " | BM: Pekerja gig bebas memberi perkhidmatan kepada pihak lain, termasuk platform"
            " lain."
        ),
    ),
    ClauseRule(
        "ACT872-DEDUCTION",
        "ACT_872",
        "Penalty Deducted From A Gig Worker's Earnings",
        _MEDIUM,
        _says("gig_penalty_deduction"),
        rests_on=("ACT-872-SEC-12-V1",),
        why=(
            "Lets the platform keep back earnings as a penalty. Deductions are allowed only to"
            " correct an overpayment, where a law authorises them or where the Director General"
            " approves them (Gig Workers Act 2025 s. 12)."
        ),
        wording=(
            "The Platform shall deduct nothing from the gig worker's earnings except to correct"
            " an overpayment, as authorised by law or as approved by the Director General."
            " | BM: Platform tidak boleh membuat apa-apa potongan daripada pendapatan pekerja"
            " gig kecuali untuk membetulkan bayaran lebih, sebagaimana yang dibenarkan oleh"
            " undang-undang atau diluluskan oleh Ketua Pengarah."
        ),
    ),
    # --- Consumer credit ----------------------------------------------------------------------
    ClauseRule(
        "ACT873-BNPL-RULE-78",
        "ACT_873",
        "Rule Of 78 In Buy Now Pay Later",
        _HIGH,
        lambda f: (
            f.says("credit_rule_of_78", "credit_flat_rate") and f.says("credit_bnpl")
        ),
        rests_on=("SKP-CS-18-8-V1",),
        why=(
            "Charges interest at a flat rate or by the Rule of 78. A buy now pay later provider"
            " may not do that (SKP Conduct Standards paras 18.8 and 18.9)."
        ),
        wording=(
            "Interest or profit shall be charged only on the reducing balance."
            " | BM: Faedah atau keuntungan hendaklah dikenakan hanya atas baki berkurangan."
        ),
    ),
    ClauseRule(
        "ACT212-RULE-78",
        "ACT_873",
        "Rule Of 78 Or Flat Rate In Hire Purchase",
        _MEDIUM,
        lambda f: (
            f.says("credit_rule_of_78", "credit_flat_rate")
            and f.says("credit_hire_purchase")
        ),
        rests_on=("ACT-212-SEC-14-4-V1",),
        worse_from=(date(2027, 4, 1), _HIGH),
        why=(
            "Charges hire purchase by the Rule of 78 or at a flat rate. For agreements made since"
            " 1 June 2026 the charges are an effective interest rate, and a hirer who settles"
            " early pays only the charges accrued so far (Hire-Purchase Act 1967 ss 4C and"
            " 14(4)). The authorities announced a grace period until 31 March 2027, but have"
            " not gazetted it."
        ),
        wording=(
            "Term charges shall be calculated at an effective interest rate on the reducing"
            " balance. On early settlement the Hirer pays the outstanding amount financed and"
            " the charges accrued up to that day."
            " | BM: Caj terma hendaklah dikira pada kadar faedah efektif atas baki berkurangan."
            " Bagi penyelesaian awal, Penyewa membayar amaun pembiayaan yang belum dijelaskan"
            " dan caj yang terakru sehingga hari itu."
        ),
    ),
    ClauseRule(
        "BNM-PF-RULE-78",
        "ACT_873",
        "Rule Of 78 In Personal Financing",
        _HIGH,
        lambda f: (
            f.says("credit_rule_of_78", "credit_flat_rate")
            and f.says("credit_bank_financing")
        ),
        rests_on=("BNM-PF-10-11-V1",),
        why=(
            "Charges interest on personal financing at a flat rate or by the Rule of 78. Bank"
            " Negara Malaysia prohibits this for the institutions it supervises (Personal"
            " Financing para. 10.11)."
        ),
        wording=(
            "Interest or profit shall be charged only on the reducing balance."
            " | BM: Faedah atau keuntungan hendaklah dikenakan hanya atas baki berkurangan."
        ),
    ),
    ClauseRule(
        "ACT873-RULE-78",
        "ACT_873",
        "Rule Of 78",
        _MEDIUM,
        lambda f: (
            f.says("credit_rule_of_78")
            and not f.says(
                "credit_bnpl", "credit_hire_purchase", "credit_bank_financing"
            )
        ),
        rests_on=("SKP-CS-18-8-V1", "ACT-212-SEC-14-4-V1"),
        why=(
            "Uses the Rule of 78. Whether that is allowed depends on the kind of credit. It is"
            " no longer allowed for buy now pay later (since 5 June 2026) and hire purchase"
            " (since 1 June 2026), and from 1 January 2027 not for personal financing by banks."
        ),
        wording=(
            "Interest or profit shall be charged only on the reducing balance."
            " | BM: Faedah atau keuntungan hendaklah dikenakan hanya atas baki berkurangan."
        ),
    ),
    ClauseRule(
        "ACT873-LICENCE",
        "ACT_873",
        "Credit Business Without A Licence",
        _HIGH,
        _says("credit_unlicensed"),
        rests_on=("ACT-873-SEC-40-V1",),
        see_also=("ACT-873-SEC-77-V1",),
        why=(
            "Has credit provided without a licence. Buy now pay later, leasing and factoring"
            " need a licence from the Consumer Credit Commission, SKP (Consumer Credit Act 2025"
            " s. 40(1)), and a credit agreement of an unlicensed provider cannot be enforced"
            " against a consumer (s. 77). Banks and other institutions in Schedule 5 are"
            " exempt."
        ),
        wording=(
            "The Credit Provider warrants that it holds, and will keep throughout this"
            " Agreement, the licence from the Consumer Credit Commission (SKP) that its"
            " business requires."
            " | BM: Pemberi Kredit menjamin bahawa ia memegang, dan akan mengekalkan sepanjang"
            " tempoh Perjanjian ini, lesen daripada Suruhanjaya Kredit Pengguna (SKP) yang"
            " diperlukan bagi perniagaannya."
        ),
        modality="OBLIGATION",
    ),
    # --- Government contracts and data ------------------------------------------------------------
    ClauseRule(
        "ACT882-TRANSFER",
        "ACT_882",
        "Government Contract Transferred Without Approval",
        _HIGH,
        _says("contract_transfer_without_approval"),
        rests_on=("ACT-882-SEC-35-V1",),
        why=(
            "Lets a government contract be transferred, assigned or novated without approval."
            " The controlling officer has to approve it first (Government Procurement Act 2026"
            " s. 35). The penalty is a fine of at least three times the contract value or"
            " RM1,000,000, whichever is higher, up to five years in prison, or both."
        ),
        wording=(
            "The Contractor shall not transfer, assign or novate this contract or any interest"
            " in it without the prior written approval of the controlling officer."
            " | BM: Kontraktor tidak boleh memindahkan, menyerah hak atau menovasi kontrak ini"
            " atau apa-apa kepentingan di dalamnya tanpa kelulusan bertulis terlebih dahulu"
            " daripada pegawai pengawal."
        ),
    ),
    ClauseRule(
        "ACT864-CONTRACTOR",
        "ACT_864",
        "Contractor Disclaims Duties For Shared Government Data",
        _HIGH,
        _says("public_sector_data_duty_disclaimed"),
        rests_on=("ACT-864-SEC-17-V1",),
        why=(
            "Lets the contractor disclaim duties for data shared between public sector"
            " agencies. A third party that migrates, integrates or analyses such data must"
            " handle it in line with the Data Sharing Act 2025 and its security requirements"
            " (s. 17(2)). Breach is an offence: a fine of up to RM1,000,000, up to five years"
            " in prison, or both (s. 17(3))."
        ),
        wording=(
            "The Contractor shall handle all data shared under the Data Sharing Act 2025 in"
            " compliance with that Act and the security requirements for the data."
            " | BM: Kontraktor hendaklah mengendalikan semua data yang dikongsi di bawah Akta"
            " Perkongsian Data 2025 dengan mematuhi Akta itu dan keperluan keselamatan bagi"
            " data tersebut."
        ),
        modality="OBLIGATION",
    ),
    # --- Cross-Border Insolvency Act 2026 -----------------------------------------------------------
    ClauseRule(
        "ACT877-EXCLUDED",
        "ACT_877",
        "Foreign Insolvency Stay On A Bank Or An Individual",
        _MEDIUM,
        _says("insolvency_excluded_person"),
        rests_on=("ACT-877-SEC-3-V1",),
        why=(
            "Has a foreign insolvency stay or its recognition bind a bank, insurer or"
            " individual. The Cross-Border Insolvency Act 2026 does not apply to the insolvency"
            " of an individual or of the institutions listed in its Schedule (s. 3(2)), so the"
            " clause promises something the law does not provide."
        ),
        wording=(
            "A stay or other relief under the Cross-Border Insolvency Act 2026 shall not apply"
            " to an individual or to an institution listed in the Schedule to that Act."
            " | BM: Penggantungan atau relief lain di bawah Akta Insolvensi Rentas Sempadan"
            " 2026 tidak terpakai bagi individu atau institusi yang disenaraikan dalam Jadual"
            " kepada Akta itu."
        ),
    ),
    ClauseRule(
        "ACT877-CREDITORS",
        "ACT_877",
        "Protection Of Creditors In Malaysia Waived",
        _MEDIUM,
        _says("insolvency_creditor_protection_waived"),
        rests_on=("ACT-877-SEC-21-V1",),
        see_also=("PUA-299-2026-PARA-2-V1", "ACT-877-SEC-22-V1"),
        why=(
            "Lets assets leave Malaysia without protecting the creditors here. That needs leave"
            " of the High Court, which must be satisfied that their interests are adequately"
            " protected, and creditors in Malaysia owed up to RM200,000 are paid first"
            " (Cross-Border Insolvency Act 2026 s. 21(2) and (3); P.U. (A) 299/2026). A"
            " contract cannot waive this."
        ),
        wording=(
            "Assets in Malaysia may be handed to a foreign representative only with leave of"
            " the High Court under section 21 of the Cross-Border Insolvency Act 2026 and after"
            " the creditors in Malaysia protected by that section have been paid."
            " | BM: Aset di Malaysia boleh diserahkan kepada wakil asing hanya dengan"
            " kebenaran Mahkamah Tinggi di bawah seksyen 21 Akta Insolvensi Rentas Sempadan"
            " 2026 dan selepas pemiutang di Malaysia yang dilindungi oleh seksyen itu dibayar."
        ),
    ),
    # --- Competition Act 2010 --------------------------------------------------------------------------
    ClauseRule(
        "ACT712-RESALE-PRICE",
        "ACT_712",
        "Fixed Or Minimum Resale Price",
        _HIGH,
        _says("competition_rpm_clause"),
        rests_on=("ACT-712-SEC-4-1-V2",),
        see_also=("MYCC-GUIDELINE-CH1-2012", "ACT-712-SEC-40-V2"),
        why=(
            "Fixes the price, or the lowest price, at which the buyer may resell. MyCC treats"
            " minimum resale prices as anti-competitive (Competition Act 2010 s. 4(1);"
            " Guidelines on Chapter 1 paras 3.14 and 3.15). The penalty is up to 10% of"
            " worldwide turnover (s. 40), unless the parties can show the benefits that s. 5"
            " asks for."
        ),
        wording=(
            "The Reseller is free to set its own resale prices. Any price list from the"
            " Supplier is a recommendation only."
            " | BM: Penjual Semula bebas menetapkan harga jualan semulanya sendiri. Apa-apa"
            " senarai harga daripada Pembekal hanyalah cadangan."
        ),
    ),
    ClauseRule(
        "ACT712-MARKET-SHARING",
        "ACT_712",
        "Customers Or Markets Divided Between Businesses",
        _CRITICAL,
        _says("competition_market_sharing_clause"),
        rests_on=("ACT-712-SEC-4-2-V2",),
        see_also=("ACT-712-SEC-40-V2",),
        why=(
            "Divides customers, markets or territories between businesses. Sharing markets is"
            " deemed to be anti-competitive (Competition Act 2010 s. 4(2)), with a penalty of up"
            " to 10% of worldwide turnover (s. 40)."
        ),
        wording=(
            "Each party shall decide independently where, to whom and on what terms it sells."
            " | BM: Setiap pihak hendaklah membuat keputusan sendiri tentang tempat, pelanggan"
            " dan terma jualannya."
        ),
    ),
    ClauseRule(
        "ACT712-BID-RIGGING",
        "ACT_712",
        "Bids Coordinated Between Bidders",
        _CRITICAL,
        _says("competition_bid_rigging_clause"),
        rests_on=("ACT-712-SEC-4-2-V2",),
        see_also=("ACT-712-SEC-40-V2",),
        why=(
            "Has bidders coordinate their bids. Bid rigging is deemed to be anti-competitive"
            " (Competition Act 2010 s. 4(2)), with a penalty of up to 10% of worldwide turnover"
            " (s. 40)."
        ),
        wording=(
            "Each party shall prepare its bids independently and shall not discuss or exchange"
            " bid prices or terms with any other bidder."
            " | BM: Setiap pihak hendaklah menyediakan tawaran bidanya secara bebas dan tidak"
            " boleh berbincang atau bertukar harga atau terma bida dengan mana-mana pembida"
            " lain."
        ),
    ),
    ClauseRule(
        "ACT712-NO-POACH",
        "ACT_712",
        "Competitors Agree Not To Hire Each Other's Staff",
        _MEDIUM,
        _says("competition_no_poach_clause"),
        rests_on=("ACT-712-SEC-4-1-V2",),
        why=(
            "Has competitors agree not to hire or approach each other's staff. That can restrict"
            " competition between them (Competition Act 2010 s. 4(1)). Have a lawyer check"
            " whether it goes further than the cooperation needs."
        ),
        wording=(
            "During this Agreement and for six months after it ends, neither party shall"
            " actively solicit the employees of the other who worked on this Agreement. Hiring"
            " in response to a public advertisement is allowed."
            " | BM: Semasa Perjanjian ini dan selama enam bulan selepas ia tamat, tiada pihak"
            " boleh secara aktif memujuk pekerja pihak yang satu lagi yang bekerja di bawah"
            " Perjanjian ini. Pengambilan pekerja melalui iklan awam dibenarkan."
        ),
    ),
    ClauseRule(
        "ACT712-TYING",
        "ACT_712",
        "Unrelated Products Tied To The Contract",
        _MEDIUM,
        _says("competition_unlawful_tying_exclusivity"),
        rests_on=("ACT-712-SEC-10-2-V1",),
        see_also=("ACT-712-SEC-10-1-V1", "MYCC-GUIDELINE-CH2-2012"),
        why=(
            "Makes the customer buy something that has nothing to do with the contract. This is"
            " an abuse only if the supplier has a dominant position and no reasonable commercial"
            " justification (Competition Act 2010 s. 10(2)(e) and (3)). A market share above 60%"
            " points to dominance."
        ),
        wording=(
            "The Customer is free to buy other products and services from anyone, and its"
            " purchase under this Agreement does not depend on them."
            " | BM: Pelanggan bebas membeli produk dan perkhidmatan lain daripada sesiapa sahaja,"
            " dan pembeliannya di bawah Perjanjian ini tidak bergantung padanya."
        ),
    ),
    ClauseRule(
        "ACT712-MYCC-SILENCE",
        "ACT_712",
        "Complaints To MyCC Restricted",
        _MEDIUM,
        _says("competition_mycc_gag_or_whistleblower_ban"),
        rests_on=("ACT-712-SEC-34-V2",),
        see_also=("ACT-712-SEC-11A-V1",),
        why=(
            "Restricts complaints to the Malaysia Competition Commission (MyCC) or help with its"
            " work. Coercing someone not to complain or co-operate, or punishing them for it, is"
            " an offence (Competition Act 2010 s. 34)."
        ),
        wording=(
            "Nothing in this Agreement prevents a party or its staff from complaining to the"
            " Malaysia Competition Commission or giving it information."
            " | BM: Tiada apa-apa dalam Perjanjian ini menghalang mana-mana pihak atau"
            " kakitangannya daripada membuat aduan atau memberi maklumat kepada Suruhanjaya"
            " Persaingan Malaysia."
        ),
    ),
    # --- Financial Services Act 2013 ----------------------------------------------------------------------
    ClauseRule(
        "ACT758-SECRECY",
        "ACT_758",
        "Banking Secrecy Breach",
        _CRITICAL,
        _says("fsa_unauthorized_customer_disclosure"),
        rests_on=("ACT-758-SEC-133-1-V1",),
        see_also=("ACT-758-SEC-133-4-V1", "ACT-758-SCH-11-V1", "ACT-758-SEC-134-4-V1"),
        why=(
            "Lets information about a bank's customers be passed on outside section 133(2) and"
            " Schedule 11 of Act 758 and without Bank Negara Malaysia's written approval,"
            " contrary to section 133(1). The offence carries up to five years' imprisonment, a"
            " fine of up to RM10,000,000 or both (section 133(4)), and a vendor that receives"
            " such information may not pass it on (section 134(4))."
        ),
        wording=(
            "Vendor shall keep all information about the Financial Institution's customers"
            " secret, use it only to perform the outsourced functions permitted by Schedule 11"
            " (item 16) of the Financial Services Act 2013 under a binding non-disclosure"
            " agreement, and not disclose it to anyone to whom the Financial Institution itself"
            " may not disclose it."
            " | BM: Vendor hendaklah merahsiakan semua maklumat pelanggan Institusi Kewangan,"
            " menggunakannya hanya untuk melaksanakan fungsi sumber luar yang dibenarkan oleh"
            " Jadual 11 (butiran 16) Akta Perkhidmatan Kewangan 2013 di bawah perjanjian"
            " kerahsiaan yang mengikat, dan tidak mendedahkannya kepada sesiapa yang tidak boleh"
            " menerima pendedahan daripada Institusi Kewangan sendiri."
        ),
    ),
    # --- Consumer Protection Act 1999, Part IIIA --------------------------------------------------------------
    ClauseRule(
        "ACT599-VARIATION",
        "ACT_599",
        "Terms Changed Without Notice Or A Way Out",
        _HIGH,
        _says("terms_varied_without_exit"),
        rests_on=("ACT-599-SEC-24D-V1",),
        see_also=("ACT-599-SEC-24G-V1", "ACT-599-SEC-24I-V1"),
        depends_on=_CONSUMER,
        why=(
            "Lets the supplier change the price or terms on its own, without notice and a right"
            " to leave. That is one of the things that make a consumer term unfair (Consumer"
            f" Protection Act 1999 s. 24D(2)(h)). {_IN_CONSUMER_CASES}"
        ),
        wording=(
            "The Supplier may change the price or terms only on 30 days' written notice, and the"
            " customer may end the contract before the change without penalty."
            " | BM: Pembekal boleh mengubah harga atau terma hanya dengan notis bertulis 30 hari,"
            " dan pelanggan boleh menamatkan kontrak sebelum perubahan itu tanpa penalti."
        ),
    ),
    ClauseRule(
        "ACT599-NEGLIGENCE",
        "ACT_599",
        "Liability For Negligence Excluded",
        _HIGH,
        _says("cpa_blanket_negligence_exclusion"),
        rests_on=("ACT-599-SEC-24D-V1",),
        see_also=("ACT-599-SEC-24G-V1", "ACT-599-SEC-24I-V1"),
        depends_on=_CONSUMER,
        why=(
            "Excludes liability for negligence or the guarantees the law implies. In a consumer"
            " contract such a term is substantively unfair unless the supplier proves an"
            f" adequate justification (Consumer Protection Act 1999 ss 24D and 24E). {_IN_CONSUMER_CASES}"
        ),
        wording=(
            "Nothing in this contract excludes or limits liability for negligence or the"
            " guarantees implied by the Consumer Protection Act 1999."
            " | BM: Tiada apa-apa dalam kontrak ini mengecualikan atau mengehadkan liabiliti bagi"
            " kecuaian atau jaminan yang tersirat di bawah Akta Perlindungan Pengguna 1999."
        ),
    ),
    ClauseRule(
        "ACT599-FORFEITURE",
        "ACT_599",
        "Whole Deposit Or Prepayment Forfeited",
        _HIGH,
        _says("cpa_disproportionate_forfeiture"),
        rests_on=("ACT-599-SEC-24D-V1",),
        see_also=("ACT-599-SEC-24G-V1", "ACT-599-SEC-24I-V1"),
        depends_on=_CONSUMER,
        why=(
            "Makes the customer lose the whole deposit or prepayment. A penalty out of proportion"
            " to the breach is one of the things that make a consumer term unfair (Consumer"
            f" Protection Act 1999 s. 24D(2)(h)). {_IN_CONSUMER_CASES}"
        ),
        wording=(
            "If the customer cancels, the Supplier may keep only its reasonable cost of the"
            " cancellation and shall refund the rest. If the Supplier is in breach, it shall"
            " refund the full amount for what was not supplied."
            " | BM: Jika pelanggan membatalkan kontrak, Pembekal hanya boleh menyimpan kos"
            " munasabah pembatalan itu dan hendaklah memulangkan bakinya. Jika Pembekal"
            " melanggar kontrak, ia hendaklah memulangkan jumlah penuh bagi apa yang tidak"
            " dibekalkan."
        ),
    ),
    # --- MACC Act 2009 ------------------------------------------------------------------------------------------
    ClauseRule(
        "ACT694-WAIVER",
        "ACT_694",
        "Corporate Liability For Corruption Waived",
        _HIGH,
        _says("macc_s17a_exclusion_or_waiver"),
        rests_on=("ACT-694-SEC-17A-1-V1",),
        see_also=("ACT-694-SEC-17A-2-V1", "ACT-694-SEC-17A-4-V1"),
        why=(
            "Waives or excludes liability or duties for corruption. A company commits an offence"
            " when a person associated with it bribes someone for its business (MACC Act 2009"
            " s. 17A(1)). A contract cannot change that, and only adequate procedures are a"
            " defence (s. 17A(4)). The fine is at least RM1,000,000 or ten times the bribe,"
            " whichever is higher, up to 20 years in prison, or both (s. 17A(2))."
        ),
        wording=(
            "Each party shall comply with the MACC Act 2009, shall ensure that the persons"
            " associated with it do so, and shall keep adequate procedures to prevent"
            " corruption."
            " | BM: Setiap pihak hendaklah mematuhi Akta SPRM 2009, memastikan orang yang"
            " bersekutu dengannya berbuat demikian, dan mengekalkan tatacara yang mencukupi untuk"
            " mencegah rasuah."
        ),
    ),
    # --- Companies Act 2016, Division 8A ----------------------------------------------------------------------------
    ClauseRule(
        "ACT777-OWNERS-HIDDEN",
        "ACT_777_BO",
        "Beneficial Owner Not Disclosed",
        _HIGH,
        _says("bo_nominee_shield", "bo_disclosure_excluded"),
        rests_on=("ACT-777-SEC-60C-V1",),
        see_also=(
            "ACT-777-SEC-60D-V1",
            "ACT-777-SEC-60A-V1",
            "SSM-BO-GUIDELINES-2025-V1",
        ),
        why=(
            "Hides the natural person who ultimately owns or controls a company, or refuses to"
            " name them. A company must ask its members and possible beneficial owners for this"
            " information, and beneficial owners must come forward themselves (Companies Act 2016"
            " ss 60C and 60D). A clause cannot release anyone from that."
        ),
        wording=(
            "Each party shall tell the other in writing which natural persons are its beneficial"
            " owners within the meaning of section 60A of the Companies Act 2016, and shall"
            " report changes without delay."
            " | BM: Setiap pihak hendaklah memberitahu pihak yang satu lagi secara bertulis"
            " tentang orang sebenar yang merupakan pemunya benefisialnya mengikut maksud seksyen"
            " 60A Akta Syarikat 2016, dan melaporkan perubahan dengan segera."
        ),
        modality="OBLIGATION",
    ),
    ClauseRule(
        "ACT777-LODGEMENT",
        "ACT_777_BO",
        "Beneficial Ownership Change Lodged After 14 Days",
        _HIGH,
        lambda f: (
            f.over("ebos_lodgement_max_days", 14) or f.says("ebos_lodgement_put_off")
        ),
        rests_on=("ACT-777-SEC-60B-1-V1",),
        see_also=("SSM-PD-9-2024-V1",),
        why=(
            "Allows more than 14 days to record or lodge a change of beneficial"
            " owner. A company must lodge it with the Registrar within 14 days after recording it"
            " in its register (Companies Act 2016 s. 60B(4)), through e-BOS (SSM Practice"
            " Directive 9/2024)."
        ),
        wording=(
            "The Company shall record every change of its beneficial owners in its register and"
            " lodge it with the Registrar through e-BOS within 14 days after recording it."
            " | BM: Syarikat hendaklah merekodkan setiap perubahan pemunya benefisialnya dalam"
            " daftarnya dan menyerah simpan perubahan itu kepada Pendaftar melalui e-BOS dalam"
            " tempoh 14 hari selepas direkodkan."
        ),
        modality="OBLIGATION",
        limit=(
            "ebos_lodgement_max_days",
            14,
            "days",
            "to lodge a change of beneficial owner",
        ),
    ),
    ClauseRule(
        "ACT777-RETENTION",
        "ACT_777_BO",
        "Beneficial Ownership Records Kept Under Seven Years",
        _HIGH,
        lambda f: f.under("bo_retention_min_years", 7),
        rests_on=("ACT-777-SEC-60B-5-V1",),
        why=(
            "Keeps beneficial ownership records for {bo_retention_min_years:g} years. The company"
            " must keep them for seven years after the person stops being a beneficial owner"
            " (Companies Act 2016 s. 60B(5)). The fine is up to RM20,000 and up to RM500 for each"
            " further day (s. 60B(6))."
        ),
        wording=(
            "The Company shall keep the information of a former beneficial owner for seven years"
            " from the date the person ceased to be one."
            " | BM: Syarikat hendaklah menyimpan maklumat bekas pemunya benefisial selama tujuh"
            " tahun dari tarikh orang itu berhenti menjadi pemunya benefisial."
        ),
        modality="OBLIGATION",
        limit=(
            "bo_retention_min_years",
            7,
            "years",
            "for beneficial ownership records",
        ),
    ),
    ClauseRule(
        "ACT777-EXEMPTION",
        "ACT_777_BO",
        "Exemption From Beneficial Ownership Rules Claimed",
        _HIGH,
        _says("bo_unilateral_exemption_claim"),
        rests_on=("ACT-777-SEC-60E-V1",),
        see_also=("SSM-PD-9-2024-V1",),
        why=(
            "Claims an exemption from the beneficial ownership rules. Only the Minister can grant"
            " one, by order in the Gazette (Companies Act 2016 s. 60E), and according to SSM no"
            " class of companies is exempt at present."
        ),
        wording=(
            "The Company shall comply with Division 8A of the Companies Act 2016 unless an order"
            " under section 60E exempts it."
            " | BM: Syarikat hendaklah mematuhi Bahagian 8A Akta Syarikat 2016 melainkan jika"
            " dikecualikan oleh suatu perintah di bawah seksyen 60E."
        ),
        modality="OBLIGATION",
    ),
    # --- Cyber Security Act 2024 -----------------------------------------------------------------------------------------
    ClauseRule(
        "ACT854-LICENCE",
        "ACT_854",
        "Security Service Without A NACSA Licence",
        _HIGH,
        _says("cyber_service_unlicensed"),
        rests_on=("CSA-2024-SEC-27-V1",),
        see_also=("PUA-221-2024-REG-2",),
        why=(
            "Has managed security monitoring or penetration testing provided without a licence."
            " Both need one (Cyber Security Act 2024 s. 27; P.U. (A) 221/2024), except for a"
            " related company or for computers outside Malaysia."
        ),
        wording=(
            "Vendor warrants that it holds the cyber security service provider licence required"
            " by section 27 of the Cyber Security Act 2024 and will keep it throughout this"
            " Agreement."
            " | BM: Vendor menjamin bahawa ia memegang lesen penyedia perkhidmatan keselamatan"
            " siber yang dikehendaki oleh seksyen 27 Akta Keselamatan Siber 2024 dan akan"
            " mengekalkannya sepanjang tempoh Perjanjian ini."
        ),
        modality="OBLIGATION",
    ),
    ClauseRule(
        "ACT854-RECORDS",
        "ACT_854",
        "Security Service Records Kept Under Six Years",
        _HIGH,
        lambda f: f.under("security_service_record_years", 6),
        rests_on=("CSA-2024-SEC-32-V1",),
        why=(
            "Keeps the records of security services for {security_service_record_years:g} years."
            " A licensed provider must keep them for at least six years from the date of the"
            " service (Cyber Security Act 2024 s. 32(2)(b))."
        ),
        wording=(
            "The Service Provider shall keep a record of each cyber security service (customer,"
            " person who did the work, date and time, type of service) for at least six years"
            " from the date of the service."
            " | BM: Pemberi Perkhidmatan hendaklah menyimpan rekod setiap perkhidmatan"
            " keselamatan siber (pelanggan, orang yang menjalankan kerja, tarikh dan masa, jenis"
            " perkhidmatan) selama sekurang-kurangnya enam tahun dari tarikh perkhidmatan itu."
        ),
        modality="OBLIGATION",
    ),
    # --- Computer Crimes Act 1997, and the Act that will replace it ------------------------
    ClauseRule(
        "ACT563-ACCESS",
        "ACT_563",
        "Access To Computers Without Authority",
        _CRITICAL,
        _says("access_without_authority"),
        rests_on=("ACT-563-SEC-3-V1",),
        why=(
            "Lets a party get into a computer, or around its access controls, without the"
            " authority of whoever runs it. That is an offence (Computer Crimes Act 1997 ss 3"
            " to 5)."
        ),
        wording=_ACCESS_WORDING,
        depends_on=("access_against_owner", _NOT_ALLOWED_BY_OWNER),
    ),
    ClauseRule(
        "ACT563-PASSWORDS",
        "ACT_563",
        "Passwords Passed On Without Authority",
        _HIGH,
        _says("password_passed_on"),
        rests_on=("ACT-563-SEC-6-V1",),
        why=(
            "Lets people pass on or share a login. Giving a password or other means of access to"
            " someone who is not authorised to have it is an offence (Computer Crimes Act 1997"
            " s. 6(1)). A digital identity or signing key stands for one person only."
        ),
        wording=_PASSWORD_WORDING,
        depends_on=("personal_login_present", _NOT_ALLOWED_BY_OWNER),
    ),
    ClauseRule(
        "ACT889-ACCESS",
        "ACT_889",
        "Access To Computers Without Authority",
        _CRITICAL,
        _says("access_without_authority"),
        rests_on=("ACT-889-SEC-10-V1",),
        why=(
            "Lets a party get into a computer, around its access controls or at data on its way"
            " without the authority of whoever runs it. That is an offence (Cybercrimes Act 2026"
            " ss 10 to 12)."
        ),
        wording=_ACCESS_WORDING,
        depends_on=("access_against_owner", _NOT_ALLOWED_BY_OWNER),
    ),
    ClauseRule(
        "ACT889-PASSWORDS",
        "ACT_889",
        "Passwords Passed On Without Authority",
        _HIGH,
        _says("password_passed_on"),
        rests_on=("ACT-889-SEC-21-V1",),
        why=(
            "Lets people pass on or share a login. Giving a password or other means of access to"
            " someone who is not authorised to have it is an offence (Cybercrimes Act 2026"
            " s. 21). A digital identity or signing key stands for one person only."
        ),
        wording=_PASSWORD_WORDING,
        depends_on=("personal_login_present", _NOT_ALLOWED_BY_OWNER),
    ),
    ClauseRule(
        "ACT889-PRESERVATION",
        "ACT_889",
        "Evidence Destroyed Or Kept From Investigators",
        _HIGH,
        _says("evidence_destroyed"),
        rests_on=("ACT-889-SEC-38-V1",),
        why=(
            "Has evidence of an incident destroyed, or does not keep it for the authorities. An"
            " officer who investigates a cybercrime may order computer data to be preserved by"
            " written notice. Breaking that order costs up to RM1,000,000 (Cybercrimes Act 2026"
            " s. 38)."
        ),
        wording=(
            "Each party shall keep the logs and other evidence of a security incident until the"
            " investigation has ended, and shall preserve any computer data that an authorised"
            " officer names in a written notice."
            " | BM: Setiap pihak hendaklah menyimpan log dan bukti lain mengenai sesuatu insiden"
            " keselamatan sehingga siasatannya selesai, dan hendaklah memelihara apa-apa data"
            " komputer yang dinyatakan oleh pegawai diberi kuasa dalam notis bertulis."
        ),
        modality="OBLIGATION",
    ),
    # --- Online Safety Act 2025 --------------------------------------------------------------
    ClauseRule(
        "ACT866-AGE",
        "ACT_866",
        "Social Media Open To Children Under 16",
        _HIGH,
        lambda f: f.under("social_media_min_age", 16) or f.says("age_not_checked"),
        rests_on=("ACT-866-CPC-2026-V1",),
        see_also=("ACT-866-SEC-39-2-V1",),
        why=(
            "Lets children under 16 register, or does not check ages. A licensed social media"
            " service that children are likely to use may register only users whose age of 16 or"
            " above has been verified against official records (Child Protection Code paras 3.1"
            " and 3.2)."
        ),
        wording=(
            "The Platform shall register only users whose age of 16 or above has been verified"
            " against government records or equivalent foreign records."
            " | BM: Platform hendaklah mendaftarkan hanya pengguna yang umurnya 16 tahun ke atas"
            " telah disahkan dengan rekod Kerajaan atau rekod asing yang setara."
        ),
        modality="OBLIGATION",
        depends_on=(
            "licensed_online_service",
            "This applies only to a licensed service that children are likely to use.",
        ),
    ),
    ClauseRule(
        "ACT866-HARMFUL",
        "ACT_866",
        "Reports Of Harmful Content Ignored",
        _HIGH,
        _says("harmful_content_ignored"),
        rests_on=("ACT-866-SEC-13-V1",),
        see_also=("ACT-866-SEC-22-V1", "PUA-465-2025-SCH-V1"),
        why=(
            "Does not act on reports of harmful content, or removes it only when a court orders"
            " so. A licensed provider must let users report harmful content, assess each report"
            " in time and block priority harmful content (Online Safety Act 2025 ss 16, 19, 21"
            " and 22; P.U. (A) 465/2025)."
        ),
        wording=(
            "The Platform shall let users report harmful content, acknowledge each report within"
            " 1 hour, assess it within the next 12 hours and block priority harmful content at"
            " once."
            " | BM: Platform hendaklah membolehkan pengguna melaporkan kandungan memudaratkan,"
            " mengaku terima setiap laporan dalam masa 1 jam, menilainya dalam masa 12 jam"
            " berikutnya dan menyekat kandungan memudaratkan keutamaan dengan serta-merta."
        ),
        modality="OBLIGATION",
        depends_on=(
            "licensed_online_service",
            "This applies only to a licensed online service provider.",
        ),
    ),
    # --- Working hours ----------------------------------------------------------------------
    ClauseRule(
        "ACT265-WEEKLY-HOURS",
        "ACT_265",
        "More Than 45 Working Hours A Week",
        _HIGH,
        lambda f: f.over("weekly_hours", 45),
        rests_on=("EA-1955-SEC-60A-V1",),
        why=(
            "Sets {weekly_hours:g} hours of work a week. An employer may not require more than 45"
            " hours a week, overtime not counted (Employment Act 1955 s. 60A(1)), unless the"
            " Director General of Labour permits it. In Sabah and Sarawak the limit is the same"
            " since 1 May 2025."
        ),
        wording=_HOURS_WORDING,
        limit=("weekly_hours", 45, "hours", "of work a week"),
    ),
    ClauseRule(
        "SABAH-WEEKLY-HOURS",
        "SABAH_CAP67",
        "More Than 45 Working Hours A Week",
        _HIGH,
        lambda f: f.over("weekly_hours", 45),
        rests_on=("SABAH-CAP67-SEC-104-V2",),
        why=(
            "Sets {weekly_hours:g} hours of work a week. An employer in Sabah may not require more"
            " than 45 hours a week, overtime not counted (Sabah Labour Ordinance s. 104(1))."
        ),
        wording=_HOURS_WORDING,
        limit=("weekly_hours", 45, "hours", "of work a week"),
        from_this_version=True,
    ),
    ClauseRule(
        "SARAWAK-WEEKLY-HOURS",
        "SARAWAK_CAP76",
        "More Than 45 Working Hours A Week",
        _HIGH,
        lambda f: f.over("weekly_hours", 45),
        rests_on=("SARAWAK-CAP76-SEC-105-V2",),
        why=(
            "Sets {weekly_hours:g} hours of work a week. An employer in Sarawak may not require"
            " more than 45 hours a week, overtime not counted (Sarawak Labour Ordinance s. 105(1))."
        ),
        wording=_HOURS_WORDING,
        limit=("weekly_hours", 45, "hours", "of work a week"),
        from_this_version=True,
    ),
    # --- Contracts Act 1950 --------------------------------------------------------------------
    ClauseRule(
        "ACT136-RESTRAINT",
        "ACT_136",
        "Ban On Competing After The Contract Ends",
        _MEDIUM,
        _says("competing_banned_after_end"),
        rests_on=("ACT-136-SEC-28-V1",),
        why=(
            "Bans a party from competing or working for a competitor after the contract ends. Such"
            " a ban is void (Contracts Act 1950 s. 28), and the Act makes no exception for a short"
            " or local one. The exceptions are the sale of the goodwill of a business and"
            " agreements between partners. Confidential information can still be protected."
        ),
        wording=(
            "After this Agreement ends, each party is free to compete. It shall keep the other"
            " party's confidential information secret and shall not use it."
            " | BM: Selepas Perjanjian ini tamat, setiap pihak bebas untuk bersaing. Pihak itu"
            " hendaklah merahsiakan maklumat sulit pihak yang satu lagi dan tidak menggunakannya."
        ),
    ),
    ClauseRule(
        "ACT136-NO-COURT",
        "ACT_136",
        "No Access To The Courts",
        _MEDIUM,
        _says("court_barred"),
        rests_on=("ACT-136-SEC-29-V1",),
        why=(
            "Stops a party from going to court. A term that does so absolutely is void to that"
            " extent (Contracts Act 1950 s. 29). An agreement to settle disputes by arbitration is"
            " allowed."
        ),
        wording=(
            "The parties shall try to settle a dispute by negotiation for 30 days. After that,"
            " either party may go to the courts of Malaysia."
            " | BM: Pihak-pihak hendaklah cuba menyelesaikan pertikaian melalui rundingan selama 30"
            " hari. Selepas itu, mana-mana pihak boleh pergi ke mahkamah di Malaysia."
        ),
    ),
    ClauseRule(
        "ACT136-TIME-TO-SUE",
        "ACT_136",
        "Time To Sue Cut Short",
        _MEDIUM,
        lambda f: f.under("time_to_sue_years", _YEARS_TO_SUE),
        rests_on=("ACT-136-SEC-29-V1",),
        why=(
            "Leaves a party only {time_to_sue} to go to court. A term that limits the time for"
            " doing so is void to that extent (Contracts Act 1950 s. 29)."
        ),
        wording=(
            "A party may bring a claim under this Agreement within the time that the law allows."
            " | BM: Sesuatu pihak boleh membawa tuntutan di bawah Perjanjian ini dalam tempoh yang"
            " dibenarkan oleh undang-undang."
        ),
    ),
    ClauseRule(
        "ACT136-AGREED-DAMAGES",
        "ACT_136",
        "Agreed Damages That Cannot Be Questioned",
        _MEDIUM,
        _says("agreed_damages_beyond_question"),
        rests_on=("ACT-136-SEC-75-V1",),
        why=(
            "Makes a named sum payable even if it is unreasonable, or stops a party from disputing"
            " it. The sum is only a ceiling: a court awards reasonable compensation up to it,"
            " whatever the contract calls it (Contracts Act 1950 s. 75)."
        ),
        wording=(
            "If a party breaks this Agreement, it shall pay reasonable compensation that does not"
            " exceed the agreed sum."
            " | BM: Jika sesuatu pihak memecahkan Perjanjian ini, pihak itu hendaklah membayar"
            " pampasan munasabah yang tidak melebihi jumlah yang dipersetujui."
        ),
    ),
)


class Advice(NamedTuple):
    """Good practice that no law demands. It never counts as a breach."""

    rule_id: str
    law: str
    title: str
    cites: tuple[str, ...]
    why: str
    wording: str


# Which parts of an anti-corruption clause are often left out.
CORRUPTION_COVER: Mapping[str, tuple[str, str, str]] = {
    "macc_associated_persons_warranty": (
        "the people associated with a party, such as its staff and agents",
        (
            "The undertaking covers every person associated with a party, including its directors,"
            " employees and agents."
        ),
        (
            "Aku janji ini meliputi setiap orang yang bersekutu dengan sesuatu pihak, termasuk"
            " pengarah, pekerja dan ejennya."
        ),
    ),
    "macc_trust_audit_covenant": (
        "procedures to prevent corruption",
        "Each party shall keep adequate procedures to prevent corruption.",
        "Setiap pihak hendaklah mengekalkan tatacara yang mencukupi untuk mencegah rasuah.",
    ),
    "macc_subcontractor_flowdown": (
        "sub-contractors",
        "Each party shall bind its sub-contractors to the same terms.",
        "Setiap pihak hendaklah mengikat subkontraktornya dengan terma yang sama.",
    ),
    "macc_corruption_termination_trigger": (
        "a right to end the contract over corruption",
        (
            "A party may end this Agreement at once if the other commits an act of corruption in"
            " connection with it."
        ),
        (
            "Sesuatu pihak boleh menamatkan Perjanjian ini serta-merta jika pihak yang satu lagi"
            " melakukan rasuah berkaitan dengannya."
        ),
    ),
}
CORRUPTION_ADVICE = Advice(
    "ACT694-COVER",
    "ACT_694",
    "Anti-Corruption Clause: Good Practice",
    ("ACT-694-SEC-17A-4-V1", "PMD-TRUST-GUIDELINES-2018"),
    "Good practice, not a legal requirement: {gap} Contract terms can help a company show the"
    " adequate procedures that are its defence under s. 17A(4) of the MACC Act 2009, but no law"
    " prescribes them.",
    "Each party shall comply with the MACC Act 2009, shall ensure that every person associated"
    " with it does so, and shall keep adequate procedures to prevent corruption."
    " | BM: Setiap pihak hendaklah mematuhi Akta SPRM 2009, memastikan setiap orang yang"
    " bersekutu dengannya berbuat demikian, dan mengekalkan tatacara yang mencukupi untuk"
    " mencegah rasuah.",
)
STAMP_ADVICE = Advice(
    "ACT378-PAYER",
    "ACT_378",
    "Stamp Duty Not Mentioned",
    ("ACT-378-SEC-33-V1", "ACT-378-SEC-52-V1"),
    "The agreement does not say who pays the stamp duty. Without a clause the Third Schedule to"
    " the Stamp Act 1949 decides (s. 33). A chargeable agreement has to be stamped before a court"
    " will look at it (s. 52).",
    "The Customer shall pay the stamp duty on this Agreement and have it stamped within 30 days of"
    " signing."
    " | BM: Pelanggan hendaklah membayar duti setem atas Perjanjian ini dan menyetemkannya dalam"
    " tempoh 30 hari selepas ditandatangani.",
)
OWNERSHIP_ADVICE = Advice(
    "ACT777-COVENANT",
    "ACT_777_BO",
    "Beneficial Owners Not Mentioned",
    ("ACT-777-SEC-60C-V1", "ACT-777-SEC-60D-V1"),
    "Good practice, not a legal requirement: a guarantee, shareholders' or joint venture agreement"
    " often has each company name its beneficial owners. The duties themselves come from the"
    " Companies Act 2016 (ss 60B to 60D) and apply without a clause.",
    "Each party shall tell the other in writing who its beneficial owners are within the meaning of"
    " section 60A of the Companies Act 2016, and shall report changes without delay."
    " | BM: Setiap pihak hendaklah memberitahu pihak yang satu lagi secara bertulis tentang pemunya"
    " benefisialnya mengikut maksud seksyen 60A Akta Syarikat 2016, dan melaporkan perubahan dengan"
    " segera.",
)
AI_ADVICE = Advice(
    "MOSTI-AIGE",
    "MOSTI_AIGE",
    "AI Without Human Oversight Or Records",
    ("MOSTI-AIGE-2024-PRINCIPLES-V1",),
    "Good practice, not a legal requirement: the clause does without {gap}. The National"
    " Guidelines on AI Governance & Ethics (MOSTI, 20 September 2024) recommend both. They are"
    " voluntary.",
    "Supplier shall have a person oversee the AI system and review its significant decisions, and"
    " shall keep records that show how those decisions were made."
    " | BM: Pembekal hendaklah memastikan seseorang menyelia sistem AI dan menyemak keputusan"
    " pentingnya, serta menyimpan rekod yang menunjukkan cara keputusan itu dibuat.",
)

__all__ = [
    "AI_ADVICE",
    "CORRUPTION_ADVICE",
    "CORRUPTION_COVER",
    "OWNERSHIP_ADVICE",
    "RULES",
    "STAMP_ADVICE",
    "Advice",
    "ClauseRule",
    "Facts",
]

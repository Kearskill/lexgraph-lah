"""Ready-made clauses in English and Malay, each tied to the law it helps to meet.

The clauses are drafting suggestions. `note` says whether the law itself asks for something or
whether the clause is only good practice.
"""

from __future__ import annotations

from typing import Any, NamedTuple


class LibraryClause(NamedTuple):
    clause_id: str
    regime_ids: tuple[str, ...]
    title: str
    citation: str
    note: str
    clause_en: str
    clause_bm: str


_CLAUSES = (
    LibraryClause(
        "SH-PDPA-S9-S12B",
        ("ACT_709",),
        "Data processor: security and breach notice",
        "Act 709 ss 5(1A), 9, 12A and 12B; Commissioner's Circular No. 2/2025",
        "Security (s. 9) binds the processor directly. Breach notices are the controller's duty; its contracts must make the processor help (Circular para. 7(2)).",
        "The Data Processor shall take practical steps to protect the personal data as section 9 of Act 709 requires, and appoint a data protection officer where section 12A applies to it. It shall notify the Data Controller of a suspected personal data breach within 24 hours of becoming aware of it and supply the information the Data Controller needs to notify the Commissioner within 72 hours, to notify the people affected within 7 days after that, and to keep its breach register.",
        "Pemproses Data hendaklah mengambil langkah praktikal untuk melindungi data peribadi seperti yang dikehendaki oleh seksyen 9 Akta 709, dan melantik pegawai perlindungan data jika seksyen 12A terpakai baginya. Pemproses Data hendaklah memaklumkan Pengawal Data tentang pelanggaran data peribadi yang disyaki dalam tempoh 24 jam selepas menyedarinya dan membekalkan maklumat yang diperlukan supaya Pengawal Data dapat memberitahu Pesuruhjaya dalam tempoh 72 jam, memberitahu subjek data yang terjejas dalam tempoh 7 hari selepas itu, dan menyenggara daftar pelanggaran datanya.",
    ),
    LibraryClause(
        "SH-CSA-ACT854-NCII",
        ("ACT_854",),
        "Critical infrastructure: incident notice to the customer",
        "Act 854 s. 23; P.U. (A) 220/2024 reg. 2",
        "Only for customers designated as national critical information infrastructure entities. The law binds the customer; the contract has to bind the supplier.",
        "The Service Provider shall notify the Customer within 4 hours of becoming aware of a cyber security incident that affects or may affect the Customer's national critical information infrastructure, so that the Customer can give NACSA the required details within 6 hours. Within 10 days it shall supply the information the Customer needs for the supplementary information due within 14 days.",
        "Pembekal Perkhidmatan hendaklah memaklumkan Pelanggan dalam tempoh 4 jam selepas menyedari insiden keselamatan siber yang menjejaskan atau mungkin menjejaskan infrastruktur maklumat kritikal negara Pelanggan, supaya Pelanggan dapat mengemukakan butiran kepada NACSA dalam tempoh 6 jam. Dalam tempoh 10 hari, Pembekal Perkhidmatan hendaklah membekalkan maklumat yang diperlukan Pelanggan bagi maklumat tambahan yang perlu dikemukakan dalam tempoh 14 hari.",
    ),
    LibraryClause(
        "SH-BNM-RMIT-BYOK",
        ("BNM_RMIT",),
        "Financial institution: incident notice, encryption keys, audit and exit",
        "BNM/RH/PD 028-126 para. 10.5 (Business Continuity Management); BNM/RH/PD 028-93 (Outsourcing); RMiT",
        "BNM's policy documents bind the financial institution, which has to pass these terms on to its suppliers.",
        "The Service Provider shall notify the Financial Institution of a cyber incident within 1 hour of becoming aware of it, so that the Financial Institution can notify Bank Negara Malaysia within 2 hours of confirming the incident. It shall leave the encryption keys under the Financial Institution's control (BYOK), give the Financial Institution, its external auditors and Bank Negara Malaysia audit access, and support an orderly exit.",
        "Pembekal Perkhidmatan hendaklah memaklumkan Institusi Kewangan tentang insiden siber dalam tempoh 1 jam selepas menyedarinya, supaya Institusi Kewangan dapat memberitahu Bank Negara Malaysia dalam tempoh 2 jam selepas mengesahkan insiden itu. Pembekal Perkhidmatan hendaklah mengekalkan kunci penyulitan di bawah kawalan Institusi Kewangan (BYOK), memberikan akses audit kepada Institusi Kewangan, juruaudit luarnya dan Bank Negara Malaysia, serta menyokong penamatan perkhidmatan yang teratur.",
    ),
    LibraryClause(
        "SH-FSA-S133-SECRECY",
        ("ACT_758",),
        "Banking secrecy",
        "Act 758 ss 133 and 134; Schedule 11",
        "Section 133 binds everyone with access to customer information, including suppliers. The exceptions are in section 134 and Schedule 11.",
        "The Service Provider shall not disclose any information about the affairs or accounts of the Financial Institution's customers, except as section 134 and Schedule 11 of the Financial Services Act 2013 allow. It shall use that information only to provide the services, and shall have every employee and sub-processor with access to it sign a confidentiality undertaking first.",
        "Pembekal Perkhidmatan tidak boleh mendedahkan apa-apa maklumat berhubung dengan hal ehwal atau akaun pelanggan Institusi Kewangan, kecuali sebagaimana yang dibenarkan oleh seksyen 134 dan Jadual 11 Akta Perkhidmatan Kewangan 2013. Maklumat itu hendaklah digunakan hanya untuk menyediakan perkhidmatan, dan setiap pekerja dan subpemproses yang mempunyai akses kepadanya hendaklah menandatangani aku janji kerahsiaan terlebih dahulu.",
    ),
    LibraryClause(
        "SH-MACC-S17A-TRUST",
        ("ACT_694",),
        "Anti-corruption",
        "Act 694 s. 17A; Guidelines on Adequate Procedures (T.R.U.S.T.)",
        "Good practice: no section requires this clause, but it helps a company show adequate procedures (s. 17A(4)).",
        "Neither party shall give, offer or promise a gratification in connection with this Agreement, and each party shall ensure that its directors, partners, employees and the persons who perform services for it do not do so. Each party shall maintain adequate procedures to prevent corruption and pass this clause on to its sub-contractors for this Agreement. A party may end this Agreement by written notice if the other party breaches this clause.",
        "Mana-mana pihak tidak boleh memberi, menawarkan atau menjanjikan suapan berkaitan dengan Perjanjian ini, dan setiap pihak hendaklah memastikan pengarah, pekongsi, pekerja dan orang yang melaksanakan perkhidmatan baginya tidak berbuat demikian. Setiap pihak hendaklah mengekalkan tatacara mencukupi untuk mencegah rasuah dan memasukkan klausa ini dalam kontrak dengan subkontraktornya bagi Perjanjian ini. Sesuatu pihak boleh menamatkan Perjanjian ini melalui notis bertulis jika pihak yang satu lagi melanggar klausa ini.",
    ),
    LibraryClause(
        "SH-COMP-ACT712",
        ("ACT_712",),
        "Resale prices and fair competition",
        "Act 712 s. 4; MyCC Guidelines on Chapter 1",
        "Fixing resale prices and agreements between competitors on prices, markets, output or bids can infringe section 4.",
        "The Reseller sets its own resale prices; a resale price stated by the Supplier is only a recommendation. Neither party shall agree with a competitor to fix prices, share markets or sources of supply, limit production or rig bids.",
        "Penjual Semula menetapkan sendiri harga jualan semulanya; harga jualan semula yang dinyatakan oleh Pembekal hanyalah cadangan. Mana-mana pihak tidak boleh bersetuju dengan pesaing untuk menetapkan harga, membahagikan pasaran atau sumber bekalan, mengehadkan pengeluaran atau melakukan tipuan bida.",
    ),
    LibraryClause(
        "SH-CPA-PARTIIIA",
        ("ACT_599",),
        "Consumer contracts: changes and liability",
        "Act 599 Part IIIA (ss 24C and 24D)",
        "Consumer contracts only. A court or the Tribunal can strike down unfair terms (s. 24G); fair notice and a way out are factors, not a fixed test.",
        "The Supplier may change its prices or standard terms only by giving the Consumer at least 30 days' written notice, and the Consumer may end the contract free of charge before the change takes effect. Nothing in these terms excludes or limits the Supplier's liability for negligence, for breach of contract, or under the guarantees implied by the Consumer Protection Act 1999.",
        "Pembekal boleh meminda harga atau terma standardnya hanya dengan memberikan notis bertulis sekurang-kurangnya 30 hari kepada Pengguna, dan Pengguna boleh menamatkan kontrak tanpa bayaran sebelum pindaan itu berkuat kuasa. Terma ini tidak mengecualikan atau mengehadkan liabiliti Pembekal bagi kecuaian, pelanggaran kontrak, atau gerenti yang tersirat di bawah Akta Perlindungan Pengguna 1999.",
    ),
    LibraryClause(
        "SH-FISCAL-378-53",
        ("ACT_378", "ACT_53"),
        "Stamp duty and e-invoices",
        "Act 378 ss 35A, 47, 47A and 52; Act 53 s. 82C; e-Invoice Specific Guideline para. 3.7.2",
        "The law sets the deadlines. Who pays the duty is for the parties to agree. Suppliers with a yearly turnover of up to RM5 million may still consolidate until 31 December 2027.",
        "The Vendor shall present this Agreement for stamping within 30 days of signing and pay the stamp duty. The Vendor shall issue a separate validated e-invoice for every transaction above RM10,000 and shall not include it in a consolidated e-invoice, unless the tax authority allows the Vendor to do so.",
        "Vendor hendaklah mengemukakan Perjanjian ini untuk disetem dalam tempoh 30 hari dari tarikh tandatangan dan membayar duti setem. Vendor hendaklah mengeluarkan e-Invois berasingan yang disahkan bagi setiap transaksi melebihi RM10,000 dan tidak memasukkannya dalam e-Invois disatukan, melainkan dibenarkan oleh LHDN.",
    ),
    LibraryClause(
        "SH-ACT777-BO-S60B-S60C",
        ("ACT_777_BO", "ACT_777"),
        "Beneficial owners",
        "Act 777 Division 8A (ss 60A to 60E); SSM Guidelines for the Reporting Framework for Beneficial Ownership",
        "The duties bind every company. No section requires a contract clause; this one makes the other party keep you informed.",
        "The Company has identified its beneficial owners and shall keep its register of beneficial owners up to date. It shall record information it receives about them within 14 days, lodge each change with the Registrar within 14 days of recording it, and inform the other party of the change.",
        "Syarikat telah mengenal pasti pemilik benefisialnya dan hendaklah memastikan daftar pemilik benefisialnya sentiasa dikemas kini. Syarikat hendaklah merekodkan maklumat yang diterima tentang mereka dalam tempoh 14 hari, menyerah simpan setiap perubahan kepada Pendaftar dalam tempoh 14 hari selepas merekodkannya, dan memaklumkan perubahan itu kepada pihak yang satu lagi.",
    ),
    LibraryClause(
        "SH-ACT877-NOTICE",
        ("ACT_877",),
        "Notice of foreign insolvency proceedings",
        "Act 877 ss 20 and 21",
        "Good practice. A contract cannot switch off a stay under section 20 or the protection of local creditors under section 21.",
        "A party shall notify the other party without delay if a court is asked to recognise a foreign insolvency proceeding concerning it under the Cross-Border Insolvency Act 2026, and shall send a copy of the application and of any order the court makes.",
        "Sesuatu pihak hendaklah memaklumkan pihak yang satu lagi dengan segera jika mahkamah diminta mengiktiraf prosiding ketidaksolvenan asing berkenaan dengannya di bawah Akta Ketidaksolvenan Rentas Sempadan 2026, dan hendaklah menghantar salinan permohonan itu serta apa-apa perintah mahkamah.",
    ),
    LibraryClause(
        "SH-CYBER-CREDENTIALS",
        ("ACT_563", "CYBERCRIMES_BILL_2026"),
        "Passwords and digital identities",
        "Act 563 s. 6(1); Cybercrimes Act 2026 [Act 889] s. 21 (gazetted, not yet in force)",
        "Passing on a password without authority is already an offence under Act 563, which stays in force until Act 889 starts.",
        "No party shall give a password, access code, digital identity or signing key to a person who is not authorised to have it, or use one that belongs to another person. If the authorities require a party in writing to preserve computer data, it shall preserve that data.",
        "Mana-mana pihak tidak boleh memberikan kata laluan, kod akses, identiti digital atau kunci tandatangan kepada orang yang tidak diberi kuasa untuk memilikinya, atau menggunakan milik orang lain. Jika pihak berkuasa menghendaki sesuatu pihak secara bertulis supaya memelihara data komputer, pihak itu hendaklah memelihara data tersebut.",
    ),
)

CLAUSE_LIBRARY: tuple[dict[str, Any], ...] = tuple(
    {
        "clause_id": clause.clause_id,
        "regime_id": clause.regime_ids[0],
        "regime_ids": list(clause.regime_ids),
        "citation": clause.citation,
        "title": clause.title,
        "note": clause.note,
        "clause_en": clause.clause_en,
        "clause_bm": clause.clause_bm,
    }
    for clause in _CLAUSES
)


def find_clauses(
    regime: str | None = None, query: str | None = None
) -> list[dict[str, Any]]:
    """The clauses for one law and/or those that contain a word."""
    word = (query or "").strip().lower()
    return [
        clause
        for clause in CLAUSE_LIBRARY
        if (not regime or regime in clause["regime_ids"])
        and any(
            word in clause[field].lower()
            for field in ("title", "citation", "clause_en", "clause_bm")
        )
    ]

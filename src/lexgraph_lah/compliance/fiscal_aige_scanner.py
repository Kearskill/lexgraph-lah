"""Zero-token deterministic compliance evaluator for 2026 Malaysian fiscal & AI packs."""

from __future__ import annotations

import operator
import re
from collections.abc import Callable
from datetime import date
from typing import TYPE_CHECKING, Literal

from lexgraph_lah.compliance.clause_edits import addition, edits_where
from lexgraph_lah.core import rules as _rl
from lexgraph_lah.ingestion.contract_ast import extract_clause_metrics
from lexgraph_lah.ingestion.text_canonicalizer import (
    canonicalize_legal_text,
    in_language_of,
)
from lexgraph_lah.schemas import domain as _d

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_Mod = Literal[
    "OBLIGATION",
    "PROHIBITION",
    "PERMISSION",
    "VOLUNTARY_GUIDELINE",
    "PRE_COMMENCEMENT_ADVISORY",
]
_PFX_882 = "[PRE-COMMENCEMENT ADVISORY — Gazetted May 2026, Ministerial commencement pending]: "
_PFX_877 = "[PRE-COMMENCEMENT ADVISORY — Gazetted 2026-01-30, commences 2026-08-28 via P.U. (B) 311/2026]: "
_SEV = {
    "C": _d.RiskSeverity.CRITICAL,
    "H": _d.RiskSeverity.HIGH,
    "M": _d.RiskSeverity.MEDIUM,
}
_Flags = dict[str, float | str | bool]
_OPS = {"<=": operator.le, ">=": operator.ge, "<": operator.lt, ">": operator.gt}
_CMP_RE = re.compile(r"^([a-z0-9_]+)(<=|>=|<|>)(-?\d+(?:\.\d+)?)$")

# REG|MIN_D|PEND_D|RID|EXPR|CAT|BASE_SEV|PEND_SEV|CANDS|MOD|RAT|RED
_RULE_DSL = """
BNM_RMIT|2023-06-01||BNM-CRYPTO-KEY|=bnm_crypto_key_owned_by_vendor|BNM RMiT Encryption Key Control|C||BNM-RMIT-KEYS-V2,BNM-RMIT-KEYS-V1|OBLIGATION|Gives the vendor the encryption keys. Bank Negara Malaysia requires a financial institution to keep ownership and control of its encryption keys, itself or with an independent key custodian (RMiT para. 10.21(a); para. 10.52 for data on the cloud).|The Financial Institution shall retain ownership and control of all encryption keys, itself or through an independent key custodian, and Vendor shall use them only as the Financial Institution instructs. | BM: Institusi Kewangan hendaklah mengekalkan pemilikan dan kawalan semua kunci penyulitan, sendiri atau melalui penjaga kunci bebas, dan Vendor hanya boleh menggunakannya mengikut arahan Institusi Kewangan.
BNM_RMIT|2019-10-23||BNM-SUBCONTRACTOR|=bnm_subcontractor_unrestricted|BNM Outsourcing Sub-Contractor Notice|H||BNM-OUTSOURCING-2019-V1|OBLIGATION|Lets the vendor engage sub-contractors and requires no notice to the financial institution. Bank Negara Malaysia requires sufficient notice before a sub-contractor is engaged, and the vendor must stay accountable for it (Outsourcing para. 9.6(l) and footnote 16).|Vendor shall give the Financial Institution sufficient written notice before it engages a sub-contractor, shall remain accountable for the sub-contractor's performance and conduct, and shall bind it to the audit and confidentiality terms of this Agreement. | BM: Vendor hendaklah memberi notis bertulis yang mencukupi kepada Institusi Kewangan sebelum mengambil subkontraktor, kekal bertanggungjawab atas prestasi dan tindakan subkontraktor itu, dan mengikatnya dengan terma audit dan kerahsiaan Perjanjian ini.
ACT_378|2026-01-01||ACT378-SDSAS-30D|stamp_duty_payment_days>30|Stamp Duty Self-Assessment (SDSAS) 30-Day Window|H||ACT-378-SDSAS-2026-V1|OBLIGATION|Stamp duty assessment/payment window ({stamp_duty_payment_days:g} days) exceeds the mandatory 30-day SDSAS self-assessment return and payment deadline effective 2026-01-01.|The designated party shall file the LHDN SDSAS self-assessment stamp duty return and remit assessed duty within 30 days from execution of this Agreement.
ACT_378|2026-01-01||ACT378-FOREIGN-8PCT|foreign_residential_stamp_duty_pct<8|Foreign Residential Transfer Stamp Duty Tier (8%)|H||ACT-378-FOREIGN-RES-8PCT-V1|OBLIGATION|Foreign residential property transfer cites {foreign_residential_stamp_duty_pct:g}% stamp duty, which understates the 8% ad valorem tier effective 2026-01-01 under Stamp Act 1949 [Act 378].|Ad valorem stamp duty on foreign residential property transfers shall be assessed and remitted at the 8% statutory tier under Stamp Act 1949 [Act 378] via SDSAS.
ACT_53|2024-08-01||ACT53-72H-CANCEL|myinvois_cancellation_hours>72;myinvois_unilateral_post72h_cancel|MyInvois 72-Hour Cancellation / Rejection Window Breach|H||ACT-53-SEC-82C-P1-V1|OBLIGATION|Clause permits buyer rejection or unilateral supplier cancellation beyond LHDN MyInvois's mandatory 72-hour post-UIN validation window under Act 53 s. 82C; post-72h adjustments require validated credit/debit/refund note e-invoices.|Any MyInvois buyer rejection or supplier cancellation shall be executed strictly within 72 hours of UIN validation; adjustments thereafter shall be processed via validated credit or debit note e-invoices under Act 53 s. 82C.
ACT_53|2024-08-01||ACT53-UIN-COOP|=myinvois_validation_omitted|MyInvois UIN / TIN / SST / UBL Validation Omission|H||ACT-53-SEC-82C-P1-V1,ACT-53-SEC-120-1D-V1|OBLIGATION|Clause omits or refuses TIN, SST, UBL payload, or MyInvois UIN validation cooperation required under Income Tax Act 1967 [Act 53] s. 82C and s. 120(1)(d).|Both parties shall timely exchange valid LHDN TIN, SST registration, and UBL 2.1 mandatory fields to enable real-time MyInvois UIN validation under Act 53 s. 82C.
ACT_53|2024-08-01||ACT53-SELF-BILLED|=myinvois_self_billed_omitted|MyInvois Cross-Border Self-Billed e-Invoice Breach|H||ACT-53-SEC-82C-P1-V1|OBLIGATION|Disclaiming self-billed e-invoicing for cross-border foreign supplier imports violates Malaysian buyer obligations under Income Tax Act 1967 [Act 53] s. 82C.|For cross-border services or goods imported from a foreign supplier, the Malaysian buyer shall issue a self-billed MyInvois e-invoice and foreign supplier shall supply required billing details under Act 53 s. 82C.
ACT_53|2026-08-30||ACT53-RELATED-CARVEOUT|myinvois_related_company_flag&myinvois_claimed_exemption_myr|MyInvois Related/Holding-Company Exemption Carve-Out|H||ACT-53-MYINVOIS-EXEMPT-V2|OBLIGATION|Although the general annual MyInvois exemption threshold increased to RM 3,000,000 effective 2026-08-30, subsidiaries, related companies, and entities linked to a holding company exceeding RM 3,000,000 remain non-exempt under LHDN carve-out rules.|A subsidiary or related company connected to a group/holding entity above RM 3,000,000 annual revenue shall comply with full MyInvois e-Invoicing under Act 53 s. 82C.
MOSTI_AIGE|2024-09-20||MOSTI-AIGE-GAP|aige_ai_system_present&aige_hitl_omitted;aige_ai_system_present&aige_audit_trail_omitted|MOSTI AIGE Voluntary AI Governance Gap|M||MOSTI-AIGE-2024-PRINCIPLES-V1|VOLUNTARY_GUIDELINE|Voluntary Governance Gap (NOT a mandatory statutory breach): AI deployment omits human-in-the-loop/human-on-the-loop controls or AI decision audit trail retention recommended under MOSTI AIGE (2024-09-20) 7 Principles and PDPA s. 9 / s. 129 cross-links.|Supplier shall align AI operations with MOSTI AIGE 7 Responsible AI Principles (voluntary benchmark), maintain human-in-the-loop oversight, retain explainable AI decision audit trails, and comply with PDPA Act 709 ss. 9 & 129.
ACT_872|2026-01-01||ACT872-S4-SCHEDULE|gig_service_schedule_omitted|Gig Workers Act 2025 Missing Mandatory Service Agreement Schedule|H||ACT-872-SEC-4-V1|OBLIGATION|Gig Worker engagement omits or waives the mandatory written service agreement schedule detailing remuneration rates, payment intervals, and dispute channels required under Gig Workers Act 2025 [Act 872] Section 4.|Platform provider shall execute and furnish a mandatory written service agreement schedule pursuant to Gig Workers Act 2025 [Act 872] s. 4 setting transparent fee calculation formulas, settlement timelines, and statutory dispute procedures. | BM: Penyedia platform hendaklah menyempurnakan dan menyerahkan jadual perjanjian perkhidmatan bertulis mandatori menurut Seksyen 4 Akta Pekerja Gig 2025 [Akta 872].
ACT_872|2026-01-01||ACT872-S12-ALGO|gig_unilateral_algo_deactivation|Gig Workers Act 2025 Unilateral Algorithmic Deactivation / Rate Reduction|C||ACT-872-SEC-12-V1|PROHIBITION|Unilateral algorithmic account deactivation or arbitrary fee/rate reduction without prior written reason, notice, and human review violates Gig Workers Act 2025 [Act 872] Section 12.|Platform provider shall not deactivate a gig worker account or reduce agreed rates unilaterally without written notice stating grounds and affording a structured human-review appeal pursuant to Gig Workers Act 2025 [Act 872] s. 12. | BM: Penyedia platform tidak boleh menyahaktifkan akaun pekerja gig atau mengurangkan kadar bayaran secara sepihak tanpa notis bertulis bersebab dan hak semakan manusia menurut Seksyen 12 Akta Pekerja Gig 2025 [Akta 872].
ACT_872|2026-01-01||ACT872-S25-TRIBUNAL|gig_tribunal_waiver|Gig Workers Act 2025 Tribunal Jurisdiction Waiver|C||ACT-872-SEC-25-V1|PROHIBITION|Any contractual provision purporting to waive, contract out of, or exclude Gig Workers Tribunal recourse is void under Gig Workers Act 2025 [Act 872] Section 25.|Nothing in this Agreement waives or ousts either party's statutory right to refer a dispute to the Gig Workers Tribunal under Gig Workers Act 2025 [Act 872] s. 25. | BM: Tiada apa-apa dalam Perjanjian ini mengetepikan atau mengecualikan hak statutori untuk merujuk pertikaian ke Tribunal Pekerja Gig di bawah Seksyen 25 Akta Pekerja Gig 2025 [Akta 872].
ACT_872|2026-01-01||ACT872-S38-PERKESO|gig_perkeso_omitted|Gig Workers Act 2025 PERKESO Deduction Omission|H||ACT-872-SEC-38-V1|OBLIGATION|Excluding mandatory PERKESO (SOCSO) social security contribution deduction and remittance breaches Gig Workers Act 2025 [Act 872] Section 38.|Platform provider shall deduct and remit mandatory PERKESO social security contributions in respect of eligible gig worker earnings pursuant to Gig Workers Act 2025 [Act 872] s. 38. | BM: Penyedia platform hendaklah memotong dan menyerahkan caruman keselamatan sosial PERKESO mandatori bagi pendapatan pekerja gig yang layak menurut Seksyen 38 Akta Pekerja Gig 2025 [Akta 872].
ACT_882|2026-05-01|2027-01-01|ACT882-S28-SUBCONTRACT|gov_procurement_unauth_subcontract;gov_procurement_context_present&bnm_subcontractor_unrestricted|Government Procurement Act 2026 Unauthorized Sub-Contracting / Rent-Seeking Transfer|C|M|ACT-882-SEC-28-V1|PROHIBITION|Public-sector tender sub-contracting, assignment, or rent-seeking transfer without prior written procuring authority approval is restricted under Government Procurement Act 2026 [Act 882] Section 28.|Contractor shall not sub-contract, assign, or effect a rent-seeking transfer of any government procurement obligation without prior written approval of the procuring authority (Act 882 s. 28; gazetted May 2026). | BM: Kontraktor tidak boleh mensubkontrak, menyerah hak, atau memindahkan obligasi perolehan kerajaan tanpa kelulusan bertulis terdahulu pihak berkuasa perolehan (Akta 882 s. 28; diwartakan Mei 2026).
ACT_882|2026-05-01|2027-01-01|ACT882-S45-TRIBUNAL|gov_procurement_tribunal_ouster|Government Procurement Act 2026 Appeal Tribunal Jurisdiction Ouster|H|M|ACT-882-SEC-45-V1,ACT-864-SEC-17-V1|OBLIGATION|Public-sector vendor terms cannot oust Procurement Appeal Tribunal jurisdiction or public-sector vendor accountability alongside Data Sharing Act 2025 [Act 864] Section 17(1).|Procurement terms preserve Procurement Appeal Tribunal review jurisdiction (Act 882 s. 45) and statutory vendor oversight alongside Data Sharing Act 2025 [Act 864] s. 17(1). | BM: Terma perolehan mengekalkan bidang kuasa semakan Tribunal Rayuan Perolehan (Akta 882 s. 45) serta kebertanggungjawaban vendor bersama Akta Perkongsian Data 2025 [Akta 864] s. 17(1).
ACT_877|2026-01-30|2026-08-28|ACT877-S3-BNM-CARVEOUT|insolvency_bnm_fi_stay_violation|Cross-Border Insolvency Act 2026 BNM Financial Institution Carve-Out Violation|C|M|ACT-877-SEC-3-V1|PROHIBITION|Section 3 of Cross-Border Insolvency Act 2026 [Act 877] explicitly excludes BNM-regulated financial institutions (licensed banks, insurers, takaful, payment operators) and natural persons from foreign insolvency stays and moratoria.|Nothing in any foreign cross-border insolvency proceeding shall impose an automatic stay, moratorium, or foreign representative control over a Bank Negara Malaysia-regulated financial institution excluded under Cross-Border Insolvency Act 2026 [Act 877] s. 3. | BM: Tiada apa-apa dalam prosiding insolvensi asing boleh mengenakan penggantungan automatik terhadap institusi kewangan berlesen yang dikawal selia BNM yang dikecualikan di bawah Seksyen 3 Akta Insolvensi Rentas Sempadan 2026 [Akta 877].
ACT_877|2026-01-30|2026-08-28|ACT877-S21-CREDITOR-FLOOR|insolvency_local_creditor_waiver|Cross-Border Insolvency Act 2026 RM200,000 Local Creditor Protection Floor|H|M|ACT-877-SEC-21-V1,PUA-299-2026-REG-2|OBLIGATION|Malaysian local creditor asset distribution protection under Act 877 s. 21(3) and P.U. (A) 299/2026 cannot be waived or reduced below the prescribed RM200,000 threshold when entrusting Malaysian assets in COMI foreign proceedings.|Any entrustment or turnover of Malaysian assets to a foreign representative under Act 877 is expressly subject to local Malaysian creditor safeguards satisfying the RM200,000 minimum prescribed threshold under Section 21(3) and P.U. (A) 299/2026. | BM: Sebarang penyerahan aset di Malaysia kepada wakil asing hendaklah tertakluk kepada perlindungan pemiutang tempatan Malaysia sekurang-kurangnya RM200,000 menurut Seksyen 21(3) Akta 877 dan P.U. (A) 299/2026.
ACT_877|2026-01-30|2026-08-28|ACT877-S3-INDIVIDUAL-CARVEOUT|insolvency_individual_stay_violation|Cross-Border Insolvency Act 2026 Individual Carve-Out Violation|C|M|ACT-877-SEC-3-INDIVIDUAL-V1,ACT-877-SEC-3-V1|PROHIBITION|Section 3 of Cross-Border Insolvency Act 2026 [Act 877] excludes natural-person individuals from cross-border foreign insolvency stays and moratoria.|No foreign cross-border insolvency proceeding under Act 877 shall impose a stay or moratorium against a natural-person individual excluded under Section 3. | BM: Tiada prosiding insolvensi rentas sempadan boleh mengenakan penggantungan terhadap individu yang dikecualikan di bawah Seksyen 3 Akta 877.
ACT_712|2012-01-01||ACT712-S4-1-RPM|competition_rpm_clause|Competition Act 2010 s. 4(1) Hardcoded Resale Price Maintenance (RPM)|H||ACT-712-SEC-4-1-V2,ACT-712-SEC-4-1-V1,ACT-712-SEC-40-V1|PROHIBITION|Hardcoded minimum or fixed resale price maintenance violates Competition Act 2010 [Act 712] s. 4(1) and exposes parties to MyCC fines up to 10% of worldwide turnover (s. 40).|Reseller shall remain independently free to determine its own resale prices; any price lists issued by Supplier are strictly non-binding recommendations.
ACT_712|2012-01-01||ACT712-S4-2-CARTEL|competition_market_sharing_or_non_poach|Competition Act 2010 s. 4(2) Market Sharing / Non-Poaching Cartel|C||ACT-712-SEC-4-2-V1,ACT-712-SEC-40-V1|PROHIBITION|Horizontal market/territorial allocation or non-poaching restraints are deemed per-se anti-competitive under Competition Act 2010 [Act 712] s. 4(2).|Remove all horizontal customer allocation, territorial market-sharing, and no-poach restraints contrary to Competition Act 2010 [Act 712] s. 4(2).
ACT_712|2012-01-01||ACT712-S10-2-TYING|competition_unlawful_tying_exclusivity|Competition Act 2010 s. 10(2) Unlawful Tying & Foreclosure Exclusivity|H||ACT-712-SEC-10-2-V1,ACT-712-SEC-10-1-V1|PROHIBITION|Conditioning contract execution on unrelated supplementary obligations (tying) or exclusionary lock-in risks abuse of dominant position under Act 712 s. 10(2).|Remove mandatory unrelated bundling and exclusionary tie-in covenants; customer remains free to procure unrelated goods or services independently.
ACT_712|2026-12-01||ACT712-S64A-WHISTLEBLOWER|competition_mycc_gag_or_whistleblower_ban|Competition (Amendment) Act 2026 [Act A1800] Whistleblower / Market Review Gag Prohibition|C||ACT-712-SEC-64A-V1,ACT-712-SEC-11A-V1,ACT-713-SEC-16-V2|PROHIBITION|Confidentiality or NDA restrictions barring whistleblower disclosures to MyCC or refusing compulsory Section 11A market review information supply violate Competition Act 2010 [Act 712] s. 64A / s. 11A (Act A1800) and Act 713 (Act A1801), effective 2026-12-01.|Nothing in this Agreement shall prohibit, restrict, or penalize any party, director, or employee from making protected whistleblower disclosures to MyCC under Act 712 s. 64A or supplying compulsory market review information under s. 11A.
ACT_758|2013-06-30||ACT758-S133-SECRECY|fsa_unauthorized_customer_disclosure|Financial Services Act 2013 s. 133 Banking Secrecy Breach|C||ACT-758-SEC-133-1-V1,ACT-758-SEC-133-4-V1,ACT-758-SCH-11-V1,ACT-758-SEC-134-4-V1|PROHIBITION|Lets information about a bank's customers be passed on outside section 133(2) and Schedule 11 of Act 758 and without Bank Negara Malaysia's written approval, contrary to section 133(1). The offence carries up to five years' imprisonment, a fine of up to RM10,000,000 or both (section 133(4)), and a vendor that receives such information may not pass it on (section 134(4)).|Vendor shall keep all information about the Financial Institution's customers secret, use it only to perform the outsourced functions permitted by Schedule 11 (item 16) of the Financial Services Act 2013 under a binding non-disclosure agreement, and not disclose it to anyone to whom the Financial Institution itself may not disclose it. | BM: Vendor hendaklah merahsiakan semua maklumat pelanggan Institusi Kewangan, menggunakannya hanya untuk melaksanakan fungsi sumber luar yang dibenarkan oleh Jadual 11 (butiran 16) Akta Perkhidmatan Kewangan 2013 di bawah perjanjian kerahsiaan yang mengikat, dan tidak mendedahkannya kepada sesiapa yang tidak boleh menerima pendedahan daripada Institusi Kewangan sendiri.
ACT_599|2011-02-01||ACT599-S24C-PROCEDURAL|cpa_unilateral_variation_no_exit|Consumer Protection Act 1999 Part IIIA Procedural Unfairness (s. 24C)|H||ACT-599-SEC-24C-V1,ACT-599-SEC-24G-V1|PROHIBITION|Unilateral variation of price or core standard-form terms without adequate prior notice and a penalty-free right of exit constitutes procedural unfairness under CPA 1999 [Act 599] Part IIIA s. 24C and is voidable under s. 24G.|Any material variation of fees or terms in standard-form contracts requires at least 30 days prior written notice and entitles Customer to terminate without penalty.
ACT_599|2011-02-01||ACT599-S24D-NEGLIGENCE|cpa_blanket_negligence_exclusion|Consumer Protection Act 1999 Part IIIA Substantive Unfairness (s. 24D)|C||ACT-599-SEC-24D-V1,ACT-599-SEC-24I-V1|PROHIBITION|Blanket exclusion of negligence or mandatory statutory consumer guarantees violates CPA 1999 [Act 599] s. 24D and exposes a body corporate to RM250,000 criminal fines (s. 24I).|Nothing in this Agreement excludes or restricts liability for negligence, personal injury, or mandatory consumer guarantees implied under Consumer Protection Act 1999 [Act 599].
ACT_599|2011-02-01||ACT599-S24D-FORFEITURE|cpa_disproportionate_forfeiture|Consumer Protection Act 1999 Part IIIA Disproportionate Forfeiture (s. 24D)|H||ACT-599-SEC-24D-V1,ACT-599-SEC-24G-V1|PROHIBITION|Forfeiting 100% of prepaid fees or deposits regardless of vendor breach imposes substantive unfairness under CPA 1999 [Act 599] s. 24D.|Upon termination for Provider default or statutory cancellation, unused prepaid fees shall be refunded pro rata without disproportionate forfeiture (Act 599 s. 24D).
ACT_694|2020-06-01||ACT694-S17A-WAIVER|macc_s17a_exclusion_or_waiver|MACC Act 2009 s. 17A Corporate Liability Waiver|C||ACT-694-SEC-17A-1-V1,ACT-694-SEC-17A-2-V1|PROHIBITION|Strict corporate liability under MACC Act 2009 [Act 694] s. 17A(1) & (2) (minimum RM1,000,000 or 10x gratification and/or 20 years imprisonment) cannot be waived or disclaimed for associated persons.|Parties shall strictly comply with MACC Act 2009 [Act 694] s. 17A across all associated persons without exclusion or limitation. | BM: Pihak-pihak hendaklah mematuhi Seksyen 17A Akta SPRM 2009 [Akta 694] tanpa sebarang pengecualian.
"""
_MACC_DSL = """
macc_associated_persons_warranty|ACT694-S17A-ASSOC-MISSING|MACC Act 2009 s. 17A Missing Associated Persons Anti-Bribery Warranty|ACT-694-SEC-17A-1-V1,ACT-694-SEC-17A-6-V1|Contract omits anti-bribery/gratification warranty expressly covering all 'associated persons' under Act 694 s. 17A(1) & (6).|Each Party warrants that neither it nor any associated person (director, employee, agent, or sub-contractor) has offered or given gratification contrary to MACC Act 2009 s. 17A.
macc_trust_audit_covenant|ACT694-TRUST-AUDIT-MISSING|MACC Act 2009 PMD T.R.U.S.T. Missing Audit & Compliance Certification Covenant|ACT-694-SEC-17A-4-V1,PMD-TRUST-GUIDELINES-2018|Contract omits PMD T.R.U.S.T. Guidelines audit access and periodic compliance certification covenants needed to sustain the s. 17A(4) adequate procedures defence.|Vendor shall maintain adequate procedures aligned with PMD T.R.U.S.T. Guidelines, deliver annual anti-bribery compliance certifications, and permit compliance audits.
macc_subcontractor_flowdown|ACT694-FLOWDOWN-MISSING|MACC Act 2009 s. 17A(6) Missing Sub-Contractor Anti-Bribery Flow-Down|ACT-694-SEC-17A-6-V1,ACT-694-SEC-17A-4-V1|Contract omits mandatory anti-bribery flow-down binding sub-contractors and agents who qualify as associated persons under Act 694 s. 17A(6).|Vendor shall flow down equivalent Act 694 s. 17A anti-corruption covenants and audit obligations in writing to every sub-contractor, agent, and intermediary.
macc_corruption_termination_trigger|ACT694-TERM-MISSING|MACC Act 2009 s. 17A Missing Immediate Corruption Termination Trigger|ACT-694-SEC-17A-4-V1,ACT-694-SEC-17A-2-V1|Contract lacks an immediate statutory termination trigger upon reasonable suspicion or commission of a corruption offence under Act 694 s. 17A.|Innocent Party may terminate this Agreement immediately without liability upon breach of any Act 694 anti-bribery warranty.
"""
_MOD_MAP: dict[str, _Mod] = {
    "OBLIGATION": "OBLIGATION",
    "PROHIBITION": "PROHIBITION",
    "PERMISSION": "PERMISSION",
    "VOLUNTARY_GUIDELINE": "VOLUNTARY_GUIDELINE",
    "PRE_COMMENCEMENT_ADVISORY": "PRE_COMMENCEMENT_ADVISORY",
}
_RULES = [
    (
        r[0],
        date.fromisoformat(r[1]),
        date.fromisoformat(r[2]) if r[2] else None,
        r[3],
        r[4],
        r[5],
        _SEV[r[6]],
        _SEV[r[7]] if r[7] else None,
        r[8].split(","),
        _MOD_MAP[r[9]],
        r[10],
        r[11],
    )
    for r in _rl.parse_dsl_rows(_RULE_DSL, 12)
]
_MACC_MISSING = _rl.parse_dsl_rows(_MACC_DSL, 6)


def _eval_tok(m: _Flags, t: str) -> bool:
    if t.startswith("!"):
        return m.get(t[1:]) is False
    if t.startswith("="):
        return m.get(t[1:]) is True
    if cm := _CMP_RE.match(t):
        v = m.get(cm.group(1))
        return (
            isinstance(v, (int, float))
            and not isinstance(v, bool)
            and _OPS[cm.group(2)](float(v), float(cm.group(3)))
        )
    return bool(m.get(t))


def _eval_expr(m: _Flags, expr: str) -> bool:
    return any(all(_eval_tok(m, t) for t in br.split("&")) for br in expr.split(";"))


def _pending_ids_for(reg: str, env: _d.CompositeDeonticEnvelope | None) -> set[str]:
    if env and env.pending_commencement_node_ids:
        return set(env.pending_commencement_node_ids)
    return (
        {"ACT-882-SEC-28-V1", "ACT-882-SEC-45-V1"}
        if reg == "ACT_882"
        else {"ACT-877-SEC-3-V1", "ACT-877-SEC-21-V1", "PUA-299-2026-REG-2"}
    )


def evaluate_fiscal_aige_clauses(
    *,
    ast_graph: _d.ContractASTGraph,
    envelope: _d.CompositeDeonticEnvelope | None,
    as_of_date: date,
    store: TemporalGraphStore,
    active_statute_ids: set[str] | None = None,
    doc_role: str | None = None,
) -> list[_d.ClauseAudit]:
    """Evaluates ContractASTGraph against Act 378, Act 53, MOSTI AIGE, BNM RMiT, and Acts 872/882/877/694/712/758/599."""
    regimes = set(envelope.regimes_evaluated if envelope else [])
    active_ids = active_statute_ids or (
        set(envelope.active_node_ids) if envelope else set()
    )
    ordered = _rl.ordered_clauses_schedules_first(ast_graph)
    findings: list[_d.ClauseAudit] = []
    fired: set[str] = set()
    d26 = date(2026, 1, 1)

    def _add(
        rid: str,
        cn: _d.ContractClauseNode,
        cat: str,
        sev: _d.RiskSeverity,
        cands: list[str],
        rat: str,
        red: str,
        mod: _Mod = "OBLIGATION",
        *,
        causes: Callable[[_Flags], bool] | None = None,
        is_pending: bool = False,
        pending_ids: set[str] | None = None,
        is_vol: bool = False,
    ) -> None:
        if rid in fired:
            return
        # Wording for something that is missing goes below the clause.
        red = in_language_of(cn.text, red)
        edits = (
            edits_where(cn.text, lambda s: causes(extract_clause_metrics(s)), red, cat)
            if causes
            else [addition(cn.text, red, cat)]
        )
        v_ids = (
            ([c for c in cands if c in pending_ids or c in active_ids] or list(cands))
            if is_pending and pending_ids is not None
            else _rl.active_filter(active_ids, cands)
        )
        findings.append(
            _d.ClauseAudit(
                clause_id=cn.clause_id,
                category=cat,
                exact_quote=cn.text,
                severity=sev,
                rationale=rat,
                recommended_redline=red,
                edits=edits,
                violated_statute_ids=v_ids,
                source_span_ids=_rl.span_ids_for(store, v_ids),
                deontic_modality=mod,
                is_pre_commencement_advisory=is_pending,
                is_voluntary_guideline=is_vol,
            )
        )
        fired.add(rid)

    if "ACT_378" in regimes:
        s52 = [
            "ACT-378-SEC-52-V1",
            *(["ACT-378-SDSAS-2026-V1"] if as_of_date >= d26 else []),
        ]
        for cn in ordered:
            m, low = cn.extracted_metrics, canonicalize_legal_text(cn.text).lower()
            if (
                as_of_date >= d26
                and isinstance(
                    ce := m.get("stamp_duty_exempt_claimed_myr"), (int, float)
                )
                and ce <= 300.0
                and _rl.has_any(
                    low, ("employment", "salary", "wage", "pekerja", "gaji")
                )
            ):
                _add(
                    "ACT378-EMP-3000",
                    cn,
                    "Stamp Act Employment Exemption Threshold (2026)",
                    _d.RiskSeverity.HIGH,
                    ["ACT-378-EMP-EXEMPT-V2"],
                    "Clause states the superseded pre-2026 RM 300/month employment stamp duty exemption threshold. Effective 2026-01-01 under Stamp Act 1949 [Act 378] First Schedule Item 4, employment contracts up to RM 3,000/month are exempt.",
                    "Employment contracts with monthly salary not exceeding RM 3,000 shall be exempt from stamp duty pursuant to Stamp Act 1949 [Act 378] effective 1 January 2026.",
                    causes=lambda m: "stamp_duty_exempt_claimed_myr" in m,
                )
            if m.get("stamp_duty_excluded") is True:
                _add(
                    "ACT378-SEC52-OMIT",
                    cn,
                    "Stamp Act s. 52 Evidentiary Inadmissibility",
                    _d.RiskSeverity.HIGH,
                    s52,
                    "Disclaiming or omitting stamping renders the instrument inadmissible in evidence under Stamp Act 1949 [Act 378] s. 52 and exposes parties to SDSAS penalties.",
                    "Each chargeable instrument shall be duly stamped under Stamp Act 1949 [Act 378] (with SDSAS return and payment completed within 30 days of execution) so it remains admissible in evidence under Section 52.",
                    causes=lambda m: m.get("stamp_duty_excluded") is True,
                )
        if ordered and not any(
            bool(c.extracted_metrics.get("stamp_duty_mentioned")) for c in ordered
        ):
            _add(
                "ACT378-SEC52-OMIT",
                ordered[0],
                "Omitted Stamp Duty Allocation (Act 378 s. 52)",
                _d.RiskSeverity.MEDIUM,
                s52,
                "Agreement omits stamp duty allocation and stamping responsibility, creating Section 52 evidentiary inadmissibility risk under Stamp Act 1949 [Act 378].",
                "Stamp duty payable on this Agreement under Stamp Act 1949 [Act 378] shall be borne by the designated party and duly stamped via LHDN SDSAS within 30 days of execution to ensure evidentiary admissibility under Section 52.",
            )

    if "ACT_53" in regimes:
        doc_consol = any(
            bool(c.extracted_metrics.get("myinvois_consolidated_billing"))
            for c in ordered
        )
        for cn in ordered:
            m = cn.extracted_metrics
            tx = m.get("myinvois_max_single_tx_myr") or m.get("max_rm_amount")
            is_consol = bool(m.get("myinvois_consolidated_billing")) or (
                cn.section_type == "SCHEDULE" and doc_consol
            )
            if (
                as_of_date >= d26
                and is_consol
                and isinstance(tx, (int, float))
                and tx > 10_000.0
            ):
                _add(
                    "ACT53-CONSOL-10K",
                    cn,
                    "LHDN MyInvois > RM10,000 Consolidated e-Invoice Trap",
                    _d.RiskSeverity.HIGH,
                    ["ACT-53-MYINVOIS-10K-V1", "ACT-53-SEC-120-1D-V1"],
                    f"Billing clause/schedule specifies a single transaction of RM {tx:,.2f} under consolidated e-invoicing. Effective 2026-01-01, Income Tax Act 1967 [Act 53] s. 82C prohibits consolidated e-invoices for single transactions > RM 10,000 (s. 120(1)(d) penalties: RM 200-RM 20,000 fine / 6 months imprisonment).",
                    "Supplier shall issue an individual LHDN MyInvois validated e-Invoice with UIN for every single transaction exceeding RM 10,000 (no consolidated e-invoicing), with full TIN/SST/UBL validation cooperation under Act 53 s. 82C.",
                    "PROHIBITION",
                    causes=lambda m: bool(m.get("myinvois_consolidated_billing")),
                )
            cre = m.get("myinvois_claimed_exemption_myr")
            if (
                date(2025, 1, 1) <= as_of_date < date(2026, 8, 30)
                and isinstance(cre, (int, float))
                and 500_000.0 < cre <= 3_000_000.0
            ):
                _add(
                    "ACT53-EXEMPT-PRE-AUG26",
                    cn,
                    "MyInvois Pre-2026-08-30 Exemption Threshold Exceeded",
                    _d.RiskSeverity.HIGH,
                    ["ACT-53-MYINVOIS-EXEMPT-V1"],
                    f"Prior to 2026-08-30, MyInvois micro-enterprise exemption applies only below RM 500,000 (claimed revenue RM {cre:,.2f} is NOT yet exempt on {as_of_date.isoformat()}).",
                    "Entity shall issue LHDN MyInvois validated e-invoices until the RM 3,000,000 revised exemption threshold takes effect on 30 August 2026.",
                    causes=lambda m: "myinvois_claimed_exemption_myr" in m,
                )

    for reg, min_d, pend_d, rid, expr, cat, bsev, psev, cands, mod, rat, red in _RULES:
        if reg not in regimes or as_of_date < min_d or rid in fired:
            continue
        pend = pend_d is not None and as_of_date < pend_d
        for cn in ordered:
            if _eval_expr(cn.extracted_metrics, expr):
                rat_f = rat.format(**cn.extracted_metrics) if "{" in rat else rat
                _add(
                    rid,
                    cn,
                    cat,
                    psev if pend and psev else bsev,
                    cands,
                    f"{_PFX_882 if reg == 'ACT_882' else _PFX_877}{rat_f}"
                    if pend
                    else rat_f,
                    red,
                    "PRE_COMMENCEMENT_ADVISORY" if pend else mod,
                    causes=lambda m, expr=expr: _eval_expr(m, expr),  # type: ignore[misc]
                    is_pending=pend,
                    pending_ids=_pending_ids_for(reg, envelope) if pend else None,
                    is_vol=mod == "VOLUNTARY_GUIDELINE",
                )

    if "ACT_712" in regimes and as_of_date >= date(2012, 1, 1):
        for cn in ordered:
            if cn.extracted_metrics.get("competition_bid_rigging_clause"):
                _add(
                    "ACT712-S4-2-BIDRIG",
                    cn,
                    "Competition Act 2010 s. 4(2) Tender Bid-Rigging & Collusion",
                    _d.RiskSeverity.CRITICAL,
                    [
                        "ACT-712-SEC-4-2-V1",
                        "ACT-712-SEC-40-V1",
                        *(
                            ["ACT-882-ACT"]
                            if "ACT_882" in regimes or "ACT-882-ACT" in active_ids
                            else []
                        ),
                    ],
                    "Coordinating tender bids, cover bidding, or price collusion constitutes deemed bid-rigging under Competition Act 2010 [Act 712] s. 4(2), cross-linked with Government Procurement Act 2026 [Act 882].",
                    "All tender and procurement bids shall be formulated strictly independently without bid coordination, cover bidding, or price exchange (Act 712 s. 4(2)).",
                    "PROHIBITION",
                    causes=lambda m: bool(m.get("competition_bid_rigging_clause")),
                )
    if "ACT_694" in regimes and as_of_date >= date(2020, 6, 1) and ordered:
        anchor = next(
            (c for c in ordered if c.extracted_metrics.get("abac_context_present")),
            ordered[0],
        )
        for mkey, rid, cat, nc, rat, red in _MACC_MISSING:
            if not any(bool(c.extracted_metrics.get(mkey)) for c in ordered):
                _add(rid, anchor, cat, _d.RiskSeverity.HIGH, nc.split(","), rat, red)

    from lexgraph_lah.compliance.bo_scanner import evaluate_bo_clauses
    from lexgraph_lah.compliance.cybercrimes_scanner import evaluate_cybercrimes_clauses

    findings.extend(
        evaluate_bo_clauses(
            ast_graph=ast_graph,
            as_of_date=as_of_date,
            regimes=regimes,
            store=store,
            doc_role=doc_role,
        )
    )
    findings.extend(
        evaluate_cybercrimes_clauses(
            ast_graph=ast_graph, as_of_date=as_of_date, regimes=regimes, store=store
        )
    )
    return findings

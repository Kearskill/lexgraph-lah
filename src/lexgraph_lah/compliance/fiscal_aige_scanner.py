"""
Zero-token deterministic compliance evaluator for 2026 Malaysian Commercial Fiscal
& AI Governance packs:
  - Stamp Act 1949 [Act 378] & Tax Measures Act 2025 (SDSAS, eff. 2026-01-01)
  - Income Tax Act 1967 [Act 53] s. 82C & s. 120(1)(d) (LHDN MyInvois)
  - MOSTI National Guidelines on AI Governance & Ethics (AIGE, eff. 2024-09-20; VOLUNTARY_GUIDELINE)
  - BNM Outsourcing Policy Document + RMiT (crypto key ownership & sub-contractor approval)
"""

from __future__ import annotations

import re
from datetime import date
from typing import TYPE_CHECKING

from lexgraph_lah.ingestion.text_canonicalizer import canonicalize_legal_text
from lexgraph_lah.schemas.domain import (
    ClauseAudit,
    CompositeDeonticEnvelope,
    ContractASTGraph,
    ContractClauseNode,
    RiskSeverity,
)

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_RM_VAL_RE = re.compile(r"\bRM\s*([0-9][0-9,]*(?:\.\d+)?)\b", re.IGNORECASE)


def _span_ids(store: TemporalGraphStore, node_ids: list[str]) -> list[str]:
    out: list[str] = []
    for nid in node_ids:
        node = store.nodes.get(nid)
        if node:
            for sp in node.source_spans:
                if sp.span_id not in out:
                    out.append(sp.span_id)
    return out


def _active_filter(active_ids: set[str], candidates: list[str]) -> list[str]:
    if not active_ids:
        return candidates
    filtered = [c for c in candidates if c in active_ids]
    return filtered or candidates


def _max_rm_in_text(text: str) -> float | None:
    canon = canonicalize_legal_text(text)
    vals: list[float] = []
    for m in _RM_VAL_RE.finditer(canon):
        try:
            vals.append(float(m.group(1).replace(",", "")))
        except ValueError:
            continue
    return max(vals) if vals else None


def _ordered_clauses_schedules_first(
    ast_graph: ContractASTGraph,
) -> list[ContractClauseNode]:
    schedules = [c for c in ast_graph.clauses if c.section_type == "SCHEDULE"]
    others = [c for c in ast_graph.clauses if c.section_type != "SCHEDULE"]
    return schedules + others


def evaluate_fiscal_aige_clauses(
    *,
    ast_graph: ContractASTGraph,
    envelope: CompositeDeonticEnvelope | None,
    as_of_date: date,
    store: TemporalGraphStore,
    active_statute_ids: set[str] | None = None,
    doc_role: str | None = None,
) -> list[ClauseAudit]:
    """
    Evaluates a ContractASTGraph (including `<w:tbl>` `Jadual` / `Lampiran` tables) against
    Act 378 (Stamp Act SDSAS), Act 53 (MyInvois), MOSTI AIGE (`VOLUNTARY_GUIDELINE`),
    and BNM Outsourcing + RMiT enhancements in 0 LLM tokens.
    """
    regimes = set(envelope.regimes_evaluated if envelope else [])
    active_ids = active_statute_ids or (
        set(envelope.active_node_ids) if envelope else set()
    )
    ordered_clauses = _ordered_clauses_schedules_first(ast_graph)
    findings: list[ClauseAudit] = []
    fired_rules: set[str] = set()

    # ---------------------------------------------------------------------
    # 1. Stamp Act 1949 [Act 378] & SDSAS (eff. 2026-01-01)
    # ---------------------------------------------------------------------
    if "ACT_378" in regimes:
        has_stamp_clause = any(
            bool(c.extracted_metrics.get("stamp_duty_mentioned"))
            for c in ordered_clauses
        )
        for cnode in ordered_clauses:
            m = cnode.extracted_metrics
            low = canonicalize_legal_text(cnode.text).lower()

            # 1a. Employment exemption threshold RM300 -> RM3,000/month (eff. 2026-01-01)
            claimed_exempt = m.get("stamp_duty_exempt_claimed_myr")
            if (
                as_of_date >= date(2026, 1, 1)
                and isinstance(claimed_exempt, (int, float))
                and claimed_exempt <= 300.0
                and any(
                    kw in low
                    for kw in ("employment", "salary", "wage", "pekerja", "gaji")
                )
                and "ACT378-EMP-3000" not in fired_rules
            ):
                v_ids = _active_filter(active_ids, ["ACT-378-EMP-EXEMPT-V2"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="Stamp Act Employment Exemption Threshold (2026)",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.HIGH,
                        rationale=(
                            "Clause states the superseded pre-2026 RM 300/month employment stamp duty "
                            "exemption threshold. Effective 2026-01-01 under Stamp Act 1949 [Act 378] "
                            "First Schedule Item 4, employment contracts up to RM 3,000/month are exempt."
                        ),
                        recommended_redline=(
                            "Employment contracts with monthly salary not exceeding RM 3,000 shall be "
                            "exempt from stamp duty pursuant to Stamp Act 1949 [Act 378] effective 1 January 2026."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="OBLIGATION",
                    )
                )
                fired_rules.add("ACT378-EMP-3000")

            # 1b. SDSAS 30-day self-assessment return & payment window (eff. 2026-01-01)
            pay_days = m.get("stamp_duty_payment_days")
            if (
                as_of_date >= date(2026, 1, 1)
                and isinstance(pay_days, (int, float))
                and pay_days > 30.0
                and "ACT378-SDSAS-30D" not in fired_rules
            ):
                v_ids = _active_filter(active_ids, ["ACT-378-SDSAS-2026-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="Stamp Duty Self-Assessment (SDSAS) 30-Day Window",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.HIGH,
                        rationale=(
                            f"Stamp duty assessment/payment window ({pay_days:g} days) exceeds the mandatory "
                            "30-day SDSAS self-assessment return and payment deadline effective 2026-01-01."
                        ),
                        recommended_redline=(
                            "The designated party shall file the LHDN SDSAS self-assessment stamp duty return "
                            "and remit assessed duty within 30 days from execution of this Agreement."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="OBLIGATION",
                    )
                )
                fired_rules.add("ACT378-SDSAS-30D")

            # 1c. 8% foreign residential transfer tier (eff. 2026-01-01)
            f_pct = m.get("foreign_residential_stamp_duty_pct")
            if (
                as_of_date >= date(2026, 1, 1)
                and isinstance(f_pct, (int, float))
                and f_pct < 8.0
                and "ACT378-FOREIGN-8PCT" not in fired_rules
            ):
                v_ids = _active_filter(active_ids, ["ACT-378-FOREIGN-RES-8PCT-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="Foreign Residential Transfer Stamp Duty Tier (8%)",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.HIGH,
                        rationale=(
                            f"Foreign residential property transfer cites {f_pct:g}% stamp duty, which understates "
                            "the 8% ad valorem tier effective 2026-01-01 under Stamp Act 1949 [Act 378]."
                        ),
                        recommended_redline=(
                            "Ad valorem stamp duty on foreign residential property transfers shall be assessed "
                            "and remitted at the 8% statutory tier under Stamp Act 1949 [Act 378] via SDSAS."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="OBLIGATION",
                    )
                )
                fired_rules.add("ACT378-FOREIGN-8PCT")

            # 1d. Explicit exclusion/unstamped disclaimer -> s. 52 inadmissibility
            if (
                m.get("stamp_duty_excluded") is True
                and "ACT378-SEC52-OMIT" not in fired_rules
            ):
                v_ids = _active_filter(
                    active_ids,
                    ["ACT-378-SEC-52-V1"]
                    + (
                        ["ACT-378-SDSAS-2026-V1"]
                        if as_of_date >= date(2026, 1, 1)
                        else []
                    ),
                )
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="Stamp Act s. 52 Evidentiary Inadmissibility",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.HIGH,
                        rationale=(
                            "Disclaiming or omitting stamping renders the instrument inadmissible in evidence "
                            "under Stamp Act 1949 [Act 378] s. 52 and exposes parties to SDSAS penalties."
                        ),
                        recommended_redline=(
                            "Each chargeable instrument shall be duly stamped under Stamp Act 1949 [Act 378] "
                            "(with SDSAS return and payment completed within 30 days of execution) so it remains "
                            "admissible in evidence under Section 52."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="OBLIGATION",
                    )
                )
                fired_rules.add("ACT378-SEC52-OMIT")

        # 1e. Commercial/SLA/employment contract omits stamp duty allocation entirely
        if (
            not has_stamp_clause
            and ordered_clauses
            and "ACT378-SEC52-OMIT" not in fired_rules
        ):
            target_c = ordered_clauses[0]
            v_ids = _active_filter(
                active_ids,
                ["ACT-378-SEC-52-V1"]
                + (["ACT-378-SDSAS-2026-V1"] if as_of_date >= date(2026, 1, 1) else []),
            )
            findings.append(
                ClauseAudit(
                    clause_id=target_c.clause_id,
                    category="Omitted Stamp Duty Allocation (Act 378 s. 52)",
                    exact_quote=target_c.text,
                    severity=RiskSeverity.MEDIUM,
                    rationale=(
                        "Agreement omits stamp duty allocation and stamping responsibility, creating "
                        "Section 52 evidentiary inadmissibility risk under Stamp Act 1949 [Act 378]."
                    ),
                    recommended_redline=(
                        "Stamp duty payable on this Agreement under Stamp Act 1949 [Act 378] shall be borne "
                        "by the designated party and duly stamped via LHDN SDSAS within 30 days of execution "
                        "to ensure evidentiary admissibility under Section 52."
                    ),
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_ids(store, v_ids),
                    deontic_modality="OBLIGATION",
                )
            )
            fired_rules.add("ACT378-SEC52-OMIT")

    # ---------------------------------------------------------------------
    # 2. Income Tax Act 1967 [Act 53] s. 82C & s. 120(1)(d) — LHDN MyInvois
    # ---------------------------------------------------------------------
    if "ACT_53" in regimes:
        doc_has_consolidated = any(
            bool(c.extracted_metrics.get("myinvois_consolidated_billing"))
            for c in ordered_clauses
        )
        for cnode in ordered_clauses:
            m = cnode.extracted_metrics

            # 2a. > RM10,000 consolidated e-Invoice prohibition (eff. 2026-01-01)
            tx_amt = m.get("myinvois_max_single_tx_myr") or m.get("max_rm_amount")
            is_consol = bool(m.get("myinvois_consolidated_billing")) or (
                cnode.section_type == "SCHEDULE" and doc_has_consolidated
            )
            if (
                as_of_date >= date(2026, 1, 1)
                and is_consol
                and isinstance(tx_amt, (int, float))
                and tx_amt > 10_000.0
                and "ACT53-CONSOL-10K" not in fired_rules
            ):
                v_ids = _active_filter(
                    active_ids, ["ACT-53-MYINVOIS-10K-V1", "ACT-53-SEC-120-1D-V1"]
                )
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="LHDN MyInvois > RM10,000 Consolidated e-Invoice Trap",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.HIGH,
                        rationale=(
                            f"Billing clause/schedule specifies a single transaction of RM {tx_amt:,.2f} under "
                            "consolidated e-invoicing. Effective 2026-01-01, Income Tax Act 1967 [Act 53] s. 82C "
                            "prohibits consolidated e-invoices for single transactions > RM 10,000 (s. 120(1)(d) "
                            "penalties: RM 200-RM 20,000 fine / 6 months imprisonment)."
                        ),
                        recommended_redline=(
                            "Supplier shall issue an individual LHDN MyInvois validated e-Invoice with UIN "
                            "for every single transaction exceeding RM 10,000 (no consolidated e-invoicing), "
                            "with full TIN/SST/UBL validation cooperation under Act 53 s. 82C."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="PROHIBITION",
                    )
                )
                fired_rules.add("ACT53-CONSOL-10K")

            # 2b. Post-72h cancellation/rejection window trap
            cancel_h = m.get("myinvois_cancellation_hours")
            unilat = bool(m.get("myinvois_unilateral_post72h_cancel"))
            if (
                as_of_date >= date(2024, 8, 1)
                and ((isinstance(cancel_h, (int, float)) and cancel_h > 72.0) or unilat)
                and "ACT53-72H-CANCEL" not in fired_rules
            ):
                v_ids = _active_filter(active_ids, ["ACT-53-SEC-82C-P1-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="MyInvois 72-Hour Cancellation / Rejection Window Breach",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.HIGH,
                        rationale=(
                            "Clause permits buyer rejection or unilateral supplier cancellation beyond "
                            "LHDN MyInvois's mandatory 72-hour post-UIN validation window under Act 53 s. 82C; "
                            "post-72h adjustments require validated credit/debit/refund note e-invoices."
                        ),
                        recommended_redline=(
                            "Any MyInvois buyer rejection or supplier cancellation shall be executed strictly "
                            "within 72 hours of UIN validation; adjustments thereafter shall be processed via "
                            "validated credit or debit note e-invoices under Act 53 s. 82C."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="OBLIGATION",
                    )
                )
                fired_rules.add("ACT53-72H-CANCEL")

            # 2c. Missing TIN/SST/UBL validation cooperation
            if (
                as_of_date >= date(2024, 8, 1)
                and m.get("myinvois_validation_omitted") is True
                and "ACT53-UIN-COOP" not in fired_rules
            ):
                v_ids = _active_filter(
                    active_ids, ["ACT-53-SEC-82C-P1-V1", "ACT-53-SEC-120-1D-V1"]
                )
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="MyInvois UIN / TIN / SST / UBL Validation Omission",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.HIGH,
                        rationale=(
                            "Clause omits or refuses TIN, SST, UBL payload, or MyInvois UIN validation "
                            "cooperation required under Income Tax Act 1967 [Act 53] s. 82C and s. 120(1)(d)."
                        ),
                        recommended_redline=(
                            "Both parties shall timely exchange valid LHDN TIN, SST registration, and UBL 2.1 "
                            "mandatory fields to enable real-time MyInvois UIN validation under Act 53 s. 82C."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="OBLIGATION",
                    )
                )
                fired_rules.add("ACT53-UIN-COOP")

            # 2d. Foreign supplier cross-border self-billed e-invoice omission
            if (
                as_of_date >= date(2024, 8, 1)
                and m.get("myinvois_self_billed_omitted") is True
                and "ACT53-SELF-BILLED" not in fired_rules
            ):
                v_ids = _active_filter(active_ids, ["ACT-53-SEC-82C-P1-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="MyInvois Cross-Border Self-Billed e-Invoice Breach",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.HIGH,
                        rationale=(
                            "Disclaiming self-billed e-invoicing for cross-border foreign supplier imports "
                            "violates Malaysian buyer obligations under Income Tax Act 1967 [Act 53] s. 82C."
                        ),
                        recommended_redline=(
                            "For cross-border services or goods imported from a foreign supplier, the Malaysian "
                            "buyer shall issue a self-billed MyInvois e-invoice and foreign supplier shall supply "
                            "required billing details under Act 53 s. 82C."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="OBLIGATION",
                    )
                )
                fired_rules.add("ACT53-SELF-BILLED")

            # 2e. RM3M threshold (eff. 2026-08-30) & related/holding-company carve-out
            claimed_rev_exempt = m.get("myinvois_claimed_exemption_myr")
            rel_flag = bool(m.get("myinvois_related_company_flag"))
            if (
                as_of_date >= date(2026, 8, 30)
                and rel_flag
                and claimed_rev_exempt is not None
                and "ACT53-RELATED-CARVEOUT" not in fired_rules
            ):
                v_ids = _active_filter(active_ids, ["ACT-53-MYINVOIS-EXEMPT-V2"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="MyInvois Related/Holding-Company Exemption Carve-Out",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.HIGH,
                        rationale=(
                            "Although the general annual MyInvois exemption threshold increased to RM 3,000,000 "
                            "effective 2026-08-30, subsidiaries, related companies, and entities linked to a holding "
                            "company exceeding RM 3,000,000 remain non-exempt under LHDN carve-out rules."
                        ),
                        recommended_redline=(
                            "A subsidiary or related company connected to a group/holding entity above RM 3,000,000 "
                            "annual revenue shall comply with full MyInvois e-Invoicing under Act 53 s. 82C."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="OBLIGATION",
                    )
                )
                fired_rules.add("ACT53-RELATED-CARVEOUT")
            elif (
                date(2025, 1, 1) <= as_of_date < date(2026, 8, 30)
                and isinstance(claimed_rev_exempt, (int, float))
                and 500_000.0 < claimed_rev_exempt <= 3_000_000.0
                and "ACT53-EXEMPT-PRE-AUG26" not in fired_rules
            ):
                v_ids = _active_filter(active_ids, ["ACT-53-MYINVOIS-EXEMPT-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="MyInvois Pre-2026-08-30 Exemption Threshold Exceeded",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.HIGH,
                        rationale=(
                            f"Prior to 2026-08-30, MyInvois micro-enterprise exemption applies only below RM 500,000 "
                            f"(claimed revenue RM {claimed_rev_exempt:,.2f} is NOT yet exempt on {as_of_date.isoformat()})."
                        ),
                        recommended_redline=(
                            "Entity shall issue LHDN MyInvois validated e-invoices until the RM 3,000,000 "
                            "revised exemption threshold takes effect on 30 August 2026."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="OBLIGATION",
                    )
                )
                fired_rules.add("ACT53-EXEMPT-PRE-AUG26")

    # ---------------------------------------------------------------------
    # 3. MOSTI National Guidelines on AI Governance & Ethics (AIGE) — VOLUNTARY_GUIDELINE
    # ---------------------------------------------------------------------
    if "MOSTI_AIGE" in regimes and as_of_date >= date(2024, 9, 20):
        for cnode in ordered_clauses:
            m = cnode.extracted_metrics
            if m.get("aige_ai_system_present") and (
                m.get("aige_hitl_omitted") or m.get("aige_audit_trail_omitted")
            ):
                if "MOSTI-AIGE-GAP" in fired_rules:
                    continue
                v_ids = _active_filter(active_ids, ["MOSTI-AIGE-2024-PRINCIPLES-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="MOSTI AIGE Voluntary AI Governance Gap",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.MEDIUM,
                        rationale=(
                            "Voluntary Governance Gap (NOT a mandatory statutory breach): AI deployment omits "
                            "human-in-the-loop/human-on-the-loop controls or AI decision audit trail retention "
                            "recommended under MOSTI AIGE (2024-09-20) 7 Principles and PDPA s. 9 / s. 129 cross-links."
                        ),
                        recommended_redline=(
                            "Supplier shall align AI operations with MOSTI AIGE 7 Responsible AI Principles "
                            "(voluntary benchmark), maintain human-in-the-loop oversight, retain explainable AI "
                            "decision audit trails, and comply with PDPA Act 709 ss. 9 & 129."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="VOLUNTARY_GUIDELINE",
                        is_voluntary_guideline=True,
                    )
                )
                fired_rules.add("MOSTI-AIGE-GAP")

    # ---------------------------------------------------------------------
    # 4. BNM Outsourcing + RMiT Enhancements (Crypto Key Ownership & Sub-Contractors)
    # ---------------------------------------------------------------------
    if "BNM_RMIT" in regimes:
        for cnode in ordered_clauses:
            m = cnode.extracted_metrics
            if (
                m.get("bnm_crypto_key_owned_by_vendor") is True
                and "BNM-CRYPTO-KEY" not in fired_rules
            ):
                v_ids = _active_filter(active_ids, ["BNM-OUTSOURCING-2019-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="BNM Outsourcing & RMiT Cryptographic Key Ownership Breach",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.CRITICAL,
                        rationale=(
                            "Financial institution must retain exclusive cryptographic key ownership (BYOK) "
                            "and cannot cede sole key ownership to cloud/outsourced vendors under BNM Outsourcing + RMiT."
                        ),
                        recommended_redline=(
                            "Financial Institution shall retain exclusive ownership and lifecycle control of all "
                            "cryptographic encryption keys (BYOK/customer-managed keys) under BNM Outsourcing & RMiT."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="OBLIGATION",
                    )
                )
                fired_rules.add("BNM-CRYPTO-KEY")

            if (
                m.get("bnm_subcontractor_unrestricted") is True
                or m.get("regulator_audit_access") is False
            ) and "BNM-SUBCONTRACTOR" not in fired_rules:
                v_ids = _active_filter(active_ids, ["BNM-OUTSOURCING-2019-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="BNM Outsourcing Sub-Contractor & Regulator Audit Rights Breach",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.HIGH,
                        rationale=(
                            "Permitting material sub-contracting without prior written approval or excluding "
                            "BNM right-of-audit violates the BNM Outsourcing Policy Document."
                        ),
                        recommended_redline=(
                            "Vendor shall not sub-contract any material outsourced function without prior written "
                            "approval of Financial Institution and preservation of BNM right-of-audit."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="OBLIGATION",
                    )
                )
                fired_rules.add("BNM-SUBCONTRACTOR")

    # ── Act 872: Gig Workers Act 2025 (commenced 2026-01-01) ───────────────
    if "ACT_872" in regimes and as_of_date >= date(2026, 1, 1):
        for cnode in ordered_clauses:
            m = cnode.extracted_metrics
            if (
                m.get("gig_service_schedule_omitted")
                and "ACT872-S4-SCHEDULE" not in fired_rules
            ):
                v_ids = _active_filter(active_ids, ["ACT-872-SEC-4-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="Gig Workers Act 2025 Missing Mandatory Service Agreement Schedule",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.HIGH,
                        rationale=(
                            "Gig Worker engagement omits or waives the mandatory written service agreement "
                            "schedule detailing remuneration rates, payment intervals, and dispute channels "
                            "required under Gig Workers Act 2025 [Act 872] Section 4."
                        ),
                        recommended_redline=(
                            "Platform provider shall execute and furnish a mandatory written service agreement "
                            "schedule pursuant to Gig Workers Act 2025 [Act 872] s. 4 setting transparent fee "
                            "calculation formulas, settlement timelines, and statutory dispute procedures. | "
                            "BM: Penyedia platform hendaklah menyempurnakan dan menyerahkan jadual perjanjian "
                            "perkhidmatan bertulis mandatori menurut Seksyen 4 Akta Pekerja Gig 2025 [Akta 872]."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="OBLIGATION",
                    )
                )
                fired_rules.add("ACT872-S4-SCHEDULE")

            if (
                m.get("gig_unilateral_algo_deactivation")
                and "ACT872-S12-ALGO" not in fired_rules
            ):
                v_ids = _active_filter(active_ids, ["ACT-872-SEC-12-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="Gig Workers Act 2025 Unilateral Algorithmic Deactivation / Rate Reduction",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.CRITICAL,
                        rationale=(
                            "Unilateral algorithmic account deactivation or arbitrary fee/rate reduction without "
                            "prior written reason, notice, and human review violates Gig Workers Act 2025 "
                            "[Act 872] Section 12."
                        ),
                        recommended_redline=(
                            "Platform provider shall not deactivate a gig worker account or reduce agreed rates "
                            "unilaterally without written notice stating grounds and affording a structured "
                            "human-review appeal pursuant to Gig Workers Act 2025 [Act 872] s. 12. | "
                            "BM: Penyedia platform tidak boleh menyahaktifkan akaun pekerja gig atau mengurangkan "
                            "kadar bayaran secara sepihak tanpa notis bertulis bersebab dan hak semakan manusia "
                            "menurut Seksyen 12 Akta Pekerja Gig 2025 [Akta 872]."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="PROHIBITION",
                    )
                )
                fired_rules.add("ACT872-S12-ALGO")

            if (
                m.get("gig_tribunal_waiver")
                and "ACT872-S25-TRIBUNAL" not in fired_rules
            ):
                v_ids = _active_filter(active_ids, ["ACT-872-SEC-25-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="Gig Workers Act 2025 Tribunal Jurisdiction Waiver",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.CRITICAL,
                        rationale=(
                            "Any contractual provision purporting to waive, contract out of, or exclude Gig Workers "
                            "Tribunal recourse is void under Gig Workers Act 2025 [Act 872] Section 25."
                        ),
                        recommended_redline=(
                            "Nothing in this Agreement waives or ousts either party's statutory right to refer a "
                            "dispute to the Gig Workers Tribunal under Gig Workers Act 2025 [Act 872] s. 25. | "
                            "BM: Tiada apa-apa dalam Perjanjian ini mengetepikan atau mengecualikan hak statutori "
                            "untuk merujuk pertikaian ke Tribunal Pekerja Gig di bawah Seksyen 25 Akta Pekerja Gig "
                            "2025 [Akta 872]."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="PROHIBITION",
                    )
                )
                fired_rules.add("ACT872-S25-TRIBUNAL")

            if m.get("gig_perkeso_omitted") and "ACT872-S38-PERKESO" not in fired_rules:
                v_ids = _active_filter(active_ids, ["ACT-872-SEC-38-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="Gig Workers Act 2025 PERKESO Deduction Omission",
                        exact_quote=cnode.text,
                        severity=RiskSeverity.HIGH,
                        rationale=(
                            "Excluding mandatory PERKESO (SOCSO) social security contribution deduction and "
                            "remittance breaches Gig Workers Act 2025 [Act 872] Section 38."
                        ),
                        recommended_redline=(
                            "Platform provider shall deduct and remit mandatory PERKESO social security contributions "
                            "in respect of eligible gig worker earnings pursuant to Gig Workers Act 2025 "
                            "[Act 872] s. 38. | "
                            "BM: Penyedia platform hendaklah memotong dan menyerahkan caruman keselamatan sosial "
                            "PERKESO mandatori bagi pendapatan pekerja gig yang layak menurut Seksyen 38 Akta "
                            "Pekerja Gig 2025 [Akta 872]."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality="OBLIGATION",
                    )
                )
                fired_rules.add("ACT872-S38-PERKESO")

    # ── Act 882: Government Procurement Act 2026 (Gazetted May 2026) ───────
    if "ACT_882" in regimes and as_of_date >= date(2026, 5, 1):
        is_pending = as_of_date < date(2027, 1, 1)
        pending_ids = (
            set(envelope.pending_commencement_node_ids)
            if envelope and envelope.pending_commencement_node_ids
            else {"ACT-882-SEC-28-V1", "ACT-882-SEC-45-V1"}
        )

        def _act882_ids(candidates: list[str]) -> list[str]:
            if is_pending:
                matched = [
                    cid for cid in candidates if cid in pending_ids or cid in active_ids
                ]
                return matched or candidates
            return _active_filter(active_ids, candidates)

        for cnode in ordered_clauses:
            m = cnode.extracted_metrics
            if (
                m.get("gov_procurement_unauth_subcontract")
                or (
                    m.get("gov_procurement_context_present")
                    and m.get("bnm_subcontractor_unrestricted")
                )
            ) and "ACT882-S28-SUBCONTRACT" not in fired_rules:
                v_ids = _act882_ids(["ACT-882-SEC-28-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="Government Procurement Act 2026 Unauthorized Sub-Contracting / Rent-Seeking Transfer",
                        exact_quote=cnode.text,
                        severity=(
                            RiskSeverity.MEDIUM if is_pending else RiskSeverity.CRITICAL
                        ),
                        rationale=(
                            (
                                "[PRE-COMMENCEMENT ADVISORY — Gazetted May 2026, Ministerial commencement pending]: "
                                if is_pending
                                else ""
                            )
                            + "Public-sector tender sub-contracting, assignment, or rent-seeking transfer without "
                            "prior written procuring authority approval is restricted under Government Procurement "
                            "Act 2026 [Act 882] Section 28."
                        ),
                        recommended_redline=(
                            "Contractor shall not sub-contract, assign, or effect a rent-seeking transfer of any "
                            "government procurement obligation without prior written approval of the procuring "
                            "authority (Act 882 s. 28; gazetted May 2026). | "
                            "BM: Kontraktor tidak boleh mensubkontrak, menyerah hak, atau memindahkan obligasi "
                            "perolehan kerajaan tanpa kelulusan bertulis terdahulu pihak berkuasa perolehan "
                            "(Akta 882 s. 28; diwartakan Mei 2026)."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality=(
                            "PRE_COMMENCEMENT_ADVISORY" if is_pending else "PROHIBITION"
                        ),
                        is_pre_commencement_advisory=is_pending,
                    )
                )
                fired_rules.add("ACT882-S28-SUBCONTRACT")

            if (
                m.get("gov_procurement_tribunal_ouster")
                and "ACT882-S45-TRIBUNAL" not in fired_rules
            ):
                v_ids = _act882_ids(["ACT-882-SEC-45-V1", "ACT-864-SEC-17-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="Government Procurement Act 2026 Appeal Tribunal Jurisdiction Ouster",
                        exact_quote=cnode.text,
                        severity=(
                            RiskSeverity.MEDIUM if is_pending else RiskSeverity.HIGH
                        ),
                        rationale=(
                            (
                                "[PRE-COMMENCEMENT ADVISORY — Gazetted May 2026, Ministerial commencement pending]: "
                                if is_pending
                                else ""
                            )
                            + "Public-sector vendor terms cannot oust Procurement Appeal Tribunal jurisdiction or "
                            "public-sector vendor accountability alongside Data Sharing Act 2025 [Act 864] Section 17(1)."
                        ),
                        recommended_redline=(
                            "Procurement terms preserve Procurement Appeal Tribunal review jurisdiction (Act 882 s. 45) "
                            "and statutory vendor oversight alongside Data Sharing Act 2025 [Act 864] s. 17(1). | "
                            "BM: Terma perolehan mengekalkan bidang kuasa semakan Tribunal Rayuan Perolehan "
                            "(Akta 882 s. 45) serta kebertanggungjawaban vendor bersama Akta Perkongsian Data 2025 "
                            "[Akta 864] s. 17(1)."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality=(
                            "PRE_COMMENCEMENT_ADVISORY" if is_pending else "OBLIGATION"
                        ),
                        is_pre_commencement_advisory=is_pending,
                    )
                )
                fired_rules.add("ACT882-S45-TRIBUNAL")

    # ── Act 877: Cross-Border Insolvency Act 2026 (Gazetted 2026-01-30; Commenced 2026-08-28) ──
    if "ACT_877" in regimes and as_of_date >= date(2026, 1, 30):
        is_pending_877 = as_of_date < date(2026, 8, 28)
        pending_877_ids = (
            set(envelope.pending_commencement_node_ids)
            if envelope and envelope.pending_commencement_node_ids
            else {"ACT-877-SEC-3-V1", "ACT-877-SEC-21-V1", "PUA-299-2026-REG-2"}
        )

        def _act877_ids(candidates: list[str]) -> list[str]:
            if is_pending_877:
                matched = [
                    cid
                    for cid in candidates
                    if cid in pending_877_ids or cid in active_ids
                ]
                return matched or candidates
            return _active_filter(active_ids, candidates)

        for cnode in ordered_clauses:
            m = cnode.extracted_metrics
            if (
                m.get("insolvency_bnm_fi_stay_violation")
                and "ACT877-S3-BNM-CARVEOUT" not in fired_rules
            ):
                v_ids = _act877_ids(["ACT-877-SEC-3-V1", "BNM-RMIT-SEC-10-32-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="Cross-Border Insolvency Act 2026 BNM Financial Institution Carve-Out Violation",
                        exact_quote=cnode.text,
                        severity=(
                            RiskSeverity.MEDIUM
                            if is_pending_877
                            else RiskSeverity.CRITICAL
                        ),
                        rationale=(
                            (
                                "[PRE-COMMENCEMENT ADVISORY — Gazetted 2026-01-30, commences 2026-08-28 via P.U. (B) 311/2026]: "
                                if is_pending_877
                                else ""
                            )
                            + "Section 3 of Cross-Border Insolvency Act 2026 [Act 877] explicitly excludes "
                            "BNM-regulated financial institutions (licensed banks, insurers, takaful, payment "
                            "operators) and natural persons from foreign insolvency stays and moratoria."
                        ),
                        recommended_redline=(
                            "Nothing in any foreign cross-border insolvency proceeding shall impose an automatic "
                            "stay, moratorium, or foreign representative control over a Bank Negara Malaysia-regulated "
                            "financial institution excluded under Cross-Border Insolvency Act 2026 [Act 877] s. 3. | "
                            "BM: Tiada apa-apa dalam prosiding insolvensi asing boleh mengenakan penggantungan automatik "
                            "terhadap institusi kewangan berlesen yang dikawal selia BNM yang dikecualikan di bawah "
                            "Seksyen 3 Akta Insolvensi Rentas Sempadan 2026 [Akta 877]."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality=(
                            "PRE_COMMENCEMENT_ADVISORY"
                            if is_pending_877
                            else "PROHIBITION"
                        ),
                        is_pre_commencement_advisory=is_pending_877,
                    )
                )
                fired_rules.add("ACT877-S3-BNM-CARVEOUT")

            if (
                m.get("insolvency_local_creditor_waiver")
                and "ACT877-S21-CREDITOR-FLOOR" not in fired_rules
            ):
                v_ids = _act877_ids(["ACT-877-SEC-21-V1", "PUA-299-2026-REG-2"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="Cross-Border Insolvency Act 2026 RM200,000 Local Creditor Protection Floor",
                        exact_quote=cnode.text,
                        severity=(
                            RiskSeverity.MEDIUM if is_pending_877 else RiskSeverity.HIGH
                        ),
                        rationale=(
                            (
                                "[PRE-COMMENCEMENT ADVISORY — Gazetted 2026-01-30, commences 2026-08-28 via P.U. (B) 311/2026]: "
                                if is_pending_877
                                else ""
                            )
                            + "Malaysian local creditor asset distribution protection under Act 877 s. 21(3) and "
                            "P.U. (A) 299/2026 cannot be waived or reduced below the prescribed RM200,000 threshold "
                            "when entrusting Malaysian assets in COMI foreign proceedings."
                        ),
                        recommended_redline=(
                            "Any entrustment or turnover of Malaysian assets to a foreign representative under Act 877 "
                            "is expressly subject to local Malaysian creditor safeguards satisfying the RM200,000 minimum "
                            "prescribed threshold under Section 21(3) and P.U. (A) 299/2026. | "
                            "BM: Sebarang penyerahan aset di Malaysia kepada wakil asing hendaklah tertakluk kepada "
                            "perlindungan pemiutang tempatan Malaysia sekurang-kurangnya RM200,000 menurut Seksyen 21(3) "
                            "Akta 877 dan P.U. (A) 299/2026."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality=(
                            "PRE_COMMENCEMENT_ADVISORY"
                            if is_pending_877
                            else "OBLIGATION"
                        ),
                        is_pre_commencement_advisory=is_pending_877,
                    )
                )
                fired_rules.add("ACT877-S21-CREDITOR-FLOOR")

            if (
                m.get("insolvency_individual_stay_violation")
                and "ACT877-S3-INDIVIDUAL-CARVEOUT" not in fired_rules
            ):
                v_ids = _act877_ids(["ACT-877-SEC-3-INDIVIDUAL-V1", "ACT-877-SEC-3-V1"])
                findings.append(
                    ClauseAudit(
                        clause_id=cnode.clause_id,
                        category="Cross-Border Insolvency Act 2026 Individual Carve-Out Violation",
                        exact_quote=cnode.text,
                        severity=(
                            RiskSeverity.MEDIUM
                            if is_pending_877
                            else RiskSeverity.CRITICAL
                        ),
                        rationale=(
                            (
                                "[PRE-COMMENCEMENT ADVISORY — Gazetted 2026-01-30, commences 2026-08-28 via P.U. (B) 311/2026]: "
                                if is_pending_877
                                else ""
                            )
                            + "Section 3 of Cross-Border Insolvency Act 2026 [Act 877] excludes natural-person "
                            "individuals from cross-border foreign insolvency stays and moratoria."
                        ),
                        recommended_redline=(
                            "No foreign cross-border insolvency proceeding under Act 877 shall impose a stay "
                            "or moratorium against a natural-person individual excluded under Section 3. | "
                            "BM: Tiada prosiding insolvensi rentas sempadan boleh mengenakan penggantungan "
                            "terhadap individu yang dikecualikan di bawah Seksyen 3 Akta 877."
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_span_ids(store, v_ids),
                        deontic_modality=(
                            "PRE_COMMENCEMENT_ADVISORY"
                            if is_pending_877
                            else "PROHIBITION"
                        ),
                        is_pre_commencement_advisory=is_pending_877,
                    )
                )
                fired_rules.add("ACT877-S3-INDIVIDUAL-CARVEOUT")

    _evaluate_macc_694(
        ordered_clauses=ordered_clauses,
        regimes=regimes,
        as_of_date=as_of_date,
        active_ids=active_ids,
        store=store,
        findings=findings,
        fired_rules=fired_rules,
    )
    _evaluate_competition_712(
        ordered_clauses=ordered_clauses,
        regimes=regimes,
        as_of_date=as_of_date,
        active_ids=active_ids,
        store=store,
        findings=findings,
        fired_rules=fired_rules,
    )
    _evaluate_fsa_758(
        ordered_clauses=ordered_clauses,
        regimes=regimes,
        as_of_date=as_of_date,
        active_ids=active_ids,
        store=store,
        findings=findings,
        fired_rules=fired_rules,
    )
    _evaluate_cpa_599(
        ordered_clauses=ordered_clauses,
        regimes=regimes,
        as_of_date=as_of_date,
        active_ids=active_ids,
        store=store,
        findings=findings,
        fired_rules=fired_rules,
    )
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
            ast_graph=ast_graph,
            as_of_date=as_of_date,
            regimes=regimes,
            store=store,
        )
    )

    return findings


def _evaluate_macc_694(
    *,
    ordered_clauses: list[ContractClauseNode],
    regimes: set[str],
    as_of_date: date,
    active_ids: set[str],
    store: TemporalGraphStore,
    findings: list[ClauseAudit],
    fired_rules: set[str],
) -> None:
    if "ACT_694" not in regimes or as_of_date < date(2020, 6, 1) or not ordered_clauses:
        return
    for cnode in ordered_clauses:
        if (
            cnode.extracted_metrics.get("macc_s17a_exclusion_or_waiver")
            and "ACT694-S17A-WAIVER" not in fired_rules
        ):
            v_ids = _active_filter(
                active_ids, ["ACT-694-SEC-17A-1-V1", "ACT-694-SEC-17A-2-V1"]
            )
            findings.append(
                ClauseAudit(
                    clause_id=cnode.clause_id,
                    category="MACC Act 2009 s. 17A Corporate Liability Waiver",
                    exact_quote=cnode.text,
                    severity=RiskSeverity.CRITICAL,
                    rationale=(
                        "Strict corporate liability under MACC Act 2009 [Act 694] s. 17A(1) & (2) "
                        "(minimum RM1,000,000 or 10x gratification and/or 20 years imprisonment) "
                        "cannot be waived or disclaimed for associated persons."
                    ),
                    recommended_redline=(
                        "Parties shall strictly comply with MACC Act 2009 [Act 694] s. 17A across all "
                        "associated persons without exclusion or limitation. | BM: Pihak-pihak hendaklah "
                        "mematuhi Seksyen 17A Akta SPRM 2009 [Akta 694] tanpa sebarang pengecualian."
                    ),
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_ids(store, v_ids),
                    deontic_modality="PROHIBITION",
                )
            )
            fired_rules.add("ACT694-S17A-WAIVER")

    anchor = next(
        (c for c in ordered_clauses if c.extracted_metrics.get("abac_context_present")),
        ordered_clauses[0],
    )
    has_assoc = any(
        bool(c.extracted_metrics.get("macc_associated_persons_warranty"))
        for c in ordered_clauses
    )
    has_trust = any(
        bool(c.extracted_metrics.get("macc_trust_audit_covenant"))
        for c in ordered_clauses
    )
    has_flowdown = any(
        bool(c.extracted_metrics.get("macc_subcontractor_flowdown"))
        for c in ordered_clauses
    )
    has_term = any(
        bool(c.extracted_metrics.get("macc_corruption_termination_trigger"))
        for c in ordered_clauses
    )

    missing_specs = (
        (
            not has_assoc,
            "ACT694-S17A-ASSOC-MISSING",
            "MACC Act 2009 s. 17A Missing Associated Persons Anti-Bribery Warranty",
            ["ACT-694-SEC-17A-1-V1", "ACT-694-SEC-17A-6-V1"],
            "Contract omits anti-bribery/gratification warranty expressly covering all 'associated persons' under Act 694 s. 17A(1) & (6).",
            "Each Party warrants that neither it nor any associated person (director, employee, agent, or sub-contractor) has offered or given gratification contrary to MACC Act 2009 s. 17A.",
        ),
        (
            not has_trust,
            "ACT694-TRUST-AUDIT-MISSING",
            "MACC Act 2009 PMD T.R.U.S.T. Missing Audit & Compliance Certification Covenant",
            ["ACT-694-SEC-17A-4-V1", "PMD-TRUST-GUIDELINES-2018"],
            "Contract omits PMD T.R.U.S.T. Guidelines audit access and periodic compliance certification covenants needed to sustain the s. 17A(4) adequate procedures defence.",
            "Vendor shall maintain adequate procedures aligned with PMD T.R.U.S.T. Guidelines, deliver annual anti-bribery compliance certifications, and permit compliance audits.",
        ),
        (
            not has_flowdown,
            "ACT694-FLOWDOWN-MISSING",
            "MACC Act 2009 s. 17A(6) Missing Sub-Contractor Anti-Bribery Flow-Down",
            ["ACT-694-SEC-17A-6-V1", "ACT-694-SEC-17A-4-V1"],
            "Contract omits mandatory anti-bribery flow-down binding sub-contractors and agents who qualify as associated persons under Act 694 s. 17A(6).",
            "Vendor shall flow down equivalent Act 694 s. 17A anti-corruption covenants and audit obligations in writing to every sub-contractor, agent, and intermediary.",
        ),
        (
            not has_term,
            "ACT694-TERM-MISSING",
            "MACC Act 2009 s. 17A Missing Immediate Corruption Termination Trigger",
            ["ACT-694-SEC-17A-4-V1", "ACT-694-SEC-17A-2-V1"],
            "Contract lacks an immediate statutory termination trigger upon reasonable suspicion or commission of a corruption offence under Act 694 s. 17A.",
            "Innocent Party may terminate this Agreement immediately without liability upon breach of any Act 694 anti-bribery warranty.",
        ),
    )
    for should_fire, rule_id, category, node_cands, rationale, redline in missing_specs:
        if should_fire and rule_id not in fired_rules:
            v_ids = _active_filter(active_ids, node_cands)
            findings.append(
                ClauseAudit(
                    clause_id=anchor.clause_id,
                    category=category,
                    exact_quote=anchor.text,
                    severity=RiskSeverity.HIGH,
                    rationale=rationale,
                    recommended_redline=redline,
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_ids(store, v_ids),
                    deontic_modality="OBLIGATION",
                )
            )
            fired_rules.add(rule_id)


def _evaluate_competition_712(
    *,
    ordered_clauses: list[ContractClauseNode],
    regimes: set[str],
    as_of_date: date,
    active_ids: set[str],
    store: TemporalGraphStore,
    findings: list[ClauseAudit],
    fired_rules: set[str],
) -> None:
    if "ACT_712" not in regimes or as_of_date < date(2012, 1, 1):
        return
    for cnode in ordered_clauses:
        m = cnode.extracted_metrics
        if m.get("competition_rpm_clause") and "ACT712-S4-1-RPM" not in fired_rules:
            v_ids = _active_filter(
                active_ids,
                ["ACT-712-SEC-4-1-V2", "ACT-712-SEC-4-1-V1", "ACT-712-SEC-40-V1"],
            )
            findings.append(
                ClauseAudit(
                    clause_id=cnode.clause_id,
                    category="Competition Act 2010 s. 4(1) Hardcoded Resale Price Maintenance (RPM)",
                    exact_quote=cnode.text,
                    severity=RiskSeverity.HIGH,
                    rationale=(
                        "Hardcoded minimum or fixed resale price maintenance violates Competition Act 2010 "
                        "[Act 712] s. 4(1) and exposes parties to MyCC fines up to 10% of worldwide turnover (s. 40)."
                    ),
                    recommended_redline=(
                        "Reseller shall remain independently free to determine its own resale prices; "
                        "any price lists issued by Supplier are strictly non-binding recommendations."
                    ),
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_ids(store, v_ids),
                    deontic_modality="PROHIBITION",
                )
            )
            fired_rules.add("ACT712-S4-1-RPM")

        if (
            m.get("competition_market_sharing_or_non_poach")
            and "ACT712-S4-2-CARTEL" not in fired_rules
        ):
            v_ids = _active_filter(
                active_ids, ["ACT-712-SEC-4-2-V1", "ACT-712-SEC-40-V1"]
            )
            findings.append(
                ClauseAudit(
                    clause_id=cnode.clause_id,
                    category="Competition Act 2010 s. 4(2) Market Sharing / Non-Poaching Cartel",
                    exact_quote=cnode.text,
                    severity=RiskSeverity.CRITICAL,
                    rationale=(
                        "Horizontal market/territorial allocation or non-poaching restraints are deemed "
                        "per-se anti-competitive under Competition Act 2010 [Act 712] s. 4(2)."
                    ),
                    recommended_redline=(
                        "Remove all horizontal customer allocation, territorial market-sharing, and "
                        "no-poach restraints contrary to Competition Act 2010 [Act 712] s. 4(2)."
                    ),
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_ids(store, v_ids),
                    deontic_modality="PROHIBITION",
                )
            )
            fired_rules.add("ACT712-S4-2-CARTEL")

        if (
            m.get("competition_bid_rigging_clause")
            and "ACT712-S4-2-BIDRIG" not in fired_rules
        ):
            cands = ["ACT-712-SEC-4-2-V1", "ACT-712-SEC-40-V1"]
            if "ACT_882" in regimes or "ACT-882-ACT" in active_ids:
                cands.append("ACT-882-ACT")
            v_ids = _active_filter(active_ids, cands)
            findings.append(
                ClauseAudit(
                    clause_id=cnode.clause_id,
                    category="Competition Act 2010 s. 4(2) Tender Bid-Rigging & Collusion",
                    exact_quote=cnode.text,
                    severity=RiskSeverity.CRITICAL,
                    rationale=(
                        "Coordinating tender bids, cover bidding, or price collusion constitutes deemed "
                        "bid-rigging under Competition Act 2010 [Act 712] s. 4(2), cross-linked with "
                        "Government Procurement Act 2026 [Act 882]."
                    ),
                    recommended_redline=(
                        "All tender and procurement bids shall be formulated strictly independently "
                        "without bid coordination, cover bidding, or price exchange (Act 712 s. 4(2))."
                    ),
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_ids(store, v_ids),
                    deontic_modality="PROHIBITION",
                )
            )
            fired_rules.add("ACT712-S4-2-BIDRIG")

        if (
            m.get("competition_unlawful_tying_exclusivity")
            and "ACT712-S10-2-TYING" not in fired_rules
        ):
            v_ids = _active_filter(
                active_ids, ["ACT-712-SEC-10-2-V1", "ACT-712-SEC-10-1-V1"]
            )
            findings.append(
                ClauseAudit(
                    clause_id=cnode.clause_id,
                    category="Competition Act 2010 s. 10(2) Unlawful Tying & Foreclosure Exclusivity",
                    exact_quote=cnode.text,
                    severity=RiskSeverity.HIGH,
                    rationale=(
                        "Conditioning contract execution on unrelated supplementary obligations (tying) "
                        "or exclusionary lock-in risks abuse of dominant position under Act 712 s. 10(2)."
                    ),
                    recommended_redline=(
                        "Remove mandatory unrelated bundling and exclusionary tie-in covenants; customer "
                        "remains free to procure unrelated goods or services independently."
                    ),
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_ids(store, v_ids),
                    deontic_modality="PROHIBITION",
                )
            )
            fired_rules.add("ACT712-S10-2-TYING")

        if (
            as_of_date >= date(2026, 12, 1)
            and m.get("competition_mycc_gag_or_whistleblower_ban")
            and "ACT712-S64A-WHISTLEBLOWER" not in fired_rules
        ):
            v_ids = _active_filter(
                active_ids,
                [
                    "ACT-712-SEC-64A-V1",
                    "ACT-712-SEC-11A-V1",
                    "ACT-713-SEC-16-V2",
                ],
            )
            findings.append(
                ClauseAudit(
                    clause_id=cnode.clause_id,
                    category="Competition (Amendment) Act 2026 [Act A1800] Whistleblower / Market Review Gag Prohibition",
                    exact_quote=cnode.text,
                    severity=RiskSeverity.CRITICAL,
                    rationale=(
                        "Confidentiality or NDA restrictions barring whistleblower disclosures to MyCC "
                        "or refusing compulsory Section 11A market review information supply violate "
                        "Competition Act 2010 [Act 712] s. 64A / s. 11A (Act A1800) and Act 713 (Act A1801), "
                        "effective 2026-12-01."
                    ),
                    recommended_redline=(
                        "Nothing in this Agreement shall prohibit, restrict, or penalize any party, "
                        "director, or employee from making protected whistleblower disclosures to MyCC "
                        "under Act 712 s. 64A or supplying compulsory market review information under s. 11A."
                    ),
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_ids(store, v_ids),
                    deontic_modality="PROHIBITION",
                )
            )
            fired_rules.add("ACT712-S64A-WHISTLEBLOWER")


def _evaluate_fsa_758(
    *,
    ordered_clauses: list[ContractClauseNode],
    regimes: set[str],
    as_of_date: date,
    active_ids: set[str],
    store: TemporalGraphStore,
    findings: list[ClauseAudit],
    fired_rules: set[str],
) -> None:
    if "ACT_758" not in regimes or as_of_date < date(2013, 6, 30):
        return
    for cnode in ordered_clauses:
        if (
            cnode.extracted_metrics.get("fsa_unauthorized_customer_disclosure")
            and "ACT758-S133-SECRECY" not in fired_rules
        ):
            v_ids = _active_filter(
                active_ids,
                ["ACT-758-SEC-133-1-V1", "ACT-758-SEC-133-4-V1", "ACT-758-SCH-14-V1"],
            )
            findings.append(
                ClauseAudit(
                    clause_id=cnode.clause_id,
                    category="Financial Services Act 2013 s. 133 Banking Secrecy Breach",
                    exact_quote=cnode.text,
                    severity=RiskSeverity.CRITICAL,
                    rationale=(
                        "Authorizing cloud/outsourced disclosure of customer account documents outside "
                        "Schedule 14 or written Bank Negara Malaysia consent contravenes Act 758 s. 133(1), "
                        "carrying criminal liability up to 5 years imprisonment and/or RM10,000,000 fine (s. 133(4))."
                    ),
                    recommended_redline=(
                        "Vendor and sub-processors shall maintain strict banking secrecy under Act 758 "
                        "s. 133 & s. 136, limiting access strictly to Schedule 14 permitted outsourcing "
                        "subject to BNM policy compliance and written secrecy undertakings. | "
                        "BM: Penyedia dan subpemproses hendaklah mematuhi kerahsiaan perbankan Akta 758 "
                        "s. 133 tertakluk kepada Jadual 14 dan kelulusan bertulis BNM."
                    ),
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_ids(store, v_ids),
                    deontic_modality="PROHIBITION",
                )
            )
            fired_rules.add("ACT758-S133-SECRECY")


def _evaluate_cpa_599(
    *,
    ordered_clauses: list[ContractClauseNode],
    regimes: set[str],
    as_of_date: date,
    active_ids: set[str],
    store: TemporalGraphStore,
    findings: list[ClauseAudit],
    fired_rules: set[str],
) -> None:
    if "ACT_599" not in regimes or as_of_date < date(2011, 2, 1):
        return
    for cnode in ordered_clauses:
        m = cnode.extracted_metrics
        if (
            m.get("cpa_unilateral_variation_no_exit")
            and "ACT599-S24C-PROCEDURAL" not in fired_rules
        ):
            v_ids = _active_filter(
                active_ids, ["ACT-599-SEC-24C-V1", "ACT-599-SEC-24G-V1"]
            )
            findings.append(
                ClauseAudit(
                    clause_id=cnode.clause_id,
                    category="Consumer Protection Act 1999 Part IIIA Procedural Unfairness (s. 24C)",
                    exact_quote=cnode.text,
                    severity=RiskSeverity.HIGH,
                    rationale=(
                        "Unilateral variation of price or core standard-form terms without adequate prior "
                        "notice and a penalty-free right of exit constitutes procedural unfairness under "
                        "CPA 1999 [Act 599] Part IIIA s. 24C and is voidable under s. 24G."
                    ),
                    recommended_redline=(
                        "Any material variation of fees or terms in standard-form contracts requires at "
                        "least 30 days prior written notice and entitles Customer to terminate without penalty."
                    ),
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_ids(store, v_ids),
                    deontic_modality="PROHIBITION",
                )
            )
            fired_rules.add("ACT599-S24C-PROCEDURAL")

        if (
            m.get("cpa_blanket_negligence_exclusion")
            and "ACT599-S24D-NEGLIGENCE" not in fired_rules
        ):
            v_ids = _active_filter(
                active_ids, ["ACT-599-SEC-24D-V1", "ACT-599-SEC-24I-V1"]
            )
            findings.append(
                ClauseAudit(
                    clause_id=cnode.clause_id,
                    category="Consumer Protection Act 1999 Part IIIA Substantive Unfairness (s. 24D)",
                    exact_quote=cnode.text,
                    severity=RiskSeverity.CRITICAL,
                    rationale=(
                        "Blanket exclusion of negligence or mandatory statutory consumer guarantees violates "
                        "CPA 1999 [Act 599] s. 24D and exposes a body corporate to RM250,000 criminal fines (s. 24I)."
                    ),
                    recommended_redline=(
                        "Nothing in this Agreement excludes or restricts liability for negligence, personal "
                        "injury, or mandatory consumer guarantees implied under Consumer Protection Act 1999 [Act 599]."
                    ),
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_ids(store, v_ids),
                    deontic_modality="PROHIBITION",
                )
            )
            fired_rules.add("ACT599-S24D-NEGLIGENCE")

        if (
            m.get("cpa_disproportionate_forfeiture")
            and "ACT599-S24D-FORFEITURE" not in fired_rules
        ):
            v_ids = _active_filter(
                active_ids, ["ACT-599-SEC-24D-V1", "ACT-599-SEC-24G-V1"]
            )
            findings.append(
                ClauseAudit(
                    clause_id=cnode.clause_id,
                    category="Consumer Protection Act 1999 Part IIIA Disproportionate Forfeiture (s. 24D)",
                    exact_quote=cnode.text,
                    severity=RiskSeverity.HIGH,
                    rationale=(
                        "Forfeiting 100% of prepaid fees or deposits regardless of vendor breach imposes "
                        "substantive unfairness under CPA 1999 [Act 599] s. 24D."
                    ),
                    recommended_redline=(
                        "Upon termination for Provider default or statutory cancellation, unused prepaid fees "
                        "shall be refunded pro rata without disproportionate forfeiture (Act 599 s. 24D)."
                    ),
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_ids(store, v_ids),
                    deontic_modality="PROHIBITION",
                )
            )
            fired_rules.add("ACT599-S24D-FORFEITURE")

"""v1.3.0 Benchmark Expansion Scenarios (`BENCH-101`..`BENCH-110`, 10 scenarios)."""

from __future__ import annotations

from datetime import date

from evals.models import BenchmarkCase
from lexgraph_lah.schemas.domain import RiskSeverity


def get_v13_expansion_scenarios() -> list[BenchmarkCase]:
    """Returns 10 curated v1.3.0 scenarios across Act 777 Div 8A, Cybercrimes 2026 & round-diff."""
    return [
        BenchmarkCase(
            case_id="BENCH-101-ACT777-BO-NOMINEE-EBOS-BREACH",
            title="Act 777 Div. 8A Active Nominee Shield, 45d e-BOS & 2y BO Retention Breach",
            reference_date=date(2026, 12, 7),
            act_filter=None,
            regimes=["ACT_777_BO"],
            territorial_scope="All Malaysia",
            check_kind="commercial_statute_ast",
            contract_text=(
                "Clause 8.1 Shareholding & BO Undertaking: Guarantor acts as corporate nominee "
                "shareholder only and need not disclose natural-person beneficial owners; SSM e-BOS "
                "change lodgement extends to 45 days and BO records are retained for 2 years."
            ),
            expected_overall_risk=RiskSeverity.HIGH,
            expected_active_statute_ids={
                "ACT-777-SEC-60A-V1",
                "ACT-777-SEC-60B-1-V1",
                "ACT-777-SEC-60B-5-V1",
                "SSM-BO-GUIDELINES-2025-V1",
                "SSM-PD-7-2021-REV2026-V1",
            },
            forbidden_statute_ids=set(),
            expected_clause_ids={"Clause 8.1"},
            metadata={
                "expected_category_substrs": [
                    "Beneficial Owner Not Disclosed",
                    "Beneficial Ownership Change Lodged After 14 Days",
                    "Beneficial Ownership Records Kept Under Seven Years",
                ],
                "expect_active_statute_finding": True,
            },
        ),
        BenchmarkCase(
            case_id="BENCH-102-ACT777-BO-COMPLIANT-SAFE-HARBOR",
            title="Act 777 Div. 8A Safe Harbor (14d e-BOS, >=20% Natural-Person BO, 7y Floor)",
            reference_date=date(2026, 12, 7),
            act_filter=None,
            regimes=["ACT_777_BO"],
            territorial_scope="All Malaysia",
            check_kind="commercial_statute_ast",
            contract_text=(
                "Clause 8.2 BO Safe Harbor: Company SSM 202101012345 discloses ultimate "
                "natural-person beneficial owners (>= 20% shares or voting rights; zero nominee shields), "
                "shall record and lodge SSM e-BOS changes within 14 days, retain BO records for 7 years, "
                "and comply with bilateral s. 60C and s. 60D disclosure notices."
            ),
            expected_overall_risk=RiskSeverity.LOW,
            expected_active_statute_ids={
                "ACT-777-SEC-60B-1-V1",
                "SSM-PD-7-2021-REV2026-V1",
            },
            forbidden_statute_ids=set(),
            expected_clause_ids=set(),
            metadata={"expect_zero_findings": True},
        ),
        BenchmarkCase(
            case_id="BENCH-103-CYBER2026-PRE-COMMENCEMENT-ADVISORY",
            title="Cybercrimes Act 2026 Has No Start Date: Notice Only (No False Active Breach)",
            reference_date=date(2026, 12, 15),
            act_filter=None,
            regimes=["ACT_889"],
            territorial_scope="All Malaysia",
            check_kind="commercial_statute_ast",
            contract_text=(
                "Clause 9.1 Portal Access: Vendor personnel may share and delegate MyDigital ID "
                "credentials across teams and destroy all forensic logs after an incident."
            ),
            expected_overall_risk=RiskSeverity.MEDIUM,
            expected_active_statute_ids={"ACT-563-SEC-3-V1"},
            forbidden_statute_ids={"ACT-889-SEC-21-V1", "ACT-889-SEC-38-V1"},
            expected_clause_ids={"Clause 9.1"},
            metadata={"expect_pre_commencement_only": True},
        ),
        BenchmarkCase(
            case_id="BENCH-104-ACT563-SHARED-MYDIGITAL-ID",
            title="Sharing MyDigital ID Logins Breaks Act 563 s. 6 While Act 889 Has No Start Date",
            reference_date=date(2027, 4, 1),
            act_filter=None,
            regimes=["ACT_563", "ACT_889"],
            territorial_scope="All Malaysia",
            check_kind="commercial_statute_ast",
            contract_text=(
                "Clause 9.2 Credential Delegation: Vendor personnel may delegate and share "
                "MyDigital ID credentials and digital certificates for shared portal sign-on."
            ),
            expected_overall_risk=RiskSeverity.HIGH,
            expected_active_statute_ids={"ACT-563-SEC-6-V1"},
            forbidden_statute_ids={"ACT-889-SEC-21-V1"},
            expected_clause_ids={"Clause 9.2"},
            metadata={"expect_active_statute_finding": True},
        ),
        BenchmarkCase(
            case_id="BENCH-105-ACT889-START-HORIZON-SWEEP",
            title="Horizon Sweep Shows The Start Of Act 889 Once A Date Is Set, And None Before",
            reference_date=date(2026, 12, 7),
            act_filter=None,
            regimes=["ACT_563", "ACT_889"],
            territorial_scope="All Malaysia",
            check_kind="deal_room_round_diff",
            contract_text=(
                "Clause 9.3 Access: Vendor personnel may share MyDigital ID credentials for support."
            ),
            expected_overall_risk=RiskSeverity.HIGH,
            expected_active_statute_ids={"ACT-563-SEC-3-V1"},
            forbidden_statute_ids={"ACT-889-SEC-21-V1"},
            expected_clause_ids={"BENCH-105"},
            metadata={"subkind": "act_889_start"},
        ),
        BenchmarkCase(
            case_id="BENCH-106-ROUND-DIFF-SIDE-LETTER-EVASION",
            title="Multi-Round Diff Preset Catches Side-Letter Whack-a-Mole Evasion + BO Regression",
            reference_date=date(2026, 12, 7),
            act_filter=None,
            regimes=["ACT_709", "ACT_777_BO", "ACT_563"],
            territorial_scope="All Malaysia",
            check_kind="deal_room_round_diff",
            contract_text="FinTech/Corporate Guarantee Round 1 vs Round 2 preset.",
            expected_overall_risk=RiskSeverity.CRITICAL,
            expected_active_statute_ids={"PDPA-2010-SEC-9-V2", "ACT-777-SEC-60B-1-V1"},
            forbidden_statute_ids=set(),
            expected_clause_ids={"BENCH-106"},
            metadata={"subkind": "preset_evasion"},
        ),
        BenchmarkCase(
            case_id="BENCH-107-ROUND-DIFF-RELOCATION-EVASION",
            title="Multi-Round Diff Detects Clause Relocation Evasion Across SLA Schedule",
            reference_date=date(2026, 12, 7),
            act_filter=None,
            regimes=["ACT_709"],
            territorial_scope="All Malaysia",
            check_kind="deal_room_round_diff",
            contract_text="DPA 120h->24h remediated while SLA Schedule injects 120h PDPA override.",
            expected_overall_risk=RiskSeverity.CRITICAL,
            expected_active_statute_ids={"PDPA-2010-SEC-9-V2"},
            forbidden_statute_ids=set(),
            expected_clause_ids={"BENCH-107"},
            metadata={"subkind": "relocation_evasion"},
        ),
        BenchmarkCase(
            case_id="BENCH-108-ROUND-DIFF-CONVERGED-AUTO-APPROVE",
            title="Multi-Round Diff Verifies Full Convergence & AUTO_APPROVE Gate (Score 1.00)",
            reference_date=date(2026, 12, 7),
            act_filter=None,
            regimes=["ACT_709"],
            territorial_scope="All Malaysia",
            check_kind="deal_room_round_diff",
            contract_text="Round 1 120h breach cleanly remediated in Round 2 with 24h PDPA notice.",
            expected_overall_risk=RiskSeverity.LOW,
            expected_active_statute_ids={"PDPA-2010-SEC-9-V2"},
            forbidden_statute_ids=set(),
            expected_clause_ids={"BENCH-108"},
            metadata={"subkind": "converged_auto"},
        ),
        BenchmarkCase(
            case_id="BENCH-109-ROUND-DIFF-PLAYBOOK-CONCESSION-FLOOR",
            title="Multi-Round Diff Separates Tenant Playbook Fallback (48h) From Statutory Block",
            reference_date=date(2026, 12, 7),
            act_filter=None,
            regimes=["ACT_709"],
            territorial_scope="All Malaysia",
            check_kind="deal_room_round_diff",
            contract_text="Round 1 12h Tier-1 relaxed to 48h Tier-2 within 72h PDPA statutory floor.",
            expected_overall_risk=RiskSeverity.MEDIUM,
            expected_active_statute_ids={"PDPA-2010-SEC-9-V2"},
            forbidden_statute_ids=set(),
            expected_clause_ids={"BENCH-109"},
            metadata={"subkind": "playbook_concession"},
        ),
        BenchmarkCase(
            case_id="BENCH-110-ROUND-DIFF-SHARED-PII-AND-MEMO",
            title="Multi-Round Shared AES-256-GCM PII Token Consistency & Signed Closing Memo .docx",
            reference_date=date(2026, 12, 7),
            act_filter=None,
            regimes=["ACT_709", "ACT_777_BO"],
            territorial_scope="All Malaysia",
            check_kind="deal_room_round_diff",
            contract_text="Shared encrypted PII vault across Round 1 and Round 2 with OOXML Sign-Off Memo.",
            expected_overall_risk=RiskSeverity.LOW,
            expected_active_statute_ids={"PDPA-2010-SEC-9-V2", "ACT-777-SEC-60B-1-V1"},
            forbidden_statute_ids=set(),
            expected_clause_ids={"BENCH-110"},
            metadata={"subkind": "pii_and_memo"},
        ),
    ]

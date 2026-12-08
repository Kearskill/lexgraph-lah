"""Boundary & mutation-killing checks for `concession_margins` and `signoff_gate`."""

from __future__ import annotations

from datetime import date

from lexgraph_lah.deal_room.concession_margins import (
    compute_clause_concession_headroom,
    compute_concession_margins,
)
from lexgraph_lah.deal_room.round_diff_models import (
    ClauseRoundDelta,
    ConcessionMargin,
    EvasionWitness,
    PersistedClauseSnapshot,
)
from lexgraph_lah.deal_room.round_diff_snapshots import RoundPacketView
from lexgraph_lah.deal_room.signoff_gate import SignOffMatrixResolver
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.schemas.domain import ClauseAudit, DealRoomConflict, RiskSeverity


def test_concession_margins_and_signoff_gate_boundaries() -> None:
    env = DeonticEnvelopeResolver().resolve(["ACT_709"], date(2026, 9, 15))
    # Clause headroom: notice (BREACHED, PREFERRED exact boundary, WITHIN_FLOOR) & e-BOS
    for metrics_arg, env_arg, pref_h, exp_status in (
        ({"incident_notice_max_hours": 96.0}, env, None, "BREACHED"),
        ({"incident_notice_max_hours": 48.0}, env, 48.0, "PREFERRED"),
        ({"incident_notice_max_hours": 60.0}, env, 48.0, "WITHIN_FLOOR"),
        ({"incident_notice_max_hours": 72.0}, env, None, "WITHIN_FLOOR"),
        ({"ebos_lodgement_max_days": 14.0}, env, None, "WITHIN_FLOOR"),
        ({"ebos_lodgement_max_days": 20.0}, None, None, "BREACHED"),
    ):
        hr_out = compute_clause_concession_headroom(
            metrics=metrics_arg, envelope=env_arg, preferred_hours=pref_h
        )
        assert hr_out is not None and hr_out["status"] == exp_status
    assert compute_clause_concession_headroom(metrics={}, envelope=env) is None

    # Full compute_concession_margins across max_cap, min_floor, liability_cap_myr, pct==25.0, hr==0
    base_view = RoundPacketView(
        packet_id="PKT-BASE",
        analyzed_docs=[],
        snapshots=[
            PersistedClauseSnapshot(
                doc_id="MSA",
                doc_role="MSA",
                clause_id="C1",
                scrubbed_text="t0",
                ast_fingerprint="f0",
                liability_cap_myr=800_000.0,
                extracted_metrics={"incident_notice_max_hours": 72.0},
            )
        ],
    )
    inc = RoundPacketView(
        packet_id="PKT-INC",
        analyzed_docs=[],
        snapshots=[
            PersistedClauseSnapshot(
                doc_id="MSA",
                doc_role="MSA",
                clause_id="C1",
                scrubbed_text="t",
                ast_fingerprint="f1",
                liability_cap_myr=1_000_000.0,
                extracted_metrics={
                    "incident_notice_max_hours": 54.0,
                    "ebos_lodgement_max_days": 14.0,
                    "bo_retention_min_years": 8.75,
                },
            ),
            PersistedClauseSnapshot(
                doc_id="DPA",
                doc_role="DPA",
                clause_id="C2",
                scrubbed_text="t2",
                ast_fingerprint="f2",
                liability_cap_myr=500_000.0,
                extracted_metrics={
                    "incident_notice_max_hours": 60.0,
                    "bo_retention_min_years": 6.0,
                },
            ),
            PersistedClauseSnapshot(
                doc_id="SOW",
                doc_role="SOW_PRICING",
                clause_id="C3",
                scrubbed_text="t3",
                ast_fingerprint="f3",
                liability_cap_myr=100.0,
                extracted_metrics={},
            ),
        ],
    )
    margins = compute_concession_margins(
        base_view, inc, envelope=env, regimes=["ACT_709", "ACT_777_BO"]
    )
    by_key = {(m.doc_id, m.metric_key): m for m in margins}
    assert by_key[("MSA", "incident_notice_max_hours")].status == "WITHIN_PREFERRED"
    assert by_key[("MSA", "incident_notice_max_hours")].preferred_value == 36.0
    assert by_key[("MSA", "incident_notice_max_hours")].baseline_value == 72.0
    assert by_key[("MSA", "ebos_lodgement_max_days")].status == "AT_FLOOR"
    assert by_key[("MSA", "bo_retention_min_years")].status == "WITHIN_PREFERRED"
    assert by_key[("MSA", "bo_retention_min_years")].preferred_value == 7.0
    assert by_key[("MSA", "liability_cap_myr")].status == "AT_FLOOR"
    assert by_key[("MSA", "liability_cap_myr")].preferred_value == 1_000_000.0
    assert by_key[("MSA", "liability_cap_myr")].baseline_value == 800_000.0
    assert by_key[("DPA", "incident_notice_max_hours")].status == "WITHIN_FALLBACK"
    assert by_key[("DPA", "bo_retention_min_years")].status == "BREACHED_FLOOR"
    assert by_key[("DPA", "liability_cap_myr")].status == "BREACHED_FLOOR"
    assert ("SOW", "liability_cap_myr") not in by_key

    # SignOffMatrixResolver full branch coverage
    deltas = [
        ClauseRoundDelta(
            delta_id="D1",
            doc_id="MSA",
            doc_role="MSA",
            clause_id="C1",
            classification="CONVERGED_COMPLIANT",
            severity=RiskSeverity.LOW,
            summary="PDPA 709 OK",
            breach_keys=["ACT_709"],
        ),
        ClauseRoundDelta(
            delta_id="D2",
            doc_id="MSA",
            doc_role="MSA",
            clause_id="C2",
            classification="PLAYBOOK_CONCESSION_WITHIN_FLOOR",
            severity=RiskSeverity.MEDIUM,
            summary="Playbook exception ACT_709",
            breach_keys=["ACT_709"],
            statutory_node_ids=["PDPA-2010-SEC-9-V2"],
        ),
        ClauseRoundDelta(
            delta_id="D3",
            doc_id="MSA",
            doc_role="MSA",
            clause_id="C3",
            classification="STALLED_UNRESOLVED",
            severity=RiskSeverity.HIGH,
            summary="Stalled mandatory BNM breach",
            breach_keys=["BNM"],
            deontic_modality="OBLIGATION",
        ),
        ClauseRoundDelta(
            delta_id="D4",
            doc_id="MSA",
            doc_role="MSA",
            clause_id="C4",
            classification="STALLED_UNRESOLVED",
            severity=RiskSeverity.LOW,
            summary="MOSTI AIGE voluntary note",
            deontic_modality="VOLUNTARY_GUIDELINE",
        ),
        ClauseRoundDelta(
            delta_id="D5",
            doc_id="MSA",
            doc_role="MSA",
            clause_id="C5",
            classification="CROSS_DOCUMENT_EVASION",
            severity=RiskSeverity.CRITICAL,
            summary="Evasion",
        ),
    ]
    margins_so = [
        ConcessionMargin(
            metric_key="incident_notice_max_hours",
            regime_id="ACT_709",
            doc_id="DPA",
            clause_id="C1",
            unit="hours",
            direction="max_cap",
            current_value=54.0,
            statutory_floor=72.0,
            concession_headroom=18.0,
            headroom_pct=25.0,
            status="WITHIN_PREFERRED",
        ),
        ConcessionMargin(
            metric_key="incident_notice_max_hours",
            regime_id="BNM_RMIT",
            doc_id="DPA",
            clause_id="C2",
            unit="hours",
            direction="max_cap",
            current_value=0.75,
            statutory_floor=1.0,
            concession_headroom=0.25,
            headroom_pct=25.0,
            status="WITHIN_PREFERRED",
        ),
        ConcessionMargin(
            metric_key="ebos_lodgement_max_days",
            regime_id="ACT_777_BO",
            doc_id="MSA",
            clause_id="C3",
            unit="days",
            direction="max_cap",
            current_value=11.0,
            statutory_floor=14.0,
            concession_headroom=3.0,
            headroom_pct=21.43,
            status="WITHIN_FALLBACK",
        ),
    ]
    conflicts = [
        DealRoomConflict(
            conflict_id="CF-1",
            conflict_type="DEFINED_TERM_DRIFT",
            severity=RiskSeverity.HIGH,
            source_doc_id="MSA",
            target_doc_id="DPA",
            description="BNM RMiT definition mismatch",
            remediation_en="Align",
            remediation_bm="Selaras",
        )
    ]
    advisories = [
        ClauseAudit(
            clause_id="A1",
            category="MOSTI AIGE",
            exact_quote="q",
            severity=RiskSeverity.LOW,
            rationale="r",
            recommended_redline="rec",
            deontic_modality="VOLUNTARY_GUIDELINE",
            is_voluntary_guideline=True,
        )
    ]
    ev_w = [
        EvasionWitness(
            witness_id="EV-1",
            evasion_kind="SPLIT_CONSIDERATION",
            breach_key="ACT_53",
            remediated_doc_id="MSA",
            remediated_clause_id="C1",
            evading_doc_id="SOW",
            evading_clause_id="C9",
            explanation="split",
        )
    ]
    mat = SignOffMatrixResolver().resolve(
        deltas=deltas,
        evasion_witnesses=ev_w,
        advisories=advisories,
        concession_margins=margins_so,
        incoming_conflicts=conflicts,
    )
    assert mat.is_hard_blocked is True
    assert mat.can_execute is False
    assert set(mat.required_authorities) >= {
        "HARD_BLOCK_STATUTORY_FLOOR",
        "DPO_ACT_709",
        "BNM_RMIT_RISK",
        "COMPANY_SECRETARY_ACT_777",
        "GENERAL_COUNSEL_PLAYBOOK_EXCEPTION",
    }
    req_by_auth = {r.authority: r.status for r in mat.requirements}
    assert req_by_auth["HARD_BLOCK_STATUTORY_FLOOR"] == "BLOCKED"
    assert req_by_auth["DPO_ACT_709"] == "REQUIRED"

    # Isolated boundary checks on margin tightness, voluntary delta, advisories-only
    resolver = SignOffMatrixResolver()
    assert (
        resolver.resolve(
            deltas=[deltas[3]],
            evasion_witnesses=[],
            advisories=[],
            concession_margins=[],
            incoming_conflicts=[],
        ).auto_approved
        is True
    )
    adv_only = resolver.resolve(
        deltas=[],
        evasion_witnesses=[],
        advisories=advisories,
        concession_margins=[],
        incoming_conflicts=[],
    )
    assert adv_only.is_hard_blocked is False
    assert adv_only.can_execute is True
    assert adv_only.auto_approved is False
    assert adv_only.required_authorities == ["GENERAL_COUNSEL_PLAYBOOK_EXCEPTION"]

    for m_tight, m_loose, expected_auth in (
        (
            margins_so[0],
            margins_so[0].model_copy(update={"headroom_pct": 25.01}),
            "DPO_ACT_709",
        ),
        (
            margins_so[1],
            margins_so[1].model_copy(update={"concession_headroom": 0.26}),
            "BNM_RMIT_RISK",
        ),
        (
            margins_so[2],
            margins_so[2].model_copy(update={"concession_headroom": 3.01}),
            "COMPANY_SECRETARY_ACT_777",
        ),
    ):
        r_tight = resolver.resolve(
            deltas=[],
            evasion_witnesses=[],
            advisories=[],
            concession_margins=[m_tight],
            incoming_conflicts=[],
        )
        r_loose = resolver.resolve(
            deltas=[],
            evasion_witnesses=[],
            advisories=[],
            concession_margins=[m_loose],
            incoming_conflicts=[],
        )
        assert expected_auth in r_tight.required_authorities
        assert r_loose.auto_approved is True

    # Kill signoff_gate bool/cmp mutants on DIRECT_DEONTIC_REGRESSION, CONVERGED_COMPLIANT, conflicts
    reg_only = resolver.resolve(
        deltas=[
            ClauseRoundDelta(
                delta_id="DR-1",
                doc_id="MSA",
                doc_role="MSA",
                clause_id="C9",
                classification="DIRECT_DEONTIC_REGRESSION",
                severity=RiskSeverity.HIGH,
                summary="Regression",
            )
        ],
        evasion_witnesses=[],
        advisories=[],
        concession_margins=[],
        incoming_conflicts=[],
    )
    assert reg_only.is_hard_blocked is True

    pb_mandatory = resolver.resolve(
        deltas=[
            ClauseRoundDelta(
                delta_id="PB-1",
                doc_id="MSA",
                doc_role="MSA",
                clause_id="C10",
                classification="PLAYBOOK_CONCESSION_WITHIN_FLOOR",
                severity=RiskSeverity.MEDIUM,
                summary="Playbook neutral concession",
                deontic_modality="OBLIGATION",
            )
        ],
        evasion_witnesses=[],
        advisories=[],
        concession_margins=[],
        incoming_conflicts=[],
    )
    assert pb_mandatory.is_hard_blocked is False

    conv_only = resolver.resolve(
        deltas=[
            ClauseRoundDelta(
                delta_id="CV-1",
                doc_id="MSA",
                doc_role="MSA",
                clause_id="C11",
                classification="CONVERGED_COMPLIANT",
                severity=RiskSeverity.LOW,
                summary="PDPA 709 OK",
                breach_keys=["ACT_709"],
                deontic_modality="OBLIGATION",
            )
        ],
        evasion_witnesses=[],
        advisories=[],
        concession_margins=[],
        incoming_conflicts=[],
    )
    assert conv_only.auto_approved is True

    for c_type, desc, exp_auth in (
        ("DEFINED_TERM_DRIFT", "General conflict", "DPO_ACT_709"),
        ("PRECEDENCE_INVERSION", "PDPA scope", "DPO_ACT_709"),
        ("PRECEDENCE_INVERSION", "Clause 709", "DPO_ACT_709"),
        ("PRECEDENCE_INVERSION", "BNM guideline", "BNM_RMIT_RISK"),
        ("PRECEDENCE_INVERSION", "RMiT control", "BNM_RMIT_RISK"),
    ):
        c_mat = resolver.resolve(
            deltas=[],
            evasion_witnesses=[],
            advisories=[],
            concession_margins=[],
            incoming_conflicts=[
                DealRoomConflict(
                    conflict_id="CF-X",
                    conflict_type=c_type,  # type: ignore[arg-type]
                    severity=RiskSeverity.HIGH,
                    source_doc_id="MSA",
                    target_doc_id="DPA",
                    description=desc,
                    remediation_en="Fix",
                    remediation_bm="Baiki",
                )
            ],
        )
        assert exp_auth in c_mat.required_authorities

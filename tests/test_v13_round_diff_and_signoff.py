"""Unit tests for DealRoomRoundDiffSolver, evasion critic, PII isomorphism & SignOffMatrix."""

from __future__ import annotations

from datetime import date

from lexgraph_lah.deal_room.models import DealRoomDocumentInput
from lexgraph_lah.deal_room.round_diff import DealRoomRoundDiffSolver
from lexgraph_lah.deal_room.round_diff_presets import (
    get_fintech_corguar_round_diff_preset,
)
from lexgraph_lah.deal_room.signoff_gate import SignOffMatrixResolver
from lexgraph_lah.middleware.pii_scrubber import EncryptedPIISessionStore
from lexgraph_lah.schemas.domain import DealRoomConflict, RiskSeverity


def test_fintech_corguar_preset_evasion_regression_and_ablation() -> None:
    preset = get_fintech_corguar_round_diff_preset()
    pii_store = EncryptedPIISessionStore()
    solver = DealRoomRoundDiffSolver(pii_store=pii_store)
    rep1 = solver.diff(
        preset.baseline_documents or [],
        preset.incoming_documents or [],
        as_of_date=preset.as_of_date,
        regimes=preset.regimes,
        tenant_id="tenant-v13",
        audit_session_id="sess-preset-1",
        record_telemetry=False,
    )
    rep2 = solver.diff(
        preset.baseline_documents or [],
        preset.incoming_documents or [],
        as_of_date=preset.as_of_date,
        regimes=preset.regimes,
        tenant_id="tenant-v13",
        audit_session_id="sess-preset-1",
        record_telemetry=False,
    )
    assert rep1.telemetry.total_tokens == 0
    assert rep1.telemetry.estimated_cost_usd == 0.0
    assert rep1.summary_counts["CROSS_DOCUMENT_EVASION"] >= 1
    assert rep1.summary_counts["DIRECT_DEONTIC_REGRESSION"] >= 1
    assert any(
        w.remediated_doc_id == "FIN-2-DPA" and w.evading_doc_id == "FIN-4-SIDE-LETTER"
        for w in rep1.evasion_witnesses
    )
    # Shared MyDigital ID logins break the Computer Crimes Act 1997, which is in force.
    assert any("ACT-563-SEC-6-V1" in d.statutory_node_ids for d in rep1.clause_deltas)
    assert rep1.signoff_matrix.is_hard_blocked is True
    assert not rep1.signoff_matrix.can_execute
    assert "HARD_BLOCK_STATUTORY_FLOOR" in rep1.signoff_matrix.required_authorities
    assert "COMPANY_SECRETARY_ACT_777" in rep1.signoff_matrix.required_authorities
    assert [d.classification for d in rep1.clause_deltas] == [
        d.classification for d in rep2.clause_deltas
    ]
    assert rep1.convergence_score == rep2.convergence_score

    abl = solver.diff(
        preset.baseline_documents or [],
        preset.incoming_documents or [],
        as_of_date=preset.as_of_date,
        regimes=preset.regimes,
        ablate_precedence_dag=True,
        record_telemetry=False,
    )
    assert abl.evasion_witnesses == []


def test_five_round_delta_classifications_and_shared_pii_tokens() -> None:
    pii_store = EncryptedPIISessionStore()
    solver = DealRoomRoundDiffSolver(pii_store=pii_store)
    r1 = [
        DealRoomDocumentInput(
            doc_id="MSA-1",
            doc_role="MSA",
            raw_text=(
                "Clause 1 Parties: Company SSM 202101012345 TIN IG12345678010 NRIC 900101-14-5521 "
                "email legal@myco.example.my breach notice 120 hours."
            ),
        ),
        DealRoomDocumentInput(
            doc_id="DPA-1",
            doc_role="DPA",
            raw_text="Clause 1 PDPA: NRIC 900101-14-5521 breach notice within 12 hours.",
        ),
        DealRoomDocumentInput(
            doc_id="CORG-1",
            doc_role="CORPORATE_GUARANTEE",
            raw_text="Clause 1 BO: Company 202101012345 lodges SSM e-BOS within 30 days.",
        ),
    ]
    r2 = [
        DealRoomDocumentInput(
            doc_id="MSA-1",
            doc_role="MSA",
            raw_text=(
                "Clause 1 Parties: Company SSM 202101012345 TIN IG12345678010 NRIC 900101-14-5521 "
                "email legal@myco.example.my breach notice within 24 hours under Act 709."
            ),
        ),
        DealRoomDocumentInput(
            doc_id="DPA-1",
            doc_role="DPA",
            raw_text="Clause 1 PDPA: NRIC 900101-14-5521 breach notice within 48 hours.",
        ),
        r1[2],
    ]
    rep = solver.diff(
        r1,
        r2,
        as_of_date=date(2026, 12, 7),
        regimes=["ACT_709", "ACT_777_BO"],
        tenant_id="tenant-pii",
        audit_session_id="sess-pii-match",
        record_telemetry=False,
    )
    classes = {d.classification for d in rep.clause_deltas}
    assert "CONVERGED_COMPLIANT" in classes
    assert "PLAYBOOK_CONCESSION_WITHIN_FLOOR" in classes
    assert "STALLED_UNRESOLVED" in classes
    assert rep.pii_token_consistency_verified is True
    for raw in (
        "900101-14-5521",
        "202101012345",
        "IG12345678010",
        "legal@myco.example.my",
    ):
        assert all(
            raw not in d.baseline_excerpt and raw not in d.incoming_excerpt
            for d in rep.clause_deltas
        )
    vault_map = pii_store.load_session(
        tenant_id="tenant-pii", audit_session_id="sess-pii-match"
    )
    assert vault_map is not None
    tok_blob = " ".join(vault_map.keys())
    assert "[MYKAD_01]" in tok_blob and "[SSM_REG_01]" in tok_blob


def test_signoff_gate_auto_approve_and_conflict_hard_block() -> None:
    clean = SignOffMatrixResolver().resolve(
        deltas=[],
        evasion_witnesses=[],
        advisories=[],
        concession_margins=[],
        incoming_conflicts=[],
    )
    assert (
        clean.auto_approved is True
        and clean.can_execute is True
        and clean.required_authorities == ["AUTO_APPROVE"]
    )

    blocked = SignOffMatrixResolver().resolve(
        deltas=[],
        evasion_witnesses=[],
        advisories=[],
        concession_margins=[],
        incoming_conflicts=[
            DealRoomConflict(
                conflict_id="CF-1",
                conflict_type="PRECEDENCE_INVERSION",
                severity=RiskSeverity.CRITICAL,
                source_doc_id="SL",
                target_doc_id="DPA",
                description="Act 709 notice weakened",
                statutory_node_ids=["PDPA-2010-SEC-9-V2"],
                remediation_en="Fix",
                remediation_bm="Baiki",
            )
        ],
    )
    assert blocked.is_hard_blocked is True
    assert "HARD_BLOCK_STATUTORY_FLOOR" in blocked.required_authorities
    assert "DPO_ACT_709" in blocked.required_authorities

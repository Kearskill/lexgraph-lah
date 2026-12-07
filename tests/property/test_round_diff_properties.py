"""Hypothesis property-based invariants for Multi-Round Diff & Sign-Off Gate."""

from __future__ import annotations

from datetime import date
from typing import Literal

from hypothesis import given
from hypothesis import settings as hyp_settings
from hypothesis import strategies as st

from lexgraph_lah.deal_room.models import DealRoomDocumentInput
from lexgraph_lah.deal_room.round_diff import DealRoomRoundDiffSolver
from lexgraph_lah.deal_room.round_diff_models import ConcessionMargin
from lexgraph_lah.deal_room.signoff_gate import SignOffMatrixResolver
from lexgraph_lah.middleware.pii_scrubber import EncryptedPIISessionStore


@hyp_settings(max_examples=25, deadline=None)
@given(notice_h=st.sampled_from([1, 4, 12, 24, 36, 48]))
def test_identity_compliant_diff_always_converges_to_one(notice_h: int) -> None:
    docs = [
        DealRoomDocumentInput(
            doc_id="P-MSA",
            doc_role="MSA",
            raw_text="Clause 1: Standard commercial MSA.",
        ),
        DealRoomDocumentInput(
            doc_id="P-DPA",
            doc_role="DPA",
            raw_text=(
                f"Clause 1 PDPA: Data Processor complies under Act 709 s. 9 and notifies "
                f"personal data breaches within {notice_h} hours."
            ),
        ),
    ]
    rep = DealRoomRoundDiffSolver().diff(
        docs,
        docs,
        as_of_date=date(2026, 12, 7),
        regimes=["ACT_709"],
        record_telemetry=False,
    )
    assert rep.telemetry.total_tokens == 0
    assert rep.telemetry.estimated_cost_usd == 0.0
    assert rep.convergence_score == 1.0
    assert rep.signoff_matrix.is_hard_blocked is False


@hyp_settings(max_examples=20, deadline=None)
@given(
    nric_mid=st.integers(min_value=10, max_value=99),
    nric_tail=st.integers(min_value=1000, max_value=9999),
)
def test_shared_pii_tokens_invariant_across_consecutive_rounds(
    nric_mid: int, nric_tail: int
) -> None:
    nric = f"9001{nric_mid % 28 + 1:02d}-14-{nric_tail}"
    store = EncryptedPIISessionStore()
    r1 = [
        DealRoomDocumentInput(
            doc_id="MSA-A",
            doc_role="MSA",
            raw_text=f"Clause 1: Guarantor NRIC {nric} master terms.",
        ),
        DealRoomDocumentInput(
            doc_id="DPA-A",
            doc_role="DPA",
            raw_text=f"Clause 1 PDPA: Notify NRIC {nric} in 120 hours.",
        ),
    ]
    r2 = [
        r1[0],
        DealRoomDocumentInput(
            doc_id="DPA-A",
            doc_role="DPA",
            raw_text=f"Clause 1 PDPA: Notify NRIC {nric} in 24 hours under Act 709 s. 9.",
        ),
    ]
    rep = DealRoomRoundDiffSolver(pii_store=store).diff(
        r1,
        r2,
        as_of_date=date(2026, 12, 7),
        regimes=["ACT_709"],
        tenant_id="prop-tenant",
        audit_session_id="prop-sess",
        record_telemetry=False,
    )
    assert rep.pii_token_consistency_verified is True
    assert all(
        nric not in d.baseline_excerpt and nric not in d.incoming_excerpt
        for d in rep.clause_deltas
    )
    mapping = store.load_session(tenant_id="prop-tenant", audit_session_id="prop-sess")
    assert (
        mapping is not None
        and "[MYKAD_01]" in mapping
        and mapping["[MYKAD_01]"] == nric
    )


@hyp_settings(max_examples=30, deadline=None)
@given(
    current=st.floats(
        min_value=1.0, max_value=200.0, allow_nan=False, allow_infinity=False
    ),
    floor=st.floats(
        min_value=1.0, max_value=100.0, allow_nan=False, allow_infinity=False
    ),
)
def test_signoff_gate_hard_blocks_strictly_on_breached_margin(
    current: float, floor: float
) -> None:
    hr = round(floor - current, 2)
    status: Literal[
        "WITHIN_PREFERRED", "WITHIN_FALLBACK", "AT_FLOOR", "BREACHED_FLOOR"
    ] = "BREACHED_FLOOR" if hr < 0 else ("AT_FLOOR" if hr == 0 else "WITHIN_FALLBACK")
    margin = ConcessionMargin(
        metric_key="incident_notice_max_hours",
        regime_id="ACT_709",
        doc_id="DPA",
        clause_id="C1",
        unit="hours",
        direction="max_cap",
        current_value=current,
        statutory_floor=floor,
        concession_headroom=hr,
        headroom_pct=round((hr / floor) * 100.0, 2),
        status=status,
    )
    matrix = SignOffMatrixResolver().resolve(
        deltas=[],
        evasion_witnesses=[],
        advisories=[],
        concession_margins=[margin],
        incoming_conflicts=[],
    )
    assert matrix.is_hard_blocked is (hr < 0)
    assert matrix.can_execute is (hr >= 0)

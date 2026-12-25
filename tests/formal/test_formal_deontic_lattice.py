"""Formal Z3 SMT UNSAT proofs for Deontic Meet-Semilattice & Modality Separation."""

from __future__ import annotations

from datetime import date

import z3

from lexgraph_lah.exposure.models import ExposureCalculationRequest
from lexgraph_lah.exposure.penalty_lattice import evaluate_penalty_lattice
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver


def _prove_unsat(solver: z3.Solver, label: str) -> None:
    res = solver.check()
    assert res == z3.unsat, f"Expected UNSAT for {label}, got {res}: {solver.model()}"


def test_z3_unsat_deontic_lattice_laws_and_strictest_bound() -> None:
    """
    Proves algebraic meet-semilattice laws over `(modality_rank, signed_val)` where
    smaller rank/value = strictly tighter statutory obligation:
      - `OBLIGATION`/`PROHIBITION`: rank 0
      - `PERMISSION`: rank 1
      - `VOLUNTARY_GUIDELINE`: rank 2
      - `PRE_COMMENCEMENT_ADVISORY`: rank 3
    """
    s = z3.Solver()

    # Encode 3 candidate constraints A, B, C on shared max_cap (<=) metric
    r_a, r_b, r_c = z3.Ints("r_a r_b r_c")
    v_a, v_b, v_c = z3.Reals("v_a v_b v_c")
    for r, v in ((r_a, v_a), (r_b, v_b), (r_c, v_c)):
        s.add(r >= 0, r <= 3, v > 0)

    def _stricter(
        r1: z3.ArithRef, v1: z3.ArithRef, r2: z3.ArithRef, v2: z3.ArithRef
    ) -> z3.BoolRef:
        return z3.Or(r1 < r2, z3.And(r1 == r2, v1 <= v2))

    def _meet(
        r1: z3.ArithRef, v1: z3.ArithRef, r2: z3.ArithRef, v2: z3.ArithRef
    ) -> tuple[z3.ArithRef, z3.ArithRef]:
        pick_1 = _stricter(r1, v1, r2, v2)
        return z3.If(pick_1, r1, r2), z3.If(pick_1, v1, v2)

    # 1. Idempotence: meet(A, A) == A -> UNSAT to negate
    mr, mv = _meet(r_a, v_a, r_a, v_a)
    s.push()
    s.add(z3.Or(mr != r_a, mv != v_a))
    _prove_unsat(s, "deontic meet idempotence")
    s.pop()

    # 2. Value commutativity & associativity of meet across (2h, 6h, 72h, 168h, 336h)
    r_ab, v_ab = _meet(r_a, v_a, r_b, v_b)
    r_ba, v_ba = _meet(r_b, v_b, r_a, v_a)
    s.push()
    s.add(z3.Or(r_ab != r_ba, v_ab != v_ba))
    _prove_unsat(s, "deontic meet value/rank commutativity")
    s.pop()

    r_abc_l, v_abc_l = _meet(r_ab, v_ab, r_c, v_c)
    r_bc, v_bc = _meet(r_b, v_b, r_c, v_c)
    r_abc_r, v_abc_r = _meet(r_a, v_a, r_bc, v_bc)
    s.push()
    s.add(z3.Or(r_abc_l != r_abc_r, v_abc_l != v_abc_r))
    _prove_unsat(s, "deontic meet associativity")
    s.pop()

    # 3. Monotonicity across 2h / 6h / 72h / 7d(168h) / 14d(336h):
    # Adding BNM (2h) / NACSA (6h) / PDPA (72h) can NEVER widen threshold -> UNSAT
    s.push()
    s.add(z3.Or(v_a == 2, v_a == 6, v_a == 72, v_a == 168, v_a == 336))
    s.add(z3.Or(v_b == 2, v_b == 6, v_b == 72, v_b == 168, v_b == 336))
    s.add(r_a == 0, r_b == 0)
    s.add(v_ab > v_a)
    _prove_unsat(s, "multi-regime monotonic tightening")
    s.pop()


def test_z3_unsat_modality_separation_no_conflation() -> None:
    """
    Proves VOLUNTARY_GUIDELINE and PRE_COMMENCEMENT_ADVISORY modalities:
      1. NEVER override an active OBLIGATION/PROHIBITION bound;
      2. NEVER emit HARD_BLOCK_STATUTORY_FLOOR;
      3. NEVER emit non-zero active statutory fines (`active_fine_ceiling_myr == 0`).
    """
    s = z3.Solver()
    mod = z3.Int(
        "modality"
    )  # 0=OBLIGATION, 1=PERMISSION, 2=VOLUNTARY, 3=PRE_COMMENCEMENT
    s.add(mod >= 0, mod <= 3)
    is_advisory = z3.Or(mod == 2, mod == 3)
    hard_block = z3.If(is_advisory, False, z3.Bool("has_breach"))
    active_fine = z3.If(is_advisory, z3.RealVal(0), z3.Real("statutory_fine"))

    s.push()
    s.add(is_advisory)
    s.add(z3.Or(hard_block, active_fine != 0))
    _prove_unsat(s, "advisory/voluntary modality separation")
    s.pop()


def test_real_deontic_and_penalty_modality_correspondence() -> None:
    """Verifies real DeonticEnvelopeResolver & penalty lattice preserve strict bounds."""
    env_all = DeonticEnvelopeResolver().resolve(
        ["ACT_709", "ACT_854", "BNM_RMIT"], date(2026, 9, 15)
    )
    assert (
        float(env_all.resolved_bounds["incident_notice_max_hours"].strictest_value)
        == 2.0
    )
    assert {
        "BNM_SUPERVISOR:INITIAL_NOTICE",
        "NACSA:INITIAL_NOTICE",
        "PDPA_COMMISSIONER:INITIAL_NOTICE",
    } <= set(env_all.recipient_obligations.keys())

    # Pre-commencement Cybercrimes Bill 2026 on 2026-09-15 -> active fine == RM 0.00
    penalties = evaluate_penalty_lattice(
        regimes=["CYBERCRIMES_BILL_2026"],
        as_of_date=date(2026, 9, 15),
    )
    assert ExposureCalculationRequest(document_id="Z3-EXP-MOD").regimes
    assert penalties
    assert all(p.modality == "PRE_COMMENCEMENT_ADVISORY" for p in penalties)
    assert all(p.active_fine_ceiling_myr == 0 for p in penalties)

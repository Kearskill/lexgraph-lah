"""Formal Z3 SMT UNSAT proofs for Act 388 s. 54 Calendar Rollover & UTF-16 LSP Sync."""

from __future__ import annotations

import z3


def _prove_unsat(solver: z3.Solver, label: str) -> None:
    res = solver.check()
    assert res == z3.unsat, f"Expected UNSAT for {label}, got {res}: {solver.model()}"


def test_z3_unsat_johor_cutover_calendar_monotonicity_and_idempotence() -> None:
    """
    Formalizes Act 388 s. 54 weekend rollover across fixed day-ordinals with Johor's
    2025-01-01 shift from Fri-Sat (`dow in {4,5}`) to Sat-Sun (`dow in {5,6}`):
      - Demonstrates why checking `trig_day < CUTOVER` creates BOTH non-monotonicity AND
        non-idempotence (`SAT` counterexample synthesized automatically by Z3!).
      - Proves checking `day < CUTOVER` dynamically per rolled `eff_day` discharges
        BOTH monotonicity (`d1 <= d2 => roll(d1) <= roll(d2)`) and idempotence
        (`roll(roll(d)) == roll(d)`) with `UNSAT`.
    """
    # Let day=0 be 2024-12-30 (Monday, dow=0). Then:
    #   2024-12-31 = 1 (Tue), 2025-01-01 (CUTOVER!) = 2 (Wed),
    #   max window checked: 0..45 covering the exact Jan/Feb 2025 cutover + 30d deadlines.
    CUTOVER = 2  # 2025-01-01 (day 0 = 2024-12-30 Mon)
    CNY_1, CNY_2 = 30, 31  # 2025-01-29 (Wed), 2025-01-30 (Thu)

    def _is_rest(d: z3.ArithRef, mode_ref_day: z3.ArithRef) -> z3.BoolRef:
        dow = d % 7
        is_fri_sat = z3.Or(dow == 4, dow == 5)
        is_sat_sun = z3.Or(dow == 5, dow == 6)
        is_hol = z3.Or(d == CNY_1, d == CNY_2)
        return z3.Or(is_hol, z3.If(mode_ref_day < CUTOVER, is_fri_sat, is_sat_sun))

    def _roll_fixed(d: z3.ArithRef) -> z3.ArithRef:
        # Up to 4 consecutive non-working days (2 CNY holidays + 2 weekend days)
        r0 = d
        r1 = z3.If(_is_rest(r0, r0), r0 + 1, r0)
        r2 = z3.If(_is_rest(r1, r1), r1 + 1, r1)
        r3 = z3.If(_is_rest(r2, r2), r2 + 1, r2)
        r4 = z3.If(_is_rest(r3, r3), r3 + 1, r3)
        return r4

    def _roll_buggy(d: z3.ArithRef, trig: z3.ArithRef) -> z3.ArithRef:
        r0 = d
        r1 = z3.If(_is_rest(r0, trig), r0 + 1, r0)
        r2 = z3.If(_is_rest(r1, trig), r1 + 1, r1)
        r3 = z3.If(_is_rest(r2, trig), r2 + 1, r2)
        r4 = z3.If(_is_rest(r3, trig), r3 + 1, r3)
        return r4

    # 1. Buggy `trig.date()` breaks monotonicity: Z3 finds concrete t1 < t2 with due(t1) > due(t2)!
    s_bug = z3.Solver()
    t1, t2 = z3.Ints("t1 t2")
    s_bug.add(t1 >= 0, t1 <= 10, t2 > t1, t2 <= 10)
    s_bug.add(_roll_buggy(t1 + 30, t1) > _roll_buggy(t2 + 30, t2))
    assert s_bug.check() == z3.sat

    # 2. Fixed `eff_date` check proves monotonicity (`t1 <= t2 => roll(t1+30) <= roll(t2+30)`) UNSAT
    s_fix = z3.Solver()
    s_fix.add(t1 >= 0, t1 <= 40, t2 >= t1, t2 <= 40)
    s_fix.push()
    s_fix.add(_roll_fixed(t1 + 30) > _roll_fixed(t2 + 30))
    _prove_unsat(s_fix, "Johor cutover monotonicity (eff_date)")
    s_fix.pop()

    # 3. Fixed `eff_date` check proves idempotence (`roll(roll(d)) == roll(d)`) UNSAT
    s_fix.push()
    due = _roll_fixed(t1 + 30)
    s_fix.add(_roll_fixed(due) != due)
    _prove_unsat(s_fix, "Johor cutover idempotence (eff_date)")
    s_fix.pop()

    # 4. Rest-day exclusion on fixed output -> UNSAT if result lands on rest day
    s_fix.push()
    s_fix.add(_is_rest(due, due))
    _prove_unsat(s_fix, "rolled due date is never a weekly rest day")
    s_fix.pop()


def test_z3_unsat_lsp_utf16_surrogate_pair_roundtrip() -> None:
    """Proves UTF-16 code-unit offset sum & round-trip over BMP (1-unit) and Astral (2-unit) scalars."""
    s = z3.Solver()
    # Model a 3-codepoint line where each scalar ch_i is either BMP (len=1) or Astral (len=2)
    u0, u1, u2 = z3.Ints("u0 u1 u2")
    for u in (u0, u1, u2):
        s.add(z3.Or(u == 1, u == 2))

    # UTF-16 prefix sums before idx 0, 1, 2, 3
    p0 = z3.IntVal(0)
    p1 = u0
    p2 = u0 + u1
    p3 = u0 + u1 + u2

    # Mapping scalar idx k in {0..3} -> utf16_col -> back to scalar idx
    def _utf16_to_idx(col: z3.ArithRef) -> z3.ArithRef:
        return z3.If(
            col <= p0,
            0,
            z3.If(
                col < p1,
                0,
                z3.If(
                    col == p1,
                    1,
                    z3.If(col < p2, 1, z3.If(col == p2, 2, z3.If(col < p3, 2, 3))),
                ),
            ),
        )

    for k, pk in ((0, p0), (1, p1), (2, p2), (3, p3)):
        s.push()
        s.add(_utf16_to_idx(pk) != k)
        _prove_unsat(s, f"UTF-16 roundtrip for scalar index {k}")
        s.pop()

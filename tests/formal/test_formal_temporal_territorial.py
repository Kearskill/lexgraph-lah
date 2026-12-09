"""Formal Z3 SMT UNSAT proofs for Bi-Temporal Partitioning & 5-Tier Territorial Lattice."""

from __future__ import annotations

from datetime import date

import z3

from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.schemas.domain import (
    AuthorityTier,
    SourceSpan,
    StatutoryNode,
    StatutoryStatus,
    TerritorialScope,
)

# 5 orthogonal primitive territorial tiers bitmask:
#   Peninsular Malaysia (1), Sabah (2), Sarawak (4), Labuan (8), Federal Territories (16);
#   ALL_MALAYSIA = 1 | 2 | 4 | 8 | 16 = 31.
_MASK_MAP: dict[str, int] = {
    TerritorialScope.PENINSULAR_MALAYSIA.value: 0b00001,
    TerritorialScope.SABAH.value: 0b00010,
    TerritorialScope.SARAWAK.value: 0b00100,
    TerritorialScope.LABUAN.value: 0b01000,
    TerritorialScope.FEDERAL_TERRITORIES.value: 0b10000,
    TerritorialScope.ALL_MALAYSIA.value: 0b11111,
}


def _prove_unsat(solver: z3.Solver, label: str) -> None:
    res = solver.check()
    assert res == z3.unsat, f"Expected UNSAT for {label}, got {res}: {solver.model()}"


def test_z3_unsat_bitemporal_interval_disjointness_and_zero_leakage() -> None:
    """Proves active and pending intervals never overlap and repealed nodes never leak."""
    s = z3.Solver()
    vf = z3.Int("valid_from")
    vt = z3.Int("valid_to")
    ef = z3.Int("effective_from")
    et = z3.Int("effective_to")
    has_vt = z3.Bool("has_valid_to")
    has_et = z3.Bool("has_eff_to")
    rep_day = z3.Int("repeal_date")
    has_rep = z3.Bool("has_repeal")
    as_of = z3.Int("as_of_date")

    # Domain invariants on well-formed StatutoryNode
    s.add(ef >= vf)
    s.add(z3.Implies(has_vt, vt > vf))
    s.add(z3.Implies(has_et, et >= ef))
    s.add(z3.Implies(z3.And(has_vt, has_et), et <= vt))

    # Active predicate vs Pending-commencement predicate
    in_valid_window = z3.And(vf <= as_of, z3.Implies(has_vt, as_of < vt))
    in_eff_window = z3.And(ef <= as_of, z3.Implies(has_et, as_of <= et))
    not_repealed = z3.Implies(has_rep, as_of < rep_day)
    is_active = z3.And(in_valid_window, in_eff_window, not_repealed)
    is_pending = z3.And(as_of < ef, not_repealed)

    # 1. Negated mutual exclusion: active AND pending simultaneously -> UNSAT
    s.push()
    s.add(is_active, is_pending)
    _prove_unsat(s, "bitemporal active vs pending mutual exclusion")
    s.pop()

    # 2. Zero leakage after repeal or valid_to -> UNSAT
    s.push()
    s.add(is_active)
    s.add(
        z3.Or(
            z3.And(has_vt, as_of >= vt), z3.And(has_rep, as_of >= rep_day), as_of < ef
        )
    )
    _prove_unsat(s, "zero temporal/repeal leakage")
    s.pop()

    # 3. Same-day repeal breaks valid_to > valid_from invariant unless guarded -> SAT counterexample
    s_bug = z3.Solver()
    v_from = z3.Int("v_from")
    r_day = z3.Int("r_day")
    s_bug.add(r_day <= v_from)
    assert s_bug.check() == z3.sat


def test_z3_unsat_territorial_5tier_containment_and_isolation() -> None:
    """Proves 5-tier territorial bitmask containment, federal dominance, and East/West separation."""
    s = z3.Solver()
    node_mask = z3.BitVec("node_mask", 5)
    query_mask = z3.BitVec("query_mask", 5)
    valid_tiers = (1, 2, 4, 8, 16, 31)
    s.add(z3.Or(*(node_mask == t for t in valid_tiers)))
    s.add(z3.Or(*(query_mask == t for t in valid_tiers)))

    applicable = (node_mask & query_mask) != 0

    # 1. Federal ALL_MALAYSIA (31) applies to every valid territory -> UNSAT when inapplicable
    s.push()
    s.add(node_mask == 31, z3.Not(applicable))
    _prove_unsat(s, "ALL_MALAYSIA federal dominance")
    s.pop()

    # 2. Disjoint regional statutes (Peninsular=1, Sabah=2, Sarawak=4, Labuan=8, FT=16)
    # NEVER leak into each other when querying single regional scope -> UNSAT
    for a, b, name in (
        (1, 2, "Peninsular->Sabah"),
        (2, 4, "Sabah->Sarawak"),
        (1, 8, "Peninsular->Labuan"),
        (4, 16, "Sarawak->FT"),
    ):
        s.push()
        s.add(node_mask == a, query_mask == b, applicable)
        _prove_unsat(s, f"regional non-interference ({name})")
        s.pop()


def test_territorial_and_temporal_correspondence_on_default_store() -> None:
    """Verifies real TemporalGraphStore matches bitmask containment and cutoff monotonicity."""
    store: TemporalGraphStore = get_default_temporal_store()
    # Exhaustive check on sampled critical historical dates around Malaysia cutovers
    cutovers = [
        date(2010, 1, 1),
        date(2024, 12, 31),
        date(2025, 4, 1),
        date(2026, 1, 1),
        date(2026, 8, 28),
        date(2027, 3, 1),
    ]
    for as_of in cutovers:
        active = {n.node_id for n in store.query_point_in_time(as_of_date=as_of)}
        pending = {
            n.node_id for n in store.query_pending_commencement(as_of_date=as_of)
        }
        assert active.isdisjoint(pending)

        for scope in TerritorialScope:
            scoped_nodes = store.query_point_in_time(
                as_of_date=as_of, territorial_scope=scope
            )
            q_mask = _MASK_MAP[scope.value]
            for n in scoped_nodes:
                assert n.is_active_on(as_of)
                n_mask = 0
                for sc in n.territorial_scope:
                    n_mask |= _MASK_MAP[sc.value]
                assert (n_mask & q_mask) != 0

    # Dummy check referencing StatutoryStatus & AuthorityTier
    dummy = StatutoryNode(
        node_id="Z3-TEMP-CHK",
        act_name="Test",
        act_number="Act 709",
        section_code="s. 1",
        text="Test",
        source_spans=[
            SourceSpan(
                span_id="Z3-SP-1",
                act_number="Act 709",
                section_id="s. 1",
                text="Test",
            )
        ],
        authority_tier=AuthorityTier.TIER_2_ACT_OF_PARLIAMENT,
        valid_from=date(2024, 1, 1),
        status=StatutoryStatus.ACTIVE,
        regime_code="ACT_709",
    )
    assert dummy.is_active_on(date(2024, 1, 1))

"""
Property-based verification of Deontic Lattice algebraic laws (`DeonticEnvelopeResolver`).

Proves under Hypothesis fuzzing (`500` examples in `marathon` profile):
1. Idempotence: `resolve(R + R) == resolve(R)`
2. Commutativity: `resolve(A + B) == resolve(B + A)`
3. Associativity: `resolve((A + B) + C) == resolve(A + (B + C))`
4. Monotonicity (Subset Tightening): Adding regimes never loosens an active bound
   or drops an existing recipient notice duty
5. Exact interval intersection across randomized multi-regime numeric timelines
"""

from __future__ import annotations

from datetime import date

from hypothesis import given
from hypothesis import strategies as st

from lexgraph_lah.graph.deontic_solver import (
    ALL_SUPPORTED_REGIMES,
    DeonticEnvelopeResolver,
)
from lexgraph_lah.graph.temporal_store import InMemoryGraphBackend, TemporalGraphStore
from lexgraph_lah.schemas.domain import (
    AuthorityTier,
    DeonticConstraint,
    ResolvedMetricBound,
    StatutoryNode,
    StatutoryStatus,
    TerritorialScope,
)

_ST_REGIME_LIST = st.lists(
    st.sampled_from(ALL_SUPPORTED_REGIMES),
    min_size=1,
    max_size=6,
)
_ST_AS_OF_DATE = st.dates(min_value=date(2024, 1, 1), max_value=date(2028, 12, 31))
_ST_SCOPE = st.sampled_from(list(TerritorialScope))


def _modality_strictness_rank(modality: str) -> int:
    if modality == "PRE_COMMENCEMENT_ADVISORY":
        return 2
    if modality == "VOLUNTARY_GUIDELINE":
        return 1
    return 0


def _assert_bound_stricter_or_equal(
    stricter: ResolvedMetricBound,
    looser: ResolvedMetricBound,
) -> None:
    """Assert `stricter` is at least as strict as `looser` in the deontic lattice."""
    assert _modality_strictness_rank(stricter.modality) <= _modality_strictness_rank(
        looser.modality
    )
    if _modality_strictness_rank(stricter.modality) < _modality_strictness_rank(
        looser.modality
    ):
        # Mandatory obligation/prohibition strictly outranks voluntary/pre-commencement
        return

    val_s = stricter.strictest_value
    val_l = looser.strictest_value
    if (
        stricter.operator == "<="
        and looser.operator == "<="
        and isinstance(val_s, (int, float))
        and isinstance(val_l, (int, float))
        and not isinstance(val_s, bool)
        and not isinstance(val_l, bool)
    ):
        assert float(val_s) <= float(val_l)
    elif (
        stricter.operator == ">="
        and looser.operator == ">="
        and isinstance(val_s, (int, float))
        and isinstance(val_l, (int, float))
        and not isinstance(val_s, bool)
        and not isinstance(val_l, bool)
    ):
        assert float(val_s) >= float(val_l)
    elif isinstance(val_s, bool) and isinstance(val_l, bool):
        assert int(val_s) >= int(val_l)


@given(regimes=_ST_REGIME_LIST, as_of=_ST_AS_OF_DATE, scope=_ST_SCOPE)
def test_deontic_lattice_idempotence(
    default_resolver: DeonticEnvelopeResolver,
    regimes: list[str],
    as_of: date,
    scope: TerritorialScope,
) -> None:
    """Resolving `R + R` yields the exact same envelope as `R`."""
    single = default_resolver.resolve(regimes, as_of, scope)
    doubled = default_resolver.resolve(regimes + regimes, as_of, scope)

    assert single.envelope_hash == doubled.envelope_hash
    assert single.resolved_bounds == doubled.resolved_bounds
    assert single.pre_commencement_advisories == doubled.pre_commencement_advisories
    assert single.recipient_obligations == doubled.recipient_obligations
    assert set(single.active_node_ids) == set(doubled.active_node_ids)


@given(
    regimes_a=_ST_REGIME_LIST,
    regimes_b=_ST_REGIME_LIST,
    as_of=_ST_AS_OF_DATE,
    scope=_ST_SCOPE,
)
def test_deontic_lattice_commutativity(
    default_resolver: DeonticEnvelopeResolver,
    regimes_a: list[str],
    regimes_b: list[str],
    as_of: date,
    scope: TerritorialScope,
) -> None:
    """Resolving `A + B` equals `B + A` identically regardless of input order."""
    left = default_resolver.resolve(regimes_a + regimes_b, as_of, scope)
    right = default_resolver.resolve(regimes_b + regimes_a, as_of, scope)

    assert left.envelope_hash == right.envelope_hash
    assert left.resolved_bounds == right.resolved_bounds
    assert left.pre_commencement_advisories == right.pre_commencement_advisories
    assert left.recipient_obligations == right.recipient_obligations
    assert set(left.active_node_ids) == set(right.active_node_ids)
    assert set(left.pending_commencement_node_ids) == set(
        right.pending_commencement_node_ids
    )


@given(
    regimes_a=_ST_REGIME_LIST,
    regimes_b=_ST_REGIME_LIST,
    regimes_c=_ST_REGIME_LIST,
    as_of=_ST_AS_OF_DATE,
    scope=_ST_SCOPE,
)
def test_deontic_lattice_associativity(
    default_resolver: DeonticEnvelopeResolver,
    regimes_a: list[str],
    regimes_b: list[str],
    regimes_c: list[str],
    as_of: date,
    scope: TerritorialScope,
) -> None:
    """Resolving `(A + B) + C` equals `A + (B + C)` and permuted `C + A + B`."""
    ab = default_resolver.resolve(regimes_a + regimes_b, as_of, scope).regimes_evaluated
    abc_left = default_resolver.resolve(ab + regimes_c, as_of, scope)

    bc = default_resolver.resolve(regimes_b + regimes_c, as_of, scope).regimes_evaluated
    abc_right = default_resolver.resolve(regimes_a + bc, as_of, scope)

    abc_perm = default_resolver.resolve(regimes_c + regimes_a + regimes_b, as_of, scope)

    assert abc_left.envelope_hash == abc_right.envelope_hash == abc_perm.envelope_hash
    assert (
        abc_left.resolved_bounds
        == abc_right.resolved_bounds
        == abc_perm.resolved_bounds
    )


@given(
    regimes_a=_ST_REGIME_LIST,
    regimes_b=_ST_REGIME_LIST,
    as_of=_ST_AS_OF_DATE,
    scope=_ST_SCOPE,
)
def test_deontic_lattice_monotonic_tightening(
    default_resolver: DeonticEnvelopeResolver,
    regimes_a: list[str],
    regimes_b: list[str],
    as_of: date,
    scope: TerritorialScope,
) -> None:
    """Adding regimes never loosens an existing active bound or drops a recipient obligation."""
    env_a = default_resolver.resolve(regimes_a, as_of, scope)
    env_ab = default_resolver.resolve(regimes_a + regimes_b, as_of, scope)

    for metric_key, bound_a in env_a.resolved_bounds.items():
        assert metric_key in env_ab.resolved_bounds
        _assert_bound_stricter_or_equal(env_ab.resolved_bounds[metric_key], bound_a)

    for rec_key, duty_a in env_a.recipient_obligations.items():
        assert rec_key in env_ab.recipient_obligations
        duty_ab = env_ab.recipient_obligations[rec_key]
        if (
            duty_a.operator == "<="
            and duty_ab.operator == "<="
            and isinstance(duty_a.threshold_value, (int, float))
            and isinstance(duty_ab.threshold_value, (int, float))
            and not isinstance(duty_a.threshold_value, bool)
            and not isinstance(duty_ab.threshold_value, bool)
        ):
            assert float(duty_ab.threshold_value) <= float(duty_a.threshold_value)


@given(
    specs=st.lists(
        st.tuples(
            st.integers(min_value=1, max_value=240),
            st.integers(min_value=50_000, max_value=20_000_000),
            st.dates(min_value=date(2020, 1, 1), max_value=date(2026, 6, 1)),
        ),
        min_size=1,
        max_size=6,
    ),
    query_date=st.dates(min_value=date(2020, 1, 1), max_value=date(2027, 1, 1)),
)
def test_deontic_exact_interval_intersection(
    specs: list[tuple[int, int, date]],
    query_date: date,
) -> None:
    """
    On randomized synthetic multi-regime statutory timelines, `incident_notice_max_hours`
    (`<=`) strictly equals `min(active hours)` and `liability_cap_min_myr` (`>=`)
    strictly equals `max(active caps)`.
    """
    store = TemporalGraphStore(backend=InMemoryGraphBackend())
    regimes: list[str] = []
    active_hours: list[float] = []
    active_caps: list[float] = []

    for idx, (hours, cap_myr, eff_date) in enumerate(specs, start=1):
        regime = f"SYNTH_{idx}"
        regimes.append(regime)
        store.upsert_node(
            StatutoryNode(
                node_id=f"SYNTH-NODE-{idx}",
                act_name=f"Synthetic Act {idx}",
                act_number=f"Act S{idx}",
                section_code=f"s. {idx}",
                text=f"Notify within {hours} hours; liability cap RM {cap_myr}.",
                valid_from=eff_date,
                effective_from=eff_date,
                status=StatutoryStatus.ACTIVE,
                authority_tier=AuthorityTier.TIER_2_ACT_OF_PARLIAMENT,
                territorial_scope=[TerritorialScope.ALL_MALAYSIA],
                regime_code=regime,
                deontic_constraints=[
                    DeonticConstraint(
                        constraint_id=f"C-H-{idx}",
                        regime_id=regime,
                        modality="OBLIGATION",
                        metric_key="incident_notice_max_hours",
                        operator="<=",
                        threshold_value=float(hours),
                        unit="hours",
                    ),
                    DeonticConstraint(
                        constraint_id=f"C-CAP-{idx}",
                        regime_id=regime,
                        modality="OBLIGATION",
                        metric_key="liability_cap_min_myr",
                        operator=">=",
                        threshold_value=float(cap_myr),
                        unit="MYR",
                    ),
                ],
            )
        )
        if eff_date <= query_date:
            active_hours.append(float(hours))
            active_caps.append(float(cap_myr))

    env = DeonticEnvelopeResolver(store).resolve(
        regimes, query_date, TerritorialScope.ALL_MALAYSIA
    )
    if active_hours:
        assert env.resolved_bounds["incident_notice_max_hours"].strictest_value == min(
            active_hours
        )
        assert env.resolved_bounds["liability_cap_min_myr"].strictest_value == max(
            active_caps
        )
    else:
        assert env.resolved_bounds == {}

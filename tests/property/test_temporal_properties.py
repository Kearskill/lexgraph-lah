"""
Property-based verification of Bi-Temporal Graph Non-Contamination & 5-Territory Isolation.

Proves across randomized timestamps (`2010..2030`) and Malaysian territorial scopes:
1. Zero future-commenced or `GAZETTED_PENDING_COMMENCEMENT` leakage into active sets.
2. Zero repealed/superseded statute leakage past repeal/amendment `effective_date`.
3. Disjointness between `active_node_ids` and `pending_commencement_node_ids`.
4. Pre-commencement `Act 877` / `Act 53 s. 82C` rules never produce active `BREACH` verdicts.
5. Strict non-contamination across the 5 Malaysian territorial scopes.
"""

from __future__ import annotations

from datetime import date

from hypothesis import given
from hypothesis import strategies as st

from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.graph.deontic_solver import (
    ALL_SUPPORTED_REGIMES,
    DeonticEnvelopeResolver,
)
from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.schemas.domain import RiskSeverity, TerritorialScope

_ST_WIDE_DATE = st.dates(min_value=date(2010, 1, 1), max_value=date(2030, 12, 31))
_FIVE_TERRITORIES = [
    TerritorialScope.PENINSULAR_MALAYSIA,
    TerritorialScope.SABAH,
    TerritorialScope.SARAWAK,
    TerritorialScope.LABUAN,
    TerritorialScope.FEDERAL_TERRITORIES,
]
_ST_TERRITORY = st.sampled_from(_FIVE_TERRITORIES)
_ST_ACT877_PRE_DATE = st.dates(min_value=date(2024, 1, 1), max_value=date(2026, 8, 27))
_ST_ACT53_PRE_DATE = st.dates(min_value=date(2020, 1, 1), max_value=date(2025, 12, 31))


@given(as_of=_ST_WIDE_DATE, scope=_ST_TERRITORY)
def test_point_in_time_zero_temporal_or_repeal_leakage(
    default_store: TemporalGraphStore,
    as_of: date,
    scope: TerritorialScope,
) -> None:
    """Point-in-time queries never leak future, pending, or post-repeal provisions."""
    nodes = default_store.query_point_in_time(
        as_of,
        territorial_scope=scope,
        include_containers=False,
        include_translations=True,
    )
    for node in nodes:
        eff_from = node.effective_from or node.valid_from
        assert eff_from <= as_of
        if node.effective_to is not None:
            assert as_of <= node.effective_to
        elif node.valid_to is not None:
            assert as_of < node.valid_to
        assert not default_store._is_repealed_on_or_before(node.node_id, as_of)
        assert not node.is_gazetted_pending_on(as_of)


@given(as_of=_ST_WIDE_DATE, scope=_ST_TERRITORY)
def test_active_vs_pending_commencement_strictly_disjoint(
    default_resolver: DeonticEnvelopeResolver,
    as_of: date,
    scope: TerritorialScope,
) -> None:
    """`active_node_ids` and `pending_commencement_node_ids` never overlap."""
    env = default_resolver.resolve(list(ALL_SUPPORTED_REGIMES), as_of, scope)
    active = set(env.active_node_ids)
    pending = set(env.pending_commencement_node_ids)
    assert active.isdisjoint(pending)

    if as_of < date(2026, 8, 28):
        assert not any(nid.startswith("ACT-877") for nid in active)
    if as_of < date(2027, 1, 1):
        assert not any(nid.startswith("ACT-882") for nid in active)


@given(as_of=_ST_ACT877_PRE_DATE, scope=_ST_TERRITORY)
def test_act877_pre_commencement_never_triggers_active_breach(
    default_store: TemporalGraphStore,
    default_resolver: DeonticEnvelopeResolver,
    as_of: date,
    scope: TerritorialScope,
) -> None:
    """Prior to `2026-08-28`, `Act 877` emits at most advisories—never active breaches."""
    env = default_resolver.resolve(["ACT_877"], as_of, scope)
    ast_graph, _ = build_contract_ast(
        "ACT877-PROP",
        "Clause 1 Cross-Border Insolvency: Foreign main proceeding stays apply "
        "immediately without RM200,000 Malaysian local creditor protection carve-out.",
    )
    findings = evaluate_fiscal_aige_clauses(
        ast_graph=ast_graph,
        envelope=env,
        store=default_store,
        as_of_date=as_of,
    )
    assert not any(
        f.severity in {RiskSeverity.HIGH, RiskSeverity.CRITICAL}
        and not f.is_pre_commencement_advisory
        for f in findings
    )


@given(as_of=_ST_ACT53_PRE_DATE, scope=_ST_TERRITORY)
def test_act53_s82c_10k_rule_inactive_before_2026(
    default_store: TemporalGraphStore,
    default_resolver: DeonticEnvelopeResolver,
    as_of: date,
    scope: TerritorialScope,
) -> None:
    """Prior to `2026-01-01`, Act 53 s. 82C >RM10k consolidated prohibition never triggers."""
    env = default_resolver.resolve(["ACT_53"], as_of, scope)
    ast_graph, _ = build_contract_ast(
        "ACT53-PROP",
        "Clause 2 Billing: Vendor may issue consolidated monthly e-invoice for RM 45,000 milestones.",
    )
    findings = evaluate_fiscal_aige_clauses(
        ast_graph=ast_graph,
        envelope=env,
        store=default_store,
        as_of_date=as_of,
    )
    assert not any(
        "82C" in cid or "10,000" in f.category
        for f in findings
        for cid in f.violated_statute_ids
    )


@given(as_of=_ST_WIDE_DATE, scope=_ST_TERRITORY)
def test_five_malaysian_territories_non_contamination(
    default_store: TemporalGraphStore,
    as_of: date,
    scope: TerritorialScope,
) -> None:
    """Regional state statutes (`Sabah Cap. 67`, `Sarawak Cap. 76`, Peninsular `Act 265`) never cross-leak."""
    nodes = default_store.query_point_in_time(
        as_of,
        territorial_scope=scope,
        include_containers=False,
        include_translations=True,
    )
    node_ids = {n.node_id for n in nodes}
    for node in nodes:
        scopes = set(node.territorial_scope)
        assert scope in scopes or TerritorialScope.ALL_MALAYSIA in scopes

    if scope == TerritorialScope.SABAH:
        assert not any(
            "SARAWAK" in nid or nid.startswith("EA-1955") for nid in node_ids
        )
    elif scope == TerritorialScope.SARAWAK:
        assert not any("SABAH" in nid or nid.startswith("EA-1955") for nid in node_ids)
    elif scope == TerritorialScope.PENINSULAR_MALAYSIA:
        assert not any("SABAH" in nid or "SARAWAK" in nid for nid in node_ids)

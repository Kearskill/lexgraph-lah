"""
Phase 1 Git Archeology Property Suite — Bi-Temporal Partition, Deontic Dominance,
PII Boundaries, Cache Isolation, Hybrid Retrieval Calibration & UI/Version Parity
(`HIST-39`..`HIST-44`, `HIST-50`..`HIST-56`, `HIST-59`..`HIST-61`, `HIST-64`, `HIST-68`..`HIST-70`).
"""

from __future__ import annotations

import asyncio
import json
import pathlib
import re
import tomllib
from datetime import UTC, date, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any
from unittest.mock import patch
from zoneinfo import ZoneInfoNotFoundError

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from lexgraph_lah.agents.graph import counterfactual_auditor_node
from lexgraph_lah.api.routes import (
    _SAFE_HARBOR_CLAUSE_LIBRARY,
    _cache_key,
    get_word_addin_safe_harbor_clauses,
)
from lexgraph_lah.cli.sarif import build_sarif_210_log
from lexgraph_lah.compliance.clause_cache import (
    ClauseASTCache,
    compute_clause_ast_digest,
    compute_regime_set_hash,
    compute_statutory_graph_digest,
)
from lexgraph_lah.compliance.sla_cascade import get_kuala_lumpur_tz
from lexgraph_lah.deal_room.conflict_solver import verify_deal_room_coherence
from lexgraph_lah.exposure.stamp_duty import calculate_stamp_duty
from lexgraph_lah.graph.deontic_solver import (
    DeonticEnvelopeResolver,
    normalize_regime_key,
)
from lexgraph_lah.graph.reranker import _char_trigram_cosine, rerank_statutes_and_spans
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    _normalize_neo4j_value,
    build_upsert_amendment_cypher,
)
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.main import create_app
from lexgraph_lah.mcp.jsonrpc import SERVER_INFO
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    scrub_malaysian_pii,
)
from lexgraph_lah.retrieval.hybrid_retriever import (
    HybridStatutoryRetriever,
    _constraint_sig,
    _has_exclusive_foreign_law_signal,
    _node_content_key,
    normalize_ocr_text,
    stem_bm_token,
    tokenize_bilingual,
)
from lexgraph_lah.runtime.calendar_my import _add_years, to_myt
from lexgraph_lah.runtime.holidays_data import MALAYSIA_TERRITORIES, normalize_territory
from lexgraph_lah.schemas.domain import (
    AuthorityTier,
    ClauseAudit,
    ComplianceCheckRequest,
    ContractDependencyEdge,
    ContractEdgeType,
    DealRoomDocumentInput,
    DealRoomVerifyRequest,
    DeonticConstraint,
    OutputPersona,
    PortfolioContractInput,
    RiskSeverity,
    SourceSpan,
    StatutoryEdge,
    StatutoryNode,
    StatutoryStatus,
    TemporalEdgeType,
    TerritorialScope,
)
from lexgraph_lah.security.attestation_ledger import AttestationLedger
from lexgraph_lah.spreadsheet.xlsx_compiler import assemble_xlsx_bytes
from scripts.verify_prod_config import validate_env_example_text

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


def _make_node(
    nid: str,
    *,
    regime: str = "ACT_709",
    valid_from: date = date(2024, 1, 1),
    effective_from: date | None = None,
    effective_to: date | None = None,
    valid_to: date | None = None,
    status: StatutoryStatus = StatutoryStatus.ACTIVE,
    gazette_date: date | None = None,
    text: str = "Data user shall notify personal data breach within 72 hours.",
    constraints: list[DeonticConstraint] | None = None,
    tier: AuthorityTier = AuthorityTier.TIER_2_ACT_OF_PARLIAMENT,
    overruled: bool = False,
) -> StatutoryNode:
    return StatutoryNode(
        node_id=nid,
        act_name="Synthetic Act",
        act_number="Act 709",
        section_code="s. 12B",
        text=text,
        source_spans=[
            SourceSpan(
                span_id=f"SP-{nid}",
                act_number="Act 709",
                section_id="s. 12B",
                language="en",
                start_char=0,
                end_char=len(text),
                text=text,
            )
        ],
        authority_tier=tier,
        territorial_scope=[TerritorialScope.ALL_MALAYSIA],
        valid_from=valid_from,
        effective_from=effective_from or valid_from,
        effective_to=effective_to,
        valid_to=valid_to,
        gazette_date=gazette_date or valid_from,
        status=status,
        regime_code=regime,
        deontic_constraints=constraints or [],
        is_overruled=overruled,
    )


# --- HIST-39 / HIST-40: Amendment partition, Cypher params, Neo4j JSON normalization ---


@given(
    d_start=st.dates(min_value=date(2020, 1, 1), max_value=date(2025, 12, 31)),
    span_days=st.integers(min_value=2, max_value=800),
    leap_probe=st.sampled_from(
        [date(2024, 2, 29), date(2025, 1, 1), date(2026, 12, 1)]
    ),
)
def test_hist39_hist40_amendment_partition_and_cypher_bitemporal_params(
    d_start: date, span_days: int, leap_probe: date
) -> None:
    d_amend = d_start + timedelta(days=span_days)
    v1 = _make_node(
        "SYN-V1",
        valid_from=d_start,
        effective_from=d_start,
        effective_to=d_amend - timedelta(days=1),
        valid_to=d_amend,
        status=StatutoryStatus.AMENDED,
    )
    v2 = _make_node(
        "SYN-V2",
        valid_from=d_amend,
        effective_from=d_amend,
        effective_to=d_amend + timedelta(days=365),
        valid_to=d_amend + timedelta(days=366),
    )
    for probe in (
        d_start,
        d_amend - timedelta(days=1),
        d_amend,
        d_amend + timedelta(days=1),
    ):
        assert not (v1.is_active_on(probe) and v2.is_active_on(probe))
    assert v1.is_active_on(d_amend - timedelta(days=1)) and not v2.is_active_on(
        d_amend - timedelta(days=1)
    )
    assert not v1.is_active_on(d_amend) and v2.is_active_on(d_amend)

    bundle = build_upsert_amendment_cypher(
        _make_node(
            "SYN-LP",
            valid_from=leap_probe - timedelta(days=5),
            effective_from=leap_probe,
            effective_to=leap_probe + timedelta(days=10),
            valid_to=leap_probe + timedelta(days=12),
        ),
        predecessor_node_id="SYN-PREV",
    )
    assert (
        bundle.params["prev_effective_to"]
        == (leap_probe - timedelta(days=1)).isoformat()
    )
    assert bundle.params["valid_from"] == (leap_probe - timedelta(days=5)).isoformat()
    assert bundle.params["valid_to"] == (leap_probe + timedelta(days=12)).isoformat()
    assert bundle.params["effective_from"] == leap_probe.isoformat()
    assert (
        bundle.params["effective_to"] == (leap_probe + timedelta(days=10)).isoformat()
    )

    class _FakeNeoObj:
        def iso_format(self) -> str:
            return "2026-12-01"

    class _FakeGraphNode:
        element_id = "4:abc:1"
        labels = frozenset({"StatutoryNode"})

        def items(self) -> list[tuple[str, object]]:
            return [("node_id", "N-1")]

    norm = _normalize_neo4j_value(
        {"d": _FakeNeoObj(), "n": _FakeGraphNode(), "xs": [1, _FakeNeoObj()]}
    )
    assert json.dumps(norm)


# --- HIST-41: StatutoryNode.is_active_on conjunctive semantics across boundary orderings ---


@given(
    vf=st.dates(min_value=date(2020, 1, 1), max_value=date(2024, 1, 1)),
    eff_shift=st.integers(min_value=0, max_value=30),
    eff_dur=st.one_of(st.none(), st.integers(min_value=1, max_value=60)),
    val_dur=st.one_of(st.none(), st.integers(min_value=1, max_value=60)),
    delta=st.integers(min_value=-2, max_value=62),
)
def test_hist41_statutory_node_is_active_on_conjunctive_boundaries(
    vf: date, eff_shift: int, eff_dur: int | None, val_dur: int | None, delta: int
) -> None:
    eff_from = vf + timedelta(days=eff_shift)
    eff_to = eff_from + timedelta(days=eff_dur) if eff_dur is not None else None
    val_to = (
        vf + timedelta(days=max(eff_shift + 1, val_dur))
        if val_dur is not None
        else None
    )
    node = _make_node(
        "SYN-41",
        valid_from=vf,
        effective_from=eff_from,
        effective_to=eff_to,
        valid_to=val_to,
    )
    probe = vf + timedelta(days=delta)
    expected = (
        probe >= eff_from
        and (eff_to is None or probe <= eff_to)
        and (val_to is None or probe < val_to)
    )
    assert node.is_active_on(probe) is expected


# --- HIST-42: 2026-12-01 cutover, pending status, REPEALS_UPON_COMMENCEMENT, Cybercrimes alias ---


@given(
    offset=st.integers(min_value=-5, max_value=5),
    alias=st.sampled_from(
        [
            "cybercrimes bill 2026",
            "CYBERCRIMES",
            "ruu jenayah siber",
            "ACT_563",
            "akta 563",
            "a1800",
            "a1801",
            "act 713",
        ]
    ),
)
def test_hist42_cutover_pending_repeal_upon_commencement_and_aliases(
    default_store: TemporalGraphStore, offset: int, alias: str
) -> None:
    st_local = TemporalGraphStore()
    cut = date(2026, 6, 1)
    old_n = _make_node(
        "OLD-563", valid_from=date(2000, 1, 1), text="Legacy Computer Crimes provision"
    )
    new_n = _make_node(
        "NEW-CYBER",
        valid_from=cut,
        effective_from=cut,
        gazette_date=date(2026, 3, 1),
        status=StatutoryStatus.PASSED_PENDING_COMMENCEMENT,
        text="Cybercrimes Bill 2026 provision",
    )
    assert new_n.is_in_force is False
    st_local.upsert_node(old_n)
    st_local.upsert_node(new_n)
    st_local.add_edge(
        StatutoryEdge(
            source_id="NEW-CYBER",
            target_id="OLD-563",
            edge_type=TemporalEdgeType.REPEALS_UPON_COMMENCEMENT,
            effective_date=cut,
        )
    )
    probe = cut + timedelta(days=offset)
    active_ids = {n.node_id for n in st_local.query_point_in_time(probe)}
    assert ("OLD-563" in active_ids) is (probe < cut)
    assert ("NEW-CYBER" in active_ids) is (probe >= cut)

    # Alias ordering check
    canon = normalize_regime_key(alias)
    if "a1800" in alias or "a1801" in alias or "713" in alias:
        assert canon == "ACT_712"
    elif "563" in alias:
        assert canon == "ACT_563"
    elif "cybercrimes" == alias.lower():
        assert canon == "ACT_854"
    else:
        assert canon == "CYBERCRIMES_BILL_2026"

    # Act 712 2026-12-01 cutover on real corpus
    pre = {n.node_id for n in default_store.query_point_in_time(date(2026, 11, 30))}
    post = {n.node_id for n in default_store.query_point_in_time(date(2026, 12, 1))}
    assert "ACT-712-SEC-4-1-V1" in pre and "ACT-712-SEC-4-1-V1" not in post
    assert "ACT-712-SEC-4-1-V2" not in pre and "ACT-712-SEC-4-1-V2" in post


# --- HIST-43 / HIST-44: Modality dominance, pending provenance guard, envelope invariance ---


@given(
    vol_h=st.floats(
        min_value=0.01, max_value=4.0, allow_nan=False, allow_infinity=False
    ),
    mand_h=st.floats(
        min_value=6.0, max_value=72.0, allow_nan=False, allow_infinity=False
    ),
)
def test_hist43_strict_lexicographic_modality_dominance_and_provenance(
    default_store: TemporalGraphStore, vol_h: float, mand_h: float
) -> None:
    st_local = TemporalGraphStore()
    st_local.upsert_node(
        _make_node(
            "MAND-1",
            regime="ACT_709",
            constraints=[
                DeonticConstraint(
                    constraint_id="C-MAND",
                    regime_id="ACT_709",
                    modality="OBLIGATION",
                    metric_key="incident_notice_max_hours",
                    operator="<=",
                    threshold_value=mand_h,
                    unit="hours",
                    description="Mandatory bound",
                )
            ],
        )
    )
    st_local.upsert_node(
        _make_node(
            "VOL-1",
            regime="MOSTI_AIGE",
            constraints=[
                DeonticConstraint(
                    constraint_id="C-VOL",
                    regime_id="MOSTI_AIGE",
                    modality="VOLUNTARY_GUIDELINE",
                    metric_key="incident_notice_max_hours",
                    operator="<=",
                    threshold_value=vol_h,
                    unit="hours",
                    description="Voluntary bound",
                )
            ],
        )
    )
    env = DeonticEnvelopeResolver(st_local).resolve(
        ["ACT_709", "MOSTI_AIGE"], date(2026, 9, 15)
    )
    bound = env.resolved_bounds["incident_notice_max_hours"]
    assert bound.strictest_value == mand_h
    assert bound.modality == "OBLIGATION"

    # counterfactual_auditor_node permits pending IDs ONLY on PRE_COMMENCEMENT_ADVISORY findings
    pending_id = "ACT-877-SEC-21-V1"
    pend_node = default_store.nodes[pending_id]
    active_node = default_store.nodes["PDPA-2010-SEC-9-V2"]
    quote = pend_node.source_spans[0].text
    env_real = DeonticEnvelopeResolver(default_store).resolve(
        ["ACT_709", "ACT_877"], date(2026, 6, 1)
    )
    base_state = {
        "document_id": "AUD-PROV",
        "raw_text": quote,
        "reference_date": "2026-06-01",
        "retrieved_statutes": [active_node],
        "deontic_envelope": env_real.model_dump(mode="json"),
        "retry_count": 0,
        "counterfactual_log": [],
        "hallucination_rejections": 0,
    }
    res_bad = asyncio.run(
        counterfactual_auditor_node(
            {
                **base_state,  # type: ignore[typeddict-item]
                "extracted_clauses": [
                    ClauseAudit(
                        clause_id="C1",
                        exact_quote=quote,
                        severity=RiskSeverity.HIGH,
                        deontic_modality="OBLIGATION",
                        is_pre_commencement_advisory=False,
                        category="Breach",
                        rationale="Bad pending citation on active breach",
                        recommended_redline="Replace with compliant clause.",
                        violated_statute_ids=[pending_id],
                        source_span_ids=[pend_node.source_spans[0].span_id],
                    )
                ],
            }
        )
    )
    assert res_bad["is_grounded"] is False

    res_adv = asyncio.run(
        counterfactual_auditor_node(
            {
                **base_state,  # type: ignore[typeddict-item]
                "extracted_clauses": [
                    ClauseAudit(
                        clause_id="C1",
                        exact_quote=quote,
                        severity=RiskSeverity.MEDIUM,
                        deontic_modality="PRE_COMMENCEMENT_ADVISORY",
                        is_pre_commencement_advisory=True,
                        category="Advisory",
                        rationale="Valid pending advisory citation",
                        recommended_redline="Prepare readiness controls.",
                        violated_statute_ids=[pending_id],
                        source_span_ids=[pend_node.source_spans[0].span_id],
                    )
                ],
            }
        )
    )
    assert res_adv["is_grounded"] is True


@given(
    perm=st.permutations(["pdpa", "act 854", "bnm_rmit", "ACT_709", "cyber"]),
)
def test_hist44_envelope_sorted_unique_ids_and_hash_invariance(
    default_store: TemporalGraphStore, perm: list[str]
) -> None:
    res = DeonticEnvelopeResolver(default_store)
    e1 = res.resolve(["ACT_709", "ACT_854", "BNM_RMIT"], date(2026, 9, 15))
    e2 = res.resolve(perm, date(2026, 9, 15))
    assert e1.envelope_hash == e2.envelope_hash
    assert e2.active_node_ids == sorted(set(e2.active_node_ids))
    assert e2.pending_commencement_node_ids == sorted(
        set(e2.pending_commencement_node_ids)
    )


# --- HIST-50..HIST-53: PII ASCII boundaries & 11-axis cache digest isolation ---


@given(
    state_code=st.sampled_from(["01", "10", "14", "12", "13"]),
    tail=st.integers(min_value=1000, max_value=9999),
    ascii_prefix=st.sampled_from(["REF_", "ID9", "X-"]),
    uni_prefix=st.sampled_from(["编号", "—", "（"]),
)
def test_hist50_pii_ascii_boundary_and_non_ascii_adjacency(
    state_code: str, tail: int, ascii_prefix: str, uni_prefix: str
) -> None:
    nric = f"900101-{state_code}-{tail}"
    # Glued to ASCII alnum/underscore -> must NOT match
    s_glued = f"Contract ref {ascii_prefix}{nric} valid."
    if not ascii_prefix.endswith("-"):
        assert scrub_malaysian_pii(s_glued).redaction_count == 0
    # Adjacent to non-ASCII -> MUST scrub cleanly
    s_uni = f"Nombor {uni_prefix}{nric} aktif."
    rep = scrub_malaysian_pii(s_uni)
    assert nric not in rep.masked_text and rep.redaction_count == 1


@given(
    t1=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=2, max_size=8),
    t2=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=2, max_size=8),
    axis=st.sampled_from(
        [
            "tenant",
            "playbook",
            "end_date",
            "thresh",
            "persona",
            "lang",
            "scope",
            "regimes",
            "as_of",
            "act_filter",
            "graph_digest",
        ]
    ),
)
def test_hist51_hist52_cache_key_11_axis_parameter_separation(
    default_store: TemporalGraphStore, t1: str, t2: str, axis: str
) -> None:
    t_b = t2 if t2 != t1 else f"{t1}-b"
    ast_g, _ = build_contract_ast(
        "HIST51", raw_text="Clause 1: Notify breach within 48 hours."
    )
    rhash = compute_regime_set_hash(["ACT_709"])
    gd = compute_statutory_graph_digest(default_store, as_of_date=date(2026, 9, 15))
    gd_default = compute_statutory_graph_digest(as_of_date=date(2026, 9, 15))
    assert gd_default == gd
    d1 = compute_clause_ast_digest(
        ast_g,
        as_of_date=date(2026, 9, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regime_set_hash=rhash,
        statutory_graph_digest=gd,
        tenant_id=t1,
    )
    et0 = next(iter(ContractEdgeType))
    e_a = ContractDependencyEdge(
        source_clause_id="C1",
        target_clause_id="C2",
        edge_type=et0,
        term_name="alpha",
        trigger_phrase="trig1",
    )
    e_b = ContractDependencyEdge(
        source_clause_id="C1",
        target_clause_id="C2",
        edge_type=et0,
        term_name="beta",
        trigger_phrase="trig2",
    )
    ast_ab = ast_g.model_copy(update={"edges": [e_a, e_b]})
    ast_ba = ast_g.model_copy(update={"edges": [e_b, e_a]})
    assert compute_clause_ast_digest(
        ast_ab,
        as_of_date=date(2026, 9, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regime_set_hash=rhash,
        statutory_graph_digest=gd,
        tenant_id=t1,
    ) == compute_clause_ast_digest(
        ast_ba,
        as_of_date=date(2026, 9, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regime_set_hash=rhash,
        statutory_graph_digest=gd,
        tenant_id=t1,
    )
    d2 = compute_clause_ast_digest(
        ast_g,
        as_of_date=date(2026, 9, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regime_set_hash=rhash,
        statutory_graph_digest=gd,
        tenant_id=t_b,
    )
    assert d1 != d2

    base_req = ComplianceCheckRequest(
        document_id="HIST51-DOC",
        raw_text="Clause 1: Notify breach within 48 hours.",
        as_of_date=date(2026, 9, 15),
        contract_end_date=date(2027, 1, 1),
        regimes=["ACT_709"],
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        persona=OutputPersona.PRACTITIONER,
        language="en",
        abstention_threshold=0.78,
        act_filter="Act 709",
    )
    k_base = _cache_key(
        base_req, tenant_id=t1, playbook_digest="pb1", statutory_graph_digest="gd1"
    )
    if axis == "tenant":
        k_alt = _cache_key(
            base_req, tenant_id=t_b, playbook_digest="pb1", statutory_graph_digest="gd1"
        )
    elif axis == "playbook":
        k_alt = _cache_key(
            base_req, tenant_id=t1, playbook_digest="pb2", statutory_graph_digest="gd1"
        )
    elif axis == "graph_digest":
        k_alt = _cache_key(
            base_req, tenant_id=t1, playbook_digest="pb1", statutory_graph_digest="gd2"
        )
    else:
        upd_map: dict[str, dict[str, Any]] = {
            "end_date": {"contract_end_date": date(2028, 1, 1)},
            "thresh": {"abstention_threshold": 0.65},
            "persona": {"persona": OutputPersona.RAKYAT},
            "lang": {"language": "bm"},
            "scope": {"territorial_scope": TerritorialScope.SABAH},
            "regimes": {"regimes": ["ACT_709", "ACT_854"]},
            "as_of": {"as_of_date": date(2026, 12, 1)},
            "act_filter": {"act_filter": "Act 854"},
        }
        k_alt = _cache_key(
            base_req.model_copy(update=upd_map[axis]),
            tenant_id=t1,
            playbook_digest="pb1",
            statutory_graph_digest="gd1",
        )
    assert k_base != k_alt


@given(
    t1=st.floats(min_value=1.0, max_value=48.0, allow_nan=False, allow_infinity=False),
    t2=st.floats(
        min_value=49.0, max_value=168.0, allow_nan=False, allow_infinity=False
    ),
)
def test_hist53_content_addressed_cache_sensitivity_and_bound(
    t1: float, t2: float
) -> None:
    c1 = DeonticConstraint(
        constraint_id="C1",
        regime_id="ACT_709",
        modality="OBLIGATION",
        metric_key="incident_notice_max_hours",
        operator="<=",
        threshold_value=t1,
        unit="hours",
        description="d",
    )
    c2 = c1.model_copy(update={"threshold_value": t2})
    n1 = _make_node("N53", constraints=[c1])
    n2 = _make_node("N53", constraints=[c2])
    assert _constraint_sig(n1) != _constraint_sig(n2)
    assert _node_content_key(n1, None) != _node_content_key(n2, None)
    d1 = compute_statutory_graph_digest(as_of_date=date(2026, 9, 15), active_nodes=[n1])
    d2 = compute_statutory_graph_digest(as_of_date=date(2026, 9, 15), active_nodes=[n2])
    assert d1 != d2
    n3 = n1.model_copy(update={"status": StatutoryStatus.AMENDED})
    assert (
        compute_statutory_graph_digest(as_of_date=date(2026, 9, 15), active_nodes=[n3])
        != d1
    )


# --- HIST-54 / HIST-55 / HIST-56 / HIST-70: Hybrid retriever calibration, ablation, reranker ---


@given(enable_temp=st.booleans(), enable_rrf=st.booleans())
def test_hist54_retriever_ablation_telemetry_honesty(
    default_store: TemporalGraphStore, enable_temp: bool, enable_rrf: bool
) -> None:
    ret = HybridStatutoryRetriever(store=default_store)
    res = ret.explain(
        query="MyInvois consolidated e-invoice exceeds RM 10,000 Act 53 s. 82C",
        as_of_date=date(2024, 1, 1),
        enable_temporal_filter=enable_temp,
        enable_rrf_dense=enable_rrf,
        top_k=5,
    )
    for c in res.candidates:
        if not enable_rrf:
            assert c.graph_boost_score == 0.0
            assert 0.0 <= c.calibrated_score <= 0.99
        else:
            assert 0.005 <= c.calibrated_score <= 0.995
        if enable_temp:
            assert c.temporal_valid is True


@given(
    pure_num=st.integers(min_value=10, max_value=99999).map(str),
    pure_alpha=st.text(alphabet="abcdefghjkmnpqrstuvwxyz", min_size=4, max_size=10),
    s_a=st.text(alphabet="abcde 123", min_size=0, max_size=25),
    s_b=st.text(alphabet="abcde 123", min_size=0, max_size=25),
)
def test_hist55_ocr_pure_tokens_and_trigram_cosine_algebra(
    pure_num: str, pure_alpha: str, s_a: str, s_b: str
) -> None:
    assert normalize_ocr_text(pure_num) == pure_num
    assert normalize_ocr_text(pure_alpha) == pure_alpha
    assert normalize_ocr_text("Sect10n 12B n0tification") == "Section 12B notification"
    assert abs(_char_trigram_cosine(s_a, s_b) - _char_trigram_cosine(s_b, s_a)) < 1e-12
    assert 0.0 <= _char_trigram_cosine(s_a, s_b) <= 1.0
    if len(s_a) >= 3:
        assert abs(_char_trigram_cosine(s_a, s_a) - 1.0) < 1e-12


@given(
    foreign=st.sampled_from(
        ["Delaware LLC", "UK GDPR ICO", "EU AI Act", "Singapore Employment Act"]
    ),
    my_nexus=st.sampled_from(["Malaysia", "PDPA 2010", "BNM RMiT", "MyInvois"]),
    num_fmt=st.sampled_from(["RM 10,000", "RM 10,000.00"]),
    sec_num=st.sampled_from(["12B", "82C", "129"]),
)
def test_hist56_platt_calibration_foreign_gating_and_bm_stems(
    default_store: TemporalGraphStore,
    foreign: str,
    my_nexus: str,
    num_fmt: str,
    sec_num: str,
) -> None:
    assert _has_exclusive_foreign_law_signal(f"Governed by {foreign}") is True
    assert (
        _has_exclusive_foreign_law_signal(f"Subject to {foreign} and {my_nexus}")
        is False
    )
    assert "rm10000" in tokenize_bilingual(num_fmt, include_stems=True)
    assert "rm10000" not in tokenize_bilingual(num_fmt, include_stems=False)
    assert f"sec{sec_num.lower()}" in tokenize_bilingual(
        f"Section {sec_num}", include_stems=True
    )
    assert stem_bm_token("disatukan") == "satu"
    assert stem_bm_token("pematuhan") == "patuh"

    ret = HybridStatutoryRetriever(store=default_store)
    ood = ret.explain(
        query=f"{foreign} vendor pantry supply agreement", as_of_date=date(2026, 9, 15)
    )
    assert ood.is_abstained is True
    assert 0.005 <= ood.max_score <= 0.995


@given(
    tier=st.sampled_from(list(AuthorityTier)),
    query=st.sampled_from(["personal data breach 72 hours", "zzz unrelated query"]),
)
def test_hist70_reranker_overruled_penalty_and_unit_bounds(
    tier: AuthorityTier, query: str
) -> None:
    n_ok = _make_node("SAME-1", tier=tier, overruled=False)
    n_bad = _make_node("SAME-1", tier=tier, overruled=True)
    _, _, _, _, sp_ok = rerank_statutes_and_spans(query, [n_ok])
    _, _, _, _, sp_bad = rerank_statutes_and_spans(query, [n_bad])
    if sp_ok:
        assert sp_bad
        assert 0.0 <= sp_ok[0].final_score <= 1.0
        assert 0.0 <= sp_bad[0].final_score <= 1.0
        expected = round(max(0.0, sp_ok[0].final_score - 0.25), 4)
        assert abs(sp_bad[0].final_score - expected) < 2e-4
    else:
        assert sp_bad == []


def test_hist53_clause_ast_cache_memory_ttl_lru_and_redis() -> None:
    with pytest.raises(ValueError, match="Unsupported CLAUSE_CACHE_BACKEND"):
        ClauseASTCache(backend="sqlite")
    from lexgraph_lah.compliance import clause_cache as _cc_mod

    with (
        patch.object(_cc_mod.settings, "clause_cache_redis_url", ""),
        pytest.raises(RuntimeError, match="CLAUSE_CACHE_REDIS_URL"),
    ):
        ClauseASTCache(backend="redis", redis_url="")

    seen_urls: list[str] = []

    class _RedisFromUrlStub:
        @staticmethod
        def from_url(url: str) -> object:
            seen_urls.append(url)
            return object()

    with (
        patch.object(_cc_mod.settings, "clause_cache_redis_url", ""),
        patch.object(
            _cc_mod.importlib,
            "import_module",
            return_value=type("_RM", (), {"Redis": _RedisFromUrlStub})(),
        ),
    ):
        ClauseASTCache(backend="redis", redis_url="redis://custom:6379/1")
    assert seen_urls == ["redis://custom:6379/1"]

    cache = ClauseASTCache(backend="memory", ttl_seconds=60, max_entries=2)
    assert cache.backend_name == "memory"
    assert cache.get("") is None
    cache.set("", {"ignored": True})
    cache.delete("")
    assert cache.size() == 0

    cache.set("k1", {"v": 1})
    cache.set("k2", {"v": 2})
    assert cache.get("k1") == {"v": 1}
    cache.set("k3", {"v": 3})
    assert cache.get("k2") is None
    assert cache.size() == 2
    cache.delete("k1")
    assert cache.get("k1") is None
    cache.clear()
    assert cache.size() == 0

    now = [100.0]
    with patch(
        "lexgraph_lah.compliance.clause_cache.time.monotonic",
        side_effect=lambda: now[0],
    ):
        tcache = ClauseASTCache(backend="memory", ttl_seconds=5)
        tcache.set("exp", {"v": 9})
        tcache.set("exp_size", {"v": 10})
        tcache.set("perm", {"v": 11}, ttl_seconds=0)
        assert tcache.size() == 3
        now[0] = 105.0  # exact boundary now == expires_at must expire (>=)
        assert tcache.get("exp") is None
        assert tcache.size() == 1
        assert tcache.get("perm") == {"v": 11}

    class _FakeRedis:
        def __init__(self) -> None:
            self.data: dict[str, str | bytes] = {}
            self.ttl_seen: dict[str, int | None] = {}

        def get(self, key: str) -> str | bytes | None:
            return self.data.get(key)

        def setex(self, key: str, time: int, value: str) -> None:
            self.data[key] = value.encode("utf-8")
            self.ttl_seen[key] = time

        def set(self, key: str, value: str) -> None:
            self.data[key] = value
            self.ttl_seen[key] = None

        def delete(self, *keys: str) -> None:
            for k in keys:
                self.data.pop(k, None)

    rc = _FakeRedis()
    rcache = ClauseASTCache(backend="redis", ttl_seconds=10, redis_client=rc)
    assert rcache.backend_name == "redis"
    rcache.set("rk", {"ok": True})
    rcache.set("rk0", {"ok": 0}, ttl_seconds=0)
    assert rc.ttl_seen["lexgraph:clause_cache:rk"] == 10
    assert rc.ttl_seen["lexgraph:clause_cache:rk0"] is None
    assert rcache.get("rk") == {"ok": True}
    assert rcache.get("rk0") == {"ok": 0}
    assert rcache.size() == 0
    rcache.clear()
    assert rcache.get("rk") == {"ok": True}
    rcache.delete("rk")
    assert rcache.get("rk") is None

    n_none = _make_node("N-NONE").model_copy(update={"regime_code": None})
    n_act = _make_node("N-ACT", regime="ACT_709")
    assert compute_statutory_graph_digest(
        as_of_date=date(2026, 9, 15), regimes=["ACT_709"], active_nodes=[n_none, n_act]
    ) == compute_statutory_graph_digest(
        as_of_date=date(2026, 9, 15), regimes=["ACT_709"], active_nodes=[n_act]
    )


# --- HIST-59 / HIST-60 / HIST-61 / HIST-64 / HIST-68 / HIST-69 ---


def test_hist59_ui_select_options_match_backend_schemas() -> None:
    html = (_REPO_ROOT / "src/lexgraph_lah/ui/workbench.html").read_text(
        encoding="utf-8"
    )
    m_inst = re.search(
        r'<select[^>]*id=["\']expInstrumentSelect["\'][^>]*>(.*?)</select>',
        html,
        re.DOTALL,
    )
    assert m_inst is not None
    for opt in re.findall(r'<option[^>]*value=["\']([^"\']+)["\']', m_inst.group(1)):
        res = calculate_stamp_duty(
            instrument_type=opt,  # type: ignore[arg-type]
            principal_value_myr=Decimal("10000.00"),
            as_of_date=date(2026, 9, 15),
        )
        assert res.total_payable_myr >= Decimal("0.00")

    m_terr = re.search(
        r'<select[^>]*id=["\']oblTerritorySelect["\'][^>]*>(.*?)</select>',
        html,
        re.DOTALL,
    )
    assert m_terr is not None
    terr_opts = re.findall(r'<option[^>]*value=["\']([^"\']+)["\']', m_terr.group(1))
    assert set(terr_opts) == set(MALAYSIA_TERRITORIES)
    for t in terr_opts:
        assert normalize_territory(t) == t


@given(
    tz_offset=st.integers(min_value=-12, max_value=14),
    is_aware=st.booleans(),
    leap_years=st.integers(min_value=1, max_value=5),
)
def test_hist60_myt_timezone_fallback_and_feb29_closure(
    tz_offset: int, is_aware: bool, leap_years: int
) -> None:
    def _boom(_: str) -> object:
        raise ZoneInfoNotFoundError("no tzdata")

    with patch("lexgraph_lah.compliance.sla_cascade.ZoneInfo", side_effect=_boom):
        tz = get_kuala_lumpur_tz()
        assert tz.utcoffset(datetime(2026, 9, 15)) == timedelta(hours=8)

    dt = datetime(2026, 6, 1, 10, 0, tzinfo=UTC if not is_aware else None)
    if is_aware:
        dt = datetime(2026, 6, 1, 10, 0, tzinfo=timezone(timedelta(hours=tz_offset)))
        myt = to_myt(dt)
        assert myt.utcoffset() == timedelta(hours=8)
        assert myt.timestamp() == dt.timestamp()
    else:
        myt = to_myt(datetime(2026, 6, 1, 10, 0))
        assert myt.utcoffset() == timedelta(hours=8)

    res_d = _add_years(date(2024, 2, 29), leap_years)
    assert res_d.month == 2 and res_d.day == (29 if leap_years % 4 == 0 else 28)


@given(idx=st.integers(min_value=0, max_value=len(_SAFE_HARBOR_CLAUSE_LIBRARY) - 1))
def test_hist61_safe_harbor_multi_regime_filter_and_alias_parity(idx: int) -> None:
    clause = _SAFE_HARBOR_CLAUSE_LIBRARY[idx]
    all_regs = {clause["regime_id"], *clause.get("regime_ids", ())}
    for reg in all_regs:
        out = asyncio.run(get_word_addin_safe_harbor_clauses(regime=reg, q=None))
        assert any(c["clause_id"] == clause["clause_id"] for c in out["clauses"])
    out_53 = asyncio.run(get_word_addin_safe_harbor_clauses(regime="ACT_53", q=None))
    assert any(c["clause_id"] == "SH-FISCAL-378-53" for c in out_53["clauses"])


@given(
    use_legacy=st.booleans(),
    doc_id=st.text(alphabet="ABCDEF0123456789-", min_size=2, max_size=10),
)
def test_hist64_portfolio_contract_input_alias_symmetry(
    use_legacy: bool, doc_id: str
) -> None:
    payload = (
        {"contract_id": doc_id, "text": "Clause 1: Laws of Malaysia."}
        if use_legacy
        else {"document_id": doc_id, "raw_text": "Clause 1: Laws of Malaysia."}
    )
    m = PortfolioContractInput.model_validate(payload)
    assert m.document_id == m.contract_id == doc_id
    assert m.raw_text == m.text == "Clause 1: Laws of Malaysia."
    with pytest.raises(ValidationError):
        PortfolioContractInput.model_validate({"document_id": "   ", "raw_text": "ok"})


def test_hist68_version_coherence_and_prod_env_validation() -> None:
    expected = tomllib.loads(
        (_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    )["project"]["version"]
    app = create_app()
    assert app.version == expected
    assert SERVER_INFO["version"] == expected
    sarif = build_sarif_210_log(
        findings=[],
        as_of_date=date(2026, 9, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regimes=["ACT_709"],
    )
    assert sarif["runs"][0]["tool"]["driver"]["semanticVersion"] == expected
    wb_html = (_REPO_ROOT / "src/lexgraph_lah/ui/workbench.html").read_text(
        encoding="utf-8"
    )
    assert expected in wb_html


@given(
    bad_date=st.sampled_from(["2026-13-45", "not-a-date", "2026/01/01"]),
    bad_backend=st.sampled_from(["mysql", "dynamo", ""]),
    dsn=st.sampled_from(["postgres://user:pw@db/app", "secret"]),
)
def test_hist68_validate_env_example_fuzz(
    bad_date: str, bad_backend: str, dsn: str
) -> None:
    base_ok = (
        "POSTGRES_PASSWORD=\nNEO4J_AUTH=\nLEXGRAPH_API_KEYS=\nJWT_SECRET=\n"
        "LEXGRAPH_ATTESTATION_SEED=\nOBLIGATION_STORE_BACKEND=postgres\nOBLIGATION_POSTGRES_DSN=\n"
    )
    assert validate_env_example_text(base_ok) == []
    assert (
        validate_env_example_text(
            base_ok + f"CYBERCRIMES_BILL_2026_COMMENCEMENT_DATE={bad_date}\n"
        )
        != []
    )
    assert validate_env_example_text(base_ok.replace("postgres", bad_backend)) != []
    assert validate_env_example_text(base_ok + f"OBLIGATION_POSTGRES_DSN={dsn}\n") != []


@settings(max_examples=20, suppress_health_check=[HealthCheck.too_slow])
@given(
    xlsx_first=st.booleans(),
    nric_mid=st.sampled_from(["14", "10", "01", "12"]),
    tail=st.integers(min_value=1000, max_value=9999),
)
def test_hist69_deal_room_mixed_txt_xlsx_pii_token_parity(
    default_store: TemporalGraphStore,
    memory_ledger: AttestationLedger,
    xlsx_first: bool,
    nric_mid: str,
    tail: int,
) -> None:
    import base64

    nric = f"910202-{nric_mid}-{tail}"
    email = f"officer{tail}@vendor.example.my"
    xlsx_b = assemble_xlsx_bytes([("Sched", [["Contact", "NRIC"], [email, nric]])])
    d_txt = DealRoomDocumentInput(
        doc_id="MSA-TXT",
        doc_role="MSA",
        raw_text=f"MSA: Officer {email} (NRIC {nric}). Governed by Laws of Malaysia. Notify within 2 hours.",
    )
    d_xlsx = DealRoomDocumentInput(
        doc_id="SCHED-XLSX",
        doc_role="SOW_PRICING",
        filename="sched.xlsx",
        xlsx_base64=base64.b64encode(xlsx_b).decode("ascii"),
    )
    docs = [d_xlsx, d_txt] if xlsx_first else [d_txt, d_xlsx]
    pii_store = EncryptedPIISessionStore(backend="memory")
    req = DealRoomVerifyRequest(
        packet_id="PKT-H69",
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709", "ACT_53"],
        documents=docs,
    )
    rep = verify_deal_room_coherence(
        req,
        tenant_id="t-h69",
        store=default_store,
        ledger=memory_ledger,
        pii_store=pii_store,
        record_telemetry=False,
    )
    assert rep.pii_scrub_summary is not None
    assert rep.pii_scrub_summary.redaction_count >= 2
    sess = pii_store.load_session("t-h69", rep.audit_session_id or "")
    assert sess is not None
    # Both NRIC and email occur once in canonical vault map shared across both docs
    assert nric in sess.values() and email in sess.values()
    nric_tokens = [k for k, v in sess.items() if v == nric]
    assert len(nric_tokens) == 1


def test_phase2_clause_cache_ttl_regime_and_alpha_rename_boundaries() -> None:
    from lexgraph_lah.compliance.clause_cache import _normalize_clause_text
    from lexgraph_lah.schemas.domain import (
        AuthorityTier,
        SourceSpan,
        StatutoryNode,
        StatutoryStatus,
    )

    assert (
        _normalize_clause_text("[EMAIL_1] to [EMAIL_1]") == "[EMAIL_#1] to [EMAIL_#1]"
    )
    assert (
        _normalize_clause_text("[EMAIL_1] to [EMAIL_2]") == "[EMAIL_#1] to [EMAIL_#2]"
    )
    c0 = ClauseASTCache(ttl_seconds=0)
    c0.set("k", {"ok": True}, ttl_seconds=0)
    assert c0.get("k") == {"ok": True}
    with pytest.raises(ValueError):
        ClauseASTCache(ttl_seconds=-1)
    with pytest.raises(ValueError):
        c0.set("k", {"ok": True}, ttl_seconds=-1)

    empty_reg = StatutoryNode(
        node_id="EMPTY-REG",
        act_name="Test",
        act_number="Act X",
        section_code="s. 1",
        text="Test empty regime node.",
        source_spans=[
            SourceSpan(
                span_id="SP-ER", act_number="Act X", section_id="s. 1", text="Test"
            )
        ],
        authority_tier=AuthorityTier.TIER_2_ACT_OF_PARLIAMENT,
        valid_from=date(2024, 1, 1),
        effective_from=date(2024, 1, 1),
        status=StatutoryStatus.ACTIVE,
        regime_code="",
    )
    act709 = empty_reg.model_copy(
        update={"node_id": "ACT709-ONLY", "regime_code": "ACT_709"}
    )
    d_both = compute_statutory_graph_digest(
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709"],
        active_nodes=[act709, empty_reg],
    )
    d_one = compute_statutory_graph_digest(
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709"],
        active_nodes=[act709],
    )
    assert d_both == d_one

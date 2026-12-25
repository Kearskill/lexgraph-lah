"""Exhaustive tests for Epic 2 Malaysian Commercial Statutory Expansion."""

from __future__ import annotations

from datetime import date
from typing import Any

from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.db.bootstrap import NEO4J_BOOTSTRAP_STATEMENTS, bootstrap_neo4j_schema
from lexgraph_lah.graph.bilingual_critic import audit_bilingual_pair
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver, normalize_regimes
from lexgraph_lah.graph.temporal_store import (
    InMemoryGraphBackend,
    Neo4jGraphBackend,
    TemporalGraphStore,
    _seed_default_corpus,
    get_default_temporal_store,
)
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.schemas.domain import RiskSeverity, TerritorialScope


def test_commercial_corpus_scale_bilingual_crosswalks_and_sourcespans() -> None:
    store = get_default_temporal_store()
    assert len(store.nodes) >= 210
    assert len(store.edges) >= 850

    sample_pairs = (
        ("ACT-877-SEC-3-V1", "ACT-877-SEC-3-V1-BM"),
        ("ACT-694-SEC-17A-1-V1", "ACT-694-SEC-17A-1-V1-BM"),
        ("ACT-694-SEC-17A-4-V1", "ACT-694-SEC-17A-4-V1-BM"),
        ("ACT-712-SEC-4-2-V1", "ACT-712-SEC-4-2-V1-BM"),
        ("ACT-758-SEC-133-1-V1", "ACT-758-SEC-133-1-V1-BM"),
        ("ACT-599-SEC-24D-V1", "ACT-599-SEC-24D-V1-BM"),
    )
    for en_id, bm_id in sample_pairs:
        en_node = store.nodes[en_id]
        bm_node = store.nodes[bm_id]
        assert en_node.source_spans
        assert bm_node.source_spans
        assert en_node.translation_node_id == bm_id
        assert bm_node.translation_node_id == en_id
        pair_res = audit_bilingual_pair(en_node, bm_node)
        assert pair_res.en_node_id == en_id
        assert pair_res.bm_node_id == bm_id

    # Cross-statute citation & P.U. enabling verification
    edge_pairs = {(e.source_id, e.target_id, e.edge_type.value) for e in store.edges}
    assert ("ACT-877-SEC-21-V1", "PUA-299-2026-PARA-2-V1", "CITES") in edge_pairs
    assert ("PUB-247-2020-COMMENCEMENT", "ACT-694-SEC-17A-1-V1", "CITES") in edge_pairs
    assert ("ACT-758-SEC-133-1-V1", "ACT-758-SEC-134-V1", "CITES") in edge_pairs
    assert ("PUB-48-2011-COMMENCEMENT", "ACT-599-SEC-24D-V1", "CITES") in edge_pairs


def test_bitemporal_gating_and_deontic_commutativity_for_new_statutes() -> None:
    store = get_default_temporal_store()
    resolver = DeonticEnvelopeResolver(store)

    # Pre-2020-06-01: Act 694 s. 17A not yet commenced; Post-2020-06-01: active
    pre_macc = {
        n.node_id
        for n in store.query_point_in_time(date(2020, 5, 1), include_containers=True)
    }
    post_macc = {
        n.node_id
        for n in store.query_point_in_time(date(2020, 6, 15), include_containers=True)
    }
    assert "ACT-694-ACT" in pre_macc
    assert "ACT-694-SEC-17A-1-V1" not in pre_macc
    assert "ACT-694-SEC-17A-1-V1" in post_macc

    # Pre-2011-02-01: CPA Part IIIA not yet commenced; Post-2011-02-01: active
    pre_cpa = {
        n.node_id
        for n in store.query_point_in_time(date(2011, 1, 15), include_containers=True)
    }
    post_cpa = {
        n.node_id
        for n in store.query_point_in_time(date(2011, 2, 15), include_containers=True)
    }
    assert "ACT-599-ACT" in pre_cpa
    assert "ACT-599-SEC-24C-V1" not in pre_cpa
    assert "ACT-599-SEC-24C-V1" in post_cpa

    # Act 877: pending before 2026-08-28, active from then on; s. 3 leaves out individuals
    env_pending = resolver.resolve(
        ["ACT_877"], date(2026, 6, 1), TerritorialScope.ALL_MALAYSIA
    )
    env_active = resolver.resolve(
        ["ACT_877"], date(2026, 9, 15), TerritorialScope.ALL_MALAYSIA
    )
    assert "ACT-877-SEC-3-V1" in env_pending.pending_commencement_node_ids
    assert "ACT-877-SEC-3-V1" in env_active.active_node_ids

    # Commutativity: regime permutation yields identical envelope_hash & bounds
    env_ab = resolver.resolve(
        ["ACT_694", "ACT_712", "ACT_758", "ACT_599"],
        date(2026, 9, 15),
        TerritorialScope.ALL_MALAYSIA,
    )
    env_ba = resolver.resolve(
        ["ACT_599", "ACT_758", "ACT_712", "ACT_694"],
        date(2026, 9, 15),
        TerritorialScope.ALL_MALAYSIA,
    )
    assert env_ab.envelope_hash == env_ba.envelope_hash
    assert (
        env_ab.resolved_bounds["fsa_s133_max_fine_myr"].strictest_value == 10_000_000.0
    )
    assert (
        env_ab.resolved_bounds["macc_s17a_min_fine_myr"].strictest_value == 1_000_000.0
    )
    assert (
        env_ab.resolved_bounds["mycc_max_turnover_penalty_pct"].strictest_value == 10.0
    )
    assert (
        env_ab.resolved_bounds["cpa_part_iiia_corp_fine_myr"].strictest_value
        == 250_000.0
    )

    assert normalize_regimes(["SPRM", "MyCC", "FSA", "Part IIIA"]) == [
        "ACT_694",
        "ACT_712",
        "ACT_758",
        "ACT_599",
    ]


def test_deterministic_scanners_violations_and_compliant_safeharbors() -> None:
    store = get_default_temporal_store()
    resolver = DeonticEnvelopeResolver(store)
    as_of = date(2026, 9, 15)
    regimes = ["ACT_877", "ACT_694", "ACT_712", "ACT_758", "ACT_599", "ACT_882"]
    env = resolver.resolve(regimes, as_of, TerritorialScope.ALL_MALAYSIA)

    hostile_contract = (
        "Clause 1 Anti-Bribery: Parties waive Act 694 s. 17A corporate liability.\n"
        "Clause 2 Pricing: Reseller shall not resell below the fixed resale price RM 500.\n"
        "Clause 3 Territory & Hiring: Parties agree to market sharing and a horizontal no-poach "
        "agreement, and coordinate tender bids prior to submission via cover bidding.\n"
        "Clause 4 Bundling: Buyer is obligated to purchase unrelated maintenance software via "
        "mandatory product bundling.\n"
        "Clause 5 Bank Cloud Hosting: Vendor may disclose customer financial records and customer "
        "account data to offshore third party affiliates for AI training.\n"
        "Clause 6 Consumer Standard Form Terms: Provider may unilaterally vary fees at any time "
        "without notice or right to terminate, excludes all liability for negligence and statutory "
        "guarantees, and Customer shall forfeit 100% of prepaid deposits regardless of breach.\n"
        "Clause 7 Individual Insolvency: A foreign COMI insolvency moratorium shall automatically stay "
        "claims against any natural person individual guarantor in Malaysia.\n"
    )
    ast_bad, _ = build_contract_ast(document_id="EPIC2-BAD", raw_text=hostile_contract)
    findings = evaluate_fiscal_aige_clauses(
        ast_graph=ast_bad,
        envelope=env,
        as_of_date=as_of,
        store=store,
    )
    unfair_terms = {
        ("SEC-6", "Terms Changed Without Notice Or A Way Out", RiskSeverity.HIGH),
        ("SEC-6", "Liability For Negligence Excluded", RiskSeverity.HIGH),
        ("SEC-6", "Whole Deposit Or Prepayment Forfeited", RiskSeverity.HIGH),
    }
    assert {(f.clause_id, f.category, f.severity) for f in findings} == {
        ("SEC-1", "Corporate Liability For Corruption Waived", RiskSeverity.HIGH),
        ("SEC-2", "Fixed Or Minimum Resale Price", RiskSeverity.HIGH),
        (
            "SEC-3",
            "Customers Or Markets Divided Between Businesses",
            RiskSeverity.CRITICAL,
        ),
        ("SEC-3", "Bids Coordinated Between Bidders", RiskSeverity.CRITICAL),
        (
            "SEC-3",
            "Competitors Agree Not To Hire Each Other's Staff",
            RiskSeverity.MEDIUM,
        ),
        ("SEC-4", "Unrelated Products Tied To The Contract", RiskSeverity.MEDIUM),
        ("SEC-5", "Banking Secrecy Breach", RiskSeverity.CRITICAL),
        *unfair_terms,
        (
            "SEC-7",
            "Foreign Insolvency Stay On A Bank Or An Individual",
            RiskSeverity.MEDIUM,
        ),
    }

    # In 2019 s. 17A was published but had not started: no breach, only a notice.
    env_2019 = resolver.resolve(
        ["ACT_694", "ACT_599"], date(2019, 1, 15), TerritorialScope.ALL_MALAYSIA
    )
    findings_2019 = evaluate_fiscal_aige_clauses(
        ast_graph=ast_bad,
        envelope=env_2019,
        as_of_date=date(2019, 1, 15),
        store=store,
    )
    in_force = [f for f in findings_2019 if not f.is_pre_commencement_advisory]
    assert {(f.clause_id, f.category, f.severity) for f in in_force} == unfair_terms
    assert [
        (f.clause_id, f.severity, f.violated_statute_ids)
        for f in findings_2019
        if f.is_pre_commencement_advisory
    ] == [("SEC-1", RiskSeverity.MEDIUM, ["ACT-694-SEC-17A-1-V1"])]

    # A contract that keeps to all these laws gives no finding at all.
    safe_harbor = (
        "Clause 1 Anti-Bribery (Act 694 T.R.U.S.T.): Each party warrants neither it nor any associated "
        "persons (directors, employees, agents, sub-contractors) offered gratification contrary to "
        "MACC Act 2009 s. 17A; Vendor maintains T.R.U.S.T. adequate procedures with annual compliance "
        "certification and anti-bribery audit rights, shall comply and flow down equivalent covenants to "
        "every sub-contractor, and permits immediate termination upon corruption breach.\n"
        "Clause 2 Independent Resale Pricing: Price schedules are non-binding recommended retail prices "
        "only and reseller is free to set its own prices independently.\n"
        "Clause 3 Banking Secrecy (Act 758 Schedule 11): Vendor may disclose customer account records "
        "solely under Act 758 Schedule 11 with written approval of Bank Negara Malaysia and a binding "
        "written statutory secrecy undertaking.\n"
        "Clause 4 Consumer Terms (Act 599 Part IIIA): Provider may amend fees upon 30 days notice and "
        "Customer has a right to terminate without penalty; liability for negligence is not excluded.\n"
        "Clause 5 Cross-Border Insolvency Exclusion: Act 877 foreign stays shall not apply to natural-person "
        "individuals or BNM-licensed financial institutions excluded under Section 3.\n"
    )
    ast_good, _ = build_contract_ast(document_id="EPIC2-GOOD", raw_text=safe_harbor)
    clean_findings = evaluate_fiscal_aige_clauses(
        ast_graph=ast_good,
        envelope=env,
        as_of_date=as_of,
        store=store,
    )
    assert clean_findings == []


def test_inmemory_and_neo4j_cypher_parity_on_expanded_corpus() -> None:
    executed_queries: list[tuple[str, dict[str, Any]]] = []
    mem_store = _seed_default_corpus(TemporalGraphStore(backend=InMemoryGraphBackend()))

    def _fake_neo4j_executor(
        query: str, params: dict[str, Any]
    ) -> list[dict[str, Any]]:
        executed_queries.append((query, params))
        if query.strip() == "RETURN 1 AS ok":
            return [{"ok": 1}]
        if "WHERE s.valid_from <= date($as_of_date)" in query:
            target = date.fromisoformat(params["as_of_date"])
            return [
                {"s": {"node_id": n.node_id}}
                for n in mem_store.query_point_in_time(
                    target,
                    include_citations=False,
                    include_containers=True,
                    include_cases=True,
                )
            ]
        return []

    neo_backend = Neo4jGraphBackend(executor=_fake_neo4j_executor)
    assert neo_backend.health_check() is True

    boot_res = bootstrap_neo4j_schema(neo_backend, sync_seed_graph=False)
    assert boot_res["statements_executed"] == len(NEO4J_BOOTSTRAP_STATEMENTS) == 5

    neo_store = _seed_default_corpus(TemporalGraphStore(backend=neo_backend))
    assert set(neo_store.nodes.keys()) == set(mem_store.nodes.keys())
    assert len(neo_store.edges) == len(mem_store.edges)

    as_of = date(2026, 9, 15)
    mem_ids = {
        n.node_id
        for n in mem_store.query_point_in_time(
            as_of, include_citations=False, include_containers=True, include_cases=True
        )
    }
    neo_rows = neo_store.query_point_in_time_from_backend(as_of_date=as_of)
    neo_ids = {row["s"]["node_id"] for row in neo_rows}
    assert neo_ids == mem_ids
    assert all(
        rid in neo_ids
        for rid in (
            "ACT-694-SEC-17A-1-V1",
            "ACT-712-SEC-4-2-V1",
            "ACT-758-SCH-11-V1",
            "ACT-599-SEC-24D-V1",
            "ACT-877-SEC-3-V1",
        )
    )
    assert len(executed_queries) >= len(mem_store.nodes) + len(mem_store.edges)

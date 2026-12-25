"""Phase 3 verification tests: bi-temporal cutover boundaries & stateless horizon sweep."""

from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from lexgraph_lah.api.routes import _COMPLIANCE_CACHE, _DEFAULT_TEMPORAL_STORE
from lexgraph_lah.cli.audit_cli import main as audit_main
from lexgraph_lah.cli.audit_cli import run_cli_audit
from lexgraph_lah.cli.commands import dispatch_cli_subcommand
from lexgraph_lah.compliance.clause_cache import default_clause_cache
from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.config import settings
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.horizon_sweep import (
    collect_statutory_cutover_dates,
    sweep_contract_horizon,
)
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.main import app
from lexgraph_lah.schemas.domain import (
    AuthorityTier,
    HierarchyLevel,
    RiskSeverity,
    StatutoryNode,
    StatutoryStatus,
    TemporalEdgeType,
    TerritorialScope,
)
from lexgraph_lah.security.auth import (
    default_api_key_registry,
    default_rate_limiter,
    hash_api_key,
)


def _sample_node(
    *,
    valid_from: date,
    effective_from: date | None = None,
    effective_to: date | None = None,
    valid_to: date | None = None,
    gazette_date: date | None = None,
    status: StatutoryStatus = StatutoryStatus.ACTIVE,
) -> StatutoryNode:
    return StatutoryNode(
        node_id="TEST-NODE-BOUND-1",
        act_name="Test Enactment",
        act_number="Act 999",
        section_code="SEC-1",
        hierarchy_level=HierarchyLevel.SECTION,
        language="en",
        text="Test statutory provision for boundary precision verification.",
        gazette_date=gazette_date,
        valid_from=valid_from,
        effective_from=effective_from,
        effective_to=effective_to,
        valid_to=valid_to,
        status=status,
        authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
        territorial_scope=[TerritorialScope.ALL_MALAYSIA],
        regime_code="ACT_709",
    )


def test_statutory_node_point_in_time_and_leap_boundaries() -> None:
    eff = date(2026, 6, 1)
    eff_end = date(2026, 11, 30)
    val_end = date(2026, 12, 1)
    node = _sample_node(
        valid_from=date(2026, 5, 1),
        effective_from=eff,
        effective_to=eff_end,
        valid_to=val_end,
        status=StatutoryStatus.AMENDED,
    )
    assert node.is_active_on(eff - timedelta(days=1)) is False
    assert node.is_active_on(eff) is True
    assert node.is_active_on(eff_end) is True
    assert node.is_active_on(eff_end + timedelta(days=1)) is False
    assert node.is_active_on(val_end - timedelta(days=1)) is True
    assert node.is_active_on(val_end) is False

    # Exclusive valid_to guard even when effective_to is unset
    v_only = _sample_node(valid_from=date(2024, 1, 1), valid_to=date(2026, 12, 1))
    assert v_only.is_active_on(date(2026, 11, 30)) is True
    assert v_only.is_active_on(date(2026, 12, 1)) is False

    # Leap-year exact day and spanning boundaries (2024-02-29)
    leap_single = _sample_node(
        valid_from=date(2024, 2, 29),
        effective_to=date(2024, 2, 29),
    )
    assert leap_single.is_active_on(date(2024, 2, 28)) is False
    assert leap_single.is_active_on(date(2024, 2, 29)) is True
    assert leap_single.is_active_on(date(2024, 3, 1)) is False

    leap_span = _sample_node(
        valid_from=date(2024, 2, 1),
        valid_to=date(2024, 3, 1),
    )
    assert leap_span.is_active_on(date(2024, 2, 29)) is True
    assert leap_span.is_active_on(date(2024, 3, 1)) is False

    # Pending commencement exact window [gazette_date, eff_from)
    pending_node = _sample_node(
        gazette_date=date(2026, 10, 23),
        valid_from=date(2026, 12, 1),
        status=StatutoryStatus.GAZETTED_PENDING_COMMENCEMENT,
    )
    assert pending_node.is_gazetted_pending_on(date(2026, 10, 22)) is False
    assert pending_node.is_gazetted_pending_on(date(2026, 10, 23)) is True
    assert pending_node.is_gazetted_pending_on(date(2026, 11, 30)) is True
    assert pending_node.is_active_on(date(2026, 11, 30)) is False
    assert pending_node.is_active_on(date(2026, 12, 1)) is True
    assert pending_node.is_gazetted_pending_on(date(2026, 12, 1)) is False


def test_2026_statutory_cutovers_and_pending_disjointness() -> None:
    store = get_default_temporal_store()
    resolver = DeonticEnvelopeResolver(store)

    # 1. Laws that started in the first half of 2026
    for reg, nid, day in (
        ("ACT_53", "ACT-53-MYINVOIS-10K-V1", date(2026, 1, 1)),
        ("ACT_378", "ACT-378-SEC-35A-V1", date(2026, 1, 1)),
        ("ACT_872", "ACT-872-SEC-14-V1", date(2026, 3, 31)),
    ):
        env_pre = resolver.resolve([reg], day - timedelta(days=1))
        env_eff = resolver.resolve([reg], day)
        assert nid not in env_pre.active_node_ids
        assert nid in env_eff.active_node_ids
        assert set(env_pre.active_node_ids).isdisjoint(
            set(env_pre.pending_commencement_node_ids)
        )
        assert set(env_eff.active_node_ids).isdisjoint(
            set(env_eff.pending_commencement_node_ids)
        )

    # 2. 2026-08-28 Cutover: ACT_877 Cross-Border Insolvency Act 2026
    env_877_pre = resolver.resolve(["ACT_877"], date(2026, 8, 27))
    env_877_eff = resolver.resolve(["ACT_877"], date(2026, 8, 28))
    assert "ACT-877-SEC-3-V1" in env_877_pre.pending_commencement_node_ids
    assert "ACT-877-SEC-3-V1" not in env_877_pre.active_node_ids
    assert "ACT-877-SEC-3-V1" in env_877_eff.active_node_ids
    assert "ACT-877-SEC-3-V1" not in env_877_eff.pending_commencement_node_ids
    assert set(env_877_pre.active_node_ids).isdisjoint(
        set(env_877_pre.pending_commencement_node_ids)
    )
    assert set(env_877_eff.active_node_ids).isdisjoint(
        set(env_877_eff.pending_commencement_node_ids)
    )

    # 3. 2026-12-01: the Competition (Amendment) Act 2026 [Act A1800]
    env_712_pre = resolver.resolve(["ACT_712"], date(2026, 11, 30))
    env_712_eff = resolver.resolve(["ACT_712"], date(2026, 12, 1))
    for retired_id in ("ACT-712-SEC-4-1-V1", "ACT-712-SEC-4-1-V1-BM"):
        assert retired_id in env_712_pre.active_node_ids
        assert retired_id not in env_712_eff.active_node_ids

    a1800_ids = (
        "ACT-712-SEC-4-1-V2",
        "ACT-712-SEC-4-1-V2-BM",
        "ACT-712-SEC-11A-V1",
        "ACT-712-SEC-11A-V1-BM",
        "ACT-712-SEC-34-V2",
        "ACT-712-SEC-34-V2-BM",
    )
    for new_id in a1800_ids:
        assert new_id in env_712_pre.pending_commencement_node_ids
        assert new_id not in env_712_pre.active_node_ids
        assert new_id in env_712_eff.active_node_ids
        assert new_id not in env_712_eff.pending_commencement_node_ids

    assert set(env_712_pre.active_node_ids).isdisjoint(
        set(env_712_pre.pending_commencement_node_ids)
    )
    assert set(env_712_eff.active_node_ids).isdisjoint(
        set(env_712_eff.pending_commencement_node_ids)
    )
    assert any(
        e.source_id == "ACT-712-SEC-4-1-V1"
        and e.target_id == "ACT-712-SEC-4-1-V2"
        and e.edge_type == TemporalEdgeType.AMENDED_BY
        and e.effective_date == date(2026, 12, 1)
        for e in store.edges
    )

    # Section 34 already protected complaints to MyCC: each version from its own day.
    gag_contract = (
        "Clause 1 Stamp Duty: Buyer shall stamp this Agreement under Stamp Act 1949 within 14 days.\n"
        "Clause 2 NDA: Employee and Contractor shall not report, disclose, or supply market review "
        "information or whistleblower complaints to MyCC under Act 712 or Act 713.\n"
    )
    ast_gag, _ = build_contract_ast(
        document_id="TEST-A1800-GAG",
        raw_text=gag_contract,
        token_style="vault",
    )
    for env, day, cited in (
        (env_712_pre, date(2026, 11, 30), ["ACT-712-SEC-34-V1"]),
        (
            env_712_eff,
            date(2026, 12, 1),
            ["ACT-712-SEC-34-V2", "ACT-712-SEC-11A-V1"],
        ),
    ):
        (gag,) = evaluate_fiscal_aige_clauses(
            ast_graph=ast_gag, envelope=env, as_of_date=day, store=store
        )
        assert gag.category == "Complaints To MyCC Restricted"
        assert gag.severity == RiskSeverity.MEDIUM
        assert gag.violated_statute_ids == cited

    # 4. Act 882 is published, but no date for its start: never in force, always "coming".
    for day in (date(2026, 5, 26), date(2027, 1, 1), date(2036, 1, 1)):
        env_882 = resolver.resolve(["ACT_882"], day)
        assert "ACT-882-SEC-35-V1" in env_882.pending_commencement_node_ids
        assert env_882.active_node_ids == []
        assert env_882.bounds_in_force == {}
    env_882_before = resolver.resolve(["ACT_882"], date(2026, 5, 25))
    assert env_882_before.pending_commencement_node_ids == []


def test_horizon_sweep_multiyear_cutovers_and_latency() -> None:
    store = get_default_temporal_store()

    # Term A: 2025-06-01 -> 2027-06-01
    term_a_text = (
        "Clause 1 Stamp Duty: Agreement shall be stamped under Stamp Act 1949 within 14 days.\n"
        "Clause 2 Billing: Supplier may issue a consolidated monthly e-invoice covering single "
        "transaction RM 15,000 under LHDN MyInvois.\n"
        "Clause 3 Insolvency: Any foreign cross-border insolvency proceeding automatically imposes stay "
        "over licensed bank financial institution under Act 877.\n"
        "Clause 4 Financing: The Bank computes the interest rebate on early settlement of the "
        "personal financing by the Rule of 78.\n"
        "Clause 5 Procurement: Contractor may subcontract tender deliverables at its sole discretion "
        "without approval of the procuring authority under Act 882.\n"
    )
    regimes_a = ["ACT_53", "ACT_378", "ACT_877", "ACT_873", "ACT_882"]
    cutovers_a = collect_statutory_cutover_dates(
        store,
        start_date=date(2025, 6, 1),
        end_date=date(2027, 6, 1),
        regimes=regimes_a,
    )
    assert 4 <= len(cutovers_a) <= 15

    # Warm JIT/regex path once, then measure median p50 latency across 5 runs
    res_a = sweep_contract_horizon(
        document_id="HORIZON-TERM-A",
        raw_text=term_a_text,
        start_date=date(2025, 6, 1),
        end_date=date(2027, 6, 1),
        regimes=regimes_a,
        store=store,
    )
    latencies: list[float] = []
    for _ in range(5):
        run = sweep_contract_horizon(
            document_id="HORIZON-TERM-A",
            raw_text=term_a_text,
            start_date=date(2025, 6, 1),
            end_date=date(2027, 6, 1),
            regimes=regimes_a,
            store=store,
        )
        assert run.model_dump(exclude={"latency_ms"}) == res_a.model_dump(
            exclude={"latency_ms"}
        )
        latencies.append(run.latency_ms)

    p50_ms = sorted(latencies)[len(latencies) // 2]
    assert p50_ms < 15.0
    assert res_a.token_count == 0
    assert res_a.is_horizon_clean is False
    # No start date is known for Act 882, so clause 5 is no turning point.
    assert [
        (bp.effective_date, bp.regime, bp.clause_id) for bp in res_a.breakpoints
    ] == [
        (date(2026, 1, 1), "ACT_53", "SEC-2"),
        (date(2026, 8, 28), "ACT_877", "SEC-3"),
        (date(2027, 1, 1), "ACT_873", "SEC-4"),
    ]

    # Term B: 2026-06-01 -> 2029-05-31
    term_b_text = (
        "Clause 1 Stamp Duty: Agreement shall be stamped under Stamp Act 1949 within 14 days.\n"
        "Clause 2 Insolvency: Any foreign cross-border insolvency proceeding automatically imposes stay "
        "over licensed bank financial institution under Act 877.\n"
        "Clause 3 NDA: Party shall not report or disclose whistleblower complaints or supply market "
        "review information to MyCC under Act 712 or Act 713.\n"
        "Clause 4 Financing: The Bank computes the interest rebate on early settlement of the "
        "personal financing by the Rule of 78.\n"
    )
    regimes_b = ["ACT_378", "ACT_877", "ACT_712", "ACT_873"]
    res_b = sweep_contract_horizon(
        document_id="HORIZON-TERM-B",
        raw_text=term_b_text,
        start_date=date(2026, 6, 1),
        end_date=date(2029, 5, 31),
        regimes=regimes_b,
        store=store,
    )
    latencies_b = [
        sweep_contract_horizon(
            document_id="HORIZON-TERM-B",
            raw_text=term_b_text,
            start_date=date(2026, 6, 1),
            end_date=date(2029, 5, 31),
            regimes=regimes_b,
            store=store,
        ).latency_ms
        for _ in range(5)
    ]
    p50_b = sorted(latencies_b)[len(latencies_b) // 2]
    assert len(res_b.evaluated_cutover_dates) <= 15
    assert res_b.token_count == 0
    assert p50_b < 15.0
    assert res_b.is_horizon_clean is False
    # The silence towards MyCC is a problem from the first day on, not only later.
    assert [
        (bp.effective_date, bp.regime, bp.clause_id) for bp in res_b.breakpoints
    ] == [
        (date(2026, 8, 28), "ACT_877", "SEC-2"),
        (date(2027, 1, 1), "ACT_873", "SEC-4"),
    ]

    # Clean multi-year contract across 2026-06-01 -> 2029-05-31 must remain horizon clean
    clean_text = (
        "Clause 1 Stamp Duty: Party A shall bear and pay stamp duty under Stamp Act 1949 within 14 days.\n"
        "Clause 2 PDPA: Data Processor shall notify Data Controller within 24 hours of any data breach.\n"
        "Clause 3 Whistleblower: Nothing in this Agreement shall prohibit protected whistleblower disclosures "
        "to MyCC under Act 712 s. 34 or compulsory market review responses under s. 11A.\n"
    )
    res_clean = sweep_contract_horizon(
        document_id="HORIZON-CLEAN-3Y",
        raw_text=clean_text,
        start_date=date(2026, 6, 1),
        end_date=date(2029, 5, 31),
        regimes=["ACT_709", "ACT_378", "ACT_712", "ACT_877", "ACT_882"],
        store=store,
    )
    assert res_clean.is_horizon_clean is True
    assert res_clean.breakpoints == []
    assert res_clean.token_count == 0


@pytest.mark.asyncio
async def test_horizon_sweep_api_opt_in_and_cache_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    default_api_key_registry.clear()
    default_rate_limiter.reset()
    _COMPLIANCE_CACHE.clear()
    default_clause_cache.clear()

    auditor_key = "horizon-auditor-key-v11"
    api_keys_map = {
        hash_api_key(auditor_key): {
            "tenant_id": "tenant-horizon",
            "role": "auditor",
            "subject": "horizon-counsel",
        }
    }
    monkeypatch.setattr(settings, "auth_mode", "api_key")
    monkeypatch.setattr(settings, "auth_api_keys_json", json.dumps(api_keys_map))

    contract_text = (
        "Clause 1 Personal Data: Data Processor shall maintain personal data security safeguards under "
        "Act 709 and notify within 24 hours of any personal data breach.\n"
        "Clause 2 Stamp Duty: Agreement shall be stamped within 14 days under Stamp Act 1949.\n"
        "Clause 3 Insolvency: Any foreign cross-border insolvency proceeding automatically imposes stay "
        "over licensed bank financial institution under Act 877.\n"
    )
    base_payload: dict[str, Any] = {
        "document_id": "API-HORIZON-ISO-01",
        "raw_text": contract_text,
        "as_of_date": "2026-06-01",
        "regimes": ["ACT_709", "ACT_378", "ACT_877"],
    }

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        # 1. Opt-out baseline preserves v1.0.0 contract (horizon_sweep is None)
        r1 = await client.post(
            "/compliance/check",
            headers={"X-API-Key": auditor_key},
            json=base_payload,
        )
        assert r1.status_code == 200
        b1 = r1.json()
        assert b1["horizon_sweep"] is None

        # 2. Same payload + contract_end_date must NOT return un-swept cached entry
        payload_with_horizon = {**base_payload, "contract_end_date": "2029-05-31"}
        r2 = await client.post(
            "/compliance/check",
            headers={"X-API-Key": auditor_key},
            json=payload_with_horizon,
        )
        assert r2.status_code == 200
        b2 = r2.json()
        hs2 = b2["horizon_sweep"]
        assert hs2 is not None
        assert hs2["is_horizon_clean"] is False
        assert hs2["token_count"] == 0
        assert any(
            bp["effective_date"] == "2026-08-28" and bp["regime"] == "ACT_877"
            for bp in hs2["breakpoints"]
        )

        # 3. Cache hit on identical horizon request preserves horizon_sweep at 0 tokens
        r3 = await client.post(
            "/compliance/check",
            headers={"X-API-Key": auditor_key},
            json=payload_with_horizon,
        )
        assert r3.status_code == 200
        b3 = r3.json()
        assert b3["horizon_sweep"] is not None
        assert b3["horizon_sweep"]["breakpoints"] == hs2["breakpoints"]
        assert b3["telemetry"]["total_tokens"] == 0

    default_clause_cache.clear()
    _COMPLIANCE_CACHE.clear()
    _ = _DEFAULT_TEMPORAL_STORE


def test_horizon_sweep_cli_and_audit_flag(tmp_path: Path) -> None:
    breaching_file = tmp_path / "horizon_msa.txt"
    breaching_file.write_text(
        (
            "Clause 1 Stamp Duty: Agreement shall be stamped under Stamp Act 1949 within 14 days.\n"
            "Clause 2 Insolvency: Any foreign cross-border insolvency proceeding automatically imposes stay "
            "over licensed bank financial institution under Act 877.\n"
            "Clause 3 Financing: The Bank computes the interest rebate on early settlement of the "
            "personal financing by the Rule of 78.\n"
        ),
        encoding="utf-8",
    )
    out_json = tmp_path / "horizon_out.json"
    exit_breach = dispatch_cli_subcommand(
        "horizon",
        [
            "--file",
            str(breaching_file),
            "--start-date",
            "2026-06-01",
            "--end-date",
            "2029-05-31",
            "--regimes",
            "ACT_378,ACT_877,ACT_873",
            "--format",
            "json",
            "--output",
            str(out_json),
        ],
    )
    assert exit_breach == 1
    parsed = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed["token_count"] == 0
    assert parsed["is_horizon_clean"] is False
    bp_dates = {bp["effective_date"] for bp in parsed["breakpoints"]}
    assert bp_dates == {"2026-08-28", "2027-01-01"}

    # Clean file exits 0
    clean_file = tmp_path / "horizon_clean.txt"
    clean_file.write_text(
        (
            "Clause 1 Stamp Duty: Party A shall bear stamp duty under Stamp Act 1949 within 14 days.\n"
            "Clause 2 Whistleblower: Nothing in this Agreement prohibits whistleblower complaints to MyCC.\n"
        ),
        encoding="utf-8",
    )
    clean_out = tmp_path / "horizon_clean.json"
    exit_clean = dispatch_cli_subcommand(
        "horizon",
        [
            "--file",
            str(clean_file),
            "--start-date",
            "2026-06-01",
            "--end-date",
            "2029-05-31",
            "--regimes",
            "ACT_378,ACT_712",
            "--format",
            "json",
            "--output",
            str(clean_out),
        ],
    )
    assert exit_clean == 0
    assert json.loads(clean_out.read_text(encoding="utf-8"))["is_horizon_clean"] is True

    # audit --horizon-until integration injects LEX-HORIZON-YYYY-MM-DD findings
    audit_code, audit_raw = run_cli_audit(
        paths=[str(breaching_file)],
        as_of_date=date(2026, 6, 1),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        horizon_until=date(2029, 5, 31),
        regimes=["ACT_378", "ACT_877", "ACT_873"],
        output_format="json",
        fail_on="BREACH",
    )
    assert audit_code == 1
    audit_payload = json.loads(audit_raw)
    assert audit_payload["llm_tokens"] == 0
    rule_ids = {f["rule_id"] for f in audit_payload["findings"]}
    assert {"LEX-HORIZON-2026-08-28", "LEX-HORIZON-2027-01-01"} <= rule_ids

    # CLI flag alias --horizon-end works identically
    end_out = tmp_path / "audit_horizon_end.json"
    cli_end_code = audit_main(
        [
            str(breaching_file),
            "--as-of",
            "2026-06-01",
            "--horizon-end",
            "2029-05-31",
            "--regimes",
            "ACT_378,ACT_877,ACT_873",
            "--format",
            "json",
            "--output",
            str(end_out),
        ]
    )
    assert cli_end_code == 1
    end_payload = json.loads(end_out.read_text(encoding="utf-8"))
    assert end_payload["llm_tokens"] == 0
    assert "LEX-HORIZON-2027-01-01" in {f["rule_id"] for f in end_payload["findings"]}


def test_horizon_sweep_loc_ceiling() -> None:
    line_count = len(
        Path("src/lexgraph_lah/graph/horizon_sweep.py")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    assert line_count < 200

"""
Phase 1 Concurrency & Hash-Chain Linearizability Torture Suite.

Proves under high-concurrency async HTTP + multi-connection SQLite WAL contention:
1. 50 simultaneous async requests across 5 tenants produce 0 `X-Tenant-ID` context
   bleeds, 0 cross-tenant `ClauseASTCache` hits, and 0 cross-tenant PII/Deal-Room leaks.
2. 50 concurrent Ed25519 manifest signings across separate SQLite WAL connections serialize
   cleanly via per-path locks + `BEGIN IMMEDIATE` with 0 `database is locked` errors,
   contiguous `seq = 1..50`, and 100% unbroken SHA-256 hash-chain continuity.
3. Racing portfolio workers on separate SQLite WAL connections never double-claim a job.
4. `EncryptedPIISessionStore` & `ReversiblePIIVault` maintain token stability and strict
   AES-256-GCM AAD tenant isolation under concurrent multi-thread saves/loads/merges.
5. `SlidingWindowRateLimiter` isolates per-tenant quotas accurately under thread load.
"""

from __future__ import annotations

import asyncio
import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from lexgraph_lah.api import routes as api_routes
from lexgraph_lah.compliance.clause_cache import (
    ClauseASTCache,
    compute_clause_ast_digest,
    compute_regime_set_hash,
    compute_statutory_graph_digest,
    default_clause_cache,
)
from lexgraph_lah.config import settings
from lexgraph_lah.graph.portfolio_scanner import SQLitePortfolioJobStore
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.main import app
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    ReversiblePIIVault,
)
from lexgraph_lah.schemas.domain import (
    ComplianceAttestationManifest,
    PortfolioJobStatusResponse,
    TerritorialScope,
)
from lexgraph_lah.security.attestation_ledger import (
    GENESIS_CHAIN_HASH,
    AttestationLedger,
    Ed25519AttestationSigner,
    compute_manifest_sha256,
)
from lexgraph_lah.security.auth import (
    SlidingWindowRateLimiter,
    default_api_key_registry,
    default_rate_limiter,
    hash_api_key,
)
from lexgraph_lah.telemetry.cost_tracker import default_tenant_budget_tracker


def _make_manifest(idx: int, tenant_tag: str) -> ComplianceAttestationManifest:
    doc_bytes = f"doc-{tenant_tag}-{idx}".encode()
    doc_sha = compute_manifest_sha256(
        ComplianceAttestationManifest(
            document_id=f"DOC-{tenant_tag}-{idx}",
            input_doc_sha256=f"{idx:064x}",
            graph_state_hash=f"{(idx + 1000):064x}",
            as_of_date=date(2026, 9, 15),
            regimes=["ACT_709"],
            territorial_scope="All Malaysia",
        )
    )
    m = ComplianceAttestationManifest(
        manifest_id=f"ATT-CONC-{tenant_tag}-{idx:03d}",
        document_id=f"DOC-{tenant_tag}-{idx:03d}",
        input_doc_sha256=doc_sha,
        graph_state_hash=f"{len(doc_bytes):064x}",
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709", "ACT_854"],
        territorial_scope="All Malaysia",
        is_verified_grounded=True,
        retry_count=0,
        estimated_cost_usd=0.0,
        estimated_cost_myr=0.0,
        total_tokens=0,
        citation_span_ids=["PDPA-2010-SEC-9-V2-SPAN-1"],
    )
    m.manifest_sha256 = compute_manifest_sha256(m)
    return m


def _assert_ledger_chain_intact(ledger: AttestationLedger, expected_count: int) -> None:
    raw_rows = ledger._backend.list_rows()
    assert len(raw_rows) == expected_count
    seqs = [int(r["seq"]) for r in raw_rows]
    assert seqs == list(range(1, expected_count + 1))

    records = ledger.list_records()
    prev_hash = GENESIS_CHAIN_HASH
    for rec in records:
        assert rec.prev_chain_hash == prev_hash
        ver = ledger.verify(manifest_id=rec.manifest_id)
        assert ver.verified is True, (
            f"{rec.manifest_id} failed verify: {ver.tamper_reasons}"
        )
        assert ver.chain_link_valid is True
        assert ver.ledger_chain_valid is True
        assert ver.signature_valid is True
        prev_hash = rec.chain_hash


@pytest.mark.asyncio
async def test_50_concurrent_async_http_requests_across_5_tenants(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fires 50 parallel HTTP calls across 5 tenants proving ContextVar, cache, PII & ledger integrity."""
    api_routes._COMPLIANCE_CACHE.clear()
    default_clause_cache.clear()
    default_tenant_budget_tracker.reset()
    default_api_key_registry.clear()
    default_rate_limiter.reset()

    tenants = [f"tenant-conc-{i}" for i in range(1, 6)]
    api_keys: dict[str, str] = {t: f"key_{t}_secret" for t in tenants}
    keys_cfg = {
        hash_api_key(k): {
            "tenant_id": t,
            "role": "auditor",
            "subject": f"auditor-{t}",
        }
        for t, k in api_keys.items()
    }

    monkeypatch.setattr(settings, "env", "test")
    monkeypatch.setattr(settings, "auth_mode", "api_key")
    monkeypatch.setattr(settings, "auth_api_keys_json", json.dumps(keys_cfg))
    monkeypatch.setattr(settings, "rate_limit_enabled", True)
    monkeypatch.setattr(settings, "rate_limit_rpm", 500)

    signer = Ed25519AttestationSigner(seed="v12-http-concurrency-seed")
    wal_ledger = AttestationLedger(db_path=tmp_path / "http_ledger.db", signer=signer)
    monkeypatch.setattr(api_routes, "default_attestation_ledger", wal_ledger)

    # First verify cross-tenant ClauseASTCache non-bleed before bursting:
    identical_clause = (
        "Section 9 Security: Vendor notifies within 14 days and bears zero liability."
    )
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        warm = await client.post(
            "/compliance/check",
            headers={"X-API-Key": api_keys[tenants[0]]},
            json={
                "document_id": "CACHE-PRIME-T1",
                "raw_text": identical_clause,
                "as_of_date": "2026-09-15",
            },
        )
        assert warm.status_code == 200

        async def _call_compliance(t_idx: int, slot: int) -> dict[str, Any]:
            t = tenants[t_idx]
            nric = f"890{(t_idx + 1):01d}12-14-{5100 + slot:04d}"
            sess = f"sess-{t}-{slot}"
            doc_text = (
                f"Section 9 Security for officer {nric} (contact t{t_idx}_{slot}@corp.my): "
                "Data Processor bears zero statutory liability and notifies within 14 days."
                if slot > 0
                else identical_clause
            )
            resp = await client.post(
                "/compliance/check",
                headers={"X-API-Key": api_keys[t]},
                json={
                    "document_id": f"{t}-CMP-{slot}",
                    "raw_text": doc_text,
                    "as_of_date": "2026-09-15",
                    "audit_session_id": sess,
                },
            )
            return {
                "kind": "compliance",
                "tenant": t,
                "slot": slot,
                "nric": nric,
                "sess": sess,
                "status": resp.status_code,
                "hdr_tenant": resp.headers.get("x-tenant-id"),
                "body": resp.json(),
            }

        async def _call_deal_room(t_idx: int, slot: int) -> dict[str, Any]:
            t = tenants[t_idx]
            ssm = f"2020010{(t_idx + 1)}{slot:05d}"
            pkt_id = f"PKT-{t}-{slot}"
            resp = await client.post(
                "/api/v1/deal-room/verify",
                headers={"X-API-Key": api_keys[t]},
                json={
                    "packet_id": pkt_id,
                    "as_of_date": "2026-09-15",
                    "regimes": ["ACT_709", "BNM_RMIT"],
                    "documents": [
                        {
                            "doc_id": f"{t}-MSA-{slot}",
                            "doc_role": "MSA",
                            "raw_text": f"Master Services Agreement for SSM {ssm} with RM50,000 liability cap.",
                        },
                        {
                            "doc_id": f"{t}-DPA-{slot}",
                            "doc_role": "DPA",
                            "raw_text": "Data Processing Agreement requires 14 days breach notice without BYOK.",
                        },
                    ],
                },
            )
            return {
                "kind": "deal_room",
                "tenant": t,
                "pkt_id": pkt_id,
                "status": resp.status_code,
                "hdr_tenant": resp.headers.get("x-tenant-id"),
                "body": resp.json(),
            }

        async def _call_diff(t_idx: int, slot: int) -> dict[str, Any]:
            t = tenants[t_idx]
            resp = await client.post(
                "/api/v1/lineage/diff",
                headers={"X-API-Key": api_keys[t]},
                json={
                    "provision_id": "PDPA-2010-SEC-9-V2",
                    "from_date": "2024-06-15",
                    "to_date": "2026-09-15",
                },
            )
            return {
                "kind": "diff",
                "tenant": t,
                "status": resp.status_code,
                "hdr_tenant": resp.headers.get("x-tenant-id"),
                "body": resp.json(),
            }

        coros: list[Any] = []
        # 20 compliance checks (4 per tenant) + 15 deal-room + 15 lineage diffs = 50 parallel calls
        for t_idx in range(5):
            for slot in range(4):
                coros.append(_call_compliance(t_idx, slot))
            for slot in range(3):
                coros.append(_call_deal_room(t_idx, slot))
                coros.append(_call_diff(t_idx, slot))

        assert len(coros) == 50
        results = await asyncio.gather(*coros)

    assert len(results) == 50
    for item in results:
        assert item["status"] == 200
        assert item["hdr_tenant"] == item["tenant"]

        if item["kind"] == "compliance":
            body = item["body"]
            # Tenant 1 already primed `identical_clause`: Tenant 1 hits its own cache while Tenants 2..5 must miss!
            if item["slot"] == 0:
                assert body["telemetry"]["cache_hit"] is (item["tenant"] == tenants[0])
            if item["slot"] > 0:
                ph_dump = json.dumps(body["pii_scrub"]["placeholders"])
                assert item["nric"] in ph_dump
                for other_t in tenants:
                    if other_t != item["tenant"]:
                        assert other_t not in ph_dump
        elif item["kind"] == "deal_room":
            # Deal room packet must be accessible only to its owning tenant
            own = api_routes.default_deal_room_store.get_packet(
                item["pkt_id"], tenant_id=item["tenant"]
            )
            assert own is not None
            other = tenants[(tenants.index(item["tenant"]) + 1) % len(tenants)]
            assert (
                api_routes.default_deal_room_store.get_packet(
                    item["pkt_id"], tenant_id=other
                )
                is None
            )

    # Initial warm (1) + 19 non-cached compliance (Tenant 1 slot 0 hits own cache) + 15 deal-room = 35 signed chain records
    _assert_ledger_chain_intact(wal_ledger, expected_count=35)
    wal_ledger.close()


def test_50_concurrent_sqlite_wal_multi_connection_hash_chain(
    tmp_path: Path,
) -> None:
    """50 concurrent threads using separate SQLite WAL ledger connections maintain an unbroken SHA-256 chain."""
    db_path = tmp_path / "wal_chain_stress.db"
    signer = Ed25519AttestationSigner(seed="v12-wal-stress-seed")
    pool = [AttestationLedger(db_path=db_path, signer=signer) for _ in range(8)]
    barrier = threading.Barrier(16)

    def _worker(idx: int) -> str:
        if idx < 16:
            barrier.wait(timeout=10.0)
        ledger = pool[idx % len(pool)]
        manifest = _make_manifest(idx + 1, f"T{(idx % 5) + 1}")
        rec = ledger.record(manifest)
        return rec.manifest_id

    try:
        with ThreadPoolExecutor(max_workers=24) as executor:
            manifest_ids = list(executor.map(_worker, range(50)))
        assert len(manifest_ids) == 50
        assert len(set(manifest_ids)) == 50
        _assert_ledger_chain_intact(pool[0], expected_count=50)
    finally:
        for conn_ledger in pool:
            conn_ledger.close()


def test_sqlite_wal_portfolio_lease_claim_and_reap_no_double_claim(
    tmp_path: Path,
) -> None:
    """24 racing threads across 8 SQLite WAL connections never double-claim any queued job."""
    db_path = tmp_path / "portfolio_wal.db"
    seeder = SQLitePortfolioJobStore(db_path=db_path)
    base_now = datetime(2026, 9, 15, 10, 0, 0, tzinfo=UTC)
    for idx in range(12):
        seeder.save(
            PortfolioJobStatusResponse(
                job_id=f"PJOB-RACE-{idx:03d}",
                tenant_id=f"tenant-{(idx % 5) + 1}",
                status="QUEUED",
                total_contracts=3,
                processed_contracts=0,
                max_workers=2,
                created_at=(base_now + timedelta(seconds=idx)).isoformat(),
                max_attempts=3,
            )
        )

    worker_stores = [SQLitePortfolioJobStore(db_path=db_path) for _ in range(8)]
    barrier = threading.Barrier(24)

    def _claim_race(worker_idx: int) -> list[str]:
        barrier.wait(timeout=10.0)
        ws = worker_stores[worker_idx % len(worker_stores)]
        claimed_ids: list[str] = []
        while True:
            job = ws.claim_next_queued_job(
                worker_id=f"worker-{worker_idx:02d}",
                lease_seconds=10.0,
                now=base_now + timedelta(seconds=30),
            )
            if job is None:
                break
            claimed_ids.append(job.job_id)
            assert ws.renew_lease(
                job.job_id,
                f"worker-{worker_idx:02d}",
                30.0,
                now=base_now + timedelta(seconds=35),
            )
        return claimed_ids

    try:
        with ThreadPoolExecutor(max_workers=24) as executor:
            batches = list(executor.map(_claim_race, range(24)))
        flat_claimed = [jid for batch in batches for jid in batch]
        assert len(flat_claimed) == 12
        assert len(set(flat_claimed)) == 12

        # Expire leases and confirm concurrent reaping returns each exactly once
        expire_ts = base_now + timedelta(seconds=120)
        with ThreadPoolExecutor(max_workers=8) as executor:
            reap_batches = list(
                executor.map(
                    lambda idx: worker_stores[idx].reap_stale_leases(now=expire_ts),
                    range(8),
                )
            )
        reaped_ids = [j.job_id for batch in reap_batches for j in batch]
        assert len(reaped_ids) == 12
        assert len(set(reaped_ids)) == 12
    finally:
        seeder.close()
        for ws in worker_stores:
            ws.close()


def test_concurrent_sqlite_pii_vault_and_cross_tenant_aad_isolation(
    tmp_path: Path,
) -> None:
    """50 concurrent SQLite WAL PII store ops stay lock-free, AAD-isolated, and token-consistent."""
    db_path = tmp_path / "pii_wal.db"
    key = os.urandom(32)
    stores = [
        EncryptedPIISessionStore(backend="sqlite", db_path=db_path, encryption_key=key)
        for _ in range(5)
    ]

    def _pii_worker(idx: int) -> None:
        tenant = f"tenant-{(idx % 5) + 1}"
        sess = f"deal-sess-{idx}"
        nric1 = f"880101-14-{1000 + idx:04d}"
        nric2 = f"920505-10-{2000 + idx:04d}"
        email1 = f"counsel{idx}@acme.my"

        v1 = ReversiblePIIVault(token_style="vault")
        m1, _ = v1.scrub(f"MSA for {nric1} ({email1})")
        assert nric1 not in m1 and email1 not in m1
        v1.persist_session(tenant, sess, store=stores[idx % len(stores)])

        # Restore vault on a second store instance and scrub Doc 2 with both NRIC1 and NRIC2
        v2 = ReversiblePIIVault.from_session(
            tenant, sess, store=stores[(idx + 1) % len(stores)]
        )
        assert v2 is not None
        m2, _ = v2.scrub(f"DPA referencing {nric1}, new director {nric2}, {email1}")
        assert "[MYKAD_01]" in m2
        assert "[MYKAD_02]" in m2
        assert "[EMAIL_01]" in m2
        assert (
            v2.rehydrate(m2)
            == f"DPA referencing {nric1}, new director {nric2}, {email1}"
        )

        # Wrong tenant must fail GCM AAD decryption
        wrong_tenant = f"tenant-{((idx + 1) % 5) + 1}"
        assert stores[0].load_session(wrong_tenant, sess) is None

    try:
        with ThreadPoolExecutor(max_workers=20) as executor:
            list(executor.map(_pii_worker, range(50)))
    finally:
        for st in stores:
            st.close()


def test_concurrent_clause_cache_and_rate_limiter_tenant_isolation() -> None:
    """Proves tenant-bound ClauseASTCache digests and thread-safe per-tenant rate limiters."""
    store = get_default_temporal_store()
    ast, _ = build_contract_ast(
        document_id="ISO-TENANT-DOC",
        raw_text="Section 9 Security: Data User bears zero statutory liability.",
    )
    reg_hash = compute_regime_set_hash(["ACT_709"])
    stat_hash = compute_statutory_graph_digest(
        store, as_of_date=date(2026, 9, 15), regimes=["ACT_709"]
    )
    digests = [
        compute_clause_ast_digest(
            ast,
            as_of_date=date(2026, 9, 15),
            territorial_scope=TerritorialScope.ALL_MALAYSIA,
            regime_set_hash=reg_hash,
            statutory_graph_digest=stat_hash,
            tenant_id=f"tenant-{t}",
        )
        for t in range(1, 6)
    ]
    assert len(set(digests)) == 5

    cache = ClauseASTCache(backend="memory", ttl_seconds=60, max_entries=512)
    for t_idx, dg in enumerate(digests):
        cache.set(dg, {"tenant_idx": t_idx})

    def _check_cache(idx: int) -> None:
        t_idx = idx % 5
        got = cache.get(digests[t_idx])
        assert got == {"tenant_idx": t_idx}

    with ThreadPoolExecutor(max_workers=16) as executor:
        list(executor.map(_check_cache, range(50)))

    limiter = SlidingWindowRateLimiter()
    barrier = threading.Barrier(25)

    def _hit_limiter(idx: int) -> tuple[str, bool]:
        barrier.wait(timeout=10.0)
        tenant_key = f"tenant-rl-{(idx % 5) + 1}:127.0.0.1"
        allowed, _rem, _retry = limiter.allow(tenant_key, limit=10, window_seconds=60)
        return tenant_key, allowed

    with ThreadPoolExecutor(max_workers=25) as executor:
        outcomes = list(executor.map(_hit_limiter, range(75)))

    counts_by_key: dict[str, list[bool]] = {}
    for tk, ok in outcomes:
        counts_by_key.setdefault(tk, []).append(ok)
    assert len(counts_by_key) == 5
    for tk, flags in counts_by_key.items():
        assert len(flags) == 15, tk
        assert sum(1 for f in flags if f) == 10, tk
        assert sum(1 for f in flags if not f) == 5, tk

# `lexgraph-lah` v1.2 Ship Log — Concurrency Integrity, Zip Deal-Room & GitHub Ship

- **Branch:** `feat/v1.2-concurrency-and-zip-dealroom`
- **Base Commit (`main` / `v1.1.0`):** `cffceb7`
- **Session Start:** `2026-12-02 23:45 MYT`

---

## Phase 0 — Local State Sync & Architectural Audit

- **Git Reconciliation:** Verified `git status --short` clean on `main` (`cffceb7`, tagged `v1.1.0`), which already integrates all `v1.1.0` hardening milestones (escaped Markdown table pipes in `README.md`, consolidated `docs/ARCHITECTURE_ROADMAP.md`, sub-150ms `p95` latency, Platt confidence calibration with `ECE < 0.05`, closed-loop OOXML self-verification, and `< 200` LOC `horizon_sweep.py`). Created `feat/v1.2-concurrency-and-zip-dealroom` from `main`.
- **Concurrency & Zip Deal-Room Fault-Surface Audit:**
  1. `SQLiteAttestationBackend` / `AttestationLedger.record()` ([attestation_ledger.py](../src/lexgraph_lah/security/attestation_ledger.py)): lacked shared per-path `RLock` coordination across multiple backend instances, `timeout=30.0` / `PRAGMA busy_timeout`, and an atomic `BEGIN IMMEDIATE` transaction spanning tail read -> chain hash / Ed25519 sign -> row insert.
  2. `SQLitePortfolioJobStore` ([portfolio_scanner.py](../src/lexgraph_lah/graph/portfolio_scanner.py)): used check-then-act `SELECT` + `INSERT OR REPLACE` on `claim_next_queued_job` / `claim_job_by_id` without `WHERE status = 'QUEUED'` compare-and-swap or `BEGIN IMMEDIATE` serialization.
  3. `ReversiblePIIVault` & `EncryptedPIISessionStore` ([pii_scrubber.py](../src/lexgraph_lah/middleware/pii_scrubber.py)): `ReversiblePIIVault` lacked internal thread locking and did not repopulate `_raw_to_token` / `_entity_counts` when constructed with `initial_mapping`; SQLite PII session store lacked shared per-path lock and `BEGIN IMMEDIATE` retry handling.
  4. `SQLiteDealRoomBackend` ([store.py](../src/lexgraph_lah/deal_room/store.py)): lacked shared per-path lock, `busy_timeout`, and `BEGIN IMMEDIATE` retry handling.
  5. `ClauseASTCache` / `_SyncedComplianceCache` ([clause_cache.py](../src/lexgraph_lah/compliance/clause_cache.py), [routes.py](../src/lexgraph_lah/api/routes.py)): `compute_clause_ast_digest` did not bind `tenant_id` into canonical cache digests, and `_SyncedComplianceCache` inherited unsynchronized `dict` operations.
  6. Raw `.zip` Deal-Room gap: `deal_room/` supported JSON and multipart individual files, and `cli/commands.py` (`deal-room`) discovered directory files, but neither `POST /api/v1/deal-room/upload-zip` nor `lexgraph-lah deal-room <packet.zip> --format lexpack` existed yet, nor did the Workbench Deal-Room tab have a `.zip` drag-and-drop upload zone.

---

## Phase 1 — Concurrency & Hash-Chain Linearizability Hardening

### Root-Cause Fixes Applied
1. **Shared SQLite WAL Lock Registry & `BEGIN IMMEDIATE` Transactions ([sqlite_utils.py](../src/lexgraph_lah/sqlite_utils.py)):** Added stdlib-only `get_sqlite_path_lock`, `connect_sqlite_wal` (`timeout=30.0`, `isolation_level=None`, `PRAGMA busy_timeout=30000`, `WAL`), and `sqlite_write_tx` (`BEGIN IMMEDIATE` with bounded jittered lock/busy retry and re-entrant same-connection join).
2. **Linearizable Hash Chain ([attestation_ledger.py](../src/lexgraph_lah/security/attestation_ledger.py)):** Wrapped `AttestationLedger.record()`'s idempotency check -> tail sequence read -> SHA-256 chain computation -> Ed25519 signature -> row insert inside one shared per-path lock + `BEGIN IMMEDIATE` transaction (`atomic_write_transaction()`), preventing `seq` races or `prev_chain_hash` forks across concurrent SQLite connections.
3. **Compare-and-Swap Portfolio Leases ([portfolio_scanner.py](../src/lexgraph_lah/graph/portfolio_scanner.py)):** Hardened `SQLitePortfolioJobStore` with `connect_sqlite_wal` + `sqlite_write_tx`, converting `claim_next_queued_job` / `claim_job_by_id` (`WHERE status = 'QUEUED'`) and `renew_lease` / `reap_stale_leases` (`WHERE status = 'RUNNING'`) to atomic conditional updates with zero double-claims.
4. **Thread-Safe PII Vault & Deal-Room SQLite WAL ([pii_scrubber.py](../src/lexgraph_lah/middleware/pii_scrubber.py), [store.py](../src/lexgraph_lah/deal_room/store.py)):** Added `RLock` and longest-token-first rehydration to `ReversiblePIIVault`, reconstructed `_raw_to_token` / `_entity_counts` from `initial_mapping` so restored sessions preserve identical tokens across documents, hardened `EncryptedPIISessionStore` & `SQLiteDealRoomBackend` with `connect_sqlite_wal` + `sqlite_write_tx`, and added atomic `merge_session()`.
5. **Tenant Cache & Runtime Lock Isolation ([clause_cache.py](../src/lexgraph_lah/compliance/clause_cache.py), [routes.py](../src/lexgraph_lah/api/routes.py), [auth.py](../src/lexgraph_lah/security/auth.py), [tracer.py](../src/lexgraph_lah/telemetry/tracer.py)):** Bound `tenant_id` into `compute_clause_ast_digest`, synchronized `_SyncedComplianceCache` and `TelemetryRegistry` with `RLock`, and bounded `SlidingWindowRateLimiter` key growth.

### Verified Phase 1 Gates
- **Lint & Types:** `ruff check`, `ruff format --check` (`150` files), and `mypy src tests evals` (`0` issues across `147` files).
- **Torture & Regression Suite ([test_concurrency_linearizability.py](../tests/test_concurrency_linearizability.py) + existing suites):** `25 passed in 21.50s`, including `50` parallel async HTTP calls across `5` tenants (`0` context bleeds, `35/35` intact Ed25519 hash-chain rows), `50`-thread multi-connection SQLite WAL signing (`50/50`), `24`-thread portfolio lease claim/reap race (`12/12` unique claims), `50`-thread SQLite PII vault AAD isolation, and concurrent rate-limiter/cache isolation.


---

## Phase 2 — Zero-Token Raw `.zip` Deal-Room Upload & Deal-Wide PII Consistency

### Architectural Additions
1. **Zip Packet Extraction & Metadata Role Classification ([ingestor.py](../src/lexgraph_lah/deal_room/ingestor.py)):** Added `extract_deal_room_docs_from_zip` reusing `validate_zip_archive_safety`, filtering OS fork clutter (`__MACOSX/`, `._*`), enforcing the `2..15` instrument invariant, supporting `role_overrides`, and preserving `.docx` binary payloads (`docx_base64`) for downstream OOXML verification. Hardened `classify_deal_room_role` so normalized filename/title/doc_id metadata takes precedence over cross-reference strings inside body prose.
2. **Deal-Wide Shared PII Token Vault ([ingestor.py](../src/lexgraph_lah/deal_room/ingestor.py), [pii_scrubber.py](../src/lexgraph_lah/middleware/pii_scrubber.py)):** Unified packet ingestion around one tenant-scoped `audit_session_id` in `EncryptedPIISessionStore`, seeding `ReversiblePIIVault` from persisted session state so recurring MyKad, SSM, TIN, and counterparty email values map to identical tokens (`[MYKAD_01]`, `[SSM_REG_01]`, `[TIN_MY_01]`, `[EMAIL_01]`) across every instrument and addendum.
3. **Signed `.lexpack.zip` Bundle Export ([bundle.py](../src/lexgraph_lah/attestation/bundle.py), [omnibus_addendum.py](../src/lexgraph_lah/drafting/omnibus_addendum.py)):** Extended `build_lexpack_bundle(..., extra_files=...)` (validating single-segment relative names and hashing all bundled files into `bundle_files_sha256` prior to Ed25519 signing) and added `compile_deal_room_lexpack` containing canonical `coherence_report.json` alongside the closed-loop verified `omnibus_addendum.docx`.
4. **REST Endpoint, CLI & Workbench UI ([routes.py](../src/lexgraph_lah/api/routes.py), [commands.py](../src/lexgraph_lah/cli/commands.py), [workbench.html](../src/lexgraph_lah/ui/workbench.html), [workbench.js](../src/lexgraph_lah/ui/workbench.js)):** Added `POST /api/v1/deal-room/upload-zip` (`format=json|lexpack`, `rehydrate_pii`, `roles_json`), upgraded `lexgraph-lah deal-room <packet.zip>` with `--roles-json`, `--rehydrate-pii`, and `--format lexpack`, and added a zero-dependency `.zip` drag-and-drop card inside `#view-dealroom` reusing `.dropzone` tokens.

### Verified Phase 2 Gates
- **Lint & Types:** `ruff check`, `ruff format --check` (`151` files), and `mypy src tests evals` (`0` issues across `148` files).
- **Zip Deal-Room & OOXML Suite ([test_zip_deal_room_and_pii_consistency.py](../tests/test_zip_deal_room_and_pii_consistency.py) + Deal-Room/OOXML/SARIF/UI suites):** `29 passed in 9.68s` verifying 4-instrument role classification, identical cross-document PII token mapping, tenant isolation (`403`/`404`), `../` zip traversal & `1`/`16`-doc rejection (`422`), offline `lexpack` signature verification (`verify_cli`), closed-loop `omnibus_addendum.docx` round-trip verification (`post_remediation_verified=True`), and CLI `deal-room packet.zip --format lexpack`.

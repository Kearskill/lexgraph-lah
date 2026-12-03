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

---

## Phase 3 — Latency Hardening, Final Outside Judges & GitHub Ship

### Prior Commits on Branch
- **Phase 1 (`398aad4`):** SQLite WAL lock coordination (`BEGIN IMMEDIATE`), linearizable Ed25519 hash chain, compare-and-swap portfolio leases, thread-safe PII vault session restore, and tenant cache digest isolation.
- **Phase 2 (`6f1ab92`):** Raw `.zip` Deal-Room ingestion, metadata-first role classification, deal-wide shared PII token consistency, signed `.lexpack.zip` bundles, `POST /api/v1/deal-room/upload-zip`, CLI `.zip` support, and Workbench `#dealRoomZipDropZone`.

### Latency & Cache-Safety Hardening
1. **Version-Keyed Store Cache & Inline Temporal Queries ([temporal_store.py](../src/lexgraph_lah/graph/temporal_store.py)):** Added `_mutation_version`, `_envelope_cache`, and `_cache_lock` (`threading.RLock`), invalidated via `_bump_mutation_version()` inside `upsert_node`, `repeal_node`, `add_edge`, and `link_translation`. Hoisted `_ensure_edge_indexes()` out of node/edge loops in `query_point_in_time` and `query_pending_commencement` with inline repeal-date and hop-level territorial checks.
2. **Thread-Safe Deontic Envelope Memoization ([deontic_solver.py](../src/lexgraph_lah/graph/deontic_solver.py)):** Decorated `normalize_regime_key` and `_infer_regime_cached` with `@lru_cache(maxsize=512)`, added zero-copy `_scope_matches`, and added thread-safe per-store envelope memoization keyed by `(store_ver, node_cnt, edge_cnt, regimes, as_of_date, scope_enum)` (bounded to `256` entries, returning `model_copy()`).
3. **Stateless Horizon Precomputation ([horizon_sweep.py](../src/lexgraph_lah/graph/horizon_sweep.py)):** Precomputed `cast.extract_numeric_sla_from_text` tuples once per clause before iterating statutory cutover snapshots while keeping total file length `< 200` lines (`test_horizon_sweep_loc_ceiling` passed). Warm `sweep_contract_horizon` `p50` dropped from `34.989 ms` isolated (`16.842 ms` under marathon suite load) to `2.993 ms`.

### Final Outside Judge Results (Post-Final Edit)
- **Static & Config Gates:**
  - `uv run ruff check src tests evals scripts`: `All checks passed!`
  - `uv run ruff format --check src tests evals scripts`: `151 files already formatted`
  - `uv run mypy src tests evals`: `Success: no issues found in 148 source files`
  - `uv run python scripts/verify_prod_config.py`: `PASS: Dockerfile, docker-compose.prod.yml, and .env.prod.example satisfy all hardening invariants.`
  - `uv run pytest tests/test_docs_integrity.py -v`: `3 passed in 0.25s`
- **Ablation Benchmark (`uv run python -m evals.run_benchmark --suite all --mode mock --trials 5 --ablation`, [BENCHMARK_REPORT.md](./BENCHMARK_REPORT.md)):**
  - `full_system` (`100` scenarios x `5` trials = `500` runs + `18` oblique samples): `Determinism Consistency = 100.00%`, `Cross-Trial Verdict Stability = 100.00%`, `Verdict Accuracy = 100.00%`, `Verbatim Citation Grounding = 100.00%`, `Counterfactual Retry Recovery Rate = 100.00%`, `Citation Hallucinations Rejected = 5`, `Abstention Precision = 100.00%`, `Temporal Context Recall = 100.00%`, `Temporal Contamination Rate = 0.00%`, `Latency (p50 / p95) = 2.97 ms / 29.84 ms`, `Abstention ECE = 0.0072`, `Brier Score = 0.0001`, `Recall@5 = 1.0000`, `MRR = 1.0000`, `Mean Tokens = 171.8`, `Mean Cost = $0.000043 USD / RM 0.000190 MYR`.
  - Ablation degradation confirmed: `no_temporal_filter` (`56.00%` acc / `65.00%` contam / `0.8718` MRR), `lexical_only_no_rrf` (`92.00%` acc / `0.3929` ECE / `0.1750` Brier), `no_deontic_lattice` (`93.00%` acc), `no_precedence_dag` (`91.00%` acc).
- **Marathon Property & Regression Suite (`$env:HYPOTHESIS_PROFILE="marathon"; uv run pytest -q`):** `192 passed, 2 skipped in 263.89s (0:04:23)` (`2 skipped` in [test_live_backends_integration.py](../tests/test_live_backends_integration.py) where `LEXGRAPH_RUN_LIVE_DB_TESTS != "1"`).
- **Visual Regression (`uv run --with playwright --with pillow python scripts/visual_regression.py`):** `LAYER A PASS: Zero console errors, zero overflow, zero purple/emojis, crisp radii & bounding boxes.` and `LAYER B PASS` across all 10 PNGs (`00`: `0.000015`, `01`: `0.000032`, `02`: `0.000000`, `03`: `0.000000`, `04`: `0.000145`, `05`: `0.000000`, `06`: `0.000000`, `07`: `0.000032`, `08`: `0.000000`, `09`: `0.000662`).
- **Live Browser & E2E Verification:**
  - Antigravity Browser Agent (`Model="flash"`) loaded `http://127.0.0.1:8777/` (HTTP 200, zero console/page errors), navigated to `#view-dealroom` (`#dealRoomZipDropZone` visible, `#dealRoomZipLexpackCheckbox` unchecked; screenshot `final_step_4.png`), and stopped at `setInputFiles('test_deal_packet.zip')` (`BLOCKED / UPLOAD_PERMISSION_DENIED`) because the user declined `browser_upload:http://127.0.0.1:8777:test_deal_packet.zip` with `"no"`.
  - Headless Playwright E2E ([test_workbench_and_word_e2e.py](../tests/e2e/test_workbench_and_word_e2e.py)) exercised `#dealRoomZipFileInput` end-to-end against live uvicorn, verifying `#drDocCount === '4'`, `Verified 4 archive file(s)` status output, `.lexpack.zip` download, and zero console/page errors.
- **Docs Synced:** [README.md](../README.md) and [CHANGELOG.md](../CHANGELOG.md) (`## [1.2.0] - 2026-12-03`).

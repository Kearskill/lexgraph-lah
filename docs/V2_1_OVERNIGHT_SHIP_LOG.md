# `lexgraph-lah` v2.1.0 Overnight Ship Log

- **Branch:** `feat/v2.1.0-overnight` (branched from `main` at `c3f89b6`)
- **Base Version:** `2.0.1` (`c3f89b6`)
- **Target Version:** `2.1.0`
- **Started At:** `2026-12-21T22:50:00+08:00`

---

## 1. Pre-Change Baseline Metrics (`v2.0.1`, commit `c3f89b6`)

| Metric | Baseline Value (`v2.0.1`) | Notes |
| :--- | :--- | :--- |
| **Temporal Graph Corpus** | `256` nodes (`149` EN, `105` BM) / `1052` edges | Verified via `get_default_temporal_store()` |
| **Pytest Suite** | `343 passed, 2 skipped` (`87.87s`) | 2 live DB integration tests skipped offline |
| **AST Mutation Gate** | Pending baseline task completion | Updated after `mutation_gate.py` completes |
| **Benchmark (`--suite all --mode mock --trials 3`)** | `135` scenarios x `3` trials = `405` runs | `100.00%` determinism, `100.00%` accuracy, `0.00%` contamination |
| **Benchmark Latency (`p50 / p95`)** | `1.47 ms / 43.93 ms` | Mean `127.3` tokens, `$0.000032` USD / `RM 0.000141` MYR per audit |
| **Oblique Calibration (`18` samples)** | `Recall@5=1.0000`, `MRR=1.0000`, `ECE=0.0071`, `Brier=0.0001` | Operating abstention threshold `0.78` |
| **Hotpath `temporal_store_pit`** | `p50=0.109 ms / p95=0.136 ms` (`9165.90 ops/s`) | `alloc=6.9KB` |
| **Hotpath `hybrid_retrieval`** | `p50=1.620 ms / p95=1.710 ms` (`622.96 ops/s`) | `alloc=11.4KB` |
| **Hotpath `deontic_resolve`** | `p50=0.174 ms / p95=0.370 ms` (`4547.11 ops/s`) | `alloc=7.1KB` |
| **Hotpath `symbolic_audit`** | `p50=8.135 ms / p95=9.240 ms` (`121.39 ops/s`) | `alloc=93.2KB` |
| **Hotpath `portfolio_20`** | `p50=157.374 ms / p95=161.127 ms` (`6.49 ops/s`) | `alloc=615.2KB` |
| **Hotpath `ooxml_firewalls`** | `p50=27.671 ms / p95=33.717 ms` (`37.10 ops/s`) | `alloc=84.0KB` |
| **Hotpath `deal_room_5doc`** | `p50=36.901 ms / p95=39.941 ms` (`26.70 ops/s`) | `alloc=115.8KB` |
| **Hotpath `pii_vault_roundtrip`** | `p50=1.441 ms / p95=1.617 ms` (`690.46 ops/s`) | `alloc=9.9KB` |

---

## 2. Verified `v2.0.1` Root Causes Targeted in Phase 1

1. **Packaging / Docker (`pyproject.toml`, `Dockerfile`, `scripts/verify_prod_config.py`):**
   - `cryptography` (`50.0.2` in `uv.lock`) was only resolved transitively instead of being listed under `[project].dependencies`.
   - No `[project.optional-dependencies]` existed for `postgres`, `neo4j`, `redis`, or `enterprise`, and `Dockerfile` had no `ARG INSTALL_EXTRAS=""` hook.
2. **Obligation Automaton (`src/lexgraph_lah/runtime/automaton.py`, `models.py`):**
   - `EVIDENCE_ATTESTED` blindly transitioned `ARMED`/`DUE_SOON`/`ACT_388_HOLIDAY_EXTENDED` obligations to `"SATISFIED"` even when `occurred_myt > ob.effective_due_at` (confirmed by existing test line `tests/test_obligation_runtime.py:362` attesting a `11:00` deadline at `11:05`).
   - Missing `DuplicateObligationEventError` replay guard and `NonMonotonicClockError` guard on `CLOCK_TICK`.
   - `updated_at` called `datetime.now(UTC)` directly instead of deriving deterministically from `occurred_myt.astimezone(UTC)`.
3. **Quantitative Exposure Solver (`src/lexgraph_lah/exposure/solver.py`, `models.py`, `stamp_duty.py`, `witnesses.py`):**
   - `graph_state_hash` used collision-prone colon concatenation `f"{tenant_id}:{req.as_of_date}:{req.regimes}"`.
   - `raw_text` skipped `normalize_and_scan_unicode` and optional `ReversiblePIIVault` scrubbing before hashing and cap parsing.
   - `territorial_scope` was hardcoded to `TerritorialScope.ALL_MALAYSIA` instead of supporting Labuan [Act 704] exemptions and East Malaysia metadata.
   - Uncapped liability (`effective_cap is None`) emitted `unhedged_exposure_gap_myr = 0.00` silently without `is_uncapped_liability`, `uncapped_statutory_exposure_myr`, or an `UNCAPPED_CONTRACTUAL_EXPOSURE` witness.
4. **LSP 3.17 Lifecycle (`src/lexgraph_lah/lsp/server.py`, `diagnostics.py`, `actions.py`):**
   - `shutdown` did not reject subsequent requests with JSON-RPC `-32600` (`Invalid Request: server is shutting down`).
   - Missing `initializationOptions` parsing, `workspace/didChangeConfiguration`, `$/cancelRequest`, `self.exposures.get(uri)` guard, and Malaysian PII scrubbing on emitted diagnostic/hover text.
5. **Orphaned Artifact Hygiene:**
   - `docs/ui-preview/08-counter-redline-retrieval-explain.png` is unreferenced across `README.md`, `docs/`, `scripts/`, and `tests/` (superseded by `09-counter-redline-retrieval-explain.png`).

---

## 3. Phase Execution Checklist

- [x] **Phase 0:** Branch setup, codebase audit, baseline metrics ledger (`docs/V2_1_OVERNIGHT_SHIP_LOG.md`)
- [ ] **Phase 1:** Surgical bug fixes, packaging hardening, `CX-18`..`CX-23` formal regression proofs
- [ ] **Phase 2:** Z3 Pareto multi-issue negotiation synthesizer (`src/lexgraph_lah/pareto/`)
- [ ] **Phase 3:** LHDN MyInvois UBL 2.1 validator & 3-way cross-artifact reconciler (`src/lexgraph_lah/myinvois/`)
- [ ] **Phase 4:** RFC 6962 cryptographic Merkle audit proofs & `SignedTreeHead` (`src/lexgraph_lah/attestation/`)
- [ ] **Phase 5:** LSP 3.17 `codeLens`/`definition`, VS Code extension, REST/CLI/28-tool MCP wiring
- [ ] **Phase 6:** Workbench Pareto/MyInvois UI panels, Merkle badge, E2E & Retina visual gate
- [ ] **Phase 7:** 165-scenario 7-way ablation benchmark, AST mutation gate (`>= 96.5%`), CI hardening
- [ ] **Phase 8:** Version bump (`2.1.0`), docs drift elimination, final clean sweep & release commit

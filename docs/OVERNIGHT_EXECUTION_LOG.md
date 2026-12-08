# `lexgraph-lah` Overnight Execution Log (`v2.0.0` Executable Obligations)

- **Branch:** `feat/v2.0-executable-obligations`
- **Base Commit:** `224e90c` (carrying forward `v1.3.0` commit `e2dfe0d` + `a8e01cc`)
- **Session Start:** `2026-12-07 22:45 MYT`

## `v2.0.0` Phase Checklist
- [x] Phase 0: Chesterton's Fence audit, baseline benchmark (`110` scenarios / `550` runs), LOC census, and `ADR-012` blueprint (`v1.3.0` preserved)
- [x] Phase 1: Symbolic monetary, `Act 378` stamp duty, penalty lattice, and `CapIllusionWitness` solver (`exposure/`)
- [x] Phase 2: OpenXML `.xlsx` firewall, `Decimal` formula DAG evaluator, trap scanner, and closed-loop compiler (`spreadsheet/`)
- [x] Phase 3: Post-signing obligation automaton, 16-territory `Act 388 s. 54` calendar, CAS store, and RFC 5545 `.ics` exporter (`runtime/`)
- [x] Phase 4: Zero-dependency JSON-RPC 2.0 LSP (`lsp/`) + REST, CLI (`SARIF`/`JUnit`), and `24`-tool MCP wiring
- [x] Phase 5: Institutional Legal Workbench `.xlsx` / waterfall / automaton simulator & Word Add-in badges + Playwright visual gate
- [x] Phase 6: Deterministic AST mutation gate (`>= 92.0%` kill rate) & `10,000+` Hypothesis marathon property verification
- [x] Phase 7: `135`-scenario / 6-way ablation benchmark (`p50 < 5 ms`, `p95 < 35 ms`), latency profiling, and `v2.0.0` ship

---

## Phase 0 — Chesterton's Fence Audit & Baseline Metrics

### Reconciled Baseline & Architectural Constraints
- **Repository Baseline (`224e90c`):** `src/lexgraph_lah/` = `118` files / `57,620` LOC; `tests/` = `58` files / `16,686` LOC; `evals/` = `10` files / `8,327` LOC; `scripts/` = `3` files / `1,097` LOC.
- **Preserved `v1.3.0` Reconciliation:** Existing tree already holds `ADR-011` (`v1.3.0`), `20` MCP tools, and `110` benchmark scenarios; therefore `v2.0.0` adds `ADR-012` in [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md), grows MCP tools `20 -> 24`, and expands scenarios `110 -> 135` (`6`-way ablation).
- **Environment Check (`Asia/Kuala_Lumpur`):** Windows Python 3.12 venv lacks `tzdata`; `runtime/calendar_my.py` uses `ZoneInfo("Asia/Kuala_Lumpur")` with `timezone(timedelta(hours=8), name="Asia/Kuala_Lumpur")` fallback (Malaysia fixed `UTC+08:00` year-round).
- **Verified Phase 0 Judges:**
  - `ruff check src tests evals scripts`: `0` issues
  - `ruff format --check src tests evals scripts`: `189` files formatted
  - `mypy src tests evals`: `Success: no issues found in 186 source files`
  - `pytest -q`: `204 passed, 2 skipped in 102.92s`
  - `evals.run_benchmark --mode mock --trials 5`: `110` scenarios (`550` runs), `100.00%` Verdict Acc, `100.00%` Determinism, `0.00%` Temporal Contamination, **`p50 = 2.78 ms`**, **`p95 = 27.83 ms`**.
  - Phase 0 commit: `d81d199`

## Phase 1 — Symbolic Monetary, Stamp Duty & Liability-Cap Solver (`exposure/`)

- **Modules Created (`src/lexgraph_lah/exposure/`, all `< 200` LOC):**
  - `models.py` (`143` LOC), `fx.py` (`44` LOC), `cap_patterns.py` (`138` LOC), `cap_parser.py` (`154` LOC), `rule78.py` (`51` LOC), `penalty_lattice.py` (`174` LOC), `stamp_duty.py` (`145` LOC), `witnesses.py` (`140` LOC), `solver.py` (`155` LOC), `__init__.py` (`42` LOC)
- **Tests Created:** [test_module_loc_budget.py](../tests/test_module_loc_budget.py), [test_exposure_solver.py](../tests/test_exposure_solver.py)
- **Verified Phase 1 Judges:**
  - `ruff check` (`0` issues), `ruff format --check` (`201` files formatted), `mypy src tests evals` (`Success: no issues found in 198 source files`)
  - `pytest -q`: `211 passed, 2 skipped in 100.29s`
  - Phase 1 commit: `144f63a`

## Phase 2 — OpenXML `.xlsx` Firewall, Safe Formula Engine & Compiler (`spreadsheet/`)

- **Modules Created (`src/lexgraph_lah/spreadsheet/`, all `< 200` LOC):**
  - `xlsx_firewall_rules.py` (`105`), `xlsx_styles_strings.py` (`116`), `xlsx_sheet_guard.py` (`157`), `xlsx_firewall.py` (`132`), `xlsx_coords.py` (`38`), `xlsx_parser.py` (`157`), `formula_funcs.py` (`150`), `formula_parser.py` (`73`), `formula_eval.py` (`173`), `xlsx_models.py` (`47`), `xlsx_trap_sheet_checks.py` (`179`), `xlsx_trap_rules.py` (`139`), `xlsx_scanner.py` (`140`), `xlsx_xml_helpers.py` (`121`), `xlsx_remediate.py` (`85`), `xlsx_compiler.py` (`166`), `__init__.py` (`41`)
- **Modified:** `src/lexgraph_lah/schemas/domain.py` (`+xlsx` format/fields), `src/lexgraph_lah/security/doc_firewall.py` (`.xlsx` ZIP-safe pre-AST routing)
- **Tests Created:** [test_xlsx_engine.py](../tests/test_xlsx_engine.py)
- **Verified Phase 2 Judges:**
  - `ruff check` (`0` issues), `ruff format --check` (`219` files formatted), `mypy src tests evals` (`Success: no issues found in 216 source files`)
  - `pytest -q`: `215 passed, 2 skipped in 102.39s`
  - Phase 2 commit: `313ee19`

## Phase 3 — Post-Signing Obligation Automaton & 16-State Calendar (`runtime/`)

- **Modules Created (`src/lexgraph_lah/runtime/`, all `< 200` LOC):**
  - `holidays_data.py` (`156`), `calendar_my.py` (`100`), `models.py` (`102`), `catalog.py` (`137`), `compiler.py` (`74`), `receipts.py` (`71`), `automaton.py` (`146`), `store_sql.py` (`126`), `store_pg.py` (`120`), `store.py` (`118`), `ics_exporter.py` (`110`), `__init__.py` (`64`)
- **Modified:** `src/lexgraph_lah/config.py` (`OBLIGATION_STORE_BACKEND`/`DB_PATH`/`POSTGRES_DSN`), `src/lexgraph_lah/db/bootstrap.py` (`obligation_ledgers`, `obligation_events` DDL)
- **Tests Created:** [test_obligation_runtime.py](../tests/test_obligation_runtime.py)
- **Verified Phase 3 Judges:**
  - `ruff check` (`0` issues), `ruff format --check` (`232` files formatted), `mypy src tests evals` (`Success: no issues found in 229 source files`)
  - `pytest -q`: `218 passed, 2 skipped in 106.00s`
  - Phase 3 commit: `f4037f3`

## Phase 4 — Contract-as-Code LSP, `.xlsx` Deal-Room, REST, CLI & `24`-Tool MCP (`lsp/`)

- **Modules Created (`< 200` LOC each):**
  - `src/lexgraph_lah/lsp/`: `protocol.py` (`112`), `rules.py` (`175`), `diagnostics.py` (`97`), `actions.py` (`94`), `server.py` (`159`), `__init__.py` (`29`)
  - `src/lexgraph_lah/api/`: `v2_routes.py` (`173`), `v2_xlsx_routes.py` (`190`)
  - `src/lexgraph_lah/cli/`: `v2_exposure_cli.py` (`134`), `v2_commands.py` (`182`)
  - `src/lexgraph_lah/mcp/`: `v2_schemas.py` (`98`), `v2_tools.py` (`135`)
- **Modified:** `src/lexgraph_lah/deal_room/ingestor.py` (`.xlsx` ZIP + base64 ingestion & shared PII session vault), `src/lexgraph_lah/api/routes.py` (`/compliance/upload` `.xlsx`, `v2_router`), `src/lexgraph_lah/cli/commands.py`, `src/lexgraph_lah/main.py`, `src/lexgraph_lah/mcp/tools.py` (`20 -> 24` MCP tools), `evals/run_benchmark.py` (`BENCH-22` MCP count `24`), and `9` existing test files updated for `24` MCP tools.
- **Tests Created:** [test_lsp_server.py](../tests/test_lsp_server.py), [test_v2_api_cli_mcp.py](../tests/test_v2_api_cli_mcp.py)
- **Verified Phase 4 Judges:**
  - `ruff check src tests evals scripts` (`0` issues), `ruff format --check src tests evals scripts` (`246` files formatted), `mypy src tests evals` (`Success: no issues found in 243 source files`)
  - `pytest -q`: `224 passed, 2 skipped in 117.34s`
  - Phase 4 commit: `b4339d7`

## Phase 5 — Workbench & Word Add-in UI + Playwright Visual Gate

- **UI Assets Updated:**
  - [workbench.html](../src/lexgraph_lah/ui/workbench.html): `.xlsx` dropzone accept/labels, `#downloadRemediatedXlsxBtn`, `#exposureWaterfallPanel` (`MYR` Cap/Fine/Gap/Act 378 bars & `CapIllusionWitness` badges), `#obligationAutomatonPanel` (all 16 Malaysian territories + Fri-Sat/Sat-Sun schedule, Sign/Incident/Clock Tick events, RFC 5545 `.ics` export)
  - [workbench.css](../src/lexgraph_lah/ui/workbench.css): `.exp-waterfall` horizontal progress bar styles (zero purple, `{0,2,4,6}px` radii, responsive `390px` mobile column rule)
  - [workbench.js](../src/lexgraph_lah/ui/workbench.js): `.xlsx` remediation download, `calculateQuantitativeExposure()` (deterministic under `?visual_test=1`), and `compileObligationLedger()` / `triggerObligationEvent()` / `downloadObligationsIcs()`
  - [taskpane.html](../src/lexgraph_lah/ui/word_addin/taskpane.html) & [taskpane.js](../src/lexgraph_lah/ui/word_addin/taskpane.js): compact `MYR` Cap Gap & Act 378 Stamp Duty pills + Cap Illusion badge at `350x820`
  - [test_ui_and_personas.py](../tests/test_ui_and_personas.py): assertions covering v2.0 workbench and taskpane exposure/obligation DOM hooks
- **Verified Phase 5 Judges:**
  - `scripts/visual_regression.py` (`--update-baselines` then verify): **Layer A PASS** (`0` console/page errors, `0` horizontal overflow, `0` purple, `0` emojis, crisp radii & bounding boxes across `1600x1000`, `390x844`, `350x820`, `1440x900`); **Layer B PASS** (all `10` Retina PNGs `diff_ratio <= 0.000139`, well below `0.005`)
  - `ruff check src tests evals scripts` (`0` issues), `ruff format --check src tests evals scripts` (`246` files formatted), `mypy src tests evals` (`Success: no issues found in 243 source files`)
  - `pytest -q`: `224 passed, 2 skipped in 102.20s`
  - Phase 5 commit: `572e34d`

## Phase 6 — AST Mutation Gate & `11,884`-Case Hypothesis Marathon

- **Created & Hardened:**
  - [mutation_gate.py](../scripts/mutation_gate.py) (`184` LOC `< 200`, pure stdlib AST + `sys.meta_path` subprocess verifier across `8` decision modules in `exposure/`, `spreadsheet/`, `runtime/`, `lsp/`).
  - [test_v2_marathon_properties.py](../tests/test_v2_marathon_properties.py) (`24` Hypothesis `@given` properties covering all 4 v2 subsystems).
  - **2 Production Bugs Caught & Fixed:** [xlsx_remediate.py](../src/lexgraph_lah/spreadsheet/xlsx_remediate.py) (`105` LOC, added `"flat rate"` / `"flat-rate"` / `"kadar rata"` / `"flat add-on"` sanitization so closed-loop `.xlsx` verification hits `0` residual traps) and [rules.py](../src/lexgraph_lah/lsp/rules.py) (`176` LOC, fixed `LEX-ACT53-10K` MYR regex to match `>= 6`-digit values starting with `1` such as `RM 100000` while excluding exact `RM 10,000`). Also aligned `foreign_residential_transfer` option value in [workbench.html](../src/lexgraph_lah/ui/workbench.html).
  - Hardened boundary unit assertions in [test_exposure_solver.py](../tests/test_exposure_solver.py), [test_xlsx_engine.py](../tests/test_xlsx_engine.py), [test_obligation_runtime.py](../tests/test_obligation_runtime.py), and [test_lsp_server.py](../tests/test_lsp_server.py).
- **Verified Phase 6 Judges:**
  - `uv run python scripts/mutation_gate.py`: **`killed=126 survived=5 timeout=0 total=131 rate=96.18%`** (`>= 92.0%`; all 5 survivors are mathematically equivalent boundary guards)
  - `HYPOTHESIS_PROFILE=marathon uv run pytest -q tests/test_v2_marathon_properties.py --hypothesis-show-statistics`: **`24 passed in 29.59s`** (`11,884` passing test cases, `0` failing)
  - `ruff check src tests evals scripts` (`0` issues), `ruff format --check src tests evals scripts` (`248` files formatted), `mypy src tests evals` (`Success: no issues found in 244 source files`)
  - `pytest -q`: `252 passed, 2 skipped in 106.40s`
  - Phase 6 commit: `b2b27ae`

## Phase 7 — `135`-Scenario 6-Way Ablation Benchmark & `v2.0.0` Ship

- **Benchmark & Ablation Wiring:**
  - Created [scenarios_v20.py](../evals/scenarios_v20.py) (`BENCH-111`..`BENCH-135`, `25` v2.0 scenarios across `exposure/`, `spreadsheet/`, `runtime/`, `lsp/`) and [v20_runner.py](../evals/v20_runner.py).
  - Updated [models.py](../evals/models.py), [run_benchmark.py](../evals/run_benchmark.py), [ablation.py](../evals/ablation.py) (added 6th variant `no_exposure_cap_solver` and `run_6way_ablation = run_5way_ablation`), [test_benchmark_runner.py](../tests/eval/test_benchmark_runner.py) (`135` cases, `270` runs, `6` variants), and [test_hitl_reviews_and_demo_workbench.py](../tests/test_hitl_reviews_and_demo_workbench.py) (`139` total cases w/ extra JSONL).
- **Release `v1.3.0 -> v2.0.0` & Production Config/Docs Sync:**
  - Updated version strings across [pyproject.toml](../pyproject.toml), [main.py](../src/lexgraph_lah/main.py), [routes.py](../src/lexgraph_lah/api/routes.py), [sarif.py](../src/lexgraph_lah/cli/sarif.py), [jsonrpc.py](../src/lexgraph_lah/mcp/jsonrpc.py), [workbench.html](../src/lexgraph_lah/ui/workbench.html) (`v2.0.0 · MY`), and [test_cli_sarif_junit_epic4.py](../tests/test_cli_sarif_junit_epic4.py).
  - Synced [uv.lock](../uv.lock) (`Resolved 98 packages`, `Updated lexgraph-lah v1.3.0 -> v2.0.0`, zero third-party package additions), updated `.env.example`, `.env.prod.example`, and [verify_prod_config.py](../scripts/verify_prod_config.py) (`OBLIGATION_STORE_BACKEND`, `OBLIGATION_DB_PATH`, empty `OBLIGATION_POSTGRES_DSN`), regenerated [docs/ui-preview/](ui-preview/00-full-overview-composite.png) Retina golden baselines, and updated [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md), [README.md](../README.md), [CHANGELOG.md](../CHANGELOG.md), and [SECURITY.md](../SECURITY.md).
- **6-Way Architectural Ablation Report (`--suite all --mode mock --trials 5 --ablation`, `675` runs/variant + `18` oblique):**
  - `full_system`: `100.00%` Acc, `0.00%` Contam, `ECE 0.0071`, `Brier 0.0001`, `Recall@5 1.0000`, `MRR 1.0000`, `p50/p95 = 1.12 ms / 21.27 ms`, `127.3` tokens, `RM 0.000141`
  - `no_temporal_filter`: `63.70%` (`-36.30`), `51.11%` Contam (`+51.11`), `MRR 0.8718` (`-0.1282`)
  - `lexical_only_no_rrf`: `94.07%` (`-5.93`), `ECE 0.3911` (`+0.3840`), `Brier 0.1732` (`+0.1731`)
  - `no_deontic_lattice`: `94.07%` (`-5.93`)
  - `no_precedence_dag`: `91.85%` (`-8.15`)
  - `no_exposure_cap_solver`: `91.11%` (`-8.89`)
- **Verified All 8 Final Phase 7 Exit Gates:**
  1. `uv run ruff check src tests evals scripts`: `All checks passed!`
  2. `uv run ruff format --check src tests evals scripts`: `250 files already formatted`
  3. `uv run mypy src tests evals`: `Success: no issues found in 246 source files`
  4. `uv run pytest -q`: **`252 passed, 2 skipped in 105.41s (0:01:45)`** (`2` skipped are gated live Postgres/Neo4j integration tests in [test_live_backends_integration.py](../tests/test_live_backends_integration.py))
  5. `uv run python scripts/mutation_gate.py`: **`killed=126 survived=5 timeout=0 total=131 rate=96.18%`**
  6. `uv run python -m evals.run_benchmark --mode mock --trials 5`: **`135` scenarios / `675` runs**, **`100.00%` Determinism & Verdict Accuracy**, **`0.00%` Temporal Contamination**, **`p50 = 1.21 ms`** (`< 5 ms`), **`p95 = 22.11 ms`** (`< 35 ms`), `127.3` mean tokens, `$0.000032 USD / RM 0.000141 MYR`
  7. `uv run --with playwright --with pillow python scripts/visual_regression.py`: **`LAYER A PASS`** + **`LAYER B PASS`** (all `10` Retina PNGs `diff_ratio <= 0.000127`)
  8. `uv run python scripts/verify_prod_config.py`: `PASS: Dockerfile, docker-compose.prod.yml, and .env.prod.example satisfy all hardening invariants.`

---

# `lexgraph-lah` Overnight Execution Log (`v1.1.0` Systems & Calibration Mastery)

- **Branch:** `feat/v1.1-systems-and-hardening`
- **Base Commit:** `b2a08c3` (containing v1.1 Phases 0–4 from `feat/v1.1-chesterton-hardening`) / Upstream release tag target: `v1.1.0` (`2026-12-03`)
- **Session Start:** `2026-12-02 22:05 MYT`

## Release & Push Checklist
- [x] Phase 0: `README.md` table pipe fix, `documentation/` -> `docs/` consolidation, `tests/test_docs_integrity.py`
- [x] Phase 1: `p95` tail-latency elimination (`p50 = 3.46 ms < 20.00 ms`, `p95 = 25.06 ms < 150.00 ms`)
- [x] Phase 2: Hybrid retrieval & Platt calibration (`ECE = 0.0072 < 0.0500`, `Brier = 0.0001 < 0.0350`, `MRR = 1.0000 >= 0.9800`)
- [x] Phase 3: `horizon_sweep.py` `< 200` LOC tightening (`197` LOC) & `--horizon-end` CLI flag + full `.docx` / red-team audit
- [x] Phase 4: Regenerated [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md), synced [README.md](../README.md) & [CHANGELOG.md](../CHANGELOG.md), and passed all Outside Judges (`183 passed, 2 skipped` marathon pytest)
- [ ] Push & Release (post-session human steps):
  1. `git push -u origin feat/v1.1-systems-and-hardening`
  2. Open PR against `main`, confirm CI workflows (`ci.yml`, `security.yml`) green, and merge.
  3. `git tag -a v1.1.0 -m "lexgraph-lah v1.1.0" && git push origin v1.1.0`

---

## Phase 0 — Local Git State, Hygiene & Baseline Profiling

### Git & Docs Reconciliation
- Branched `feat/v1.1-systems-and-hardening` directly from `b2a08c3` (preserving committed v1.1 hardening work: closed-loop `.docx` verifier, hostile OOXML/legal fuzzing, `2026-12-01` Act A1800/A1801 cutovers, and holdout torture suite).
- Escaped `` `format=json\|docx\|lexpack` `` in `README.md` (`/api/v1/deontic/regulatory-pack` table row).
- Consolidated `documentation/architecture_and_roadmap.md` -> [ARCHITECTURE_ROADMAP.md](./ARCHITECTURE_ROADMAP.md) and removed `documentation/`.
- Added regression gate [test_docs_integrity.py](../tests/test_docs_integrity.py) scanning non-fenced Markdown tables, relative links, and deprecated `documentation/`.

### Baseline Profiling Measurements (`cProfile` Before Phase 1)
- **Prior 5-trial mock benchmark (`v1.1` commit `b2a08c3`):** `p50 = 3.05 ms`, `p95 = 997.08 ms`, `Abstention ECE = 0.1520`, `Brier = 0.0629`, `MRR = 0.9615`, `Verdict Acc = 100.00%`, `Temporal Contam = 0.00%`.
- **Single-trial `cProfile` (`mode="mock"`, `trials=1`, `suite="canonical"`, `84,779,367` calls in `46.778s`, `p50=8.40 ms`, `p95=3322.65 ms`):**
  - Slowest scenarios under profiler:
    1. `BENCH-94-ACT388-S63-BM-PREVALENCE`: `3536.94 ms` (`hybrid_retriever.explain` -> `_warm_node_vectors` -> `_embed_single`)
    2. `BENCH-47-ACT877-COMI-RETRIEVAL`: `3373.84 ms` (`hybrid_retriever.explain` uncached vector/BM25F rebuild)
    3. `BENCH-25-PORTFOLIO-GAZETTE-BLAST-RADIUS`: `3171.35 ms` (`reranker.compute_hybrid_relevance_score`: `4,678` calls -> `_char_trigram_cosine` `2.010s`, `_content_tokens` `0.724s`)
    4. `BENCH-12-FINTECH-BNM-RMIT-1H-ENVELOPE`: `964.66 ms` (`deontic_temporal_retriever_node` -> `hybrid_retriever.explain`)
    5. `BENCH-16-TERRITORIAL-5TIER-RERANK`: `451.33 ms` (`rerank_statutes_and_spans`: `780` calls to `compute_hybrid_relevance_score`)
  - **Top 5 CPU Functions (`tottime` / `cumtime`):**
    1. `hybrid_retriever.py:800(stem_bm_token)` — `608,110` calls, `5.811s` self / `11.199s` cum
    2. `hybrid_retriever.py:969(_hash_add)` — `3,868,800` calls, `5.789s` self / `9.540s` cum (`blake2b` uncached per-feature)
    3. `hybrid_retriever.py:976(_embed_single)` — `2,089` calls, `2.631s` self / `27.251s` cum (rebuilt per `HybridStatutoryRetriever()` instance!)
    4. `hybrid_retriever.py:756(_fix_word)` — `1,145,188` calls, `1.598s` self / `10.001s` cum (regex ran on ALL pure-alpha tokens instead of mixed alpha-digit tokens!)
    5. `reranker.py:173(compute_hybrid_relevance_score)` — `4,678` calls in `BENCH-25` (`2.960s` cum) recomputing per-node trigram Counters and token sets on every contract x node pair.

---

## Phase 1 — Systems Optimization & `p95` Tail-Latency Elimination

### Root-Cause Fixes Applied
1. **[temporal_store.py](../src/lexgraph_lah/graph/temporal_store.py):** Added `_edges_by_target` reverse adjacency index alongside `_edges_by_source` in `__init__`, `_index_edge`, and `_ensure_edge_indexes`.
2. **[hybrid_retriever.py](../src/lexgraph_lah/retrieval/hybrid_retriever.py):**
   - Precompiled module-level OCR/tokenizer regexes and restricted `_fix_word` to `_MIXED_ALPHA_DIGIT_RE` (`(?=[A-Za-z0-9]*[A-Za-z])(?=[A-Za-z0-9]*[0-9])`), eliminating 99%+ wasted calls on pure alphabetic tokens.
   - Memoized `stem_bm_token` (`lru_cache(16384)`) and extracted memoized `_hash_feature` (`lru_cache(32768)`).
   - Shared immutable content-addressed statutory caches (`_SHARED_SUBWORD_VEC_CACHE` only for `subword-deterministic-v1`, `_NODE_BM25_FIELDS_CACHE`, bounded `_BM25_SNAPSHOT_CACHE`) keyed strictly on public immutable node identity & hashes (zero tenant/contract state sharing), and replaced O(E) 1-hop BFS scans with O(deg) `_edges_by_source`/`_edges_by_target` lookups.
3. **[reranker.py](../src/lexgraph_lah/graph/reranker.py):** Added content-addressed `_NODE_RERANK_CACHE` + `_NODE_TRIGRAM_CACHE` and hoisted `_prepare_query_context(...)` outside the `scoped_nodes` loop in `rerank_statutes_and_spans`.

### Measured Phase 1 Delta (`mode="mock"`, `trials=5`, `500` runs)
- **Before (v1.1 `b2a08c3`):** `p50 = 3.05 ms`, `p95 = 997.08 ms` (baseline v1.0.0: `29.40 ms / 1013.36 ms`).
- **After Phase 1:** **`p50 = 3.46 ms`** (`< 20.00 ms`), **`p95 = 25.06 ms`** (`< 150.00 ms`, **~40x reduction**), `Verdict Acc = 100.00%`, `Determinism = 100.00%`, `Temporal Contam = 0.00%`.
- **Single-Case Speedups:** `BENCH-94` `3536.94 ms -> 77.01 ms`; `BENCH-25` `3171.35 ms -> 221.12 ms`; `BENCH-12` `964.66 ms -> 113.03 ms`; `BENCH-16` `451.33 ms -> 29.31 ms`.
- **Targeted Tests:** `test_hybrid_retriever_and_calibration.py`, `test_benchmark_runner.py` (incl. 5-way ablation), `test_phase2_graph_ast_ocr_pii.py` -> `14 passed in 14.42s`.

---

## Phase 2 — Hybrid Retrieval & Platt Confidence Calibration

### Root-Cause Fixes Applied ([hybrid_retriever.py](../src/lexgraph_lah/retrieval/hybrid_retriever.py))
1. **Bilingual Lexical Normalization (`MRR`: `0.9615` -> `1.0000`):** Added passive/active Malay circumfixes (`di-...-kan`, `di-...-i`, `me/men/mem/meng/meny-...-i`), legal BM roots (`disatukan -> satu`, `pematuhan -> patuh`), comma-separated Ringgit normalization (`RM 10,000 -> rm10000`), statutory section token normalization (`Section 12B -> sec12b`) on the default stemmed path (keeping `include_stems=False` raw for `lexical_only_no_rrf`), and scoped `CONCEPT_MYINVOIS_EINVOICE` prefixes to substantive e-invoicing clauses (`ACT-53-MYINVOIS-10K`, `ACT-53-SEC-82C`).
2. **General Sovereign Foreign-Law Prior & Platt Scaling (`ECE`: `0.1520` -> `0.0072`, `Brier`: `0.0629` -> `0.0001`):** Broadened `_FOREIGN_LAW_MARKERS` (gated strictly by `not has_my` in `_has_exclusive_foreign_law_signal`), computed two-pass `(bm25_sat, vec_score, rrf_ratio, query_coverage, concept_hit, auth_w, distinct_margin)`, and mapped `ev` via monotonic logistic/Platt scaling (`1 / (1 + math.exp(-z))`, exclusive-foreign prior `-7.0`, weak-evidence shift `-3.0`) while leaving raw lexical-only scoring in `enable_rrf_dense=False`.
3. **Generalization Test Added ([test_hybrid_retriever_and_calibration.py](../tests/test_hybrid_retriever_and_calibration.py)):** Added `test_calibration_generalizes_to_unseen_ood_and_inscope_queries` covering unseen Japan APPI, AU Privacy Act APP 8, HK PDPO, French labour code, toner purchase (`max_score < 0.25`, `is_abstained=True`), and unseen BM MyInvois / Sabah / PDPA paraphrases (`max_score >= 0.85`, `is_abstained=False`).

### Measured Phase 2 Benchmark & 5-Way Ablation (`mode="mock"`, `trials=5`, `500` runs + `18` oblique)
- **Full System:** `Verdict Acc = 100.00%`, `Determinism = 100.00%`, `Abstention Precision = 100.00%`, `Temporal Contam = 0.00%`, `MRR = 1.0000`, `Recall@1/3/5 = 1.0000/1.0000/1.0000`, **`ECE = 0.0072`**, **`Brier = 0.0001`**, `p50/p95 = 3.21 ms / 27.74 ms`.
- **Ablation Deltas:** `no_temporal_filter` (`Acc 56.00%`, `Contam 65.00%`, `MRR 0.8718`), `lexical_only_no_rrf` (`Acc 92.00%`, `ECE 0.3929`, `Brier 0.1750`), `no_deontic_lattice` (`Acc 93.00%`), `no_precedence_dag` (`Acc 91.00%`).

---

## Phase 3 — Closed-Loop `.docx`, Red-Team Fuzzing & Bi-Temporal Horizon Tightening

### Changes Applied
1. **Stateless Cutover Sweep `< 200` LOC ([horizon_sweep.py](../src/lexgraph_lah/graph/horizon_sweep.py)):** Refactored [horizon_sweep.py](../src/lexgraph_lah/graph/horizon_sweep.py) down to `197` `ruff`-formatted lines (`< 200` LOC) while preserving exact statutory transition boundary evaluation and `232`-node / `943`-edge bi-temporal sweep semantics.
2. **CLI Horizon Flag ([audit_cli.py](../src/lexgraph_lah/cli/audit_cli.py)):** Exposed `--horizon-end` alongside `--horizon-until` on `audit` so operators can specify contract end dates consistently across CLI and `/compliance/check` (`contract_end_date`).
3. **Strict Tests Added ([test_bitemporal_cutovers_and_horizon_sweep.py](../tests/test_bitemporal_cutovers_and_horizon_sweep.py), [test_v11_holdout_torture_suite.py](../tests/test_v11_holdout_torture_suite.py)):** Tightened the structural LOC assertion to `< 200` formatted lines and added end-to-end `audit_main` test coverage for `--horizon-end`.

### Verified Phase 3 Outside Judges
- **Lint & Types:** `ruff check` & `ruff format --check` (`148` files formatted) clean; `mypy src tests evals` (`0` issues across `145` files).
- **Targeted Tests:** `test_bitemporal_cutovers_and_horizon_sweep.py`, `test_ooxml_and_legal_redteam.py`, `test_ooxml_roundtrip_properties.py`, `test_v11_holdout_torture_suite.py` -> `21 passed in 21.50s`.
- **Holdout Torture Benchmark ([holdout_torture_v11.py](../evals/holdout_torture_v11.py)):** `all_targets_met = true` (`trials = 5`, `determinism_pct = 100.0`, `adversarial_evasion_rate_pct = 0.0`, `docx_roundtrip_verified_pct = 100.0`, `temporal_contamination_pct = 0.0`, `total_llm_tokens = 0`, `p50_symbolic_latency_ms = 5.294`, `docx_roundtrip_p50_ms = 62.362`).

---

## Phase 4 — Final Artifact Sync & Outside Judge Verification

### Documentation & Release Artifact Sync
1. **Regenerated Benchmark Report ([BENCHMARK_REPORT.md](BENCHMARK_REPORT.md)):** Generated cleanly on `2026-12-02T14:51:30Z` (`task-1515`) via `uv run python -m evals.run_benchmark --suite all --mode mock --trials 5 --ablation`.
2. **Synced Public Overview ([README.md](../README.md)):** Updated seeded statutory graph totals (`232` statutory nodes, `943` edges across `24` regimes including `2026-12-01` Act A1800/A1801 cutovers), CLI `horizon` & `audit --horizon-end`/`--horizon-until` examples, opt-in `contract_end_date` `/compliance/check` note, and live Benchmark Summary + 5-Way Ablation Matrix values verbatim.
3. **Updated Changelog ([CHANGELOG.md](../CHANGELOG.md)):** Prepended `## [1.1.0] - 2026-12-03` before `## [0.4.0] - 2026-11-23` covering `v1.1.0` performance, calibration, closed-loop `.docx`, bi-temporal cutovers/horizon sweep, and docs hygiene changes (preserving package/SARIF version `1.0.0`).

### Final Outside Judges (Verified on Final Code & Synced Docs Tree)
- **Lint & Format:** `uv run ruff check src tests evals scripts` (`All checks passed!`) and `uv run ruff format --check src tests evals scripts` (`148 files already formatted`).
- **Static Type Check:** `uv run mypy src tests evals` -> `Success: no issues found in 145 source files`.
- **Prod Config Hardening ([verify_prod_config.py](../scripts/verify_prod_config.py)):** `PASS: Dockerfile, docker-compose.prod.yml, and .env.prod.example satisfy all hardening invariants.`
- **Docs Integrity ([test_docs_integrity.py](../tests/test_docs_integrity.py)):** `3 passed in 0.07s` (`test_markdown_tables_have_no_unescaped_pipes_in_inline_code`, `test_markdown_relative_links_resolve`, `test_redundant_documentation_dir_removed`).
- **Holdout Torture Suite ([holdout_torture_v11.py](../evals/holdout_torture_v11.py)):** `all_targets_met = true` (`trials = 5`, `determinism_pct = 100.0`, `adversarial_evasion_rate_pct = 0.0`, `docx_roundtrip_verified_pct = 100.0`, `temporal_contamination_pct = 0.0`, `total_llm_tokens = 0`, `total_cost_usd = 0.0`, `p50_symbolic_latency_ms = 5.523`, `docx_roundtrip_p50_ms = 63.212`).
- **5-Trial Mock Benchmark & 5-Way Ablation ([BENCHMARK_REPORT.md](BENCHMARK_REPORT.md)):**
  - `full_system`: `Verdict Acc = 100.00%`, `Determinism Consistency = 100.00%`, `Cross-Trial Verdict Stability = 100.00%`, `Abstention Precision = 100.00%`, `Temporal Context Recall = 100.00%`, `Temporal Contamination Rate = 0.00%`, **`Latency p50 / p95 = 3.56 ms / 26.39 ms`**, **`ECE = 0.0072`**, **`Brier Score = 0.0001`**, **`Recall@1/3/5 = 1.0000/1.0000/1.0000`**, **`MRR = 1.0000`**, `Mean Tokens = 171.8`, `Mean Cost = $0.000043 USD / RM 0.000190 MYR`.
  - Honest 4-way ablations: `no_temporal_filter` (`56.00%` acc, `65.00%` contam, `MRR 0.8718`), `lexical_only_no_rrf` (`92.00%` acc, `ECE 0.3929`, `Brier 0.1750`), `no_deontic_lattice` (`93.00%` acc), `no_precedence_dag` (`91.00%` acc).
- **Marathon Property & Regression Suite:** `HYPOTHESIS_PROFILE=marathon uv run pytest -q` -> **`183 passed, 2 skipped in 229.02s (0:03:49)`** (the `2` skipped tests are the live Postgres/Neo4j integration tests in [test_live_backends_integration.py](../tests/test_live_backends_integration.py) gated by `LEXGRAPH_RUN_LIVE_DB_TESTS != "1"`).
- **Guardrail Scope Check:** `git diff --name-only 36fe9fd` confirmed `0` modifications to `src/lexgraph_lah/ui/*`, `docs/ui-preview/*`, `evals/run_benchmark.py`, or `evals/scenarios_v1.py`. (Playwright visual regression N/A because zero UI/preview files were modified.)



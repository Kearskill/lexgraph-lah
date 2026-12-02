# `lexgraph-lah` Overnight Execution Log (`v1.1.0` Systems & Calibration Mastery)

- **Branch:** `feat/v1.1-systems-and-hardening`
- **Base Commit:** `b2a08c3` (containing v1.1 Phases 0–4 from `feat/v1.1-chesterton-hardening`) / Upstream release tag target: `v1.1.0` (`2026-12-03`)
- **Session Start:** `2026-12-02 22:05 MYT`

## Release & Push Checklist
- [x] Phase 0: `README.md` table pipe fix, `documentation/` -> `docs/` consolidation, `tests/test_docs_integrity.py`
- [ ] Phase 1: `p95` tail-latency elimination (`p50 < 20.00 ms`, `p95 < 150.00 ms`)
- [ ] Phase 2: Hybrid retrieval & Platt calibration (`ECE < 0.0500`, `Brier < 0.0350`, `MRR >= 0.9800`)
- [ ] Phase 3: `horizon_sweep.py` `< 200` LOC tightening & `--horizon-end` CLI flag + full `.docx` / red-team audit
- [ ] Phase 4: Regenerate `docs/BENCHMARK_REPORT.md`, sync `README.md` & `CHANGELOG.md`, pass all Outside Judges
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

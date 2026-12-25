# Formal Verification & Implicit Invariant Ledger (Phase 2)

This document catalogs every implicit subsystem invariant extracted across `lexgraph-lah`, its executable SMT proof in `tests/formal/` (`z3-solver`), symbolic contract verification via `crosshair-tool`, and every concrete counterexample uncovered and fixed in Commit 2 (`fix(phase2)`).

## 1. Summary

| Verification Class | Module / Suite | Formal Outcome | Status |
| :--- | :--- | :--- | :--- |
| Bi-Temporal Partitioning & Zero Leakage | [test_formal_temporal_territorial.py](../tests/formal/test_formal_temporal_territorial.py) | Negated active/pending disjointness & post-repeal/valid_to leakage `UNSAT` | `PROVED (UNSAT)` |
| 5-Tier Territorial Bitmask Containment | [test_formal_temporal_territorial.py](../tests/formal/test_formal_temporal_territorial.py) | `ALL_MALAYSIA` (`0b11111`) dominance & pairwise East/West/Offshore non-interference `UNSAT` | `PROVED (UNSAT)` |
| Deontic Meet-Semilattice (`2h`/`6h`/`72h`/`7d`/`14d`) | [test_formal_deontic_lattice.py](../tests/formal/test_formal_deontic_lattice.py) | Idempotence, commutativity, associativity, and strictest-bound monotonicity `UNSAT` | `PROVED (UNSAT)` |
| Modality Separation (`VOLUNTARY` / `PRE_COMMENCEMENT`) | [test_formal_deontic_lattice.py](../tests/formal/test_formal_deontic_lattice.py) | Zero escalation to `HARD_BLOCK_STATUTORY_FLOOR` or active fines `UNSAT` | `PROVED (UNSAT)` |
| Exact Monetary Arithmetic vs IEEE-754 Float Drift | [test_formal_monetary_formula.py](../tests/formal/test_formal_monetary_formula.py) | Fixed-point integer *sen* conservation `UNSAT` (while `FPSort(11, 53)` witnesses drift `SAT`) | `PROVED (UNSAT)` |
| Act 378 s. 52 Stamp Duty Positive-Domain Monotonicity | [test_formal_monetary_formula.py](../tests/formal/test_formal_monetary_formula.py) | `0 < p1 <= p2 => duty(p1) <= duty(p2)` `UNSAT` (nominal RM 10.00 preserved at `p == 0`) | `PROVED (UNSAT)` |
| `CapIllusionWitness` & Spreadsheet Error/DAG Lattice | [test_formal_monetary_formula.py](../tests/formal/test_formal_monetary_formula.py) | `unhedged_gap > 0 <=> cap < ceiling`, DAG cycle impossibility & error absorption `UNSAT` | `PROVED (UNSAT)` |
| Length-Prefixed AAD vs Colon-Collision | [test_formal_crypto_tenant.py](../tests/formal/test_formal_crypto_tenant.py) | Naive `t + ":" + s` collision `SAT`; length-prefixed digit header + equal-length injectivity `UNSAT` | `PROVED (UNSAT)` |
| CAS Version Monotonicity & Receipt Chain Linkage | [test_formal_crypto_tenant.py](../tests/formal/test_formal_crypto_tenant.py) | Strict `v' = v + 1` increment & unrolled state-hash forgery prevention `UNSAT` | `PROVED (UNSAT)` |
| Act 388 s. 54 Johor 2025 Cutover Rollover Algebra | [test_formal_calendar_lsp.py](../tests/formal/test_formal_calendar_lsp.py) | `trig.date()` non-monotonicity `SAT`; per-day `eff_date` monotonicity, idempotence & rest exclusion `UNSAT` | `PROVED (UNSAT)` |
| LSP UTF-16 Surrogate-Pair Roundtrip | [test_formal_calendar_lsp.py](../tests/formal/test_formal_calendar_lsp.py) | BMP (1-unit) / Astral (2-unit) prefix sum inverse mapping `UNSAT` | `PROVED (UNSAT)` |
| CrossHair Symbolic Execution (`PEP 316` Contracts) | [xlsx_coords.py](../src/lexgraph_lah/spreadsheet/xlsx_coords.py), [rule78.py](../src/lexgraph_lah/exposure/rule78.py), [calendar_my.py](../src/lexgraph_lah/runtime/calendar_my.py), [protocol.py](../src/lexgraph_lah/lsp/protocol.py) | `index_to_col_letters` `Confirmed over all paths`; uncovered `rule78.py` `Decimal` `Emax` overflow counterexample (`-1E+999999`), fixed & re-checked with 0 counterexamples | `VERIFIED (0 CX)` |

---

## 2. Extracted Z3 Formal Specifications & Real Store Correspondence

1. **Zero Temporal & Territorial Leakage ([test_formal_temporal_territorial.py](../tests/formal/test_formal_temporal_territorial.py)):**
   - `test_z3_unsat_bitemporal_interval_disjointness_and_zero_leakage`: Proves over Z3 integer day ordinals that `(valid_from <= as_of < valid_to) & (effective_from <= as_of <= effective_to) & (as_of < repeal_date)` is disjoint from `as_of < effective_from`, and never leaks repealed or post-`valid_to` nodes (`UNSAT`). Also constructs the `SAT` witness for `repeal_date <= valid_from` violating `valid_to > valid_from` without clamping.
   - `test_z3_unsat_territorial_5tier_containment_and_isolation`: Uses 5-bit bitvectors (`BitVec("node_mask", 5)`) over Peninsular (`0b00001`), Sabah (`0b00010`), Sarawak (`0b00100`), Labuan (`0b01000`), Federal Territories (`0b10000`), and `ALL_MALAYSIA` (`0b11111`), proving federal dominance and strict pairwise non-interference across incompatible regional scopes (`UNSAT`).
   - `test_territorial_and_temporal_correspondence_on_default_store`: Checks all 16/6 `TerritorialScope` queries on `get_default_temporal_store()` across historical cutover dates (`2010-01-01` through `2027-03-01`).

2. **Deontic Meet-Semilattice & Modality Separation ([test_formal_deontic_lattice.py](../tests/formal/test_formal_deontic_lattice.py)):**
   - `test_z3_unsat_deontic_lattice_laws_and_strictest_bound`: Encodes lexicographic rank-and-bound order `(modality_rank, threshold)` with `OBLIGATION`/`PROHIBITION` = `0`, `PERMISSION` = `1`, `VOLUNTARY_GUIDELINE` = `2`, `PRE_COMMENCEMENT_ADVISORY` = `3`, proving idempotence, commutativity, associativity, and monotonic tightening across `(2h, 6h, 72h, 168h, 336h)` (`UNSAT`).
   - `test_z3_unsat_modality_separation_no_conflation`: Proves modalities `2` and `3` never set `hard_block` or emit non-zero `active_fine_ceiling_myr`, corroborated on `DeonticEnvelopeResolver` and `evaluate_penalty_lattice` (`test_real_deontic_and_penalty_modality_correspondence`).

3. **Monetary, Act 378 & Formula Algebra ([test_formal_monetary_formula.py](../tests/formal/test_formal_monetary_formula.py)):**
   - `test_z3_unsat_exact_decimal_conservation_vs_ieee754_float_drift`: Proves exact integer *sen* conservation for `(3333.30, 3333.30, 3333.30, 0.10) -> 1,000,000 sen == RM 10,000.00` while exhibiting IEEE-754 double `FPSort(11, 53)` drift (`> 10000.0`, `SAT`).
   - `test_z3_unsat_act378_stamp_duty_monotonicity_on_positive_domain`: Proves Item 22(1)(b) ceiling-block rounding monotonicity on `0 < p1 <= p2` and verifies nominal `RM 10.00` boundary preservation at `principal == 0`.
   - `test_z3_unsat_cap_illusion_witness_and_formula_dag_lattice`: Proves `unhedged_gap > 0 <=> cap < ceiling`, acyclicity contradiction on 3-cycles, and error absorption across arithmetic binary operations (`UNSAT`).

4. **Cryptographic Non-Interference, CAS & Receipt Chains ([test_formal_crypto_tenant.py](../tests/formal/test_formal_crypto_tenant.py)):**
   - `test_z3_unsat_length_prefixed_aad_vs_delimiter_collision`: Exhibits the `("a:b", "c")` vs `("a", "b:c")` collision under `t + ":" + s` (`SAT`), then proves decimal length-prefix boundary uniqueness (`UNSAT`) plus equal-length suffix injectivity (`UNSAT`).
   - `test_z3_unsat_cas_monotonicity_and_receipt_state_linkage`: Proves CAS `v' = v + 1` monotonicity and unrolled receipt state-hash chain immutability (`UNSAT`).

5. **Calendar Cutover & UTF-16 Sync ([test_formal_calendar_lsp.py](../tests/formal/test_formal_calendar_lsp.py)):**
   - `test_z3_unsat_johor_cutover_calendar_monotonicity_and_idempotence`: Synthesizes a `SAT` non-monotonicity witness for trigger-date mode lookup vs `UNSAT` proof of monotonicity, idempotence, and rest-day exclusion under dynamic per-day `eff_date` evaluation.
   - `test_z3_unsat_lsp_utf16_surrogate_pair_roundtrip`: Proves roundtrip injectivity over mixed 1-unit BMP and 2-unit astral scalars (`UNSAT`).

---

## 3. Counterexamples Discovered, Minimal Witnesses & Implementation Fixes

Every minimal counterexample below is enforced as a permanent regression in [test_counterexample_regressions.py](../tests/formal/test_counterexample_regressions.py) (`test_cx01`..`test_cx17`). All 17 classes failed prior to fixing and pass with zero skips post-fix.

| ID | Subsystem / File | Counterexample Witness | Fix Applied |
| :--- | :--- | :--- | :--- |
| `CX-01` | [pii_scrubber.py](../src/lexgraph_lah/middleware/pii_scrubber.py) | `("a:b", "c")` vs `("a", "b:c")` AAD collision; email `A12345678@example.com` shadowed by passport pattern; SSM `202001012345 (12345-K)`; pre-existing `[MYKAD_01]` token collision; Redis read-modify-write race | Length-prefixed `_session_aad` & `_redis_key` (`f"{len(t)}:{t}:{len(s)}:{s}"`); `EMAIL` & `MY_BANK` prioritized ahead of `MY_PASSPORT`/`MY_PHONE`; parenthesized `_SSM_NEW_PATTERN`; collision-free vault index increment & `"legacy"` delimiter detection; single-pass regex `rehydrate()`; optimistic `WATCH`/`MULTI` CAS retry in `merge_session()` |
| `CX-02` | [receipts.py](../src/lexgraph_lah/runtime/receipts.py) | Tampered `obligations` with recomputed `state_hash` passed receipt verification | Enforced `prev_state_hash` step linkage, tail `new_state_hash == record.state_hash`, and strict `base64.b64decode(..., validate=True)` |
| `CX-03` | [attestation_ledger.py](../src/lexgraph_lah/security/attestation_ledger.py) | Empty `manifest_sha256` skipped verification; stale `manifest_sha256` trusted by `record()` | `_canon_float()` normalizes `-0.0` & rejects non-finite floats; `record()` overwrites `manifest_sha256` with canonical SHA-256; `verify()` checks canonical recomputation unconditionally |
| `CX-04` | [xlsx_sheet_guard.py](../src/lexgraph_lah/spreadsheet/xlsx_sheet_guard.py), [xlsx_parser.py](../src/lexgraph_lah/spreadsheet/xlsx_parser.py) | Hidden `<col min="2" max="9999999">` OOM/leak; `<row hidden="1">` without `r=` leaked `A2`; lowercase ref `a3`; non-finite float strings | Clamped `_col_range_hidden` (`cmax <= 16384`), tracked implicit `prev_row + 1` when `r=` absent in both guard and parser, normalized cell refs to uppercase, blocked hidden-column cells via `parse_cell_ref`, rejected non-finite Decimals |
| `CX-05` | [xlsx_firewall_rules.py](../src/lexgraph_lah/spreadsheet/xlsx_firewall_rules.py), [xlsx_firewall.py](../src/lexgraph_lah/spreadsheet/xlsx_firewall.py), [xlsx_styles_strings.py](../src/lexgraph_lah/spreadsheet/xlsx_styles_strings.py) | `_xlfn.WEBSERVICE(...)`, `worksheets/custom.xml` un-capped size, `./worksheets/...` rels path bypass, `00FFFFFF` alpha font bypass | Extended exfiltration rule with `(?:_xlfn\.\|_xlws\.)?` + `IMPORTDATA\|IMPORTRANGE\|RTD\|REGISTER\.ID\|CALL`; widened `_PART_CEILING_RE`; normalized targets with `posixpath.normpath`; flagged zero-alpha ARGB & full `<text>`/`<threadedComment>` `.itertext()` |
| `CX-06` | [doc_firewall.py](../src/lexgraph_lah/security/doc_firewall.py) | `[System availability shall be 99.9%]` false-positive IPI; `customXml/item1.xml` Bidi survived `sanitize_docx_bytes`; unbounded 2.5MB PDF `zlib` stream; duplicate/small-bomb ZIP bypass | Tightened `_IPI_RULES[0]` delimiter requirement; extended `_ZERO_WIDTH_RE` & fullwidth NFKC detection; kept `word/document.xml` fail-closed while quarantining Unicode-spoofed parts; bounded PDF decompression (`<= 1MB`/stream, `<= 4MB` total); checked duplicate/zero-compressed-size/4KB-ratio ZIP entries |
| `CX-07` | [calendar_my.py](../src/lexgraph_lah/runtime/calendar_my.py), [holidays_data.py](../src/lexgraph_lah/runtime/holidays_data.py), [automaton.py](../src/lexgraph_lah/runtime/automaton.py), [store_sql.py](../src/lexgraph_lah/runtime/store_sql.py) | Johor `2024-12-31` vs `2025-01-01` non-monotonicity; `"kl"` substring hitting `"Klang"`/`"Kluang"`; `GAZETTE_APPLIED` wiping `BREACHED_OVERDUE`; SQLite `create()` stale events | Per-day `weekly_rest_days` lookup & `amount < 0` check; `\b`-anchored longest-first territory aliases + `"klang"`/`"kluang"`; excluded `"BREACHED_OVERDUE"` from `GAZETTE_APPLIED`; deleted prior `obligation_events` in `SQLiteObligationBackend.create()` |
| `CX-08` | [hybrid_retriever.py](../src/lexgraph_lah/retrieval/hybrid_retriever.py) | `normalize_ocr_text("RM10,000 Act709 ISO27001")` corrupted digits; `NaN` cosine returned `1.0`; absent regime fell back to all regimes; repealed `candidate_nodes` leaked | Preserved pure alpha+digit identifiers; guarded `not math.isfinite(dot)`; removed `if regime_filtered:` fallback; enforced `_is_node_valid_on()` on `candidate_nodes`; added `_BM25_CACHE_LOCK` and full node metadata snapshot keys |
| `CX-09` | [clause_cache.py](../src/lexgraph_lah/compliance/clause_cache.py) | `[ACT_709]` rewritten identically to `[ACT_854]`; `A->A` hashed same as `A->B`; `["labour"]` != expanded 3-regime list; `ttl_seconds < 0` silently accepted | Scoped alpha-renaming to known PII token labels (`[EMAIL_#1]` coreference preserved); used `normalize_regimes`; included citations/translations/scopes/full constraint metadata in `compute_statutory_graph_digest`; rejected `ttl_seconds < 0` (`0` stays non-expiring) |
| `CX-10` | [signoff_gate.py](../src/lexgraph_lah/deal_room/signoff_gate.py), [concession_margins.py](../src/lexgraph_lah/deal_room/concession_margins.py), [precedence_dag.py](../src/lexgraph_lah/deal_room/precedence_dag.py), [conflict_solver.py](../src/lexgraph_lah/deal_room/conflict_solver.py) | Voluntary delta `"RM 53"` triggered hard block & Act 53 counsel; `bool` accepted as `float`; `1.004h` rounded away breach; `build_precedence_dag([])` raised `IndexError`; SAT `compute_minimal_unsat_core` returned all inputs; float drift on `3333.3*3 + 0.1 == 10000` | Enforced `mandatory` guard & statutory regex boundaries in `SignOffMatrixResolver`; rejected `bool` & compared unrounded `raw_hr < 0`; guarded empty `analyzed_docs`; returned `[]` for SAT cores; switched split-invoice checks to exact `Decimal` |
| `CX-11` | [formula_eval.py](../src/lexgraph_lah/spreadsheet/formula_eval.py), [formula_parser.py](../src/lexgraph_lah/spreadsheet/formula_parser.py), [formula_funcs.py](../src/lexgraph_lah/spreadsheet/formula_funcs.py), [xlsx_coords.py](../src/lexgraph_lah/spreadsheet/xlsx_coords.py) | `=SUM(A1:A2)` cycle became `#REF!`; `=B1+5` lost `#DIV/0!`; `2*3^2 == 36`; `0^0 == 1`; trailing space failed; `=IF(TRUE,7,1/0)` divided by zero; lowercase `=e1+1` ignored; `VLOOKUP(...,0)` returned `#REF!`; `match_criteria` `>apple` / `*0*` / `a*b` wrong; empty col letters returned `0` | Added `_CycleErr`, full `EXCEL_ERRORS` propagation, `parse_pow()` precedence + `0^0 -> #NUM!`, `.strip()`, lazy `IF` in `eval_func_call`, case-insensitive refs + escaped `''`, `VLOOKUP col<1 -> #VALUE!`, `ROUND` bounds, wildcard/string `match_criteria`, and column/range validation |
| `CX-12` | [protocol.py](../src/lexgraph_lah/lsp/protocol.py) | Lone `\r` / `\f` desynchronized `position_to_char_offset` vs `char_span_to_lsp_range`; `"\ud800"` crashed UTF-16 encoding; short chunked `read()` truncated body | Unified strict `\r\n\|\r\|\n` splitting via `_line_spans()`; surrogate-safe `_utf16_len()`; short-read loop with 16 MB `Content-Length` cap |
| `CX-13` | [deontic_solver.py](../src/lexgraph_lah/graph/deontic_solver.py), [temporal_store.py](../src/lexgraph_lah/graph/temporal_store.py), [domain.py](../src/lexgraph_lah/schemas/domain.py) | Multi-recipient constraints (`NACSA:INIT` 6h vs `BNM:INITIAL` 1h) deduplicated away; shallow `model_copy()` poisoned cache; `PERMISSION` rank collided with `OBLIGATION`; `date.max` overflow; same-day `repeal_node` broke `valid_to > valid_from` | Keyed dedup on `(recipient, notice_stage)`; deep-copied cached envelopes (`model_copy(deep=True)`); ordered modalities (`0 < 1 < 2 < 3`); included `modality`/`unit` in `envelope_hash`; clamped `valid_to` to `max(eff_date, valid_from + 1d)` while preserving `REPEALS` edge date; guarded `date.max` |
| `CX-14` | [rule78.py](../src/lexgraph_lah/exposure/rule78.py), [solver.py](../src/lexgraph_lah/exposure/solver.py), [cap_parser.py](../src/lexgraph_lah/exposure/cap_parser.py), [fx.py](../src/lexgraph_lah/exposure/fx.py), [penalty_lattice.py](../src/lexgraph_lah/exposure/penalty_lattice.py) | Fixed `hi=0.20` capped `solve_monthly_irr`; CrossHair `Decimal('-1E+999999')` `Emax` overflow; `RM 0` supercap skipped by truthy `or`; negative `monthly_fee_myr`; unknown FX key flipped `source="override"`; `ACT_709` pre-`2013-11-15` non-zero fine | Dynamic upper bracket + finite/ratio-based overflow-safe bisection in `rule78.py`; `is not None` for `carveout_supercap_myr`/`resolved_myr`; clamped negative fee; `applied` & `is_finite()` FX override guard; `ACT_709` commencement check `2013-11-15` |
| `CX-15` | [core/rules.py](../src/lexgraph_lah/core/rules.py) | The editor's rule for consolidated e-invoices missed 6-digit comma amounts `RM 150,000.00` | All checks read amounts with `extract_rm_amounts`; the editor uses the shared rule `ACT53-CONSOLIDATED` |
| `CX-16` | [conflict_solver.py](../src/lexgraph_lah/deal_room/conflict_solver.py) | `"RM 1,864,000"` matched `"864" in up_blob` triggering bogus Act 864 gap | Replaced substring check with statutory regex `\b(?:act\|akta)[\s_-]*864\b` |
| `CX-17` | [reranker.py](../src/lexgraph_lah/graph/reranker.py) | Float dot product in `_char_trigram_cosine("11121", "11121")` slightly exceeded `1.0` + unlocked caches | Clamped `_cosine_trigram_profiles` to `[0.0, 1.0]` and protected caches with `_RERANK_CACHE_LOCK` |

---

## 4. CrossHair Command Output (Post-Fix)

Command executed:
```powershell
uv run crosshair check --per_condition_timeout=5 --report_all `
  src/lexgraph_lah/spreadsheet/xlsx_coords.py `
  src/lexgraph_lah/exposure/rule78.py `
  src/lexgraph_lah/runtime/calendar_my.py `
  src/lexgraph_lah/lsp/protocol.py
```

Observed result (`exit code 0`, 0 counterexamples):
- `src/lexgraph_lah/spreadsheet/xlsx_coords.py:26`: `info: Confirmed over all paths.` (`col_letters_to_index(index_to_col_letters(idx)) == idx`)
- `src/lexgraph_lah/exposure/rule78.py:16`: `info: Not confirmed.` (previous `Overflow: above Emax when calling solve_monthly_irr(Decimal('1'), Decimal('-1E+999999'), 10)` fixed and re-verified with zero counterexamples)
- `src/lexgraph_lah/runtime/calendar_my.py:47`: `info: Not confirmed.` (`0` counterexamples)
- `src/lexgraph_lah/lsp/protocol.py:30,39`: `info: Not confirmed.` (`0` counterexamples)

---

## 5. `v2.1.0` Formal Proofs & Counterexample Regressions (`CX-18`..`CX-23`)

| Suite / ID | Module / File | Verified Formal Property / Fix | Status |
| :--- | :--- | :--- | :--- |
| Z3 Pareto Frontier & Unsat-Core | [test_formal_pareto_frontier.py](../tests/formal/test_formal_pareto_frontier.py) | Active statutory bounds obeyed (`UNSAT` on violation), `FAST_CLOSE_MINIMUM_FLOOR` L1 optimality (`UNSAT` on strictly lower compliant point), minimal `unsat_core()` blocking statutes, `z3.Real` totally-unimodular exact integer vertices | `PROVED (UNSAT)` |
| Z3 MyInvois 10k Cutover & 3-Way Conservation | [test_formal_myinvois_reconciler.py](../tests/formal/test_formal_myinvois_reconciler.py) | Post-`2026-01-01` consolidated (`004`) `> RM10,000.00` prohibition (`UNSAT`), exact `Decimal` tax/subtotal/payable & 3-way drift conservation, XXE/DTD rejection, phased `2024-08-01`–`2026-08-30` cutovers | `PROVED (UNSAT)` |
| RFC 6962 Merkle Proofs & `SignedTreeHead` | [test_formal_merkle_rfc6962.py](../tests/formal/test_formal_merkle_rfc6962.py) | `0x00`/`0x01` domain separation, Hypothesis inclusion & append-only consistency proofs (`n=1..64`), single-bit tamper rejection, malformed proof rejection, `.lexpack.zip` roundtrip | `VERIFIED (0 FAIL)` |
| `CX-18` | [automaton.py](../src/lexgraph_lah/runtime/automaton.py) | Late `EVIDENCE_ATTESTED` after `effective_due_at` previously returned clean `SATISFIED` | Transitions to `BREACHED_LATE_ATTESTED` with `late_by_seconds > 0`; preserved across `GAZETTE_APPLIED` |
| `CX-19` | [automaton.py](../src/lexgraph_lah/runtime/automaton.py) | Duplicate `event_id` replay & backward `CLOCK_TICK` accepted; wall-clock `datetime.now(UTC)` broke replay purity | `DuplicateObligationEventError` (`409`), `NonMonotonicClockError` (`422`), deterministic `updated_at = occurred_myt.astimezone(UTC)` |
| `CX-20` | [solver.py](../src/lexgraph_lah/exposure/solver.py) | Collision-prone colon `graph_state_hash` & unscrubbed/unnormalized `raw_text` | Length-prefixed canonical hash + `normalize_and_scan_unicode` + `ReversiblePIIVault` scrubbing |
| `CX-21` | [stamp_duty.py](../src/lexgraph_lah/exposure/stamp_duty.py), [witnesses.py](../src/lexgraph_lah/exposure/witnesses.py) | Hardcoded `ALL_MALAYSIA` & silent `0.00` gap on uncapped liability | Explicit `territorial_scope` (Labuan Act 704 / East MY metadata) + `is_uncapped_liability` & `UNCAPPED_CONTRACTUAL_EXPOSURE` witness |
| `CX-22` | [lsp/server.py](../src/lexgraph_lah/lsp/server.py), [diagnostics.py](../src/lexgraph_lah/lsp/diagnostics.py) | Post-`shutdown` requests mutated state; raw PII leaked in diagnostics/hovers | Strict LSP 3.17 `-32600` shutdown rejection, `initializationOptions`, `didChangeConfiguration`, `$/cancelRequest`, `scrub_malaysian_pii` |
| `CX-23` | [pyproject.toml](../pyproject.toml), [Dockerfile](../Dockerfile), [verify_prod_config.py](../scripts/verify_prod_config.py) | Transitive-only `cryptography` & missing optional DB driver extras | Explicit `cryptography>=44.0.0`, `[project.optional-dependencies]` (`postgres`/`neo4j`/`redis`/`enterprise`), `ARG INSTALL_EXTRAS=""` automated check |

# `lexgraph-lah` Overnight Hardening Log (`v1.0.0` -> `v1.1`)

- **Branch:** `feat/v1.1-chesterton-hardening`
- **Base Commit:** `36fe9fd` (`v1.0.0`, `main`)
- **Audit / Hardening Reference Date:** `2026-12-01` (`Asia/Kuala_Lumpur`)

---

## Baseline Checkpoint (`v1.0.0`, `36fe9fd`)

| Outside Judge Command | Result | Key Metrics |
| :--- | :--- | :--- |
| `uv run ruff check src tests evals scripts` | PASS | `0` lint errors |
| `uv run ruff format --check src tests evals scripts` | PASS | `139` files formatted |
| `uv run mypy src tests evals` | PASS | `0` issues across `136` source files |
| `HYPOTHESIS_PROFILE=marathon uv run pytest -q` | PASS | `158 passed, 2 skipped` (`636.58s`) |
| `uv run python -m evals.run_benchmark --suite all --mode mock --trials 5 --ablation` | PASS | `100` scenarios x `5` trials (`500` runs): `100.00%` determinism, `100.00%` verdict accuracy, `100.00%` verbatim grounding, `0.00%` temporal contamination, Oblique Recall@5 `1.0000`, MRR `0.9615`, Macro F1 `1.0000`, p50/p95 `35.98 ms / 1200.54 ms`, Mean `171.8` tokens (`$0.000043` mock / `$0.00` symbolic) |
| `uv run python scripts/verify_prod_config.py` | PASS | Dockerfile, Compose prod, `.env.prod.example` verified |
| **Statutory Graph Inventory** | Baseline | `224` nodes, `905` edges, `24` regimes |

---

## Milestone Log

### Phase 0 — Chesterton Audit & Fault-Surface Map
- Branched `feat/v1.1-chesterton-hardening` from `36fe9fd`.
- Documented load-bearing `v1.0.0` invariants, 9 concrete verified fault surfaces (`BUG-01`..`BUG-09`), and explicitly rejected bloat candidates in [CHESTERTON_AUDIT.md](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/docs/CHESTERTON_AUDIT.md).
- Confirmed clean `v1.0.0` Outside Judge baseline across all 5 suites above.

### Phase 1 — Closed-Loop `.docx` Round-Trip Self-Verification *(PASS & Committed)*
- Built [ooxml_verifier.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/drafting/ooxml_verifier.py) (`accept_ooxml_revisions`, `verify_rpr_preservation`, `extract_docx_cross_ref_issues`, `verify_counter_docx_roundtrip`, `verify_omnibus_addendum_roundtrip`) and shared [text_canonicalizer.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/ingestion/text_canonicalizer.py).
- Fixed `BUG-01` (`<w:delText>` deletion pollution, ignored `<w:sdt>` controls, `<w:tab/>`/`<w:br/>`/`<w:noBreakHyphen/>` token fusing, nested `<w:tbl>` cell extraction, `"notice"` metric context), `BUG-02` (`<w:rPr>` stripping, missing `<w:tbl>`/`<w:sdt>` in-place matching, bilingual deadline self-contradiction), `BUG-03` (ECMA-376 nested `(in_ins, in_del)` track-changes, `<w:tbl>` row context propagation, alphanumeric clause hints `SEC-12B`), and `BUG-07` partial (negated consolidated e-invoice false positives, local BYOK/audit scoping, Omnibus supersession across `PrecedenceDAG` & `conflict_solver.py`).
- Wired `post_remediation_verified` + `roundtrip_diagnostics` into both `compile_counter_redline_docx` (plus `X-Post-Remediation-Verified` HTTP header) and `compile_omnibus_addendum` (plus `X-Lexgraph-Post-Remediation-Verified` HTTP header).
- Verified gates: `ruff check` & `ruff format --check` (`0` errors, 142 files), `mypy src tests evals` (`0` issues, 139 files), `tests/property/test_ooxml_roundtrip_properties.py` (`HYPOTHESIS_PROFILE=marathon`: 500x EN/BM/`<w:rPr>`/`<w:tbl>`/Omnibus/escalate-honesty PASS), full `pytest -q` (`162 passed, 2 skipped`), `evals.run_benchmark --suite all --mode mock --trials 5 --ablation` (`100.00%` acc/det, `0.00%` temporal contam, p50 `31.48 ms`), `verify_prod_config.py` (`PASS`).

### Phase 2 — Brutal OOXML & Legal Red-Team Fuzzing Harness *(PASS & Committed)*
- Hardened [doc_firewall.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/security/doc_firewall.py): expanded `_ZERO_WIDTH_RE` (`\u00AD\u034F\u2060-\u2064`) and fixed split-run steganography space loss inside `_strip_hidden_runs_from_elem` (`inside_paragraph=True`) + atomic paragraph-level split-run IPI removal (`_iter_paragraph_text_elems`, `_scrub_split_run_ipi_in_paragraph`).
- Hardened SLA extraction & OOXML Schedule parsing across [text_canonicalizer.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/ingestion/text_canonicalizer.py) (`SLA_WORD_NUMBERS`, `parse_word_or_numeric_token`), [contract_ast.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/ingestion/contract_ast.py) (EN/BM word-numbers, hyphenated deadlines, double-negative deferral floor traps `_DEFER_FLOOR_RE`, aspirational decoys, statutory-reference isolation for `72h`/UIN/non-breach log retention periods, plain-text `Schedule`/`Jadual` boundary splitting without duplicating `<w:tbl>` `SCHED-*` nodes, Schedule SLA & foreign-venue `ShadowOverrideTrap` + hostile `INCORPORATES_SCHEDULE` edges), [sla_cascade.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/compliance/sla_cascade.py) (`max` over incident-notice clauses, guarded `_MINUTES_RE`), [fiscal_aige_scanner.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/compliance/fiscal_aige_scanner.py), [docx_redline_critic.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/negotiation/docx_redline_critic.py), and [graph.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/agents/graph.py).
- Hardened cross-doc `Act 53` MyInvois split-invoice evasion across `MSA + SOW_PRICING + AMENDMENT_SIDE_LETTER + SLA_SCHEDULE` in [conflict_solver.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/deal_room/conflict_solver.py) (`_extract_commercial_tranche_amounts` excluding liability caps/fines/thresholds & avoiding DOCX/table double-counting) and `Act 388 s. 63` `EXEMPTION` modality / `juta`/`million` RM parity in [bilingual_critic.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/graph/bilingual_critic.py).
- Created [test_ooxml_and_legal_redteam.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/tests/test_ooxml_and_legal_redteam.py) (`8 passed in 25.59s` under `HYPOTHESIS_PROFILE=marathon`).
- Verified Phase 2 Gates: `ruff check` & `ruff format --check` (`0` errors, `143` files formatted), `mypy src tests evals` (`0` issues across `140` source files), `scripts/verify_prod_config.py` (`PASS`), `evals.run_benchmark --suite all --mode mock --trials 5 --ablation` (`100.00%` determinism & verdict accuracy, `100.00%` verbatim grounding, `0.00%` temporal contamination, Recall@5 `1.0000`, MRR `0.9615`, p50/p95 `31.83 ms / 992.70 ms`), and full `HYPOTHESIS_PROFILE=marathon uv run pytest -q` (`170 passed, 2 skipped in 986.06s`).

### Phase 3 — `2026-12-01` Bi-Temporal Cutovers & Stateless Horizon Sweep *(PASS & Committed)*
- Audited and tightened `StatutoryNode.is_active_on` in [domain.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/schemas/domain.py) (enforcing `eff_from <= as_of_date`, inclusive `effective_to`, exclusive `valid_to`) and added `HorizonBreakpoint`, `HorizonSweepResult`, `ComplianceCheckRequest.contract_end_date`, and optional `ContractAuditResponse.horizon_sweep`.
- Closed `ACT-712-SEC-4-1-V1`/`-BM` (`effective_to=2026-11-30`, `valid_to=2026-12-01`, `status=AMENDED`) and seeded `2026-12-01` **Competition (Amendment) Act 2026 [Act A1800]** & **Competition Commission (Amendment) Act 2026 [Act A1801]** nodes (`ACT-712-SEC-4-1-V2`, `ACT-712-SEC-11A-V1`, `ACT-712-SEC-64A-V1`, `ACT-713-SEC-16-V2` EN+BM + `AMENDED_BY` edge, `gazette_date=2026-10-23`, `valid_from=2026-12-01`) in [commercial_statutes.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/graph/commercial_statutes.py), with alias resolution (`713`/`act a1800`/`act a1801`) in [deontic_solver.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/graph/deontic_solver.py), metric detection (`competition_mycc_gag_or_whistleblower_ban`) in [contract_ast.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/ingestion/contract_ast.py), and strict `>= 2026-12-01` enforcement in [fiscal_aige_scanner.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/compliance/fiscal_aige_scanner.py).
- Built lean stateless [horizon_sweep.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/graph/horizon_sweep.py) (`232` formatted lines < `250` LOC ceiling; `collect_statutory_cutover_dates` + `sweep_contract_horizon`, `$0.00 USD / 0 tokens`), wired into [routes.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/api/routes.py) (with `contract_end_date` cache namespace isolation), [commands.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/cli/commands.py) (`horizon` subcommand), [audit_cli.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/cli/audit_cli.py) (`--horizon-until`), and [main.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/main.py).
- Eliminated $O(V \times E)$ edge-scan bottleneck in [temporal_store.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/src/lexgraph_lah/graph/temporal_store.py) (`_ensure_edge_indexes`, `_repeal_dates_by_node`, `_edges_by_source`, lazy self-sync for `object.__new__` clones), cutting `sweep_contract_horizon` latency from `188.97 ms` to `10.73 ms` (`p50 < 15 ms`), full benchmark p50 latency from `31.83 ms` to `3.26 ms`, and full `HYPOTHESIS_PROFILE=marathon` pytest runtime from `986.06s` to `356.05s`.
- Created [test_bitemporal_cutovers_and_horizon_sweep.py](file:///C:/Users/User/Desktop/LahHackathon/lexgraph-lah/tests/test_bitemporal_cutovers_and_horizon_sweep.py).
- **Updated Statutory Graph Inventory:** `232` nodes, `943` edges, `24` regimes.
- **Verified Phase 3 Gates:** `ruff check` & `ruff format --check` (`0` errors, `145` files formatted), `mypy src tests evals` (`0` issues across `142` source files), `scripts/verify_prod_config.py` (`PASS`), `evals.run_benchmark --suite all --mode mock --trials 5 --ablation` (`100.00%` determinism & verdict accuracy, `100.00%` verbatim grounding, `0.00%` temporal contamination, Recall@5 `1.0000`, MRR `0.9615`, p50/p95 `3.26 ms / 980.28 ms`), and full `HYPOTHESIS_PROFILE=marathon uv run pytest -q` (`176 passed, 2 skipped in 356.05s`).

### Phase 4 — Holdout Torture Suite, Security Verification & Final Outside Judges *(Pending)*
- Pending execution.

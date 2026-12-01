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

### Phase 1 — Closed-Loop `.docx` Round-Trip Self-Verification *(Next)*
- Pending execution.

### Phase 2 — Brutal OOXML & Legal Red-Team Fuzzing Harness *(Pending)*
- Pending execution.

### Phase 3 — `2026-12-01` Bi-Temporal Cutovers & Stateless Horizon Sweep *(Pending)*
- Pending execution.

### Phase 4 — Holdout Torture Suite, Security Verification & Final Outside Judges *(Pending)*
- Pending execution.

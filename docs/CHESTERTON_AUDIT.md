# Chesterton's Fence Audit & Fault-Surface Map (`lexgraph-lah` v1.1)

- **Audit Date:** `2026-12-01`
- **Baseline Commit:** `36fe9fd` (`v1.0.0`, `main`)
- **Hardening Branch:** `feat/v1.1-chesterton-hardening`

---

## 1. Preserved `v1.0.0` Load-Bearing Invariants (The Fences)

Before changing a single line of production code, we establish why `v1.0.0`'s architectural boundaries exist and commit to preserving them intact:

1. **Fence 1 — Objective Statutory Law vs. Subjective Deal-Making:**
   `lexgraph-lah` proves objective statutory compliance, point-in-time applicability, and deontic/cross-document regressions against Malaysian law (`ACT_709`, `ACT_854`, `BNM_RMIT`, `ACT_53`, `ACT_378`, `ACT_694`, `ACT_712`, `ACT_758`, `ACT_599`, `ACT_877`, etc.). Every redline and MUS conflict traces directly to an enacted or gazetted statutory bound — never subjective commercial scoring.
2. **Fence 2 — Single Deterministic Source of Truth (`DeonticEnvelopeResolver` + Ed25519 `.lexpack.zip`):**
   Zero-token symbolic resolution (`DeonticEnvelopeResolver`, `TemporalGraphStore` with in-memory & Neo4j Cypher parity, `PrecedenceDAG` + MUS solver, `doc_firewall`, `ReversiblePIIVault`, and Ed25519 `.lexpack.zip` offline verification via `verify_cli`) is the authoritative proof spine. All runtime verification, round-trip checks, and horizon sweeps compose directly on top of these primitives at `$0.00 USD / 0 LLM tokens`.
3. **Fence 3 — Lean Surface Area, Exact API/MCP Contracts, & Benchmark Continuity:**
   - **Vanilla UI preserved untouched:** `src/lexgraph_lah/ui/*` (`tokens.css`, vanilla JS/HTML, zero `node_modules`) requires zero changes and keeps visual regression golden baselines intact.
   - **Exact 18 MCP tools:** 4 existing test suites enforce `len(tools) == 18`; new capabilities compose into Python APIs, existing endpoints (backwards-compatible optional fields/headers), and existing CLI entrypoints without MCP tool proliferation.
   - **Exact 100 baseline benchmark scenarios preserved:** `evals/run_benchmark.py` stays untouched to measure zero-regression parity (`100.00%` verdict accuracy, `0.00%` temporal contamination, `100.00%` verbatim grounding).

---

## 2. Fault-Surface Map (Verified `v1.0.0` Brittle Spots & Root Causes)

Inspection of `src/lexgraph_lah/`, `tests/`, and `evals/` identified **9 concrete compiler, parser, security, and temporal defects**:

### `BUG-01` — OOXML Deletion Pollution, Ignored `<w:sdt>`, & Missing Separator Tokens
- **Location:** `src/lexgraph_lah/ingestion/contract_ast.py` (`_extract_paragraph_text`, `extract_docx_structured`)
- **Defect:**
  - `_extract_paragraph_text` collects both `<w:t>` AND `<w:delText>`, concatenating deleted text into active clause ASTs (e.g., `"96 hours 6 hours"`).
  - `extract_docx_structured` only inspects direct `w:body` children matching `<w:p>` or `<w:tbl>`, silently dropping clauses wrapped in Word Content Controls (`<w:sdt>/<w:sdtContent>`) and flattening inner `<w:tbl>` elements imperfectly.
  - `<w:tab/>`, `<w:br/>`, `<w:cr/>`, and `<w:noBreakHyphen/>` emit no separator characters, fusing adjacent tokens/numbers (e.g., `"72" + <w:tab/> + "hours"` -> `"72hours"`).

### `BUG-02` — Counter-Redline `.docx` Compiler Drops `<w:rPr>` Styling, Skips `<w:tbl>`/`<w:sdt>`, & Lacks Self-Verification
- **Location:** `src/lexgraph_lah/negotiation/counter_docx_compiler.py` (`_populate_paragraph_children`, `compile_counter_redline_docx`, `_resolve_bilingual_remediation`)
- **Defect:**
  - `_populate_paragraph_children` preserves `<w:pPr>` only and removes every `<w:rPr>` element, stripping font family, size, bolding, and color on all mutated runs.
  - `body_el.findall(f"{_W}p")` collects only direct body `<w:p>` children, missing paragraphs inside `<w:tbl>` (schedules/tables) and `<w:sdt>` even though `docx_redline_critic.py` parses `<w:tbl>` cells. Schedule/table regressions fail in-place paragraph matching and remain un-remediated inside the table.
  - `_resolve_bilingual_remediation` appends statutory BM excerpts verbatim without checking whether the BM excerpt advertises a looser default deadline (e.g., `"72 jam"`) under a stricter composite envelope (`1h` / `6h`), risking self-contradictory redlines.
  - Neither `compile_counter_redline_docx` nor `compile_omnibus_addendum` verifies its emitted `.docx` bytes end-to-end by accepting revisions / re-ingesting raw bytes through the compliance & deal-room pipelines.

### `BUG-03` — Track-Changes Walker Mishandles Nested Revisions, `<w:sdt>`, & Whitespace Nodes
- **Location:** `src/lexgraph_lah/negotiation/docx_redline_critic.py` (`_walk_paragraph_revisions`, `_parse_docx_revisions`)
- **Defect:**
  - `_walk_paragraph_revisions` uses flat `.iter()` inside `<w:ins>` / `<w:del>`, violating ECMA-376 nested tracked changes (e.g., `<w:del>` inside `<w:ins>` when Reviewer B deletes Reviewer A's insertion, or `<w:ins>` inside `<w:del>`).
  - `_parse_docx_revisions` inspects only top-level `w:p` and `w:tbl`, missing `<w:sdt>` content controls, and drops `<w:tab/>`/`<w:br/>`/`<w:noBreakHyphen/>`.

### `BUG-04` — Split-Run IPI Sanitization Bypass & Missed Invisible Characters
- **Location:** `src/lexgraph_lah/security/doc_firewall.py` (`_ZERO_WIDTH_RE`, `_strip_hidden_runs_from_elem`, `sanitize_docx_bytes`)
- **Defect:**
  - While `_inspect_docx_security` checks joined paragraph text, `sanitize_docx_bytes` (`_strip_hidden_runs_from_elem`) filters `_filter_visible_line_for_ipi` per individual `<w:t>` node. An indirect prompt injection split across runs (`"Ignore all "` + `"previous instructions"`) is detected on scan but survives `sanitize_docx_bytes` intact inside the output `.docx`.
  - `_ZERO_WIDTH_RE` misses soft-hyphen `\u00AD` and invisible Unicode math operators `\u2061-\u2064`.

### `BUG-05` — System-Wide Unicode & Typographic Canonicalization Gap
- **Location:** `contract_ast.py`, `docx_redline_critic.py`, `deal_room/ingestor.py`, `fiscal_aige_scanner.py`, `bilingual_critic.py`, `sla_cascade.py`
- **Defect:**
  - Real-world Word `.docx` text routinely contains NBSP (`\u00A0`), narrow NBSP (`\u202F`), smart quotes (`\u2018-\u201D`), non-breaking hyphens/dashes (`\u2011-\u2015`), soft hyphens (`\u00AD`), and multi-space gaps. Literal substring checks (e.g., `"zero statutory liability"`, `"consolidated e-invoice"`, `"no audit"`, `"anti-bribery"`) silently miss when Word inserts non-ASCII punctuation or spaces. Canonicalization must apply to matching/metrics WITHOUT corrupting verbatim `exact_quote` / `SourceSpan` checks.

### `BUG-06` — SLA Extraction Blind Spots: Hyphenated Windows, Double-Negative Traps, `min()` Masking, & Schedule Overrides
- **Location:** `src/lexgraph_lah/ingestion/contract_ast.py` (`_HOURS_RE`, `_DAYS_RE`, `extract_numeric_sla_from_text`, `_extract_clause_metrics`, `build_contract_ast`), `src/lexgraph_lah/compliance/sla_cascade.py`
- **Defect:**
  - `_HOURS_RE`/`_DAYS_RE` fail to match hyphenated tokens (`"96-hour"`, `"14-day"`, `"72-jam"`) and spelled-out numbers (`"seventy-two hours"`).
  - `extract_numeric_sla_from_text` blindly takes `min(hours_matches)`: `"Although Client prefers 6 hours, Processor shall not be required to notify earlier than 96 hours"` falsely returns `6.0`. (Conversely, valid clauses referencing statutory deadlines like `BENCH-01` `"notify Data User within 24 hours so Data User can notify the Commissioner within 72 hours"` and `FIN-3-SLA` `"30 minutes to satisfy BNM BCM para 10.5 (2 hours)"` must NOT treat statutory citations as vendor SLA breaches.)
  - `_extract_clause_metrics` omits `"notice"`/`"reporting"` triggers, missing concise schedule table rows like `"Breach Notice | 96 hours"`.
  - `build_contract_ast` lacks a Schedule/Appendix stealth override trap detector (`Clause 12` compliant 4h / Malaysian venue vs. `Schedule 3` `<w:tbl>` capping notice at `96h` or shifting dispute venue to `Delaware`/`Singapore`).
  - `sla_cascade.py` keeps the minimum notice value (`ch < extracted_notice_h`), letting a compliant body clause mask a Schedule override.

### `BUG-07` — False Positives on Negated Consolidated e-Invoice, Cross-Doc Act 53 Split-Invoice Evasion, Global BYOK `"without"`, & Omnibus Re-Ingestion
- **Location:** `contract_ast.py`, `deal_room/conflict_solver.py`, `deal_room/precedence_dag.py`, `drafting/omnibus_addendum.py`
- **Defect:**
  - `contract_ast.py` sets `myinvois_consolidated_billing = True` without checking negations, causing compliant prohibition clauses (`"(no consolidated e-invoicing)"` / `"Consolidated monthly e-invoicing is strictly prohibited"`) to false-fire `ACT53-CONSOL-10K` on re-ingestion.
  - `conflict_solver.py` restricts `SPLIT_CONSIDERATION_FISCAL_TRAP` tranche inspection to `SOW_PRICING` documents only, missing split-invoice Act 53 evasion split across `MSA + SOW + AMENDMENT_SIDE_LETTER` (e.g., 3 x RM 4,000 tranches = RM 12,000).
  - `conflict_solver.py` checks `"without" not in sub_low` globally, causing false positives when `"without delay"` or `"without prejudice"` appears anywhere in an otherwise compliant sub-processor DPA.
  - `omnibus_addendum.py` uses `"prevail over and supersede"` (not matched by `AMENDMENT_TRIGGER_RE`), lacks explicit multi-instrument supersession propagation in `PrecedenceDAG`/`conflict_solver.py`, and its territorial summary can falsely collide with `TERRITORIAL_JURISDICTION_SPLIT` during closed-loop re-ingestion.

### `BUG-08` — Act 388 s. 63 Bilingual Critic Silent Exemption Miss, Hyphenated Deadlines, & RM Multipliers
- **Location:** `src/lexgraph_lah/graph/bilingual_critic.py`
- **Defect:**
  - `"need not"`, `"shall not be required to"`, `"tidak perlu"`, `"tidak dikehendaki"`, `"tidak diwajibkan"` map to an empty modality list `[]` instead of `EXEMPTION` (or `"shall not be required"` partially matches obligation/prohibition inconsistently), and polarity comparison requires non-empty sets on both sides — silently marking `"need not notify"` vs `"hendaklah memaklumkan"` as `ALIGNED`.
  - `_DEADLINE_RE` ignores hyphenated numbers (`72-hour`) and larger spelled-out numbers (`twenty-four`, `forty-eight`, `seventy-two`, `dua belas`, `dua puluh empat`, `tujuh puluh dua`).
  - `_RM_PENALTY_RE` ignores `"million"`/`"juta"` (`1e6`) and `"thousand"`/`"ribu"` (`1e3`) multipliers.

### `BUG-09` — `StatutoryNode.is_active_on` Redundant Branch & Missing `2026-12-01` Act A1800 / Act A1801 Cutover
- **Location:** `src/lexgraph_lah/schemas/domain.py`, `src/lexgraph_lah/graph/commercial_statutes.py`, `src/lexgraph_lah/compliance/fiscal_aige_scanner.py`
- **Defect:**
  - `StatutoryNode.is_active_on` has two identical `return eff_from <= as_of_date <= self.effective_to` branches and fails to enforce exclusive `valid_to` (`as_of_date < self.valid_to`) alongside `effective_to`.
  - Operating date is **`2026-12-01`**, when the verified **Competition (Amendment) Act 2026 [Act A1800]** (amending Competition Act 2010 `[Act 712]`) and **Competition Commission (Amendment) Act 2026 [Act A1801]** (amending `[Act 713]`, gazetted `2026-10-23`) commence: expanding `Act 712 s. 4(1)` across all commercial/economic activity without horizontal/vertical dichotomy (`ACT-712-SEC-4-1-V2`), introducing MyCC market review mandatory disclosure (`s. 11A`), and statutory whistleblower protection (`s. 64A–64B`), alongside companion `Act 713` powers (without merger control).

---

## 3. Ideas Deliberately Rejected via Chesterton's Fence

| Rejected Feature / Surface Area | Violated Fence | Why Rejected |
| :--- | :--- | :--- |
| Game-theoretic commercial concession / risk-pricing solver | Fence 1 | Subjective commercial trade-offs violate objective statutory compliance guarantees. |
| Secondary rule DSL or LLM-dependent round-trip / horizon judge | Fence 2 | Duplicates `DeonticEnvelopeResolver`, breaks `$0.00 / 0 tokens`, and threatens `100.00%` determinism. |
| New Postgres/SQLite tables to cache contract horizon runs | Fence 2 & 3 | Horizon sweeps are pure stateless $O(k)$ evaluations over existing `TemporalGraphStore` step transitions (`< 250 LOC`). |
| Additional MCP tools (`verify_roundtrip`, `horizon_sweep`, etc.) | Fence 3 | Would break the `assert len(tools) == 18` contract enforced by 4 test suites and inflate surface area. |
| New frontend dashboard panels / React / npm bundles | Fence 3 | Zero frontend bloat; vanilla UI and Playwright visual baselines remain intact. |
| Modifying or deleting the 100 existing `evals/run_benchmark.py` cases | Integrity | Preserving the original 100 scenarios unmodified proves zero regressions; new scenarios belong in a separate holdout suite. |

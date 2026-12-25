# Architecture Decision Records (`lexgraph-lah`)

> **Corrected since these decisions were written (2026-12-25):**
> - Which language version counts follows from the National Language Acts 1963/67 [Act 32] s. 6, not from Act 388 s. 63.
> - Under Act 388 s. 54 a deadline moves past the weekly holiday and public holidays, but not past a Saturday.
> - The Cybercrimes Act 2026 is Act 889. Its settings and codes are `ACT_889_COMMENCEMENT_DATE` and `ACT_889`, not `CYBERCRIMES_BILL_2026`.
> - The numbers of nodes, edges and tools below are those of the time. The README has the current ones.

This document captures the core engineering architecture decisions governing `lexgraph-lah`.

---

## ADR-001: Neuro-Symbolic $O(V + E)$ Pre-Solvers Before Stochastic LLM Nodes

- **Status:** Accepted
- **Modules:** `src/lexgraph_lah/security/doc_firewall.py`, `src/lexgraph_lah/ingestion/contract_ast.py`, `src/lexgraph_lah/graph/deontic_solver.py`, `src/lexgraph_lah/agents/graph.py`
- **Context:** Contract compliance across overlapping Malaysian statutes requires deterministic enforcement of numeric bounds (e.g., `2h` BNM Business Continuity Management vs `6h` Act 854 vs `72h` PDPA Commissioner vs `7d` Data Subject), structural trap detection (`Notwithstanding` / `Walau apa pun` overrides, narrow definitions), and security sanitization. Relying on an LLM end-to-end inflates token burn, risks arithmetic/deadline hallucination, and exposes the model to hidden OOXML/PDF prompt injections.
- **Decision:** Run zero-token deterministic symbolic pipelines *before* and *after* any LLM invocation inside the LangGraph `StateGraph`:
  1. `doc_firewall.py` strips hidden OOXML runs, PDF invisible layers, bidi overrides, zero-width steganography, and homoglyphs.
  2. `contract_ast.py` constructs `ContractASTGraph` ($O(V + E)$ over clauses, schedules, definitions, and override traps).
  3. `deontic_solver.py` computes `CompositeDeonticEnvelope` across all active statutory constraints.
  4. `counterfactual_auditor_node` verifies verbatim quote substrings, temporal validity, citation existence, and shadow-override coverage (up to `MAX_RETRIES = 2`).
- **Consequences:** All quantitative deadlines, shadow overrides, track-changes diffs, and SLA cascades execute at `$0.00 USD` and deterministic `O(V + E)` latency, reserving LLM tokens strictly for natural-language clause synthesis when enabled.

---

## ADR-002: Bi-Temporal Knowledge Graph vs. Flat Vector RAG for Statutory Law

- **Status:** Accepted
- **Modules:** `src/lexgraph_lah/graph/temporal_store.py`, `src/lexgraph_lah/graph/diff_engine.py`, `src/lexgraph_lah/schemas/domain.py`
- **Context:** Malaysian statutory regimes phase in by specific Federal Gazette (`P.U. (A)` / `P.U. (B)`) dates (e.g., PDPA Act A1727 phased tranches on `2025-01-01`, `2025-04-01`, `2025-06-01`; Act 378 self-assessment and Act 53 MyInvois `>RM10,000` on `2026-01-01`). Flat vector stores mix pre-amendment and post-amendment clauses when querying historical contracts.
- **Decision:** Model statutes as versioned `StatutoryNode`s with `valid_from` / `valid_to`, `effective_from` / `effective_to`, `AMENDS` / `AMENDED_BY` / `REPEALS` / `REPEALED_BY` / `HAS_TRANSLATION` / `BM_EN_EQUIVALENT` edges backed by dual `InMemoryGraphBackend` and parameterized Cypher `Neo4jGraphBackend`.
- **Consequences:** Point-in-time queries strictly isolate active law on `as_of_date` (`0.00%` temporal contamination) and enable zero-token bi-temporal statutory diffs (`diff_statute_lineage`). Trade-off: statutory graph maintenance requires structured gazette ingestion (`gazette_ingestor.py`).

---

## ADR-003: Separating Deontic Modalities (`MANDATORY_STATUTE` vs. `VOLUNTARY_GUIDELINE` vs. `REGULATORY_CIRCULAR`)

- **Status:** Accepted
- **Modules:** `src/lexgraph_lah/schemas/domain.py`, `src/lexgraph_lah/graph/deontic_solver.py`, `src/lexgraph_lah/compliance/fiscal_aige_scanner.py`
- **Context:** Conflating advisory frameworks like MOSTI's National Guidelines on AI Governance & Ethics (`AIGE`, 2024) with statutory mandates like PDPA Act 709 or Cyber Security Act 854 causes false `CRITICAL` legal-violation verdicts, whereas ignoring AIGE hides enterprise AI governance risk. Similarly, conflating recipient duties (Commissioner `72h` vs Data Subject `7d` vs NACSA `6h`) erases legally distinct SLAs.
- **Decision:** Model `DeonticConstraint.modality` explicitly across `OBLIGATION`, `PROHIBITION`, `PERMISSION`, and `VOLUNTARY_GUIDELINE`, and separate `recipient_obligations` inside `CompositeDeonticEnvelope` alongside `voluntary_advisories`.
- **Consequences:** Voluntary AIGE gaps are surfaced as governance advisories rather than false statutory breaches, while multi-recipient notice deadlines remain non-lossy and auditable.

---

## ADR-004: Zero-Egress Reversible PII Vaulting with Per-Tenant AES-256-GCM AAD Binding

- **Status:** Accepted
- **Modules:** `src/lexgraph_lah/middleware/pii_scrubber.py`, `src/lexgraph_lah/hitl/review_store.py`
- **Context:** Contracts contain Malaysian MyKad/NRIC, Passport, Phone, Email, SSM, LHDN TIN, KWSP, PERKESO, and MY Bank/DuitNow identifiers. Sending raw PII to external LLM/embedding endpoints or leaking it across tenants in `.docx` rehydration or HITL exports violates Act 709 security principles.
- **Decision:** Scrub PII deterministically in `<50ms` prior to LLM, AST cache, or HITL persistence. Persist reversible mapping tokens in `EncryptedPIISessionStore` (`memory | sqlite | redis`) encrypted via **AES-256-GCM** with Authenticated Associated Data (AAD) cryptographically bound to `(tenant_id, audit_session_id)`.
- **Consequences:** No plaintext Malaysian PII leaves the trust boundary or appears in HITL JSONL eval exports, and cross-tenant ciphertext replay fails GCM tag verification deterministically.

---

## ADR-005: Hybrid `BM25F + Subword/Dense RRF` Retrieval and Calibrated `0.78` Abstention Gating

- **Status:** Accepted
- **Modules:** `src/lexgraph_lah/retrieval/hybrid_retriever.py`, `src/lexgraph_lah/graph/reranker.py`, `evals/calibration.py`
- **Context:** Pure lexical matching fails on euphemistic corporate phrasing (e.g., *"follow-the-sun global telemetry replication"* -> Act 709 s. 129), Bahasa Melayu morphological affixes (`pemindahan` / `memindahkan`), and OCR-degraded scans, while naive dense similarity risks accepting out-of-scope foreign law (e.g., Delaware or UK GDPR).
- **Decision:** Enforce bi-temporal (`as_of_date`) and 5-tier territorial (`Sabah`, `Sarawak`, `Labuan`, `Peninsular`, `Federal`) filtering **before** scoring, then fuse 6-field bilingual BM25F (`title`, `section`, `text_en`, `text_bm`, `obligations`, `synonyms`), `EmbeddingProvider` cosine similarity (`DeterministicSubwordEmbedder` zero-network default or `LiveHTTPEmbeddingAdapter`), and 1-hop graph neighbors via Reciprocal Rank Fusion (`RRF`, `k=60`), gated by a calibrated `0.78` abstention threshold.
- **Consequences:** `POST /api/v1/retrieval/explain` exposes full `bm25_score` / `vector_score` / `rrf_score` provenance, oblique/OCR Recall@3 reaches `>= 0.90`, and the `0.78` operating point achieves `0.00` False-Confidence Rate on foreign-law boundary cases.

---

## ADR-006: Scaling Bottlenecks & Evolution Path at `50,000+` Concurrent Contracts

- **Status:** Accepted (Roadmap & Production Pattern)
- **Modules:** `src/lexgraph_lah/graph/portfolio_scanner.py`, `src/lexgraph_lah/portfolio/worker.py`, `src/lexgraph_lah/compliance/clause_cache.py`
- **Context:** Single-process in-memory queues lose mid-batch progress on container OOM/restart and re-bill duplicate contract runs; SQLite WAL hits single-writer serialization under dozens of concurrent API replicas.
- **Decision:**
  1. **Idempotent Submission & Lease-Based Workers:** Use `Idempotency-Key` (tenant-scoped + SHA-256 payload fingerprint) on `POST /api/v1/portfolio/jobs`, atomic worker leases (`worker_id`, `lease_expires_at`, `heartbeat_at`), per-contract checkpoint tables (`portfolio_job_checkpoints`), stale-lease reaping, `DEAD_LETTER` transition + admin requeue, and horizontal `python -m lexgraph_lah.portfolio.worker` consumers.
  2. **Two-Tier `ClauseASTCache`:** Hash scrubbed AST + dependency edges + statutory graph digest in Redis (`CLAUSE_CACHE_BACKEND=redis`) so repeated boilerplate clauses across 50k contracts resolve in `$0.00 USD`.
  3. **Production Storage Tiering:** Partition portfolio jobs into PostgreSQL (`PORTFOLIO_JOB_STORE=postgres` with `FOR UPDATE SKIP LOCKED` at fleet scale), route read-heavy statutory traversals to Neo4j 5 read replicas (`GRAPH_BACKEND=neo4j`), and keep `EncryptedPIISessionStore` on Redis Cluster.

---

## ADR-007: Closed-Loop OOXML Counter-Redline Compilation, Statutory Floor Playbook Guardrails & Pending-Commencement Lifecycle

- **Status:** Accepted
- **Modules:** `src/lexgraph_lah/negotiation/counter_docx_compiler.py`, `src/lexgraph_lah/hitl/precedent_playbook.py`, `src/lexgraph_lah/graph/temporal_store.py`, `src/lexgraph_lah/graph/deontic_solver.py`
- **Context:** Auditing a counterparty's redlined `.docx` is only half of the commercial workflow: counsel still had to re-type counter-markup into Word by hand, and HITL counsel modifications lacked a safe feedback loop into future audits without risking either cross-tenant precedent leakage or weakening mandatory `IN_FORCE` Malaysian statutes. Simultaneously, 2026 enactments such as **Government Procurement Act 2026 [Act 882]** (gazetted May 2026 pending staggered Ministerial commencement) require proactive vendor alerts without triggering false active-statute breaches before commencement.
- **Decision:**
  1. **Zero-Token Counter-Redline OOXML Compiler (`POST /api/v1/negotiation/compile-counter-docx`, MCP `compile_counter_redline_docx`):** Mutate sanitized `.docx` paragraphs via stdlib `xml.etree.ElementTree` + `zipfile` (preserving `<w:pPr>`, zip-bomb checks, and firewall quarantine): accept `COMPLIANT_ACCEPT`/`NEUTRAL_EDIT` edits cleanly, reject regressions via counsel-authored `<w:del>`/`<w:ins>` inserting bilingual EN/BM statutory remediations or Tenant Playbook fallbacks, attach `word/comments.xml` range annotations citing exact Malaysian provisions + `as_of_date` + deontic bounds, strictly re-hydrate PII only within `(tenant_id, audit_session_id)` AES-256-GCM AAD scope, and sign via Ed25519 at `$0.00 USD` (`0` tokens).
  2. **3-Tier Tenant Playbook & Statutory Floor Guardrail (`PrecedentPlaybookStore`):** Store per-tenant Clause-AST fingerprinted `TIER_1_PREFERRED`, `TIER_2_FALLBACK`, and immutable `TIER_3_STATUTORY_FLOOR` rules (`memory | sqlite | postgres`). Reject promoting rules that contravene mandatory `IN_FORCE` `DeonticEnvelopeResolver` bounds with HTTP `422 STATUTORY_FLOOR_VIOLATION` unless an `admin` explicitly supplies `statutory_risk_waiver=true` + rationale (recorded as an immutable `STATUTORY_RISK_WAIVER` entry in Ed25519 `AttestationLedger`). Fold the tenant's `playbook_digest` into `ClauseASTCache` keys for strictly tenant-scoped cache invalidation.
  3. **`GAZETTED_PENDING_COMMENCEMENT` Temporal Separation (`PRE_COMMENCEMENT_ADVISORY`):** Keep gazetted-but-uncommenced laws (`Act 882` prior to commencement) out of `active_node_ids` (`0.00%` temporal contamination), surface distinct `PRE_COMMENCEMENT_ADVISORY` bounds inside `CompositeDeonticEnvelope`, and pair **Gig Workers Act 2025 [Act 872]** (`IN_FORCE` 2026) with cross-linked **Act 864 s. 17(1)** public-sector vendor oversight.
- **Consequences:** Closing the `.docx` negotiation loop requires zero LLM inference tokens, tenant playbook reuse never dilutes non-waivable statutory floors without cryptographic admin accountability, and pre-commencement regulatory visibility coexists cleanly with `0.00%` active-law temporal contamination.

---

## ADR-008: Hardened Internal-Only DB Topology, Zero-Bloat Office.js Word Add-in & Two-Layer CI Visual Gate

- **Status:** Accepted
- **Modules:** `Dockerfile`, `docker-compose.prod.yml`, `src/lexgraph_lah/db/bootstrap.py`, `src/lexgraph_lah/ui/word_addin/*`, `src/lexgraph_lah/ui/visual_gate.py`, `scripts/verify_prod_config.py`, `scripts/visual_regression.py`
- **Context:** Production enterprise deployment requires strict network isolation for PostgreSQL 16 and Neo4j 5, least-privilege read-only containers, and live DB CI verification without slowing local development. Simultaneously, corporate legal teams review contracts natively in Microsoft Word and need an install-free `Office.js` companion sharing institutional UI tokens without Webpack/`node_modules` supply-chain bloat or flaky pixel-diff CI gates.
- **Decision:**
  1. **Isolated Multi-Stage Production Compose + Static Gate (`scripts/verify_prod_config.py`):** Bind PostgreSQL 16 (`postgres:16-alpine`) and Neo4j 5 (`neo4j:5-community`) exclusively to `db_net` (`internal: true`, zero host `ports:`), run `lexgraph-api` as non-root `UID 10001` with `read_only: true`, `/tmp` tmpfs, `cap_drop: ["ALL"]`, `no-new-privileges:true`, `:?required` fail-fast secrets (`POSTGRES_PASSWORD`, `NEO4J_AUTH`, `LEXGRAPH_API_KEYS`, `JWT_SECRET`, `LEXGRAPH_ATTESTATION_SEED`), idempotent startup bootstrap (`db/bootstrap.py`), and a live GitHub Actions `integration-backends` job testing Postgres & Neo4j parity.
  2. **Zero-Bloat Word Add-in (`Office.js` + `MockOfficeHost`):** Serve `/word-addin/manifest.xml` (`TaskPaneApp` + `VersionOverridesV1_0`), `/word-addin/taskpane` (`350px`), `/word-addin/simulator`, and `/word-addin/assets/icon-*.png` natively from FastAPI sharing `tokens.css` with Office Web `frame-ancestors` CSP + CORS headers (`WordAddinHeadersMiddleware`). `word_bridge.js` targets `Word.run` (`WordApi 1.4+` `trackAll` + `insertComment`) and auto-binds to `MockOfficeHost` in the browser simulator.
  3. **Two-Layer CI Visual Regression (`scripts/visual_regression.py`):** Lock animations/timestamps/Cytoscape coordinates under `?visual_test=1`, enforce **Layer A** anti-vibe geometry invariants (zero console/page errors, zero horizontal overflow, zero purple RGB/gradients, `{0, 2, 4, 6}px` radii, zero UI emojis, non-overlapping bounding boxes) across Desktop, Mobile, Task Pane, and Simulator viewports, and verify **Layer B** Retina (`2x`) golden PNGs via subpixel-AA-tolerant Pillow diffs (`<= 0.005` max diff ratio).
- **Consequences:** Local `uv run pytest -q` stays 100% Docker-free and Playwright-free, while CI continuously verifies live PostgreSQL/Neo4j backend parity, container hardening invariants, Word Add-in workflows, and visual UI geometry.

---

## ADR-009: Multi-Document Deal-Room Precedence DAG, Minimal Conflict Core, Commercial Statutes, Bilingual OOXML Drafting & SARIF CLI

- **Status:** Accepted (`v1.0.0`)
- **Modules:** `src/lexgraph_lah/deal_room/*`, `src/lexgraph_lah/drafting/*`, `src/lexgraph_lah/graph/commercial_statutes.py`, `src/lexgraph_lah/compliance/regulatory_pack.py`, `src/lexgraph_lah/cli/*`, `.github/actions/lexgraph-contract-gate/action.yml`, `src/lexgraph_lah/mcp/tools.py`
- **Context:** Single-document contract review misses transaction-level defects spread across linked deal instruments (`MSA`, `DPA`, `SLA_SCHEDULE`, `SUBPROCESSOR_FLOWDOWN`, `SOW_PRICING`, `AMENDMENT_SIDE_LETTER`, `CORPORATE_GUARANTEE`)—such as an MSA `Order of Precedence` overriding a compliant Malaysian DPA, downstream sub-processor windows breaking the `25%` triage buffer under BNM RMiT/NACSA/PDPA, conflicting biometric/territorial definitions, conflicting Malaysian vs East Malaysia/Labuan/foreign dispute seats, or split `<= RM10,000` SOW tables bypassing `Act 53 s. 82C` MyInvois & `Act 378 SDSAS` 30-day stamp rules. Furthermore, v1.0.0 enterprise coverage requires five foundational commercial statutes (`Act 877`, `Act 694 s. 17A`, `Act 712`, `Act 758 s. 133`, `Act 599 Part IIIA`), executable bilingual OOXML addendum/filing synthesis, and CI SARIF/JUnit gating.
- **Decision:**
  1. **Deal-Room Coherence DAG & Minimal Unsatisfiable Conflict Core (`src/lexgraph_lah/deal_room/`):** Ingest `2..15` linked instruments (`.docx`/`.pdf`/`.txt`/JSON) under one packet-shared `(tenant_id, deal_packet_id)` AES-256-GCM PII vault session, construct an explicit `Order of Precedence` / `Amendment` DAG, compute shortest multi-hop `ConflictWitness` paths across all 5 conflict classes (`PRECEDENCE_INVERSION`, `CROSS_CONTRACT_FLOWDOWN_GAP`, `DEFINED_TERM_DRIFT`, `SPLIT_CONSIDERATION_FISCAL_TRAP`, `TERRITORIAL_JURISDICTION_SPLIT`), persist across `memory | sqlite | postgres` (`DealRoomStore`) with tenant isolation and Ed25519 attestation, and expose REST endpoints + Word Add-in Safe-Harbor Studio.
  2. **Commercial Statutory Corpus (`224` Nodes, `905` Edges, Dual `InMemory` == `Neo4j` Parity):** Seed bilingual EN/BM provisions and `P.U.` enabling links across **Act 877** (`2026-08-28` commencement, `P.U. (A) 299/2026` `RM200,000` floor, `s. 3` BNM FI & natural-person carve-outs), **Act 694 s. 17A** (PMD `T.R.U.S.T.`), **Act 712** (`s. 4` RPM/cartels/bid-rigging + `Act 882` links, `s. 10`), **Act 758 s. 133** (`Schedule 11` permitted disclosures & the `RM10M`/`5y` maximum penalty), and **Act 599 Part IIIA** (`s. 24C/24D`).
  3. **Deterministic `lxml` OOXML Omnibus & Regulator Dossier Assembler (`src/lexgraph_lah/drafting/`):** Build compliant multi-part `.docx` packages from scratch (`styles.xml`, `numbering.xml`, EN/BM `<w:tbl>` schedules, headers/footers, Ed25519 verification blocks, `validate_ooxml_package` + `doc_firewall` re-ingestion verification, and tenant-scoped PII rehydration) exposed via `POST /api/v1/deal-room/{packet_id}/compile-omnibus-addendum`, `POST /api/v1/deontic/regulatory-pack`, and MCP tools (`18` total tools).
  4. **Offline Contract-as-Code CLI & GitHub Action (`src/lexgraph_lah/cli/`):** Preserve bare `uv run lexgraph-lah` server boot while dispatching `audit` (`--baseline-sarif`, `--persona`, `SARIF 2.1.0` with `logicalLocations`/`fixes`/`partialFingerprints`, `JUnit` XML), `deal-room` (`--compile-addendum`), `diff-statute`, and `regulatory-pack`, wrapped in `.github/actions/lexgraph-contract-gate/action.yml`.
- **Consequences:** Cross-contract defects, pending-commencement insolvency traps, executable bilingual remediation addenda, regulator filing dossiers, and baseline-gated CI alerts execute at `$0.00 USD` (`0` LLM tokens) with cryptographic attestation and tenant-scoped PII guarantees.

---

## ADR-010: Property-Based Formal Verification (`Hypothesis` Marathon) & 5-Way Architectural Ablation Methodology

- **Status:** Accepted (`v1.0.0`)
- **Modules:** `tests/property/*`, `tests/conftest.py`, `evals/scenarios_v1.py`, `evals/ablation.py`, `evals/run_benchmark.py`, `docs/BENCHMARK_REPORT.md`
- **Context:** Unit tests covering hand-picked inputs cannot rule out ordering/idempotence regressions in deontic lattice composition, date-boundary leakage across 20 years of `P.U.` gazettes, Unicode/OOXML parser crashes under malformed inputs, AES-256-GCM AAD cross-tenant replay bugs, or overstated claims about individual neuro-symbolic subsystems without controlled ablations.
- **Decision:**
  1. **Property-Based Formal Verification (`tests/property/`, `500` examples/property in `marathon` profile):** Enforce idempotence, commutativity, associativity, monotonic subset tightening, and exact randomized interval intersection on `DeonticEnvelopeResolver`; zero future/pending/post-repeal or cross-territory leakage across `2010..2030` in `TemporalGraphStore`; zero unhandled exceptions and 100% IPI capture under randomized bidi/zero-width/homoglyph/corrupt-ZIP fuzzing; and strict AES-256-GCM AAD cross-tenant/session rejection and ciphertext tamper detection in `EncryptedPIISessionStore` and `compile_omnibus_addendum`.
  2. **100-Scenario (`500`-Run) Benchmark & Reproducible 5-Way Ablation Matrix (`evals/run_benchmark.py --suite all --trials 5 --ablation`):** Scale golden scenarios from `42` to `100` spanning all `24` regimes and evaluate all 5 live configurations (`full_system`, `no_temporal_filter`, `lexical_only_no_rrf`, `no_deontic_lattice`, `no_precedence_dag`) against identical scenarios and `18` oblique stress calibration samples, publishing measured deltas directly into `docs/BENCHMARK_REPORT.md`.
- **Consequences:** Algebraic laws, temporal safety, firewall resilience, and AES-GCM isolation are continuously fuzz-proven at 500x scale in CI, while each neuro-symbolic layer (`TemporalGraphStore`, `BM25F+Dense RRF`, `DeonticEnvelopeResolver`, `PrecedenceDAG`) carries empirical, non-synthetic ablation proof of necessity.

---

## ADR-011: Multi-Round Deal-Room Convergence, Cross-Document Evasion Witness Critic & Pre-Commencement Cybercrimes Bill 2026 Lifecycle

- **Status:** Accepted (`v1.3.0`)
- **Modules:** `src/lexgraph_lah/graph/bo_statutes*.py`, `cybercrimes_statutes*.py`, `compliance/bo_*.py`, `cybercrimes_scanner.py`, `deal_room/round_diff*.py`, `concession_margins.py`, `signoff_gate.py`, `drafting/signoff_memo*.py`, `api/round_diff_routes.py`, `cli/diff_rounds_cli.py`, `mcp/round_diff_tools.py`
- **Context:** Multi-round enterprise contract negotiations frequently exhibit "whack-a-mole" evasion—counsel or vendor redlines fix an Act 709 PDPA clause in a DPA while quietly re-introducing the waiver or liability cap via a supplemental side letter, SLA schedule, split SOW table, or nominee shareholding annex under Act 777 Division 8A (`ss. 60A–60E`). Meanwhile, the Cybercrimes Bill 2026 (`PASSED_PENDING_COMMENCEMENT`, passed Dewan Negara `2026-08-04`) repeals Act 563 upon future Ministerial commencement under Clause 61 and must surface strictly as `PRE_COMMENCEMENT_ADVISORY` pre-commencement without triggering false statutory breach blocks.
- **Decision:**
  1. **26-Regime Bilingual Graph & Configurable Bill Commencement (`bo_statutes.py`, `cybercrimes_statutes.py`):** Extend `TemporalGraphStore` (`254` nodes, `1042` edges, `InMemory` == `Neo4j` parity) with `ACT_777_BO` active statutory rules (including Act 388 s. 54 holiday rollover and `<w:tbl>` nominee-shield parsing) and `CYBERCRIMES_BILL_2026` (`REPEALS_UPON_COMMENCEMENT` -> `Act 563`, default `CYBERCRIMES_BILL_2026_COMMENCEMENT_DATE=2027-03-01`), isolating uncommenced provisions via `PASSED_PENDING_COMMENCEMENT` and auto-surfacing transitions in `horizon_sweep.py`.
  2. **Zero-Token Multi-Round Convergence & Evasion Witness Critic (`DealRoomRoundDiffSolver`, `< 200` LOC modular architecture):** Compare round `t-1` vs round `t` across persisted parent-linked `DealRoomPacketRecord`s, directories, `.zip`, and `.docx` archives under a packet-shared AES-256-GCM PII session store so `[MYKAD_01]`/`[SSM_REG_01]`/`[TIN_MY_01]` tokens remain isomorphic; align AST fingerprints, construct minimal `EvasionWitness` proofs for cross-document neutralization, classify all 5 delta states (`CONVERGED_COMPLIANT`, `DIRECT_DEONTIC_REGRESSION`, `CROSS_DOCUMENT_EVASION`, `PLAYBOOK_CONCESSION_WITHIN_FLOOR`, `STALLED_UNRESOLVED`), and compute per-metric `ConcessionMargin` headroom.
  3. **Deterministic Sign-Off Authority Gate & Bilingual OOXML Memo (`SignOffMatrixResolver`, `compile_signoff_memo`):** Separate `HARD_BLOCK_STATUTORY_FLOOR` and statutory sign-offs (`DPO_ACT_709`, `CISO_ACT_854`, `BNM_RMIT_RISK`, `COMPANY_SECRETARY_ACT_777`, `GENERAL_COUNSEL_PLAYBOOK_EXCEPTION`) from pre-commencement/voluntary advisories, exported as `json|docx|lexpack` (`doc_firewall`-verified + Ed25519 attested) and exposed across REST, offline `diff-rounds` CLI, GitHub Action, Workbench/Word UI, and `20`-tool MCP server with authenticated tenant anti-spoofing enforcement.
- **Update (December 2026):** The Bill has become the Cybercrimes Act 2026 [Act 889], gazetted on 11 December 2026 without a start date. Its code is `ACT_889`, and `ACT_889_COMMENCEMENT_DATE` is empty by default. Clauses are checked by `compliance/clause_rules.py`; `cybercrimes_scanner.py` and `cybercrimes_statutes_data.py` no longer exist.
- **Consequences:** All multi-round convergence checks, cross-document evasion proofs, and bilingual Sign-Off Memoranda execute in `$0.00 USD` (`0` LLM tokens), verified across `110` benchmark scenarios x `5` trials (`550` runs: `100.00%` accuracy, `0.00%` contamination, `3.22 ms` p50 / `28.79 ms` p95 latency) while keeping every new module strictly `< 200` LOC.

---

## ADR-012: Executable Obligations, Quantitative Exposure Solver, OpenXML `.xlsx` Engine & Contract-as-Code LSP (`v2.0.0`)

- **Status:** Accepted (`v2.0.0`, extending `ADR-011`)
- **Modules:** `src/lexgraph_lah/exposure/*`, `src/lexgraph_lah/spreadsheet/*`, `src/lexgraph_lah/runtime/*`, `src/lexgraph_lah/lsp/*`, `src/lexgraph_lah/api/v2_routes.py`, `src/lexgraph_lah/cli/v2_commands.py`, `src/lexgraph_lah/mcp/v2_*.py`
- **Context:** Static redlines alone leave three critical legal-engineering gaps: (1) unquantified liability-cap illusions where a clause caps indemnities or purports to cap non-waivable statutory fines (`Act 709` RM1M, `Act 854` RM500k, `Act 866`/`Act 758` RM10M, `Act 712` 10% turnover, `Act 53` MyInvois fines, `Act 378` SDSAS + `s. 47A` late penalties, `Act 136 s. 75` LAD); (2) spreadsheet schedules (`.xlsx`) containing hidden sheets/rows, DDE/CSV formula injections, formula-masked `> RM 10,000` consolidated e-invoices, Rule-of-78 tables, PERKESO gig rate cards, or distributor RPM floors; and (3) post-signing statutory deadlines across all 16 Malaysian States/FTs (`Act 388 s. 54` calendar rollover vs exact wall-clock hour clocks) and real-time editor diagnostics.
- **Decision:**
  1. **Zero-Token Quantitative Monetary & `CapIllusionWitness` Solver (`exposure/`, `< 200` LOC/module):** Parse bilingual EN/BM liability caps, carve-outs, and LAD clauses purely with `decimal.Decimal` (zero floating-point drift), reuse cached `BNMFXRateProvider` rates (`MYR`/`USD`/`SGD`/`EUR`/`GBP`), compute `Act 378` SDSAS + `s. 47A` + `s. 52` assessments and point-in-time statutory penalty ceilings (`PRE_COMMENCEMENT_ADVISORY` for uncommenced `Act 882` / `CYBERCRIMES_BILL_2026`, `VOLUNTARY_GUIDELINE` for `MOSTI AIGE`), and emit minimal `CapIllusionWitness` proofs.
  2. **Pre-AST `.xlsx` Firewall, `Decimal` Formula DAG & Review Copies (`spreadsheet/`, `< 200` LOC/module):** Run `validate_zip_archive_safety` and per-XML-part byte limits before `lxml` (`resolve_entities=False, no_network=True, load_dtd=False`), quarantine `state="hidden|veryHidden"` sheets, hidden rows/cols, zero/near-white styles, `externalLinks`, `vbaProject.bin`, DDE/CSV injections, and bilingual IPI, evaluate formulas over an $O(V + E)$ cycle-checked DAG, scrub/rehydrate PII strictly under `EncryptedPIISessionStore` AAD `(tenant_id, audit_session_id)`, and return a review copy: the figures of the schedule never change, findings and actions stand beside them, and a copy that differs from the original or fails `xlsx_firewall` is refused. (Until `v2.1.0` the compiler replaced breaching figures so that its own scanner passed, then signed the result. A schedule is evidence of what was agreed or paid, so a tool may comment on it but must not rewrite it.)
  3. **16-Territory `Act 388 s. 54` Calendar & Event-Sourced Obligation Automaton (`runtime/`, `< 200` LOC/module):** Distinguish Friday-Saturday (`Kedah`, `Kelantan`, `Terengganu`, pre-2025/explicit `Johor`) vs Saturday-Sunday rest days and Federal/State gazetted holidays for day/year deadlines while preserving exact `Asia/Kuala_Lumpur` hours (`2h`, `6h`, `72h`), persist versioned ledgers with compare-and-swap (CAS) optimistic concurrency across `memory | sqlite | postgres`, chain SHA-256 + Ed25519 transition receipts, and export RFC 5545 `.ics` calendars.
  4. **Zero-Dependency JSON-RPC 2.0 Contract LSP (`lsp/`, `< 200` LOC/module):** Expose `lexgraph-lah lsp --stdio` providing sub-15ms incremental UTF-16 diagnostics, `Act 388 s. 63` + `MYR` exposure hovers, and diagnostic-eliminating bilingual Quick-Fix `WorkspaceEdit`s, plus RBAC/anti-spoofing REST, CLI, `24`-tool MCP, and Workbench/Word Add-in surfaces.
- **Consequences:** All four new subsystems operate at `$0.00 USD` (`0` LLM tokens) with strict tenant/cache isolation, `< 200` LOC modularity enforced by `tests/test_module_loc_budget.py`, `>= 92%` AST mutation kill score, `10,000+` Hypothesis property checks, and `p50 < 5 ms` / `p95 < 35 ms` benchmark latency across `135` scenarios.

---

## ADR-013: Z3 Pareto Negotiation Synthesis, LHDN MyInvois UBL 2.1 3-Way Reconciliation, RFC 6962 Merkle Ledger & LSP 3.17 IDE Surface

- **Status:** Accepted (`v2.1.0`, extending `ADR-012`)
- **Modules:** `src/lexgraph_lah/pareto/*`, `src/lexgraph_lah/myinvois/*`, `src/lexgraph_lah/attestation/merkle*.py`, `src/lexgraph_lah/lsp/codelens.py`, `src/lexgraph_lah/lsp/definition.py`, `editors/vscode-lexgraph-lah/*`, `src/lexgraph_lah/api/v21_routes.py`, `src/lexgraph_lah/cli/v21_commands.py`, `src/lexgraph_lah/mcp/v21_*.py`
- **Context:** While `v2.0.1` quantified statutory exposure and verified individual clauses/workbooks, three institutional workflows remained manual: (1) synthesizing Pareto-optimal multi-issue counter-offers guaranteed not to violate active Malaysian statutes (or pinpointing the minimal blocking statute set when a counterparty locks unlawful terms); (2) validating emitted LHDN MyInvois UBL 2.1 JSON/XML payloads against `Act 53 s. 82C` cutovers and reconciling them 3-way against executed contracts and `.xlsx` pricing schedules in exact `Decimal`; and (3) proving single-contract inclusion in the global tamper-evident attestation ledger to external regulators without disclosing sibling tenant manifests.
- **Decision:**
  1. **Totally-Unimodular Z3 Real LP Pareto Synthesizer (`pareto/`, `< 200` LOC/module):** Model multi-issue negotiations (cap, super-cap multiplier, incident notice minutes, LAD bps/cap, audit notice days, retention days) over integer-bounded `z3.Real` simplex LPs (yielding exact integer vertices in `~10 ms` — **48x faster** than `z3.Int` branch-and-bound, `109.5x` faster across the 10-scenario suite) for 3 utility profiles (`DEFENSIVE_COUNSEL`, `COMMERCIAL_BALANCED`, `FAST_CLOSE_MINIMUM_FLOOR`), paired with a `z3.Solver` `unsat_core()` extractor pinpointing blocking `StatutoryNode` IDs, bilingual `Act 388 s. 63` clause rendering, and deterministic `.docx` compilation.
  2. **XXE-Safe MyInvois UBL 2.1 Validator & 3-Way `Decimal` Reconciler (`myinvois/`, `< 200` LOC/module):** Parse JSON and XML (`lxml`, `resolve_entities=False, no_network=True, huge_tree=False, load_dtd=False`) with shared PII vault masking, enforce `2024-08-01`–`2026-08-30` phased cutovers, `> RM10,000.00` consolidated (`004`) prohibition, same-day artificial split detection, foreign/gig (`Act 872`) self-billed rules, `72h` MYT UIN cancellation windows, exact `Decimal` tax totals, and Contract ↔ `.xlsx` ↔ UBL drift reporting (`Act 53 s. 120(1)(d)` fines).
  3. **RFC 6962 Merkle Audit Ledger (`attestation/merkle*.py`):** Domain-separate leaves (`0x00`) and interior nodes (`0x01`), emit $O(\log N)$ inclusion proofs and append-only consistency proofs anchored by an Ed25519-signed `SignedTreeHead`, embed `merkle_proof.json` in `.lexpack.zip` (backward-compatible with v1/v2 bundles), and serve opaque sibling hashes per tenant on `/api/v1/attestation/{manifest_id}/merkle-proof`.
  4. **LSP 3.17 Power Surface & Zero-Build VS Code Extension:** Enforce `shutdown` `-32600` compliance, `initializationOptions`/`didChangeConfiguration`/`$/cancelRequest`, PII scrubbing, `codeLens`, intra-document `definition`, a zero-build `editors/vscode-lexgraph-lah/` extension, REST/CLI parity, and **`28` MCP tools**.
- **Consequences:** All `v2.1.0` capabilities run at `$0.00 USD` (`0` LLM tokens) with `< 200` LOC/module, `377/390` (`96.67%`) AST mutation kill rate, `100.00%` determinism & verdict accuracy across `165 x 5 = 825` benchmark runs (`0.00%` temporal contamination), and `-12.12%` ablation drop when `no_cross_artifact_reconciler` is disabled.

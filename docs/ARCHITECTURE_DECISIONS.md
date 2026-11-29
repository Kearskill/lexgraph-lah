# Architecture Decision Records (`lexgraph-lah`)

This document captures the core engineering architecture decisions governing `lexgraph-lah`.

---

## ADR-001: Neuro-Symbolic $O(V + E)$ Pre-Solvers Before Stochastic LLM Nodes

- **Status:** Accepted
- **Modules:** `src/lexgraph_lah/security/doc_firewall.py`, `src/lexgraph_lah/ingestion/contract_ast.py`, `src/lexgraph_lah/graph/deontic_solver.py`, `src/lexgraph_lah/agents/graph.py`
- **Context:** Contract compliance across overlapping Malaysian statutes requires deterministic enforcement of numeric bounds (e.g., `1h` BNM RMiT vs `6h` Act 854 vs `72h` PDPA Commissioner vs `7d` Data Subject), structural trap detection (`Notwithstanding` / `Walau apa pun` overrides, narrow definitions), and security sanitization. Relying on an LLM end-to-end inflates token burn, risks arithmetic/deadline hallucination, and exposes the model to hidden OOXML/PDF prompt injections.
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
- **Context:** Malaysian statutory regimes phase in by specific Federal Gazette (`P.U. (A)` / `P.U. (B)`) dates (e.g., PDPA Act A1727 phased tranches on `2025-01-01`, `2025-04-01`, `2025-06-01`; Act 378 SDSAS and Act 53 MyInvois `>RM10,000` on `2026-01-01`). Flat vector stores mix pre-amendment and post-amendment clauses when querying historical contracts.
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

## ADR-009: Multi-Document Deal-Room Coherence DAG, Act 877 Temporal Insolvency Pack, Regulator Filing Compiler & Offline SARIF CLI

- **Status:** Accepted
- **Modules:** `src/lexgraph_lah/compliance/deal_room_verifier.py`, `src/lexgraph_lah/compliance/regulatory_pack.py`, `src/lexgraph_lah/cli/audit_cli.py`, `src/lexgraph_lah/graph/temporal_store.py`, `src/lexgraph_lah/compliance/fiscal_aige_scanner.py`, `src/lexgraph_lah/mcp/tools.py`
- **Context:** Single-document contract review misses transaction-level defects spread across linked deal instruments (`MSA`, `DPA`, `SLA_SCHEDULE`, `SUBPROCESSOR_FLOWDOWN`, `SOW_PRICING`)—such as an MSA `Order of Precedence` overriding a compliant Malaysian DPA, downstream sub-processor windows breaking the `25%` triage buffer under BNM RMiT/NACSA/PDPA, conflicting biometric/territorial definitions, or SOW tables splitting milestones below `RM10,000` to bypass individual `Act 53 s. 82C` MyInvois rules. Simultaneously, 2026 enactments (`Cross-Border Insolvency Act 2026 [Act 877]`, gazetted `2026-01-30`, commencing `2026-08-28` via `P.U. (B) 311/2026` with `P.U. (A) 299/2026`), statutory filing pack exports, and CI/CD SARIF scanning require zero-token offline execution.
- **Decision:**
  1. **Zero-Token Multi-Document Deal-Room DAG (`verify_deal_room_coherence`, REST `POST /api/v1/deal-room/verify`, 16th MCP tool):** Run `doc_firewall.py` + packet-wide `ReversiblePIIVault` (`AES-256-GCM` AAD `(tenant_id, audit_session_id)`, masking raw tokens from returned JSON summaries) across `2..10` instruments, build a Cross-Document Precedence & Flow-Down DAG, and emit Ed25519-signed bilingual EN/BM remediations for `PRECEDENCE_INVERSION`, `CROSS_CONTRACT_FLOWDOWN_GAP`, `DEFINED_TERM_DRIFT`, and `SPLIT_CONSIDERATION_FISCAL_TRAP` in `$0.00 USD` (`0` tokens).
  2. **Act 877 Temporal Insolvency Graph & Clause Pack:** Seed bilingual `Act 877` nodes (`s. 3` BNM financial institution & natural person carve-out, `s. 17` COMI presumption, `s. 21(3)` + `P.U. (A) 299/2026` `RM200,000` local creditor floor) with `GAZETTED_PENDING_COMMENCEMENT` before `2026-08-28` (`PRE_COMMENCEMENT_ADVISORY`, `0.00%` active-law temporal contamination) transitioning deterministically to `IN_FORCE` on `2026-08-28`.
  3. **Regulator Notification & Closing Readiness Pack Compiler (`POST /api/v1/deontic/regulatory-pack`):** Compile `pdpd_pack` (`No. 02/2025` 72h/7d + `Act 388 s. 54`/2-year Register), `nacsa_bnm_pack` (`1h`/`6h`/`14d`), and `closing_tax_stamp_sheet` (`Act 378 SDSAS` + `Act 53 MyInvois`) into `json`, `.docx`, or Ed25519-signed `.lexpack.zip` bundles with strict tenant-isolated PII rehydration.
  4. **Offline Contract-as-Code CLI (`lexgraph-lah audit`):** Dispatch offline `.docx`/`.pdf`/`.txt` & `--deal-room` scans outputting `table`, `json`, `markdown`, or **OASIS SARIF 2.1.0** with deterministic `--fail-on BREACH|WARNING|NONE` exit codes for CI pipelines.
- **Consequences:** Deal-room cross-contract defects, pending-commencement insolvency risks, regulator filing packs, and GitHub Code Scanning SARIF alerts all execute at `$0.00 USD` (`0` LLM tokens) with cryptographic attestation and tenant-scoped PII guarantees.

# `lexgraph-lah` — Deterministic Multi-Regime Legal Compliance, Counterfactual Redline & FinOps Engine

[![CI Pipeline](https://github.com/Kearskill/lexgraph-lah/actions/workflows/ci.yml/badge.svg)](https://github.com/Kearskill/lexgraph-lah/actions/workflows/ci.yml)
[![Security Audit](https://github.com/Kearskill/lexgraph-lah/actions/workflows/security.yml/badge.svg)](https://github.com/Kearskill/lexgraph-lah/actions/workflows/security.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![uv](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/uv/main/assets/badge/v0.json)](https://github.com/astral-sh/uv)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.165%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![LangGraph](https://img.shields.io/badge/LangGraph-StateGraph-1C3C3C?logo=langchain&logoColor=white)](https://langchain-ai.github.io/langgraph/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

## 60-Second Executive Architecture Summary

- **The Problem:** Auditing Malaysian commercial contracts across overlapping 2025–2027 statutes (`Act 709` PDPA A1727, `Act 854` Cyber Security, `BNM RMiT`, `Act 777` Div. 8A Beneficial Ownership A1701, `Act 889` Cybercrimes (published, no start date), `Act 378` stamp duty self-assessment, `Act 53` MyInvois `>RM10k`, `Act 872` Gig Workers, `Act 873` Consumer Credit, `Act 877` Cross-Border Insolvency, `Act 882` Government Procurement (published, no start date), `Act 694 s. 17A`, `Act 712`, `Act 758 s. 133`, `Act 599 Part IIIA`, `MOSTI AIGE`) breaks flat vector RAG: pre/post-amendment provisions leak across dates, stochastic LLMs fail numeric deadline arithmetic (`2h` vs `6h` vs `72h` vs `7d` vs `14d`), single-doc reviewers miss cross-contract DPA/SOW/side-letter evasion traps, and hidden OOXML/PDF prompt injections or Unicode bidi overrides bypass naive parsers.
- **Neuro-Symbolic Unit Economics:** Deterministic $O(V + E)$ symbolic engines handle document firewalling (`.docx`, `.pdf`, `.txt`, `.xlsx`), PII scrubbing (`<50ms`, AES-256-GCM AAD vault), Contract AST & `.xlsx` formula-DAG trap detection, quantitative MYR liability-cap & `Act 378` stamp-duty solving (`exposure/`), Z3 Pareto multi-issue negotiation synthesis (`pareto/`), LHDN MyInvois UBL 2.1 validation & 3-way `.docx`/`.xlsx`/UBL reconciliation (`myinvois/`), RFC 6962 cryptographic Merkle audit proofs & `SignedTreeHead` (`attestation/merkle*.py`), `.xlsx` review copies that keep every figure and add the findings beside it (`spreadsheet/`), post-signing 16-territory Obligation Automaton (`runtime/`), zero-dependency JSON-RPC 2.0 LSP (`lsp/` + VS Code extension), multi-doc Deal-Room DAG & Minimal Unsatisfiable Conflict Core solving, multi-round convergence & evasion diffing, `SignOffMatrixResolver`, bilingual `lxml` OOXML Omnibus Addendum & Closing/Regulator packs, track-changes counter-redline `.docx` compilation, 3-tier tenant playbooks, and SLA cascades at **`$0.00 USD` (`0` LLM tokens)**, while full `165`-scenario benchmark execution maintains `ClauseASTCache` hits at **`$0.00`**.
- **Zero Temporal Leakage & Calibrated Retrieval:** Bi-temporal (`as_of_date`) and 5-tier territorial (`Sabah`, `Sarawak`, `Labuan`, `Peninsular`, `Federal`) filters execute **before** bilingual `BM25F + Subword/Dense + RRF (k=60)` retrieval (`0.00%` temporal contamination, `0.78` calibrated abstention gate).
- **3-Line Zero-Config Quickstart:**
  ```bash
  uv sync --all-extras --dev --frozen && uv run lexgraph-lah
  # Open http://localhost:8000/demo -> click any 1-click "Load Sample Scenario" preset
  ```
- **Deep Dives:** [Staff Architecture Decisions (ADR-001..013)](./docs/ARCHITECTURE_DECISIONS.md) &bull; [Benchmark & 7-Way Ablation Report](./docs/BENCHMARK_REPORT.md) &bull; [Evaluation & Limitations](./docs/EVALUATION_AND_LIMITATIONS.md) &bull; [Word Add-in Simulator (`http://localhost:8000/word-addin/simulator`)](./docs/ui-preview/08-word-safe-harbor-studio.png)

---

**`lexgraph-lah`** is a deterministic multi-agent regulatory compliance, bi-temporal statutory redline diffing, English/Malay divergence auditing, contract AST trap-detection, and Track-Changes `.docx` redline compiler engineered for overlapping 2025–2026 Malaysian statutory regimes:

- **PDPA 2010 [Act 709], PDPA (Amendment) Act 2024 [Act A1727] and the 2025 PDPD circulars and guidelines:** All three commencement dates under `P.U. (B) 522/2024` (`2025-01-01`, `2025-04-01`, `2025-06-01`), including the Data Processor's own security duty (s. 5(1A); up to `RM1M / 3y` under s. 5(2)), biometric data as sensitive personal data, transfers abroad (s. 129 and the cross-border transfer guideline), s. 43A data portability, data protection officers (`Commissioner's Circular No. 1/2025`), and breach notification (`Commissioner's Circular No. 2/2025`): **72 hours to the Commissioner**, **7 days to the people affected**, and a **2-year breach register**.
- **Cyber Security Act 2024 [Act 854]** (since `2024-08-26`): sections 14, 22, 23, 27 and 32 with `P.U. (A) 219/2024` (yearly risk assessment, audit every two years), `P.U. (A) 220/2024` (incident details within `6h`, supplementary information within `14d`), `P.U. (A) 221/2024` (licence for managed SOC monitoring and penetration testing), `P.U. (A) 222/2024` (compounding) and the exemption of nine named companies (`P.U. (A) 47/2025`). The incident and audit duties bind designated NCII entities.
- **Bank Negara Malaysia policy documents:** Business Continuity Management (a cyber incident is notified within `2h` of confirming it), RMiT (audit rights, exit, control of encryption keys) and Outsourcing (prior notice of sub-contractors, audit rights). Checked by default only when the contract concerns a financial institution.
- **Enacted 2025–2026 & Companion Malaysian Statutes:**
  - **Data Sharing Act 2025 [Act 864]** (in force since `2025-04-28`): data shared between public sector agencies. Flags contractor terms that disclaim the duty to protect shared data (`s. 17(2)`: up to `RM1,000,000`, `5 years` or both).
  - **Online Safety Act 2025 [Act 866]** (since `2026-01-01`), its report handling times (`P.U. (A) 465/2025`), the **Child Protection Code** and **Risk Mitigation Code** (since `2026-06-01`; social media only for users verified as 16 or older) and the Online Safety Plan (`P.U. (A) 244/2026`). Penalties reach RM10 million. The duties bind licensed online service providers.
  - **Gig Workers Act 2025 [Act 872]** (main duties in force since `2026-03-31`): Flags service agreements without the terms the Act asks for (`s. 3`), changes of pay without telling the worker (`s. 8(1)(f)`), deactivation without written notice or a hearing (`s. 14`), waivers of the worker's rights (`s. 8(3)`), exclusivity (`s. 8(2)`), other deductions from earnings and missing PERKESO deductions (`s. 83`).
  - **Government Procurement Act 2026 [Act 882]** (published in May 2026, **no start date set**): Shows only an advance notice (`PRE_COMMENCEMENT_ADVISORY`), never a breach, when a government contract may be transferred without the controlling officer's approval (`s. 35`).
  - **Cross-Border Insolvency Act 2026 [Act 877]** (in force since `2026-08-28`, `P.U. (B) 311/2026`): Flags terms that apply a foreign insolvency stay to an individual or to the banks, insurers and others outside the Act (`s. 3(2)`), or that waive the protection of creditors in Malaysia, among them the payment of debts of up to `RM200,000` before property leaves the country (`s. 21`, `P.U. (A) 299/2026`). Before that date it shows an advance notice.
  - **MACC Act 2009 [Act 694 s. 17A]:** Flags terms that waive a company's liability for corruption. The Act and the `T.R.U.S.T.` guidelines prescribe no contract terms, so missing anti-corruption clauses only give advice.
  - **Competition Act 2010 [Act 712]** with the changes in force since `2026-12-01` (Act A1800): Flags fixed or minimum resale prices, market sharing, bid rigging and no-poach agreements (`s. 4`), tying (`s. 10`, for a business in a dominant position) and terms that stop people from complaining to MyCC (`s. 34`).
  - **Financial Services Act 2013 [Act 758 ss. 133 and 134 & Schedule 11]:** Flags terms that let a supplier disclose bank customers' information outside s. 134 and Schedule 11 (an offence: up to `RM10M`, `5 years` or both).
  - **Consumer Protection Act 1999 [Act 599 Part IIIA]:** Flags unfair terms in contracts with consumers (`ss 24C` and `24D`): price or terms changed without notice or a way out, liability for negligence excluded, and whole deposits forfeited.
  - **Consumer Credit Act 2025 [Act 873]** and related rules: licences for buy now pay later, leasing and factoring (`s. 40`, since `2026-06-01`). The Rule of 78 and flat rates are barred for buy now pay later since `2026-06-05` (SKP Conduct Standards para. 18.8), for hire purchase agreements made since `2026-06-01` (Act 212 as amended by Act A1783) and for personal financing by banks from `2027-01-01` (Bank Negara Malaysia).
  - **Stamp Act 1949 [Act 378]** with self-assessment since `2026-01-01`: return within 30 days of signing (`s. 35A`), duty within 30 days of the assessment (`s. 36(2)`), late penalties (`s. 47A`), unstamped documents not admitted in evidence (`s. 52`), employment contracts exempt up to `RM3,000` a month (`RM300` in 2025), and `8%` on homes bought by foreigners (`4%` in 2024 and 2025).
  - **Income Tax Act 1967 [Act 53] s. 82C and the LHDN e-Invoice guidelines (`MyInvois`):** Single sales above `RM10,000` need an e-invoice of their own since `2026-01-01` (businesses with a turnover of up to `RM5 million` may consolidate until `2027-12-31`), the exemption for small businesses by date (`RM3,000,000` turnover since `2026-09-01`), `72 hours` to reject or cancel after validation, self-billed e-invoices for foreign suppliers, payment schedules in tables, and fines of `RM200` to `RM20,000` for each missing e-invoice (`s. 120(1)(d)`).
  - **MOSTI National Guidelines on AI Governance & Ethics (`AIGE`, eff. `2024-09-20`):** Modeled distinctly under `VOLUNTARY_GUIDELINE` deontic modality covering the 7 principles, human-in-the-loop oversight, AI audit trail retention, and PDPA `s. 9` / `s. 129` cross-links alongside **BNM Outsourcing + RMiT** cryptographic key ownership (BYOK), prior notice of sub-contractors, and regulator right-of-audit mandates.
  - **Companies Act 2016 [Act 777] Division 8A (Act A1701) and the SSM guidelines and practice directives:** Flags terms that hide the beneficial owner behind a nominee, claim an exemption the law does not give, lodge a change later than `14 days`, or keep the records for less than `7 years`. A beneficial owner is a natural person; the `20%` threshold comes from the SSM guidelines.
  - **Computer Crimes Act 1997 [Act 563] and Cybercrimes Act 2026 [Act 889]:** Act 563 applies today to access without authority (ss. 3–5) and to passing on passwords (s. 6). Act 889 was gazetted on `2026-12-11` and has no start date yet, so it only gives a notice. Once the Minister appoints a date, set `ACT_889_COMMENCEMENT_DATE`: from that day on Act 889 replaces Act 563 (s. 61), and the horizon sweep shows the change.
  - **Digital Signature Act 1997 [Act 562]** and **Computer Crimes Act 1997 [Act 563]**.
- **Interpretation Acts 1948 and 1967 [Act 388]** (`s. 54` computation of time: a legal period that ends on the weekly holiday or a public holiday ends on the next day), **National Language Acts 1963/67 [Act 32]** (`s. 6`: which language version of a law counts) and 5-way East/West/Offshore territorial statutes (`Act 265`, also in Labuan, `Sabah Cap. 67`, `Sarawak Cap. 76`, `Labuan Act 704`, `Act 136` ss 24, 28, 29, 74 and 75, `Act 658`, `Act 574`). The weekly limit is 45 hours everywhere, in Sabah and Sarawak since 1 May 2025.

---

## Core Capabilities

1. **Zero-Token Multi-Regime & Multi-Recipient Deontic Conflict Solver (`DeonticEnvelopeResolver`):**
   - Resolves point-in-time statutes and `P.U. (A)` / `P.U. (B)` gazettes in $O(V + E)$ (`0` LLM tokens), resolving both the strictest initial deadline AND distinct `recipient_obligations` (Commissioner `72h`, Affected Data Subject `7d`, NACSA `6h`/`14d`, BNM `2h`) without conflating recipients, while distinguishing mandatory statutory breaches from `VOLUNTARY_GUIDELINE` frameworks (MOSTI AIGE).
2. **Adversarial OOXML/PDF Firewall, Zip-Bomb Guards & Counterparty Track-Changes Critic (`doc_firewall.py`, `docx_redline_critic.py`):**
   - Zero-token inspection (`$0.00 USD`) of `.docx` (including `word/comments.xml`, `word/commentsExtended.xml`, `word/footnotes.xml`, `word/endnotes.xml`, and `DOCX_MAX_XML_PART_BYTES` per-part ceilings), `.pdf`, and raw text **before** AST parsing: enforces `validate_zip_archive_safety`, quarantines hidden text (`<w:vanish/>`, micro fonts, and text in the colour of its background, whether set directly, by a style or by the theme), macros, `customXml`, PDF `3 Tr` / off-page `Tm`/`Td` layers, and bilingual EN/BM IPI/statutory-spoofing directives.
   - Parses counterparty OOXML track-changes (`<w:ins>`, `<w:del>`, `<w:moveFrom>`, `<w:moveTo>`) and comment threads (`<w:commentRangeStart>`, `word/comments.xml`) into `CounterpartyRedlineDiff`, classifying baseline-vs-proposed clauses against `DeonticEnvelopeResolver` as `COMPLIANT_ACCEPT`, `DEONTIC_REGRESSION`, `COMMENT_CONFLICT`, or `NEUTRAL_EDIT` with PII vaulting and Ed25519 attestation in `0` LLM tokens.
3. **Dual-Backend Temporal Graph Store & Gazette CLI (`temporal_store.py`, `business_statutes_data.py`, `commercial_statutes.py`, `bo_statutes_data.py`, `cybercrimes_statutes.py`, `gazette_ingestor.py`):**
   - Zero-dependency `InMemoryGraphBackend` (`GRAPH_BACKEND=memory`, seeding `357` statutory nodes — `197` EN, `160` BM — and `1535` edges across `26` regimes, including the `2026-12-01` Act A1800 changes, Act 777 Div. 8A and the Cybercrimes Act 2026) alongside parameterized Cypher `Neo4jGraphBackend` (`GRAPH_BACKEND=neo4j` against Neo4j 5), plus idempotent JSON/XML Federal Gazette validation & CLI ingestion.
4. **Structured OOXML Table Schedules, Sub-Processor SLA Cascade Verifier, Incident Playbooks & Expanded PII Vault:**
   - Parses `<w:tbl>` schedules (`Jadual` / `Lampiran`) into structured `SCHEDULE` `ContractClauseNode`s with `table_rows` and checks them with the same rules as every other clause in `0` tokens (`clause_rules.py`, `fiscal_aige_scanner.py`).
   - Verifies upstream-vs-downstream sub-processor notice windows across `DATA_USER_CONTROLLER`, `NCII_ENTITY`, `BNM_FINANCIAL_INSTITUTION`, and `PUBLIC_SECTOR_AGENCY_ACT_864` (`sla_cascade.py`), flagging `SLA_CASCADE_BREACH` on impossible windows or `< 25%` operational triage buffers, generating bilingual EN/BM redlines, and compiling chronological UTC + `Asia/Kuala_Lumpur` incident deadline playbooks with `Act 388 s. 54` metadata.
   - `<50ms` pre-flight PII masking across MyKad/NRIC (`[MYKAD_01]`, with or without dashes), Passport, Phone, Email, payment cards, SSM, LHDN TIN (`[TIN_MY_01]`), KWSP/EPF (`[KWSP_01]`), PERKESO/SOCSO (`[PERKESO_01]`), and MY Bank/DuitNow (`[BANK_MY_01]`), but not names or postal addresses, persisted across workers using **AES-256-GCM** `EncryptedPIISessionStore` (`memory|sqlite|redis`) keyed with tenant AAD `(tenant_id, audit_session_id)`.
5. **Enterprise AuthN/RBAC, Air-Gapped `.lexpack.zip` Bundles & Durable Signed Portfolio Webhooks:**
   - Pure ASGI `EnterpriseSecurityMiddleware` (`AUTH_MODE=disabled|api_key|jwt`), fail-closed HTTP `503` when `ENV=production` and `AUTH_MODE=disabled`, `viewer`/`auditor`/`admin` RBAC across REST, SSE (`/compliance/stream`), and `POST /mcp`, anti-spoofing `X-Tenant-ID` enforcement, and per-tenant sliding-window rate limiting.
   - Append-only SHA-256 hash-chained & **Ed25519**-signed `AttestationLedger` (SQLite WAL or PostgreSQL) plus deterministic `.lexpack.zip` air-gapped evidence bundle export (`GET /api/v1/attestation/{manifest_id}/bundle`) and offline CLI verifier (`python -m lexgraph_lah.attestation.verify_cli --bundle <path.lexpack.zip> [--pubkey <pub.pem>]`).
   - Durable portfolio jobs (`PORTFOLIO_JOB_STORE=memory|sqlite|postgres`) for `500–2,000+` contracts and `.zip` archives with SSRF-guarded (`validate_webhook_url_ssrf`) dual-signed webhooks (`X-LexGraph-Signature-256` HMAC-SHA256 + `X-LexGraph-Ed25519`) and bounded 3-attempt exponential backoff.
6. **Clause-AST Isomorphic Verdict Cache, Tenant FinOps Guardrails & Configurable Gemini / BNM FX:**
   - Zero-token `ClauseASTCache` (`CLAUSE_CACHE_BACKEND=memory|redis`, `cache_bypass=true` override) hashing PII-scrubbed clause ASTs, dependency edges, evaluation dates, territorial scopes, normalized regimes, and statutory graph digests across `/compliance/check` and async portfolio jobs with OpenTelemetry cache-hit telemetry.
   - Per-tenant MYR FinOps budget circuit-breaker (`LEXGRAPH_TENANT_MONTHLY_BUDGET_MYR` + `LEXGRAPH_BUDGET_EXCEEDED_POLICY=deterministic_fallback|reject_429` + `GET /api/v1/finops/tenant-usage`), complexity-aware `select_model_tier`, and 24h-cached live Bank Negara Malaysia USD/MYR FX rates.
7. **Zero-Token Deal-Room Coherence DAG, Bilingual OOXML Omnibus & Filing Assembler, and Offline CLI + GitHub Action (`deal_room/`, `drafting/`, `cli/`):**
   - Verifies `2..15` linked deal-room instruments (`MSA`, `DPA`, `SLA_SCHEDULE`, `SUBPROCESSOR_FLOWDOWN`, `SOW_PRICING`, `AMENDMENT_SIDE_LETTER`, `CORPORATE_GUARANTEE`) in `$0.00 USD` (`0` tokens) with minimal unsatisfiable conflict witnesses (`ConflictWitness`) across all 5 classes (`PRECEDENCE_INVERSION`, `CROSS_CONTRACT_FLOWDOWN_GAP`, `DEFINED_TERM_DRIFT`, `SPLIT_CONSIDERATION_FISCAL_TRAP`, `TERRITORIAL_JURISDICTION_SPLIT`), persisted across `memory|sqlite|postgres` with tenant isolation and Ed25519 attestation.
   - Synthesizes bilingual EN/BM Statutory Variation Omnibus Addendum `.docx` instruments (`POST /api/v1/deal-room/{packet_id}/compile-omnibus-addendum`) and Regulator Notification & Closing Packs (`POST /api/v1/deontic/regulatory-pack`, `format=json|docx|lexpack`) from scratch via `lxml` (`styles.xml`, `numbering.xml`, EN/BM `<w:tbl>` schedules, Ed25519 blocks, `doc_firewall` re-ingestion check).
   - Runs zero-server `lexgraph-lah` subcommands (`audit` with `--baseline-sarif`, `--persona`, & `--horizon-end` / `--horizon-until`, `horizon`, `deal-room` with `--compile-addendum`, `diff-rounds`, `diff-statute`, `regulatory-pack`, `exposure`, `xlsx-audit`, `obligations`, `lsp`, `pareto`, `myinvois-audit`) emitting **OASIS `SARIF 2.1.0`**, **`JUnit` XML**, `table`, `json`, `markdown`, `.docx`, or `.ics`, plus reusable composite GitHub Action `.github/actions/lexgraph-contract-gate/action.yml`.
8. **Zero-Token Quantitative Monetary, Stamp Duty & Liability-Cap Solver (`exposure/`):**
   - Extracts bilingual EN/BM liability caps (fixed MYR/USD/SGD, `%` TCV, preceding-months fees), sub-caps, LAD daily rates (`Act 136 s. 75`), and indemnity carve-outs via exact `decimal.Decimal` arithmetic (`0` float drift).
   - Evaluates point-in-time statutory fine ceilings (`RM 0` active fine for pre-commencement `Act 882` and voluntary `MOSTI AIGE`), computes exact `Act 378` stamp duty (`0.1%` on service agreements with a minimum of `RM10`, the `RM3,000` a month exemption for employment contracts, `8%` for foreign home buyers, `s. 47A` penalties and `s. 52`), and emits `CapIllusionWitness` proofs when contractual caps sit below statutory ceilings.
9. **Adversarial `.xlsx` Firewall, `Decimal` Formula DAG & Review Copies (`spreadsheet/`):**
   - Executes `xlsx_firewall.py` (`validate_zip_archive_safety`, per-part XML byte ceilings, `hidden`/`veryHidden` sheets, hidden rows/cols, near-white/zero fonts, external links, `vbaProject.bin`, DDE/formula prefixes, bilingual IPI) prior to XML parsing, evaluates `Decimal` formulas in $O(V + E)$ with cycle detection (`SUM`, `AVERAGE`, `MIN`, `MAX`, `IF`, `AND`, `OR`, `ROUND`, `ABS`, `COUNTIF`, `SUMIF`, `VLOOKUP`, cross-sheet refs), reads the header row and the columns by their English or Malay names, and checks six rules (single sales above RM 10,000 in a consolidated e-invoice, one order split over several of its lines, interest by the Rule of 78 or a flat rate where a law bars it, missing PERKESO deductions for gig workers, minimum resale prices, and vendor incident deadlines). The `.xlsx` it returns is a review copy: every figure stays as it was, with the finding and the action needed beside the row. A copy that would differ from the original is refused, not signed.
10. **Post-Signing Obligation Automaton, 16-State Calendar & Contract-as-Code LSP (`runtime/`, `lsp/`):**
   - Compiles executed contracts into up to `10` state-machine deadlines across all `16` Malaysian states/territories (`Act 388 s. 54`: a deadline moves past the weekly holiday, which is Sunday or in some States Friday, and past public holidays, but not past a Saturday; exact hour clocks `2h`/`6h`/`72h`), persists state transitions via optimistic CAS (`OBLIGATION_STORE_BACKEND=memory|sqlite|postgres`) with SHA-256 + Ed25519 `TransitionReceipt` chains, and exports RFC 5545 `.ics` calendars (`Asia/Kuala_Lumpur`).
   - Ships a zero-dependency `Content-Length` JSON-RPC 2.0 Language Server (`lexgraph-lah lsp --stdio`) plus a zero-build VS Code / Cursor extension (`editors/vscode-lexgraph-lah/`) providing UTF-16 incremental sync, real-time `ACT_53`/`ACT_709`/`ACT_854`/`ACT_873`/`ACT_882` diagnostics, hovers with the law and the exposure in ringgit, atomic Quick-Fix `WorkspaceEdit` code actions, `codeLens`, intra-document `definition`, `shutdown` `-32600` compliance, and PII-scrubbed diagnostics.
11. **Z3 Pareto Negotiation Synthesizer, LHDN MyInvois UBL 2.1 3-Way Reconciler & RFC 6962 Merkle Proofs (`v2.1.0`):**
    - **`pareto/` (`< 200` LOC/module):** Solves multi-issue contract negotiations via totally-unimodular `z3.Real` LP (`~10 ms`/profile, `0` tokens) emitting `DEFENSIVE_COUNSEL`, `COMMERCIAL_BALANCED`, and `FAST_CLOSE_MINIMUM_FLOOR` bilingual EN/BM counter-offer packages, optional `.docx` export, and minimal Z3 `unsat_core()` statute blockers when locked demands break Malaysian law.
    - **`myinvois/` (`< 200` LOC/module):** XXE-safe UBL 2.1 JSON/XML parser (`lxml`, `resolve_entities=False, no_network=True, huge_tree=False`) enforcing `Act 53 s. 82C` cutovers (`2024-08-01`–`2026-08-30`), `> RM10,000.00` consolidated (`004`) prohibition, split-invoicing, foreign/gig self-billed triggers, `72h` MYT UIN cancellation windows, exact `Decimal` tax totals, and 3-way Contract ↔ `.xlsx` ↔ UBL reconciliation with `s. 120(1)(d)` fine exposure.
    - **`attestation/merkle*.py`:** RFC 6962 domain-separated (`0x00`/`0x01`) SHA-256 Merkle trees, $O(\log N)$ inclusion proofs, append-only consistency proofs, and Ed25519-signed `SignedTreeHead` embedded in `.lexpack.zip` and verified offline by `verify_cli.py` while keeping tenant sibling manifests opaque.

---

## Quickstart

### Option 1: Local Development with `uv`

```bash
git clone https://github.com/Kearskill/lexgraph-lah.git
cd lexgraph-lah
cp .env.example .env
uv sync --all-extras --dev --frozen
uv run lexgraph-lah
```

### Option 2: Docker Compose

Base stack (API + Arize Phoenix + Neo4j 5):

```bash
cp .env.example .env
# In .env, set AUTH_API_KEYS_JSON or AUTH_MODE for production Docker defaults
docker compose up --build
```

Enterprise profile (adds **Redis 7** for cross-worker PII vault + **PostgreSQL 16** for multi-replica attestation ledger):

```bash
docker compose --profile enterprise up --build
```

### Option 3: Hardened Production Topology (`docker-compose.prod.yml`)

Zero host-exposed DB ports (`postgres` and `neo4j` strictly isolated on `internal: true` `db_net`), unprivileged non-root runtime (`UID 10001`), read-only root filesystem, `cap_drop: ["ALL"]`, `no-new-privileges`, fail-fast secret checks (`:?required`), idempotent startup DDL/constraint bootstrap, and optional Caddy HTTPS termination (`--profile tls`):

```bash
cp .env.prod.example .env.prod
# Populate required secrets in .env.prod (POSTGRES_PASSWORD, NEO4J_AUTH, LEXGRAPH_API_KEYS, JWT_SECRET, LEXGRAPH_ATTESTATION_SEED, PORTFOLIO_WEBHOOK_HMAC_SECRET)
uv run python scripts/verify_prod_config.py
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build
```

### Zero-Bloat Microsoft Word Add-in (`Office.js` + Interactive Simulator)

Serve the Word Task Pane natively from FastAPI sharing `tokens.css` (zero Webpack/React/`node_modules`):

```bash
# Open interactive split-screen simulator locally:
#   http://localhost:8000/word-addin/simulator
# Or generate a sideloadable Office TaskPaneApp manifest.xml bound to your HTTPS host:
uv run python -m lexgraph_lah.ui.word_addin.manifest_cli \
  --base-url https://compliance.example.my \
  --output lexgraph-word-manifest.xml
```

### Gazette Ingestion CLI

```bash
uv run python -m lexgraph_lah.ingestion.gazette_ingestor \
  --input path/to/gazette.json \
  --backend memory
```

### Offline Evidence Bundle Verifier CLI

```bash
uv run python -m lexgraph_lah.attestation.verify_cli \
  --bundle path/to/attestation.lexpack.zip \
  --pubkey path/to/public_key.pem
```

### Crash-Recoverable Portfolio Queue Worker CLI

```bash
uv run python -m lexgraph_lah.portfolio.worker --once
# Or run continuously with stale-lease reaping & per-contract checkpoints:
uv run python -m lexgraph_lah.portfolio.worker --poll-interval 2.0
```

### Zero-Server Contract-as-Code CLI (`SARIF 2.1.0` & `JUnit`) & GitHub Action

```bash
# Baseline-gated directory audit emitting OASIS SARIF 2.1.0:
uv run lexgraph-lah audit ./contracts \
  --as-of 2026-09-15 \
  --territory "All Malaysia" \
  --regimes ACT_709,ACT_854,BNM_RMIT,ACT_877,ACT_694,ACT_712,ACT_758,ACT_599,ACT_378,ACT_53 \
  --baseline-sarif baseline.sarif \
  --format sarif \
  --output lexgraph.sarif \
  --fail-on BREACH

# Multi-document Deal-Room audit, Multi-Round Evasion Diff & Closing Sign-Off gate:
uv run lexgraph-lah deal-room ./deal_packet --as-of 2026-09-15 --format junit --compile-addendum omnibus.docx
uv run lexgraph-lah deal-room ./deal_packet.zip --as-of 2026-09-15 --format lexpack --output deal_packet.lexpack.zip
uv run lexgraph-lah diff-rounds --baseline ./round1 --incoming ./round2 --as-of 2026-12-07 --format sarif --output round_diff.sarif --fail-on-evasion

# Bi-temporal statutory diff, multi-year cutover horizon sweep & offline regulator filing pack:
uv run lexgraph-lah diff-statute --act PDPA-2010-SEC-9-V2 --from 2024-06-15 --to 2026-09-15
uv run lexgraph-lah horizon --file contract.docx --start-date 2026-06-15 --end-date 2027-06-15 --format text
uv run lexgraph-lah regulatory-pack --discovery 2026-09-15T09:30:00+08:00 --role BNM_FINANCIAL_INSTITUTION --format lexpack --output dossier.lexpack.zip

# v2.1.0 Zero-token MYR exposure solver, .xlsx audit/review copy, 16-state obligation automaton, Pareto, MyInvois & LSP:
uv run lexgraph-lah exposure --file contract.txt --as-of 2026-09-15 --tcv-myr 500000 --format json
uv run lexgraph-lah xlsx-audit pricing_schedule.xlsx --as-of 2026-09-15 --review-out reviewed.xlsx --format sarif
uv run lexgraph-lah obligations --action compile --db obligations.sqlite --territory Johor --ledger-id L-01 --format ics --output schedule.ics
uv run lexgraph-lah pareto --file contract.txt --as-of 2026-09-15 --tcv-myr 500000 --format markdown
uv run lexgraph-lah myinvois-audit --invoice ubl.json --contract contract.txt --schedule pricing.xlsx --as-of 2026-09-15 --format sarif
uv run lexgraph-lah lsp --stdio
# VS Code / Cursor zero-build extension: open/sideload ./editors/vscode-lexgraph-lah/
```

Run `uv run lexgraph-lah --help` for every command. `audit`, `deal-room` and `diff-rounds` exit with `0` when the gate passes, `1` when findings reach the gate, and `2` when the command could not run (for example, an unknown command or no contracts found).

The same gate is available as a GitHub Action in any repository. It installs its own Python and dependencies:

```yaml
jobs:
  contract-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # only for upload-sarif
    steps:
      - uses: actions/checkout@v4
      - uses: <owner>/lexgraph-lah/.github/actions/lexgraph-contract-gate@main
        with:
          paths: contracts # space- or newline-separated
          fail-on: BREACH # or NONE to report only
          upload-sarif: "true" # show findings under Security > Code scanning
```

---

## API Contracts & MCP Tool Catalog

### REST, SSE & Async Portfolio Endpoints

| Endpoint | Method | Purpose |
| :--- | :--- | :--- |
| `/compliance/check` | `POST` | Runs 5-node multi-regime audit with Clause-AST cache lookup, opt-in `contract_end_date` stateless cutover horizon sweep, tenant budget enforcement, and `audit_session_id` PII vaulting. |
| `/compliance/stream` | `POST` | Streams live SSE (`text/event-stream`) events (`node_update`, `abstention_gate`, `finops_tick`, `complete`). |
| `/compliance/upload` | `POST` | Multipart `.docx`, `.pdf`, `.txt`, or `.xlsx` upload with pre-AST firewall (`doc_firewall` + `xlsx_firewall`), `<w:tbl>` / formula-DAG / OCR handling, and shared PII vaulting. |
| `/compliance/export-docx` | `POST` | Streams Track-Changes `.docx` with cross-worker PII re-hydration (`audit_session_id`) and Ed25519 headers. |
| `/api/v1/exposure/calculate` | `POST` | Zero-token `Decimal` solver computing MYR liability caps, FX conversions, point-in-time statutory fines, `Act 378` stamp duty (`s. 47A`/`s. 52`), `Act 136 s. 75` LAD risk, & `CapIllusionWitness` proofs. |
| `/api/v1/spreadsheet/remediate-xlsx` | `POST` | Zero-token multipart `.xlsx` firewall, formula DAG and schedule checks. `format=json` returns the findings, `xlsx` and `lexpack` a review copy with unchanged figures and the findings beside them (tenant PII rehydration). |
| `/api/v1/runtime/obligations/compile` | `POST` | Compiles and persists a tenant-isolated 16-territory post-signing `ObligationAutomaton` ledger (`memory\|sqlite\|postgres`). |
| `/api/v1/runtime/obligations/{ledger_id}/events` | `POST` | Advances an `ObligationAutomaton` ledger via CAS (`expected_version`, `409` on conflict), returning hash-chained + Ed25519 `TransitionReceipt`. |
| `/api/v1/runtime/obligations/{ledger_id}/calendar.ics` | `GET` | Exports deterministic RFC 5545 `.ics` calendar (`TZID:Asia/Kuala_Lumpur`) with `Act 388 s. 54` rollover metadata. |
| `/api/v1/negotiation/diff-docx` | `POST` | Zero-token counterparty OOXML track-changes & comment-thread negotiation critic returning `CounterpartyRedlineDiff` + attestation. |
| `/api/v1/negotiation/compile-counter-docx` | `POST` | Zero-token round-trip `.docx` compiler (`<w:del>`/`<w:ins>` + `word/comments.xml` + tenant playbook + strict PII re-hydration + Ed25519). |
| `/api/v1/deal-room/sample-packet` | `GET` | Returns canonical Malaysian Cloud & 5-doc FinTech Deal Packets for UI/CLI verification. |
| `/api/v1/deal-room/round-diff-preset` | `GET` | Returns FinTech/Corporate Guarantee Round 1 vs Round 2 evasion & BO convergence preset. |
| `/api/v1/deal-room/verify` | `POST` | Zero-token multi-document Deal-Room Coherence Verifier (`2..15` instruments, MUS `ConflictWitness`, optional `previous_packet_id` round linkage) & tenant persistence. |
| `/api/v1/deal-room/diff-rounds` | `POST` | Zero-token Multi-Round Deal-Room Convergence, Evasion Witness Critic (`CROSS_DOCUMENT_EVASION`), `ConcessionMargin`, & `SignOffMatrix` solver (JSON IDs/docs or multipart `.zip`/`.docx`). |
| `/api/v1/deal-room/upload-zip` | `POST` | Zero-token raw `.zip` Deal-Room upload (`.docx`, `.pdf`, `.txt`, `.xlsx`) with zip-bomb/traversal firewall, deal-wide shared PII scrubbing, and `format=json\|lexpack` output. |
| `/api/v1/deal-room` | `GET` | Lists tenant-scoped persisted Deal-Room packets with pagination (`limit`, `offset`). |
| `/api/v1/deal-room/{packet_id}` | `GET` | Retrieves a tenant-scoped persisted `DealRoomPacketRecord` & coherence report. |
| `/api/v1/deal-room/{packet_id}/history` | `GET` | Returns chronological multi-round packet lineage isolated to caller `tenant_id`. |
| `/api/v1/deal-room/{packet_id}/compile-omnibus-addendum` | `POST` | Compiles deterministic bilingual EN/BM Omnibus Remediation Addendum `.docx` (`lxml` + Ed25519 + PII rehydration). |
| `/api/v1/deal-room/{packet_id}/compile-signoff-memo` | `POST` | Compiles deterministic bilingual EN/BM Closing Sign-Off Gate Memorandum (`format=json\|docx\|lexpack` + `doc_firewall` + tenant PII rehydration). |
| `/api/v1/deontic/envelope` | `GET` | Zero-token `DeonticEnvelopeResolver` returning strictest bounds, `VOLUNTARY_GUIDELINE` separation, and `recipient_obligations`. |
| `/api/v1/deontic/incident-playbook` | `POST` | Zero-token multi-regulator incident timeline compiler (`UTC` + `Asia/Kuala_Lumpur`, `Act 388 s. 54`) + SLA cascade warnings. |
| `/api/v1/deontic/regulatory-pack` | `POST` | Zero-token Regulator Notification & Closing Readiness Pack compiler (`format=json\|docx\|lexpack`) with tenant-scoped PII rehydration & Ed25519. |
| `/api/v1/lineage/diff` | `GET` / `POST` | Zero-token bi-temporal statutory diff across `AMENDED_BY` and `REPEALED_BY` chains. |
| `/api/v1/lineage/delta-audit` | `POST` | Zero-token Contract Delta-Audit detecting newly commenced statutory/gazette regressions. |
| `/api/v1/crosswalk/{node_id}/divergence` | `GET` / `POST` | Compares the English and Malay summaries of a provision, or two texts you send (Act 32 s. 6 says which counts). |
| `/api/v1/compliance/scan` | `POST` | Deterministic pre-flight PII-scrubbed Act 709 gap scanner. |
| `/api/v1/research/point-in-time` | `POST` | 4-stage bilingual point-in-time research with 7-tier court/statute breakdown. |
| `/api/v1/portfolio/blast-radius` | `POST` | Zero-token synchronous Gazette Blast-Radius Scanner (`<= 50` contracts). |
| `/api/v1/portfolio/jobs` | `POST` | Submits async portfolio job (`202` new / `200` `Idempotency-Key` replay / `409` conflict) with durable leases, checkpoints, & webhooks. |
| `/api/v1/portfolio/jobs/{job_id}` | `GET` | Polls tenant-scoped async portfolio job progress, lease metadata, `cache_hits`/`cache_misses`, and webhook telemetry. |
| `/api/v1/portfolio/dlq` | `GET` | Lists tenant-scoped `DEAD_LETTER` portfolio jobs (`admin` role only). |
| `/api/v1/portfolio/jobs/{job_id}/requeue` | `POST` | Requeues a `DEAD_LETTER` or `FAILED` portfolio job (`admin`/`auditor`). |
| `/api/v1/retrieval/search` | `GET` | Bilingual statutory span search with 5-tier authority reranking, territorial scope filter, and `0.78` abstention gate. |
| `/api/v1/retrieval/explain` | `POST` | Bilingual hybrid `BM25F + Subword/Dense + RRF (k=60)` retrieval explainability (`viewer`/`auditor`/`admin`). |
| `/api/v1/hitl/reviews` | `POST` | Records PII-scrubbed counsel HITL adjudication (`ACCEPT_REDLINE`, `MODIFY_REDLINE`, `REJECT_FALSE_POSITIVE`, `ESCALATE_TO_COUNSEL`) signed in Ed25519 ledger (`auditor`/`admin`). |
| `/api/v1/hitl/playbook` | `GET` | Lists active tenant-isolated 3-tier Precedent Playbook rules & cache-busting `playbook_digest` (`viewer`/`auditor`/`admin`). |
| `/api/v1/hitl/playbook/promote` | `POST` | Promotes HITL review or custom fallback into 3-tier Tenant Playbook enforcing `422 STATUTORY_FLOOR_VIOLATION` (`auditor`/`admin`, admin waiver logged). |
| `/api/v1/hitl/export-jsonl` | `GET` | Exports tenant-scoped PII-free counsel adjudications as deterministic JSONL golden regression cases (`admin`). |
| `/api/v1/negotiation/pareto-frontier` | `POST` | Zero-token Z3 Pareto multi-issue counter-offer synthesizer returning 3 compliant EN/BM packages or minimal `unsat_core()` statute blockers (`auditor`/`admin`). |
| `/api/v1/myinvois/reconcile` | `POST` | Zero-token LHDN MyInvois UBL 2.1 JSON/XML validator & 3-way Contract ↔ `.xlsx` ↔ UBL `Decimal` reconciler (`auditor`/`admin`). |
| `/api/v1/attestation/tree-head` | `GET` | Returns Ed25519-signed RFC 6962 `SignedTreeHead` checkpoint (`viewer`/`auditor`/`admin`). |
| `/api/v1/attestation/{manifest_id}/merkle-proof` | `GET` | Returns tenant-isolated $O(\log N)$ RFC 6962 Merkle inclusion proof containing only opaque sibling hashes (`viewer`/`auditor`/`admin`). |
| `/api/v1/attestation/public-key` | `GET` | Returns Ed25519 PEM/raw public key and SHA-256 fingerprint for offline attestation verification. |
| `/api/v1/attestation/{manifest_id}` | `GET` | Retrieves an immutable hash-chained & Ed25519-signed `AttestationLedgerRecord`. |
| `/api/v1/attestation/{manifest_id}/bundle` | `GET` | Streams a deterministic air-gapped `.lexpack.zip` evidence bundle (`include_docx=true` supports tenant-isolated DOCX attachment). |
| `/api/v1/attestation/verify` | `POST` | Cryptographically verifies digest, `as_of_date`, citations, SHA-256 chain, and Ed25519 signature. |
| `/api/v1/finops/tenant-usage` | `GET` | Returns tenant-scoped cumulative USD/MYR FinOps telemetry, cache hits, fallback runs, and budget guardrail status. |
| `/api/v1/security/scan` | `POST` | Zero-token OOXML `.docx` / `.pdf` / raw-text IPI, Unicode bidi/zero-width/homoglyph, `comments.xml`/`footnotes.xml`, and zip-bomb firewall scanner. |
| `/word-addin/manifest.xml` | `GET` | Dynamically templated Office `TaskPaneApp` (`VersionOverridesV1_0`, `ReadWriteDocument`) sideload manifest. |
| `/word-addin/taskpane` | `GET` | Compact `350px` Word task pane with `Audit Findings` & `Clause Library` tabs and SSE progress. Changes are always tracked, which needs a version of Word that supports `WordApi 1.4`. |
| `/word-addin/safe-harbor-clauses` | `GET` | Returns curated bilingual EN/BM Safe-Harbor Statutory Clauses filterable by regime code. |
| `/word-addin/simulator` | `GET` | Split-screen browser Word Simulator (paper contract canvas + margin comments rail + `350px` task pane). |
| `/mcp` | `POST` | Streamable HTTP JSON-RPC 2.0 MCP server (`28` tools including `synthesize_pareto_counteroffers`, `reconcile_myinvois_artifacts`, `verify_merkle_inclusion_proof`, `get_attestation_tree_head`, `calculate_quantitative_exposure`, `audit_xlsx_schedule`, `compile_obligation_automaton`, `advance_obligation_event`, `diff_deal_room_rounds`, `resolve_signoff_matrix`, & `verify_deal_room_coherence`; stdio via `python -m lexgraph_lah.mcp.jsonrpc --stdio`). |

---

## Institutional UI Previews & Visual Regression Gate

- **Master Multi-View Overview Composite:** [docs/ui-preview/00-full-overview-composite.png](./docs/ui-preview/00-full-overview-composite.png)
- **Deal-Room Precedence & Flow-Down Coherence Proof:** [docs/ui-preview/07-deal-room-coherence.png](./docs/ui-preview/07-deal-room-coherence.png)
- **Word Add-in Clause Library Proof:** [docs/ui-preview/08-word-safe-harbor-studio.png](./docs/ui-preview/08-word-safe-harbor-studio.png)

```bash
# Run CI Anti-Vibe Geometry (Layer A) + Retina Golden Diff Gate (Layer B):
uv run --with playwright --with pillow python scripts/visual_regression.py
# Regenerate golden baselines cleanly after intentional UI changes:
uv run --with playwright --with pillow python scripts/visual_regression.py --update-baselines
```

---

## Testing, Evaluation & Determinism Benchmark

### 1. Run Quality Gates

```bash
uv run ruff check src tests evals scripts
uv run ruff format --check src tests evals scripts
uv run mypy src tests evals
HYPOTHESIS_PROFILE=marathon uv run pytest -q
uv run python scripts/mutation_gate.py
uv run python scripts/verify_prod_config.py
```

### 2. Run the 165-Scenario Determinism, Oblique Stress & 7-Way Ablation Benchmarks

```bash
uv run python -m evals.run_benchmark --mode mock --trials 5
# Full 165-Scenario x 5-Trial (825-Run) + Oblique Calibration + 7-Way Ablation Matrix (writes docs/BENCHMARK_REPORT.md):
uv run python -m evals.run_benchmark --suite all --mode mock --trials 5 --ablation
# Include HITL-exported golden JSONL regression cases:
uv run python -m evals.run_benchmark --suite all --mode mock --trials 5 --extra-jsonl hitl_golden.jsonl
# Live Gemini evaluation (writes JSON & Markdown artifacts to evals/results/):
uv run python -m evals.run_benchmark --mode live --trials 3
```

See [docs/BENCHMARK_REPORT.md](./docs/BENCHMARK_REPORT.md) for the live-generated `165`-scenario / `825`-run tables, `ECE`/`Brier`/`Recall@K` sweep, and 7-way ablation deltas.

| Metric | Observed (`--suite all --mode mock --trials 5`) | SLA Target | Status |
| :--- | :--- | :--- | :--- |
| **Scenarios x Trials** | `165 scenarios x 5 trials (825 runs)` | `>= 18 scenarios` | PASS |
| **Determinism Consistency (%)** | `100.00%` | `100.00%` | PASS |
| **Cross-Trial Verdict Stability (%)** | `100.00%` | `100.00%` | PASS |
| **Verdict Accuracy (%)** | `100.00%` | `>= 95.00%` | PASS |
| **Verbatim Citation Grounding (%)** | `100.00%` | `100.00%` | PASS |
| **Counterfactual Retry Recovery Rate (%)** | `100.00%` | `>= 95.00%` | PASS |
| **Citation Hallucinations Rejected** | `5` | `Audited` | PASS |
| **Abstention Precision (%)** | `100.00%` | `100.00%` | PASS |
| **Temporal Context Recall (%)** | `100.00%` | `100.00%` | PASS |
| **Temporal Contamination Rate (%)** | `0.00%` | `0.00%` | PASS |
| **Latency p50 / p95 (ms)** | `1.32 ms / 94.51 ms` | `< 5000.00 ms` | PASS |
| **Mean Tokens per Audit** | `104.2 tokens` | `< 15000 tokens` | PASS |
| **Mean Cost per Audit (USD & MYR)** | `$0.000026 USD / RM 0.000115 MYR` | `< $0.005000 USD` | PASS |

| Ablation Variant (`165 x 5 = 825 runs` + `18` oblique) | Verdict Acc (%) | Temporal Contam (%) | Abstention ECE | Brier Score | Recall@5 | MRR |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `full_system` | `100.00%` | `0.00%` | `0.0071` | `0.0001` | `1.0000` | `1.0000` |
| `no_temporal_filter` | `70.30%` (`-29.70`) | `41.82%` (`+41.82`) | `0.0072` (`+0.0001`) | `0.0001` (`+0.0000`) | `1.0000` (`+0.0000`) | `0.8718` (`-0.1282`) |
| `lexical_only_no_rrf` | `95.15%` (`-4.85`) | `0.00%` (`+0.00`) | `0.3911` (`+0.3840`) | `0.1732` (`+0.1731`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) |
| `no_deontic_lattice` | `95.15%` (`-4.85`) | `0.00%` (`+0.00`) | `0.0071` (`+0.0000`) | `0.0001` (`+0.0000`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) |
| `no_precedence_dag` | `93.33%` (`-6.67`) | `0.00%` (`+0.00`) | `0.0071` (`+0.0000`) | `0.0001` (`+0.0000`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) |
| `no_exposure_cap_solver` | `92.73%` (`-7.27`) | `0.00%` (`+0.00`) | `0.0071` (`+0.0000`) | `0.0001` (`+0.0000`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) |
| `no_cross_artifact_reconciler` | `87.88%` (`-12.12`) | `0.00%` (`+0.00`) | `0.0071` (`+0.0000`) | `0.0001` (`+0.0000`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) |

---

## Governance & License

- See [SECURITY.md](./SECURITY.md) for threat boundaries, PII handling, Ed25519 verification, and vulnerability disclosure.
- See [CONTRIBUTING.md](./CONTRIBUTING.md) for adding Malaysian statutes/`P.U.` gazettes and bilingual test cases.
- See [CHANGELOG.md](./CHANGELOG.md) for release history.
- Released under the [MIT License](./LICENSE). Copyright (c) 2026 Kearney Leith Julius.

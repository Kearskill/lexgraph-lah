# Changelog

All notable changes to `lexgraph-lah` are documented in this file using [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) conventions.

## [Unreleased]

### Fixed
- **PDPA commencement dates:** The amended s. 9 and direct processor liability (s. 5(1A), up to RM 1,000,000) now apply from `2025-04-01`, and the DPO and breach-notification duties (ss. 12A and 12B) from `2025-06-01`, as gazetted in `P.U. (B) 522/2024`. All of them previously applied from `2025-01-01`. No engine now claims one of these duties, or the 72-hour limit, on an earlier date.
- **72-hour limit:** Now attributed to Commissioner's Circular No. 2/2025. Section 12B itself says "as soon as practicable".
- **Personal data law:** Every PDPA provision was rewritten from the official English and Malay texts, with quotations and page numbers. Circular No. 1/2025 (data protection officers), Circular No. 2/2025 (breach notification) and the cross-border guideline now carry their real names. A transfer impact assessment is an option, not a duty.
- **Bank Negara Malaysia:** A financial institution must report a confirmed cyber incident within **2 hours** (Business Continuity Management, para. 10.5). The corpus said 1 hour and cited a paragraph of RMiT that says something else. The rules on encryption keys, sub-contractors, audits and compensation now cite the documents that contain them.
- **Financial Services Act:** Permitted disclosures are in Schedule 11, not Schedule 14. RM 10 million and five years are maximum penalties, not duties.
- **Business laws:** The provisions on tax, stamp duty, gig work, consumer credit, hire purchase, competition, corruption, company owners, consumer contracts, government procurement, cross-border insolvency and shared government data were rewritten from the official texts, with quotations and page numbers. Several rules had no basis: Act 873 s. 35 does not ban the Rule of 78 (for buy now, pay later the SKP Conduct Standards do, since 5 June 2026), the Competition Act has no s. 64A, and the RM 200,000 limit under Act 877 was read the wrong way round.
- **Cyber and online safety laws:** Rewritten from the official texts with quotations and page numbers. The Cyber Security Act's incident and audit duties bind designated NCII entities, not their suppliers, and nine named companies are exempt from the whole Act. The Online Safety Act has no 24-hour report to MCMC; reports by users are acknowledged within 1 hour and assessed within 12. Social media is for users of 16 or older.
- **Cybercrimes Act 2026 [Act 889]:** It was still treated as a Bill that starts on 1 March 2027, a date nobody has set. It was gazetted on 11 December 2026 and has no start date. The Computer Crimes Act 1997 applies until then, and clauses are now checked against it: access without authority, and logins such as MyDigital ID passed on to others. The law code `CYBERCRIMES_BILL_2026` is now `ACT_889` (the old name still works), and the setting is `ACT_889_COMMENCEMENT_DATE`. The old setting is ignored.
- **New clause checks:** A working week of more than 45 hours, a ban on competing after the contract ends, no access to the courts or less time to sue, agreed damages that nobody may question, security service records kept under six years, evidence destroyed or kept from investigators, social media open to children under 16, and reports of harmful content that are ignored.
- **Legal deadlines that end on a Saturday:** They were moved to the next Sunday or Monday, one or two days too late. The Interpretation Acts exclude only the weekly holiday (Sunday, or Friday in some States) and public holidays. In a period of up to six days those holidays are now left out of the count, as the Act says.
- **Working hours:** The weekly limit in Sabah and Sarawak is 45 hours since 1 May 2025, not 48. The Employment Act also covers Labuan, which was said to have a labour law of its own.
- **Contract law:** Section 75 of the Contracts Act is quoted in full: the named sum is a ceiling, and actual loss need not be proved. Sections 24, 28, 29 and 74 are new (unlawful objects, restraint of trade, access to the courts, remote loss).
- **Which language counts:** The rule was cited as section 63 of the Interpretation Acts, which says something else. It is section 6 of the National Language Acts 1963/67 [Act 32]: the Malay text of a law counts unless the English text has been prescribed for it. The API field `act_388_authority_basis` is now `authority_basis`. A "difference" between the English and Malay texts of Penal Code s. 420 was a mistake in our own Malay summary.
- **AI guidelines:** The national AI guidelines are voluntary and do not refer to the Personal Data Protection Act. The electronic commerce entry no longer claims a duty to keep consent traceable, which the Act does not contain.
- **Stamp duty:** Service agreements were charged five times the real duty (0.5% instead of 0.1%). Homes bought by foreigners cost 4% in 2024 and 2025, and 8% since 2026. The late penalty is waived for agreements signed from 2023 to 2025 and stamped by 31 December 2026. A Labuan contract is no longer treated as exempt.
- **Laws that have not started:** A law that is published but has no start date, such as the Government Procurement Act 2026, gives a notice. It is never counted as a breach or a fine.
- **Business clauses:** 62 rules now read clauses by what they say, in English and Malay, and report every clause that breaks them. Before, fixed phrases missed other wordings, only the first clause was reported, and a clause that forbids bid rigging was flagged as bid rigging.
- **Laws that were left out:** A contract check that names no laws now uses every law that fits the text. It used only the PDPA, so a problem under any other law was missed. The Word pane and the workbench do the same for your own text; the workbench samples keep their own laws.
- **Contract check that gave up:** It returned no findings when its search did not recognise the subject, for example a bid-rigging clause. A clause that the rules can read is now always checked, and a clean result names the laws that were checked.
- **e-Invoices:** The RM 10,000 limit applies to each sale, so two smaller sales on one day are no longer called an artificial split. "RM1.5 million" was read as RM 1.50. An amount that cannot be read is refused instead of counted as zero.
- **Mistyped law names:** A check for a law that does not exist, such as `--regimes ACT_7O9`, ran against no law, so it could report a pass. Unknown names are now refused: exit code `2`, HTTP `422` or an MCP error. The editor then checks every law that fits.
- **Good practice:** Missing anti-corruption or AI safeguards were reported as breaches, although no law asks for them. They are now advice.
- **Late breach notices:** A deadline in the same sentence as an invoice, payment or backup term was missed.
- **Exposure:** Overcharged interest under the Rule of 78 is shown on its own and no longer added to the fines. Fines under the Cyber Security Act count only if the contract concerns critical infrastructure. The editor, the workbench and the MCP tool no longer assume a contract value of RM 500,000: a cap in per cent has no amount until you give the value. Agreed damages payable "without proof of loss" or "not as a penalty" are no longer flagged, because section 75 allows them.
- **Costs:** The offline check invented token counts, so reports, signed records and tenant budgets showed costs for a model that was never called. It now reports zero. Live calls are priced by the model that is really used, not by the name of its tier.
- **PDPA scan:** `compliance_score_pct` is empty when no rule applied to the text. It said 100 % then, or 0 % for a text without personal data.
- **Deal room:** Digits such as "RM 129,000" in a sub-processor's contract counted as a clause on section 129, and "864" in a phone number as one on Act 864, so missing terms were not reported.
- **Contract files:** `exposure`, `pareto` and `myinvois-audit` read a Word file or a PDF as plain text and reported on the garbage. They read both properly now. Old Word files (`.doc`), RTF files and files with a password are refused with a clear message instead of being checked as garbage, also inside ZIP packets, where they were left out without a word. A check of a folder names the documents it could not read. Text files saved as UTF-16 by Windows Notepad are read correctly.
- **Counter-offers:** The optimiser failed on contracts such as "Notification of termination requires 60 days" and took that for the time to report incidents. It now uses the main clause reader and the real daily rate for delay. The report lists every figure that neither the request nor the text gave under `assumptions`, among them the contract value of RM1,000,000.
- **Models:** Google retired `gemini-2.5-flash` and `gemini-2.5-pro` on 1 December 2026 and lets `gemini-3.5-flash-lite` and `gemini-3.8-flash` answer their calls. Those two are now the defaults, with their own prices, and are no longer sent a `temperature`, as Google asks. Signed records name the model that really answered, or `deterministic-rules-zero-token` when none was asked. If your `.env` names the old ones, change `MODEL_NAME`, `LEXGRAPH_MODEL_FAST` and `LEXGRAPH_MODEL_REASONING`.
- **Signed statements:** They said "verified" whatever they cited. They now say so only if every cited provision is in the legal corpus.
- **Sector rules:** Rules for banks, critical infrastructure and public-sector data count only if the contract concerns that sector. A bank guarantee or a "business day" does not make a contract a banking contract.
- **Incident pack and dossier:** They drafted notices with invented facts and stated deadlines that no law sets. They now contain only the notices and deadlines that bind the chosen party, mark unknown facts as blanks, and say when each notice is needed.
- **Deal-room addendum:** Changes only the terms that the conflicts call for, lists only the laws that were checked, and settles both sample packets. A liability cap below RM 1,000,000 is no longer called a breach of the PDPA.
- **Clause library:** The ready-made clauses were rewritten from the sources and say whether the law asks for them or they are good practice.
- **Fines:** The table of maximum fines cites the provision and date of each amount for Acts 709, 758, 854 and 866.
- **Citations:** Read "Act 709 s. 12B" and "Akta 709 s. 12B" instead of internal codes such as `SEC-12B`.
- **Questions about two laws:** Are answered from both.
- **Removed authorities that could not be traced to any official source:** three court decisions (`CASE-HC-2021-004`, `CASE-COA-2024-002`, `CASE-FC-2025-001`), `P.U. (A) 342/2024` and `P.U. (B) 512/2024`.
- **Offline contract check:** Clauses are judged by what they say, not by their number. An ordinary clause numbered 8.1, 8.2, 4.2 or 4.3 is no longer reported as a violation, and a harmful clause is reported once, under its own number.
- **One reader for every engine:** The contract check, `audit`, the PDPA scanner, the negotiation critic, the counter-draft, the editor, the SLA cascade, deal rooms, the Word verifier and the house playbook now read clauses through one sentence-by-sentence reader (EN and BM) and one judge, so they agree. They used to match fixed phrases: most harmful clauses in other words were missed, and the editor and the playbook flagged about half of all ordinary ones, such as "payment within 30 days".
- **New findings:** Refusing to report an incident, keeping data for ever, disclosure without consent, unencrypted storage, transfers abroad without a safeguard, refusing a data protection officer, and late or no notice to the people affected.
- **Periods in words:** "twenty-one (21) days" was read as 1 day. Compound number words now read correctly in English and Malay.
- **PDPA scanner:** Declines to score a document that says nothing about personal data, reports omissions only for privacy notices, and no longer cites s. 130 for a company that sells its own customers' data (ss. 6 and 8 apply).
- **Editor:** Fixes change only the words at fault, in the language of the clause. Sector limits (BNM RMiT, Act 854) apply where the contract names the sector, a contract without a liability cap is no longer reported as a "cap illusion", and clauses without findings read "no issues found", not "compliant".
- **SLA cascade:** No longer reassures when a contract gives no deadline, and reports a vendor that refuses to give notice.
- **House playbook:** A saved position is used only for clauses of its own kind and only while the law in force allows it, and it goes into the draft without the `[Tenant Playbook ...]` tag.
- **Counter-drafts:** Written in the language of the clause. Statutory text now goes into the margin comment. Only the late period, the sentence or the list item with the problem is changed, not the whole paragraph, and formatting, comments and fields around it stay. The draft no longer contains internal instructions in place of a clause, and its comments no longer show the other side playbook ids and tiers. A protective clause that the other side deleted is put back.
- **Word files that did not open:** Rewriting a file renamed its XML prefixes, and Word refuses such a file. Prefixes now stay as they were.
- **Exported redline:** The Word file is now the contract itself, paragraph by paragraph, with tracked changes on the words at fault and a plain comment for each finding. A finding whose quotation is not in the contract becomes a comment and never changes the text. Counsel's decisions to reject or change a finding are followed.
- **Workbench showed errors as an all-clear:** When the check failed (too many requests, not signed in, server error), the page said "LOW RISK, NO CONFLICT FOUND". It now says "NOT CHECKED" and gives the reason. A failed download is no longer saved as a Word file.
- **Comparing two pasted versions:** Clauses are matched by their words. One inserted clause made every later clause look changed.
- **Hidden text in Word files:** Found where a style, the theme, a table cell or the page background hides it, also inside text boxes. `w:webHidden`, which only affects web layout, is no longer reported.
- **Word add-in changed the wrong text:** "Apply" replaced whatever was selected at that moment, untracked in older versions of Word, and a comment could end up as text in the contract. With nothing selected, the add-in checked a built-in sample clause. It now finds the checked paragraph again, compares it character by character, and makes tracked changes to the words at fault only, or refuses and says why. The user's change-tracking setting is put back afterwards. This has been tested against a stand-in for Word's interface, not yet in Word itself.
- **Word add-in and errors:** A failed check left the findings of the last one on the screen. It now says "Not checked" and gives the reason.
- **Word add-in on servers that need a key:** The add-in had no way to send one, so it could not be used in production. It now asks for it.
- **Word add-in exposure figures:** Were worked out from an invented contract value of RM 500,000. They now need the value from the user.
- **Yesterday's law after midnight:** A check without a date could be answered from the result of the day before.
- **SARIF:** `fixes` give exact positions, and only for text files, where they can be applied.
- **Spreadsheet audits no longer change your figures:** The "remediated" workbook overwrote breaching values so that the scanner passed (amounts above RM 10,000 became 9,500.00, late deadlines became 4 hours, PERKESO rates became 1.25%, order numbers got a suffix) and then signed the result. The tool now returns a review copy: every value stays as it was, and the finding and the action needed stand beside the row. A copy that differs from the original is refused.
- **Spreadsheet findings:** The header row is found below titles, columns are recognised by whole English or Malay words, and dates and percentages are read as shown. A loan on a reducing balance is no longer reported as Rule of 78, nor are a response-time SLA, a motor's RPM or a set of consolidated accounts. Findings no longer repeat identity card numbers.
- **Hidden text in spreadsheets:** White text on a dark cell is no longer treated as hidden; text in the colour of its own cell is.
- **Personal data that was not masked:** Identity card numbers without dashes (`880101145521`), with spaces, slashes or long dashes, and phone numbers such as `+60 12-345 6789`, `(03) 1234 5678` or `082-123 456` went to the model, the logs and the reports unmasked. They are now masked, as are labelled old, police and army numbers, foreign passports and payment cards. Names and postal addresses are still not masked.
- **Slow input:** A text such as `a.a.a.a…` kept the PII scrubber busy for a time that grew with the square of its length (2 s for 40,000 characters). It now takes milliseconds, and ordinary texts take about half as long as before.
- **More slow input:** A long run of spaces, dots or digits kept the contract check, the editor and the privacy notice check busy for minutes. They now take about a second for 20,000 characters.
- **Downloads:** File names with quotes or in other scripts no longer cause an error, and an invalid date or amount in an upload is answered with `422` instead of `500`.
- **CI:** The test job installs the browser that the end-to-end test needs. Without it, the job failed in every run since that test was added on 1 December 2026, and the mutation gate behind it never ran.
- **Mutation gate:** Stops when a test already fails without any mutation. Every mutant used to count as caught in that case.
- **Keyword checks:** Match whole words. "On becoming aware of a delay" is no longer read as an insolvency clause (`COMI`), nor "permitted" as BNM RMiT.
- **Speed:** An offline contract check takes about 15 ms instead of 250 ms: it no longer builds a Gemini client it does not use.
- **Production installs:** `httpx` and `z3-solver` are now runtime dependencies, `docker-compose.prod.yml` installs the database drivers it needs, and requests no longer wait for an unreachable trace collector.
- **CLI:** `pareto`, `myinvois-audit`, `--help` and mistyped commands no longer start the web server. An audit that finds nothing to scan exits with `2` instead of passing.
- **GitHub Action:** Works from any repository, accepts several paths, and fails when the audit cannot run.
- **Search and research:** A question that names an Act or a section is answered from that law as it stood on the date, or declined. `Section 40 Act 709` no longer returns other sections, `Section 12B PDPA` in 2024 no longer returns later law, and naming the PDPA no longer makes all its sections look equally relevant. Both endpoints now use the hybrid ranking engine.
- **Search results:** Each provision is listed once, in the language of the question. A search for five results used to show the same provision in English and in Malay.
- **Comparing two rounds:** A changed clause with several problems was reported with the first one only. It now shows all of them, and the gravest sets the level. The suggested wording is split into its English and Malay parts.
- **Clauses of real contracts:** Contracts are split at the numbers their clauses have ("5.1 Fees", "6. Term", "Article IV"), not only at headings with a colon. Before, most long contracts were read as one or two clauses, and a finding could quote the whole contract. A sub-clause is read under its heading.
- **Word contracts:** Automatic numbers, which Word does not keep in the text, are worked out, so clauses carry the numbers you see in Word.
- **Overrides:** "Notwithstanding anything to the contrary" is reported only when the sentence takes away duties about data or incidents, or all duties. An ordinary exclusion of indirect loss no longer counts.
- **Long contracts in the editor:** The editor reacts faster to an edit, and in contracts with more than 40 clauses only those with findings are marked.
- **Webhooks:** The host name of a webhook is looked up once. It used to be looked up again after the check, so a name server could give a harmless address first and one inside your network next. Redirects are not followed, and a proxy named in the environment is no longer used.
- **Keys and tokens:** An API key with a mistyped role used to get an auditor's write access. It is now refused, and the server logs the mistake when it starts. A JWT without an expiry is refused.
- **Workbench buttons:** An id with a quote in it could run code of its own in the workbench. Ids are now quoted safely.
- **Bad input:** Broken JSON, dates, amounts, e-invoices and damaged Office files get HTTP 422 and a plain message instead of HTTP 500.
- **Deal-room uploads:** Two rounds can be uploaded from a browser. The server used to find no files in the form.
- **MyInvois:** A schedule that is not a workbook, a PDF contract and an empty request are refused. They were reported as compliant.
- **Server:** It goes on answering while a long contract is checked. Requests larger than 50 MB get HTTP 413; `MAX_REQUEST_BYTES` changes the limit.
- **Tracing:** Containers send traces too. An empty `PHOENIX_COLLECTOR_ENDPOINT` turns tracing off.
- **Production compose file:** It passes on all settings that `.env.prod.example` documents and keeps deal rooms and obligations in PostgreSQL. `PORTFOLIO_WEBHOOK_HMAC_SECRET` is now required.
- **Package:** It is marked as typed, and the health check in `docker-compose.yml` works.
- **Embedding service outages:** When the configured embedding service fails, search ranks with the built-in offline embedder for a minute instead of returning an error.
- **Bilingual lexicon:** Terms match whole words, so "permit" is no longer read as BNM RMiT, nor "jaminan" (guarantee) as hours.
- **Regime labels:** The Penal Code, the Federal Constitution and *Cubic Electronics* are no longer labelled as PDPA provisions.

### Changed
- **Default date:** Without a date, everything is checked against the law of today in Malaysia. Commands, endpoints, the editor, the GitHub Action and both interfaces used fixed dates in March, June or September 2026.
- **Usage errors:** A mistyped date, amount or territory, and input that cannot be read, end with a one-line message and exit code `2`. They ended with a traceback and `1`, which means "findings". An e-invoice without an issue date is refused.
- **Laws checked by default:** Commands and endpoints that are given no laws check every supported law that fits the contract, or the laws of the party's role. `regulatory-pack` needs `--discovery`.
- **Renamed identifiers:** Provisions, duties and pack items for BNM, the FSA and the PDPA have new ids, for example `BNM-BCM-10-5-V1`, `INCIDENT_BNM_2H` and `PDPD-72H-COMMISSIONER-NOTICE`. Stored ledgers that use the old duty names still load.
- **Renamed identifiers for business laws:** Provisions, duties and findings have new ids and plain titles, for example `ACT-882-SEC-35-V1`, `SKP-CS-18-8-V1`, "Bids Coordinated Between Bidders" and the editor code `LEX-ACT53-CONSOLIDATED`. The comparison of two dates names its results `DELTA-<rule>`.
- **Post-signing duties:** The 72 hours for cancelling an e-invoice start when it is validated (new event `INVOICE_VALIDATED`). The yearly integrity audit and the 90-day review were removed, since no law sets them.
- **Exposure command:** No longer assumes a contract value of RM 500,000 or a fixed set of laws.
- **New fields:** Findings carry `edits` (exact changes; empty for advice) and `source` (where the finding and its changes stand in the text that was sent), and a counterparty's changes carry `margin_note`, `suggested_disposition` and `paragraph_index`. In the editor `data.fix` is a list.
- **Finding names:** The `audit` command reports "Data Breach Notification" and "Statutory Liability Exclusion", as the contract check does. The editor has new codes such as `LEX-PDPA-CONSENT` and `LEX-PDPA-RETENTION`, and the PDPA scanner reports transfers abroad as `ACT709-SEC129-TRANSFER`.

## [2.1.0] - 2026-12-21

### Added
- **Z3 Pareto Multi-Issue Negotiation Synthesizer (`src/lexgraph_lah/pareto/`):** Zero-token (`$0.00 USD`) totally-unimodular `z3.Real` LP optimizer (`~10 ms`/profile, **48x faster** than `z3.Int` branch-and-bound) producing `DEFENSIVE_COUNSEL`, `COMMERCIAL_BALANCED`, and `FAST_CLOSE_MINIMUM_FLOOR` counter-offer packages with bilingual EN/BM (`Act 388 s. 63`) clauses, optional `.docx` export, and minimal Z3 `unsat_core()` statute blocker extraction when locked counterparty demands violate Malaysian law.
- **LHDN MyInvois UBL 2.1 Validator & 3-Way Cross-Artifact `Decimal` Reconciler (`src/lexgraph_lah/myinvois/`):** Zero-token XXE-safe UBL 2.1 JSON/XML parser (`lxml`) enforcing phased `Act 53 s. 82C` cutovers (`2024-08-01`–`2026-08-30`), `> RM10,000.00` consolidated (`004`) prohibition, same-day artificial split detection, foreign/gig (`Act 872`) self-billed rules, `72h` MYT UIN cancellation windows, exact `Decimal` tax totals, and 3-way Contract ↔ `.xlsx` ↔ UBL reconciliation with `s. 120(1)(d)` fine exposure.
- **RFC 6962 Cryptographic Merkle Audit Proofs & `SignedTreeHead` (`src/lexgraph_lah/attestation/merkle*.py`):** Domain-separated (`0x00`/`0x01`) SHA-256 Merkle trees, $O(\log N)$ inclusion proofs, append-only consistency proofs, and Ed25519-signed `SignedTreeHead` embedded in `.lexpack.zip` (backward-compatible with v1/v2 bundles) and verified offline via `verify_cli.py` without disclosing sibling tenant manifests.
- **LSP 3.17 Power Surface, Zero-Build VS Code Extension & Full v2.1 Wiring:** Added `codeLens`, intra-document `definition`, `editors/vscode-lexgraph-lah/` extension, REST routes (`/api/v1/negotiation/pareto-frontier`, `/api/v1/myinvois/reconcile`, `/api/v1/attestation/tree-head`, `/api/v1/attestation/{manifest_id}/merkle-proof`), CLI commands (`pareto`, `myinvois-audit`), expanded MCP to **`28` tools**, and added interactive Pareto/MyInvois + Merkle badge UI panels in Workbench.
- **165-Scenario 7-Way Ablation Benchmark & Expanded Verification:** Expanded golden benchmark to `165` scenarios x `5` trials = `825` runs with 7th ablation variant `no_cross_artifact_reconciler` (`-12.12%` delta), expanded `scripts/mutation_gate.py` (`377/390` killed = **`96.67%`**), added `CX-18`..`CX-23` regressions, and hardened `.github/workflows/ci.yml`.

### Fixed
- **Obligation Automaton:** Late `EVIDENCE_ATTESTED` now transitions to `BREACHED_LATE_ATTESTED` (`late_by_seconds > 0`) instead of `SATISFIED`; added `DuplicateObligationEventError` (`409`), `NonMonotonicClockError` (`422`), deterministic `updated_at = occurred_myt.astimezone(UTC)`, and `GAZETTE_APPLIED` preservation.
- **Exposure Solver:** Replaced colon `graph_state_hash` with length-prefixed canonical hashing; added `normalize_and_scan_unicode` + PII scrubbing before cap parsing, `territorial_scope` (Labuan Act 704 / East Malaysia), `is_uncapped_liability`, and `UNCAPPED_CONTRACTUAL_EXPOSURE` witness.
- **LSP 3.17 Lifecycle:** Enforced `-32600` rejection after `shutdown`, added `initializationOptions`, `workspace/didChangeConfiguration`, `$/cancelRequest`, `self.exposures.get(uri)` guard, and `scrub_malaysian_pii` on emitted diagnostics/hovers.
- **Packaging & Hygiene:** Added explicit `cryptography>=44.0.0`, `[project.optional-dependencies]` (`postgres`, `neo4j`, `redis`, `enterprise`), `Dockerfile` `ARG INSTALL_EXTRAS=""`, `verify_prod_config.py` extras check, and removed orphaned `docs/ui-preview/08-counter-redline-retrieval-explain.png`.

### Performance
- Pareto `z3.Real` totally-unimodular LP optimization cut 1-call latency from **`492 ms` -> `10 ms` (48x)** and the 30-scenario v2.1 suite from **`43.80 s` -> `0.40 s` (109.5x)**.
- Hot-path `p50` improvements vs `v2.0.1` baseline: `temporal_store_pit` `0.109 -> 0.050 ms`, `hybrid_retrieval` `1.620 -> 0.646 ms`, `symbolic_audit` `8.135 -> 3.839 ms`, `portfolio_20` `157.374 -> 99.153 ms`, `ooxml_firewalls` `27.671 -> 14.667 ms`, `deal_room_5doc` `36.901 -> 18.209 ms`, `pii_vault_roundtrip` `1.441 -> 0.720 ms`.

## [2.0.1] - 2026-12-21

### Added
- **Git Bug Archeology & Generative Property Suite (`tests/property/`):** Audited `93` commits and cataloged `70` historical defects (`HIST-01`..`HIST-70`) in [docs/BUG_ARCHEOLOGY_LEDGER.md](docs/BUG_ARCHEOLOGY_LEDGER.md), converting each into generative `Hypothesis` property tests and `RuleBasedStateMachine` workflows with `97.06%` mutation kill rate (`scripts/mutation_gate.py`).
- **Formal Proofs & Symbolic Verification (`tests/formal/`):** Added executable `Z3` SMT proofs (`PROVED (UNSAT)`) and `CrossHair` symbolic checks across bi-temporal/territorial isolation, deontic meet-semilattice & modality separation, exact `Decimal` monetary/Act 378/DAG algebra, length-prefixed AAD & CAS receipt chains, Johor 2025 cutover rollover, and LSP UTF-16 sync ([docs/FORMAL_INVARIANTS.md](docs/FORMAL_INVARIANTS.md)).
- **Hot-Path Benchmark Harness:** Added reproducible benchmark & profiling suite (`scripts/bench_hotpaths.py`) and quantitative report ([docs/PERFORMANCE_REPORT.md](docs/PERFORMANCE_REPORT.md)).

### Fixed
- Resolved `17` formally discovered counterexample classes (`CX-01`..`CX-17`) with permanent regression tests in `tests/formal/test_counterexample_regressions.py` covering PII AAD colon collisions & Redis RMW races, receipt/ledger hash integrity, DOCX/PDF/XLSX firewall ceilings, Johor 2025 calendar cutover monotonicity, hybrid retrieval OCR/NaN/regime isolation, tenant/PII cache digest aliasing, deal-room voluntary-delta/MUS/`Decimal` split-invoice checks, Excel formula DAG cycles/errors/precedence, LSP `\r`/surrogate sync, multi-recipient deontic dedup & envelope cache isolation, and `Decimal` IRR `Emax` overflow.
- Fixed a `_TrigramCorpusIndex` cache-key omission (`is_overruled`) caught during Phase 4 property testing.

### Changed
- **Structural Unification (`src/lexgraph_lah`):** Collapsed duplicate storage/SQL/codec backends, DSL rule parsing, OOXML helpers, and transport wiring into shared kernels (`-19,019` net SLOC / `-31.8%`, `64,997 -> 44,503` total lines) while preserving 100% REST/SSE, 24-tool MCP, Word Add-in, LSP, CLI, schema, and corpus parity.

### Performance
- Reduced single-pass `cProfile` calls from `5,600,526` (`3.151 s`) to `43,463` (`0.053 s`) (**128.9x fewer calls**, **59.5x faster overall**).
- Hot-path `p50` speedups: `hybrid_retrieval` **428.5x**, `get_default_temporal_store()` cold CoW clone **153.1x**, `deontic_resolve` **82.5x**, `temporal_store_pit` **63.8x**, `symbolic_audit` **33.1x**, `portfolio_20` **27.9x** (`71.6x` uninstrumented `cProfile`), `deal_room_5doc` **4.10x**, `ooxml_firewalls` **1.75x**, and `pii_vault_roundtrip` **1.27x**.
- End-to-end 5-trial mock ablation benchmark latency improved **`1.60 ms / 24.73 ms` -> `0.42 ms / 17.20 ms`** (p50 / p95) at `100.00%` determinism & verdict accuracy and `0.00%` temporal contamination.

## [2.0.0] - 2026-12-08

### Added
- **Zero-Token Symbolic Monetary, Stamp Duty & Liability-Cap Solver (`src/lexgraph_lah/exposure/`, `10` modules `< 200` LOC each):**
  - Added bilingual EN/BM liability-cap & LAD parser (`cap_parser.py`, `cap_patterns.py`), deterministic MYR/FX converter (`fx.py`), point-in-time penalty lattice (`penalty_lattice.py`, `RM 0` active fine for pre-commencement `Act 882` & voluntary `MOSTI AIGE`), `Act 873` Rule-of-78 delta solver (`rule78.py`), `Act 378` SDSAS & `s. 47A` / `s. 52` calculator (`stamp_duty.py`, `RM300 -> RM3,000/month` eff. `2026-01-01`, `8%` foreign residential), and piecewise-linear `CapIllusionWitness` proof solver (`witnesses.py`, `solver.py`) strictly in `decimal.Decimal` (`0` LLM tokens).
- **Zero-Token Adversarial `.xlsx` Firewall, `Decimal` Formula DAG & Closed-Loop Compiler (`src/lexgraph_lah/spreadsheet/`, `17` modules `< 200` LOC each):**
  - Added `xlsx_firewall.py` running `validate_zip_archive_safety` + XML byte ceilings before parsing to quarantine `hidden`/`veryHidden` tabs, hidden rows/columns, near-white/zero fonts, `xl/externalLinks/`, `vbaProject.bin`, DDE/formula injections, and EN/BM IPI.
  - Added $O(V + E)$ cycle-detecting `Decimal` formula DAG (`formula_eval.py`, `formula_funcs.py`, `formula_parser.py`), 6 statutory schedule traps (`xlsx_trap_rules.py`, `xlsx_trap_sheet_checks.py`), shared `EncryptedPIISessionStore` AAD vaulting (`xlsx_scanner.py`), and self-verified 3-sheet remediated `.xlsx` compiler (`xlsx_remediate.py`, `xlsx_compiler.py`) integrated into `/compliance/upload` and `/api/v1/deal-room/upload-zip`.
- **Post-Signing Obligation Automaton & 16-Territory Calendar Engine (`src/lexgraph_lah/runtime/`, `12` modules `< 200` LOC each):**
  - Added `12` post-signing obligation state machines across all `16` Malaysian states & federal territories (`calendar_my.py`, `holidays_data.py`, `Act 388 s. 54` Fri-Sat vs Sat-Sun rollover & holidays vs exact `1h`/`6h`/`72h` hour clocks), multi-backend optimistic CAS persistence (`OBLIGATION_STORE_BACKEND=memory|sqlite|postgres`), SHA-256 + Ed25519 `TransitionReceipt` chaining (`receipts.py`), and RFC 5545 `.ics` export (`ics_exporter.py`).
- **Contract-as-Code LSP, v2 REST/CLI/MCP Surface & Workbench UI (`src/lexgraph_lah/lsp/`, `api/v2*.py`, `cli/v2*.py`, `mcp/v2*.py`, `ui/`):**
  - Added pure stdlib `Content-Length` stdio JSON-RPC 2.0 LSP (`protocol.py`, `rules.py`, `diagnostics.py`, `actions.py`, `server.py`) with UTF-16 incremental offsets, hovers, and Quick-Fix `WorkspaceEdit`s.
  - Added `/api/v1/exposure/calculate`, `/api/v1/spreadsheet/remediate-xlsx`, `/api/v1/runtime/obligations/compile`, `/api/v1/runtime/obligations/{ledger_id}/events`, `/api/v1/runtime/obligations/{ledger_id}/calendar.ics`, CLI subcommands (`exposure`, `xlsx-audit`, `obligations`, `lsp`), expanded MCP to `24` tools (`calculate_quantitative_exposure`, `audit_xlsx_schedule`, `compile_obligation_automaton`, `advance_obligation_event`), and added `.xlsx` remediation, MYR exposure waterfall, and 16-territory Obligation Automaton simulator panels to Workbench + Word Add-in.
- **AST Mutation Gate, Hypothesis Marathon & 135-Scenario 6-Way Ablation (`scripts/mutation_gate.py`, `tests/test_v2_marathon_properties.py`, `tests/test_module_loc_budget.py`, `evals/scenarios_v20.py`, `evals/v20_runner.py`):**
  - Added `< 200` LOC module budget enforcement, `184`-LOC stdlib AST mutation gate (`126/131` killed = `96.18%`), `24`-property Hypothesis marathon (`11,884` cases), and expanded golden benchmark to `135` scenarios x `5` trials (`675` runs) + 6-way ablation (`no_exposure_cap_solver`): `100.00%` determinism & verdict accuracy, `0.00%` temporal contamination, and `1.12 ms / 21.27 ms` (`p50 / p95`).

## [1.3.0] - 2026-12-07

### Added
- **26-Regime Statutory Graph & Scanners (`src/lexgraph_lah/graph/bo_statutes*.py`, `bo_guidelines_data.py`, `cybercrimes_statutes*.py`, `compliance/bo_*.py`, `compliance/cybercrimes_scanner.py`)**:
  - Added **Companies Act 2016 [Act 777] Division 8A (`ss. 60A–60E` via Act A1701)** + **SSM BO Guidelines (rev. `2025-01-10`)** + **Practice Directive 7/2021 (rev. `2026-08-05`)** across `InMemoryGraphBackend` and `Neo4jGraphBackend` (`254` nodes, `1042` edges across `26` regimes), enforcing natural-person `>= 20%` BO identification, corporate nominee shield prohibition (`<w:tbl>` shareholding annexes), `14-day` SSM `e-BOS` & MBRS pre-lodgement interlock with Act 388 s. 54 holiday rollover, `7-year` retention floor, and bilateral `s. 60C`/`60D` warranties.
  - Added **Cybercrimes Bill 2026** under `PASSED_PENDING_COMMENCEMENT` linked via `REPEALS_UPON_COMMENCEMENT` to `Act 563` Clause 61 (`CYBERCRIMES_BILL_2026_COMMENCEMENT_DATE`, default `2027-03-01`): emits strict `PRE_COMMENCEMENT_ADVISORY` pre-commencement, enforces Clauses 10–12 (unauthorized access / digital evidence preservation) & Clauses 18–19 (MyDigital ID non-delegation) post-commencement, and auto-surfaces in `horizon_sweep.py`.
- **Zero-Token Multi-Round Convergence, Cross-Document Evasion Critic & Sign-Off Gate (`src/lexgraph_lah/deal_room/round_diff*.py`, `concession_margins.py`, `signoff_gate.py`)**:
  - Added `DealRoomRoundDiffSolver` aligning clauses across consecutive rounds (`DealRoomPacketRecord` parent-linked history, directories, `.zip`, `.docx`) via shared AES-256-GCM PII vault tokens, classifying `CONVERGED_COMPLIANT`, `DIRECT_DEONTIC_REGRESSION`, `CROSS_DOCUMENT_EVASION` ("whack-a-mole" side-letter / SLA / SOW / defined-term overrides emitting `EvasionWitness`), `PLAYBOOK_CONCESSION_WITHIN_FLOOR`, and `STALLED_UNRESOLVED` at `$0.00 USD` (`0` tokens).
  - Added `SignOffMatrixResolver` routing approvals across `AUTO_APPROVE`, `DPO_ACT_709`, `CISO_ACT_854`, `BNM_RMIT_RISK`, `COMPANY_SECRETARY_ACT_777`, `GENERAL_COUNSEL_PLAYBOOK_EXCEPTION`, and `HARD_BLOCK_STATUTORY_FLOOR` plus quantitative `ConcessionMargin` headroom calculations.
- **Bilingual OOXML Sign-Off Memo, REST/CLI/GitHub Action & 20-Tool MCP Server (`src/lexgraph_lah/drafting/signoff_memo*.py`, `api/round_diff_routes.py`, `api/signoff_routes.py`, `cli/diff_rounds_cli.py`, `mcp/round_diff_tools.py`, `.github/actions/lexgraph-contract-gate/action.yml`)**:
  - Added `POST /api/v1/deal-room/diff-rounds`, `GET /api/v1/deal-room/round-diff-preset`, `GET /api/v1/deal-room/{packet_id}/history`, `POST /api/v1/deal-room/{packet_id}/compile-signoff-memo` (`json|docx|lexpack` + `doc_firewall` + PII rehydration), and `/word-addin/safe-harbor-clauses` alias.
  - Added `lexgraph-lah diff-rounds` (`table|json|sarif|junit|lexpack`, `--fail-on`, `--fail-on-evasion`) + GitHub Action `mode: diff-rounds`, and expanded `/mcp` to `20` tools (`diff_deal_room_rounds`, `resolve_signoff_matrix`) with authenticated tenant spoofing rejection (`-32003`).
- **Institutional Workbench & Word Add-in Phase 3 UI (`src/lexgraph_lah/ui/`, `routes.py`)**:
  - Added 1-click Round 1 vs Round 2 preset diff panel, Sign-Off Authority Gate badge strip, Sign-Off Memo `.docx` export, `ACT_777_BO` & `CYBERCRIMES_BILL_2026` regime chips + curated bilingual Safe-Harbor clauses, and `concession_headroom` badges at `350px` zero-overflow.
- **110-Scenario Benchmark (`550` Runs) & Formal v1.3.0 Verification (`evals/scenarios_v13.py`, `evals/round_diff_runner.py`, `tests/test_v13_*.py`, `tests/property/test_round_diff_properties.py`)**:
  - Expanded benchmark to `110` scenarios x `5` trials (`550` runs): `100.00%` determinism, verdict accuracy, and grounding, `0.00%` temporal contamination, and `3.22 ms / 28.79 ms` (`p50 / p95`).

## [1.2.0] - 2026-12-03

### Added
- **Raw `.zip` Deal-Room Ingestion, Deal-Wide PII Token Consistency & `.lexpack.zip` Export (`src/lexgraph_lah/deal_room/ingestor.py`, `drafting/omnibus_addendum.py`, `attestation/bundle.py`, `api/routes.py`, `cli/commands.py`, `ui/workbench.html`, `ui/workbench.js`)**:
  - Added `POST /api/v1/deal-room/upload-zip` (`format=json|lexpack`, `rehydrate_pii`, `roles_json`), CLI support for `lexgraph-lah deal-room <packet.zip> --format lexpack`, and Workbench `.zip` drag-and-drop verification (`#dealRoomZipDropZone`).
  - Added `extract_deal_room_docs_from_zip` with zip-safety firewall checks, Apple resource-fork filtering, explicit `role_overrides`, and shared tenant-scoped `EncryptedPIISessionStore` token mapping so identical MyKad, SSM, TIN, and email entities reuse identical tokens across every instrument and compiled addendum.
  - Extended `build_lexpack_bundle(..., extra_files=...)` and added `compile_deal_room_lexpack` bundling canonical `coherence_report.json` alongside verified `omnibus_addendum.docx` under Ed25519 signing.
- **Parallel Concurrency & Linearizable Test Suites (`tests/test_concurrency_linearizability.py`, `tests/test_zip_deal_room_and_pii_consistency.py`, `tests/e2e/test_workbench_and_word_e2e.py`)**:
  - Added 50-coroutine async HTTP multi-tenant contention, 50-thread SQLite WAL attestation chain signing, 24-thread portfolio lease CAS race, cross-document PII token consistency, offline CLI/REST `.lexpack.zip` verification, and Playwright `.zip` upload E2E coverage.

### Changed
- **Linearizable SQLite WAL Transactions & Lock Hardening (`src/lexgraph_lah/sqlite_utils.py`, `security/attestation_ledger.py`, `graph/portfolio_scanner.py`, `deal_room/store.py`, `middleware/pii_scrubber.py`)**:
  - Added shared per-path `RLock` coordination, `PRAGMA busy_timeout=30000`, and `BEGIN IMMEDIATE` bounded retry transactions across attestation chain appends, `WHERE status = 'QUEUED'`/`'RUNNING'` portfolio lease claim/reap CAS updates, Deal-Room packet storage, and encrypted PII vault session restoration (`initial_mapping` reverse-index rebuild + longest-token-first `rehydrate()`).
- **Tenant Cache & Runtime Lock Isolation (`src/lexgraph_lah/compliance/clause_cache.py`, `api/routes.py`, `security/auth.py`, `telemetry/tracer.py`)**:
  - Bound `tenant_id` into canonical Clause-AST digests and synchronized `_SyncedComplianceCache`, `TelemetryRegistry`, and bounded `SlidingWindowRateLimiter` state under `RLock`.
- **Deontic Envelope & Bi-Temporal Horizon Latency (`src/lexgraph_lah/graph/temporal_store.py`, `deontic_solver.py`, `horizon_sweep.py`)**:
  - Added version-invalidated thread-safe per-store envelope caching (`_mutation_version` + `_cache_lock`), `lru_cache` regime normalization, precomputed clause numeric SLAs in `horizon_sweep.py`, and single-pass repeal/scope checks inside `query_point_in_time` & `query_pending_commencement`, cutting `sweep_contract_horizon` `p50` to `2.99 ms` and full benchmark latency to `2.97 ms / 29.84 ms` (`p50 / p95`).

## [1.1.0] - 2026-12-03

### Added
- **Closed-Loop OOXML Self-Verification & Canonicalizer (`src/lexgraph_lah/drafting/ooxml_verifier.py`, `ingestion/text_canonicalizer.py`, `negotiation/counter_docx_compiler.py`, `drafting/omnibus_addendum.py`)**:
  - Added round-trip `.docx` verification ensuring compiled counter-redlines and Deal-Room Omnibus Addenda preserve `<w:rPr>` styling, nested tables/SDTs, re-ingest cleanly with `0` residual conflicts, and pass pre-AST firewall checks.
- **Bi-Temporal `2026-12-01` Cutovers & Stateless Horizon Sweep (`src/lexgraph_lah/graph/commercial_statutes.py`, `horizon_sweep.py`, `cli/commands.py`, `cli/audit_cli.py`, `api/routes.py`)**:
  - Seeded `2026-12-01` Act A1800/A1801 cutovers expanding `InMemoryGraphBackend` to `232` statutory nodes and `943` edges across `24` regimes.
  - Added `< 200` LOC stateless transition-boundary sweep (`horizon_sweep.py`, `197` formatted lines), `lexgraph-lah horizon` CLI subcommand, `--horizon-end`/`--horizon-until` options on `audit`, and opt-in `contract_end_date` support on `/compliance/check`.
- **Adversarial & Documentation Integrity Verification (`evals/holdout_torture_v11.py`, `tests/test_ooxml_and_legal_redteam.py`, `tests/property/test_ooxml_roundtrip_properties.py`, `tests/test_docs_integrity.py`)**:
  - Added red-team OOXML evasion/encoding fuzzing, v1.1 holdout torture suite, and automated Markdown table pipe & relative-link integrity checks.

### Changed
- **Systems Performance (`p95`: `1013.36 ms` -> `24.69 ms`, `p50`: `29.40 ms` -> `3.12 ms`) (`src/lexgraph_lah/graph/temporal_store.py`, `retrieval/hybrid_retriever.py`, `graph/reranker.py`)**:
  - Added reverse target adjacency index (`_edges_by_target`), precompiled regexes, LRU token/feature memoization, and content-addressed immutable statutory snapshot caches strictly keyed by subgraph digest and tenant-isolated config.
- **Bilingual Hybrid Retrieval & Platt Confidence Calibration (`ECE`: `0.1520` -> `0.0072`, `Brier`: `0.0629` -> `0.0001`, `MRR`: `0.9615` -> `1.0000`) (`src/lexgraph_lah/retrieval/hybrid_retriever.py`)**:
  - Added passive/active Bahasa Melayu circumfixes (`di-...-kan`, `di-...-i`, `me/men/mem/meng/meny-...-i`), comma-Ringgit & section normalization, scoped MyInvois concept clusters, broadened foreign-law OOD markers, and margin-/coverage-aware Platt logistic scaling while preserving raw uncalibrated `lexical_only_no_rrf` ablation behavior.
- **Hardened OOXML Security & Legal Conflict Solvers (`src/lexgraph_lah/security/doc_firewall.py`, `deal_room/conflict_solver.py`, `graph/bilingual_critic.py`, `compliance/sla_cascade.py`)**:
  - Strengthened hidden-clause/macro/XML evasion rejection and cross-document split-consideration / Act 388 bilingual divergence detection.
- **Repository Hygiene (`README.md`, `docs/ARCHITECTURE_ROADMAP.md`, `docs/CHESTERTON_AUDIT.md`)**:
  - Escaped unescaped Markdown table pipes (`format=json\|docx\|lexpack` in `README.md`), consolidated `documentation/architecture_and_roadmap.md` into `docs/ARCHITECTURE_ROADMAP.md`, and removed redundant `documentation/`.

## [0.4.0] - 2026-11-23

### Added
- **Bilingual Hybrid Retriever (`src/lexgraph_lah/retrieval/hybrid_retriever.py`, `agents/graph.py`, `temporal_store.py`, `routes.py`)**:
  - Added 6-field bilingual EN/BM field-weighted `BM25FIndex` (`title`, `section`, `text_en`, `text_bm`, `obligations`, `synonyms`) with Bahasa Melayu morphological affix/circumfix stemming (`stem_bm_token`), OCR noise normalization (`normalize_ocr_text`), and euphemistic legal concept expansion (`Act 709 s. 129`, `Act 873`, `MOSTI AIGE`, `Act 53`, `Act 378`, `BNM Outsourcing`).
  - Added `EmbeddingProvider` protocol with zero-network `DeterministicSubwordEmbedder` (`blake2b` subword + concept hashing) and configurable `LiveHTTPEmbeddingAdapter` (OpenAI / Gemini embeddings), fused with 1-hop graph neighborhood expansion via Reciprocal Rank Fusion (`RRF`, `k=60`) after strict pre-scoring bi-temporal and 5-tier territorial filtering.
  - Integrated hybrid retrieval fallback into `deontic_temporal_retriever_node` / `search_with_abstention` and exposed `POST /api/v1/retrieval/explain` (`viewer`/`auditor`/`admin`).
- **Statistical Calibration & Adversarial Oblique Stress Suite (`evals/calibration.py`, `evals/run_benchmark.py`, `docs/EVALUATION_AND_LIMITATIONS.md`)**:
  - Added 18-scenario `oblique_stress` suite spanning euphemistic EN/BM/Manglish clauses, OCR noise, hidden Malaysian nexus, and near-threshold foreign governing-law cases.
  - Computed `Recall@1/3/5`, `MRR`, Macro/Micro P/R/F1, `Abstention Precision`, `False-Confidence Rate`, `0.50..0.95` threshold sweep, `10-bin ECE`, and `Brier Score` via `--suite canonical|oblique_stress|all` and `--calibration-report`.
- **Crash-Recoverable Lease-Based Portfolio Queue, `Idempotency-Key` & `DLQ` (`portfolio_scanner.py`, `portfolio/worker.py`, `routes.py`, `auth.py`)**:
  - Extended `InMemoryPortfolioJobStore`, `SQLitePortfolioJobStore`, and `PostgresPortfolioJobStore` with tenant-scoped `Idempotency-Key` deduplication (`202` / `200` / `409 Conflict`), atomic worker leases/heartbeats, per-contract crash checkpoints (zero duplicate re-evaluation on mid-batch recovery), stale-lease reaping, and `DEAD_LETTER` transition after `max_attempts`.
  - Added standalone worker CLI `python -m lexgraph_lah.portfolio.worker --once | --poll-interval 2.0`, `GET /api/v1/portfolio/dlq` (`admin`), and `POST /api/v1/portfolio/jobs/{job_id}/requeue` (`admin`/`auditor`).
- **HITL Counsel Adjudication Flywheel & 1-Click Web UI Workbench (`src/lexgraph_lah/hitl/review_store.py`, `mcp/tools.py`, `routes.py`)**:
  - Added `POST /api/v1/hitl/reviews` (`auditor`/`admin`), `GET /api/v1/hitl/export-jsonl` (`admin`), MCP tool #14 `record_hitl_review`, and `evals/run_benchmark.py --extra-jsonl` ingestion with mandatory Malaysian PII scrubbing and Ed25519 attestation signing.
  - Upgraded `/demo` SPA with 4 1-click "Load Sample Scenario" presets, 2026 fiscal/AIGE regime chips, and per-finding interactive Accept/Modify/Reject/Escalate HITL controls.
- **Unicode Homoglyph/Bidi Firewall Hardening, Staff ADRs & README Top-Fold (`doc_firewall.py`, `docs/ARCHITECTURE_DECISIONS.md`, `README.md`)**:
  - Added `UNICODE_BIDI_OVERRIDE`, `ZERO_WIDTH_STEGANOGRAPHY`, and `UNICODE_HOMOGLYPH_SPOOFING` detection and canonical normalization across plain text, PDF text/hex streams, and OOXML body/tables/comments/customXml/footnotes.
  - Added `docs/ARCHITECTURE_DECISIONS.md` (ADR-001..006), `docs/EVALUATION_AND_LIMITATIONS.md`, and 60-Second Executive Architecture Summary in `README.md`.

## [0.3.0] - 2026-11-23

### Added
- **Counterparty OOXML Track-Changes & Comment-Thread Negotiation Engine (`doc_firewall.py`, `docx_redline_critic.py`, `routes.py`, `mcp/tools.py`)**:
  - Extended `doc_firewall.py` to inspect `word/comments.xml`, `word/commentsExtended.xml`, `word/footnotes.xml`, and `word/endnotes.xml` for bilingual EN/BM IPI, XML comments, statutory spoofing, hidden/vanished runs, and `DOCX_MAX_XML_PART_BYTES` per-part ceilings before AST parsing.
  - Added `src/lexgraph_lah/negotiation/docx_redline_critic.py` parsing `<w:ins>`, `<w:del>`, `<w:moveFrom>`, `<w:moveTo>`, and comment threads (`word/comments.xml`, `word/commentsExtended.xml`) into `CounterpartyRedlineDiff`, reconstructing PII-scrubbed baseline vs proposed clauses, running `DeonticEnvelopeResolver` + `ContractASTGraph`, and classifying deltas as `COMPLIANT_ACCEPT`, `DEONTIC_REGRESSION`, `COMMENT_CONFLICT`, or `NEUTRAL_EDIT` in `0` LLM tokens with Ed25519 attestation.
  - Exposed `POST /api/v1/negotiation/diff-docx` (multipart `.docx` or JSON, RBAC `auditor`/`admin`) and MCP tool `audit_counterparty_docx_redlines`.
- **2026 Malaysian Commercial Fiscal & AI Governance Statutory Pack (`temporal_store.py`, `fiscal_aige_scanner.py`, `deontic_solver.py`, `bilingual_router.py`, `contract_ast.py`, `diff_engine.py`)**:
  - Seeded bi-temporal bilingual EN/BM pairs (`135` total nodes, `520` total edges, all newly seeded pairs verified `ALIGNED` under Act 388 s. 63) across both `InMemoryGraphBackend` and parameterized Cypher (`Neo4jGraphBackend` including `$regime_code` & `$carve_out_metadata_json`):
    - **Stamp Act 1949 [Act 378] & SDSAS (eff. `2026-01-01`):** Section 52 evidentiary inadmissibility, 30-day self-assessment payment window, `RM300` -> `RM3,000/month` employment contract exemption transition, and `8%` foreign residential transfer tier.
    - **Income Tax Act 1967 [Act 53] s. 82C & s. 120(1)(d) (`MyInvois`):** Phased dates (`2024-08-01`..`2026-01-01`), `> RM10,000` single-tx consolidated e-invoice prohibition (including `<w:tbl>` `Jadual Pembayaran` schedule rules), `RM3,000,000` exemption update (`2026-08-30` w/ related/holding-company carve-out), `72h` UIN cancel/reject window, cross-border self-billed foreign imports, and `s. 120(1)(d)` penalties.
    - **MOSTI National Guidelines on AI Governance & Ethics (`AIGE`, eff. `2024-09-20`):** Modeled distinctly with `VOLUNTARY_GUIDELINE` deontic modality, 7 principles, HITL/AI audit trail controls, PDPA s. 9 / s. 129 cross-links, plus **BNM Outsourcing + RMiT** cryptographic key ownership (BYOK), sub-contractor prior-approval, and regulator right-of-audit enhancements.
- **Sub-Processor SLA Cascade Verifier & Multi-Regulator Incident Playbook (`sla_cascade.py`, `routes.py`, `mcp/tools.py`)**:
  - Added `verify_sla_cascade()` evaluating vendor/sub-processor breach windows across `DATA_USER_CONTROLLER`, `NCII_ENTITY`, `BNM_FINANCIAL_INSTITUTION`, and `PUBLIC_SECTOR_AGENCY_ACT_864`, flagging `SLA_CASCADE_BREACH` on impossible windows or `< 25%` operational triage buffers with exact slack/deficit hours and bilingual EN/BM replacement clauses.
  - Added `POST /api/v1/deontic/incident-playbook` and MCP tool `compile_incident_playbook` generating chronological UTC + `Asia/Kuala_Lumpur` deadline milestones with `Act 388 s. 54` computation-of-time / weekly-holiday rollover metadata and Ed25519 attestation.
- **Air-Gapped `.lexpack.zip` Evidence Bundles, Offline CLI Verifier & SSRF-Safe Signed Webhooks (`attestation/bundle.py`, `attestation/verify_cli.py`, `webhooks.py`, `portfolio_scanner.py`)**:
  - Exposed `GET /api/v1/attestation/{manifest_id}/bundle` (with tenant-isolated `include_docx=true&audit_session_id=...`) streaming deterministic `.lexpack.zip` archives and added zero-network verifier CLI `python -m lexgraph_lah.attestation.verify_cli --bundle <path> [--pubkey <pub.pem>]`.
  - Extended `POST /api/v1/portfolio/jobs` with durable backend persistence (`PORTFOLIO_JOB_STORE=memory|sqlite|postgres`), strict SSRF guards (`validate_webhook_url_ssrf` blocking loopback, RFC1918, metadata, non-HTTPS prod, and DNS rebinding), and dual-signed webhook delivery (`X-LexGraph-Signature-256` + `X-LexGraph-Ed25519`) with bounded 3-attempt exponential backoff.
- **Clause-AST Isomorphic Verdict Cache & Tenant FinOps Budget Guardrail (`clause_cache.py`, `cost_tracker.py`, `agents/graph.py`, `routes.py`)**:
  - Added zero-token `ClauseASTCache` (`CLAUSE_CACHE_BACKEND=memory|redis`, `cache_bypass=true`) computing canonical SHA-256 digests across normalized scrubbed clause ASTs, edges, dates, scopes, regimes, and statutory graph snapshots in `/compliance/check` and async portfolio jobs with OTel `lexgraph.cache_hit` telemetry.
  - Added per-tenant monthly MYR budget enforcement (`LEXGRAPH_TENANT_MONTHLY_BUDGET_MYR` + `LEXGRAPH_BUDGET_EXCEEDED_POLICY=deterministic_fallback|reject_429`) and `GET /api/v1/finops/tenant-usage` (`viewer`/`auditor`/`admin` own-tenant scoped).
- **36-Scenario Benchmark Expansion (`evals/run_benchmark.py`)**:
  - Expanded golden benchmark from 30 to 36 scenarios (`BENCH-31`..`BENCH-36`, `13` total MCP tools) achieving `100.00%` determinism consistency, `100.00%` cross-trial stability, `100.00%` verbatim grounding, `100.00%` abstention precision, `100.00%` temporal recall, and `0.00%` temporal contamination.

## [0.2.0] - 2026-11-22

### Added
- **2025–2026 Malaysian Statutory & Deontic Solver Expansion (`temporal_store.py`, `deontic_solver.py`, `diff_engine.py`, `bilingual_router.py`)**:
  - Full Cyber Security Act 2024 [Act 854] subsidiary suite: `P.U. (A) 219/2024` (annual risk assessment / biennial audit), `P.U. (A) 221/2024` (MSSP SOC & penetration testing licensing), `P.U. (A) 222/2024` (compounding of offences), and `Cyber Security (Exemption) Order 2025` (`P.U. (A) 47/2025`) carve-out metadata.
  - Complete PDPA (Amendment) Act 2024 [Act A1727] 3-phase commencement (`2025-01-01`, `2025-04-01`, `2025-06-01` via `P.U. (B) 522/2024`) plus 2025 PDPD Guidelines (`01/2025` DPO, `02/2025` DBN 72h Commissioner + 7d affected data subject + 2y register, `03/2025` CBPDT), biometric sensitive data classification, and distinct multi-recipient resolution in `DeonticEnvelopeResolver`.
  - Newly seeded 2025–2026 and companion statutes: **Data Sharing Act 2025 [Act 864]** (including s. 17(1) contractor extension), **Online Safety Act 2025 [Act 866]** + 2026 Risk Mitigation & Child Protection Codes (under-16 MyKad/passport verification, RM10M penalty ceiling), **Consumer Credit Act 2025 [Act 873]** (SKP BNPL licensing & Rule-of-78 prohibition), **Digital Signature Act 1997 [Act 562]**, and **Computer Crimes Act 1997 [Act 563]**.
  - Four new golden benchmark scenarios (`BENCH-27`..`BENCH-30`) expanding the evaluation dataset to 30 scenarios.
- **Persistent Graph Backend, Gazette CLI, OOXML Table AST & OCR Fallback (`temporal_store.py`, `gazette_ingestor.py`, `contract_ast.py`, `pii_scrubber.py`, `docker-compose.yml`)**:
  - Dual-backend `TemporalGraphStore` (`GRAPH_BACKEND=memory|neo4j`) with Neo4j 5 service in `docker-compose.yml` and idempotent JSON/XML `gazette_ingestor` CLI.
  - Structured OOXML `<w:tbl>` schedule/table parsing (`SCHEDULE` nodes with `table_rows`), new intra-contract edges (`SUBJECT_TO`, `INCORPORATES_SCHEDULE`, `SURVIVES_TERMINATION`), scanned PDF detection, and pluggable `OCRAdapter` (`OCR_PROVIDER=none|tesseract|gemini_vision`) with safe deterministic abstention metadata.
  - Expanded `<50ms` Malaysian PII masking covering LHDN TIN (`[TIN_MY_01]`), KWSP/EPF (`[KWSP_01]`), PERKESO/SOCSO (`[PERKESO_01]`), and MY Bank/DuitNow (`[BANK_MY_01]`).
- **Enterprise AuthN/RBAC, Multi-Worker PII Vault, Ed25519 Signed Attestation & Async Portfolio Jobs (`auth.py`, `doc_firewall.py`, `pii_scrubber.py`, `attestation_ledger.py`, `portfolio_scanner.py`, `routes.py`)**:
  - Configurable `AUTH_MODE=disabled|api_key|jwt` pure ASGI middleware with fail-closed `ENV=production` protection, HS256/EdDSA/RS256 JWT validation, `viewer`/`auditor`/`admin` RBAC across REST/SSE/`POST /mcp`, cross-tenant header verification, and sliding-window rate limiting.
  - OOXML `.docx` zip-bomb & archive path-traversal guards (`validate_zip_archive_safety`).
  - Cross-worker AES-256-GCM `EncryptedPIISessionStore` (memory, SQLite WAL, Redis) bound with tenant AAD (`(tenant_id, audit_session_id)`) for `/compliance/check` -> `/compliance/export-docx`.
  - Asymmetric **Ed25519** chain-tip signatures on `AttestationLedger` (with `GET /api/v1/attestation/public-key` & `PostgresAttestationBackend`).
  - Bounded-concurrency async portfolio jobs (`POST /api/v1/portfolio/jobs`, `GET /api/v1/portfolio/jobs/{job_id}`) supporting 500–2,000+ contracts and multipart `.zip` archives alongside precomputed statutory window context caching.
- **Production Model Aliasing, Live BNM FX Adapter & Live Evals (`cost_tracker.py`, `agents/graph.py`, `evals/run_benchmark.py`)**:
  - Configurable live model tier resolution (`LEXGRAPH_MODEL_FAST`, `LEXGRAPH_MODEL_REASONING`) with exponential backoff + structured validation, async 24h-cached BNM OpenAPI USD/MYR FX provider with `LEXGRAPH_USD_MYR_FALLBACK`, and `--mode live` metric persistence to `evals/results/`.
- **Repository Governance & Supply-Chain Security**:
  - Added `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `.github/dependabot.yml`, and `.github/workflows/security.yml`.

## [0.1.0] - 2026-06-01

### Added
- Initial release with PDPA 2010 [Act 709], Cyber Security Act 2024 [Act 854], BNM RMiT, Act 388 s. 63 bilingual divergence critic, 5-territory Malaysian statutes (`Act 265`, `Sabah Cap. 67`, `Sarawak Cap. 76`, `Labuan Act 704`, `Act 136`, `Act 658`), pre-AST OOXML/PDF security firewall, SHA-256 SQLite WAL attestation ledger, 11-tool JSON-RPC 2.0 MCP server, and 26-scenario `--mode mock` benchmark suite.

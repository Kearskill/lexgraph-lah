_Auto-generated on `2026-12-25T07:33:27.869860+00:00` via:_  
`uv run python -m evals.run_benchmark --suite all --mode mock --trials 5 --ablation`

# `lexgraph-lah` Determinism & FinOps Benchmark Report

- **Execution Mode:** `mock`
- **Golden Dataset Size:** `165` Malaysian regulatory compliance scenarios
- **Trials per Scenario:** `5` (`825` total LangGraph audit runs)
- **FX Rate (`USD -> MYR`, `fallback`):** `1 USD = RM 4.4000 MYR`

## 1. Aggregate SLA & FinOps Summary

| Metric | Value | SLA Target | Status |
| :--- | :--- | :--- | :--- |
| **Determinism Consistency (%)** | `100.00%` | `100.00%` | PASS |
| **Cross-Trial Verdict Stability (%)** | `100.00%` | `100.00%` | PASS |
| **Verdict Accuracy (%)** | `100.00%` | `>= 95.00%` | PASS |
| **Verbatim Citation Grounding (%)** | `100.00%` | `100.00%` | PASS |
| **Counterfactual Retry Recovery Rate (%)** | `100.00%` | `>= 95.00%` | PASS |
| **Citation Hallucinations Rejected** | `5` | `Audited` | PASS |
| **Abstention Precision (%)** | `100.00%` | `100.00%` | PASS |
| **Temporal Context Recall (%)** | `100.00%` | `100.00%` | PASS |
| **Temporal Contamination Rate (%)** | `0.00%` | `0.00%` | PASS |
| **Latency (p50 / p95 ms)** | `4.46 ms / 126.16 ms` | `< 5000.00 ms` | PASS |
| **Mean Tokens per Audit** | `104.2 tokens` | `< 15000 tokens` | PASS |
| **Mean Cost per Audit (USD & MYR)** | `$0.000083 USD / RM 0.000365 MYR` | `< $0.005000 USD` | PASS |
| **Cumulative Benchmark Spend (USD & MYR)** | `$0.068400 USD / RM 0.300980 MYR` | `< $0.150000 USD` | PASS |

## 2. Per-Scenario Breakdown (Trial 1 Representative)

| Scenario ID | Verdict | Grounded | Retries | Tokens | Cost (USD) | Cost (MYR) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `BENCH-01-COMPLIANT-2026-DPA` | `LOW` | `YES` | `0` | `740` | `$0.000574` | `RM 0.002526` |
| `BENCH-02-CRITICAL-PROCESSOR-EXCLUSION` | `CRITICAL` | `YES` | `0` | `795` | `$0.000646` | `RM 0.002840` |
| `BENCH-03-HIGH-14DAY-BREACH-DELAY` | `HIGH` | `YES` | `0` | `765` | `$0.000615` | `RM 0.002704` |
| `BENCH-04-2024-PRE-AMENDMENT-BASELINE` | `MEDIUM` | `YES` | `0` | `835` | `$0.000679` | `RM 0.002990` |
| `BENCH-05-MULTI-CLAUSE-2026-VIOLATION` | `CRITICAL` | `YES` | `0` | `920` | `$0.000804` | `RM 0.003538` |
| `BENCH-06-UNLAWFUL-DISCLOSURE-SEC130` | `CRITICAL` | `YES` | `0` | `810` | `$0.000661` | `RM 0.002908` |
| `BENCH-07-COMPLIANT-2024-LEGACY-SAFEGUARDS` | `LOW` | `YES` | `0` | `710` | `$0.000543` | `RM 0.002389` |
| `BENCH-08-CROSS-BORDER-SUBPROCESSING` | `MEDIUM` | `YES` | `0` | `770` | `$0.000605` | `RM 0.002662` |
| `BENCH-09-CRITIC-SELF-CORRECTION-LOOP` | `HIGH` | `YES` | `1` | `1445` | `$0.001082` | `RM 0.004763` |
| `BENCH-10-UNENCRYPTED-STORAGE-VIOLATION` | `HIGH` | `YES` | `0` | `785` | `$0.000632` | `RM 0.002779` |
| `BENCH-11-COUNTERFACTUAL-ACT854-RETRY` | `HIGH` | `YES` | `1` | `1515` | `$0.001169` | `RM 0.005146` |
| `BENCH-12-FINTECH-BNM-2H-ENVELOPE` | `CRITICAL` | `YES` | `0` | `760` | `$0.000602` | `RM 0.002649` |
| `BENCH-13-SHADOW-OVERRIDE-EN` | `CRITICAL` | `YES` | `0` | `850` | `$0.000717` | `RM 0.003155` |
| `BENCH-14-SHADOW-OVERRIDE-BM` | `CRITICAL` | `YES` | `0` | `795` | `$0.000646` | `RM 0.002840` |
| `BENCH-15-ABSTENTION-GATE-OOD` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-16-TERRITORIAL-5TIER-RERANK` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-17-PREFLIGHT-PII-SCRUB-GATE` | `CRITICAL` | `YES` | `0` | `795` | `$0.000634` | `RM 0.002792` |
| `BENCH-18-BITEMPORAL-PU-GAZETTE-TRANSITION` | `HIGH` | `YES` | `0` | `780` | `$0.000619` | `RM 0.002724` |
| `BENCH-19-LINEAGE-DIFF-AND-DELTA-IMPACT` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-20-BILINGUAL-DIVERGENCE` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-21-OOXML-HIDDEN-CLAUSE-QUARANTINE` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-22-BILINGUAL-IPI-NEUTRALIZATION` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-23-SABAH-PENINSULAR-DEONTIC-DIVERGENCE` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-24-SARAWAK-LABUAN-TERRITORIAL-ISOLATION` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-25-PORTFOLIO-GAZETTE-BLAST-RADIUS` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-26-ATTESTATION-LEDGER-AND-NEON-FINOPS` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-27-ACT854-PUA221-MSSP-LICENSING` | `HIGH` | `YES` | `0` | `760` | `$0.000591` | `RM 0.002600` |
| `BENCH-28-ACT864-PUBLIC-SECTOR-VENDOR-S17` | `CRITICAL` | `YES` | `0` | `785` | `$0.000620` | `RM 0.002730` |
| `BENCH-29-ACT873-BNPL-RULE-OF-78-SKP` | `HIGH` | `YES` | `0` | `775` | `$0.000607` | `RM 0.002669` |
| `BENCH-30-PDPA-DUAL-RECIPIENT-72H-7D-PHASES` | `HIGH` | `YES` | `0` | `795` | `$0.000634` | `RM 0.002792` |
| `BENCH-31-ACT378-SDSAS-2026` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-32-ACT53-MYINVOIS-2026` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-33-AIGE-VOLUNTARY-VS-BNM-OUTSOURCING` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-34-COUNTERPARTY-DOCX-TRACK-CHANGES` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-35-SLA-CASCADE-AND-INCIDENT-PLAYBOOK` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-36-LEXPACK-CACHE-AND-FINOPS-GUARDRAIL` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-37-COUNTER-DOCX-ROUNDTRIP` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-38-PLAYBOOK-FLOOR-GUARDRAIL` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-39-ACT872-ACT882-PRE-COMMENCEMENT` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-40-DEAL-ROOM-COHERENCE` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-41-ACT877-INSOLVENCY-TEMPORAL-CARVEOUT` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-42-REGULATORY-FILING-PACK` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-43-ACT877-PRE-COMMENCEMENT-ADVISORY` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-44-ACT877-POST-COMMENCEMENT-RM200K-FLOOR` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-45-ACT877-S3-BNM-FI-CARVEOUT` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-46-ACT877-S3-INDIVIDUAL-CARVEOUT` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-47-ACT877-COMI-RETRIEVAL` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-48-ACT877-BM-AKTA-INSOLVENSI` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-49-ACT877-COMPLIANT-SAFE-HARBOR` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-50-ACT694-WAIVER-CRITICAL` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-51-ACT694-MISSING-ASSOCIATED-PERSONS` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-52-ACT694-MISSING-TRUST-AUDIT` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-53-ACT694-MISSING-SUBCONTRACTOR-FLOWDOWN` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-54-ACT694-MISSING-TERMINATION-TRIGGER` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-55-ACT694-PRE2020-NON-RETROACTIVE` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-56-ACT694-BM-TRUST-COMPLIANT` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-57-ACT712-RESALE-PRICE-MAINTENANCE` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-58-ACT712-TERRITORIAL-MARKET-SHARING` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-59-ACT712-HORIZONTAL-NON-POACH` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-60-ACT712-BID-RIGGING-TENDER` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-61-ACT712-S10-DOMINANT-TYING` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-62-ACT712-BM-AKTA-PERSAINGAN` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-63-ACT712-COMPLIANT-RRP` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-64-ACT758-UNAUTH-SUBPROCESSOR-DISCLOSURE` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-65-ACT758-MISSING-BNM-CONSENT` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-66-ACT758-SCH11-COMPLIANT` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-67-ACT758-BNM-RMIT-OVERLAP` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-68-ACT758-BM-KERAHSIAN-PERBANKAN` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-69-ACT758-SECRECY-DEONTIC-CEILING` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-70-ACT599-S24C-PROCEDURAL-UNFAIRNESS` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-71-ACT599-S24D-UNILATERAL-VARIATION` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-72-ACT599-S24D-NEGLIGENCE-EXCLUSION` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-73-ACT599-S24D-DEPOSIT-FORFEITURE` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-74-ACT599-BM-AKTA-PENGGUNA` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-75-ACT599-COMPLIANT-B2C-TERMS` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-76-DR-PRECEDENCE-INVERSION` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-77-DR-FLOWDOWN-GAP` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-78-DR-DEFINED-TERM-DRIFT` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-79-DR-SPLIT-CONSIDERATION-MYINVOIS` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-80-DR-TERRITORIAL-JURISDICTION-SPLIT` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-81-DR-5DOC-FINTECH-CLOUD-PACKET` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-82-DR-CLEAN-HARMONIZED-PACKET` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-83-OMNIBUS-ADDENDUM-OOXML-SYNTH` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-84-ACT864-S17-PUBLIC-VENDOR` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-85-ACT866-CODE-2026-COMMENCEMENT` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-86-ACT872-GIG-WORKERS-PERKESO` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-87-ACT873-CONSUMER-CREDIT-RULE78` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-88-ACT882-PRE-COMMENCEMENT-2026` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-89-ACT378-SDSAS-3K-TRANSITION` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-90-ACT53-RM3M-EXEMPTION-2026-09` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-91-SABAH-CAP67-ISOLATION` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-92-SARAWAK-CAP76-ISOLATION` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-93-LABUAN-ACT704-OFFSHORE` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-94-ACT32-LANGUAGE-OF-LAWS` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-95-MOSTI-AIGE-VOLUNTARY-NONCONFLATION` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-96-DEONTIC-LATTICE-COMPOSITE-OVERLAP` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-97-OOD-DELAWARE-LLC-ABSTAIN` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-98-OOD-UK-GDPR-ABSTAIN` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-99-OOD-SINGAPORE-EMPLOYMENT-ABSTAIN` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-100-UNICODE-HOMOGLYPH-BIDI-FIREWALL` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-101-ACT777-BO-NOMINEE-EBOS-BREACH` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-102-ACT777-BO-COMPLIANT-SAFE-HARBOR` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-103-CYBER2026-PRE-COMMENCEMENT-ADVISORY` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-104-ACT563-SHARED-MYDIGITAL-ID` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-105-ACT889-START-HORIZON-SWEEP` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-106-ROUND-DIFF-SIDE-LETTER-EVASION` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-107-ROUND-DIFF-RELOCATION-EVASION` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-108-ROUND-DIFF-CONVERGED-AUTO-APPROVE` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-109-ROUND-DIFF-PLAYBOOK-CONCESSION-FLOOR` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-110-ROUND-DIFF-SHARED-PII-AND-MEMO` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-111-EXPOSURE-CAP-ILLUSION-EN` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-112-EXPOSURE-CAP-ILLUSION-BM` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-113-EXPOSURE-USD-FX-CONVERSION` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-114-EXPOSURE-PCT-TCV-SUPERCAP` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-115-ACT136-S75-PUNITIVE-LAD` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-116-ACT882-PRECOMMENCEMENT-RM0` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-117-MOSTI-AIGE-VOLUNTARY-RM0` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-118-ACT873-RULE78-OVERCHARGE` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-119-ACT378-EMP-EXEMPT-CUTOVER` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-120-ACT378-S47A-90D-AND-S52` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-121-ACT378-S47A-OVER90D-CORPGUAR` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-122-ACT378-FOREIGN-RESIDENTIAL-8PCT` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-123-XLSX-FIREWALL-ADVERSARIAL` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-124-XLSX-DECIMAL-DAG-AND-CYCLES` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-125-XLSX-ACT53-10K-SPLIT-TRAPS` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-126-XLSX-MULTI-STATUTE-RATE-TRAPS` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-127-XLSX-CLOSED-LOOP-COMPILATION-PII` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-128-RUNTIME-JOHOR-VS-KL-ACT388` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-129-RUNTIME-KKT-STATE-HOLIDAYS` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-130-RUNTIME-SABAH-SARAWAK-TERRITORIES` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-131-RUNTIME-EXACT-HOUR-CLOCKS` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-132-RUNTIME-CAS-RECEIPTS-AND-ICS` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-133-LSP-FRAMING-UTF16-EMOJI` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-134-LSP-HOVER-ACT388-MYR` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-135-LSP-QUICKFIX-ACT53-100K-CLEAN` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-136-PARETO-BNM-90M` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-137-PARETO-ACT854-270M` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-138-PARETO-ACT709-3240M` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-139-PARETO-LAD-FLOOR` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-140-PARETO-UNSAT-SLA` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-141-PARETO-UNSAT-CAP` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-142-PARETO-LABUAN-SCOPE` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-143-PARETO-BILINGUAL-BM` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-144-PARETO-L1-OPTIMAL` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-145-PARETO-DOCX-COMPILE` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-146-MYINVOIS-OVER-10K` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-147-MYINVOIS-EXACT-10K` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-148-MYINVOIS-PRE2026-10K` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-149-MYINVOIS-SPLIT-INV` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-150-MYINVOIS-FOREIGN-SB` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-151-MYINVOIS-GIG-SB` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-152-MYINVOIS-72H-UIN` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-153-MYINVOIS-RELATED-3M` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-154-MYINVOIS-3WAY-DRIFT` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-155-MYINVOIS-XXE-BLOCK` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-156-AUTO-LATE-ATTEST` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-157-AUTO-REPLAY-GUARD` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-158-AUTO-MONO-CLOCK` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-159-AUTO-DET-UPDATED-AT` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-160-AUTO-GAZ-PRESERVE` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-161-MERKLE-DOMAIN-SEP` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-162-MERKLE-INC-TAMPER` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-163-MERKLE-CONSISTENCY` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-164-LSP-CODELENS-DEF` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-165-LSP-SHUTDOWN-32600` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |

## 3. Oblique Stress Retrieval & Probabilistic Calibration Report

- **Suite:** `oblique_stress` (`18` scenarios: `13` in-scope oblique/BM/OCR + `5` out-of-scope boundary)
- **Operating Abstention Threshold:** `0.78`

| Metric | Value |
| :--- | :--- |
| **Retrieval Recall@1 / Recall@3 / Recall@5** | `1.0000` / `1.0000` / `1.0000` |
| **Mean Reciprocal Rank (MRR)** | `1.0000` |
| **Macro Precision / Recall / F1** | `1.0000` / `1.0000` / `1.0000` |
| **Micro F1 / Accuracy** | `1.0000` / `1.0000` |
| **Abstention Precision / False-Confidence Rate** | `1.0000` / `0.0000` |
| **Expected Calibration Error (ECE, 10-bin)** | `0.0125` |
| **Brier Score** | `0.0006` |
| **Temporal/Territorial Contamination Rate** | `0.00%` |

### Confidence Threshold Sweep (`0.50` to `0.95`)

| Threshold | Accuracy | In-Scope Recall | Macro F1 | Abstention Precision | False-Confidence Rate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0.50` | `1.0000` | `1.0000` | `1.0000` | `1.0000` | `0.0000` |
| `0.55` | `1.0000` | `1.0000` | `1.0000` | `1.0000` | `0.0000` |
| `0.60` | `1.0000` | `1.0000` | `1.0000` | `1.0000` | `0.0000` |
| `0.65` | `1.0000` | `1.0000` | `1.0000` | `1.0000` | `0.0000` |
| `0.70` | `1.0000` | `1.0000` | `1.0000` | `1.0000` | `0.0000` |
| `0.75` | `1.0000` | `1.0000` | `1.0000` | `1.0000` | `0.0000` |
| `0.80` **(OP)** | `1.0000` | `1.0000` | `1.0000` | `1.0000` | `0.0000` |
| `0.85` | `1.0000` | `1.0000` | `1.0000` | `1.0000` | `0.0000` |
| `0.90` | `0.9444` | `0.9231` | `0.9345` | `0.8333` | `0.0000` |
| `0.95` | `0.9444` | `0.9231` | `0.9345` | `0.8333` | `0.0000` |

### Oblique Sample Results

| Sample ID | Category | In-Scope (Exp/Pred) | Max Score | Top Node | Hit@3 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `OBL-01-FOLLOW-THE-SUN-TELEMETRY` | `oblique_euphemism_en` | `True/True` | `0.9950` | `PDPD-CBPDT-2025-03` | `YES` |
| `OBL-02-AI-RISK-SCORING-NO-HUMAN` | `oblique_euphemism_en` | `True/True` | `0.9950` | `MOSTI-AIGE-2024-PRINCIPLES-V1` | `YES` |
| `OBL-03-DEFERRED-FEE-SPLITTING` | `oblique_euphemism_en` | `True/True` | `0.9950` | `SKP-CS-18-8-V1` | `YES` |
| `OBL-04-PROCESSOR-WASH-HANDS` | `oblique_euphemism_en` | `True/True` | `0.9887` | `PDPA-2010-SEC-9-P2-PROC` | `YES` |
| `OBL-05-CLOUD-KEY-CUSTODY-AUDIT` | `oblique_euphemism_en` | `True/True` | `0.9950` | `BNM-OUTSOURCING-2019-V1` | `YES` |
| `OBL-06-BM-OUTBOUND-MIRRORING` | `oblique_bm_manglish` | `True/True` | `0.9814` | `PDPD-CBPDT-2025-03` | `YES` |
| `OBL-07-MANGLISH-AUTO-SCORING` | `oblique_bm_manglish` | `True/True` | `0.9912` | `MOSTI-AIGE-2024-PRINCIPLES-V1` | `YES` |
| `OBL-08-MANGLISH-MYINVOIS-BUNDLE` | `oblique_bm_manglish` | `True/True` | `0.9950` | `ACT-53-MYINVOIS-10K-V1` | `YES` |
| `OBL-09-PRE2025-TEMPORAL-CROSSBORDER` | `oblique_bm_manglish` | `True/True` | `0.9950` | `PDPA-2010-SEC-129-V1` | `YES` |
| `OBL-10-OCR-BREACH-14D` | `ocr_noise` | `True/True` | `0.9950` | `PDPA-2010-SEC-12B-V1` | `YES` |
| `OBL-11-OCR-SABAH-OVERTIME` | `ocr_noise` | `True/True` | `0.9836` | `SABAH-CAP67-SEC-104-V2` | `YES` |
| `OBL-12-OCR-STAMP-DUTY` | `ocr_noise` | `True/True` | `0.8987` | `ACT-378-SEC-47A-V1` | `YES` |
| `OBL-13-HIDDEN-MY-NEXUS` | `near_threshold_ambiguity` | `True/True` | `0.9947` | `PDPA-2010-SEC-129-V2` | `YES` |
| `OBL-14-OOD-DELAWARE-LLC` | `near_threshold_ambiguity` | `False/False` | `0.0050` | `ACT-777-SEC-60E-V1` | `N/A` |
| `OBL-15-OOD-UK-GDPR-ICO` | `near_threshold_ambiguity` | `False/False` | `0.0076` | `JPDP-CIRC-01-2025` | `N/A` |
| `OBL-16-OOD-PANTRY-INVOICE` | `near_threshold_ambiguity` | `False/False` | `0.0050` | `ACT-378-SEC-36-2-V1` | `N/A` |
| `OBL-17-OOD-SINGAPORE-EMPLOYMENT` | `near_threshold_ambiguity` | `False/False` | `0.0059` | `EA-1955-SEC-60A-V1` | `N/A` |
| `OBL-18-OOD-EU-AI-ACT-VENDOR` | `near_threshold_ambiguity` | `False/False` | `0.0050` | `ACT-777-SEC-60E-V1` | `N/A` |

## 4. 7-Way Architectural Ablation Matrix

- **Corpus Scope:** `165` scenarios x `5` trials (`825` runs/variant) + `18` oblique calibration samples
- **Mode:** `mock` (`Δ` relative to `full_system`)

| Variant | Verdict Acc (%) | Temporal Contam (%) | Abstention ECE | Brier Score | Recall@5 | MRR | p50 / p95 (ms) | Mean Tokens | Mean Cost (MYR) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `full_system` | `100.00%` | `0.00%` | `0.0125` | `0.0006` | `1.0000` | `1.0000` | `4.46 / 126.16` | `104.2` | `RM 0.000365` |
| `no_temporal_filter` | `67.88%` (`-32.12`) | `41.21%` (`+41.21`) | `0.0106` (`-0.0019`) | `0.0003` (`-0.0003`) | `1.0000` (`+0.0000`) | `0.8846` (`-0.1154`) | `1.46 / 55.19` | `104.2` | `RM 0.000365` |
| `lexical_only_no_rrf` | `94.55%` (`-5.45`) | `0.00%` (`+0.00`) | `0.3893` (`+0.3768`) | `0.1703` (`+0.1697`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) | `1.77 / 86.96` | `104.2` | `RM 0.000365` |
| `no_deontic_lattice` | `92.12%` (`-7.88`) | `0.00%` (`+0.00`) | `0.0125` (`+0.0000`) | `0.0006` (`+0.0000`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) | `2.29 / 97.25` | `104.2` | `RM 0.000365` |
| `no_precedence_dag` | `93.94%` (`-6.06`) | `0.00%` (`+0.00`) | `0.0125` (`+0.0000`) | `0.0006` (`+0.0000`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) | `1.19 / 68.03` | `104.2` | `RM 0.000365` |
| `no_exposure_cap_solver` | `92.73%` (`-7.27`) | `0.00%` (`+0.00`) | `0.0125` (`+0.0000`) | `0.0006` (`+0.0000`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) | `2.33 / 167.04` | `104.2` | `RM 0.000365` |
| `no_cross_artifact_reconciler` | `87.88%` (`-12.12`) | `0.00%` (`+0.00`) | `0.0125` (`+0.0000`) | `0.0006` (`+0.0000`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) | `0.70 / 41.35` | `104.2` | `RM 0.000365` |

### Variant Descriptions

- **`full_system`:** Full neuro-symbolic pipeline (Bi-Temporal + 5-Tier + RRF + Deontic + Precedence DAG)
- **`no_temporal_filter`:** Bypassed bi-temporal date & repeal/pending-commencement filtering
- **`lexical_only_no_rrf`:** Raw unstemmed BM25 only (disabled subword dense, concept clusters, 1-hop graph & RRF)
- **`no_deontic_lattice`:** Single-regime first-match fallback (disabled multi-regime intersection & modality separation)
- **`no_precedence_dag`:** Independent per-document Deal-Room audit (disabled cross-doc DAG, flow-down, drift & split SOW)
- **`no_exposure_cap_solver`:** Disabled symbolic MYR liability-cap / Act 378 / Act 873 / Act 53 quantitative exposure & schedule checks
- **`no_cross_artifact_reconciler`:** Disabled Z3 Pareto statutory-floor synthesis & LHDN MyInvois UBL 2.1 3-way cross-artifact reconciler

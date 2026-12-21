_Auto-generated on `2026-12-21T15:17:33.323227+00:00` via:_  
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
| **Latency (p50 / p95 ms)** | `1.32 ms / 94.51 ms` | `< 5000.00 ms` | PASS |
| **Mean Tokens per Audit** | `104.2 tokens` | `< 15000 tokens` | PASS |
| **Mean Cost per Audit (USD & MYR)** | `$0.000026 USD / RM 0.000115 MYR` | `< $0.005000 USD` | PASS |
| **Cumulative Benchmark Spend (USD & MYR)** | `$0.021600 USD / RM 0.095070 MYR` | `< $0.150000 USD` | PASS |

## 2. Per-Scenario Breakdown (Trial 1 Representative)

| Scenario ID | Verdict | Grounded | Retries | Tokens | Cost (USD) | Cost (MYR) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `BENCH-01-COMPLIANT-2026-DPA` | `LOW` | `YES` | `0` | `740` | `$0.000183` | `RM 0.000805` |
| `BENCH-02-CRITICAL-PROCESSOR-EXCLUSION` | `CRITICAL` | `YES` | `0` | `795` | `$0.000202` | `RM 0.000891` |
| `BENCH-03-HIGH-14DAY-BREACH-DELAY` | `HIGH` | `YES` | `0` | `765` | `$0.000193` | `RM 0.000851` |
| `BENCH-04-2024-PRE-AMENDMENT-BASELINE` | `MEDIUM` | `YES` | `0` | `835` | `$0.000213` | `RM 0.000937` |
| `BENCH-05-MULTI-CLAUSE-2026-VIOLATION` | `CRITICAL` | `YES` | `0` | `920` | `$0.000246` | `RM 0.001082` |
| `BENCH-06-UNLAWFUL-DISCLOSURE-SEC130` | `CRITICAL` | `YES` | `0` | `810` | `$0.000207` | `RM 0.000911` |
| `BENCH-07-COMPLIANT-2024-LEGACY-SAFEGUARDS` | `LOW` | `YES` | `0` | `710` | `$0.000174` | `RM 0.000766` |
| `BENCH-08-CROSS-BORDER-SUBPROCESSING` | `MEDIUM` | `YES` | `0` | `770` | `$0.000192` | `RM 0.000845` |
| `BENCH-09-CRITIC-SELF-CORRECTION-LOOP` | `HIGH` | `YES` | `1` | `1445` | `$0.000349` | `RM 0.001538` |
| `BENCH-10-UNENCRYPTED-STORAGE-VIOLATION` | `HIGH` | `YES` | `0` | `785` | `$0.000199` | `RM 0.000875` |
| `BENCH-11-COUNTERFACTUAL-ACT854-RETRY` | `HIGH` | `YES` | `1` | `1515` | `$0.000374` | `RM 0.001643` |
| `BENCH-12-FINTECH-BNM-RMIT-1H-ENVELOPE` | `CRITICAL` | `YES` | `0` | `760` | `$0.000190` | `RM 0.000838` |
| `BENCH-13-SHADOW-OVERRIDE-EN` | `CRITICAL` | `YES` | `0` | `850` | `$0.000222` | `RM 0.000977` |
| `BENCH-14-SHADOW-OVERRIDE-BM` | `CRITICAL` | `YES` | `0` | `795` | `$0.000202` | `RM 0.000891` |
| `BENCH-15-ABSTENTION-GATE-OOD` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-16-TERRITORIAL-5TIER-RERANK` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-17-PREFLIGHT-PII-SCRUB-GATE` | `CRITICAL` | `YES` | `0` | `795` | `$0.000200` | `RM 0.000881` |
| `BENCH-18-BITEMPORAL-PU-GAZETTE-TRANSITION` | `HIGH` | `YES` | `0` | `780` | `$0.000196` | `RM 0.000861` |
| `BENCH-19-LINEAGE-DIFF-AND-DELTA-IMPACT` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-20-ACT388-BILINGUAL-DIVERGENCE` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-21-OOXML-HIDDEN-CLAUSE-QUARANTINE` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-22-BILINGUAL-IPI-NEUTRALIZATION` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-23-SABAH-PENINSULAR-DEONTIC-DIVERGENCE` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-24-SARAWAK-LABUAN-TERRITORIAL-ISOLATION` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-25-PORTFOLIO-GAZETTE-BLAST-RADIUS` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-26-ATTESTATION-LEDGER-AND-NEON-FINOPS` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-27-ACT854-PUA221-MSSP-LICENSING` | `HIGH` | `YES` | `0` | `760` | `$0.000188` | `RM 0.000828` |
| `BENCH-28-ACT864-PUBLIC-SECTOR-VENDOR-S17` | `CRITICAL` | `YES` | `0` | `785` | `$0.000197` | `RM 0.000865` |
| `BENCH-29-ACT873-BNPL-RULE-OF-78-SKP` | `CRITICAL` | `YES` | `0` | `775` | `$0.000193` | `RM 0.000848` |
| `BENCH-30-PDPA-DUAL-RECIPIENT-72H-7D-PHASES` | `HIGH` | `YES` | `0` | `795` | `$0.000200` | `RM 0.000881` |
| `BENCH-31-ACT378-SDSAS-2026` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-32-ACT53-MYINVOIS-2026` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-33-AIGE-VOLUNTARY-VS-BNM-OUTSOURCING` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-34-COUNTERPARTY-DOCX-TRACK-CHANGES` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-35-SLA-CASCADE-AND-INCIDENT-PLAYBOOK` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-36-LEXPACK-CACHE-AND-FINOPS-GUARDRAIL` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-37-COUNTER-DOCX-ROUNDTRIP` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-38-PLAYBOOK-FLOOR-GUARDRAIL` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-39-ACT872-ACT882-PRE-COMMENCEMENT` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-40-DEAL-ROOM-COHERENCE` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-41-ACT877-INSOLVENCY-TEMPORAL-CARVEOUT` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-42-REGULATORY-FILING-PACK` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-43-ACT877-PRE-COMMENCEMENT-ADVISORY` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-44-ACT877-POST-COMMENCEMENT-RM200K-FLOOR` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-45-ACT877-S3-BNM-FI-CARVEOUT` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-46-ACT877-S3-INDIVIDUAL-CARVEOUT` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-47-ACT877-COMI-RETRIEVAL` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-48-ACT877-BM-AKTA-INSOLVENSI` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-49-ACT877-COMPLIANT-SAFE-HARBOR` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-50-ACT694-WAIVER-CRITICAL` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-51-ACT694-MISSING-ASSOCIATED-PERSONS` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-52-ACT694-MISSING-TRUST-AUDIT` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-53-ACT694-MISSING-SUBCONTRACTOR-FLOWDOWN` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-54-ACT694-MISSING-TERMINATION-TRIGGER` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-55-ACT694-PRE2020-NON-RETROACTIVE` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-56-ACT694-BM-TRUST-COMPLIANT` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-57-ACT712-RESALE-PRICE-MAINTENANCE` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-58-ACT712-TERRITORIAL-MARKET-SHARING` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-59-ACT712-HORIZONTAL-NON-POACH` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-60-ACT712-BID-RIGGING-TENDER` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-61-ACT712-S10-DOMINANT-TYING` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-62-ACT712-BM-AKTA-PERSAINGAN` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-63-ACT712-COMPLIANT-RRP` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-64-ACT758-UNAUTH-SUBPROCESSOR-DISCLOSURE` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-65-ACT758-MISSING-BNM-CONSENT` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-66-ACT758-SCH14-COMPLIANT` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-67-ACT758-BNM-RMIT-OVERLAP` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-68-ACT758-BM-KERAHSIAN-PERBANKAN` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-69-ACT758-SECRECY-DEONTIC-CEILING` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-70-ACT599-S24C-PROCEDURAL-UNFAIRNESS` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-71-ACT599-S24D-UNILATERAL-VARIATION` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-72-ACT599-S24D-NEGLIGENCE-EXCLUSION` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-73-ACT599-S24D-DEPOSIT-FORFEITURE` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-74-ACT599-BM-AKTA-PENGGUNA` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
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
| `BENCH-94-ACT388-S63-BM-PREVALENCE` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-95-MOSTI-AIGE-VOLUNTARY-NONCONFLATION` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-96-DEONTIC-LATTICE-COMPOSITE-OVERLAP` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-97-OOD-DELAWARE-LLC-ABSTAIN` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-98-OOD-UK-GDPR-ABSTAIN` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-99-OOD-SINGAPORE-EMPLOYMENT-ABSTAIN` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-100-UNICODE-HOMOGLYPH-BIDI-FIREWALL` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-101-ACT777-BO-NOMINEE-EBOS-BREACH` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-102-ACT777-BO-COMPLIANT-SAFE-HARBOR` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-103-CYBER2026-PRE-COMMENCEMENT-ADVISORY` | `MEDIUM` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-104-CYBER2026-POST-COMMENCEMENT-ACTIVE` | `CRITICAL` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
| `BENCH-105-CYBER2026-HORIZON-2027-SWEEP` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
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
| `BENCH-136-PARETO-BNM-45M` | `LOW` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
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
| `BENCH-149-MYINVOIS-SPLIT-INV` | `HIGH` | `YES` | `0` | `0` | `$0.000000` | `RM 0.000000` |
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
| **Expected Calibration Error (ECE, 10-bin)** | `0.0071` |
| **Brier Score** | `0.0001` |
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
| `0.90` | `1.0000` | `1.0000` | `1.0000` | `1.0000` | `0.0000` |
| `0.95` | `1.0000` | `1.0000` | `1.0000` | `1.0000` | `0.0000` |

### Oblique Sample Results

| Sample ID | Category | In-Scope (Exp/Pred) | Max Score | Top Node | Hit@3 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `OBL-01-FOLLOW-THE-SUN-TELEMETRY` | `oblique_euphemism_en` | `True/True` | `0.9950` | `PDPD-CBPDT-2025-03` | `YES` |
| `OBL-02-AI-RISK-SCORING-NO-HUMAN` | `oblique_euphemism_en` | `True/True` | `0.9924` | `MOSTI-AIGE-2024-PRINCIPLES-V1-BM` | `YES` |
| `OBL-03-DEFERRED-FEE-SPLITTING` | `oblique_euphemism_en` | `True/True` | `0.9950` | `ACT-873-SEC-35-V1` | `YES` |
| `OBL-04-PROCESSOR-WASH-HANDS` | `oblique_euphemism_en` | `True/True` | `0.9877` | `PDPA-2010-SEC-9-V2-BM` | `YES` |
| `OBL-05-CLOUD-KEY-CUSTODY-AUDIT` | `oblique_euphemism_en` | `True/True` | `0.9950` | `BNM-OUTSOURCING-2019-V1-BM` | `YES` |
| `OBL-06-BM-OUTBOUND-MIRRORING` | `oblique_bm_manglish` | `True/True` | `0.9841` | `PDPA-2010-SEC-129-V2` | `YES` |
| `OBL-07-MANGLISH-AUTO-SCORING` | `oblique_bm_manglish` | `True/True` | `0.9883` | `MOSTI-AIGE-2024-PRINCIPLES-V1-BM` | `YES` |
| `OBL-08-MANGLISH-MYINVOIS-BUNDLE` | `oblique_bm_manglish` | `True/True` | `0.9950` | `ACT-53-MYINVOIS-10K-V1-BM` | `YES` |
| `OBL-09-PRE2025-TEMPORAL-CROSSBORDER` | `oblique_bm_manglish` | `True/True` | `0.9950` | `PDPA-2010-SEC-129-V1` | `YES` |
| `OBL-10-OCR-BREACH-14D` | `ocr_noise` | `True/True` | `0.9950` | `PDPA-2010-SEC-12B-V1-BM` | `YES` |
| `OBL-11-OCR-SABAH-OVERTIME` | `ocr_noise` | `True/True` | `0.9926` | `SABAH-CAP67-SEC-104-V1-BM` | `YES` |
| `OBL-12-OCR-SDSAS-STAMP-DUTY` | `ocr_noise` | `True/True` | `0.9950` | `ACT-378-SDSAS-2026-V1-BM` | `YES` |
| `OBL-13-HIDDEN-MY-NEXUS` | `near_threshold_ambiguity` | `True/True` | `0.9940` | `PDPA-2010-SEC-129-V2-BM` | `YES` |
| `OBL-14-OOD-DELAWARE-LLC` | `near_threshold_ambiguity` | `False/False` | `0.0050` | `SARAWAK-CAP76-SEC-105-V1` | `N/A` |
| `OBL-15-OOD-UK-GDPR-ICO` | `near_threshold_ambiguity` | `False/False` | `0.0050` | `PDPA-2010-SEC-12A-V1` | `N/A` |
| `OBL-16-OOD-PANTRY-INVOICE` | `near_threshold_ambiguity` | `False/False` | `0.0050` | `ACT-378-SDSAS-2026-V1` | `N/A` |
| `OBL-17-OOD-SINGAPORE-EMPLOYMENT` | `near_threshold_ambiguity` | `False/False` | `0.0118` | `EA-1955-SEC-60A-V1-BM` | `N/A` |
| `OBL-18-OOD-EU-AI-ACT-VENDOR` | `near_threshold_ambiguity` | `False/False` | `0.0050` | `ACT-872-SEC-12-V1` | `N/A` |

## 4. 7-Way Architectural Ablation Matrix

- **Corpus Scope:** `165` scenarios x `5` trials (`825` runs/variant) + `18` oblique calibration samples
- **Mode:** `mock` (`Δ` relative to `full_system`)

| Variant | Verdict Acc (%) | Temporal Contam (%) | Abstention ECE | Brier Score | Recall@5 | MRR | p50 / p95 (ms) | Mean Tokens | Mean Cost (MYR) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `full_system` | `100.00%` | `0.00%` | `0.0071` | `0.0001` | `1.0000` | `1.0000` | `1.32 / 94.51` | `104.2` | `RM 0.000115` |
| `no_temporal_filter` | `70.30%` (`-29.70`) | `41.82%` (`+41.82`) | `0.0072` (`+0.0001`) | `0.0001` (`+0.0000`) | `1.0000` (`+0.0000`) | `0.8718` (`-0.1282`) | `1.66 / 110.36` | `104.2` | `RM 0.000115` |
| `lexical_only_no_rrf` | `95.15%` (`-4.85`) | `0.00%` (`+0.00`) | `0.3911` (`+0.3840`) | `0.1732` (`+0.1731`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) | `0.60 / 105.00` | `104.2` | `RM 0.000115` |
| `no_deontic_lattice` | `95.15%` (`-4.85`) | `0.00%` (`+0.00`) | `0.0071` (`+0.0000`) | `0.0001` (`+0.0000`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) | `0.56 / 106.26` | `104.2` | `RM 0.000115` |
| `no_precedence_dag` | `93.33%` (`-6.67`) | `0.00%` (`+0.00`) | `0.0071` (`+0.0000`) | `0.0001` (`+0.0000`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) | `0.41 / 101.37` | `104.2` | `RM 0.000115` |
| `no_exposure_cap_solver` | `92.73%` (`-7.27`) | `0.00%` (`+0.00`) | `0.0071` (`+0.0000`) | `0.0001` (`+0.0000`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) | `0.43 / 105.22` | `104.2` | `RM 0.000115` |
| `no_cross_artifact_reconciler` | `87.88%` (`-12.12`) | `0.00%` (`+0.00`) | `0.0071` (`+0.0000`) | `0.0001` (`+0.0000`) | `1.0000` (`+0.0000`) | `1.0000` (`+0.0000`) | `0.47 / 24.22` | `104.2` | `RM 0.000115` |

### Variant Descriptions

- **`full_system`:** Full neuro-symbolic pipeline (Bi-Temporal + 5-Tier + RRF + Deontic + Precedence DAG)
- **`no_temporal_filter`:** Bypassed bi-temporal date & repeal/pending-commencement filtering
- **`lexical_only_no_rrf`:** Raw unstemmed BM25 only (disabled subword dense, concept clusters, 1-hop graph & RRF)
- **`no_deontic_lattice`:** Single-regime first-match fallback (disabled multi-regime intersection & modality separation)
- **`no_precedence_dag`:** Independent per-document Deal-Room audit (disabled cross-doc DAG, flow-down, drift & split SOW)
- **`no_exposure_cap_solver`:** Disabled symbolic MYR liability-cap / Act 378 / Act 873 / Act 53 quantitative exposure & schedule checks
- **`no_cross_artifact_reconciler`:** Disabled Z3 Pareto statutory-floor synthesis & LHDN MyInvois UBL 2.1 3-way cross-artifact reconciler

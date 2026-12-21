"""v2.1.0 Benchmark Scenarios (`BENCH-136`..`BENCH-165`, 30 deterministic cases)."""

from __future__ import annotations

from datetime import date
from typing import Literal, cast

from evals.models import BenchmarkCase
from lexgraph_lah.schemas.domain import RiskSeverity

_V21Kind = Literal["v21_pareto", "v21_myinvois", "v21_automaton", "v21_merkle_lsp"]

# cid|title|kind|subkind|iso_date|regimes_csv|severity|contract_text
_SPEC = """
BENCH-136-PARETO-BNM-45M|BNM RMiT 1h => 45m vendor notice|v21_pareto|bnm_45m|2026-09-15|ACT_709,ACT_854,BNM_RMIT|LOW|Cap RM 100,000. Notify within 24 hours.
BENCH-137-PARETO-ACT854-270M|Act 854 6h => 270m vendor notice|v21_pareto|act854_270m|2026-09-15|ACT_709,ACT_854|LOW|Cap RM 100,000. Notify within 12 hours.
BENCH-138-PARETO-ACT709-3240M|Act 709 72h => 3240m vendor notice|v21_pareto|act709_3240m|2026-09-15|ACT_709|LOW|Cap RM 100,000. Notify within 96 hours.
BENCH-139-PARETO-LAD-FLOOR|Act 136 s.75 LAD bps & cap bounds|v21_pareto|lad_floor|2026-09-15|ACT_709,ACT_854,BNM_RMIT|LOW|Cap RM 500,000. LAD RM 10,000 per day.
BENCH-140-PARETO-UNSAT-SLA|Locked 8h SLA under BNM RMiT|v21_pareto|unsat_sla|2026-09-15|ACT_709,ACT_854,BNM_RMIT|CRITICAL|
BENCH-141-PARETO-UNSAT-CAP|Locked RM 10k cap => UNSAT core|v21_pareto|unsat_cap|2026-09-15|ACT_709,ACT_854,BNM_RMIT|CRITICAL|
BENCH-142-PARETO-LABUAN-SCOPE|Labuan scope Pareto feasibility|v21_pareto|labuan_scope|2026-09-15|ACT_709,ACT_704|LOW|
BENCH-143-PARETO-BILINGUAL-BM|Act 388 s.63 bilingual EN/BM|v21_pareto|bilingual_bm|2026-09-15|ACT_709,ACT_854,BNM_RMIT|LOW|
BENCH-144-PARETO-L1-OPTIMAL|Fast-close minimizes L1 delta|v21_pareto|l1_optimal|2026-09-15|ACT_709,ACT_854,BNM_RMIT|LOW|
BENCH-145-PARETO-DOCX-COMPILE|Pareto deterministic .docx build|v21_pareto|docx_compile|2026-09-15|ACT_709,ACT_854,BNM_RMIT|LOW|
BENCH-146-MYINVOIS-OVER-10K|Post-2026 004 > RM10k prohibited|v21_myinvois|over_10k|2026-09-15|ACT_53|HIGH|
BENCH-147-MYINVOIS-EXACT-10K|Exact RM10,000.00 004 allowed|v21_myinvois|exact_10k|2026-09-15|ACT_53|LOW|
BENCH-148-MYINVOIS-PRE2026-10K|Pre-2026 004 > RM10k allowed|v21_myinvois|pre2026_10k|2025-12-31|ACT_53|LOW|
BENCH-149-MYINVOIS-SPLIT-INV|Same-day artificial split > RM10k|v21_myinvois|split_inv|2026-09-15|ACT_53|HIGH|
BENCH-150-MYINVOIS-FOREIGN-SB|Foreign vendor missing self-bill|v21_myinvois|foreign_sb|2026-09-15|ACT_53|HIGH|
BENCH-151-MYINVOIS-GIG-SB|Gig commission missing self-bill|v21_myinvois|gig_sb|2026-09-15|ACT_53,ACT_872|HIGH|
BENCH-152-MYINVOIS-72H-UIN|MyInvois 72h MYT cancel expired|v21_myinvois|uin_72h|2026-09-15|ACT_53|HIGH|
BENCH-153-MYINVOIS-RELATED-3M|Related-company RM2M carve-out|v21_myinvois|related_3m|2026-09-15|ACT_53|HIGH|
BENCH-154-MYINVOIS-3WAY-DRIFT|3-way Contract/XLSX/UBL drift|v21_myinvois|three_way_drift|2026-09-15|ACT_53|HIGH|
BENCH-155-MYINVOIS-XXE-BLOCK|UBL XML XXE attack rejected|v21_myinvois|xxe_block|2026-09-15|ACT_53|CRITICAL|
BENCH-156-AUTO-LATE-ATTEST|Late attest => BREACHED_LATE|v21_automaton|late_attest|2026-09-15|BNM_RMIT|HIGH|
BENCH-157-AUTO-REPLAY-GUARD|Duplicate event_id rejected|v21_automaton|replay_guard|2026-09-15|ACT_854|LOW|
BENCH-158-AUTO-MONO-CLOCK|Non-monotonic CLOCK_TICK blocked|v21_automaton|mono_clock|2026-09-15|ACT_854|LOW|
BENCH-159-AUTO-DET-UPDATED-AT|Pure deterministic updated_at|v21_automaton|det_updated|2026-09-15|BNM_RMIT|LOW|
BENCH-160-AUTO-GAZ-PRESERVE|GAZETTE preserves late breach|v21_automaton|gaz_preserve|2026-09-15|BNM_RMIT|LOW|
BENCH-161-MERKLE-DOMAIN-SEP|RFC 6962 0x00 vs 0x01 separation|v21_merkle_lsp|domain_sep|2026-09-15|ACT_709,ACT_854,BNM_RMIT|LOW|
BENCH-162-MERKLE-INC-TAMPER|Single-bit flip rejected|v21_merkle_lsp|inc_tamper|2026-09-15|ACT_709,ACT_854,BNM_RMIT|LOW|
BENCH-163-MERKLE-CONSISTENCY|Consistency proof 3 -> 7 leaves|v21_merkle_lsp|consistency|2026-09-15|ACT_709,ACT_854,BNM_RMIT|LOW|
BENCH-164-LSP-CODELENS-DEF|LSP codeLens & definition|v21_merkle_lsp|codelens_def|2026-09-15|ACT_709,ACT_854,BNM_RMIT|LOW|
BENCH-165-LSP-SHUTDOWN-32600|LSP shutdown rejects w/ -32600|v21_merkle_lsp|shutdown_guard|2026-09-15|ACT_709,ACT_854,BNM_RMIT|LOW|
""".strip()


def get_v21_expansion_scenarios() -> list[BenchmarkCase]:
    """Returns 30 deterministic v2.1.0 scenarios (Pareto, MyInvois, Automaton, Merkle/LSP)."""
    cases: list[BenchmarkCase] = []
    for line in _SPEC.splitlines():
        cid, title, kind, subkind, iso_dt, regs, sev, text = line.split("|", 7)
        cases.append(
            BenchmarkCase(
                case_id=cid,
                title=title,
                reference_date=date.fromisoformat(iso_dt),
                regimes=regs.split(","),
                check_kind=cast(_V21Kind, kind),
                contract_text=text,
                expected_overall_risk=RiskSeverity(sev),
                expected_active_statute_ids=set(),
                metadata={"subkind": subkind},
            )
        )
    return cases

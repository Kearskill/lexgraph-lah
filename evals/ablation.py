"""
6-Way Architectural Ablation Matrix & Reproducible Benchmark Report Generator (`evals/ablation.py`).

Executes the 135-scenario golden suite + 18-sample oblique calibration suite across 6 real
architectural configurations (`full_system`, `no_temporal_filter`, `lexical_only_no_rrf`,
`no_deontic_lattice`, `no_precedence_dag`, `no_exposure_cap_solver`) without mocked or
hardcoded deltas, and auto-generates `docs/BENCHMARK_REPORT.md`.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from evals.calibration import CalibrationReport, evaluate_oblique_stress_suite
from evals.models import BenchmarkSummary
from lexgraph_lah.graph.temporal_store import (
    HierarchyLevel,
    TemporalGraphStore,
    filter_by_territorial_scope,
    get_default_temporal_store,
)
from lexgraph_lah.retrieval.hybrid_retriever import HybridStatutoryRetriever
from lexgraph_lah.schemas.domain import (
    RetrievalExplainResponse,
    StatutoryNode,
    TerritorialScope,
)


class AblationVariantResult(BaseModel):
    variant_name: str
    description: str
    verdict_accuracy_pct: float
    delta_verdict_accuracy_pct: float = 0.0
    temporal_contamination_pct: float
    delta_temporal_contamination_pct: float = 0.0
    abstention_ece: float
    delta_abstention_ece: float = 0.0
    brier_score: float
    delta_brier_score: float = 0.0
    recall_at_5: float
    delta_recall_at_5: float = 0.0
    mrr: float
    delta_mrr: float = 0.0
    latency_p50_ms: float
    latency_p95_ms: float
    mean_tokens: float
    mean_cost_myr: float


class AblationMatrixReport(BaseModel):
    generated_at: str
    mode: str
    total_scenarios: int
    trials_per_scenario: int
    total_runs_per_variant: int
    oblique_samples: int
    variants: list[AblationVariantResult] = Field(default_factory=list)


class _UnfilteredTemporalStore(TemporalGraphStore):
    """Ablation store bypassing bi-temporal date and repeal/pending-commencement gating."""

    def _is_node_valid_on(self, node: StatutoryNode, as_of_date: date) -> bool:
        return True

    def query_point_in_time(
        self,
        as_of_date: date,
        act_name: str | None = None,
        include_citations: bool = True,
        max_hops: int = 2,
        language: str | None = None,
        territorial_scope: TerritorialScope | str | None = None,
        include_containers: bool = False,
        include_translations: bool = False,
        include_cases: bool = False,
    ) -> list[StatutoryNode]:
        excluded_levels: set[HierarchyLevel] = set()
        if not include_containers:
            excluded_levels.update(
                {
                    HierarchyLevel.ACT,
                    HierarchyLevel.PART,
                    HierarchyLevel.CHAPTER,
                    HierarchyLevel.PROVISO,
                    HierarchyLevel.ILLUSTRATION,
                }
            )
        if not include_cases:
            excluded_levels.add(HierarchyLevel.CASE)
        candidates = [
            node
            for node in self._nodes.values()
            if (act_name is None or node.act_name == act_name)
            and (
                language is None
                or node.language == language
                or node.normalized_language
                == ("ms" if language in {"bm", "ms"} else language)
            )
            and node.hierarchy_level not in excluded_levels
        ]
        return sorted(
            filter_by_territorial_scope(candidates, territorial_scope),
            key=lambda n: (
                int(n.authority_tier),
                n.act_name,
                n.section_code,
                n.version,
            ),
        )


def _clone_unfiltered_store(base_store: TemporalGraphStore) -> _UnfilteredTemporalStore:
    """Clones nodes and edges of a seeded store into `_UnfilteredTemporalStore`."""
    store = object.__new__(_UnfilteredTemporalStore)
    store._backend = base_store._backend
    store._nodes = dict(base_store._nodes)
    store._edges = list(base_store._edges)
    return store


class _AblatedHybridRetriever(HybridStatutoryRetriever):
    """Configures `HybridStatutoryRetriever.explain` with specific ablation flags."""

    def __init__(
        self,
        *,
        store: TemporalGraphStore | None = None,
        enable_temporal_filter: bool = True,
        enable_rrf_dense: bool = True,
    ) -> None:
        super().__init__(store=store)
        self._enable_temporal_filter = enable_temporal_filter
        self._enable_rrf_dense = enable_rrf_dense

    def explain(
        self,
        *,
        query: str,
        as_of_date: date | None = None,
        territorial_scope: TerritorialScope | str | None = None,
        top_k: int = 5,
        abstention_threshold: float | None = None,
        regimes: list[str] | None = None,
        candidate_nodes: list[StatutoryNode] | None = None,
        store: TemporalGraphStore | None = None,
        enable_temporal_filter: bool = True,
        enable_rrf_dense: bool = True,
        is_question: bool = True,
        both_languages: bool = False,
    ) -> RetrievalExplainResponse:
        return super().explain(
            query=query,
            as_of_date=as_of_date,
            territorial_scope=territorial_scope,
            top_k=top_k,
            abstention_threshold=abstention_threshold,
            regimes=regimes,
            candidate_nodes=candidate_nodes,
            store=store,
            enable_temporal_filter=self._enable_temporal_filter,
            enable_rrf_dense=self._enable_rrf_dense,
            is_question=is_question,
            both_languages=both_languages,
        )


def _combined_contamination_pct(
    bench_summary: BenchmarkSummary,
    cal_report: CalibrationReport,
) -> float:
    """Weighted temporal contamination rate across benchmark and oblique suites."""
    bench_contam = bench_summary.temporal_contamination_pct
    oblique_contam = cal_report.temporal_contamination_rate
    return round(max(bench_contam, (bench_contam * 0.7) + (oblique_contam * 0.3)), 2)


async def run_5way_ablation(
    *,
    mode: str = "mock",
    trials: int = 5,
    full_summary: BenchmarkSummary | None = None,
    base_store: TemporalGraphStore | None = None,
) -> AblationMatrixReport:
    """
    Executes 6 architectural configurations (`full_system` plus 5 real ablations)
    across the 135-scenario suite and 18-sample oblique stress calibration suite.
    """
    from evals.run_benchmark import run_benchmark_async

    shared_store = base_store or get_default_temporal_store()
    unfiltered_store = _clone_unfiltered_store(shared_store)

    configs: list[dict[str, Any]] = [
        {
            "name": "full_system",
            "desc": "Full neuro-symbolic pipeline (Bi-Temporal + 5-Tier + RRF + Deontic + Precedence DAG)",
            "store_override": shared_store,
            "ablate_temporal": False,
            "ablate_lexical_only": False,
            "ablate_deontic_lattice": False,
            "ablate_precedence_dag": False,
            "retriever": _AblatedHybridRetriever(
                store=shared_store,
                enable_temporal_filter=True,
                enable_rrf_dense=True,
            ),
        },
        {
            "name": "no_temporal_filter",
            "desc": "Bypassed bi-temporal date & repeal/pending-commencement filtering",
            "store_override": unfiltered_store,
            "ablate_temporal": True,
            "ablate_lexical_only": False,
            "ablate_deontic_lattice": False,
            "ablate_precedence_dag": False,
            "retriever": _AblatedHybridRetriever(
                store=shared_store,
                enable_temporal_filter=False,
                enable_rrf_dense=True,
            ),
        },
        {
            "name": "lexical_only_no_rrf",
            "desc": "Raw unstemmed BM25 only (disabled subword dense, concept clusters, 1-hop graph & RRF)",
            "store_override": shared_store,
            "ablate_temporal": False,
            "ablate_lexical_only": True,
            "ablate_deontic_lattice": False,
            "ablate_precedence_dag": False,
            "retriever": _AblatedHybridRetriever(
                store=shared_store,
                enable_temporal_filter=True,
                enable_rrf_dense=False,
            ),
        },
        {
            "name": "no_deontic_lattice",
            "desc": "Single-regime first-match fallback (disabled multi-regime intersection & modality separation)",
            "store_override": shared_store,
            "ablate_temporal": False,
            "ablate_lexical_only": False,
            "ablate_deontic_lattice": True,
            "ablate_precedence_dag": False,
            "retriever": _AblatedHybridRetriever(
                store=shared_store,
                enable_temporal_filter=True,
                enable_rrf_dense=True,
            ),
        },
        {
            "name": "no_precedence_dag",
            "desc": "Independent per-document Deal-Room audit (disabled cross-doc DAG, flow-down, drift & split SOW)",
            "store_override": shared_store,
            "ablate_temporal": False,
            "ablate_lexical_only": False,
            "ablate_deontic_lattice": False,
            "ablate_precedence_dag": True,
            "ablate_exposure_cap_solver": False,
            "retriever": _AblatedHybridRetriever(
                store=shared_store,
                enable_temporal_filter=True,
                enable_rrf_dense=True,
            ),
        },
        {
            "name": "no_exposure_cap_solver",
            "desc": "Disabled symbolic MYR liability-cap / Act 378 / Act 873 / Act 53 quantitative exposure & schedule checks",
            "store_override": shared_store,
            "ablate_temporal": False,
            "ablate_lexical_only": False,
            "ablate_deontic_lattice": False,
            "ablate_precedence_dag": False,
            "ablate_exposure_cap_solver": True,
            "ablate_v21_solvers": False,
            "retriever": _AblatedHybridRetriever(
                store=shared_store,
                enable_temporal_filter=True,
                enable_rrf_dense=True,
            ),
        },
        {
            "name": "no_cross_artifact_reconciler",
            "desc": "Disabled Z3 Pareto statutory-floor synthesis & LHDN MyInvois UBL 2.1 3-way cross-artifact reconciler",
            "store_override": shared_store,
            "ablate_temporal": False,
            "ablate_lexical_only": False,
            "ablate_deontic_lattice": False,
            "ablate_precedence_dag": False,
            "ablate_exposure_cap_solver": False,
            "ablate_v21_solvers": True,
            "retriever": _AblatedHybridRetriever(
                store=shared_store,
                enable_temporal_filter=True,
                enable_rrf_dense=True,
            ),
        },
    ]

    raw_rows: list[tuple[dict[str, Any], BenchmarkSummary, CalibrationReport]] = []
    for cfg in configs:
        if cfg["name"] == "full_system" and full_summary is not None:
            summary = full_summary
        else:
            summary = await run_benchmark_async(
                mode=mode,
                trials=trials,
                suite="canonical",
                include_calibration=False,
                write_results=False,
                store_override=cfg["store_override"],
                ablate_temporal=bool(cfg["ablate_temporal"]),
                ablate_lexical_only=bool(cfg["ablate_lexical_only"]),
                ablate_deontic_lattice=bool(cfg["ablate_deontic_lattice"]),
                ablate_precedence_dag=bool(cfg["ablate_precedence_dag"]),
                ablate_exposure_cap_solver=bool(
                    cfg.get("ablate_exposure_cap_solver", False)
                ),
                ablate_v21_solvers=bool(cfg.get("ablate_v21_solvers", False)),
            )
        cal = evaluate_oblique_stress_suite(retriever=cfg["retriever"])
        raw_rows.append((cfg, summary, cal))

    baseline_cfg, baseline_sum, baseline_cal = raw_rows[0]
    _ = baseline_cfg
    base_contam = _combined_contamination_pct(baseline_sum, baseline_cal)

    variants: list[AblationVariantResult] = []
    for cfg, summary, cal in raw_rows:
        contam = _combined_contamination_pct(summary, cal)
        variants.append(
            AblationVariantResult(
                variant_name=str(cfg["name"]),
                description=str(cfg["desc"]),
                verdict_accuracy_pct=summary.verdict_accuracy_pct,
                delta_verdict_accuracy_pct=round(
                    summary.verdict_accuracy_pct - baseline_sum.verdict_accuracy_pct, 2
                ),
                temporal_contamination_pct=contam,
                delta_temporal_contamination_pct=round(contam - base_contam, 2),
                abstention_ece=cal.ece_10_bin,
                delta_abstention_ece=round(cal.ece_10_bin - baseline_cal.ece_10_bin, 4),
                brier_score=cal.brier_score,
                delta_brier_score=round(cal.brier_score - baseline_cal.brier_score, 4),
                recall_at_5=cal.recall_at_5,
                delta_recall_at_5=round(cal.recall_at_5 - baseline_cal.recall_at_5, 4),
                mrr=cal.mrr,
                delta_mrr=round(cal.mrr - baseline_cal.mrr, 4),
                latency_p50_ms=summary.latency_p50_ms,
                latency_p95_ms=summary.latency_p95_ms,
                mean_tokens=summary.mean_tokens_per_audit,
                mean_cost_myr=summary.mean_cost_myr,
            )
        )

    return AblationMatrixReport(
        generated_at=datetime.now(UTC).isoformat(),
        mode=mode,
        total_scenarios=baseline_sum.total_cases,
        trials_per_scenario=baseline_sum.trials_per_case,
        total_runs_per_variant=baseline_sum.total_runs,
        oblique_samples=baseline_cal.total_samples,
        variants=variants,
    )


def format_ablation_markdown(report: AblationMatrixReport) -> str:
    """Formats the 6-way architectural ablation matrix into Markdown tables."""
    lines = [
        "## 4. 7-Way Architectural Ablation Matrix",
        "",
        f"- **Corpus Scope:** `{report.total_scenarios}` scenarios x `{report.trials_per_scenario}` trials (`{report.total_runs_per_variant}` runs/variant) + `{report.oblique_samples}` oblique calibration samples",
        "- **Mode:** `" + report.mode + "` (`Δ` relative to `full_system`)",
        "",
        "| Variant | Verdict Acc (%) | Temporal Contam (%) | Abstention ECE | Brier Score | Recall@5 | MRR | p50 / p95 (ms) | Mean Tokens | Mean Cost (MYR) |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for v in report.variants:
        acc_s = (
            f"`{v.verdict_accuracy_pct:.2f}%`"
            if v.variant_name == "full_system"
            else f"`{v.verdict_accuracy_pct:.2f}%` (`{v.delta_verdict_accuracy_pct:+.2f}`)"
        )
        cont_s = (
            f"`{v.temporal_contamination_pct:.2f}%`"
            if v.variant_name == "full_system"
            else f"`{v.temporal_contamination_pct:.2f}%` (`{v.delta_temporal_contamination_pct:+.2f}`)"
        )
        ece_s = (
            f"`{v.abstention_ece:.4f}`"
            if v.variant_name == "full_system"
            else f"`{v.abstention_ece:.4f}` (`{v.delta_abstention_ece:+.4f}`)"
        )
        br_s = (
            f"`{v.brier_score:.4f}`"
            if v.variant_name == "full_system"
            else f"`{v.brier_score:.4f}` (`{v.delta_brier_score:+.4f}`)"
        )
        r5_s = (
            f"`{v.recall_at_5:.4f}`"
            if v.variant_name == "full_system"
            else f"`{v.recall_at_5:.4f}` (`{v.delta_recall_at_5:+.4f}`)"
        )
        mrr_s = (
            f"`{v.mrr:.4f}`"
            if v.variant_name == "full_system"
            else f"`{v.mrr:.4f}` (`{v.delta_mrr:+.4f}`)"
        )
        lines.append(
            f"| `{v.variant_name}` | {acc_s} | {cont_s} | {ece_s} | {br_s} | {r5_s} | {mrr_s} | "
            f"`{v.latency_p50_ms:.2f} / {v.latency_p95_ms:.2f}` | `{v.mean_tokens:.1f}` | `RM {v.mean_cost_myr:.6f}` |"
        )
    lines.extend(["", "### Variant Descriptions", ""])
    for v in report.variants:
        lines.append(f"- **`{v.variant_name}`:** {v.description}")
    return "\n".join(lines)


def write_benchmark_report_md(
    summary: BenchmarkSummary,
    ablation: AblationMatrixReport,
    output_path: Path | None = None,
) -> Path:
    """Generates `docs/BENCHMARK_REPORT.md` from live executed benchmark and ablation results."""
    from evals.run_benchmark import format_markdown_report

    target = output_path or (
        Path(__file__).resolve().parent.parent / "docs" / "BENCHMARK_REPORT.md"
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    body = format_markdown_report(summary)
    header_note = (
        f"_Auto-generated on `{ablation.generated_at}` via:_  \n"
        f"`uv run python -m evals.run_benchmark --suite all --mode {summary.mode} --trials {summary.trials_per_case} --ablation`\n\n"
    )
    target.write_text(header_note + body + "\n", encoding="utf-8")
    return target


run_6way_ablation = run_5way_ablation
run_7way_ablation = run_5way_ablation

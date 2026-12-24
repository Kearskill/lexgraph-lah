"""Shared declarative rule evaluation, span collection, and attestation helpers."""

from __future__ import annotations

import functools
import hashlib
import json
import re
import time
import uuid
from collections.abc import Iterable, Sequence
from datetime import date, timedelta
from typing import TYPE_CHECKING, Any, Literal

from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import ComplianceSpanRecord, telemetry_registry

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore
    from lexgraph_lah.security.attestation_ledger import AttestationLedger

RM_AMOUNT_RE = re.compile(r"\bRM\s*([0-9][0-9,]*(?:\.\d+)?)\b", re.IGNORECASE)
_WHOLE_WORD_MAX_CHARS = 4
SEVERITY_RANK: dict[_d.RiskSeverity, int] = {
    _d.RiskSeverity.LOW: 1,
    _d.RiskSeverity.MEDIUM: 2,
    _d.RiskSeverity.HIGH: 3,
    _d.RiskSeverity.CRITICAL: 4,
}


def roll_act_388_s54(
    base_date: date,
    days: int,
    *,
    state_weekend: Literal["sat_sun", "fri_sat"] = "sat_sun",
    public_holidays: set[date] | None = None,
) -> tuple[date, date]:
    raw = base_date + timedelta(days=days)
    due = raw
    wknd = {5, 6} if state_weekend == "sat_sun" else {4, 5}
    hols = public_holidays or set()
    while due.weekday() in wknd or due in hols:
        due += timedelta(days=1)
    return raw, due


def spans_for_nodes(
    store: TemporalGraphStore, node_ids: Iterable[str]
) -> tuple[list[str], list[_d.SourceSpan]]:
    ids: list[str] = []
    objs: list[_d.SourceSpan] = []
    seen: set[str] = set()
    for nid in node_ids:
        if (node := store.nodes.get(nid)) is None:
            continue
        for sp in node.source_spans:
            if sp.span_id not in seen:
                seen.add(sp.span_id)
                ids.append(sp.span_id)
                objs.append(sp)
    return ids, objs


@functools.lru_cache(maxsize=4096)
def _keyword_re(keyword: str) -> re.Pattern[str]:
    starts = r"(?<![^\W_])" if keyword[:1].isalnum() else ""
    last = re.search(r"[^\W_]*$", keyword)
    word = last[0] if last else ""
    ends = ""
    if word.isdigit():
        ends = r"(?!\d)"
    elif word and len(word) <= _WHOLE_WORD_MAX_CHARS:
        ends = r"(?:e?s|e?d|ing)?(?![^\W_])"
    return re.compile(starts + re.escape(keyword) + ends)


def has_any(low: str, keywords: Iterable[str]) -> bool:
    """True when a keyword stands in the text as a word, or starts one.

    "exempt" finds "exemption", but "rmit" is not in "permitted" and short keywords must
    be whole words: "comi" is not in "coming".
    """
    return any(kw in low and _keyword_re(kw).search(low) for kw in keywords)


def canonical_json(payload: Any) -> str:
    return json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def extract_rm_amounts(text: str) -> list[float]:
    out: list[float] = []
    for m in RM_AMOUNT_RE.finditer(text):
        try:
            out.append(float(m.group(1).replace(",", "")))
        except ValueError:
            continue
    return out


def span_ids_for(store: TemporalGraphStore, node_ids: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for nid in node_ids:
        node = store.nodes.get(nid)
        if node is None:
            continue
        for sp in node.source_spans:
            if sp.span_id not in seen:
                seen.add(sp.span_id)
                out.append(sp.span_id)
    return out


def active_filter(active_ids: set[str], candidates: Sequence[str]) -> list[str]:
    if not active_ids:
        return list(candidates)
    filtered = [c for c in candidates if c in active_ids]
    return filtered or list(candidates)


def parse_dsl_rows(table: str, ncols: int, sep: str = "|") -> list[tuple[str, ...]]:
    rows: list[tuple[str, ...]] = []
    for raw in table.splitlines():
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split(sep, ncols - 1)
        if len(parts) != ncols:
            raise ValueError(
                f"Expected {ncols} cols in DSL row, got {len(parts)}: {ln[:60]}"
            )
        rows.append(tuple(parts))
    return rows


def compile_regex_dsl(
    table: str, flags: int = re.IGNORECASE
) -> tuple[tuple[str, re.Pattern[str]], ...]:
    return tuple((key, re.compile(pat, flags)) for key, pat in parse_dsl_rows(table, 2))


def parse_kw_dsl(table: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    return tuple(
        (key, tuple(k for k in raw.split(",") if k))
        for key, raw in parse_dsl_rows(table, 2)
    )


def ordered_clauses_schedules_first(
    ast_graph: _d.ContractASTGraph,
) -> list[_d.ContractClauseNode]:
    return [c for c in ast_graph.clauses if c.section_type == "SCHEDULE"] + [
        c for c in ast_graph.clauses if c.section_type != "SCHEDULE"
    ]


def make_clause_audit(
    *,
    clause_id: str,
    category: str,
    exact_quote: str,
    severity: _d.RiskSeverity,
    rationale: str,
    recommended_redline: str,
    store: TemporalGraphStore,
    violated_statute_ids: Sequence[str],
    active_ids: set[str] | None = None,
    overriding_clause_id: str | None = None,
    overriding_clause_quote: str | None = None,
    addresses_shadow_override: bool = False,
) -> _d.ClauseAudit:
    vids = (
        active_filter(active_ids, violated_statute_ids)
        if active_ids is not None
        else list(violated_statute_ids)
    )
    return _d.ClauseAudit(
        clause_id=clause_id,
        category=category,
        exact_quote=exact_quote,
        severity=severity,
        rationale=rationale,
        recommended_redline=recommended_redline,
        violated_statute_ids=vids,
        source_span_ids=span_ids_for(store, vids),
        overriding_clause_id=overriding_clause_id,
        overriding_clause_quote=overriding_clause_quote,
        addresses_shadow_override=addresses_shadow_override,
    )


def compute_envelope_state_hash(
    envelope: _d.CompositeDeonticEnvelope, as_of_date: date
) -> str:
    return sha256_hex(
        json.dumps(
            {
                "active_node_ids": sorted(envelope.active_node_ids),
                "envelope_hash": envelope.envelope_hash,
                "as_of_date": as_of_date.isoformat(),
            },
            sort_keys=True,
        )
    )


def record_zero_token_attestation(
    *,
    ledger: AttestationLedger,
    store: TemporalGraphStore,
    document_id: str,
    input_doc_sha256: str,
    graph_state_hash: str,
    as_of_date: date,
    regimes: list[str],
    territorial_scope: str,
    latency_ms: float,
    citation_span_ids: list[str],
    tenant_id: str,
    trace_prefix: str = "audit",
    model_used: str | None = None,
    active_statute_count: int = 0,
    extra_attributes: dict[str, Any] | None = None,
    manifest_id: str | None = None,
    record_span: bool = True,
) -> tuple[
    _d.ComplianceAttestationManifest, _d.TelemetrySummary, _d.AttestationLedgerRecord
]:
    from lexgraph_lah.security.attestation_ledger import compute_manifest_sha256

    trace_id = f"{trace_prefix}-{uuid.uuid4().hex[:8]}"
    telemetry = compute_telemetry_summary(
        prompt_tokens=0,
        completion_tokens=0,
        latency_ms=latency_ms,
        retry_count=0,
        is_verified_grounded=True,
        trace_id=trace_id,
    )
    manifest = _d.ComplianceAttestationManifest(
        **({"manifest_id": manifest_id} if manifest_id else {}),
        document_id=document_id,
        input_doc_sha256=input_doc_sha256,
        graph_state_hash=graph_state_hash,
        as_of_date=as_of_date,
        regimes=regimes,
        territorial_scope=territorial_scope,
        is_verified_grounded=True,
        retry_count=0,
        estimated_cost_usd=0.0,
        estimated_cost_myr=0.0,
        total_tokens=0,
        model_used=model_used,
        trace_id=trace_id,
        citation_span_ids=citation_span_ids,
    )
    manifest.manifest_sha256 = compute_manifest_sha256(manifest)
    led_rec = ledger.record(manifest, telemetry=telemetry)
    if record_span:
        telemetry_registry.record_span(
            ComplianceSpanRecord(
                span_id=trace_id,
                document_id=document_id,
                reference_date=as_of_date.isoformat(),
                active_statute_count=active_statute_count,
                tenant_id=tenant_id,
                extra_attributes=extra_attributes or {},
                telemetry=telemetry,
                timestamp_epoch=time.time(),
            )
        )
    return (
        manifest.model_copy(
            update={
                "prev_chain_hash": led_rec.prev_chain_hash,
                "chain_hash": led_rec.chain_hash,
                "signature_b64": led_rec.signature_b64,
                "signing_key_id": led_rec.signing_key_id,
                "signature_algorithm": led_rec.signature_algorithm,
            }
        ),
        telemetry,
        led_rec,
    )

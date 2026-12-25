"""Shared declarative rule evaluation, span collection, and attestation helpers."""

from __future__ import annotations

import functools
import hashlib
import json
import re
import time
import uuid
from collections.abc import Iterable
from datetime import date, timedelta
from typing import TYPE_CHECKING, Any, Literal

from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import ComplianceSpanRecord, telemetry_registry

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore
    from lexgraph_lah.security.attestation_ledger import AttestationLedger

# "RM 15,000.00", "RM1.5 million", "MYR 4 juta", "RM10k"
RM_AMOUNT_RE = re.compile(
    r"\b(?:RM|MYR)\s*(?P<number>[0-9][0-9,]*(?:\.\d+)?)"
    r"(?:\s*(?P<scale>million|mil|juta|billion|bilion|bn|thousand|ribu|[mk])\b|\b)",
    re.IGNORECASE,
)
_SCALES = {
    **dict.fromkeys(("thousand", "ribu", "k"), 1e3),
    **dict.fromkeys(("million", "mil", "juta", "m"), 1e6),
    **dict.fromkeys(("billion", "bilion", "bn"), 1e9),
}
_WHOLE_WORD_MAX_CHARS = 4
SEVERITY_RANK: dict[_d.RiskSeverity, int] = {
    _d.RiskSeverity.LOW: 1,
    _d.RiskSeverity.MEDIUM: 2,
    _d.RiskSeverity.HIGH: 3,
    _d.RiskSeverity.CRITICAL: 4,
}


# Excluded days do not count at all in a period of up to six days (Act 388 s. 54(1)(d)).
SHORT_PERIOD_DAYS = 6


def roll_act_388_s54(
    base_date: date,
    days: int,
    *,
    state_weekend: Literal["sat_sun", "fri_sat"] = "sat_sun",
    public_holidays: set[date] | None = None,
) -> tuple[date, date]:
    """The last day of a period in a written law, before and after excluded days.

    Only the weekly holiday and public holidays are excluded. The weekly holiday is Sunday, or
    Friday in the States that keep it (s. 3), so a Saturday counts as any other day.
    """
    weekly_holiday = 6 if state_weekend == "sat_sun" else 4
    hols = public_holidays or set()

    def excluded(day: date) -> bool:
        return day.weekday() == weekly_holiday or day in hols

    raw = base_date + timedelta(days=days)
    if days > SHORT_PERIOD_DAYS:
        due = raw
        while excluded(due):
            due += timedelta(days=1)
        return raw, due
    due = base_date
    for _ in range(days):
        due += timedelta(days=1)
        while excluded(due):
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


def rm_amount(m: re.Match[str]) -> float:
    """The amount that `RM_AMOUNT_RE` found, in ringgit."""
    number = float(m["number"].replace(",", ""))
    return round(number * _SCALES.get((m["scale"] or "").lower(), 1.0), 2)


def extract_rm_amounts(text: str) -> list[float]:
    return [rm_amount(m) for m in RM_AMOUNT_RE.finditer(text)]


def limit_headroom(
    metric: str, limit: float, unit: str, purpose: str, current: float | None
) -> dict[str, Any] | None:
    """How a period in a clause compares with the legal limit, for the badge on a finding.

    Years are a minimum; hours and days are a maximum.
    """
    if current is None:
        return None
    spare = current - limit if unit == "years" else limit - current
    amount = f"{abs(spare):g} {unit if abs(spare) != 1 else unit[:-1]}"
    least = "at least" if unit == "years" else "at most"
    if spare < 0:
        gap = f"{amount} {'short of' if unit == 'years' else 'over'} the legal limit"
    else:
        gap = f"{amount} to spare" if spare else "exactly at the legal limit"
    return {
        "metric_key": metric,
        "current": current,
        "floor": limit,
        "headroom": round(spare, 2),
        "unit": unit,
        "status": "BREACHED" if spare < 0 else "WITHIN_FLOOR",
        "label": f"{gap} ({least} {limit:g} {unit} {purpose})",
    }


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


def citations_known(
    citation_ids: Iterable[str], store: TemporalGraphStore | None = None
) -> bool:
    """Whether all provisions that a result cites, by node or span id, are in the legal corpus.

    A signed statement says "verified" only then.
    """
    from lexgraph_lah.graph.temporal_store import get_default_temporal_store

    nodes = (
        getattr(store, "nodes", None) or get_default_temporal_store().nodes
    ).values()
    known = {n.node_id for n in nodes} | {
        span.span_id for n in nodes for span in n.source_spans
    }
    return known.issuperset(citation_ids)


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
    verified = citations_known(citation_span_ids, store)
    telemetry = compute_telemetry_summary(
        prompt_tokens=0,
        completion_tokens=0,
        latency_ms=latency_ms,
        retry_count=0,
        is_verified_grounded=verified,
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
        is_verified_grounded=verified,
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

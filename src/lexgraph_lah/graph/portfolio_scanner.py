"""Zero-token Portfolio Gazette Blast-Radius Engine & lease-based async job queue."""

from __future__ import annotations

import hashlib
import io
import json
import threading
import uuid
import zipfile
from collections.abc import Callable, Collection
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

import httpx

from lexgraph_lah.compliance import clause_cache as _cc
from lexgraph_lah.config import settings
from lexgraph_lah.core.text_files import UNREADABLE_SUFFIXES, decode_text_file
from lexgraph_lah.graph.deontic_solver import normalize_regimes
from lexgraph_lah.graph.diff_engine import (
    compute_statutory_window_context,
    evaluate_contract_delta_impact,
)
from lexgraph_lah.ingestion.contract_ast import (
    build_contract_ast,
    extract_contract_paragraphs,
)
from lexgraph_lah.middleware.pii_scrubber import scrub_malaysian_pii
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.security.attestation_ledger import (
    AttestationSigner,
    default_attestation_ledger,
)
from lexgraph_lah.security.doc_firewall import (
    scan_document_security,
    validate_zip_archive_safety,
)
from lexgraph_lah.security.webhooks import (
    DNSResolver,
    deliver_signed_webhook,
    validate_webhook_url_ssrf,
)
from lexgraph_lah.storage.sql import SQLAdapter, SQLModelBackend
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import emit_otel_attributes, measure_latency_ms

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_RISK_W = {
    _d.RiskSeverity.LOW: 0.0,
    _d.RiskSeverity.MEDIUM: 15.0,
    _d.RiskSeverity.HIGH: 30.0,
    _d.RiskSeverity.CRITICAL: 45.0,
}
_CkptVal = tuple[_d.PortfolioContractImpact, list[str], list[str], bool]
_WKey = tuple[tuple[str, ...] | None, _d.TerritorialScope]


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _parse_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    dt = datetime.fromisoformat(raw)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _window_cache_key(
    c: _d.PortfolioContractInput,
    def_regs: list[str] | None,
    def_sc: _d.TerritorialScope,
) -> tuple[tuple[str, ...] | None, _d.TerritorialScope, list[str] | None]:
    raw = c.regimes if c.regimes is not None else def_regs
    er = normalize_regimes(raw) if raw else None
    return (tuple(er) if er else None), (c.territorial_scope or def_sc), er


def _build_window_cache(
    *,
    contracts: list[_d.PortfolioContractInput],
    from_date: date,
    to_date: date,
    default_regimes: list[str] | None,
    default_territorial_scope: _d.TerritorialScope,
    store: TemporalGraphStore,
) -> dict[_WKey, dict[str, Any]]:
    cache: dict[_WKey, dict[str, Any]] = {}
    for c in contracts:
        rk, sc, regs = _window_cache_key(c, default_regimes, default_territorial_scope)
        if (rk, sc) not in cache:
            win = compute_statutory_window_context(
                from_date=from_date,
                to_date=to_date,
                regimes=regs,
                territorial_scope=sc,
                store=store,
            )
            win["regime_set_hash"] = _cc.compute_regime_set_hash(regs)
            win["statutory_graph_digest"] = _cc.compute_statutory_graph_digest(
                store,
                as_of_date=to_date,
                territorial_scope=sc,
                regimes=regs,
                active_nodes=win.get("active_nodes_to"),
            )
            cache[(rk, sc)] = win
    return cache


def _rehydrate_impact(
    entry: dict[str, Any], c: _d.PortfolioContractInput, clean_txt: str
) -> tuple[_d.PortfolioContractImpact, set[str], set[str]]:
    raw = {
        **entry["impact"],
        "document_id": c.document_id,
        "title": c.title,
        "pii_scrub": scrub_malaysian_pii(clean_txt).model_dump(mode="json"),
    }
    if pt := str(entry.get("rem_pract_tail") or ""):
        raw["remediation_summary_practitioner"] = f"[{c.document_id}] {pt}"
    if rt := str(entry.get("rem_rakyat_tail") or ""):
        raw["remediation_summary_rakyat"] = (
            f"Contract '{c.title or c.document_id}' {rt}"
        )
    return (
        _d.PortfolioContractImpact.model_validate(raw),
        set(entry.get("gazettes") or ()),
        set(entry.get("statutes") or ()),
    )


def _evaluate_single_portfolio_contract_with_cache(
    *,
    contract: _d.PortfolioContractInput,
    from_date: date,
    to_date: date,
    default_regimes: list[str] | None,
    default_territorial_scope: _d.TerritorialScope,
    persona: _d.OutputPersona,
    store: TemporalGraphStore,
    precomputed_window: dict[str, Any] | None = None,
    clause_cache: _cc.ClauseASTCache | None = None,
    cache_bypass: bool = False,
    tenant_id: str | None = None,
) -> tuple[_d.PortfolioContractImpact, set[str], set[str], bool]:
    """Evaluates one contract deterministically, optionally using ClauseASTCache."""
    _, sc, regs = _window_cache_key(
        contract, default_regimes, default_territorial_scope
    )
    sec = scan_document_security(
        document_id=contract.document_id, raw_text=contract.raw_text
    )
    clean = (
        (sec.sanitized_text or "[ALL_ADVERSARIAL_CONTENT_QUARANTINED]")
        if sec.findings
        else (sec.sanitized_text or contract.raw_text)
    )
    win = precomputed_window or compute_statutory_window_context(
        from_date=from_date,
        to_date=to_date,
        regimes=regs,
        territorial_scope=sc,
        store=store,
    )
    rh = win.get("regime_set_hash") or _cc.compute_regime_set_hash(regs)
    sd = win.get("statutory_graph_digest") or _cc.compute_statutory_graph_digest(
        store,
        as_of_date=to_date,
        territorial_scope=sc,
        regimes=regs,
        active_nodes=win.get("active_nodes_to"),
    )
    digest: str | None = None
    if clause_cache is not None and not cache_bypass:
        ast_g, _ = build_contract_ast(document_id=contract.document_id, raw_text=clean)
        digest = _cc.compute_clause_ast_digest(
            ast_g,
            as_of_date=to_date,
            from_date=from_date,
            territorial_scope=sc,
            regime_set_hash=rh,
            statutory_graph_digest=sd,
            persona=persona.value,
            cache_namespace="portfolio",
            tenant_id=tenant_id,
        )
        if (
            isinstance((cached := clause_cache.get(digest)), dict)
            and "impact" in cached
        ):
            _cc.record_cache_otel_event(
                cache_hit=True, digest=digest, surface="portfolio", tenant_id=tenant_id
            )
            return (*_rehydrate_impact(cached, contract, clean), True)
    delta = evaluate_contract_delta_impact(
        _d.ContractDeltaAuditRequest(
            document_id=contract.document_id,
            raw_text=clean,
            from_date=from_date,
            to_date=to_date,
            regimes=regs,
            territorial_scope=sc,
            persona=persona,
        ),
        store=store,
        precomputed_window=win,
    )
    bks = (
        "operator",
        "strictest_value",
        "unit",
        "dominating_regime",
        "dominating_node_id",
        "dominating_citation",
    )
    bsum = {
        k: {f: getattr(b, f) for f in bks}
        for k, b in win["env_to"].resolved_bounds.items()
    }
    gzs = set(delta.newly_commenced_gazettes)
    sts = {d.to_node_id for d in delta.intervening_statutory_diffs if d.to_node_id}
    rids, cgz = [f.rule_id for f in delta.delta_findings], list[str]()
    for f in delta.delta_findings:
        sts.update(f.triggering_statute_ids)
        for gz in f.triggering_gazettes:
            gzs.add(gz)
            if gz not in cgz:
                cgz.append(gz)
    bc = len(delta.delta_findings)
    rpts = (
        30.0
        if delta.became_non_compliant
        else (15.0 if delta.compliance_regression_detected else 0.0)
    )
    score = round(
        min(100.0, _RISK_W[delta.to_overall_risk] + rpts + min(25.0, float(bc) * 8.0)),
        2,
    )
    f_iso, t_iso = from_date.isoformat(), to_date.isoformat()
    if bc > 0 or delta.became_non_compliant:
        hint = ", ".join(
            f"{k}: {v['operator']} {v['strictest_value']} {v['unit']}".strip()
            for k, v in sorted(bsum.items())
        )
        ptail = f"Scope={sc.value}; Risk={delta.from_overall_risk.value}->{delta.to_overall_risk.value}; Broken rules={', '.join(rids) or 'THRESHOLD_SHIFT'}. Tighten clauses to satisfy [{hint}]."
        rtail = (
            f"({sc.value}) needs updates for {bc} new rule(s) taking effect by {t_iso}."
        )
    else:
        ptail = f"Scope={sc.value}; no new statutory delta regressions between {f_iso} and {t_iso}."
        rtail = f"remained unaffected by new rules between {f_iso} and {t_iso}."
    imp = _d.PortfolioContractImpact(
        document_id=contract.document_id,
        title=contract.title,
        territorial_scope=sc,
        rank=1,
        impact_score=score,
        from_overall_risk=delta.from_overall_risk,
        to_overall_risk=delta.to_overall_risk,
        became_non_compliant=delta.became_non_compliant,
        broken_clause_count=bc,
        broken_rule_ids=rids,
        triggering_gazettes=cgz,
        strictest_deontic_bounds=bsum,
        pii_scrub=delta.pii_scrub,
        remediation_summary_practitioner=f"[{contract.document_id}] {ptail}",
        remediation_summary_rakyat=f"Contract '{contract.title or contract.document_id}' {rtail}",
        delta_findings=delta.delta_findings,
    )
    if clause_cache is not None and not cache_bypass and digest is not None:
        dump = imp.model_dump(mode="json")
        if isinstance(dump.get("pii_scrub"), dict):
            dump["pii_scrub"]["placeholders"] = {}
        clause_cache.set(
            digest,
            {
                "impact": dump,
                "gazettes": sorted(gzs),
                "statutes": sorted(sts),
                "rem_pract_tail": ptail,
                "rem_rakyat_tail": rtail,
            },
        )
        _cc.record_cache_otel_event(
            cache_hit=False, digest=digest, surface="portfolio", tenant_id=tenant_id
        )
    return imp, gzs, sts, False


def _evaluate_single_portfolio_contract(
    **kw: Any,
) -> tuple[_d.PortfolioContractImpact, set[str], set[str]]:
    return _evaluate_single_portfolio_contract_with_cache(**kw)[:3]


def _assemble_portfolio_response(
    *,
    from_date: date,
    to_date: date,
    impacts: list[_d.PortfolioContractImpact],
    all_gazettes: set[str],
    all_statutes: set[str],
    elapsed_ms: float,
) -> _d.PortfolioBlastRadiusResponse:
    impacts.sort(
        key=lambda i: (
            -i.impact_score,
            not i.became_non_compliant,
            -i.broken_clause_count,
            i.document_id,
        )
    )
    ranked = [i.model_copy(update={"rank": idx}) for idx, i in enumerate(impacts, 1)]
    impacted = sum(
        1
        for i in ranked
        if i.became_non_compliant
        or i.broken_clause_count > 0
        or i.to_overall_risk != i.from_overall_risk
    )
    nc = sum(1 for i in ranked if i.became_non_compliant)
    sgz, sst = sorted(all_gazettes), sorted(all_statutes)
    f_iso, t_iso = from_date.isoformat(), to_date.isoformat()
    return _d.PortfolioBlastRadiusResponse(
        from_date=from_date,
        to_date=to_date,
        total_contracts_scanned=len(ranked),
        impacted_contracts_count=impacted,
        newly_non_compliant_count=nc,
        newly_commenced_gazettes=sgz,
        affected_statute_ids=sst,
        ranked_impacts=ranked,
        executive_summary_practitioner=f"Scanned {len(ranked)} contract(s) across {f_iso} -> {t_iso}. Impacted={impacted}, Newly Non-Compliant={nc}. Gazettes={', '.join(sgz) or 'None'}.",
        executive_summary_rakyat=f"Checked {len(ranked)} agreements for legal updates between {f_iso} and {t_iso}: {nc} became non-compliant and require redline remediation.",
        telemetry=compute_telemetry_summary(0, 0, elapsed_ms, 0, True),
        disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
    )


def scan_portfolio_blast_radius(
    req: _d.PortfolioBlastRadiusRequest, store: TemporalGraphStore | None = None
) -> _d.PortfolioBlastRadiusResponse:
    """Deterministically scan 1..50 contracts against intervening statutory amendments."""
    if req.from_date > req.to_date:
        raise ValueError(
            f"from_date ({req.from_date.isoformat()}) must be on or before to_date ({req.to_date.isoformat()})."
        )
    if store is None:
        from lexgraph_lah.graph.temporal_store import get_default_temporal_store

        store = get_default_temporal_store()
    with measure_latency_ms() as el:
        wc = _build_window_cache(
            contracts=req.contracts,
            from_date=req.from_date,
            to_date=req.to_date,
            default_regimes=req.regimes,
            default_territorial_scope=req.default_territorial_scope,
            store=store,
        )
        impacts, all_gz, all_st = (
            list[_d.PortfolioContractImpact](),
            set[str](),
            set[str](),
        )
        for c in req.contracts:
            rk, sc, _ = _window_cache_key(c, req.regimes, req.default_territorial_scope)
            imp, gz, st = _evaluate_single_portfolio_contract(
                contract=c,
                from_date=req.from_date,
                to_date=req.to_date,
                default_regimes=req.regimes,
                default_territorial_scope=req.default_territorial_scope,
                persona=req.persona,
                store=store,
                precomputed_window=wc[(rk, sc)],
            )
            impacts.append(imp)
            all_gz.update(gz)
            all_st.update(st)
    return _assemble_portfolio_response(
        from_date=req.from_date,
        to_date=req.to_date,
        impacts=impacts,
        all_gazettes=all_gz,
        all_statutes=all_st,
        elapsed_ms=el[0],
    )


def extract_contracts_from_zip_archive(
    zip_bytes: bytes,
    *,
    max_files: int = 2000,
    max_uncompressed_bytes: int = 100 * 1024 * 1024,
) -> list[_d.PortfolioContractInput]:
    """Validate and extract `.docx`/`.pdf`/`.txt` contracts from a ZIP archive."""
    validate_zip_archive_safety(
        zip_bytes,
        max_uncompressed_bytes=max_uncompressed_bytes,
        max_compression_ratio=settings.docx_max_compression_ratio,
        max_entries=max(settings.docx_max_entries, max_files + 100),
    )
    out: list[_d.PortfolioContractInput] = []
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        for idx, info in enumerate(zf.infolist(), 1):
            base, ext = Path(info.filename).name, Path(info.filename).suffix.lower()
            if ext in UNREADABLE_SUFFIXES and not base.startswith("._"):
                raise ValueError(f"'{base}' can't be read. Save it as .docx first.")
            if (
                info.is_dir()
                or info.filename.startswith("__MACOSX/")
                or base.startswith("._")
                or ext not in {".docx", ".pdf", ".txt"}
            ):
                continue
            if len(out) >= max_files:
                raise ValueError(
                    f"Archive contains more than the maximum allowed {max_files} contracts."
                )
            raw = zf.read(info)
            tv = (
                decode_text_file(raw).strip()
                if ext == ".txt"
                else extract_contract_paragraphs(file_bytes=raw, filename=base)[2]
            )
            did = (
                "".join(
                    c if c.isalnum() or c in "-_." else "-" for c in Path(base).stem
                ).strip("-")
                or f"ZIP-DOC-{idx:04d}"
            )
            out.append(
                _d.PortfolioContractInput(
                    document_id=did,
                    title=base,
                    raw_text=tv
                    if tv.strip()
                    else f"[Empty extracted content from {base}]",
                )
            )
    if not out:
        raise ValueError(
            "Uploaded ZIP archive contained no supported .docx, .pdf, or .txt contract files."
        )
    return out


class IdempotencyConflictError(ValueError):
    """Raised when an Idempotency-Key is reused with a differing request payload."""


class PortfolioJobStateError(ValueError):
    """Raised when an illegal portfolio job state transition is requested."""


def compute_job_payload_fingerprint(req: _d.PortfolioAsyncJobRequest) -> str:
    return hashlib.sha256(
        json.dumps(
            req.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()


def _apply_claim(
    j: _d.PortfolioJobStatusResponse, wid: str, lease_s: float, now: datetime
) -> _d.PortfolioJobStatusResponse:
    ni = now.isoformat()
    return j.model_copy(
        update={
            "status": "RUNNING",
            "worker_id": wid,
            "heartbeat_at": ni,
            "lease_expires_at": (
                now + timedelta(seconds=max(0.01, lease_s))
            ).isoformat(),
            "started_at": j.started_at or ni,
            "attempt_count": j.attempt_count + 1,
        }
    )


def _apply_renew(
    j: _d.PortfolioJobStatusResponse, lease_s: float, now: datetime
) -> _d.PortfolioJobStatusResponse:
    return j.model_copy(
        update={
            "heartbeat_at": now.isoformat(),
            "lease_expires_at": (
                now + timedelta(seconds=max(0.01, lease_s))
            ).isoformat(),
        }
    )


def _apply_reap(
    j: _d.PortfolioJobStatusResponse, now: datetime
) -> _d.PortfolioJobStatusResponse:
    if j.attempt_count >= j.max_attempts:
        return j.model_copy(
            update={
                "status": "DEAD_LETTER",
                "worker_id": None,
                "lease_expires_at": None,
                "last_error_code": "LEASE_EXPIRED_MAX_ATTEMPTS",
                "error": f"Worker lease expired after {j.attempt_count}/{j.max_attempts} attempts; moved to DEAD_LETTER.",
                "completed_at": now.isoformat(),
            }
        )
    return j.model_copy(
        update={
            "status": "QUEUED",
            "worker_id": None,
            "lease_expires_at": None,
            "last_error_code": "LEASE_EXPIRED",
            "error": f"Stale lease from worker '{j.worker_id}' expired at {j.lease_expires_at}; re-queued for crash recovery.",
        }
    )


class PortfolioJobStoreBackend(Protocol):
    def save(self, job: _d.PortfolioJobStatusResponse) -> None: ...
    def get(
        self, job_id: str, *, tenant_id: str | None = None
    ) -> _d.PortfolioJobStatusResponse | None: ...
    def list_jobs(
        self, *, tenant_id: str | None = None, status: str | None = None
    ) -> list[_d.PortfolioJobStatusResponse]: ...
    def register_idempotency(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        job_id: str,
        payload_fingerprint: str,
    ) -> None: ...
    def lookup_idempotency(
        self, *, tenant_id: str, idempotency_key: str
    ) -> tuple[str, str] | None: ...
    def save_request(self, job_id: str, req: _d.PortfolioAsyncJobRequest) -> None: ...
    def get_request(self, job_id: str) -> _d.PortfolioAsyncJobRequest | None: ...
    def save_checkpoint(
        self,
        *,
        job_id: str,
        contract_id: str,
        impact: _d.PortfolioContractImpact,
        gazettes: Collection[str],
        statutes: Collection[str],
        is_hit: bool,
    ) -> None: ...
    def list_checkpoints(self, job_id: str) -> dict[str, _CkptVal]: ...
    def clear_checkpoints(self, job_id: str) -> None: ...
    def claim_next_queued_job(
        self, worker_id: str, lease_seconds: float, *, now: datetime | None = None
    ) -> _d.PortfolioJobStatusResponse | None: ...
    def claim_job_by_id(
        self,
        job_id: str,
        worker_id: str,
        lease_seconds: float,
        *,
        now: datetime | None = None,
    ) -> _d.PortfolioJobStatusResponse | None: ...
    def renew_lease(
        self,
        job_id: str,
        worker_id: str,
        lease_seconds: float,
        *,
        now: datetime | None = None,
    ) -> bool: ...
    def reap_stale_leases(
        self, *, now: datetime | None = None
    ) -> list[_d.PortfolioJobStatusResponse]: ...


class _SQLPortfolioJobStore(SQLModelBackend):
    _ddl_keys = ("portfolio_jobs",)

    def save(self, job: _d.PortfolioJobStatusResponse) -> None:
        with self._sql.tx():
            self._sql.upsert(
                "portfolio_jobs",
                ("job_id", "tenant_id", "status", "payload_json", "updated_at"),
                ("job_id",),
                (
                    job.job_id,
                    job.tenant_id,
                    job.status,
                    job.model_dump_json(),
                    _now_iso(),
                ),
            )

    def get(
        self, job_id: str, *, tenant_id: str | None = None
    ) -> _d.PortfolioJobStatusResponse | None:
        q = "SELECT payload_json FROM portfolio_jobs WHERE job_id = ?" + (
            " AND tenant_id = ?" if tenant_id is not None else ""
        )
        row = self._sql.fetchone(
            q, (job_id, tenant_id) if tenant_id is not None else (job_id,)
        )
        return (
            _d.PortfolioJobStatusResponse.model_validate_json(str(row[0]))
            if row
            else None
        )

    def list_jobs(
        self, *, tenant_id: str | None = None, status: str | None = None
    ) -> list[_d.PortfolioJobStatusResponse]:
        conds = [
            c
            for c, v in (("tenant_id = ?", tenant_id), ("status = ?", status))
            if v is not None
        ]
        rows = self._sql.fetchall(
            f"SELECT payload_json FROM portfolio_jobs{f' WHERE {" AND ".join(conds)}' if conds else ''}",
            tuple(v for v in (tenant_id, status) if v is not None),
        )
        return sorted(
            (
                _d.PortfolioJobStatusResponse.model_validate_json(str(r[0]))
                for r in rows
            ),
            key=lambda j: j.created_at,
        )

    def register_idempotency(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        job_id: str,
        payload_fingerprint: str,
    ) -> None:
        with self._sql.tx():
            self._sql.upsert(
                "portfolio_job_idempotency",
                (
                    "tenant_id",
                    "idempotency_key",
                    "job_id",
                    "payload_fingerprint",
                    "created_at",
                ),
                ("tenant_id", "idempotency_key"),
                (tenant_id, idempotency_key, job_id, payload_fingerprint, _now_iso()),
                update_cols=("job_id", "payload_fingerprint"),
            )

    def lookup_idempotency(
        self, *, tenant_id: str, idempotency_key: str
    ) -> tuple[str, str] | None:
        row = self._sql.fetchone(
            "SELECT job_id, payload_fingerprint FROM portfolio_job_idempotency WHERE tenant_id = ? AND idempotency_key = ?",
            (tenant_id, idempotency_key),
        )
        return (str(row[0]), str(row[1])) if row else None

    def save_request(self, job_id: str, req: _d.PortfolioAsyncJobRequest) -> None:
        with self._sql.tx():
            self._sql.upsert(
                "portfolio_job_requests",
                ("job_id", "request_json"),
                ("job_id",),
                (job_id, req.model_dump_json()),
            )

    def get_request(self, job_id: str) -> _d.PortfolioAsyncJobRequest | None:
        row = self._sql.fetchone(
            "SELECT request_json FROM portfolio_job_requests WHERE job_id = ?",
            (job_id,),
        )
        return (
            _d.PortfolioAsyncJobRequest.model_validate_json(str(row[0]))
            if row
            else None
        )

    def save_checkpoint(
        self,
        *,
        job_id: str,
        contract_id: str,
        impact: _d.PortfolioContractImpact,
        gazettes: Collection[str],
        statutes: Collection[str],
        is_hit: bool,
    ) -> None:
        hv: Any = bool(is_hit) if self._sql.is_postgres else int(bool(is_hit))
        with self._sql.tx():
            self._sql.upsert(
                "portfolio_job_checkpoints",
                (
                    "job_id",
                    "contract_id",
                    "impact_json",
                    "gazettes_json",
                    "statutes_json",
                    "is_hit",
                ),
                ("job_id", "contract_id"),
                (
                    job_id,
                    contract_id,
                    impact.model_dump_json(),
                    json.dumps(sorted(gazettes)),
                    json.dumps(sorted(statutes)),
                    hv,
                ),
            )

    def list_checkpoints(self, job_id: str) -> dict[str, _CkptVal]:
        rows = self._sql.fetchall(
            "SELECT contract_id, impact_json, gazettes_json, statutes_json, is_hit FROM portfolio_job_checkpoints WHERE job_id = ?",
            (job_id,),
        )
        return {
            str(r[0]): (
                _d.PortfolioContractImpact.model_validate_json(str(r[1])),
                list(json.loads(str(r[2]))),
                list(json.loads(str(r[3]))),
                bool(r[4]),
            )
            for r in rows
        }

    def clear_checkpoints(self, job_id: str) -> None:
        self._sql.delete_where("portfolio_job_checkpoints", "job_id = ?", (job_id,))

    def _cas(self, j: _d.PortfolioJobStatusResponse, exp: str, now: datetime) -> bool:
        return (
            self._sql.execute(
                "UPDATE portfolio_jobs SET status = ?, payload_json = ?, updated_at = ? WHERE job_id = ? AND status = ?",
                (j.status, j.model_dump_json(), now.isoformat(), j.job_id, exp),
            )
            == 1
        )

    def claim_next_queued_job(
        self, worker_id: str, lease_seconds: float, *, now: datetime | None = None
    ) -> _d.PortfolioJobStatusResponse | None:
        nd = now or datetime.now(UTC)
        with self._sql.tx():
            return next(
                (
                    cl
                    for c in self.list_jobs(status="QUEUED")
                    if self._cas(
                        cl := _apply_claim(c, worker_id, lease_seconds, nd),
                        "QUEUED",
                        nd,
                    )
                ),
                None,
            )

    def claim_job_by_id(
        self,
        job_id: str,
        worker_id: str,
        lease_seconds: float,
        *,
        now: datetime | None = None,
    ) -> _d.PortfolioJobStatusResponse | None:
        nd = now or datetime.now(UTC)
        with self._sql.tx():
            if not (
                row := self._sql.fetchone(
                    "SELECT payload_json FROM portfolio_jobs WHERE job_id = ? AND status = 'QUEUED'",
                    (job_id,),
                )
            ):
                return None
            cl = _apply_claim(
                _d.PortfolioJobStatusResponse.model_validate_json(str(row[0])),
                worker_id,
                lease_seconds,
                nd,
            )
            return cl if self._cas(cl, "QUEUED", nd) else None

    def renew_lease(
        self,
        job_id: str,
        worker_id: str,
        lease_seconds: float,
        *,
        now: datetime | None = None,
    ) -> bool:
        nd = now or datetime.now(UTC)
        with self._sql.tx():
            if not (
                row := self._sql.fetchone(
                    "SELECT payload_json FROM portfolio_jobs WHERE job_id = ? AND status = 'RUNNING'",
                    (job_id,),
                )
            ):
                return False
            j = _d.PortfolioJobStatusResponse.model_validate_json(str(row[0]))
            return j.worker_id == worker_id and self._cas(
                _apply_renew(j, lease_seconds, nd), "RUNNING", nd
            )

    def reap_stale_leases(
        self, *, now: datetime | None = None
    ) -> list[_d.PortfolioJobStatusResponse]:
        nd = now or datetime.now(UTC)
        with self._sql.tx():
            return [
                nxt
                for j in self.list_jobs(status="RUNNING")
                if (exp := _parse_dt(j.lease_expires_at)) is not None
                and exp <= nd
                and self._cas(nxt := _apply_reap(j, nd), "RUNNING", nd)
            ]


class SQLitePortfolioJobStore(_SQLPortfolioJobStore):
    """SQLite WAL-backed durable portfolio job store."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._db_path = str(
            db_path or settings.portfolio_job_db_path or "./lexgraph_portfolio_jobs.db"
        )
        self._init_adapter(SQLAdapter("sqlite", db_path=self._db_path))


class InMemoryPortfolioJobStore(SQLitePortfolioJobStore):
    """In-memory SQLite-backed portfolio job store preserving full CAS/lease semantics."""

    def __init__(self) -> None:
        super().__init__(db_path=":memory:")


class PostgresPortfolioJobStore(_SQLPortfolioJobStore):
    """PostgreSQL durable portfolio job store."""

    def __init__(
        self,
        dsn: str | None = None,
        *,
        connection_factory: Callable[[], Any] | None = None,
    ) -> None:
        res = (dsn if dsn is not None else settings.portfolio_job_postgres_dsn).strip()
        if connection_factory is None and not res:
            raise RuntimeError(
                "PORTFOLIO_JOB_STORE='postgres' requires PORTFOLIO_JOB_POSTGRES_DSN."
            )
        self._dsn, self._connection_factory = res, connection_factory
        self._init_adapter(
            SQLAdapter("postgres", dsn=res, connection_factory=connection_factory)
        )


def build_portfolio_job_store(
    backend: str | None = None,
    *,
    db_path: str | Path | None = None,
    postgres_dsn: str | None = None,
) -> PortfolioJobStoreBackend:
    """Instantiate configured portfolio job persistence backend."""
    ch = (backend or settings.portfolio_job_store or "memory").strip().lower()
    if ch == "memory":
        return InMemoryPortfolioJobStore()
    if ch == "sqlite":
        return SQLitePortfolioJobStore(db_path=db_path)
    if ch == "postgres":
        return PostgresPortfolioJobStore(dsn=postgres_dsn)
    raise ValueError(
        f"Unsupported PORTFOLIO_JOB_STORE={ch!r}; expected 'memory', 'sqlite', or 'postgres'."
    )


class PortfolioJobManager:
    """Crash-recoverable, lease-based async portfolio blast-radius queue."""

    def __init__(
        self,
        *,
        store: TemporalGraphStore | None = None,
        job_store: PortfolioJobStoreBackend | None = None,
        clause_cache: _cc.ClauseASTCache | None = None,
        webhook_transport: httpx.BaseTransport | None = None,
        dns_resolver: DNSResolver | None = None,
        signer: AttestationSigner | None = None,
        hmac_secret: str | None = None,
        webhook_max_attempts: int | None = None,
        webhook_backoff_base_seconds: float | None = None,
        lease_seconds: float | None = None,
        max_attempts: int | None = None,
        worker_mode: str | None = None,
        contract_evaluator: Callable[
            ..., tuple[_d.PortfolioContractImpact, list[str], list[str], bool]
        ]
        | None = None,
    ) -> None:
        self._store, self._lock = store, threading.RLock()
        self._job_store = (
            job_store if job_store is not None else build_portfolio_job_store()
        )
        self._clause_cache: _cc.ClauseASTCache | None = (
            clause_cache if clause_cache is not None else _cc.default_clause_cache
        )
        self._webhook_transport, self._dns_resolver = webhook_transport, dns_resolver
        self._signer, self._hmac_secret = (
            signer or default_attestation_ledger.signer,
            hmac_secret,
        )
        self._webhook_max_attempts, self._webhook_backoff_base_seconds = (
            webhook_max_attempts,
            webhook_backoff_base_seconds,
        )
        self._lease_seconds = float(
            settings.portfolio_job_lease_seconds
            if lease_seconds is None
            else lease_seconds
        )
        self._max_attempts = max(
            1,
            int(
                settings.portfolio_job_max_attempts
                if max_attempts is None
                else max_attempts
            ),
        )
        self._worker_mode = (
            (worker_mode or settings.portfolio_worker_mode or "embedded")
            .strip()
            .lower()
        )
        self._contract_evaluator = (
            contract_evaluator or _evaluate_single_portfolio_contract_with_cache
        )
        self._futures: dict[str, Future[None]] = {}

    def _get_store(self) -> TemporalGraphStore:
        if self._store is None:
            from lexgraph_lah.graph.temporal_store import get_default_temporal_store

            self._store = get_default_temporal_store()
        return self._store

    def _deliver_webhook_if_configured(
        self,
        *,
        job_id: str,
        req: _d.PortfolioAsyncJobRequest,
        final_job: _d.PortfolioJobStatusResponse,
    ) -> None:
        if not req.webhook_url:
            return
        r = final_job.result
        summary = (
            {
                k: getattr(r, k)
                for k in (
                    "total_contracts_scanned",
                    "impacted_contracts_count",
                    "newly_non_compliant_count",
                    "newly_commenced_gazettes",
                )
            }
            if r
            else None
        )
        payload = {
            "event": "portfolio_job.completed"
            if final_job.status == "COMPLETED"
            else "portfolio_job.failed",
            **{
                k: getattr(final_job, k)
                for k in (
                    "job_id",
                    "tenant_id",
                    "status",
                    "total_contracts",
                    "processed_contracts",
                    "cache_hits",
                    "cache_misses",
                    "completed_at",
                    "error",
                    "last_error_code",
                )
            },
            "summary": summary,
        }
        deliv = deliver_signed_webhook(
            webhook_url=req.webhook_url,
            payload=payload,
            hmac_secret=self._hmac_secret,
            signer=self._signer,
            dns_resolver=self._dns_resolver,
            transport=self._webhook_transport,
            max_attempts=self._webhook_max_attempts,
            backoff_base_seconds=self._webhook_backoff_base_seconds,
        )
        with self._lock:
            self._job_store.save(
                (self._job_store.get(job_id) or final_job).model_copy(
                    update={"webhook_delivery": deliv}
                )
            )

    def process_claimed_job(
        self,
        claimed_job: _d.PortfolioJobStatusResponse,
        *,
        worker_id: str,
        store: TemporalGraphStore | None = None,
        lease_seconds: float | None = None,
    ) -> _d.PortfolioJobStatusResponse:
        """Execute a claimed `RUNNING` job resuming from persisted checkpoints."""
        jid, tid = claimed_job.job_id, claimed_job.tenant_id
        eff_l = float(self._lease_seconds if lease_seconds is None else lease_seconds)

        def _upd(**kw: Any) -> _d.PortfolioJobStatusResponse:
            with self._lock:
                nxt = (self._job_store.get(jid) or claimed_job).model_copy(update=kw)
                self._job_store.save(nxt)
                return nxt

        if (req := self._job_store.get_request(jid)) is None:
            return _upd(
                status="DEAD_LETTER",
                worker_id=None,
                lease_expires_at=None,
                last_error_code="MISSING_JOB_REQUEST",
                error=f"Request payload missing for portfolio job '{jid}'.",
                completed_at=_now_iso(),
            )
        active_st, ckpts = (
            store or self._get_store(),
            self._job_store.list_checkpoints(jid),
        )
        impacts, all_gz, all_st, rem = (
            list[_d.PortfolioContractImpact](),
            set[str](),
            set[str](),
            list[_d.PortfolioContractInput](),
        )
        hits = misses = 0
        for c in req.contracts:
            if (ck := ckpts.get(c.contract_id or c.document_id)) is not None:
                impacts.append(ck[0])
                all_gz.update(ck[1])
                all_st.update(ck[2])
                hits, misses = hits + int(ck[3]), misses + int(not ck[3])
            else:
                rem.append(c)
        proc = len(impacts)
        try:
            with measure_latency_ms() as el:
                if rem:
                    wc = _build_window_cache(
                        contracts=rem,
                        from_date=req.from_date,
                        to_date=req.to_date,
                        default_regimes=req.regimes,
                        default_territorial_scope=req.default_territorial_scope,
                        store=active_st,
                    )
                    with ThreadPoolExecutor(
                        max_workers=min(req.max_workers, max(1, len(rem)))
                    ) as pool:
                        futs = {
                            pool.submit(
                                self._contract_evaluator,
                                contract=c,
                                from_date=req.from_date,
                                to_date=req.to_date,
                                default_regimes=req.regimes,
                                default_territorial_scope=req.default_territorial_scope,
                                persona=req.persona,
                                store=active_st,
                                precomputed_window=wc[
                                    _window_cache_key(
                                        c, req.regimes, req.default_territorial_scope
                                    )[:2]
                                ],
                                clause_cache=self._clause_cache,
                                cache_bypass=req.cache_bypass,
                                tenant_id=tid,
                            ): (c.contract_id or c.document_id)
                            for c in rem
                        }
                        for fut in as_completed(futs):
                            cid, (imp, cgz, cst, hit) = futs[fut], fut.result()
                            self._job_store.save_checkpoint(
                                job_id=jid,
                                contract_id=cid,
                                impact=imp,
                                gazettes=sorted(cgz),
                                statutes=sorted(cst),
                                is_hit=hit,
                            )
                            impacts.append(imp)
                            all_gz.update(cgz)
                            all_st.update(cst)
                            proc, hits, misses = (
                                proc + 1,
                                hits + int(hit),
                                misses + int(not hit),
                            )
                            self._job_store.renew_lease(jid, worker_id, eff_l)
                            if proc % 10 == 0 or proc == len(req.contracts):
                                _upd(
                                    processed_contracts=proc,
                                    cache_hits=hits,
                                    cache_misses=misses,
                                )
            emit_otel_attributes(
                {
                    "lexgraph.portfolio.job_id": jid,
                    "lexgraph.cache_hits": hits,
                    "lexgraph.cache_misses": misses,
                    "lexgraph.cache_hit": hits > 0,
                    "lexgraph.tenant_id": tid,
                }
            )
            final = _upd(
                status="COMPLETED",
                processed_contracts=proc,
                cache_hits=hits,
                cache_misses=misses,
                worker_id=None,
                lease_expires_at=None,
                last_error_code=None,
                error=None,
                completed_at=_now_iso(),
                result=_assemble_portfolio_response(
                    from_date=req.from_date,
                    to_date=req.to_date,
                    impacts=impacts,
                    all_gazettes=all_gz,
                    all_statutes=all_st,
                    elapsed_ms=el[0],
                ),
            )
            self._deliver_webhook_if_configured(job_id=jid, req=req, final_job=final)
            return self._job_store.get(jid) or final
        except (ValueError, TypeError, KeyError, RuntimeError, OSError) as exc:
            cur = self._job_store.get(jid) or claimed_job
            dead = cur.attempt_count >= cur.max_attempts
            kw: dict[str, Any] = {
                "status": "DEAD_LETTER" if dead else "QUEUED",
                "processed_contracts": proc,
                "cache_hits": hits,
                "cache_misses": misses,
                "worker_id": None,
                "lease_expires_at": None,
                "last_error_code": type(exc).__name__,
                "error": str(exc),
            }
            if dead:
                kw["completed_at"] = _now_iso()
            nxt = _upd(**kw)
            if dead:
                self._deliver_webhook_if_configured(job_id=jid, req=req, final_job=nxt)
                return self._job_store.get(jid) or nxt
            return nxt

    def _dispatch_background_job(
        self, job_id: str, *, store: TemporalGraphStore | None = None
    ) -> None:
        wid, pool = (
            f"embedded-{uuid.uuid4().hex[:8]}",
            ThreadPoolExecutor(max_workers=1),
        )
        fut = pool.submit(
            lambda: (
                (
                    cl := self._job_store.claim_job_by_id(
                        job_id, wid, self._lease_seconds
                    )
                )
                and self.process_claimed_job(
                    cl, worker_id=wid, store=store, lease_seconds=self._lease_seconds
                )
            )
        )
        pool.shutdown(wait=False)
        with self._lock:
            self._futures[job_id] = fut  # type: ignore[assignment]

    def submit_job_with_meta(
        self,
        req: _d.PortfolioAsyncJobRequest,
        *,
        tenant_id: str = "default-tenant",
        store: TemporalGraphStore | None = None,
        idempotency_key: str | None = None,
        auto_dispatch: bool | None = None,
    ) -> tuple[_d.PortfolioJobStatusResponse, bool]:
        if req.from_date > req.to_date:
            raise ValueError(
                f"from_date ({req.from_date.isoformat()}) must be on or before to_date ({req.to_date.isoformat()})."
            )
        if req.webhook_url:
            validate_webhook_url_ssrf(req.webhook_url, dns_resolver=self._dns_resolver)
        ck, fp = (
            (idempotency_key.strip() or None) if idempotency_key else None,
            compute_job_payload_fingerprint(req),
        )
        with self._lock:
            if ck is not None and (
                ex := self._job_store.lookup_idempotency(
                    tenant_id=tenant_id, idempotency_key=ck
                )
            ):
                if ex[1] != fp:
                    raise IdempotencyConflictError(
                        f"Idempotency-Key '{ck}' already bound to a different payload for tenant '{tenant_id}'."
                    )
                if ej := self._job_store.get(ex[0], tenant_id=tenant_id):
                    return ej, True
            jid = f"PJOB-{uuid.uuid4().hex[:10].upper()}"
            init = _d.PortfolioJobStatusResponse(
                job_id=jid,
                tenant_id=tenant_id,
                status="QUEUED",
                total_contracts=len(req.contracts),
                max_workers=req.max_workers,
                created_at=_now_iso(),
                webhook_url=req.webhook_url,
                webhook_delivery=_d.WebhookDeliveryStatus(
                    webhook_url=req.webhook_url, status="PENDING"
                )
                if req.webhook_url
                else None,
                idempotency_key=ck,
                payload_fingerprint=fp,
                max_attempts=self._max_attempts,
            )
            self._job_store.save(init)
            self._job_store.save_request(jid, req)
            if ck is not None:
                self._job_store.register_idempotency(
                    tenant_id=tenant_id,
                    idempotency_key=ck,
                    job_id=jid,
                    payload_fingerprint=fp,
                )
        if (
            auto_dispatch
            if auto_dispatch is not None
            else (self._worker_mode != "external")
        ):
            self._dispatch_background_job(jid, store=store)
        return init, False

    def submit_job(
        self,
        req: _d.PortfolioAsyncJobRequest,
        *,
        tenant_id: str = "default-tenant",
        store: TemporalGraphStore | None = None,
        idempotency_key: str | None = None,
        auto_dispatch: bool | None = None,
    ) -> _d.PortfolioJobStatusResponse:
        return self.submit_job_with_meta(
            req,
            tenant_id=tenant_id,
            store=store,
            idempotency_key=idempotency_key,
            auto_dispatch=auto_dispatch,
        )[0]

    def get_job(
        self, job_id: str, *, tenant_id: str | None = None
    ) -> _d.PortfolioJobStatusResponse | None:
        return self._job_store.get(job_id, tenant_id=tenant_id)

    def reap_stale_leases(
        self, *, now: datetime | None = None
    ) -> list[_d.PortfolioJobStatusResponse]:
        return self._job_store.reap_stale_leases(now=now)

    def list_dlq(self, *, tenant_id: str) -> list[_d.PortfolioJobStatusResponse]:
        return self._job_store.list_jobs(tenant_id=tenant_id, status="DEAD_LETTER")

    def requeue_job(
        self,
        job_id: str,
        *,
        tenant_id: str,
        reset_checkpoints: bool = False,
        auto_dispatch: bool | None = None,
    ) -> _d.PortfolioJobStatusResponse | None:
        with self._lock:
            if (j := self._job_store.get(job_id, tenant_id=tenant_id)) is None:
                return None
            if j.status not in {"DEAD_LETTER", "FAILED"}:
                raise PortfolioJobStateError(
                    f"Job '{job_id}' in status '{j.status}' cannot be requeued; only DEAD_LETTER or FAILED jobs may be requeued."
                )
            if reset_checkpoints:
                self._job_store.clear_checkpoints(job_id)
            rq = j.model_copy(
                update={
                    "status": "QUEUED",
                    "attempt_count": 0,
                    "worker_id": None,
                    "lease_expires_at": None,
                    "heartbeat_at": None,
                    "completed_at": None,
                    "last_error_code": None,
                    "error": None,
                    "requeued_at": _now_iso(),
                }
            )
            self._job_store.save(rq)
        if (
            auto_dispatch
            if auto_dispatch is not None
            else (self._worker_mode != "external")
        ):
            self._dispatch_background_job(job_id)
        return rq

    def run_worker_once(
        self,
        *,
        worker_id: str | None = None,
        lease_seconds: float | None = None,
        now: datetime | None = None,
        store: TemporalGraphStore | None = None,
    ) -> _d.PortfolioJobStatusResponse | None:
        ew, el = (
            worker_id or f"worker-{uuid.uuid4().hex[:8]}",
            float(self._lease_seconds if lease_seconds is None else lease_seconds),
        )
        self.reap_stale_leases(now=now)
        cl = self._job_store.claim_next_queued_job(ew, el, now=now)
        return (
            self.process_claimed_job(cl, worker_id=ew, store=store, lease_seconds=el)
            if cl is not None
            else None
        )

    def wait_for_job(
        self, job_id: str, *, timeout: float = 30.0
    ) -> _d.PortfolioJobStatusResponse | None:
        with self._lock:
            fut = self._futures.get(job_id)
        if fut is not None:
            fut.result(timeout=timeout)
        return self.get_job(job_id)


default_portfolio_job_manager = PortfolioJobManager()

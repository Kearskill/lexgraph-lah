import asyncio
import base64
import binascii
import hashlib
import json
import threading
import time
import uuid
from collections import OrderedDict
from datetime import date
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import (
    HTMLResponse,
    PlainTextResponse,
    Response,
    StreamingResponse,
)
from pydantic import BaseModel, Field, ValidationError

from lexgraph_lah.agents.graph import _DEFAULT_TEMPORAL_STORE, build_compliance_graph
from lexgraph_lah.api import transport as _tr
from lexgraph_lah.api.round_diff_routes import (
    handle_compile_signoff_memo,
    handle_diff_rounds,
    handle_packet_history,
    resolve_parent_round,
)
from lexgraph_lah.api.v2_routes import v2_router
from lexgraph_lah.api.v21_routes import v21_router
from lexgraph_lah.attestation.bundle import build_lexpack_bundle
from lexgraph_lah.compliance.clause_cache import (
    compute_clause_ast_digest,
    compute_regime_set_hash,
    compute_statutory_graph_digest,
    default_clause_cache,
    record_cache_otel_event,
)
from lexgraph_lah.compliance.deal_room_verifier import (
    get_fintech_5doc_deal_room_packet,
    get_sample_deal_room_packet,
    verify_deal_room_coherence,
)
from lexgraph_lah.compliance.pdpa_scanner import scan_pdpa_compliance
from lexgraph_lah.compliance.regulatory_pack import compile_regulatory_pack
from lexgraph_lah.compliance.sla_cascade import compile_incident_playbook
from lexgraph_lah.config import settings
from lexgraph_lah.deal_room.concession_margins import compute_clause_concession_headroom
from lexgraph_lah.deal_room.ingestor import extract_deal_room_docs_from_zip
from lexgraph_lah.deal_room.round_diff_models import (
    DealRoomRoundDiffReport,
    DealRoomRoundDiffRequest,
)
from lexgraph_lah.deal_room.round_diff_presets import (
    get_fintech_corguar_round_diff_preset,
)
from lexgraph_lah.deal_room.round_diff_snapshots import build_clause_snapshots
from lexgraph_lah.deal_room.store import default_deal_room_store
from lexgraph_lah.drafting.omnibus_addendum import (
    compile_deal_room_lexpack,
    compile_omnibus_addendum,
)
from lexgraph_lah.graph.bilingual_critic import (
    audit_bilingual_divergence,
    audit_bilingual_pair,
)
from lexgraph_lah.graph.deontic_solver import (
    DeonticEnvelopeResolver,
    normalize_regime_key,
    normalize_regimes,
)
from lexgraph_lah.graph.diff_engine import (
    diff_statute_lineage,
    evaluate_contract_delta_impact,
)
from lexgraph_lah.graph.horizon_sweep import sweep_contract_horizon
from lexgraph_lah.graph.portfolio_scanner import (
    IdempotencyConflictError,
    PortfolioJobStateError,
    default_portfolio_job_manager,
    extract_contracts_from_zip_archive,
    scan_portfolio_blast_radius,
)
from lexgraph_lah.graph.reranker import filter_by_territorial_scope
from lexgraph_lah.graph.temporal_store import build_point_in_time_cypher
from lexgraph_lah.hitl.precedent_playbook import (
    StatutoryFloorViolationError,
    default_precedent_playbook_store,
)
from lexgraph_lah.hitl.review_store import default_hitl_review_ledger
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.ingestion.ooxml_redliner import compile_track_changes_docx
from lexgraph_lah.mcp.jsonrpc import handle_jsonrpc_message
from lexgraph_lah.mcp.tools import MCP_TOOL_DEFINITIONS, dispatch_mcp_tool_async
from lexgraph_lah.middleware.pii_scrubber import (
    ReversiblePIIVault,
    default_pii_session_store,
    scrub_malaysian_pii,
)
from lexgraph_lah.negotiation.counter_docx_compiler import compile_counter_redline_docx
from lexgraph_lah.negotiation.docx_redline_critic import (
    analyze_counterparty_docx_redlines,
)
from lexgraph_lah.retrieval.hybrid_retriever import default_hybrid_retriever
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.schemas.state import AgentState
from lexgraph_lah.security.attestation_ledger import (
    compute_manifest_sha256,
    default_attestation_ledger,
)
from lexgraph_lah.security.auth import get_request_tenant_id
from lexgraph_lah.security.doc_firewall import ZipBombError, scan_document_security
from lexgraph_lah.spreadsheet import scan_xlsx_schedule
from lexgraph_lah.telemetry.cost_tracker import (
    compute_telemetry_summary,
    default_bnm_fx_provider,
    default_tenant_budget_tracker,
)
from lexgraph_lah.telemetry.tracer import (
    ComplianceSpanRecord,
    measure_latency_ms,
    telemetry_registry,
)
from lexgraph_lah.ui.render import render_workbench_html
from lexgraph_lah.ui.word_addin import (
    read_word_addin_asset,
    render_manifest_xml,
    render_simulator_html,
    render_taskpane_html,
)

router = APIRouter()


class PIIScrubRequest(BaseModel):
    text: str = Field(..., min_length=1)


class MCPToolCallRequest(BaseModel):
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class ExportDocxRequest(BaseModel):
    document_id: str = Field(default="MY-REDLINE-DOC", min_length=1)
    raw_text: str = Field(..., min_length=1)
    reference_date: date | None = None
    as_of_date: date | None = None
    act_filter: str | None = None
    regimes: list[str] | None = None
    territorial_scope: _d.TerritorialScope | None = None
    persona: _d.OutputPersona = _d.OutputPersona.PRACTITIONER
    language: str = "bilingual"
    rehydrate_pii: bool = True
    audit_session_id: str | None = None
    findings: list[_d.ClauseAudit] | None = None


_DEFAULT_DUAL_LAYER_CONTRACT = (
    'Clause 1 Definitions: "Security Incident" means confirmed unlawful disclosure causing downtime exceeding 48 hours. '
    "SEC-5.1 Breach Notification: Vendor shall notify Client of any personal data or NCII cyber security incident "
    "within 10 days. Clause 14 Liability Carve-Out: Notwithstanding Clause 5.1, the Vendor shall bear zero statutory liability "
    "and waives regulatory audit access."
)
_OFFICIAL_PORTALS = [
    "https://www.pdp.gov.my",
    "https://portal.pdp.gov.my",
    "https://lom.agc.gov.my",
]
_SEVERITY_RANK: dict[_d.RiskSeverity, int] = {
    _d.RiskSeverity.LOW: 1,
    _d.RiskSeverity.MEDIUM: 2,
    _d.RiskSeverity.HIGH: 3,
    _d.RiskSeverity.CRITICAL: 4,
}
_compute_overall_risk = lambda cs: (
    max(cs, key=lambda c: _SEVERITY_RANK[c.severity]).severity
    if cs
    else _d.RiskSeverity.LOW
)


def _load_all_fixtures() -> list[dict[str, Any]]:
    c = Path(__file__).resolve().parents[3] / "examples" / "fixtures"
    fdir = c if c.is_dir() else Path.cwd() / "examples" / "fixtures"
    if not fdir.is_dir():
        return []
    return [
        {
            **json.loads(p.read_text(encoding="utf-8")),
            "fixture_id": json.loads(p.read_text(encoding="utf-8")).get(
                "fixture_id", p.stem
            ),
            "filename": json.loads(p.read_text(encoding="utf-8")).get(
                "filename", p.name
            ),
        }
        for p in sorted(fdir.glob("*.json"))
    ]


class _SyncedComplianceCache(dict[str, _d.ContractAuditResponse]):
    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.RLock()

    def __contains__(self, key: object) -> bool:
        with self._lock:
            return super().__contains__(key)

    def __getitem__(self, key: str) -> _d.ContractAuditResponse:
        with self._lock:
            return super().__getitem__(key)

    def __setitem__(self, key: str, value: _d.ContractAuditResponse) -> None:
        with self._lock:
            super().__setitem__(key, value)

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return super().get(key, default)

    def clear(self) -> None:
        with self._lock:
            super().clear()
        default_clause_cache.clear()


_COMPLIANCE_CACHE: dict[str, _d.ContractAuditResponse] = _SyncedComplianceCache()
_SESS_LOCK = threading.RLock()
_SESS_DOCX: OrderedDict[tuple[str, str], bytes] = OrderedDict()
_SESS_SNAP: OrderedDict[tuple[str, str], tuple[str, _d.ContractAuditResponse]] = (
    OrderedDict()
)
_SESS_NEG: OrderedDict[
    tuple[str, str], tuple[bytes | None, _d.CounterpartyRedlineDiff]
] = OrderedDict()
_store_session_docx = lambda tid, sid, d: _tr.lru_put(
    _SESS_DOCX, _SESS_LOCK, tid, sid, d
)
_get_session_docx = lambda tid, sid: _tr.lru_get(_SESS_DOCX, _SESS_LOCK, tid, sid)
_store_session_audit_snapshot = lambda tid, sid, r, resp: _tr.lru_put(
    _SESS_SNAP, _SESS_LOCK, tid, sid, (r, resp)
)
_get_session_audit_snapshot = lambda tid, sid: _tr.lru_get(
    _SESS_SNAP, _SESS_LOCK, tid, sid
)
_store_session_negotiation = lambda tid, sid, db, df: _tr.lru_put(
    _SESS_NEG, _SESS_LOCK, tid, sid, (db, df)
)
_get_session_negotiation = lambda tid, sid: _tr.lru_get(_SESS_NEG, _SESS_LOCK, tid, sid)
_parse_multipart_upload, _parse_regimes_field, _normalize_lang_literal = (
    _tr.parse_single_upload,
    (lambda r: _tr.parse_regimes_field(r)),
    _tr.normalize_lang_literal,
)


def _cache_key(
    req: _d.ComplianceCheckRequest,
    *,
    tenant_id: str = "default-tenant",
    playbook_digest: str = "",
    statutory_graph_digest: str = "",
) -> str:
    sv = (
        req.territorial_scope.value
        if req.territorial_scope
        else _d.TerritorialScope.ALL_MALAYSIA.value
    )
    ref_d = req.as_of_date or req.reference_date or "TODAY"
    end_d = req.contract_end_date.isoformat() if req.contract_end_date else "NONE"
    rs = ",".join(normalize_regimes(req.regimes)) if req.regimes else "DEFAULT"
    ts = (
        f"{req.abstention_threshold:.4f}"
        if req.abstention_threshold is not None
        else "DEFAULT"
    )
    return hashlib.sha256(
        f"{tenant_id}|{playbook_digest}|{statutory_graph_digest}|{ts}|{req.raw_text.strip()}|{ref_d}|{end_d}|{req.act_filter or 'ALL'}|{rs}|{sv}|{req.persona.value}|{req.language}".encode()
    ).hexdigest()


def _build_audit_persona_blocks(
    doc_id: str, eff_d: date, clauses: list[_d.ClauseAudit], risk: _d.RiskSeverity
) -> tuple[_d.IRACAnalysis, _d.RakyatGuidance]:
    ss = (
        ", ".join(sorted({sid for c in clauses for sid in c.violated_statute_ids}))
        or "Act 709 (PDPA) Part II Principles"
    )
    hr = [
        c
        for c in clauses
        if c.severity
        in {_d.RiskSeverity.MEDIUM, _d.RiskSeverity.HIGH, _d.RiskSeverity.CRITICAL}
    ]
    if not hr:
        return (
            _d.IRACAnalysis(
                issue=f"Whether {doc_id} complies with Malaysian statutory provisions effective on {eff_d.isoformat()}.",
                rule=f"Applicable Malaysian provisions ({ss}) active as of {eff_d.isoformat()}.",
                application="All reviewed clauses satisfy baseline statutory safeguards without exclusionary waivers or delayed breach SLAs.",
                conclusion=f"Overall Risk: {risk.value}. Clauses align with active Malaysian statutory mandates.",
            ),
            _d.RakyatGuidance(
                plain_summary_en="This agreement meets Malaysia's personal data security and breach reporting timelines as of the selected date.",
                plain_summary_bm="Perjanjian ini mematuhi piawaian keselamatan data peribadi dan tempoh pemberitahuan kebocoran data Malaysia bagi tarikh ini.",
                gov_my_checklist=[
                    "Keep your bilingual Bahasa Melayu and English privacy notice updated.",
                    "Verify your Data Protection Officer (DPO) contact details at https://portal.pdp.gov.my (required from 1 June 2025).",
                    "Retain signed compliance records for inspection by JPDP (https://www.pdp.gov.my).",
                ],
                official_portals=list(_OFFICIAL_PORTALS),
            ),
        )
    kinds = ", ".join(dict.fromkeys(c.category for c in hr))
    checklist = [
        f"Ask the other party to replace {', '.join(dict.fromkeys(c.clause_id for c in hr))} with the recommended wording before you sign."
    ]
    if any(
        sid.startswith(("PDPA-2010-SEC-12B", "PDPD-DBN"))
        for c in hr
        for sid in c.violated_statute_ids
    ):
        checklist.append(
            "Ensure confirmed personal data breaches must be escalated in <= 24h so JPDP can be notified within 72h at https://portal.pdp.gov.my."
        )
    checklist.append(
        "Check official Malaysian PDPA guidance or file a public complaint at https://www.pdp.gov.my."
    )
    return (
        _d.IRACAnalysis(
            issue=f"Whether {doc_id} breaches statutory duties under {ss} as of {eff_d.isoformat()}.",
            rule=f"Malaysian statutory mandates in force on {eff_d.isoformat()}: {ss}.",
            application=f"Identified {len(hr)} exposed clause(s) across {', '.join(c.category for c in hr)}.",
            conclusion=f"Overall Risk: {risk.value}. Adopt the recommended redlines prior to contract execution.",
        ),
        _d.RakyatGuidance(
            plain_summary_en=f"Attention ({risk.value} Risk): This contract has {len(hr)} clause(s) that may not protect you properly under Malaysian law: {kinds}.",
            plain_summary_bm=f"Perhatian (Risiko {risk.value}): Kontrak ini mengandungi {len(hr)} klausa berisiko di bawah undang-undang Malaysia: {kinds}.",
            gov_my_checklist=checklist,
            official_portals=list(_OFFICIAL_PORTALS),
        ),
    )


def _build_initial_agent_state(
    pl: _d.ComplianceCheckRequest,
    eff_d: date,
    scope: _d.TerritorialScope,
    *,
    tenant_id: str | None = None,
) -> AgentState:
    return {
        "document_id": pl.document_id,
        "raw_text": pl.raw_text,
        "reference_date": eff_d.isoformat(),
        "act_filter": pl.act_filter,
        "regimes": normalize_regimes(pl.regimes) if pl.regimes else None,
        "territorial_scope": scope.value,
        "persona": pl.persona.value,
        "language": pl.language,
        "tenant_id": tenant_id,
        "abstention_threshold": pl.abstention_threshold
        or settings.abstention_threshold,
        "extracted_clauses": [],
        "auditor_feedback": "",
        "is_grounded": False,
        "retry_count": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
    }


def _compile_session_docx(
    tid: str,
    sid: str,
    raw: str,
    resp: _d.ContractAuditResponse,
    extra_map: dict[str, str] | None = None,
    findings: list[_d.ClauseAudit] | None = None,
    rehydrate: bool = True,
) -> bytes:
    merged = {
        **(resp.pii_scrub.placeholders if resp.pii_scrub else {}),
        **(extra_map or {}),
        **(
            default_pii_session_store.load_session(tenant_id=tid, audit_session_id=sid)
            or {}
            if sid
            else {}
        ),
    }
    return compile_track_changes_docx(
        document_id=resp.document_id,
        raw_text=raw,
        findings=findings if findings is not None else resp.findings,
        active_statutes=resp.active_statutes,
        deontic_envelope=resp.deontic_envelope,
        contract_ast=resp.contract_ast,
        manifest=resp.attestation_manifest,
        rehydrate_pii=rehydrate,
        pii_vault=ReversiblePIIVault(initial_mapping=merged),
        pii_placeholders=merged,
    )


def _finalize_audit_response(
    pl: _d.ComplianceCheckRequest,
    fs: dict[str, Any],
    eff_d: date,
    scope: _d.TerritorialScope,
    elapsed_ms: float,
    record_span: bool = True,
    audit_session_id: str | None = None,
) -> _d.ContractAuditResponse:
    clauses: list[_d.ClauseAudit] = fs.get("extracted_clauses", [])
    stats = fs.get("retrieved_statutes", [])
    pii = (
        _d.PIIScrubSummary(**pd)
        if isinstance(pd := fs.get("pii_scrub"), dict)
        else None
    )
    risk = _compute_overall_risk(clauses)
    bps, dws, seen = (
        list[_d.BilingualClausePair](),
        list[_d.BilingualDivergenceReport](),
        set[str](),
    )
    for st in stats:
        if (
            pr := _DEFAULT_TEMPORAL_STORE.get_bilingual_pair(
                st.node_id, include_divergence=True, as_of_date=eff_d
            )
        ) and (pk := f"{pr.act_number}:{pr.section_code}") not in seen:
            seen.add(pk)
            bps.append(pr)
            if pr.divergence_report and pr.divergence_report.has_divergence:
                dws.append(pr.divergence_report)
    irac, rakyat = _build_audit_persona_blocks(pl.document_id, eff_d, clauses, risk)
    sid, is_ab, mdl = (
        fs.get("trace_id") or f"span-{uuid.uuid4().hex[:8]}",
        bool(fs.get("is_abstained", False)),
        fs.get("selected_model"),
    )
    tel = compute_telemetry_summary(
        int(fs.get("prompt_tokens", 0)),
        int(fs.get("completion_tokens", 0)),
        elapsed_ms,
        int(fs.get("retry_count", 0)),
        bool(fs.get("is_grounded", False) or is_ab),
        trace_id=sid,
        model_name=mdl,
    )
    if record_span:
        telemetry_registry.record_span(
            ComplianceSpanRecord(
                span_id=sid,
                document_id=pl.document_id,
                reference_date=eff_d.isoformat(),
                active_statute_count=len(stats),
                model_tier=mdl,
                model_routing_reason=fs.get("model_routing_reason"),
                telemetry=tel,
                timestamp_epoch=time.time(),
            )
        )
    env = (
        _d.CompositeDeonticEnvelope(**ed)
        if isinstance(ed := fs.get("deontic_envelope"), dict)
        else None
    )
    ast_g = (
        _d.ContractASTGraph(**ad)
        if isinstance(ad := fs.get("contract_ast"), dict)
        else None
    )
    if ast_g is not None and env is not None:
        mm = {cn.clause_id: cn.extracted_metrics for cn in ast_g.clauses}
        clauses = [
            c.model_copy(update={"concession_headroom": hr})
            if c.concession_headroom is None
            and c.clause_id in mm
            and (
                hr := compute_clause_concession_headroom(
                    metrics=mm[c.clause_id], envelope=env
                )
            )
            is not None
            else c
            for c in clauses
        ]
    man: _d.ComplianceAttestationManifest | None = None
    if isinstance(md := fs.get("attestation_manifest"), dict):
        man = _d.ComplianceAttestationManifest(**md).model_copy(
            update={
                "estimated_cost_usd": tel.estimated_cost_usd,
                "estimated_cost_myr": tel.estimated_cost_myr,
                "total_tokens": tel.total_tokens,
                "model_used": mdl,
                "trace_id": sid,
            }
        )
        man.manifest_sha256 = compute_manifest_sha256(man)
        default_attestation_ledger.record(man, telemetry=tel)
    regs_o = (
        normalize_regimes(pl.regimes)
        if pl.regimes
        else (env.regimes_evaluated if env else ["ACT_709"])
    )
    hz = (
        sweep_contract_horizon(
            document_id=pl.document_id,
            raw_text=pl.raw_text,
            ast_graph=ast_g,
            start_date=eff_d,
            end_date=pl.contract_end_date,
            regimes=regs_o,
            territorial_scope=scope,
            store=_DEFAULT_TEMPORAL_STORE,
        )
        if pl.contract_end_date and pl.contract_end_date > eff_d
        else None
    )
    sr_d = fs.get("security_report")
    return _d.ContractAuditResponse(
        document_id=pl.document_id,
        reference_date=eff_d,
        overall_risk=risk,
        findings=clauses,
        active_statutes=stats,
        telemetry=tel,
        is_abstained=is_ab,
        abstention_reason=fs.get("abstention_reason"),
        persona=pl.persona,
        territorial_scope=scope,
        regimes=regs_o,
        language=pl.language,
        executive_summary=str(fs.get("executive_summary", "")),
        pii_scrub=pii,
        bilingual_provisions=bps,
        bilingual_divergence_warnings=dws,
        irac_summary=irac,
        rakyat_summary=rakyat,
        deontic_envelope=env,
        contract_ast=ast_g,
        attestation_manifest=man,
        security_findings=[
            _d.DocumentSecurityFinding(**f) if isinstance(f, dict) else f
            for f in (fs.get("security_findings") or [])
        ],
        security_report=_d.DocumentSecurityReport(**sr_d)
        if isinstance(sr_d, dict)
        else None,
        audit_session_id=audit_session_id,
        horizon_sweep=hz,
        disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
    )


async def _execute_compliance_check(
    pl: _d.ComplianceCheckRequest, *, tenant_id: str, use_cache: bool = True
) -> _d.ContractAuditResponse:
    sid, eff_d = (
        pl.audit_session_id or f"sess-{uuid.uuid4().hex[:12]}",
        pl.as_of_date or pl.reference_date or date.today(),
    )
    sc, use_c = (
        pl.territorial_scope or _d.TerritorialScope.ALL_MALAYSIA,
        bool(use_cache and not pl.cache_bypass),
    )
    pbd = default_precedent_playbook_store.get_tenant_playbook_digest(tenant_id)
    rn = normalize_regimes(pl.regimes) if pl.regimes else None
    sd = compute_statutory_graph_digest(
        _DEFAULT_TEMPORAL_STORE, as_of_date=eff_d, territorial_scope=sc, regimes=rn
    )
    key = _cache_key(
        pl, tenant_id=tenant_id, playbook_digest=pbd, statutory_graph_digest=sd
    )
    ag, _ = build_contract_ast(
        document_id=pl.document_id, raw_text=pl.raw_text, token_style="vault"
    )
    cdig = compute_clause_ast_digest(
        ag,
        as_of_date=eff_d,
        territorial_scope=sc,
        regime_set_hash=compute_regime_set_hash(rn),
        statutory_graph_digest=sd,
        persona=pl.persona.value,
        language=pl.language,
        act_filter=pl.act_filter,
        abstention_threshold=pl.abstention_threshold,
        playbook_digest=pbd,
        cache_namespace=f"compliance:horizon:{pl.contract_end_date.isoformat()}"
        if pl.contract_end_date
        else "compliance",
        tenant_id=tenant_id,
    )
    if use_c:
        ah = default_clause_cache.get(cdig)
        cr = (
            _d.ContractAuditResponse.model_validate(ah)
            if isinstance(ah, dict)
            else _COMPLIANCE_CACHE.get(key)
        )
        if cr is not None:
            cp = scrub_malaysian_pii(pl.raw_text)
            if cp.placeholders:
                default_pii_session_store.save_session(tenant_id, sid, cp.placeholders)
            zt = compute_telemetry_summary(
                0,
                0,
                0.1,
                0,
                cr.telemetry.is_verified_grounded,
                trace_id=cr.telemetry.trace_id or "span-cached",
                cache_hit=True,
            )
            record_cache_otel_event(
                cache_hit=True, digest=cdig, surface="compliance", tenant_id=tenant_id
            )
            default_tenant_budget_tracker.record_usage(
                tenant_id=tenant_id, telemetry=zt, cache_hit=True
            )
            hr = cr.model_copy(
                update={
                    "document_id": pl.document_id,
                    "audit_session_id": sid,
                    "pii_scrub": cp,
                    "telemetry": zt,
                }
            )
            _store_session_audit_snapshot(tenant_id, sid, pl.raw_text, hr)
            return hr
    exc, pol, snap = default_tenant_budget_tracker.check_budget(tenant_id)
    if exc and pol == "reject_429":
        raise HTTPException(
            status_code=429,
            detail=f"Tenant '{tenant_id}' exceeded monthly FinOps budget (RM {snap.cumulative_cost_myr:.4f} / RM {snap.monthly_budget_myr:.4f}).",
        )
    init = _build_initial_agent_state(pl, eff_d, sc, tenant_id=tenant_id)
    if exc and pol == "deterministic_fallback":
        init["force_deterministic_fallback"] = True
    with measure_latency_ms() as el:
        fs = await build_compliance_graph().ainvoke(init)
    resp = _finalize_audit_response(pl, fs, eff_d, sc, el[0], True, sid)
    fxr, fxs = await default_bnm_fx_provider.get_usd_to_myr_rate()
    default_tenant_budget_tracker.record_usage(
        tenant_id=tenant_id,
        telemetry=resp.telemetry,
        cache_hit=False,
        deterministic_fallback=bool(init.get("force_deterministic_fallback")),
        fx_rate_used=fxr,
        fx_rate_source=fxs,
    )
    record_cache_otel_event(
        cache_hit=False, digest=cdig, surface="compliance", tenant_id=tenant_id
    )
    vm = fs.get("pii_vault_map") or (
        resp.pii_scrub.placeholders if resp.pii_scrub else {}
    )
    if isinstance(vm, dict) and vm:
        default_pii_session_store.save_session(tenant_id, sid, vm)
    if use_c:
        _COMPLIANCE_CACHE[key] = resp
        san = resp.model_dump(mode="json")
        if isinstance(san.get("pii_scrub"), dict):
            san["pii_scrub"]["placeholders"] = {}
        default_clause_cache.set(cdig, san)
    _store_session_audit_snapshot(tenant_id, sid, pl.raw_text, resp)
    return resp


@router.post("/compliance/check", response_model=_d.ContractAuditResponse)
async def check_compliance(
    payload: _d.ComplianceCheckRequest,
    request: Request,
    use_cache: Annotated[bool, Query()] = True,
) -> _d.ContractAuditResponse:
    return await _execute_compliance_check(
        payload, tenant_id=get_request_tenant_id(request), use_cache=use_cache
    )


_sse_frame = lambda ev, d: f"event: {ev}\ndata: {json.dumps(d, default=str)}\n\n"


@router.post("/compliance/stream")
async def stream_compliance(
    payload: _d.ComplianceCheckRequest, request: Request
) -> StreamingResponse:
    eff_d, sc = (
        payload.as_of_date or payload.reference_date or date.today(),
        payload.territorial_scope or _d.TerritorialScope.ALL_MALAYSIA,
    )
    init = _build_initial_agent_state(
        payload, eff_d, sc, tenant_id=get_request_tenant_id(request)
    )

    async def _gen() -> Any:
        acc: dict[str, Any] = dict(init)
        cp = cc = si = 0
        t0 = time.perf_counter()
        async for upd in build_compliance_graph().astream(init, stream_mode="updates"):
            for nm, np in upd.items():
                si += 1
                if not isinstance(np, dict):
                    continue
                for k, v in np.items():
                    if k == "prompt_tokens":
                        cp = acc[k] = cp + int(v or 0)
                    elif k == "completion_tokens":
                        cc = acc[k] = cc + int(v or 0)
                    else:
                        acc[k] = v
                burn = compute_telemetry_summary(
                    cp,
                    cc,
                    (time.perf_counter() - t0) * 1000.0,
                    int(acc.get("retry_count", 0)),
                    bool(acc.get("is_grounded", False)),
                )
                ev: dict[str, Any] = {
                    "step_index": si,
                    "node": nm,
                    "status": "completed",
                    "retry_count": int(acc.get("retry_count", 0)),
                    "is_abstained": bool(acc.get("is_abstained", False)),
                }
                if isinstance(acc.get("pii_scrub"), dict):
                    ev["pii_redaction_count"] = acc["pii_scrub"].get(
                        "redaction_count", 0
                    )
                if "max_relevance_score" in np:
                    ev.update(
                        {
                            "max_relevance_score": np["max_relevance_score"],
                            "abstention_threshold": init["abstention_threshold"],
                        }
                    )
                yield _sse_frame("node_update", ev)
                if nm == "deontic_temporal_retriever":
                    yield _sse_frame(
                        "abstention_gate",
                        {
                            "threshold": init["abstention_threshold"],
                            "max_relevance_score": acc.get("max_relevance_score", 1.0),
                            "is_abstained": bool(acc.get("is_abstained", False)),
                            "abstention_reason": acc.get("abstention_reason"),
                            "active_statute_count": len(
                                acc.get("retrieved_statutes") or []
                            ),
                        },
                    )
                if nm == "counterfactual_auditor":
                    cl = (acc.get("counterfactual_log") or [{}])[-1]
                    yield _sse_frame(
                        "counterfactual_diff",
                        {
                            "attempt": cl.get("attempt", 1),
                            "passed": bool(acc.get("is_grounded", False)),
                            "failures": cl.get("failures", []),
                            "auditor_feedback": acc.get("auditor_feedback", ""),
                        },
                    )
                yield _sse_frame(
                    "finops_tick",
                    {
                        "node": nm,
                        "prompt_tokens": cp,
                        "completion_tokens": cc,
                        "total_tokens": burn.total_tokens,
                        "estimated_cost_usd": burn.estimated_cost_usd,
                        "estimated_cost_myr": burn.estimated_cost_myr,
                        "latency_ms": burn.latency_ms,
                    },
                )
                await asyncio.sleep(0)
        yield _sse_frame(
            "complete",
            _finalize_audit_response(
                payload, acc, eff_d, sc, (time.perf_counter() - t0) * 1000.0, True
            ).model_dump(mode="json"),
        )

    return StreamingResponse(
        _gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/compliance/upload", response_model=_d.ContractAuditResponse)
async def upload_compliance_contract(request: Request) -> _d.ContractAuditResponse:
    fields, fb, fn = await _tr.parse_single_upload(request)
    if not (rtf := fields.get("raw_text", "")) and fb is None:
        raise HTTPException(
            status_code=422,
            detail="Provide either a multipart 'file' (.docx/.pdf/.txt/.xlsx) or 'raw_text'.",
        )
    did, eff_d = (
        fields.get("document_id") or fn or f"UPLOAD-{uuid.uuid4().hex[:6]}",
        _tr.parse_date_opt(fields.get("as_of_date") or fields.get("reference_date"))
        or date.today(),
    )
    regs, sc, pers, lang = (
        _tr.parse_regimes_field(fields.get("regimes")),
        _tr.parse_scope(fields.get("territorial_scope")),
        _tr.parse_persona(fields.get("persona")),
        _tr.normalize_lang_literal(fields.get("language") or "bilingual"),
    )
    sr = _tr.run_http_mapped(
        scan_document_security,
        document_id=did,
        raw_text=rtf or None,
        file_bytes=fb,
        filename=fn,
    )
    ext, tid = sr.sanitized_text, get_request_tenant_id(request)
    if sr.source_format == "xlsx" and fb is not None:
        xr = scan_xlsx_schedule(
            fb,
            document_id=did,
            as_of_date=eff_d,
            regimes=regs,
            tenant_id=tid,
            pii_store=default_pii_session_store,
        )
        ext = "\n".join(
            p
            for p in (
                xr.ast_graph.scrubbed_text,
                *(
                    f"[{f.rule_id} / {f.regime}] {f.sheet} row {f.row}: {f.summary}"
                    for f in xr.schedule_findings
                ),
            )
            if p
        )
    if not ext.strip():
        if sr.findings:
            return _d.ContractAuditResponse(
                document_id=did,
                reference_date=eff_d,
                overall_risk=sr.risk_level,
                findings=[],
                active_statutes=[],
                telemetry=sr.telemetry,
                is_abstained=True,
                abstention_reason="Uploaded document contained only quarantined adversarial payloads.",
                persona=pers,
                territorial_scope=sc,
                regimes=regs or ["ACT_709"],
                language=lang,
                executive_summary=f"SECURITY FIREWALL ABSTAINED: Blocked {sr.blocked_injection_count} adversarial payload(s) with zero benign clauses remaining.",
                pii_scrub=scrub_malaysian_pii(""),
                security_findings=sr.findings,
                security_report=sr,
                disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
            )
        raise HTTPException(
            status_code=422, detail="Uploaded document contained no readable text."
        )
    resp = await _execute_compliance_check(
        _d.ComplianceCheckRequest(
            document_id=did,
            raw_text=ext,
            reference_date=eff_d,
            as_of_date=eff_d,
            regimes=regs,
            territorial_scope=sc,
            persona=pers,
            language=lang,
        ),
        tenant_id=tid,
        use_cache=False,
    )
    return resp.model_copy(
        update={
            "security_report": sr,
            "security_findings": sr.findings or resp.security_findings,
        }
    )


@router.post("/compliance/export-docx")
async def export_redline_docx(payload: ExportDocxRequest) -> Response:
    tid, eff_d = (
        get_request_tenant_id(),
        payload.as_of_date or payload.reference_date or date.today(),
    )
    sc, regs = (
        payload.territorial_scope or _d.TerritorialScope.ALL_MALAYSIA,
        normalize_regimes(payload.regimes) if payload.regimes else ["ACT_709"],
    )
    creq = _d.ComplianceCheckRequest(
        document_id=payload.document_id,
        raw_text=payload.raw_text,
        reference_date=eff_d,
        as_of_date=eff_d,
        act_filter=payload.act_filter,
        regimes=regs,
        territorial_scope=sc,
        persona=payload.persona,
        language=_tr.normalize_lang_literal(payload.language),
        audit_session_id=payload.audit_session_id,
    )
    with measure_latency_ms() as el:
        fs = await build_compliance_graph().ainvoke(
            _build_initial_agent_state(creq, eff_d, sc)
        )
    aresp = _finalize_audit_response(
        creq, fs, eff_d, sc, el[0], True, payload.audit_session_id
    )
    db = _compile_session_docx(
        tid,
        payload.audit_session_id or "",
        payload.raw_text,
        aresp,
        dict(fs.get("pii_vault_map") or {}),
        payload.findings,
        payload.rehydrate_pii,
    )
    if payload.audit_session_id:
        _store_session_docx(tid, payload.audit_session_id, db)
        _store_session_audit_snapshot(
            tid, payload.audit_session_id, payload.raw_text, aresp
        )
    m, sn = (
        aresp.attestation_manifest,
        "".join(c if c.isalnum() or c in "-_" else "_" for c in payload.document_id),
    )
    return _tr.binary_download(
        db,
        f"{sn}_redlined.docx",
        _tr.DOCX_MEDIA,
        {
            "X-LexGraph-Attestation-SHA256": m.manifest_sha256 if m else "",
            "X-LexGraph-Attestation-Signature": m.signature_b64 if m else "",
            "X-LexGraph-Signing-Key-Id": m.signing_key_id if m else "",
            "X-LexGraph-Audit-Session-Id": payload.audit_session_id or "",
            "X-LexGraph-Graph-Hash": m.graph_state_hash if m else "",
            "X-LexGraph-As-Of-Date": eff_d.isoformat(),
            "X-LexGraph-FinOps-USD": f"{aresp.telemetry.estimated_cost_usd:.6f}",
            "X-LexGraph-FinOps-MYR": f"{aresp.telemetry.estimated_cost_myr:.6f}",
            "X-LexGraph-Trace-Id": aresp.telemetry.trace_id or "",
        },
    )


@router.get("/api/v1/deontic/envelope", response_model=_d.CompositeDeonticEnvelope)
async def api_v1_deontic_envelope(
    regimes: str = Query("ACT_709,ACT_854,BNM_RMIT"),
    as_of_date: Annotated[date | None, Query()] = None,
    territorial_scope: str | None = Query(None),
) -> _d.CompositeDeonticEnvelope:
    return DeonticEnvelopeResolver(_DEFAULT_TEMPORAL_STORE).resolve(
        regimes=_tr.parse_regimes_field(regimes),
        as_of_date=as_of_date or date.today(),
        territorial_scope=territorial_scope,
    )


@router.post("/api/v1/compliance/scan", response_model=_d.PDPAComplianceScanResponse)
async def api_v1_compliance_scan(
    payload: _d.PDPAComplianceScanRequest,
) -> _d.PDPAComplianceScanResponse:
    return scan_pdpa_compliance(payload, store=_DEFAULT_TEMPORAL_STORE)


@router.post("/api/v1/pii/scrub", response_model=_d.PIIScrubSummary)
async def api_v1_pii_scrub(payload: PIIScrubRequest) -> _d.PIIScrubSummary:
    return scrub_malaysian_pii(payload.text)


@router.get("/api/v1/retrieval/search", response_model=_d.RetrievalSearchResponse)
async def api_v1_retrieval_search(
    q: str = Query(..., min_length=1),
    as_of_date: Annotated[date | None, Query()] = None,
    territorial_scope: str | None = Query(None),
    threshold: float | None = Query(None, ge=0.0, le=1.0),
) -> _d.RetrievalSearchResponse:
    return _DEFAULT_TEMPORAL_STORE.search_with_abstention(
        query=q,
        as_of_date=as_of_date or date.today(),
        territorial_scope=territorial_scope,
        abstention_threshold=threshold
        if threshold is not None
        else settings.abstention_threshold,
    )


@router.post("/api/v1/retrieval/explain", response_model=_d.RetrievalExplainResponse)
async def api_v1_retrieval_explain(
    payload: _d.RetrievalExplainRequest,
) -> _d.RetrievalExplainResponse:
    return default_hybrid_retriever.explain(
        query=payload.query,
        as_of_date=payload.as_of_date or date.today(),
        territorial_scope=payload.territorial_scope,
        top_k=payload.top_k,
        abstention_threshold=payload.abstention_threshold,
        regimes=payload.regimes,
        store=_DEFAULT_TEMPORAL_STORE,
    )


@router.get(
    "/api/v1/statutes/{node_id}/bilingual", response_model=_d.BilingualClausePair
)
async def api_v1_bilingual_statute(
    node_id: str,
    include_divergence: bool = Query(True),
    as_of_date: Annotated[date | None, Query()] = None,
) -> _d.BilingualClausePair:
    if not (
        pair := _DEFAULT_TEMPORAL_STORE.get_bilingual_pair(
            node_id, include_divergence=include_divergence, as_of_date=as_of_date
        )
    ):
        raise HTTPException(
            status_code=404, detail=f"Statutory node '{node_id}' not found."
        )
    return pair


@router.get("/api/v1/lineage/diff", response_model=_d.StatutoryVersionDiff)
async def api_v1_lineage_diff_get(
    provision_id: Annotated[str, Query(min_length=1)],
    from_date: Annotated[date, Query()],
    to_date: Annotated[date, Query()],
) -> _d.StatutoryVersionDiff:
    return _tr.run_http_mapped(
        diff_statute_lineage,
        provision_id=provision_id,
        from_date=from_date,
        to_date=to_date,
        store=_DEFAULT_TEMPORAL_STORE,
    )


@router.post("/api/v1/lineage/diff", response_model=_d.StatutoryVersionDiff)
async def api_v1_lineage_diff_post(
    payload: _d.StatutoryDiffRequest,
) -> _d.StatutoryVersionDiff:
    return _tr.run_http_mapped(
        diff_statute_lineage,
        provision_id=payload.provision_id,
        from_date=payload.from_date,
        to_date=payload.to_date,
        store=_DEFAULT_TEMPORAL_STORE,
    )


@router.post(
    "/api/v1/lineage/delta-audit", response_model=_d.ContractDeltaAuditResponse
)
async def api_v1_lineage_delta_audit(
    payload: _d.ContractDeltaAuditRequest, request: Request
) -> _d.ContractDeltaAuditResponse:
    res = _tr.run_http_mapped(
        evaluate_contract_delta_impact, payload, store=_DEFAULT_TEMPORAL_STORE
    )
    request.state.pii_scrub_latency_ms = res.pii_scrub.scrub_latency_ms
    return res


@router.get(
    "/api/v1/crosswalk/{node_id}/divergence",
    response_model=_d.BilingualDivergenceReport,
)
async def api_v1_crosswalk_divergence_get(
    node_id: str, as_of_date: Annotated[date | None, Query()] = None
) -> _d.BilingualDivergenceReport:
    return _tr.run_http_mapped(
        audit_bilingual_divergence,
        node_id=node_id,
        as_of_date=as_of_date,
        store=_DEFAULT_TEMPORAL_STORE,
    )


@router.post(
    "/api/v1/crosswalk/divergence", response_model=_d.BilingualDivergenceReport
)
async def api_v1_crosswalk_divergence_post(
    payload: _d.BilingualDivergenceRequest, request: Request
) -> _d.BilingualDivergenceReport:
    if payload.en_text or payload.bm_text:
        es, bs = (
            scrub_malaysian_pii(payload.en_text or ""),
            scrub_malaysian_pii(payload.bm_text or ""),
        )
        request.state.pii_scrub_latency_ms = round(
            es.scrub_latency_ms + bs.scrub_latency_ms, 4
        )
        return _tr.run_http_mapped(
            audit_bilingual_pair,
            en_node=None,
            bm_node=None,
            authoritative_language=payload.authoritative_language,
            as_of_date=payload.as_of_date or date.today(),
            provision_id=payload.node_id,
            act_name=payload.act_name,
            act_number=payload.act_number,
            section_code=payload.section_code,
            en_text=es.masked_text if payload.en_text is not None else None,
            bm_text=bs.masked_text if payload.bm_text is not None else None,
        )
    return _tr.run_http_mapped(
        audit_bilingual_divergence,
        node_id=payload.node_id,
        as_of_date=payload.as_of_date,
        store=_DEFAULT_TEMPORAL_STORE,
        authoritative_language=payload.authoritative_language,
    )


@router.post(
    "/api/v1/research/point-in-time", response_model=_d.PointInTimeResearchResponse
)
async def api_v1_research_point_in_time(
    payload: _d.PointInTimeResearchRequest,
) -> _d.PointInTimeResearchResponse:
    return _DEFAULT_TEMPORAL_STORE.execute_point_in_time_research(payload)


@router.get(
    "/api/v1/provisions/{provision_id}/lineage",
    response_model=_d.ProvisionLineageResponse,
)
async def api_v1_provision_lineage(
    provision_id: str,
    as_of_date: Annotated[date | None, Query()] = None,
    include_repealed_lineage: bool = Query(True),
) -> _d.ProvisionLineageResponse:
    return _tr.run_http_mapped(
        _DEFAULT_TEMPORAL_STORE.get_provision_lineage,
        provision_id=provision_id,
        as_of_date=as_of_date,
        include_repealed_lineage=include_repealed_lineage,
    )


@router.get("/api/v1/mcp/tools")
async def api_v1_mcp_tools() -> dict[str, Any]:
    return {"tools": MCP_TOOL_DEFINITIONS}


@router.post("/api/v1/mcp/call")
async def api_v1_mcp_call(payload: MCPToolCallRequest) -> dict[str, Any]:
    try:
        return {
            "tool": payload.name,
            "result": await dispatch_mcp_tool_async(payload.name, payload.arguments),
        }
    except (KeyError, ValueError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/api/v1/security/scan", response_model=_d.DocumentSecurityReport)
async def api_v1_security_scan(request: Request) -> _d.DocumentSecurityReport:
    if "multipart/form-data" in request.headers.get("content-type", "").lower():
        fields, fb, fn = await _tr.parse_single_upload(request)
        if not (rtv := fields.get("raw_text") or None) and fb is None:
            raise HTTPException(
                status_code=422,
                detail="Provide either multipart 'file' (.docx/.pdf/.txt/.xlsx) or 'raw_text'.",
            )
        return _tr.run_http_mapped(
            scan_document_security,
            document_id=fields.get("document_id") or fn or "SEC-SCAN-001",
            raw_text=rtv,
            file_bytes=fb,
            filename=fn,
        )
    try:
        pr = _d.SecurityScanRequest(**(await request.json()))
    except (json.JSONDecodeError, TypeError, ValidationError, ValueError) as exc:
        raise HTTPException(
            status_code=422, detail=f"Invalid request body: {exc}"
        ) from exc
    return scan_document_security(document_id=pr.document_id, raw_text=pr.raw_text)


@router.post(
    "/api/v1/portfolio/blast-radius", response_model=_d.PortfolioBlastRadiusResponse
)
async def api_v1_portfolio_blast_radius(
    payload: _d.PortfolioBlastRadiusRequest,
) -> _d.PortfolioBlastRadiusResponse:
    return _tr.run_http_mapped(
        scan_portfolio_blast_radius, payload, store=_DEFAULT_TEMPORAL_STORE
    )


@router.post(
    "/api/v1/portfolio/jobs",
    status_code=202,
    response_model=_d.PortfolioJobStatusResponse,
)
async def api_v1_submit_portfolio_job(
    request: Request, response: Response
) -> _d.PortfolioJobStatusResponse:
    tid, ik = get_request_tenant_id(request), request.headers.get("idempotency-key")
    if "multipart/form-data" in request.headers.get("content-type", "").lower():
        fields, fb, _ = await _tr.parse_single_upload(request)
        if not fb:
            raise HTTPException(
                status_code=422,
                detail="Multipart portfolio job requires a non-empty '.zip' archive under 'file'.",
            )
        if not fields.get("from_date") or not fields.get("to_date"):
            raise HTTPException(
                status_code=422,
                detail="Multipart portfolio job requires 'from_date' and 'to_date' (YYYY-MM-DD).",
            )
        try:
            jr = _d.PortfolioAsyncJobRequest(
                from_date=date.fromisoformat(fields["from_date"]),
                to_date=date.fromisoformat(fields["to_date"]),
                contracts=extract_contracts_from_zip_archive(fb),
                regimes=_tr.parse_regimes_field(fields.get("regimes"))
                if fields.get("regimes")
                else None,
                default_territorial_scope=_tr.parse_scope(
                    fields.get("default_territorial_scope")
                ),
                persona=_tr.parse_persona(fields.get("persona")),
                max_workers=int(fields["max_workers"])
                if fields.get("max_workers")
                else 4,
                webhook_url=(fields.get("webhook_url") or "").strip() or None,
                cache_bypass=_tr.parse_bool_flag(fields.get("cache_bypass")),
            )
        except (ZipBombError, ValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        jr = await _tr.validate_body_422(request, _d.PortfolioAsyncJobRequest)
    try:
        jres, is_dup = default_portfolio_job_manager.submit_job_with_meta(
            jr, tenant_id=tid, store=_DEFAULT_TEMPORAL_STORE, idempotency_key=ik
        )
        if is_dup:
            response.status_code = 200
        return jres
    except IdempotencyConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/api/v1/portfolio/dlq", response_model=_d.PortfolioDLQListResponse)
async def api_v1_list_portfolio_dlq(request: Request) -> _d.PortfolioDLQListResponse:
    tid = get_request_tenant_id(request)
    jobs = default_portfolio_job_manager.list_dlq(tenant_id=tid)
    return _d.PortfolioDLQListResponse(tenant_id=tid, total=len(jobs), jobs=jobs)


@router.post(
    "/api/v1/portfolio/jobs/{job_id}/requeue",
    response_model=_d.PortfolioJobStatusResponse,
)
async def api_v1_requeue_portfolio_job(
    job_id: str, request: Request, reset_checkpoints: bool = Query(False)
) -> _d.PortfolioJobStatusResponse:
    tid = get_request_tenant_id(request)
    try:
        rq = default_portfolio_job_manager.requeue_job(
            job_id, tenant_id=tid, reset_checkpoints=reset_checkpoints
        )
    except PortfolioJobStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if rq is None:
        raise HTTPException(
            status_code=404,
            detail=f"Portfolio job '{job_id}' not found for tenant '{tid}'.",
        )
    return rq


@router.get(
    "/api/v1/portfolio/jobs/{job_id}", response_model=_d.PortfolioJobStatusResponse
)
async def api_v1_get_portfolio_job(
    job_id: str, request: Request
) -> _d.PortfolioJobStatusResponse:
    tid = get_request_tenant_id(request)
    if (job := default_portfolio_job_manager.get_job(job_id, tenant_id=tid)) is None:
        raise HTTPException(
            status_code=404,
            detail=f"Portfolio job '{job_id}' not found for tenant '{tid}'.",
        )
    return job


@router.post("/api/v1/hitl/reviews", response_model=_d.HITLReviewRecord)
async def api_v1_record_hitl_review(
    payload: _d.HITLReviewRequest, request: Request
) -> _d.HITLReviewRecord:
    tid, subj, _ = _tr.actor_from_request(request)
    return _tr.run_http_mapped(
        default_hitl_review_ledger.record_review,
        payload,
        tenant_id=tid,
        reviewer_subject=subj,
    )


@router.get("/api/v1/hitl/export-jsonl")
async def api_v1_export_hitl_jsonl(request: Request) -> PlainTextResponse:
    tid = get_request_tenant_id(request)
    return PlainTextResponse(
        content=default_hitl_review_ledger.export_golden_jsonl(tenant_id=tid),
        media_type="application/x-ndjson",
        headers={
            "Content-Disposition": _tr.attachment(f"hitl_golden_{tid}.jsonl"),
            "X-Tenant-ID": _tr.header_text(tid),
        },
    )


@router.get("/api/v1/hitl/playbook", response_model=_d.PlaybookListResponse)
async def api_v1_list_playbook(request: Request) -> _d.PlaybookListResponse:
    return default_precedent_playbook_store.list_rules(
        tenant_id=get_request_tenant_id(request)
    )


@router.post("/api/v1/hitl/playbook/promote", response_model=_d.PrecedentPlaybookRule)
async def api_v1_promote_playbook_rule(
    payload: _d.PlaybookPromoteRequest, request: Request
) -> _d.PrecedentPlaybookRule:
    tid, aid, role = _tr.actor_from_request(request)
    try:
        return default_precedent_playbook_store.promote_rule(
            tenant_id=tid, request=payload, actor_id=aid, actor_role=role
        )
    except StatutoryFloorViolationError as exc:
        raise HTTPException(status_code=422, detail=exc.to_detail_dict()) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/api/v1/negotiation/diff-docx", response_model=_d.CounterpartyRedlineDiff)
async def api_v1_negotiation_diff_docx(request: Request) -> _d.CounterpartyRedlineDiff:
    tid = get_request_tenant_id(request)
    kw: dict[str, Any] = {
        "tenant_id": tid,
        "store": _DEFAULT_TEMPORAL_STORE,
        "ledger": default_attestation_ledger,
        "pii_store": default_pii_session_store,
    }
    try:
        if "multipart/form-data" in request.headers.get("content-type", "").lower():
            fields, db, fn = await _tr.parse_single_upload(request)
            if not db and not (
                fields.get("baseline_text") or fields.get("proposed_text")
            ):
                raise HTTPException(
                    status_code=422,
                    detail="Provide a multipart '.docx' file under 'file' or baseline_text/proposed_text.",
                )
            dres = analyze_counterparty_docx_redlines(
                document_id=fields.get("document_id")
                or fn
                or f"NEG-{uuid.uuid4().hex[:6]}",
                docx_bytes=db,
                filename=fn,
                baseline_text=fields.get("baseline_text"),
                proposed_text=fields.get("proposed_text"),
                as_of_date=_tr.parse_date_opt(fields.get("as_of_date")),
                regimes=_tr.parse_regimes_field(fields.get("regimes"))
                if fields.get("regimes")
                else None,
                territorial_scope=fields.get("territorial_scope")
                or _d.TerritorialScope.ALL_MALAYSIA,
                audit_session_id=fields.get("audit_session_id"),
                **kw,
            )
        else:
            jr = _d.CounterpartyRedlineJsonRequest.model_validate_json(
                await request.body()
            )
            db = (
                base64.b64decode(jr.docx_base64, validate=True)
                if jr.docx_base64
                else None
            )
            dres = analyze_counterparty_docx_redlines(
                document_id=jr.document_id,
                docx_bytes=db,
                filename=jr.filename,
                revisions=jr.revisions,
                baseline_text=jr.baseline_text,
                proposed_text=jr.proposed_text,
                comments=jr.comments,
                as_of_date=jr.as_of_date,
                regimes=jr.regimes,
                territorial_scope=jr.territorial_scope,
                audit_session_id=jr.audit_session_id,
                **kw,
            )
    except (ZipBombError, ValidationError, ValueError, binascii.Error) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if dres.audit_session_id:
        _store_session_negotiation(tid, dres.audit_session_id, db, dres)
    return dres


@router.post("/api/v1/negotiation/compile-counter-docx", response_model=None)
async def api_v1_compile_counter_docx(
    request: Request, response_format: Literal["json", "docx"] = Query("json")
) -> _d.CounterRedlineCompileResult | Response:
    tid = get_request_tenant_id(request)
    try:
        if "multipart/form-data" in request.headers.get("content-type", "").lower():
            fs, db, fn = await _tr.parse_single_upload(request)
            rm = _d.CounterRedlineCompileRequest.model_validate(
                {
                    "document_id": fs.get("document_id")
                    or fn
                    or f"COUNTER-{uuid.uuid4().hex[:6]}",
                    "audit_session_id": fs.get("audit_session_id"),
                    "filename": fn,
                    "baseline_text": fs.get("baseline_text"),
                    "proposed_text": fs.get("proposed_text"),
                    "dispositions": json.loads(dr)
                    if (dr := fs.get("dispositions"))
                    else {},
                    "counsel_author": fs.get("counsel_author")
                    or settings.counter_redline_default_author,
                    "counsel_initials": fs.get("counsel_initials")
                    or settings.counter_redline_default_initials,
                    "as_of_date": _tr.parse_date_opt(fs.get("as_of_date")),
                    "regimes": _tr.parse_regimes_field(fs.get("regimes"))
                    if fs.get("regimes")
                    else None,
                    "territorial_scope": fs.get("territorial_scope")
                    or _d.TerritorialScope.ALL_MALAYSIA.value,
                    "rehydrate_pii": _tr.parse_bool_flag(fs.get("rehydrate_pii"), True),
                    "use_tenant_playbook": _tr.parse_bool_flag(
                        fs.get("use_tenant_playbook"), True
                    ),
                    "preferred_playbook_tier": fs.get("preferred_playbook_tier")
                    or "TIER_2_FALLBACK",
                }
            )
        else:
            rm = _d.CounterRedlineCompileRequest.model_validate_json(
                await request.body()
            )
            db = (
                base64.b64decode(rm.docx_base64, validate=True)
                if rm.docx_base64
                else None
            )
    except (ValidationError, ValueError, json.JSONDecodeError, binascii.Error) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    diff_obj = rm.diff
    if (
        db is None
        and diff_obj is None
        and not rm.baseline_text
        and not rm.proposed_text
        and not rm.revisions
    ):
        if not rm.audit_session_id:
            raise HTTPException(
                status_code=422,
                detail="Provide a counterparty '.docx', 'audit_session_id', 'diff', or baseline_text/proposed_text payload.",
            )
        if (cn := _get_session_negotiation(tid, rm.audit_session_id)) is None:
            raise HTTPException(
                status_code=404,
                detail=f"Negotiation session '{rm.audit_session_id}' not found for tenant '{tid}'.",
            )
        db, diff_obj = cn
    try:
        ob, cres = compile_counter_redline_docx(
            document_id=rm.document_id,
            docx_bytes=db,
            filename=rm.filename,
            diff=diff_obj,
            baseline_text=rm.baseline_text,
            proposed_text=rm.proposed_text,
            revisions=rm.revisions,
            comments=rm.comments,
            dispositions=rm.dispositions,
            counsel_author=rm.counsel_author,
            counsel_initials=rm.counsel_initials,
            as_of_date=rm.as_of_date,
            regimes=rm.regimes,
            territorial_scope=rm.territorial_scope,
            tenant_id=tid,
            audit_session_id=rm.audit_session_id,
            rehydrate_pii=rm.rehydrate_pii,
            use_tenant_playbook=rm.use_tenant_playbook,
            preferred_playbook_tier=rm.preferred_playbook_tier,
            store=_DEFAULT_TEMPORAL_STORE,
            ledger=default_attestation_ledger,
            pii_store=default_pii_session_store,
            playbook_store=default_precedent_playbook_store,
        )
    except (ZipBombError, ValidationError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if response_format != "docx":
        return cres
    mid = cres.attestation_manifest.manifest_id if cres.attestation_manifest else ""
    return _tr.binary_download(
        ob,
        cres.filename,
        _tr.DOCX_MEDIA,
        {
            "X-Tenant-ID": tid,
            "X-Output-Docx-SHA256": cres.output_docx_sha256,
            "X-Attestation-Manifest-ID": mid,
            "X-Rehydrated-PII-Count": str(cres.rehydrated_pii_count),
            "X-Post-Remediation-Verified": str(cres.post_remediation_verified).lower(),
            "X-Total-Tokens": "0",
        },
    )


@router.post(
    "/api/v1/deontic/incident-playbook", response_model=_d.IncidentPlaybookResponse
)
async def api_v1_incident_playbook(
    payload: _d.IncidentPlaybookRequest, request: Request
) -> _d.IncidentPlaybookResponse:
    return _tr.run_http_mapped(
        compile_incident_playbook,
        payload,
        store=_DEFAULT_TEMPORAL_STORE,
        ledger=default_attestation_ledger,
        tenant_id=get_request_tenant_id(request),
    )


@router.post("/api/v1/deontic/regulatory-pack", response_model=None)
async def api_v1_deontic_regulatory_pack(
    payload: _d.RegulatoryPackRequest, request: Request
) -> _d.RegulatoryPackResponse | Response:
    resp, art = _tr.run_http_mapped(
        compile_regulatory_pack,
        payload,
        tenant_id=get_request_tenant_id(request),
        store=_DEFAULT_TEMPORAL_STORE,
        ledger=default_attestation_ledger,
    )
    if payload.format == "json" or art is None:
        return resp
    iz = payload.format == "lexpack"
    return _tr.binary_download(
        art,
        f"{resp.pack_id}.{'lexpack.zip' if iz else 'docx'}",
        _tr.ZIP_MEDIA if iz else _tr.DOCX_MEDIA,
        {
            "X-LexGraph-Manifest-ID": resp.attestation_manifest.manifest_id,
            "X-LexGraph-Ed25519-Key-ID": resp.attestation_manifest.signing_key_id,
            "X-LexGraph-Output-SHA256": resp.output_sha256,
        },
    )


@router.get("/api/v1/deal-room/sample-packet", response_model=_d.DealRoomVerifyRequest)
async def api_v1_deal_room_sample_packet(
    preset: Literal["cloud4", "fintech5"] = Query("cloud4"),
) -> _d.DealRoomVerifyRequest:
    return (
        get_fintech_5doc_deal_room_packet()
        if preset == "fintech5"
        else get_sample_deal_room_packet()
    )


@router.get(
    "/api/v1/deal-room/round-diff-preset", response_model=DealRoomRoundDiffRequest
)
async def api_v1_deal_room_round_diff_preset() -> DealRoomRoundDiffRequest:
    return get_fintech_corguar_round_diff_preset()


@router.get("/api/v1/deal-room", response_model=_d.DealRoomPacketListResponse)
async def api_v1_deal_room_list(
    request: Request, limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0)
) -> _d.DealRoomPacketListResponse:
    return default_deal_room_store.list_packets(
        tenant_id=get_request_tenant_id(request), limit=limit, offset=offset
    )


@router.get("/api/v1/deal-room/{packet_id}/history")
async def api_v1_deal_room_history(packet_id: str, request: Request) -> dict[str, Any]:
    return handle_packet_history(
        packet_id,
        tenant_id=get_request_tenant_id(request),
        deal_store=default_deal_room_store,
    )


@router.get("/api/v1/deal-room/{packet_id}", response_model=_d.DealRoomPacketRecord)
async def api_v1_deal_room_get(
    packet_id: str, request: Request
) -> _d.DealRoomPacketRecord:
    tid = get_request_tenant_id(request)
    if (rec := default_deal_room_store.get_packet(packet_id, tenant_id=tid)) is None:
        raise HTTPException(
            status_code=404,
            detail=f"Deal-Room packet '{packet_id}' not found for tenant '{tid}'.",
        )
    return rec


def _save_verified_deal_room(
    rm: _d.DealRoomVerifyRequest, tid: str
) -> tuple[_d.DealRoomPacketRecord, _d.DealRoomCoherenceReport]:
    er, pp = resolve_parent_round(
        previous_packet_id=rm.previous_packet_id,
        round_number=rm.round_number,
        req_model=rm,
        tenant_id=tid,
        deal_store=default_deal_room_store,
    )
    analyzed: list[Any] = []
    rep = verify_deal_room_coherence(
        rm,
        tenant_id=tid,
        store=_DEFAULT_TEMPORAL_STORE,
        ledger=default_attestation_ledger,
        pii_store=default_pii_session_store,
        out_analyzed=analyzed,
    )
    return default_deal_room_store.save_packet(
        tenant_id=tid,
        request=rm,
        report=rep,
        round_number=er,
        previous_packet_id=pp,
        clause_snapshots=build_clause_snapshots(analyzed),
    ), rep


@router.post("/api/v1/deal-room/verify", response_model=_d.DealRoomCoherenceReport)
async def api_v1_deal_room_verify(request: Request) -> _d.DealRoomCoherenceReport:
    tid = get_request_tenant_id(request)
    if "multipart/form-data" in request.headers.get("content-type", "").lower():
        fs, files, _ = await _tr.parse_multipart_parts(
            request, file_names=frozenset({"files", "file"})
        )
        docs = _tr.files_to_deal_room_docs(files)
        if fs.get("documents_json"):
            try:
                docs.extend(
                    _d.DealRoomDocumentInput.model_validate(it)
                    for it in json.loads(fs["documents_json"])
                )
            except (json.JSONDecodeError, ValidationError) as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        if fs.get("roles_json"):
            try:
                if isinstance(rmap := json.loads(fs["roles_json"]), dict):
                    for d in docs:
                        if (
                            rs := rmap.get(d.doc_id) or rmap.get(d.filename)
                        ) in _tr.VALID_DR_ROLES:
                            d.doc_role = rs  # type: ignore[assignment]
            except json.JSONDecodeError:
                pass
        if not 2 <= len(docs) <= 15:
            raise HTTPException(
                status_code=422,
                detail="Deal-room coherence verification requires between 2 and 15 documents.",
            )
        try:
            rm = _tr.build_dr_req_from_fields(fs, docs, "DEAL-ROOM-MULTIPART")
        except (ValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        rm = await _tr.validate_body_422(request, _d.DealRoomVerifyRequest)
    try:
        return _save_verified_deal_room(rm, tid)[1]
    except (ZipBombError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/api/v1/deal-room/diff-rounds", response_model=DealRoomRoundDiffReport)
async def api_v1_deal_room_diff_rounds(request: Request) -> DealRoomRoundDiffReport:
    return await handle_diff_rounds(
        request,
        tenant_id=get_request_tenant_id(request),
        temporal_store=_DEFAULT_TEMPORAL_STORE,
        ledger=default_attestation_ledger,
        pii_store=default_pii_session_store,
        deal_store=default_deal_room_store,
        playbook_store=default_precedent_playbook_store,
    )


@router.post("/api/v1/deal-room/{packet_id}/compile-signoff-memo", response_model=None)
async def api_v1_deal_room_compile_signoff_memo(
    packet_id: str,
    request: Request,
    format: Literal["json", "docx", "lexpack"] = Query("json"),
    rehydrate_pii: bool = Query(False),
    baseline_packet_id: str | None = Query(None),
) -> Any:
    return handle_compile_signoff_memo(
        packet_id,
        tenant_id=get_request_tenant_id(request),
        output_format=format,
        rehydrate_pii=rehydrate_pii,
        baseline_packet_id=baseline_packet_id,
        temporal_store=_DEFAULT_TEMPORAL_STORE,
        ledger=default_attestation_ledger,
        pii_store=default_pii_session_store,
        deal_store=default_deal_room_store,
        playbook_store=default_precedent_playbook_store,
    )


@router.post("/api/v1/deal-room/{packet_id}/compile-omnibus-addendum")
async def api_v1_deal_room_compile_omnibus_addendum(
    packet_id: str, request: Request, rehydrate_pii: bool = Query(False)
) -> Response:
    tid = get_request_tenant_id(request)
    if (rec := default_deal_room_store.get_packet(packet_id, tenant_id=tid)) is None:
        raise HTTPException(
            status_code=404,
            detail=f"Deal-Room packet '{packet_id}' not found for tenant '{tid}'.",
        )
    db, meta = _tr.run_http_mapped(
        compile_omnibus_addendum,
        rec,
        tenant_id=tid,
        rehydrate_pii=rehydrate_pii,
        pii_store=default_pii_session_store,
        ledger=default_attestation_ledger,
    )
    return _tr.binary_download(
        db,
        f"{packet_id}-omnibus-addendum.docx",
        _tr.DOCX_MEDIA,
        {
            "X-Lexgraph-Output-Sha256": str(meta["output_sha256"]),
            "X-Lexgraph-Attestation-Id": str(meta["attestation_manifest_id"]),
            "X-Lexgraph-Pii-Rehydrated": str(meta["pii_rehydrated_count"]),
            "X-Lexgraph-Post-Remediation-Verified": str(
                bool(meta.get("post_remediation_verified", True))
            ).lower(),
        },
    )


@router.post("/api/v1/deal-room/upload-zip", response_model=None)
async def api_v1_deal_room_upload_zip(
    request: Request,
    format: Literal["json", "lexpack"] = Query("json"),
    rehydrate_pii: bool = Query(False),
) -> _d.DealRoomCoherenceReport | Response:
    tid = get_request_tenant_id(request)
    if "multipart/form-data" not in request.headers.get("content-type", "").lower():
        raise HTTPException(
            status_code=422,
            detail="Expected multipart/form-data upload containing a .zip deal-room archive.",
        )
    fs, files, _ = await _tr.parse_multipart_parts(
        request, file_names=frozenset({"file", "archive", "zip", "zip_file"})
    )
    if not (zb := next((r for _, _, r in files if r), None)):
        raise HTTPException(
            status_code=422, detail="Multipart payload missing non-empty .zip archive."
        )
    if (ef := (fs.get("format") or format).strip().lower()) not in {"json", "lexpack"}:
        raise HTTPException(
            status_code=422,
            detail=f"Unsupported format '{ef}'; expected 'json' or 'lexpack'.",
        )
    rov = _tr.parse_roles_json(fs.get("roles_json"))
    try:
        rm = _tr.build_dr_req_from_fields(
            fs,
            extract_deal_room_docs_from_zip(zb, role_overrides=rov),
            f"DEAL-ZIP-{hashlib.sha256(zb).hexdigest()[:8].upper()}",
        )
        rec, rep = _save_verified_deal_room(rm, tid)
    except (ZipBombError, ValidationError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if ef == "json":
        return rep
    bb, lm = _tr.run_http_mapped(
        compile_deal_room_lexpack,
        rec,
        tenant_id=tid,
        rehydrate_pii=bool(rehydrate_pii)
        or _tr.parse_bool_flag(fs.get("rehydrate_pii")),
        pii_store=default_pii_session_store,
        ledger=default_attestation_ledger,
        store=_DEFAULT_TEMPORAL_STORE,
    )
    return _tr.binary_download(
        bb,
        f"{rep.packet_id}.lexpack.zip",
        _tr.ZIP_MEDIA,
        {
            "X-LexGraph-Manifest-ID": str(lm["manifest_id"]),
            "X-LexGraph-Omnibus-Manifest-ID": str(lm["omnibus_manifest_id"]),
            "X-LexGraph-Output-SHA256": str(lm["output_sha256"]),
            "X-LexGraph-Packet-ID": rep.packet_id,
            "X-LexGraph-Pii-Rehydrated": str(lm["pii_rehydrated_count"]),
            "X-LexGraph-Post-Remediation-Verified": str(
                bool(lm.get("post_remediation_verified", True))
            ).lower(),
        },
    )


@router.get("/api/v1/attestation/{manifest_id}/bundle")
async def api_v1_attestation_bundle(
    manifest_id: str,
    request: Request,
    include_docx: bool = Query(False),
    audit_session_id: str | None = Query(None),
) -> Response:
    if default_attestation_ledger.get(manifest_id) is None:
        raise HTTPException(
            status_code=404,
            detail=f"Attestation manifest '{manifest_id}' not found in ledger.",
        )
    tid, db = get_request_tenant_id(request), None
    if include_docx:
        if not audit_session_id:
            raise HTTPException(
                status_code=422,
                detail="Query parameter 'audit_session_id' is required when include_docx=true.",
            )
        if (db := _get_session_docx(tid, audit_session_id)) is None:
            if (snap := _get_session_audit_snapshot(tid, audit_session_id)) is None:
                raise HTTPException(
                    status_code=404,
                    detail=f"No exportable session artifact found for tenant '{tid}' and audit_session_id '{audit_session_id}'.",
                )
            db = _compile_session_docx(tid, audit_session_id, snap[0], snap[1])
            _store_session_docx(tid, audit_session_id, db)
    sid = "".join(c if c.isalnum() or c in "-_" else "_" for c in manifest_id)
    return _tr.binary_download(
        build_lexpack_bundle(
            manifest_id,
            ledger=default_attestation_ledger,
            store=_DEFAULT_TEMPORAL_STORE,
            docx_bytes=db,
            tenant_id=tid,
        ),
        f"{sid}.lexpack.zip",
        _tr.ZIP_MEDIA,
        {"X-LexGraph-Manifest-Id": manifest_id},
    )


@router.get("/api/v1/finops/tenant-usage", response_model=_d.TenantFinOpsUsageResponse)
async def api_v1_finops_tenant_usage(
    request: Request,
    tenant_id: str | None = Query(None),
    billing_month: str | None = Query(None),
) -> _d.TenantFinOpsUsageResponse:
    v = get_request_tenant_id(request)
    if tenant_id is not None and tenant_id.strip() and tenant_id.strip() != v:
        raise HTTPException(
            status_code=403,
            detail=f"Tenant spoofing blocked: requested tenant_id '{tenant_id}' does not match verified tenant '{v}'.",
        )
    return default_tenant_budget_tracker.get_usage(v, billing_month=billing_month)


@router.get(
    "/api/v1/attestation/public-key", response_model=_d.AttestationPublicKeyResponse
)
async def api_v1_attestation_public_key() -> _d.AttestationPublicKeyResponse:
    return default_attestation_ledger.get_public_key_info()


router.include_router(v21_router)


@router.get(
    "/api/v1/attestation/{manifest_id}", response_model=_d.AttestationLedgerRecord
)
async def api_v1_get_attestation(manifest_id: str) -> _d.AttestationLedgerRecord:
    if (rec := default_attestation_ledger.get(manifest_id)) is None:
        raise HTTPException(
            status_code=404,
            detail=f"Attestation manifest '{manifest_id}' not found in ledger.",
        )
    return rec


@router.post("/api/v1/attestation/verify", response_model=_d.AttestationVerifyResponse)
async def api_v1_verify_attestation(
    payload: _d.AttestationVerifyRequest,
) -> _d.AttestationVerifyResponse:
    return default_attestation_ledger.verify(
        manifest_id=payload.manifest_id,
        raw_text=payload.raw_text,
        expected_doc_sha256=payload.expected_doc_sha256,
        manifest=payload.manifest,
    )


@router.post("/mcp")
async def mcp_jsonrpc_http(request: Request) -> Response:
    try:
        body = json.loads((await request.body()).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return Response(
            content=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            ),
            status_code=200,
            media_type="application/json",
        )
    rpc = await handle_jsonrpc_message(body)
    return (
        Response(status_code=204)
        if rpc is None
        else Response(
            content=json.dumps(rpc, ensure_ascii=False),
            status_code=200,
            media_type="application/json",
        )
    )


@router.get("/graph/nodes", response_model=_d.GraphTopologyResponse)
async def get_graph_nodes(
    as_of_date: Annotated[date | None, Query()] = None,
    act_name: str | None = Query(None),
    territorial_scope: str | None = Query(None),
    language: str | None = Query(None),
    include_contract_ast: bool = Query(False),
    regimes: str | None = Query(None),
    raw_text: str | None = Query(None),
    document_id: str = Query("DEMO-AST"),
) -> _d.GraphTopologyResponse:
    nodes = (
        _DEFAULT_TEMPORAL_STORE.query_point_in_time(
            as_of_date=as_of_date,
            act_name=act_name,
            include_citations=True,
            language=language,
            territorial_scope=territorial_scope,
        )
        if as_of_date is not None
        else filter_by_territorial_scope(
            [
                n
                for n in _DEFAULT_TEMPORAL_STORE.nodes.values()
                if (act_name is None or n.act_name == act_name)
                and (language is None or n.language == language)
            ],
            territorial_scope,
        )
    )
    cb = build_point_in_time_cypher(
        as_of_date=as_of_date or date.today(),
        act_name=act_name,
        territorial_scope=territorial_scope,
    )
    nids = {n.node_id for n in nodes}
    edges = [
        e
        for e in _DEFAULT_TEMPORAL_STORE.edges
        if e.source_id in nids or e.target_id in nids
    ]
    cnodes, cedges, env = list[dict[str, Any]](), list[dict[str, Any]](), None
    if include_contract_ast:
        env = DeonticEnvelopeResolver(_DEFAULT_TEMPORAL_STORE).resolve(
            regimes=_tr.parse_regimes_field(
                regimes, default=("ACT_709", "ACT_854", "BNM_RMIT")
            ),
            as_of_date=as_of_date or date.today(),
            territorial_scope=territorial_scope,
        )
        ag, _ = build_contract_ast(
            document_id=document_id,
            raw_text=raw_text or _DEFAULT_DUAL_LAYER_CONTRACT,
            token_style="vault",
        )
        tcids = {t.overriding_clause_id for t in ag.shadow_override_traps} | {
            t.definition_clause_id for t in ag.narrow_definition_traps
        }
        wnids = [b.dominating_node_id for b in env.resolved_bounds.values()][:2]
        for cn in ag.clauses:
            it = cn.clause_id in tcids
            cnodes.append(
                {
                    "id": f"AST::{cn.clause_id}",
                    "clause_id": cn.clause_id,
                    "label": f"{cn.clause_id}\n[{cn.section_type}]",
                    "section_type": cn.section_type,
                    "is_trap": it,
                }
            )
            if cn.extracted_metrics or it:
                cedges.extend(
                    {
                        "id": f"AST::{cn.clause_id}->STAT::{w}",
                        "source": f"AST::{cn.clause_id}",
                        "target": w,
                        "edge_type": "CONFLICTS_WITH_ENVELOPE",
                        "label": "STRICT_ENVELOPE_TARGET",
                        "is_hostile_trap": it,
                    }
                    for w in wnids
                    if w in nids
                )
        cedges.extend(
            {
                "id": f"AST::{ce.source_clause_id}-{ce.edge_type.value}-{ce.target_clause_id}",
                "source": f"AST::{ce.source_clause_id}",
                "target": f"AST::{ce.target_clause_id}",
                "edge_type": ce.edge_type.value,
                "label": ce.edge_type.value,
                "is_hostile_trap": ce.is_hostile_trap,
            }
            for ce in ag.edges
        )
    return _d.GraphTopologyResponse(
        as_of_date=as_of_date,
        nodes=nodes,
        edges=edges,
        cypher_query=cb.query,
        contract_nodes=cnodes,
        contract_edges=cedges,
        deontic_envelope=env,
    )


@router.get("/telemetry/metrics", response_model=_d.TelemetryMetricsResponse)
async def get_telemetry_metrics() -> _d.TelemetryMetricsResponse:
    if not (spans := telemetry_registry.list_spans()):
        return _d.TelemetryMetricsResponse(
            total_runs=0,
            total_tokens=0,
            total_cost_usd=0.0,
            total_cost_myr=0.0,
            average_latency_ms=0.0,
            grounded_rate=1.0,
            spans=[],
        )
    n = len(spans)
    return _d.TelemetryMetricsResponse(
        total_runs=n,
        total_tokens=sum(s.telemetry.total_tokens for s in spans),
        total_cost_usd=round(sum(s.telemetry.estimated_cost_usd for s in spans), 6),
        total_cost_myr=round(sum(s.telemetry.estimated_cost_myr for s in spans), 6),
        average_latency_ms=round(sum(s.telemetry.latency_ms for s in spans) / n, 2),
        grounded_rate=round(
            sum(1 for s in spans if s.telemetry.is_verified_grounded) / n, 4
        ),
        spans=[s.model_dump() for s in reversed(spans)],
    )


DASHBOARD_HTML, DEMO_HTML = (
    render_workbench_html("graph"),
    render_workbench_html("audit"),
)


@router.get("/dashboard", response_class=HTMLResponse)
async def get_dashboard() -> HTMLResponse:
    return HTMLResponse(content=DASHBOARD_HTML)


@router.get("/health")
async def get_health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "lexgraph-lah",
        "version": "2.1.0",
        "model_name": settings.model_name,
        "usd_to_myr_rate": settings.usd_to_myr_rate,
        "phoenix_collector_endpoint": settings.phoenix_collector_endpoint,
    }


@router.get("/fixtures")
async def list_fixtures() -> dict[str, Any]:
    fx = _load_all_fixtures()
    return {"count": len(fx), "fixtures": fx}


@router.get("/fixtures/{fixture_id}")
async def get_fixture(fixture_id: str) -> dict[str, Any]:
    norm = fixture_id.removesuffix(".json")
    for it in _load_all_fixtures():
        if it.get("fixture_id") == norm or it.get("filename") == fixture_id:
            return it
    raise HTTPException(status_code=404, detail=f"Fixture '{fixture_id}' not found.")


@router.get("/word-addin/manifest.xml")
async def get_word_addin_manifest(
    base_url: str | None = Query(default=None),
) -> Response:
    return Response(
        content=render_manifest_xml(base_url=base_url), media_type="application/xml"
    )


@router.get("/word-addin/taskpane", response_class=HTMLResponse)
async def get_word_addin_taskpane(
    simulator: int = Query(default=0), visual_test: int = Query(default=0)
) -> HTMLResponse:
    return HTMLResponse(
        content=render_taskpane_html(
            simulator_mode=bool(simulator), visual_test=bool(visual_test)
        )
    )


@router.get("/word-addin/simulator", response_class=HTMLResponse)
async def get_word_addin_simulator(visual_test: int = Query(default=0)) -> HTMLResponse:
    return HTMLResponse(content=render_simulator_html(visual_test=bool(visual_test)))


def _sh(
    cid: str,
    reg: str,
    cit: str,
    title: str,
    en: str,
    bm: str,
    *,
    rids: tuple[str, ...] | None = None,
    floor: str | None = None,
) -> dict[str, Any]:
    d: dict[str, Any] = {"clause_id": cid, "regime_id": reg}
    if rids is not None:
        d["regime_ids"] = list(rids)
    d.update({"citation": cit, "title": title})
    if floor is not None:
        d["concession_floor"] = {"label": floor}
    d.update({"clause_en": en, "clause_bm": bm})
    return d


_SAFE_HARBOR_DSL = """
SH-PDPA-S9-S12B||ACT_709||-||PDPA 2010 [Act 709 / Act A1727] s. 9 & s. 12B||PDPA Processor Direct Accountability & 72h / 7d Dual Breach Notice||-||The Data Processor shall implement Security Principle safeguards directly under PDPA Act 709 Section 9, appoint a DPO under Section 12A, escalate suspected breaches within 48 hours to preserve Data User's 72-hour Commissioner notice (7 days for affected data subjects), and retain the 2-year Data Breach Register.||Pemproses Data terikat secara langsung dengan Prinsip Keselamatan Seksyen 9 Akta 709, melaporkan insiden dalam 48 jam bagi mengekalkan had 72 jam kepada Pesuruhjaya dan 7 hari kepada subjek data, serta menyimpan Daftar Kebocoran Data selama 2 tahun.
SH-CSA-ACT854-NCII||ACT_854||-||Cyber Security Act 2024 [Act 854] s. 23 & P.U. (A) 220/2024||NACSA 6-Hour NCII Incident Alert & 14-Day Forensic Report||-||Service Provider shall escalate any cyber security incident affecting NCII systems within 4.5 hours (preserving NCII Entity's 6-hour NACSA notice under P.U. (A) 220/2024) and deliver root-cause forensic evidence within 10 days to support the 14-day filing.||Penyedia Perkhidmatan hendaklah melaporkan insiden keselamatan siber NCII dalam 4.5 jam bagi memenuhi notis 6 jam NACSA di bawah P.U. (A) 220/2024 dan menyerahkan laporan forensik dalam 10 hari.
SH-BNM-RMIT-BYOK||BNM_RMIT||-||BNM RMiT s. 10.32 & BNM Outsourcing Policy||BNM 1-Hour Critical Alert, BYOK Ownership & Audit Rights||-||Cloud Provider shall notify the Licensed Financial Institution within 45 minutes of any critical cyber outage (safeguarding BNM RMiT 1-hour reporting), maintain Customer-controlled BYOK encryption keys, and grant unrestricted BNM regulatory examination and exit support.||Penyedia Awan hendaklah memberi notis dalam 45 minit bagi gangguan kritikal (RMiT 1 jam), mengekalkan kawalan kunci penyulitan BYOK oleh Pelanggan, dan membenarkan akses audit BNM.
SH-ACT877-CARVEOUT||ACT_877||-||Cross-Border Insolvency Act 2026 [Act 877] s. 3 & s. 21(3) / P.U. (A) 299/2026||BNM FI & Individual Carve-Out + RM200,000 Local Creditor Floor||-||No foreign COMI insolvency stay or moratorium shall apply to BNM-regulated financial institutions or natural-person individuals excluded under Act 877 Section 3, and any Malaysian asset entrustment shall uphold the RM200,000 local creditor protection floor.||Tiada penggantungan insolvensi asing terpakai kepada institusi kewangan BNM atau individu di bawah Seksyen 3 Akta 877, dengan pemeliharaan lantai perlindungan pemiutang tempatan RM200,000.
SH-MACC-S17A-TRUST||ACT_694||-||MACC Act 2009 [Act 694] s. 17A & PMD T.R.U.S.T. Guidelines||MACC s. 17A Associated Persons, T.R.U.S.T. Audit, Flow-Down & Termination||-||Vendor warrants neither it nor any associated persons (directors, employees, agents, or sub-contractors) engaged in gratification under MACC Act 2009 s. 17A; Vendor maintains T.R.U.S.T. adequate procedures with annual compliance certification and audit access, flows down identical covenants to sub-contractors, and grants immediate termination on corruption breach.||Vendor menjamin tiada orang yang bersekutu (termasuk subkontraktor dan ejen) menawarkan suapan di bawah s. 17A Akta SPRM 2009, mengekalkan tatacara mencukupi T.R.U.S.T. berserta audit, aliran terma subkontraktor dan hak penamatan serta-merta.
SH-COMP-ACT712||ACT_712||-||Competition Act 2010 [Act 712] s. 4 & s. 10(2)||Independent Resale Pricing & Anti-Cartel / Anti-Bid-Rigging Warranty||-||Reseller remains freely entitled to determine independent resale prices (any supplier tariff is non-binding recommendation only), and each Party independently warrants zero market sharing, no-poaching, unlawful bundling, or procurement tender bid-rigging contrary to Act 712.||Penjual semula bebas menetapkan harga sendiri secara berasingan dan pihak-pihak menjamin tiada pembahagian pasaran, pakatan tidak memancing pekerja/pelanggan, pengikatan paksa, atau tipuan bida.
SH-FSA-S133-SCH14||ACT_758||-||Financial Services Act 2013 [Act 758] s. 133, s. 136 & Schedule 14||FSA s. 133 Banking Secrecy & Schedule 14 Written Undertaking||-||Vendor and sub-processors shall maintain strict banking secrecy under Act 758 s. 133 & s. 136, restricting customer account disclosure strictly to Schedule 14 permitted outsourcing with BNM approval and executed written statutory secrecy undertakings barring secondary/AI commercial reuse.||Vendor dan subpemproses terikat dengan kerahsiaan perbankan Akta 758 s. 133 dan hanya boleh mengakses rekod pelanggan di bawah Jadual 14 berserta kelulusan BNM serta aku janji bertulis.
SH-CPA-PARTIIIA||ACT_599||-||Consumer Protection Act 1999 [Act 599] Part IIIA s. 24C & s. 24D||CPA Part IIIA 30-Day Variation Exit Right & Statutory Liability Floor||-||Any variation of standard-form fees or material terms requires at least 30 days prior written notice with a penalty-free right to terminate; nothing herein excludes liability for negligence or implied statutory consumer guarantees under CPA Act 599 Part IIIA.||Sebarang pindaan harga atau terma standard memerlukan notis bertulis sekurang-kurangnya 30 hari dengan hak penamatan tanpa penalti serta mengekalkan liabiliti kecuaian dan jaminan statutori Akta 599.
SH-FISCAL-378-53||ACT_378||ACT_378,ACT_53||Stamp Act 1949 [Act 378] SDSAS & Income Tax Act 1967 [Act 53] s. 82C||30-Day SDSAS Stamp Duty Allocation & Individual MyInvois >RM10k Covenant||Floor: 30d SDSAS | RM10k MyInvois||Parties shall file LHDN SDSAS stamp returns within 30 days of execution per Act 378 s. 52 (Principal ad valorem vs Subsidiary RM10 under s. 4(3)) and issue individual validated MyInvois e-invoices bearing 72-hour UIN for any single or aggregated milestone exceeding RM10,000.||Pihak-pihak hendaklah menyempurnakan taksiran sendiri duti setem SDSAS dalam tempoh 30 hari dan mengeluarkan e-invois MyInvois individu ber-UIN bagi transaksi atau fasa melebihi RM10,000.
SH-ACT777-BO-S60B-S60C||ACT_777_BO||ACT_777_BO,ACT_777||Companies Act 2016 [Act 777] Div. 8A ss. 60A-60D (Act A1701) & SSM PD 7/2021||Beneficial Ownership 14-Day SSM e-BOS, 20% Natural-Person Disclosure & 7y Floor||Floor: e-BOS <= 14d | BO >= 20% | Retain >= 7y||Company and Guarantor warrant complete natural-person Beneficial Owner identification (>= 20% shares/voting rights or effective control; no nominee shield) under Act 777 ss. 60A-60D, shall update the Register of Beneficial Owners and lodge changes on SSM e-BOS within 14 days (with s. 54 Act 388 holiday rollover), maintain BO records for at least 7 years, and comply with s. 60C notices.||Syarikat dan Penjamin menjamin pendedahan Pemunya Benefisial individu sebenar (>= 20% saham/undi atau kawalan berkesan; tiada perisai penama) di bawah Akta 777 ss. 60A-60D, mengemas kini Daftar Pemunya Benefisial dan menyerah simpan SSM e-BOS dalam 14 hari, serta menyimpan rekod 7 tahun.
SH-CYBER2026-MYDIGITAL-CL61||CYBERCRIMES_BILL_2026||CYBERCRIMES_BILL_2026||Cybercrimes Bill 2026 Cl. 10-12, 18-19 & Cl. 61 (Transitional; Act 563 repeal)||MyDigital ID Non-Delegation & Clause 61 Transitional Cyber-Evidence Preservation||Advisory: 0 MyDigital ID sharing | Cl. 61 readiness||No Party shall delegate, share, or pool MyDigital ID credentials, biometrics, or signing certificates contrary to Cybercrimes Bill 2026 Clauses 18-19. Parties maintain unauthorized-access prevention and digital evidence preservation readiness across the Clause 61 Act 563 transition.||Tiada Pihak boleh mewakilkan atau berkongsi kelayakan, biometrik atau sijil tandatangan MyDigital ID yang bercanggah dengan Fasal 18-19 Rang Undang-Undang Jenayah Siber 2026 serta mengekalkan kesiapsiagaan pemeliharaan bukti digital merentas peralihan Fasal 61 pemansuhan Akta 563.
"""
_SAFE_HARBOR_CLAUSE_LIBRARY: list[dict[str, Any]] = [
    _sh(
        cid,
        rid,
        cit,
        title,
        en,
        bm,
        rids=None if rids == "-" else tuple(rids.split(",")),
        floor=None if fl == "-" else fl,
    )
    for row in _SAFE_HARBOR_DSL.strip().splitlines()
    for cid, rid, rids, cit, title, fl, en, bm in (row.split("||", 7),)
]


@router.get("/word-addin/safe-harbor-clauses")
@router.get("/api/v1/word-addin/safe-harbor-clauses")
async def get_word_addin_safe_harbor_clauses(
    regime: str | None = Query(default=None), q: str | None = Query(default=None)
) -> dict[str, Any]:
    items = list(_SAFE_HARBOR_CLAUSE_LIBRARY)
    if regime and regime.strip().upper() not in {"", "ALL"}:
        rk = normalize_regime_key(regime)
        items = [
            c for c in items if c["regime_id"] == rk or rk in c.get("regime_ids", ())
        ]
    if q and q.strip():
        nd = q.strip().lower()
        items = [
            c
            for c in items
            if any(
                nd in c[f].lower()
                for f in ("title", "citation", "clause_en", "clause_bm")
            )
        ]
    return {"count": len(items), "clauses": items}


@router.get("/word-addin/assets/{asset_name}")
async def get_word_addin_asset(asset_name: str) -> Response:
    if (ab := read_word_addin_asset(asset_name)) is None:
        raise HTTPException(
            status_code=404, detail=f"Word Add-in asset '{asset_name}' not found."
        )
    return Response(content=ab, media_type="image/png")


@router.get("/", response_class=HTMLResponse)
@router.get("/demo", response_class=HTMLResponse)
async def get_demo_ui() -> HTMLResponse:
    return HTMLResponse(content=DEMO_HTML)


router.include_router(v2_router)

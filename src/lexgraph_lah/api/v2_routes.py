"""FastAPI v2.0.0 routes: quantitative exposure, obligation runtime, and xlsx mount."""

from __future__ import annotations

import time
import uuid
from datetime import date, datetime
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from lexgraph_lah.api.offload import apart
from lexgraph_lah.api.transport import binary_download
from lexgraph_lah.api.v2_xlsx_routes import record_v2_span, v2_xlsx_router
from lexgraph_lah.core.clock import today
from lexgraph_lah.exposure import (
    ExposureCalculationRequest,
    QuantitativeExposureReport,
    solve_quantitative_exposure,
)
from lexgraph_lah.runtime import (
    MYT_TZ,
    ConcurrencyConflictError,
    DuplicateObligationEventError,
    NonMonotonicClockError,
    ObligationEvent,
    ObligationEventType,
    ObligationLedgerRecord,
    compile_obligations,
    default_obligation_store,
    export_obligations_ics,
)
from lexgraph_lah.security.attestation_ledger import default_attestation_ledger
from lexgraph_lah.security.auth import get_request_tenant_id
from lexgraph_lah.telemetry.tracer import (
    ComplianceSpanRecord,
    measure_latency_ms,
    telemetry_registry,
)

v2_router = APIRouter()
v2_router.include_router(v2_xlsx_router)


class CompileObligationsRequest(BaseModel):
    document_id: str = "OBL-CONTRACT-001"
    raw_text: str = ""
    # Empty means the laws that fit the text; the rules of a sector count if it is mentioned.
    regimes: list[str] = Field(default_factory=list)
    territory: str = "W.P. Kuala Lumpur"
    weekend_override: Literal["auto", "fri_sat", "sat_sun"] = "auto"
    as_of_date: date = Field(default_factory=today)
    ledger_id: str | None = None
    include_all_12: bool = False


class ObligationEventApplyRequest(BaseModel):
    event_id: str | None = None
    event_type: ObligationEventType
    occurred_at: datetime | None = None
    expected_version: int | None = None
    target_obligation_ids: list[str] = Field(default_factory=list)
    target_regimes: list[str] = Field(default_factory=list)
    evidence_sha256: str | None = None
    gazette_ref: str | None = None
    extra_holidays: list[date] = Field(default_factory=list)


@v2_router.post("/api/v1/exposure/calculate", response_model=QuantitativeExposureReport)
@apart
async def api_v1_exposure_calculate(
    payload: ExposureCalculationRequest, request: Request
) -> QuantitativeExposureReport:
    """Zero-token MYR exposure, Act 378 stamp duty & CapIllusionWitness calculator."""
    tenant_id = get_request_tenant_id(request)
    rep = solve_quantitative_exposure(
        payload, ledger=default_attestation_ledger, tenant_id=tenant_id
    )
    telemetry_registry.record_span(
        ComplianceSpanRecord(
            span_id=rep.telemetry.trace_id or f"exp-{uuid.uuid4().hex[:8]}",
            document_id=rep.document_id,
            reference_date=rep.as_of_date.isoformat(),
            active_statute_count=len(rep.regime_penalties),
            tenant_id=tenant_id,
            telemetry=rep.telemetry,
            timestamp_epoch=time.time(),
        )
    )
    return rep


@v2_router.post(
    "/api/v1/runtime/obligations/compile", response_model=ObligationLedgerRecord
)
@apart
async def api_v1_compile_obligations(
    payload: CompileObligationsRequest, request: Request
) -> ObligationLedgerRecord:
    """Lists the duties of the laws that apply, ready to be started by events."""
    tenant_id = get_request_tenant_id(request)
    with measure_latency_ms() as elapsed:
        rec = compile_obligations(
            document_id=payload.document_id,
            regimes=payload.regimes,
            raw_text=payload.raw_text,
            territory=payload.territory,
            weekend_override=payload.weekend_override,
            as_of_date=payload.as_of_date,
            tenant_id=tenant_id,
            ledger_id=payload.ledger_id,
            include_all_12=payload.include_all_12,
        )
        default_obligation_store.save_ledger(rec)
    record_v2_span(
        span_prefix="obl-compile",
        doc_id=payload.document_id,
        tenant_id=tenant_id,
        as_of=payload.as_of_date,
        latency_ms=elapsed[0],
    )
    return rec


@v2_router.post("/api/v1/runtime/obligations/{ledger_id}/events")
@apart
async def api_v1_apply_obligation_event(
    ledger_id: str, payload: ObligationEventApplyRequest, request: Request
) -> dict[str, Any]:
    """Transitions obligation automaton with CAS optimistic concurrency & receipt chaining."""
    tenant_id = get_request_tenant_id(request)
    if payload.occurred_at is None:
        occurred = datetime.now(tz=MYT_TZ)
    elif payload.occurred_at.tzinfo is None:
        occurred = payload.occurred_at.replace(tzinfo=MYT_TZ)
    else:
        occurred = payload.occurred_at.astimezone(MYT_TZ)

    ev = ObligationEvent(
        event_id=payload.event_id or f"EV-{uuid.uuid4().hex[:8]}",
        event_type=payload.event_type,
        occurred_at=occurred,
        target_obligation_ids=payload.target_obligation_ids,
        target_regimes=payload.target_regimes,
        evidence_sha256=payload.evidence_sha256,
        gazette_ref=payload.gazette_ref,
        extra_holidays=payload.extra_holidays,
    )
    try:
        updated, receipt = default_obligation_store.apply_and_persist_event(
            ledger_id,
            ev,
            tenant_id=tenant_id,
            expected_version=payload.expected_version,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (ConcurrencyConflictError, DuplicateObligationEventError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except NonMonotonicClockError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {
        "ledger": updated.model_dump(mode="json"),
        "receipt": receipt.model_dump(mode="json"),
    }


@v2_router.get("/api/v1/runtime/obligations/{ledger_id}/calendar.ics")
async def api_v1_export_obligations_ics(
    ledger_id: str, request: Request, include_dormant: bool = True
) -> Response:
    """Exports tenant-isolated RFC 5545 `.ics` statutory calendar in Asia/Kuala_Lumpur."""
    tenant_id = get_request_tenant_id(request)
    rec = default_obligation_store.get_ledger(ledger_id, tenant_id=tenant_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"Ledger '{ledger_id}' not found.")
    ics = export_obligations_ics(rec, include_dormant=include_dormant)
    return binary_download(
        ics.encode("utf-8"), f"{ledger_id}.ics", "text/calendar; charset=utf-8"
    )

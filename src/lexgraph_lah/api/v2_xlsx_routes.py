"""FastAPI v2.0.0 OpenXML `.xlsx` review route and shared telemetry helper."""

from __future__ import annotations

import time
import uuid
from datetime import date
from decimal import Decimal, InvalidOperation
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from lexgraph_lah.agents.graph import _DEFAULT_TEMPORAL_STORE
from lexgraph_lah.api import transport as _tr
from lexgraph_lah.api.offload import apart
from lexgraph_lah.attestation.bundle import build_lexpack_bundle
from lexgraph_lah.core.clock import today
from lexgraph_lah.graph.deontic_solver import normalize_regimes
from lexgraph_lah.middleware.pii_scrubber import default_pii_session_store
from lexgraph_lah.security.attestation_ledger import default_attestation_ledger
from lexgraph_lah.security.auth import get_request_tenant_id
from lexgraph_lah.security.doc_firewall import ZipBombError
from lexgraph_lah.spreadsheet import compile_review_workbook, scan_xlsx_schedule
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import (
    ComplianceSpanRecord,
    measure_latency_ms,
    telemetry_registry,
)

v2_xlsx_router = APIRouter()
XLSX_MEDIA = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def record_v2_span(
    *, span_prefix: str, doc_id: str, tenant_id: str, as_of: date, latency_ms: float
) -> None:
    """Records a deterministic zero-token compliance span on `telemetry_registry`."""
    telemetry = compute_telemetry_summary(
        prompt_tokens=0,
        completion_tokens=0,
        latency_ms=latency_ms,
        retry_count=0,
        is_verified_grounded=True,
        trace_id=f"{span_prefix}-{uuid.uuid4().hex[:8]}",
    )
    telemetry_registry.record_span(
        ComplianceSpanRecord(
            span_id=telemetry.trace_id or span_prefix,
            document_id=doc_id,
            reference_date=as_of.isoformat(),
            active_statute_count=1,
            tenant_id=tenant_id,
            telemetry=telemetry,
            timestamp_epoch=time.time(),
        )
    )


@v2_xlsx_router.post("/api/v1/spreadsheet/remediate-xlsx")
@apart
async def api_v1_remediate_xlsx(
    request: Request,
    format: Literal["json", "xlsx", "lexpack"] = "xlsx",
    rehydrate_pii: bool = False,
) -> Response:
    """Audits a schedule; returns the report, or a review copy with its figures unchanged."""
    tenant_id = get_request_tenant_id(request)
    if "multipart/form-data" not in request.headers.get("content-type", "").lower():
        raise HTTPException(
            status_code=422, detail="Upload `.xlsx` via multipart/form-data."
        )
    fields, file_bytes, filename = await _tr.parse_single_upload(request)
    if file_bytes is None:
        raise HTTPException(status_code=422, detail="Missing multipart 'file' (.xlsx).")
    doc_id = (fields.get("document_id") or filename or "XLSX-001").strip()
    try:
        eff_fmt = fields.get("format", format).strip().lower()
        if eff_fmt not in {"json", "xlsx", "lexpack"}:
            raise ValueError(f"Unsupported format '{eff_fmt}'.")
        eff_d = _tr.parse_date_opt(fields.get("as_of_date")) or today()
        named = [r.strip() for r in fields.get("regimes", "").split(",") if r.strip()]
        regs = normalize_regimes(named) if named else None
        tcv = fields.get("total_contract_value_myr", "").strip()
        tcv_myr = Decimal(tcv) if tcv else None
    except InvalidOperation as exc:
        raise HTTPException(
            status_code=422, detail="Invalid total_contract_value_myr."
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    sid = fields.get("audit_session_id", "").strip() or None

    with measure_latency_ms() as elapsed:
        try:
            if eff_fmt == "json":
                rep = scan_xlsx_schedule(
                    file_bytes,
                    document_id=doc_id,
                    as_of_date=eff_d,
                    regimes=regs,
                    tenant_id=tenant_id,
                    audit_session_id=sid,
                    pii_store=default_pii_session_store,
                    total_contract_value_myr=tcv_myr,
                )
                return Response(
                    content=rep.model_dump_json(indent=2),
                    media_type="application/json",
                )
            review, meta = compile_review_workbook(
                file_bytes,
                document_id=doc_id,
                as_of_date=eff_d,
                regimes=regs,
                tenant_id=tenant_id,
                audit_session_id=sid,
                pii_store=default_pii_session_store,
                ledger=default_attestation_ledger,
                rehydrate_pii=_tr.parse_bool_flag(
                    fields.get("rehydrate_pii"), rehydrate_pii
                ),
                total_contract_value_myr=tcv_myr,
            )
            name = f"{doc_id.removesuffix('.xlsx')}-reviewed"
            manifest = {"X-LexGraph-Manifest-ID": meta.manifest_id}
            if eff_fmt == "xlsx":
                return _tr.binary_download(review, f"{name}.xlsx", XLSX_MEDIA, manifest)
            bundle = build_lexpack_bundle(
                meta.manifest_id,
                ledger=default_attestation_ledger,
                store=_DEFAULT_TEMPORAL_STORE,
                tenant_id=tenant_id,
                extra_files={"reviewed_schedule.xlsx": review},
            )
            return _tr.binary_download(
                bundle, f"{name}.lexpack.zip", _tr.ZIP_MEDIA, manifest
            )
        except (ZipBombError, ValueError, KeyError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        finally:
            record_v2_span(
                span_prefix="xlsx",
                doc_id=doc_id,
                tenant_id=tenant_id,
                as_of=eff_d,
                latency_ms=elapsed[0],
            )

"""FastAPI v2.0.0 OpenXML `.xlsx` remediation route and shared telemetry helper."""

from __future__ import annotations

import time
import uuid
from datetime import date
from decimal import Decimal, InvalidOperation
from email import policy
from email.parser import BytesParser
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from lexgraph_lah.agents.graph import _DEFAULT_TEMPORAL_STORE
from lexgraph_lah.attestation.bundle import build_lexpack_bundle
from lexgraph_lah.graph.deontic_solver import ALL_SUPPORTED_REGIMES, normalize_regimes
from lexgraph_lah.middleware.pii_scrubber import default_pii_session_store
from lexgraph_lah.security.attestation_ledger import default_attestation_ledger
from lexgraph_lah.security.auth import get_request_tenant_id
from lexgraph_lah.security.doc_firewall import ZipBombError
from lexgraph_lah.spreadsheet import compile_remediated_xlsx, scan_xlsx_schedule
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import (
    ComplianceSpanRecord,
    measure_latency_ms,
    telemetry_registry,
)

v2_xlsx_router = APIRouter()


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


def _parse_multipart_xlsx(
    body: bytes, content_type: str
) -> tuple[dict[str, str], bytes | None, str]:
    msg = BytesParser(policy=policy.default).parsebytes(
        b"Content-Type: " + content_type.encode("latin-1") + b"\r\n\r\n" + body
    )
    fields: dict[str, str] = {}
    file_bytes: bytes | None = None
    filename = "schedule.xlsx"
    if msg.is_multipart():
        for part in msg.iter_parts():
            name = part.get_param("name", header="content-disposition")
            fname = part.get_filename()
            raw = part.get_payload(decode=True)
            if not isinstance(raw, bytes):
                continue
            if fname is not None or name == "file":
                file_bytes = raw
                filename = fname or filename
            elif isinstance(name, str):
                fields[name] = raw.decode("utf-8", errors="replace")
    return fields, file_bytes, filename


@v2_xlsx_router.post("/api/v1/spreadsheet/remediate-xlsx")
async def api_v1_remediate_xlsx(
    request: Request,
    format: Literal["json", "xlsx", "lexpack"] = "xlsx",
    rehydrate_pii: bool = False,
) -> Response:
    """Audits & compiles closed-loop remediated `.xlsx` or `.lexpack.zip` bundles."""
    tenant_id = get_request_tenant_id(request)
    ct = request.headers.get("content-type", "")
    if "multipart/form-data" not in ct.lower():
        raise HTTPException(
            status_code=422, detail="Upload `.xlsx` via multipart/form-data."
        )
    fields, file_bytes, filename = _parse_multipart_xlsx(await request.body(), ct)
    if file_bytes is None:
        raise HTTPException(status_code=422, detail="Missing multipart 'file' (.xlsx).")

    eff_fmt = (fields.get("format") or format).strip().lower()
    if eff_fmt not in {"json", "xlsx", "lexpack"}:
        raise HTTPException(status_code=422, detail=f"Unsupported format '{eff_fmt}'.")
    eff_rehydrate = bool(rehydrate_pii) or (
        fields.get("rehydrate_pii", "").strip().lower() in {"1", "true", "yes"}
    )
    doc_id = (fields.get("document_id") or filename or "XLSX-001").strip()
    eff_d = (
        date.fromisoformat(fields["as_of_date"].strip())
        if fields.get("as_of_date", "").strip()
        else date(2026, 9, 15)
    )
    raw_regs = fields.get("regimes", "").strip()
    regs = (
        normalize_regimes([r.strip() for r in raw_regs.split(",") if r.strip()])
        if raw_regs
        else list(ALL_SUPPORTED_REGIMES)
    )
    tcv_myr: Decimal | None = None
    if fields.get("total_contract_value_myr", "").strip():
        try:
            tcv_myr = Decimal(fields["total_contract_value_myr"].strip())
        except InvalidOperation as exc:
            raise HTTPException(
                status_code=422, detail="Invalid total_contract_value_myr."
            ) from exc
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
            rem_bytes, meta = compile_remediated_xlsx(
                file_bytes,
                document_id=doc_id,
                as_of_date=eff_d,
                regimes=regs,
                tenant_id=tenant_id,
                audit_session_id=sid,
                pii_store=default_pii_session_store,
                ledger=default_attestation_ledger,
                rehydrate_pii=eff_rehydrate,
                total_contract_value_myr=tcv_myr,
            )
            if eff_fmt == "lexpack":
                bundle = build_lexpack_bundle(
                    meta.manifest_id,
                    ledger=default_attestation_ledger,
                    store=_DEFAULT_TEMPORAL_STORE,
                    tenant_id=tenant_id,
                    extra_files={"remediated_schedule.xlsx": rem_bytes},
                )
                return Response(
                    content=bundle,
                    media_type="application/zip",
                    headers={
                        "Content-Disposition": f'attachment; filename="{doc_id}.lexpack.zip"',
                        "X-LexGraph-Manifest-ID": meta.manifest_id,
                    },
                )
            return Response(
                content=rem_bytes,
                media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                headers={
                    "Content-Disposition": f'attachment; filename="{doc_id}-remediated.xlsx"',
                    "X-LexGraph-Manifest-ID": meta.manifest_id,
                },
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

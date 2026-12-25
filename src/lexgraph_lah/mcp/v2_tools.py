"""MCP dispatchers for the 4 v2.0.0 tools with authenticated tenant anti-spoofing."""

from __future__ import annotations

import base64
import binascii
import uuid
from datetime import date, datetime
from typing import Any

from lexgraph_lah.exposure import (
    ExposureCalculationRequest,
    solve_quantitative_exposure,
)
from lexgraph_lah.mcp.round_diff_tools import resolve_mcp_tenant
from lexgraph_lah.mcp.v2_schemas import V2_MCP_TOOL_DEFINITIONS
from lexgraph_lah.runtime import (
    MYT_TZ,
    ObligationEvent,
    compile_obligations,
    default_obligation_store,
)
from lexgraph_lah.spreadsheet import compile_review_workbook, scan_xlsx_schedule

__all__ = ["V2_MCP_TOOL_DEFINITIONS", "dispatch_v2_mcp_tool"]


def dispatch_v2_mcp_tool(
    tool_name: str, arguments: dict[str, Any]
) -> dict[str, Any] | None:
    """Executes v2.0.0 exposure, xlsx, or obligation MCP tools with tenant isolation."""
    if tool_name == "calculate_quantitative_exposure":
        tenant = resolve_mcp_tenant(arguments)
        clean = {
            k: v for k, v in arguments.items() if k != "tenant_id" and v is not None
        }
        req = ExposureCalculationRequest.model_validate(clean)
        return solve_quantitative_exposure(req, tenant_id=tenant).model_dump(
            mode="json"
        )

    if tool_name == "audit_xlsx_schedule":
        tenant = resolve_mcp_tenant(arguments)
        raw_b64 = str(arguments.get("xlsx_base64") or "").strip()
        try:
            xlsx_bytes = base64.b64decode(raw_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("Invalid base64 in 'xlsx_base64'.") from exc
        eff_date = (
            date.fromisoformat(arguments["as_of_date"])
            if arguments.get("as_of_date")
            else None
        )
        doc_id = str(arguments.get("document_id") or "MCP-XLSX-001")
        regs = arguments.get("regimes")
        sid = arguments.get("audit_session_id")
        rep = scan_xlsx_schedule(
            xlsx_bytes,
            document_id=doc_id,
            as_of_date=eff_date,
            regimes=regs,
            tenant_id=tenant,
            audit_session_id=sid,
        )
        payload = rep.model_dump(mode="json")
        if arguments.get("remediate"):
            review, meta = compile_review_workbook(
                xlsx_bytes,
                document_id=doc_id,
                as_of_date=eff_date,
                regimes=regs,
                tenant_id=tenant,
                audit_session_id=rep.audit_session_id,
                rehydrate_pii=bool(arguments.get("rehydrate_pii", False)),
            )
            payload["reviewed_xlsx_base64"] = base64.b64encode(review).decode("ascii")
            payload["review_metadata"] = meta.model_dump(mode="json")
        return payload

    if tool_name == "compile_obligation_automaton":
        tenant = resolve_mcp_tenant(arguments)
        eff_date = (
            date.fromisoformat(arguments["as_of_date"])
            if arguments.get("as_of_date")
            else None
        )
        rec = compile_obligations(
            document_id=str(arguments["document_id"]),
            ledger_id=arguments.get("ledger_id"),
            territory=str(arguments.get("territory") or "W.P. Kuala Lumpur"),
            weekend_override=arguments.get("weekend_override") or "auto",
            as_of_date=eff_date,
            regimes=arguments.get("regimes"),
            raw_text=str(arguments.get("raw_text") or ""),
            tenant_id=tenant,
            include_all_12=bool(arguments.get("include_all_12", False)),
        )
        default_obligation_store.save_ledger(rec)
        return rec.model_dump(mode="json")

    if tool_name == "advance_obligation_event":
        tenant = resolve_mcp_tenant(arguments)
        lid = str(arguments["ledger_id"])
        occurred = datetime.fromisoformat(str(arguments["occurred_at"]))
        if occurred.tzinfo is None:
            occurred = occurred.replace(tzinfo=MYT_TZ)
        ev = ObligationEvent(
            event_id=str(arguments.get("event_id") or f"MCP-EV-{uuid.uuid4().hex[:8]}"),
            event_type=arguments["event_type"],
            occurred_at=occurred,
            target_obligation_ids=list(arguments.get("target_obligation_ids") or []),
            target_regimes=list(arguments.get("target_regimes") or []),
            evidence_sha256=arguments.get("evidence_sha256"),
            gazette_ref=arguments.get("gazette_ref"),
            extra_holidays=[
                date.fromisoformat(str(d))
                for d in (arguments.get("extra_holidays") or [])
            ],
        )
        try:
            updated, receipt = default_obligation_store.apply_and_persist_event(
                lid,
                ev,
                tenant_id=tenant,
                expected_version=arguments.get("expected_version"),
            )
        except KeyError as exc:
            raise ValueError(str(exc)) from exc
        return {
            "ledger": updated.model_dump(mode="json"),
            "receipt": receipt.model_dump(mode="json"),
        }

    return None

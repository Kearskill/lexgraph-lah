"""MCP dispatchers for `diff_deal_room_rounds` and `resolve_signoff_matrix`."""

from __future__ import annotations

from datetime import date
from typing import Any

from lexgraph_lah.deal_room.models import DealRoomVerifyRequest
from lexgraph_lah.deal_room.round_diff import DealRoomRoundDiffSolver
from lexgraph_lah.deal_room.round_diff_io import RoundSource
from lexgraph_lah.deal_room.round_diff_models import DealRoomRoundDiffRequest
from lexgraph_lah.deal_room.store import default_deal_room_store
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.hitl.precedent_playbook import default_precedent_playbook_store
from lexgraph_lah.mcp.round_diff_schemas import ROUND_DIFF_MCP_TOOL_DEFINITIONS
from lexgraph_lah.middleware.pii_scrubber import default_pii_session_store
from lexgraph_lah.schemas.domain import TerritorialScope
from lexgraph_lah.security.attestation_ledger import default_attestation_ledger
from lexgraph_lah.security.auth import get_current_tenant_context

__all__ = [
    "ROUND_DIFF_MCP_TOOL_DEFINITIONS",
    "dispatch_round_diff_mcp_tool",
    "resolve_mcp_tenant",
]


def resolve_mcp_tenant(arguments: dict[str, Any]) -> str:
    """Enforces authenticated ASGI tenant binding when invoked via HTTP MCP."""
    auth_ctx = get_current_tenant_context()
    req_tenant = arguments.get("tenant_id")
    if auth_ctx is not None and auth_ctx.auth_method != "disabled":
        if (
            req_tenant is not None
            and str(req_tenant).strip()
            and str(req_tenant).strip() != auth_ctx.tenant_id
        ):
            raise PermissionError(
                f"Tenant spoofing denied: authenticated as '{auth_ctx.tenant_id}', "
                f"requested '{req_tenant}'."
            )
        return auth_ctx.tenant_id
    return str(req_tenant or (auth_ctx.tenant_id if auth_ctx else "default-tenant"))


def _solver() -> DealRoomRoundDiffSolver:
    return DealRoomRoundDiffSolver(
        store=get_default_temporal_store(),
        ledger=default_attestation_ledger,
        pii_store=default_pii_session_store,
        playbook_store=default_precedent_playbook_store,
    )


def _pick_source(
    docs: Any, pid: str | None, label: str, tenant: str
) -> tuple[RoundSource, str, str | None]:
    if docs:
        return docs, pid or label, None
    if not pid:
        raise ValueError(f"Missing {label} documents or packet_id.")
    rec = default_deal_room_store.get_packet(pid, tenant_id=tenant)
    if rec is None:
        raise ValueError(f"Packet '{pid}' not found for tenant '{tenant}'.")
    return rec, rec.packet_id, rec.audit_session_id


def dispatch_round_diff_mcp_tool(
    tool_name: str, arguments: dict[str, Any]
) -> dict[str, Any] | None:
    if tool_name == "diff_deal_room_rounds":
        tenant = resolve_mcp_tenant(arguments)
        clean = {
            k: v for k, v in arguments.items() if k != "tenant_id" and v is not None
        }
        req = DealRoomRoundDiffRequest.model_validate(clean)
        b_src, b_lbl, b_sid = _pick_source(
            req.baseline_documents, req.baseline_packet_id, "baseline", tenant
        )
        i_src, i_lbl, _ = _pick_source(
            req.incoming_documents, req.incoming_packet_id, "incoming", tenant
        )
        return (
            _solver()
            .diff(
                b_src,
                i_src,
                as_of_date=req.as_of_date,
                territory=req.territorial_scope,
                regimes=req.regimes,
                tenant_id=tenant,
                audit_session_id=req.audit_session_id or b_sid,
                baseline_label=b_lbl,
                incoming_label=i_lbl,
            )
            .model_dump(mode="json")
        )

    if tool_name == "resolve_signoff_matrix":
        tenant = resolve_mcp_tenant(arguments)
        pid = arguments.get("packet_id")
        base_pid = arguments.get("baseline_packet_id")
        eff_date = (
            date.fromisoformat(arguments["as_of_date"])
            if arguments.get("as_of_date")
            else None
        )
        terr = TerritorialScope(
            arguments.get("territorial_scope") or TerritorialScope.ALL_MALAYSIA.value
        )
        regs = arguments.get("regimes")
        if arguments.get("documents"):
            vreq = DealRoomVerifyRequest.model_validate(
                {
                    k: v
                    for k, v in arguments.items()
                    if k not in {"tenant_id", "baseline_packet_id"} and v is not None
                }
            )
            inc_src: RoundSource = vreq
            base_src: RoundSource = vreq
            inc_lbl, base_lbl, sid = (
                vreq.packet_id,
                vreq.packet_id,
                vreq.audit_session_id,
            )
        elif pid:
            rec = default_deal_room_store.get_packet(str(pid), tenant_id=tenant)
            if rec is None:
                raise ValueError(
                    f"Deal-Room packet '{pid}' not found for tenant '{tenant}'."
                )
            inc_src, inc_lbl, sid = rec, rec.packet_id, rec.audit_session_id
            prev_lookup = base_pid or rec.previous_packet_id
            prec = (
                default_deal_room_store.get_packet(str(prev_lookup), tenant_id=tenant)
                if prev_lookup
                else None
            )
            if base_pid and prec is None:
                raise ValueError(
                    f"Baseline packet '{base_pid}' not found for tenant '{tenant}'."
                )
            base_src = prec or rec
            base_lbl = prec.packet_id if prec else rec.packet_id
            eff_date = eff_date or rec.as_of_date
            regs = regs or rec.regimes_evaluated
            terr = rec.territorial_scope
        else:
            raise ValueError("resolve_signoff_matrix requires packet_id or documents.")

        rep = _solver().diff(
            base_src,
            inc_src,
            as_of_date=eff_date,
            territory=terr,
            regimes=regs,
            tenant_id=tenant,
            audit_session_id=sid,
            baseline_label=base_lbl,
            incoming_label=inc_lbl,
        )
        return {
            "packet_id": inc_lbl,
            "baseline_packet_id": base_lbl,
            "convergence_score": rep.convergence_score,
            "signoff_matrix": rep.signoff_matrix.model_dump(mode="json"),
            "concession_margins": [
                m.model_dump(mode="json") for m in rep.concession_margins
            ],
            "evasion_witnesses": [
                w.model_dump(mode="json") for w in rep.evasion_witnesses
            ],
            "advisories": [a.model_dump(mode="json") for a in rep.advisories],
            "manifest_id": rep.manifest_id,
            "telemetry": rep.telemetry.model_dump(mode="json"),
        }

    return None

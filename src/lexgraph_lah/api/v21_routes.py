"""FastAPI v2.1.0 routes: Pareto synthesizer, MyInvois 3-way reconciler & Merkle proofs."""

from __future__ import annotations

import base64
from decimal import Decimal
from email import policy
from email.parser import BytesParser
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from lexgraph_lah.api import transport as _tr
from lexgraph_lah.attestation.merkle import (
    MerkleInclusionProof,
    SignedTreeHead,
    build_ledger_merkle_proof,
    canonical_ledger_leaf_bytes,
    sign_tree_head,
)
from lexgraph_lah.core.clock import today
from lexgraph_lah.myinvois import (
    MyInvoisReconciliationReport,
    MyInvoisReconciliationRequest,
    reconcile_myinvois_artifacts,
)
from lexgraph_lah.pareto import (
    ParetoFrontierReport,
    ParetoSynthesisRequest,
    synthesize_pareto_frontier,
)
from lexgraph_lah.security.attestation_ledger import default_attestation_ledger
from lexgraph_lah.security.auth import get_request_tenant_id

v21_router = APIRouter()


async def _parse_myinvois_multipart(
    request: Request, ctype: str, tenant_id: str
) -> MyInvoisReconciliationRequest:
    body = await request.body()
    raw_msg = (
        f"Content-Type: {ctype}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1") + body
    )
    msg = BytesParser(policy=policy.default).parsebytes(raw_msg)
    fields: dict[str, str] = {}
    invoices_raw: list[str] = []
    c_txt, c_b64, s_b64 = "", None, None
    for part in msg.iter_parts():
        name = str(part.get_param("name", header="content-disposition") or "")
        if not name:
            continue
        fname = (part.get_filename() or "").lower()
        payload = part.get_payload(decode=True)
        raw_b = payload if isinstance(payload, bytes) else b""
        if name == "invoice":
            invoices_raw.append(raw_b.decode("utf-8", errors="replace"))
        elif name == "contract":
            if fname.endswith(".docx") or raw_b[:2] == b"PK":
                c_b64 = base64.b64encode(raw_b).decode("ascii")
            else:
                c_txt = raw_b.decode("utf-8", errors="replace")
        elif name == "schedule":
            s_b64 = base64.b64encode(raw_b).decode("ascii")
        else:
            fields[name] = raw_b.decode("utf-8", errors="replace").strip()
    t_raw = fields.get("annual_turnover_myr", "")
    return MyInvoisReconciliationRequest(
        document_id=fields.get("document_id") or "MYINVOIS-UPLOAD",
        as_of_date=_tr.parse_date_opt(fields.get("as_of_date")) or today(),
        contract_raw_text=c_txt,
        contract_docx_base64=c_b64,
        schedule_xlsx_base64=s_b64,
        invoices_raw=invoices_raw,
        annual_turnover_myr=Decimal(t_raw) if t_raw else None,
        is_related_company=fields.get("is_related_company", "").lower()
        in {"1", "true", "yes"},
        sow_prohibits_consolidated=fields.get("sow_prohibits_consolidated", "").lower()
        in {"1", "true", "yes"},
        tenant_id=tenant_id,
    )


@v21_router.post(
    "/api/v1/negotiation/pareto-frontier", response_model=ParetoFrontierReport
)
async def api_v1_pareto_frontier(
    payload: ParetoSynthesisRequest, request: Request
) -> ParetoFrontierReport:
    """Zero-token Z3 Pareto multi-issue counter-offer & unsat-core synthesis."""
    tenant_id = get_request_tenant_id(request)
    return synthesize_pareto_frontier(
        payload.model_copy(update={"tenant_id": tenant_id})
    )


@v21_router.post(
    "/api/v1/myinvois/reconcile", response_model=MyInvoisReconciliationReport
)
async def api_v1_myinvois_reconcile(request: Request) -> MyInvoisReconciliationReport:
    """Reconciles Contract, XLSX schedule & MyInvois UBL 2.1 (JSON or multipart)."""
    tenant_id = get_request_tenant_id(request)
    ctype = request.headers.get("content-type") or ""
    if "multipart/form-data" in ctype.lower():
        req = await _parse_myinvois_multipart(request, ctype, tenant_id)
    else:
        body: dict[str, Any] = await request.json()
        body["tenant_id"] = tenant_id
        req = MyInvoisReconciliationRequest.model_validate(body)
    return reconcile_myinvois_artifacts(req)


@v21_router.get("/api/v1/attestation/tree-head", response_model=SignedTreeHead)
async def api_v1_attestation_tree_head() -> SignedTreeHead:
    """Returns Ed25519-signed RFC 6962 SignedTreeHead for the attestation ledger."""
    rows = default_attestation_ledger.list_rows_ordered()
    leaves = [
        canonical_ledger_leaf_bytes(
            seq=int(r["seq"]),
            manifest_id=str(r["manifest_id"]),
            manifest_sha256=str(r["manifest_sha256"]),
            chain_hash=str(r["chain_hash"]),
        )
        for r in rows
    ]
    ts = str(rows[-1]["recorded_at"]) if rows else None
    return sign_tree_head(leaves, default_attestation_ledger.signer, timestamp_utc=ts)


@v21_router.get(
    "/api/v1/attestation/{manifest_id}/merkle-proof",
    response_model=MerkleInclusionProof,
)
async def api_v1_attestation_merkle_proof(
    manifest_id: str, request: Request
) -> MerkleInclusionProof:
    """Tenant-isolated RFC 6962 inclusion proof exposing only opaque sibling hashes."""
    caller_tid = get_request_tenant_id(request)
    owner_tid = default_attestation_ledger.get_record_tenant_id(manifest_id)
    if owner_tid is None or owner_tid != caller_tid:
        raise HTTPException(
            status_code=404,
            detail=f"Attestation manifest '{manifest_id}' not found for tenant.",
        )
    try:
        return build_ledger_merkle_proof(default_attestation_ledger, manifest_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

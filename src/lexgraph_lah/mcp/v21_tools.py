"""MCP dispatchers for the 4 v2.1.0 tools with tenant anti-spoofing parity."""

from __future__ import annotations

from typing import Any

from lexgraph_lah.attestation.merkle import (
    build_ledger_merkle_proof,
    canonical_ledger_leaf_bytes,
    sign_tree_head,
)
from lexgraph_lah.attestation.merkle_verify import (
    verify_inclusion_proof,
    verify_signed_tree_head,
)
from lexgraph_lah.mcp.round_diff_tools import resolve_mcp_tenant
from lexgraph_lah.mcp.v21_schemas import V21_MCP_TOOL_DEFINITIONS
from lexgraph_lah.myinvois import (
    MyInvoisReconciliationRequest,
    reconcile_myinvois_artifacts,
)
from lexgraph_lah.pareto import ParetoSynthesisRequest, synthesize_pareto_frontier
from lexgraph_lah.security.attestation_ledger import default_attestation_ledger

__all__ = ["V21_MCP_TOOL_DEFINITIONS", "dispatch_v21_mcp_tool"]


def dispatch_v21_mcp_tool(
    tool_name: str, arguments: dict[str, Any]
) -> dict[str, Any] | None:
    """Executes v2.1.0 Pareto, MyInvois, or Merkle MCP tools with tenant isolation."""
    if tool_name == "synthesize_pareto_counteroffers":
        tenant = resolve_mcp_tenant(arguments)
        clean = {k: v for k, v in arguments.items() if v is not None}
        clean["tenant_id"] = tenant
        return synthesize_pareto_frontier(
            ParetoSynthesisRequest.model_validate(clean)
        ).model_dump(mode="json")

    if tool_name == "reconcile_myinvois_artifacts":
        tenant = resolve_mcp_tenant(arguments)
        clean = {k: v for k, v in arguments.items() if v is not None}
        clean["tenant_id"] = tenant
        return reconcile_myinvois_artifacts(
            MyInvoisReconciliationRequest.model_validate(clean)
        ).model_dump(mode="json")

    if tool_name == "get_attestation_tree_head":
        resolve_mcp_tenant(arguments)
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
        return sign_tree_head(
            leaves, default_attestation_ledger.signer, timestamp_utc=ts
        ).model_dump(mode="json")

    if tool_name == "verify_merkle_inclusion_proof":
        tenant = resolve_mcp_tenant(arguments)
        mid = str(arguments["manifest_id"])
        owner = default_attestation_ledger.get_record_tenant_id(mid)
        if owner is None or owner != tenant:
            raise ValueError(f"Manifest '{mid}' not found for tenant '{tenant}'.")
        proof = build_ledger_merkle_proof(default_attestation_ledger, mid)
        rows = default_attestation_ledger.list_rows_ordered()
        row = rows[proof.leaf_index]
        leaf_b = canonical_ledger_leaf_bytes(
            seq=int(row["seq"]),
            manifest_id=str(row["manifest_id"]),
            manifest_sha256=str(row["manifest_sha256"]),
            chain_hash=str(row["chain_hash"]),
        )
        sth_ok = verify_signed_tree_head(
            proof.signed_tree_head, default_attestation_ledger.signer.public_key_pem()
        )
        inc_ok = verify_inclusion_proof(
            leaf_b,
            proof.leaf_index,
            proof.tree_size,
            proof.audit_path,
            proof.signed_tree_head.root_hash_sha256,
        )
        return {
            "verified": sth_ok and inc_ok,
            "sth_valid": sth_ok,
            "inclusion_valid": inc_ok,
            "proof": proof.model_dump(mode="json"),
        }

    return None

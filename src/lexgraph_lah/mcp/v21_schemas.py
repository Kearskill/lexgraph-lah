"""JSON Schema definitions for the 4 v2.1.0 MCP tools (total 24 -> 28)."""

from __future__ import annotations

from typing import Any

V21_MCP_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "synthesize_pareto_counteroffers",
        "description": (
            "Zero-token Z3 Optimize multi-issue negotiation solver generating 3 "
            "Pareto-optimal compliant Malaysian counter-offer packages (Defensive, "
            "Balanced, Fast-Close) or minimal unsat_core conflict proofs ($0.00 USD)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "document_id": {"type": "string", "default": "MCP-PARETO-001"},
                "raw_text": {"type": "string", "default": ""},
                "as_of_date": {"type": "string", "format": "date"},
                "regimes": {"type": "array", "items": {"type": "string"}},
                "territorial_scope": {"type": "string", "default": "All Malaysia"},
                "total_contract_value_myr": {
                    "type": "string",
                    "description": (
                        "Contract value in RM. Without it RM1,000,000 is assumed, and "
                        "`assumptions` in the answer says so."
                    ),
                },
                "counterparty_proposal": {"type": "object"},
                "compile_docx": {"type": "boolean", "default": False},
                "tenant_id": {"type": "string", "default": "default-tenant"},
            },
        },
    },
    {
        "name": "reconcile_myinvois_artifacts",
        "description": (
            "Zero-token LHDN MyInvois SDK v1.1 UBL 2.1 (JSON/XML) validator & 3-way "
            "cross-artifact Decimal reconciler across Contract, XLSX schedule & invoices ($0.00 USD)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "document_id": {"type": "string", "default": "MCP-MYINVOIS-001"},
                "as_of_date": {"type": "string", "format": "date"},
                "contract_raw_text": {"type": "string", "default": ""},
                "contract_docx_base64": {"type": "string"},
                "schedule_xlsx_base64": {"type": "string"},
                "invoices_raw": {"type": "array", "items": {"type": "string"}},
                "contract_tcv_myr_override": {"type": "string"},
                "sow_prohibits_consolidated": {"type": "boolean", "default": False},
                "annual_turnover_myr": {"type": "string"},
                "is_related_company": {"type": "boolean", "default": False},
                "tenant_id": {"type": "string", "default": "default-tenant"},
            },
            "required": ["invoices_raw"],
        },
    },
    {
        "name": "verify_merkle_inclusion_proof",
        "description": (
            "Zero-token offline RFC 6962 Merkle inclusion proof & Ed25519 SignedTreeHead "
            "verifier exposing only opaque sibling hashes ($0.00 USD)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "manifest_id": {"type": "string"},
                "tenant_id": {"type": "string", "default": "default-tenant"},
            },
            "required": ["manifest_id"],
        },
    },
    {
        "name": "get_attestation_tree_head",
        "description": (
            "Returns the current Ed25519-signed RFC 6962 SignedTreeHead checkpoint "
            "for the append-only attestation ledger ($0.00 USD)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "string", "default": "default-tenant"},
            },
        },
    },
]

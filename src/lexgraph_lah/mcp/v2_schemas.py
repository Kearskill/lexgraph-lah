"""JSON Schema definitions for the 4 v2.0.0 MCP tools (total 20 -> 24)."""

from __future__ import annotations

from typing import Any

V2_MCP_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "calculate_quantitative_exposure",
        "description": (
            "Zero-token Decimal solver extracting bilingual liability caps, FX conversions, "
            "point-in-time statutory fine ceilings, Act 378 stamp duty and late penalties, Act 136 "
            "s.75 LAD risks, and minimal CapIllusionWitness proofs ($0.00 USD)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "document_id": {"type": "string", "default": "MCP-EXPOSURE-001"},
                "raw_text": {"type": "string"},
                "as_of_date": {"type": "string", "format": "date"},
                "regimes": {"type": "array", "items": {"type": "string"}},
                "total_contract_value_myr": {
                    "type": "string",
                    "default": "0.00",
                    "description": "Without it, a cap or damages in per cent have no amount.",
                },
                "instrument_type": {"type": "string", "default": "service_agreement"},
                "days_late": {"type": "integer"},
                "non_compliant_invoice_count": {"type": "integer", "default": 0},
                "tenant_id": {"type": "string", "default": "default-tenant"},
            },
            "required": ["raw_text"],
        },
    },
    {
        "name": "audit_xlsx_schedule",
        "description": (
            "Zero-token OpenXML .xlsx pre-AST firewall, Decimal formula DAG evaluator, and "
            "statutory schedule checks (consolidated e-invoices above RM 10,000, Rule of 78, PERKESO "
            "for gig workers, resale price floors, incident deadlines). With remediate=true it also "
            "returns a review copy: the figures unchanged, with findings and required actions beside them."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "document_id": {"type": "string", "default": "MCP-XLSX-001"},
                "xlsx_base64": {"type": "string"},
                "as_of_date": {"type": "string", "format": "date"},
                "regimes": {"type": "array", "items": {"type": "string"}},
                "audit_session_id": {"type": "string"},
                "remediate": {"type": "boolean", "default": False},
                "rehydrate_pii": {"type": "boolean", "default": False},
                "tenant_id": {"type": "string", "default": "default-tenant"},
            },
            "required": ["xlsx_base64"],
        },
    },
    {
        "name": "compile_obligation_automaton",
        "description": (
            "Compiles and persists a tenant-isolated 16-territory Malaysian post-signing "
            "ObligationAutomaton ledger with Act 388 s. 54 calendar rules ($0.00 USD)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "document_id": {"type": "string"},
                "ledger_id": {"type": "string"},
                "territory": {"type": "string", "default": "W.P. Kuala Lumpur"},
                "weekend_override": {"type": "string", "default": "auto"},
                "as_of_date": {"type": "string", "format": "date"},
                "regimes": {"type": "array", "items": {"type": "string"}},
                "raw_text": {
                    "type": "string",
                    "description": "Contract text; used to pick the laws when none are named.",
                },
                "include_all_12": {"type": "boolean", "default": False},
                "tenant_id": {"type": "string", "default": "default-tenant"},
            },
            "required": ["document_id"],
        },
    },
    {
        "name": "advance_obligation_event",
        "description": (
            "Advances a persisted ObligationAutomaton ledger via typed event with CAS version "
            "check, returning SHA-256 + Ed25519 TransitionReceipt ($0.00 USD)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ledger_id": {"type": "string"},
                "event_id": {"type": "string"},
                "event_type": {"type": "string"},
                "occurred_at": {"type": "string"},
                "expected_version": {"type": "integer"},
                "target_obligation_ids": {"type": "array", "items": {"type": "string"}},
                "target_regimes": {"type": "array", "items": {"type": "string"}},
                "evidence_sha256": {"type": "string"},
                "gazette_ref": {"type": "string"},
                "extra_holidays": {"type": "array", "items": {"type": "string"}},
                "tenant_id": {"type": "string", "default": "default-tenant"},
            },
            "required": ["ledger_id", "event_type", "occurred_at"],
        },
    },
]

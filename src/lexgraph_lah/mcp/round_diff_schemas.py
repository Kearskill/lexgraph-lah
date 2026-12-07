"""JSON Schema definitions for `diff_deal_room_rounds` and `resolve_signoff_matrix`."""

from __future__ import annotations

from typing import Any

ROUND_DIFF_MCP_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "diff_deal_room_rounds",
        "description": (
            "Zero-token multi-round deal-room convergence, cross-document evasion critic, "
            "concession headroom, and Sign-Off Gate solver ($0.00 USD / 0 LLM tokens)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "baseline_packet_id": {"type": "string"},
                "incoming_packet_id": {"type": "string"},
                "baseline_documents": {"type": "array", "items": {"type": "object"}},
                "incoming_documents": {"type": "array", "items": {"type": "object"}},
                "as_of_date": {"type": "string", "format": "date"},
                "territorial_scope": {"type": "string"},
                "regimes": {"type": "array", "items": {"type": "string"}},
                "audit_session_id": {"type": "string"},
                "tenant_id": {"type": "string", "default": "default-tenant"},
            },
        },
    },
    {
        "name": "resolve_signoff_matrix",
        "description": (
            "Deterministically resolves organizational closing sign-off authorities and "
            "concession headroom margins for a deal-room packet ($0.00 USD / 0 tokens)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "packet_id": {"type": "string"},
                "baseline_packet_id": {"type": "string"},
                "documents": {"type": "array", "items": {"type": "object"}},
                "as_of_date": {"type": "string", "format": "date"},
                "territorial_scope": {"type": "string"},
                "regimes": {"type": "array", "items": {"type": "string"}},
                "tenant_id": {"type": "string", "default": "default-tenant"},
            },
        },
    },
]

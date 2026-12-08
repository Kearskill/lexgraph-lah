"""Targeted historical-fix AST mutation specifications for `scripts/mutation_gate.py`."""

from __future__ import annotations

ARCHEOLOGY_SPECS: tuple[tuple[str, str], ...] = (
    ("ingestion.text_canonicalizer", "property/test_archeology_nlp_rules.py"),
    ("runtime.receipts", "property/test_archeology_state_machines.py"),
    ("mcp.round_diff_tools", "property/test_archeology_ooxml_security.py"),
    ("compliance.clause_cache", "property/test_archeology_temporal_retrieval.py"),
    ("deal_room.concession_margins", "property/test_archeology_round_diff.py"),
    ("deal_room.signoff_gate", "property/test_archeology_round_diff.py"),
)

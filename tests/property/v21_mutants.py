"""Targeted AST mutation-gate specifications for v2.1.0 subsystems."""

from __future__ import annotations

V21_SPECS: tuple[tuple[str, str], ...] = (
    ("pareto.constraints", "formal/test_formal_pareto_frontier.py"),
    ("pareto.proposal", "test_pareto_proposal.py"),
    ("myinvois.statutory_rules", "formal/test_formal_myinvois_reconciler.py"),
    ("myinvois.reconciler", "formal/test_formal_myinvois_reconciler.py"),
    ("attestation.merkle", "formal/test_formal_merkle_rfc6962.py"),
    ("attestation.merkle_verify", "formal/test_formal_merkle_rfc6962.py"),
)

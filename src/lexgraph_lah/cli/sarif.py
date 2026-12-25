"""OASIS SARIF 2.1.0 Serializer & Baseline Regression Gate (`--baseline-sarif`)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import date
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from lexgraph_lah import __version__
from lexgraph_lah.schemas.domain import RiskSeverity, TerritorialScope


class TextReplacement(BaseModel):
    """Other words for a stretch of a text file. Lines and columns count from 1."""

    start_line: int
    start_column: int
    end_line: int
    end_column: int  # the column after the last character
    text: str


class CLIAuditFinding(BaseModel):
    """Unified zero-token finding emitted across audit, deal-room, SARIF, and JUnit."""

    rule_id: str
    category: str
    severity: RiskSeverity
    artifact_uri: str
    clause_id: str = "SEC-1.0"
    start_line: int = 1
    deontic_modality: str = "OBLIGATION"
    is_voluntary_guideline: bool = False
    is_pre_commencement_advisory: bool = False
    statutory_node_ids: list[str] = Field(default_factory=list)
    message: str
    recommended_redline: str = ""
    replacements: list[TextReplacement] = Field(default_factory=list)
    persona_summary: str | None = None


def severity_to_sarif_level(
    finding: CLIAuditFinding,
) -> Literal["error", "warning", "note"]:
    if finding.is_voluntary_guideline:
        return "note"
    if finding.is_pre_commencement_advisory:
        return "warning"
    if finding.severity in {RiskSeverity.CRITICAL, RiskSeverity.HIGH}:
        return "error"
    return "warning" if finding.severity == RiskSeverity.MEDIUM else "note"


def compute_finding_fingerprints(finding: CLIAuditFinding) -> dict[str, str]:
    """Computes stable SARIF partialFingerprints independent of volatile line shifts."""
    primary = hashlib.sha256(
        f"{finding.artifact_uri}|{finding.rule_id}|{finding.clause_id}".encode()
    ).hexdigest()[:16]
    clause_fp = hashlib.sha256(
        "|".join(
            [
                finding.artifact_uri,
                finding.rule_id,
                finding.clause_id,
                *sorted(finding.statutory_node_ids),
            ]
        ).encode("utf-8")
    ).hexdigest()[:32]
    return {"primaryLocationLineHash": primary, "clauseRuleFingerprint/v1": clause_fp}


def load_baseline_fingerprints(baseline_path: Path) -> set[str]:
    """Extracts result partialFingerprints from an existing SARIF 2.1.0 baseline file."""
    if not baseline_path.exists():
        raise FileNotFoundError(f"Baseline SARIF file not found: {baseline_path}")
    payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    return {
        val.strip()
        for run in (payload.get("runs") or [])
        if isinstance(run, dict)
        for res in (run.get("results") or [])
        if isinstance(res, dict)
        if isinstance(p_fp := res.get("partialFingerprints") or {}, dict)
        for val in p_fp.values()
        if isinstance(val, str) and val.strip()
    }


def filter_baseline_findings(
    findings: Sequence[CLIAuditFinding], baseline_fingerprints: set[str]
) -> tuple[list[CLIAuditFinding], int]:
    """Suppresses pre-existing findings matched in `baseline_fingerprints`."""
    if not baseline_fingerprints:
        return list(findings), 0
    kept = [
        f
        for f in findings
        if not (set(compute_finding_fingerprints(f).values()) & baseline_fingerprints)
    ]
    return kept, len(findings) - len(kept)


def build_sarif_210_log(
    *,
    findings: Sequence[CLIAuditFinding],
    as_of_date: date,
    territorial_scope: TerritorialScope,
    regimes: list[str],
    suppressed_count: int = 0,
    semantic_version: str = __version__,
) -> dict[str, Any]:
    """Emits an OASIS SARIF 2.1.0 JSON structure suitable for GitHub Code Scanning."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        lvl, line_no = severity_to_sarif_level(f), max(1, f.start_line)
        rules_by_id.setdefault(
            f.rule_id,
            {
                "id": f.rule_id,
                "name": f.category,
                "shortDescription": {"text": f.category},
                "fullDescription": {"text": f.message},
                "helpUri": f"https://github.com/Kearskill/lexgraph-lah#{f.rule_id}",
                "defaultConfiguration": {"level": lvl},
                "properties": {
                    "tags": ["legal-compliance", "malaysia", *f.statutory_node_ids[:4]],
                    "statutory_node_ids": f.statutory_node_ids,
                },
            },
        )
        art_loc = {"uri": f.artifact_uri, "uriBaseId": "%SRCROOT%"}
        res: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": lvl,
            "message": {"text": f"[{f.clause_id}] {f.message}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": art_loc,
                        "region": {"startLine": line_no},
                    },
                    "logicalLocations": [
                        {
                            "name": f.clause_id,
                            "fullyQualifiedName": f"{f.artifact_uri}::{f.clause_id}",
                            "kind": "clause",
                        }
                    ],
                }
            ],
            "partialFingerprints": compute_finding_fingerprints(f),
            "properties": {
                "severity": f.severity.value,
                "clause_id": f.clause_id,
                "as_of_date": as_of_date.isoformat(),
                "territorial_scope": territorial_scope.value,
                "deontic_modality": f.deontic_modality,
                "statutory_node_ids": f.statutory_node_ids,
                "recommended_redline": f.recommended_redline,
            },
        }
        if f.replacements:
            res["fixes"] = [
                {
                    "description": {
                        "text": f"Suggested wording for {f.clause_id}: {f.recommended_redline[:240]}"
                    },
                    "artifactChanges": [
                        {
                            "artifactLocation": dict(art_loc),
                            "replacements": [
                                {
                                    "deletedRegion": {
                                        "startLine": r.start_line,
                                        "startColumn": r.start_column,
                                        "endLine": r.end_line,
                                        "endColumn": r.end_column,
                                    },
                                    "insertedContent": {"text": r.text},
                                }
                                for r in f.replacements
                            ],
                        }
                    ],
                }
            ]
        results.append(res)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "lexgraph-lah",
                        "informationUri": "https://github.com/Kearskill/lexgraph-lah",
                        "semanticVersion": semantic_version,
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "as_of_date": as_of_date.isoformat(),
                            "territorial_scope": territorial_scope.value,
                            "regimes": regimes,
                            "baseline_suppressed_count": suppressed_count,
                            "llm_tokens_used": 0,
                            "cost_usd": 0.0,
                        },
                    }
                ],
                "columnKind": "unicodeCodePoints",
                "results": results,
            }
        ],
    }

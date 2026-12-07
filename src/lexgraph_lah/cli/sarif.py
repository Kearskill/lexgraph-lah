"""
OASIS SARIF 2.1.0 Serializer & Baseline Regression Gate (`--baseline-sarif`).

Emits standards-compliant SARIF 2.1.0 documents with:
  - `tool.driver.rules` metadata (`shortDescription`, `fullDescription`, `helpUri`, `tags`)
  - `locations[].physicalLocation` and `locations[].logicalLocations` (contract clauses)
  - `fixes` (deterministic Malaysian safe-harbor redline replacement proposals)
  - Deterministic SHA-256 `partialFingerprints` (`primaryLocationLineHash` + `clauseRuleFingerprint/v1`)
  - Baseline SARIF suppression (`load_baseline_fingerprints` / `filter_baseline_findings`)
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import date
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from lexgraph_lah.schemas.domain import RiskSeverity, TerritorialScope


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
    if finding.severity == RiskSeverity.MEDIUM:
        return "warning"
    return "note"


def compute_finding_fingerprints(finding: CLIAuditFinding) -> dict[str, str]:
    """Computes stable SARIF partialFingerprints independent of volatile line shifts."""
    primary_line_hash = hashlib.sha256(
        f"{finding.artifact_uri}|{finding.rule_id}|{finding.clause_id}".encode()
    ).hexdigest()[:16]
    clause_rule_fp = hashlib.sha256(
        "|".join(
            [
                finding.artifact_uri,
                finding.rule_id,
                finding.clause_id,
                *sorted(finding.statutory_node_ids),
            ]
        ).encode("utf-8")
    ).hexdigest()[:32]
    return {
        "primaryLocationLineHash": primary_line_hash,
        "clauseRuleFingerprint/v1": clause_rule_fp,
    }


def load_baseline_fingerprints(baseline_path: Path) -> set[str]:
    """Extracts result partialFingerprints from an existing SARIF 2.1.0 baseline file."""
    if not baseline_path.exists():
        raise FileNotFoundError(f"Baseline SARIF file not found: {baseline_path}")
    payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    fps: set[str] = set()
    for run in payload.get("runs") or []:
        if not isinstance(run, dict):
            continue
        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            p_fp = res.get("partialFingerprints") or {}
            if isinstance(p_fp, dict):
                for val in p_fp.values():
                    if isinstance(val, str) and val.strip():
                        fps.add(val.strip())
    return fps


def filter_baseline_findings(
    findings: Sequence[CLIAuditFinding],
    baseline_fingerprints: set[str],
) -> tuple[list[CLIAuditFinding], int]:
    """Suppresses pre-existing findings matched in `baseline_fingerprints`."""
    if not baseline_fingerprints:
        return list(findings), 0
    kept: list[CLIAuditFinding] = []
    suppressed = 0
    for f in findings:
        fp_vals = set(compute_finding_fingerprints(f).values())
        if fp_vals & baseline_fingerprints:
            suppressed += 1
        else:
            kept.append(f)
    return kept, suppressed


def build_sarif_210_log(
    *,
    findings: Sequence[CLIAuditFinding],
    as_of_date: date,
    territorial_scope: TerritorialScope,
    regimes: list[str],
    suppressed_count: int = 0,
    semantic_version: str = "1.3.0",
) -> dict[str, Any]:
    """Emits an OASIS SARIF 2.1.0 JSON structure suitable for GitHub Code Scanning."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        level = severity_to_sarif_level(f)
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.category,
                "shortDescription": {"text": f.category},
                "fullDescription": {"text": f.message},
                "helpUri": f"https://github.com/Kearskill/lexgraph-lah#{f.rule_id}",
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["legal-compliance", "malaysia", *f.statutory_node_ids[:4]],
                    "statutory_node_ids": f.statutory_node_ids,
                },
            }

        fingerprints = compute_finding_fingerprints(f)
        result_obj: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": level,
            "message": {"text": f"[{f.clause_id}] {f.message}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.artifact_uri,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {"startLine": max(1, f.start_line)},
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
            "partialFingerprints": fingerprints,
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
        if f.recommended_redline:
            result_obj["fixes"] = [
                {
                    "description": {
                        "text": (
                            f"Apply Malaysian statutory safe-harbor redline for "
                            f"{f.clause_id}: {f.recommended_redline[:240]}"
                        )
                    },
                    "artifactChanges": [
                        {
                            "artifactLocation": {
                                "uri": f.artifact_uri,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "replacements": [
                                {
                                    "deletedRegion": {
                                        "startLine": max(1, f.start_line)
                                    },
                                    "insertedContent": {"text": f.recommended_redline},
                                }
                            ],
                        }
                    ],
                }
            ]
        results.append(result_obj)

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
                "results": results,
            }
        ],
    }

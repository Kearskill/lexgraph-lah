"""No engine may apply a 2024 PDPA amendment before it was in force.

P.U. (B) 522/2024 brought Act A1727 into force in phases: the amended section 9 and direct
processor liability (section 5(1A), up to RM 1,000,000) on 2025-04-01, then the DPO and
breach-notification duties (sections 12A and 12B) on 2025-06-01. The 72-hour limit comes from
Commissioner's Circular No. 2/2025, which took effect with section 12B.
"""

import asyncio
import json
import re
from collections.abc import Callable
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from lexgraph_lah.agents.graph import build_compliance_graph
from lexgraph_lah.api.routes import _build_audit_persona_blocks
from lexgraph_lah.cli.audit_cli import run_cli_audit
from lexgraph_lah.compliance.pdpa_scanner import scan_pdpa_compliance
from lexgraph_lah.deal_room.conflict_solver import verify_deal_room_coherence
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.negotiation.docx_redline_critic import (
    analyze_counterparty_docx_redlines,
)
from lexgraph_lah.pareto.constraints import derive_statutory_floors
from lexgraph_lah.schemas import domain as d

CONTRACT = (
    "Clause 5.1 Incident Reporting: Under the Personal Data Protection Act 2010 the Data "
    "Processor shall notify the Data User of any personal data breach within 96 hours. "
    "Clause 5.2 Liability: The Data Processor shall bear zero statutory liability for "
    "security failures affecting personal data. "
    "Clause 5.3 Governance: The Data User shall not appoint a DPO."
)
SECTION_9 = r"SEC-9-V2|SEC-9-P2-PROC|SEC-5\(1A\)|5\(1A\)|RM\s?1,000,000|1000000"
DPO_AND_BREACH = r"\b12A\b|\b12B\b|PDPD-D|JPDP-CIRC|\b72(\.0)?[\s-]?(h\b|hours?|jam)"


def _dump(items: Any) -> str:
    return json.dumps(items, ensure_ascii=False, default=str)


def _scan(as_of: date, _: Path) -> str:
    res = scan_pdpa_compliance(
        d.PDPAComplianceScanRequest(
            document_id="PDPA-DATES", raw_text=CONTRACT, as_of_date=as_of
        )
    )
    assert not res.is_abstained and res.irac_summary and res.rakyat_summary
    return _dump([g.model_dump() for g in res.gaps]) + _dump(
        [res.irac_summary.application, res.rakyat_summary.model_dump()]
    )


def _check(as_of: date, _: Path) -> str:
    out = asyncio.run(
        build_compliance_graph().ainvoke(
            {
                "document_id": "PDPA-DATES",
                "raw_text": CONTRACT,
                "reference_date": as_of.isoformat(),
                "regimes": ["ACT_709"],
                "extracted_clauses": [],
                "auditor_feedback": "",
                "is_grounded": False,
                "retry_count": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
            }
        )
    )
    clauses = out["extracted_clauses"]
    assert out["is_grounded"] and {c.clause_id for c in clauses} >= {
        "SEC-5.1",
        "SEC-5.2",
    }
    persona = _build_audit_persona_blocks(
        "PDPA-DATES", as_of, clauses, d.RiskSeverity.HIGH
    )
    return _dump([m.model_dump() for m in (*clauses, *persona)])


def _cli(as_of: date, tmp: Path) -> str:
    contract = tmp / "contract.txt"
    contract.write_text(CONTRACT, encoding="utf-8")
    _, report = run_cli_audit(
        paths=[str(contract)],
        as_of_date=as_of,
        territorial_scope=d.TerritorialScope.ALL_MALAYSIA,
        regimes=["ACT_709"],
        output_format="json",
    )
    return report


def _deal_room(as_of: date, _: Path) -> str:
    res = verify_deal_room_coherence(
        d.DealRoomVerifyRequest(
            packet_id="PDPA-DATES",
            as_of_date=as_of,
            regimes=["ACT_709"],
            documents=[
                d.DealRoomDocumentInput(
                    doc_id="MSA",
                    title="Master Services Agreement",
                    doc_role="MSA",
                    raw_text="Clause 1 The Vendor processes personal data for the Client.",
                ),
                d.DealRoomDocumentInput(
                    doc_id="SUB",
                    title="Sub-processor schedule",
                    doc_role="SUBPROCESSOR_FLOWDOWN",
                    raw_text=CONTRACT,
                ),
            ],
        )
    )
    return _dump([c.model_dump() for c in res.conflicts])


def _redlines(as_of: date, _: Path) -> str:
    res = analyze_counterparty_docx_redlines(
        baseline_text="Clause 5.1 The Data Processor shall notify any personal data breach within 24 hours.",
        proposed_text=CONTRACT,
        as_of_date=as_of,
        regimes=["ACT_709"],
    )
    return _dump(
        [
            (c.breached_bounds, c.violated_statute_ids, c.rationale)
            for c in res.clause_deltas
        ]
    )


def _envelope(as_of: date, _: Path) -> str:
    env = DeonticEnvelopeResolver().resolve(regimes=["ACT_709"], as_of_date=as_of)
    return _dump([b.model_dump() for b in env.bounds_in_force.values()])


def _pareto(as_of: date, _: Path) -> str:
    floors = derive_statutory_floors(
        regimes=["ACT_709"],
        as_of_date=as_of,
        territorial_scope=d.TerritorialScope.ALL_MALAYSIA,
        total_contract_value_myr=Decimal("100000.00"),
    )
    return _dump([floors.node_map, floors.summary["min_effective_supercap_myr"]])


def _research(as_of: date, _: Path) -> str:
    claims: list[dict[str, Any]] = []
    for query in (
        "Is a data processor directly liable under the Security Principle?",
        "When must a personal data breach be notified to the Commissioner?",
    ):
        res = get_default_temporal_store().execute_point_in_time_research(
            d.PointInTimeResearchRequest(
                query=query,
                as_of_date=as_of,
                language_mode="en",
                include_repealed_lineage=False,
            )
        )
        claims += [c.model_dump() for c in res.claims]
    return _dump(claims)


ENGINES: dict[str, Callable[[date, Path], str]] = {
    "scan": _scan,
    "check": _check,
    "cli": _cli,
    "deal_room": _deal_room,
    "redlines": _redlines,
    "envelope": _envelope,
    "pareto": _pareto,
    "research": _research,
}


@pytest.mark.parametrize("engine", ENGINES)
def test_amended_duties_apply_only_from_their_commencement_dates(
    engine: str, tmp_path: Path
):
    def claims(as_of: date, pattern: str) -> list[str]:
        return sorted(
            {m.group(0) for m in re.finditer(pattern, ENGINES[engine](as_of, tmp_path))}
        )

    amended = f"{SECTION_9}|{DPO_AND_BREACH}"
    assert claims(date(2024, 6, 15), amended) == []
    assert claims(date(2025, 3, 31), amended) == []
    assert claims(date(2025, 4, 1), DPO_AND_BREACH) == []
    assert claims(date(2025, 5, 31), DPO_AND_BREACH) == []
    # The same engine does apply each duty once it has started.
    if engine != "deal_room":  # reports notice periods only
        assert claims(date(2025, 4, 1), SECTION_9)
    assert claims(date(2025, 6, 1), DPO_AND_BREACH)


def test_removed_authorities_stay_out_of_the_corpus():
    """These cases and instruments could not be traced to any official source."""
    store = get_default_temporal_store()
    corpus = _dump([n.model_dump() for n in store.nodes.values()])
    for untraceable in (
        "342/2024",
        "512/2024",
        "SEC-9(1A)",
        "[2021] 7 MLJ 412",
        "CASE-HC-2021-004",
        "CASE-COA-2024-002",
        "CASE-FC-2025-001",
    ):
        assert untraceable not in corpus

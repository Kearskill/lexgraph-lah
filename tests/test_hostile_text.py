"""Texts made to keep a pattern busy must not hold up the server."""

from __future__ import annotations

import time
from datetime import date

import pytest

from lexgraph_lah.compliance.clause_edits import sentence_spans
from lexgraph_lah.compliance.clause_scan import scan_clauses
from lexgraph_lah.compliance.pdpa_scanner import scan_pdpa_compliance
from lexgraph_lah.ingestion.clause_facts import read_clause
from lexgraph_lah.schemas.domain import PDPAComplianceScanRequest, TerritorialScope

_LONG = 20_000


@pytest.mark.parametrize("unit", [" \n", " ", ".", "1.", '"', "a ", "1", "; and "])
def test_long_runs_of_the_same_characters_are_read_quickly(unit: str) -> None:
    text = f"The Processor shall notify a breach.{unit * (_LONG // len(unit))}x"
    started = time.process_time()
    sentence_spans(text)
    read_clause(text)
    list(
        scan_clauses(
            text,
            regimes=None,
            as_of=date(2026, 12, 25),
            scope=TerritorialScope.ALL_MALAYSIA,
        )
    )
    assert time.process_time() - started < 5


def test_a_long_privacy_notice_is_scanned_quickly() -> None:
    text = "Privacy Notice. We collect your name and email address. " + (
        "We use your data to deliver the goods that you order from us. " * 400
    )
    started = time.process_time()
    scan_pdpa_compliance(PDPAComplianceScanRequest(document_id="NOTICE", raw_text=text))
    assert time.process_time() - started < 10

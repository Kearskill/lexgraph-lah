"""The PDPA scanner answers for documents about personal data, and only for those."""

from datetime import date

import pytest

from lexgraph_lah.compliance.pdpa_scanner import scan_pdpa_compliance
from lexgraph_lah.schemas.domain import (
    PDPAComplianceScanRequest,
    PDPAComplianceScanResponse,
    RiskSeverity,
)

NOTICE = (
    "Klinik Sihat Privacy Notice\n"
    "We collect your name and medical history to treat you, and keep them for seven years "
    "after your last visit.\n"
)


def _scan(text: str, as_of: date = date(2026, 3, 15)) -> PDPAComplianceScanResponse:
    request = PDPAComplianceScanRequest(
        document_id="DOC", raw_text=text, as_of_date=as_of
    )
    return scan_pdpa_compliance(request, record_telemetry=False)


def test_a_document_without_personal_data_is_not_scored():
    report = _scan("The Tenant shall pay rent of RM 2,000 by the 7th of each month.")
    assert report.is_abstained
    assert "personal data" in str(report.abstention_reason)
    assert report.gaps == []


def test_omissions_are_reported_only_for_a_privacy_notice():
    missing = {g.rule_id for g in _scan(NOTICE).gaps}
    assert {"ACT709-SEC7-NOTICE", "ACT709-SEC12A-DPO"} <= missing

    clause = "The Processor shall encrypt personal data in transit and at rest."
    assert {g.rule_id for g in _scan(clause).gaps} <= {"ACT709-SEC9-SECURITY"}


def test_a_dpo_is_not_expected_before_the_duty_began():
    before = {g.rule_id for g in _scan(NOTICE, date(2025, 5, 31)).gaps}
    assert "ACT709-SEC12A-DPO" not in before


def test_a_notice_in_both_languages_that_names_its_officer_has_no_omissions():
    text = (
        f"{NOTICE}"
        "Contact our Data Protection Officer at the clinic if you have any questions about it.\n"
        "Kami mengumpul nama dan sejarah perubatan anda untuk merawat anda, dan menyimpannya "
        "selama tujuh tahun selepas lawatan terakhir anda.\n"
    )
    assert not {"ACT709-SEC7-NOTICE", "ACT709-SEC12A-DPO"} & {
        g.rule_id for g in _scan(text).gaps
    }


@pytest.mark.parametrize(
    "text, rule, cited",
    [
        (
            "We may sell your personal data to our partners.",
            "ACT709-SEC8-DISCLOSURE",
            {"SEC-6", "SEC-8"},
        ),
        (
            "Your personal data will be kept forever.",
            "ACT709-SEC10-RETENTION",
            {"SEC-10"},
        ),
    ],
)
def test_findings_cite_the_principle_that_applies(
    text: str, rule: str, cited: set[str]
):
    (gap,) = (g for g in _scan(text).gaps if g.rule_id == rule)
    assert gap.severity in {RiskSeverity.HIGH, RiskSeverity.CRITICAL}
    assert {s.section_id for s in gap.source_spans} == cited
    assert gap.exact_quote in text


def test_a_text_to_which_no_rule_applies_has_no_score() -> None:
    nothing_judged = _scan("The parties may exchange personal data by e-mail.")
    assert not nothing_judged.gaps
    assert nothing_judged.compliance_score_pct is None
    judged = _scan("The Processor shall protect personal data with encryption.")
    assert judged.compliance_score_pct == 100.0

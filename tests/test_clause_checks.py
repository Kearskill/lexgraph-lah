"""Every engine must judge a clause by what it says, and all of them must agree."""

import asyncio
from collections.abc import Callable
from datetime import date
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from lexgraph_lah.agents.graph import build_compliance_graph
from lexgraph_lah.cli.audit_cli import _scan_single_file
from lexgraph_lah.compliance.clause_checks import ClauseIssue, clause_issues
from lexgraph_lah.compliance.pdpa_scanner import scan_pdpa_compliance
from lexgraph_lah.compliance.sla_cascade import verify_sla_cascade
from lexgraph_lah.core.rules import has_any
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.clause_facts import clause_metrics, read_incident_notice
from lexgraph_lah.ingestion.contract_ast import _extract_clause_metrics
from lexgraph_lah.lsp.diagnostics import analyze_document
from lexgraph_lah.negotiation.docx_redline_critic import (
    analyze_counterparty_docx_redlines,
)
from lexgraph_lah.schemas.domain import (
    PDPAComplianceScanRequest,
    RiskSeverity,
    TerritorialScope,
)
from tests.clause_examples import HARMFUL, ORDINARY

AS_OF = date(2026, 3, 15)
STORE = get_default_temporal_store()
GRAPH = build_compliance_graph()

# How the engines name each problem.
NAMES = {
    "incident_notice_max_hours": (
        "Data Breach Notification",
        "LEX-PDPA-72H",
        "ACT709-SEC12B-BREACH",
        "incident_notice_max_hours",
    ),
    "incident_notice_refused": (
        "Data Breach Notification",
        "LEX-PDPA-72H",
        "ACT709-SEC12B-BREACH",
        "incident_notice_max_hours (no notice given)",
    ),
    "processor_direct_liability": (
        "Liability Exclusion",
        "LEX-PDPA-LIABILITY",
        "ACT709-SEC9-SECURITY",
        "processor_direct_liability",
    ),
    "personal_data_unencrypted": (
        "Unencrypted Personal Data",
        "LEX-PDPA-ENCRYPTION",
        "ACT709-SEC9-SECURITY",
        "personal_data_unencrypted",
    ),
    "personal_data_disclosed_without_consent": (
        "Disclosure Without Consent",
        "LEX-PDPA-CONSENT",
        "ACT709-SEC8-DISCLOSURE",
        "personal_data_disclosed_without_consent",
    ),
    "personal_data_kept_indefinitely": (
        "Indefinite Retention",
        "LEX-PDPA-RETENTION",
        "ACT709-SEC10-RETENTION",
        "personal_data_kept_indefinitely",
    ),
    "dpo_refused": (
        "Data Protection Officer",
        "LEX-PDPA-DPO",
        "ACT709-SEC12A-DPO",
        "mandatory_dpo_appointment",
    ),
    "personal_data_sent_abroad_unprotected": (
        "Cross-Border Data Transfer",
        "LEX-PDPA-TRANSFER",
        "ACT709-SEC129-TRANSFER",
        "personal_data_sent_abroad_unprotected",
    ),
}


def _compliance_check(text: str) -> list[str]:
    out = asyncio.run(
        GRAPH.ainvoke(
            {
                "document_id": "CLAUSE",
                "raw_text": text,
                "reference_date": AS_OF.isoformat(),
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
    return [
        c.category for c in out["extracted_clauses"] if c.severity != RiskSeverity.LOW
    ]


def _audit_command(text: str, tmp_path: Path) -> list[str]:
    contract = tmp_path / "clause.txt"
    contract.write_text(text, encoding="utf-8")
    findings, *_ = _scan_single_file(
        contract,
        artifact_uri="clause.txt",
        as_of_date=AS_OF,
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regimes=["ACT_709"],
        store=STORE,
    )
    return [f.category for f in findings]


def _editor(text: str) -> list[str]:
    diagnostics, *_ = analyze_document(
        "file:///clause.txt", text, as_of_date=AS_OF, regimes=["ACT_709"]
    )
    return [str(d["code"]) for d in diagnostics]


def _pdpa_scanner(text: str) -> list[str]:
    report = scan_pdpa_compliance(
        PDPAComplianceScanRequest(
            document_id="CLAUSE", raw_text=text, as_of_date=AS_OF
        ),
        store=STORE,
        record_telemetry=False,
    )
    return [g.rule_id for g in report.gaps if g.status != "COMPLIANT"]


def _negotiation_critic(text: str) -> list[str]:
    diff = analyze_counterparty_docx_redlines(
        baseline_text="", proposed_text=text, as_of_date=AS_OF, regimes=["ACT_709"]
    )
    return [
        bound
        for d in diff.clause_deltas
        if d.classification == "DEONTIC_REGRESSION"
        for bound in d.breached_bounds
    ]


# Each engine, and which of the NAMES it uses.
ENGINES: dict[str, tuple[Callable[[str], list[str]], int]] = {
    "compliance check": (_compliance_check, 0),
    "editor": (_editor, 1),
    "PDPA scanner": (_pdpa_scanner, 2),
    "negotiation critic": (_negotiation_critic, 3),
}


def _assert_judges_well(engine: Callable[[str], list[str]], names: int) -> None:
    wrong = [f"FALSE ALARM {found}: {t}" for t in ORDINARY if (found := engine(t))]
    for problem, clauses in HARMFUL.items():
        name = NAMES[problem][names]
        for text in clauses:
            found = engine(text)
            if not any(name in f for f in found):
                wrong.append(f"MISSED {name}, said {found}: {text}")
    assert not wrong, "\n".join(wrong)


@pytest.mark.parametrize("engine", ENGINES)
def test_engines_report_harmful_clauses_and_only_those(engine: str):
    _assert_judges_well(*ENGINES[engine])


def test_audit_command_reports_harmful_clauses_and_only_those(tmp_path: Path):
    _assert_judges_well(lambda text: _audit_command(text, tmp_path), 0)


def _issues(text: str, as_of: date, *regimes: str) -> list[ClauseIssue]:
    envelope = DeonticEnvelopeResolver(STORE).resolve(
        regimes=list(regimes or ("ACT_709",)),
        as_of_date=as_of,
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
    )
    return clause_issues(clause_metrics(text), envelope, as_of, STORE)


@pytest.mark.parametrize("regimes", [("ACT_709",), ("ACT_709", "ACT_854", "BNM_RMIT")])
@pytest.mark.parametrize("as_of", [date(2024, 6, 15), AS_OF])
def test_recommended_wording_is_itself_clean(as_of: date, regimes: tuple[str, ...]):
    problems = [
        issue
        for clauses in HARMFUL.values()
        for text in clauses
        for issue in _issues(text, as_of, *regimes)
    ]
    assert problems
    for issue in problems:
        for wording in issue.redlines:
            assert not _issues(wording, as_of, *regimes), wording


def test_redline_is_in_the_language_of_the_clause():
    (issue,) = _issues(HARMFUL["incident_notice_max_hours"][-1], AS_OF)
    assert issue.redline_for("Pemproses Data hendaklah memaklumkan ...").startswith(
        "Notis tentang insiden"
    )
    assert issue.redline_for("The Processor shall notify ...").startswith(
        "Notification of a personal data"
    )


ENGLISH = (
    "- one two three four five six seven eight nine ten eleven twelve thirteen fourteen "
    "fifteen sixteen seventeen eighteen nineteen"
)
ENGLISH_TENS = "- - twenty thirty forty fifty sixty seventy eighty ninety"
MALAY = "- satu dua tiga empat lima enam tujuh lapan sembilan sepuluh sebelas"


def _in_english(n: int) -> str:
    if n < 20:
        return ENGLISH.split()[n]
    if n < 100:
        tens = ENGLISH_TENS.split()[n // 10]
        return f"{tens}-{_in_english(n % 10)}" if n % 10 else tens
    rest = f" and {_in_english(n % 100)}" if n % 100 else ""
    return f"{_in_english(n // 100)} hundred{rest}"


def _in_malay(n: int) -> str:
    if n < 12:
        return MALAY.split()[n]
    if n < 20:
        return f"{_in_malay(n - 10)} belas"
    if n < 100:
        head, rest = f"{_in_malay(n // 10)} puluh", n % 10
    else:
        head = "seratus" if n < 200 else f"{_in_malay(n // 100)} ratus"
        rest = n % 100
    return f"{head} {_in_malay(rest)}" if rest else head


@settings(max_examples=150, deadline=None)
@given(n=st.integers(1, 999), days=st.booleans())
def test_periods_are_read_the_same_in_words_and_figures(n: int, days: bool):
    expected = {"incident_notice_max_hours": n * (24.0 if days else 1.0)}
    en, bm = _in_english(n), _in_malay(n)
    for period in (f"{n}", en, f"{en} ({n})"):
        text = f"The Processor shall notify the Controller of a data breach within {period} {'days' if days else 'hours'}."
        assert clause_metrics(text) == expected, text
    for period in (f"{n}", bm, f"{bm} ({n})"):
        text = f"Pemproses hendaklah memaklumkan Pengawal tentang kebocoran data dalam tempoh {period} {'hari' if days else 'jam'}."
        assert clause_metrics(text) == expected, text


def test_a_bare_notice_counts_only_in_a_clause_handed_in_as_an_incident_clause():
    bare = "Sub-processor notifies within 96 hours."
    assert not clause_metrics(bare)
    assert read_incident_notice(bare)["incident_notice_max_hours"].value == 96.0
    assert not read_incident_notice("Either party may terminate on 30 days' notice.")
    assert not read_incident_notice(
        "The Borrower shall notify the Lender within 5 days of any event of default."
    )


@pytest.mark.parametrize(
    "contract, breached, says",
    [
        ("The Vendor shall notify the Client of any data breach within 96 hours.", True, 96.0),
        ("The Vendor shall notify the Client of any data breach within 4 hours.", False, 4.0),
        ("The Vendor need not notify the Client of any data breach.", True, None),
    ],
)  # fmt: skip
def test_sla_cascade_reads_the_vendor_deadline(
    contract: str, breached: bool, says: float | None
):
    result = verify_sla_cascade(
        contract_text=contract,
        as_of_date=AS_OF,
        regimes=["ACT_709"],
        record_telemetry=False,
    )
    assert result.cascade_breach_detected is breached
    assert result.extracted_vendor_notice_hours == says


@pytest.mark.parametrize(
    "keyword, inside, stands",
    [
        ("rmit", "The Tenant is permitted to sublet.", "under BNM RMiT para. 10"),
        ("comi", "on becoming aware of it", "the debtor's COMI is Malaysia"),
        ("sla", "translation of legislation", "the SLAs in Schedule 2"),
        ("act 53", "Act 530", "Act 53 s. 82C"),
        ("1 hour", "within 21 hours", "within 1 hour"),
    ],
)
def test_keywords_match_whole_words_only(keyword: str, inside: str, stands: str):
    assert not has_any(inside.lower(), (keyword,))
    assert has_any(stands.lower(), (keyword,))


def test_longer_keywords_still_match_word_forms():
    assert has_any("stamp duty exemptions", ("exempt",))
    assert has_any("e-invois akan ditolak", ("tolak", "ditolak"))


def test_an_ordinary_delay_clause_is_not_an_insolvency_clause():
    metrics = _extract_clause_metrics(
        "On becoming aware of a delay, the Contractor shall pay the Employer RM 5,000 per day."
    )
    assert not [m for m in metrics if m.startswith("insolvency")]

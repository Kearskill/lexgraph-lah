"""Contracts are split at the numbers their clauses really have, and only there."""

from __future__ import annotations

from datetime import date

import pytest

from lexgraph_lah.compliance.clause_scan import scan_clauses
from lexgraph_lah.ingestion.clause_split import clause_name, split_clauses
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.lsp import analyze_document
from lexgraph_lah.lsp.codelens import build_code_lenses
from lexgraph_lah.schemas.domain import TerritorialScope

_PAY = "The Customer shall pay the fees within 30 days after it receives a correct invoice."
_KEEP = (
    "The Supplier shall keep proper records of the services for the whole of the term."
)
_LAW = "This agreement is governed by the laws of Malaysia and the courts there may decide disputes."
_TERM = "This agreement starts on 1 March 2026 and runs for twenty-four months from that day."


def _ids(text: str) -> list[str]:
    return [c.clause_id for c in split_clauses(text)]


def _texts(text: str) -> dict[str, str]:
    return {c.clause_id: text[c.start : c.end] for c in split_clauses(text)}


@pytest.mark.parametrize(
    ("contract", "ids"),
    [
        (
            f"1. Fees\n1.1 {_PAY}\n1.2 {_KEEP}\n2. Term\n2.1 {_TERM}\n2.2 {_LAW}",
            ["SEC-1.1", "SEC-1.2", "SEC-2.1", "SEC-2.2"],
        ),
        (
            f"1. Fees. {_PAY}\n\n2. Records. {_KEEP}\n\n3. Term. {_TERM}\n\n4. Law. {_LAW}",
            ["SEC-1", "SEC-2", "SEC-3", "SEC-4"],
        ),
        (
            f"1 FEES\n{_PAY}\n2 RECORDS\n{_KEEP}\n3 TERM\n{_TERM}\n4 LAW\n{_LAW}",
            ["SEC-1", "SEC-2", "SEC-3", "SEC-4"],
        ),
        (
            f"1) {_PAY}\n2) {_KEEP}\n3) {_TERM}\n4) {_LAW}\n5) {_PAY}",
            ["SEC-1", "SEC-2", "SEC-3", "SEC-4", "SEC-5"],
        ),
        (
            (
                f"Section 1. Fees. {_PAY}\nSection 2. Records. {_KEEP}\n"
                f"Section 3. Term. {_TERM}\nSection 4. Law. {_LAW}"
            ),
            ["SEC-1", "SEC-2", "SEC-3", "SEC-4"],
        ),
        (
            f"ARTICLE I\nFEES\n1.01 {_PAY}\n1.02 {_KEEP}\nARTICLE II\nTERM\n2.01 {_TERM}\n2.02 {_LAW}",
            ["SEC-1.01", "SEC-1.02", "SEC-2.01", "SEC-2.02"],
        ),
        (
            f"1.0 FEES\n1.1 {_PAY}\n1.2 {_KEEP}\n2.0 TERM\n2.1 {_TERM}\n2.2 {_LAW}",
            ["SEC-1.1", "SEC-1.2", "SEC-2.1", "SEC-2.2"],
        ),
        (
            (
                "Fasal 1 Bayaran\nPelanggan hendaklah membayar yuran dalam tempoh 30 hari selepas menerima invois.\n"
                "Fasal 2 Rekod\nPembekal hendaklah menyimpan rekod perkhidmatan sepanjang tempoh perjanjian ini.\n"
                "Fasal 3 Tempoh\nPerjanjian ini berkuat kuasa selama dua puluh empat bulan dari tarikh permulaan.\n"
                "Fasal 4 Undang-undang\nPerjanjian ini ditadbir oleh undang-undang Malaysia dan mahkamah di Malaysia."
            ),
            ["SEC-1", "SEC-2", "SEC-3", "SEC-4"],
        ),
        (  # an extract that starts at clause 5
            f"5.1 {_PAY}\n5.2 {_KEEP}\n5.3 {_TERM}\n5.4 {_LAW}\n6.1 {_PAY}",
            ["SEC-5.1", "SEC-5.2", "SEC-5.3", "SEC-5.4", "SEC-6.1"],
        ),
        (  # a whole page in one line, as text from a PDF often is
            f"1. Fees. 1.1 {_PAY} 1.2 {_KEEP} 2. Term. 2.1 {_TERM} 2.2 {_LAW} The rest of clause 2.2 is here.",
            ["SEC-1.1", "SEC-1.2", "SEC-2.1", "SEC-2.2"],
        ),
    ],
)
def test_each_way_of_numbering_clauses(contract: str, ids: list[str]) -> None:
    assert _ids(contract) == ids
    texts = _texts(contract)
    assert "".join("".join(texts.values()).split()) == "".join(contract.split())


def test_headings_written_with_the_word_and_a_colon_keep_their_ids() -> None:
    text = (
        f"Service agreement between two companies.\nClause 1: Fees\n1. {_PAY}\n2. {_KEEP}\n"
        f"Clause 2: Term\n{_TERM}\nClause 2: Law\n{_LAW}\nSchedule 1: Rates\nRM100 an hour."
    )
    assert _ids(text) == ["SEC-0.0", "SEC-1", "SEC-2", "SEC-2-2", "SEC-4.0"]


@pytest.mark.parametrize(
    "text",
    [
        f"1. {_PAY}\n2. {_KEEP}",  # too short to be more than one clause
        "The Supplier shall do the following for the whole of the term of this agreement:\n"
        "1. Keep the servers running;\n2. Answer every call within one hour; and\n3. Send a report each month.\n"
        + _PAY
        * 5,
        "Alpha Sdn Bhd\n12 Jalan Ampang\n50450 Kuala Lumpur\n\n13 March 2026\n\n"
        + _PAY * 6,
        f"The fee is\n1.5 million ringgit and it goes up by\n1.6 % each year. {_KEEP * 5}",
        f"The parties keep to what they agreed in Clause\n5.1 and Clause\n5.2 of the first contract. {_LAW * 5}",
        "3 March 2026\n4 April 2026\n5 May 2026\n" + _TERM * 6,
    ],
)
def test_lists_dates_addresses_amounts_and_references_are_not_clauses(
    text: str,
) -> None:
    assert _ids(text) == ["SEC-1.0"]


def test_a_table_of_contents_is_not_split() -> None:
    names = ["Fees", "Records", "Term", "Law", "Notices", "Signature"]
    contents = "\n".join(f"{i}. {name} {i + 2}" for i, name in enumerate(names, 1))
    body = "\n".join(f"{i}. {name}\n{_PAY} {_KEEP}" for i, name in enumerate(names, 1))
    clauses = _texts(f"CONTENTS\n{contents}\n\n{body}")
    assert list(clauses) == ["SEC-0.0", *(f"SEC-{i}" for i in range(1, 7))]
    assert clauses["SEC-0.0"].endswith("6. Signature 8")
    assert clauses["SEC-3"].startswith("3. Term\nThe Customer")


def test_a_list_in_a_clause_stays_in_it() -> None:
    text = (
        f"1. Fees\n{_PAY}\n2. Services\nThe Supplier shall:\n1. Host the website.\n2. Answer calls.\n"
        f"3. Send reports.\n3. Records\n{_KEEP}\n4. Term\n{_TERM}\n5. Law\n{_LAW}"
    )
    clauses = _texts(text)
    assert list(clauses) == ["SEC-1", "SEC-2", "SEC-3", "SEC-4", "SEC-5"]
    assert clauses["SEC-2"].endswith("3. Send reports.")


def test_the_parts_of_one_sentence_stay_together() -> None:
    text = (
        f"4. Fees\n4.1 {_PAY}\n4.2 {_KEEP}\n5. The Supplier shall not:\n5.1 Sell the data.\n"
        f"5.2 Send it abroad.\n6. Term\n6.1 {_TERM}\n6.2 {_LAW}"
    )
    clauses = _texts(text)
    assert list(clauses) == ["SEC-4.1", "SEC-4.2", "SEC-5", "SEC-6.1", "SEC-6.2"]
    assert clauses["SEC-5"].endswith("5.2 Send it abroad.")


def test_numbering_starts_again_in_a_schedule() -> None:
    text = (
        f"1. Fees\n{_PAY}\n2. Records\n{_KEEP}\n3. Term\n{_TERM}\n\nSCHEDULE 1\nThe services\n"
        f"1. Hosting\n{_KEEP}\n2. Support\n{_PAY}\n\nSCHEDULE 2 - FEES\nRM100 an hour."
    )
    assert _ids(text) == [
        "SEC-1",
        "SEC-2",
        "SEC-3",
        "SCHEDULE-1",
        "SEC-1-2",
        "SEC-2-2",
        "SCHEDULE-2",
    ]


def test_a_long_text_without_numbers_is_split_at_its_headings_and_paragraphs() -> None:
    parts = [
        f"{name}\n\n{_PAY * 12}"
        for name in ("FEES", "RECORDS", "TERM", "NOTICES", "LAW", "TAX")
    ]
    clauses = split_clauses(
        text := "\n\n".join(parts) + "\n\n" + "\n\n".join([_KEEP * 3] * 30)
    )
    assert clauses[0].clause_id == "SEC-1.0"
    assert clauses[1].clause_id == "SEC-1.0-p2"
    assert text[clauses[1].start :].startswith("RECORDS")
    assert max(c.end - c.start for c in clauses) < 4000


def test_a_sub_clause_knows_its_heading() -> None:
    text = (
        f"1. FEES\n1.1 {_PAY}\n1.2 {_KEEP}\n2. DATA PROTECTION\n2.1 Data breach\n"
        f"2.1.1 The Processor shall tell the Controller within 14 days.\n2.1.2 {_KEEP}\n3. {_LAW}\n"
        f"3.1 {_TERM}\n3.2 {_PAY}"
    )
    context = {c.clause_id: c.context for c in split_clauses(text)}
    assert context["SEC-1.2"] == "FEES"
    assert context["SEC-2.1.2"] == "DATA PROTECTION - Data breach"
    assert context["SEC-3"] == ""
    assert context["SEC-3.1"] == ""  # clause 3 is a sentence, not a heading


def test_a_title_counts_when_a_sentence_follows_it() -> None:
    text = (
        f"1. FEES\n{_PAY}\n1.1 {_KEEP}\n1.2 {_PAY}\n2. Data breach. {_KEEP}\n2.1 {_TERM}\n"
        f"2.2 {_LAW}"
    )
    context = {c.clause_id: c.context for c in split_clauses(text)}
    assert context["SEC-1.1"] == "FEES"
    assert context["SEC-2.2"] == "Data breach"


def test_a_long_clause_is_cut_between_sentences_and_keeps_its_heading() -> None:
    items = "\n".join(f"({c}) {_KEEP.lower()[:-1]};" for c in "abcdefghijklmnopqrst")
    text = (
        f"1. FEES\n{_PAY}\n2. SERVICES\n"
        + f"{_KEEP * 12}\n" * 2
        + f"The Supplier shall:\n{items}\n"
        + f"{_KEEP * 12}\n" * 4
        + f"3. LAW\n{_LAW}"
    )
    clauses = [c for c in split_clauses(text) if c.clause_id.startswith("SEC-2")]
    assert [c.clause_id for c in clauses][:2] == ["SEC-2", "SEC-2-p2"]
    assert clauses[0].context == ""
    assert {c.context for c in clauses[1:]} == {"SERVICES"}
    assert not any(text[c.start] == "(" for c in clauses)


def test_a_finding_quotes_only_its_sub_clause_and_uses_the_heading() -> None:
    text = (
        f"1. FEES\n1.1 {_PAY}\n1.2 {_KEEP}\n2. DATA BREACH\n2.1 {_KEEP}\n"
        f"2.2 The Processor shall notify the Controller within 14 days.\n3. LAW\n3.1 {_LAW}\n3.2 {_TERM}"
    )
    ast, _ = build_contract_ast("contract", raw_text=text)
    late = {
        c.clause_id: c.extracted_metrics.get("incident_notice_max_hours")
        for c in ast.clauses
    }
    assert late["SEC-2.2"] == 336.0
    assert not any(hours for clause_id, hours in late.items() if clause_id != "SEC-2.2")
    found = [
        f
        for f in scan_clauses(
            text,
            regimes=["PDPA"],
            as_of=date(2026, 12, 25),
            scope=TerritorialScope.PENINSULAR_MALAYSIA,
        )
        if f.code == "PDPA-72H"
    ]
    assert [text[f.start : f.end] for f in found] == ["14 days"]
    assert text[slice(*found[0].clause)].startswith("2.2 The Processor")
    assert [text[a:b] for a, b, _ in found[0].edits] == ["14 days"]


@pytest.mark.parametrize(
    ("clause_id", "text", "name"),
    [
        ("SEC-5.1", "5.1 Fees", "Clause 5.1"),
        ("SEC-4", "Article IV Fees", "Article IV"),
        ("SEC-4-2", "4. Fees", "Clause 4"),
        ("SCHEDULE-2", "Schedule 2\nFees", "Schedule 2"),
        ("SEC-2.0", "Schedule 2: Fees", "Schedule 2"),
        ("SEC-5.1", "Section 5 Fees\n5.1 The Customer pays.", "Clause 5.1"),
        ("SEC-4.01", "ARTICLE IV\nFees\n4.01 The Customer pays.", "Clause 4.01"),
    ],
)
def test_the_name_of_a_clause(clause_id: str, text: str, name: str) -> None:
    assert clause_name(clause_id, text) == name


@pytest.mark.parametrize(
    ("words", "is_trap"),
    [
        (
            "neither party is liable for any indirect, special or consequential loss.",
            False,
        ),
        ("the Customer is not required to pay a disputed invoice.", False),
        ("the Processor is not liable for any personal data breach.", True),
        ("the Processor has no obligations whatsoever under this agreement.", True),
    ],
)
def test_a_general_override_counts_only_for_what_it_is_about(
    words: str, is_trap: bool
) -> None:
    text = (
        "1. DATA BREACH\n1.1 The Processor shall notify the Controller of a personal data breach "
        f"within 24 hours.\n1.2 {_KEEP}\n2. AUDIT OF THE ACCOUNTS\n2.1 {_PAY}\n2.2 {_KEEP}\n"
        f"3. GENERAL\n3.1 Notwithstanding anything to the contrary in this agreement, {words}\n3.2 {_LAW}"
    )
    ast, _ = build_contract_ast("contract", raw_text=text)
    traps = [
        (t.overriding_clause_id, t.target_clause_id) for t in ast.shadow_override_traps
    ]
    assert traps == ([("SEC-3.1", "SEC-1.1")] if is_trap else [])


@pytest.mark.parametrize(("clauses", "lenses"), [(8, 9), (60, 2)])
def test_the_editor_marks_only_clauses_with_findings_in_a_long_contract(
    clauses: int, lenses: int
) -> None:
    breach = "The Processor shall report a personal data breach within 14 days."
    text = f"1. DATA BREACH\n{breach} {_KEEP}\n" + "\n".join(
        f"{i}. PART {i}\n{_KEEP}" for i in range(2, clauses + 1)
    )
    found, _, exposure = analyze_document("file:///c.txt", text)
    shown = [
        lens["command"]["title"]
        for lens in build_code_lenses("file:///c.txt", text, found, exposure)
    ]
    assert len(shown) == lenses
    assert shown[1].endswith("1 finding(s)")

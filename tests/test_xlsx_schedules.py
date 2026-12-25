"""Schedule checks and review copies: what is flagged, what is left alone, what is never changed."""

from __future__ import annotations

import io
import zipfile
from datetime import date, timedelta
from decimal import Decimal

import pytest

from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.middleware.pii_scrubber import EncryptedPIISessionStore
from lexgraph_lah.security.attestation_ledger import AttestationLedger
from lexgraph_lah.spreadsheet import (
    XlsxScheduleFinding,
    assemble_xlsx_bytes,
    compile_review_workbook,
    evaluate_workbook_formulas,
    inspect_xlsx_security,
    parse_xlsx_workbook,
    scan_xlsx_schedule,
)
from lexgraph_lah.spreadsheet.xlsx_columns import SheetView
from lexgraph_lah.spreadsheet.xlsx_numbers import Figure, NumberKind, shown_as
from lexgraph_lah.spreadsheet.xlsx_xml_helpers import CellSpec

TODAY = date(2026, 12, 25)
Rows = list[list[CellSpec]]


def _findings(
    rows: Rows, sheet: str = "Sheet1", as_of: date = TODAY
) -> list[XlsxScheduleFinding]:
    raw = assemble_xlsx_bytes([(sheet, rows)])
    return scan_xlsx_schedule(raw, as_of_date=as_of).schedule_findings


def _rules(rows: Rows, sheet: str = "Sheet1", as_of: date = TODAY) -> list[str]:
    return [f.rule_id for f in _findings(rows, sheet, as_of)]


def _reducing_balance(principal: float, yearly_rate: float, months: int) -> Rows:
    rate = yearly_rate / 12
    instalment = principal * rate / (1 - (1 + rate) ** -months)
    rows: Rows = [["Month", "Interest (RM)", "Balance (RM)"]]
    for month in range(1, months + 1):
        interest = principal * rate
        principal -= instalment - interest
        rows.append([month, round(interest, 2), round(max(principal, 0), 2)])
    return rows


def _rule_of_78(total_interest: float, months: int) -> Rows:
    digits = months * (months + 1) / 2
    rows: Rows = [["Month", "Interest (RM)"]]
    for month in range(1, months + 1):
        rows.append([month, round(total_interest * (months + 1 - month) / digits, 2)])
    return rows


ORDINARY: dict[str, Rows] = {
    "timesheet": [
        ["Employee", "Working Hours", "Hourly Rate (RM)", "Total (RM)", "SOCSO"],
        ["Ali", 168, 25, 4200, 29.65],
        ["Mei", 160, 80, 12800, 0],
    ],
    "termination and response times": [
        [
            "Service",
            "Termination Notice (days)",
            "Response SLA (hours)",
            "Permitted Vendor",
        ],
        ["Helpdesk", 90, 96, "Any"],
    ],
    "consolidated accounts": [
        ["Service", "Fee (RM)"],
        ["Audit of consolidated accounts", 60000],
        ["Flat rate delivery", 15000],
    ],
    "deadline in a question": [
        ["Vendor", "Accepts incident notice within 96 hours"],
        ["CloudCo", "No"],
    ],
    "motors": [["Model", "RPM", "Site Map Ref"], ["M-1", 1450, "A3"]],
    "recommended price": [
        ["SKU", "Minimum Resale Price (recommended, non-binding)"],
        ["A", 120],
    ],
    "individual invoices": [
        ["PO", "Vendor", "Date", "Amount (RM)", "Billing"],
        ["PO-1", "Alpha", "2026-04-01", 6000, "Individual e-invoice"],
        ["PO-1", "Alpha", "2026-04-01", 6500, "Individual e-invoice"],
        ["PO-2", "Alpha", "2026-04-02", 45000, "INDIVIDUAL_MYINVOIS"],
    ],
    "order lines without a billing mode": [
        ["PO", "Vendor", "Date", "Amount (RM)"],
        ["PO-1", "Alpha", "2026-04-01", 6000],
        ["PO-1", "Alpha", "2026-04-01", 6500],
    ],
    "small consolidated sales": [
        ["PO", "Vendor", "Amount (RM)", "Billing"],
        ["PO-1", "Alpha", 10000, "Consolidated"],
        ["PO-2", "Alpha", 900, "Consolidated"],
        ["", "Total", 10900, "Consolidated"],
    ],
    "loan on a reducing balance": _reducing_balance(12000, 0.08, 12),
    "short loan at a low rate": _reducing_balance(9000, 0.03, 3),
    "loan too small to tell the methods apart": _reducing_balance(1000, 0.03, 3),
    "interest of three customers": [
        ["Customer", "Interest (RM)"],
        ["Ali", 300],
        ["Mei", 200],
        ["Siva", 100],
    ],
    "nothing charged": [["Month", "Interest"], [1, 0], [2, 0], [3, 0]],
    "counter sales without order numbers": [
        ["PO", "Customer", "Date", "Amount (RM)", "Billing"],
        ["", "Walk-in", "2026-04-01", 6000, "Consolidated"],
        ["", "Walk-in", "2026-04-01", 6500, "Consolidated"],
    ],
    "vendor reports quickly": [
        ["Vendor", "Incident notification (hours)", "Regulator"],
        ["CloudCo", 24, "PDPA"],
        ["PayCo", "15 minutes", "BNM RMiT"],
        ["SOC Ltd", "4h", "NACSA"],
    ],
}


@pytest.mark.parametrize("name", ORDINARY)
def test_ordinary_schedules_raise_no_alarm(name: str) -> None:
    assert _findings(ORDINARY[name]) == []


def test_large_sale_in_a_consolidated_einvoice() -> None:
    rows: Rows = [
        ["Jadual Harga 2026"],
        [],
        ["No. PO", "Pembekal", "Harga Seunit (RM)", "Jumlah (RM)", "Kaedah Invois"],
        ["PO-1", "Alpha", 5000, "RM 10,000.01", "e-Invois disatukan"],
        ["PO-2", "Beta", 5000, 10000, "e-Invois disatukan"],
        ["PO-3", "Beta", 12000, 48000, "e-Invois individu"],
    ]
    (found,) = _findings(rows)
    assert (found.rule_id, found.row) == ("ACT_53_CONSOLIDATED_OVER_10K", 4)
    assert "RM 10,000.01" in found.summary and "RM 10,000.01" in found.action
    assert _rules(rows, as_of=date(2025, 12, 31)) == []


def test_header_row_just_above_the_last_line() -> None:
    rows: Rows = [["Prices"], [], ["Item", "Amount", "Mode"]]
    assert _rules(rows) == []
    assert _rules([*rows, ["Server", 12000, "Consolidated"]]) == [
        "ACT_53_CONSOLIDATED_OVER_10K"
    ]


def test_a_sheet_title_can_say_how_every_line_is_billed() -> None:
    rows: Rows = [["Item", "Amount (RM)"], ["Server", 25000], ["Cable", 40]]
    assert _rules(rows, "Consolidated e-Invoice April") == [
        "ACT_53_CONSOLIDATED_OVER_10K"
    ]
    assert _rules(rows, "Consolidated Accounts") == []


def test_one_order_split_over_several_consolidated_lines() -> None:
    line = ["PO-101", "Ali 880101-14-5521", "2026-04-01"]
    rows: Rows = [
        ["PO_No", "Vendor", "Date", "Amount_RM", "Billing_Mode"],
        [*line, 6000, "Consolidated"],
        [*line, 6500, "Consolidated"],
        [*line, 0, "Consolidated"],
        ["PO-101", "Another vendor", "2026-04-01", 6500, "Consolidated"],
    ]
    report = scan_xlsx_schedule(
        assemble_xlsx_bytes([("Billing", rows)]), as_of_date=TODAY
    )
    (found,) = report.schedule_findings
    assert (found.rule_id, found.row) == ("ACT_53_ARTIFICIAL_ROW_SPLIT", 2)
    assert "Rows 2, 3 have" in found.summary and "RM 12,500.00" in found.summary
    # One sale lacks its own e-invoice, so one fine applies, not one per line.
    (fine,) = [
        p for p in report.exposure_report.regime_penalties if p.regime_code == "ACT_53"
    ]
    assert fine.multiplier_applied == 1
    assert "880101-14-5521" not in report.model_dump_json()


def test_vendor_deadlines_use_the_unit_written_in_the_cell_or_the_header() -> None:
    rows: Rows = [
        ["Vendor", "Incident notification (hours)", "Regulator"],
        ["In time", 54, "PDPA"],
        ["Too slow", 55, "PDPA"],
        ["Too late", "3 hari", "PDPA"],
        ["Critical infrastructure", "5h", "NACSA"],
        ["No deadline given", "As agreed", "PDPA"],
    ]
    assert [(f.row, f.severity, f.regime) for f in _findings(rows)] == [
        (3, "HIGH", "ACT_709"),
        (4, "CRITICAL", "ACT_709"),
        (5, "HIGH", "ACT_854"),
    ]
    assert "72 hours" in _findings(rows)[1].summary
    # Before the breach-notice duty began there was no deadline to miss.
    assert _rules(rows[:4], as_of=date(2025, 5, 31)) == []


@pytest.mark.parametrize("months", [3, 12, 60])
def test_rule_of_78_shows_in_the_figures(months: int) -> None:
    assert _rules(_rule_of_78(3333.33, months)) == ["ACT_873_RULE_OF_78"]


@pytest.mark.parametrize(
    ("rows", "rule", "first_day"),
    [
        (
            [["Item", "Amount", "Mode"], ["Server", 12000, "Consolidated"]],
            "ACT_53_CONSOLIDATED_OVER_10K",
            date(2026, 1, 1),
        ),
        (
            [["Gig rider", "PERKESO"], ["R-1", "Tiada"]],
            "ACT_872_PERKESO_DEDUCTION",
            date(2026, 3, 31),
        ),
        (
            [["Plan", "Method"], ["A", "Rule of 78"]],
            "ACT_873_RULE_OF_78",
            date(2026, 6, 1),
        ),
    ],
)
def test_rules_apply_from_the_day_their_law_starts(
    rows: Rows, rule: str, first_day: date
) -> None:
    assert _rules(rows, as_of=first_day) == [rule]
    assert _rules(rows, as_of=first_day - timedelta(days=1)) == []


@pytest.mark.parametrize(
    "rows",
    [
        [["Scheme", "Method"], ["Plan A", "Rule-of-78"]],
        [["Skim", "Kaedah"], ["Pelan A", "Peraturan 78"]],
        [["Scheme", "Method"], ["Plan A", "Sum of the digits"]],
        [["Hire purchase plan", "Interest"], ["Plan A", "Flat rate 3.5%"]],
        [["Pelan sewa beli", "Faedah"], ["Pelan A", "Kadar rata"]],
        [["Buy now pay later plan", "Interest"], ["Plan A", "Flat rate 3.5%"]],
    ],
)
def test_credit_terms_named_in_words(rows: Rows) -> None:
    assert _rules(rows) == ["ACT_873_RULE_OF_78"]


def test_a_flat_rate_is_a_problem_only_where_a_law_bans_it() -> None:
    assert _rules([["Loan plan", "Interest"], ["Plan A", "Flat rate 3.5%"]]) == []
    bank: Rows = [["Bank personal financing", "Interest"], ["A", "Flat rate 3.5%"]]
    assert _rules(bank, as_of=date(2026, 12, 31)) == []
    assert _rules(bank, as_of=date(2027, 1, 1)) == ["ACT_873_RULE_OF_78"]


def test_minimum_resale_price_column() -> None:
    rows: Rows = [["SKU", "Harga Jualan Minimum (RM)"], ["A", 120]]
    (found,) = _findings(rows)
    assert found.rule_id == "ACT_712_RPM_PRICE_FLOOR"
    assert found.statute_ids == ["ACT-712-SEC-4-1-V2"]
    (earlier,) = _findings(rows, as_of=date(2026, 11, 30))
    assert earlier.statute_ids == ["ACT-712-SEC-4-1-V1"]


def test_every_finding_says_what_to_do_and_cites_law_we_hold() -> None:
    store = get_default_temporal_store()
    sheets: list[tuple[str, Rows]] = [
        ("Riders", [["Gig rider", "PERKESO"], ["R-1", "Tiada"]]),
        ("Prices", [["SKU", "Floor price"], ["A", 120]]),
        ("Credit", _rule_of_78(960, 12)),
        ("Vendors", [["Vendor", "RMiT incident SLA"], ["PayCo", "24h"]]),
        ("Billing", [["Item", "Amount", "Mode"], ["Server", 12000, "Consolidated"]]),
    ]
    found = scan_xlsx_schedule(
        assemble_xlsx_bytes(sheets), as_of_date=TODAY
    ).schedule_findings
    assert {f.sheet for f in found} == {name for name, _ in sheets}
    for f in found:
        assert f.action.endswith(".") and f.statute_ids
        assert all(store.nodes[n].is_active_on(TODAY) for n in f.statute_ids)


BROKEN: Rows = [
    ["Rider", "PO", "Date", "Amount (RM)", "Billing", "PERKESO", "BNM incident SLA"],
    [
        "Ali 880101-14-5521",
        "00123",
        Figure(Decimal(46113), "date"),
        Decimal("12000.55"),
        "Consolidated",
        Figure(Decimal("0.0125"), "percent"),
        "24h",
    ],
    ["Mei", "PO-7", "", ("=D2*2", "0"), "Consolidated", "Tiada", ""],
    [],
    ["Note", "", "", "", "Prices exclude tax", "", ""],
]


def _review(rows: Rows, **options: object) -> tuple[bytes, dict[tuple[str, str], str]]:
    raw = assemble_xlsx_bytes([("Payouts", rows)])
    output, meta = compile_review_workbook(
        raw,
        as_of_date=TODAY,
        ledger=AttestationLedger(db_path=":memory:"),
        **options,  # type: ignore[arg-type]
    )
    assert meta.source_values_unchanged and not inspect_xlsx_security(output).findings
    workbook = evaluate_workbook_formulas(parse_xlsx_workbook(output))
    cells = {
        (name, ref): SheetView(sheet, workbook).text(cell.col, cell.row)
        for name, sheet in workbook.workbook.sheets.items()
        for ref, cell in sheet.cells.items()
    }
    return output, cells


def test_review_copy_keeps_every_figure_and_adds_the_findings_beside_them() -> None:
    _, cells = _review(BROKEN, rehydrate_pii=True)
    row_2 = [cells["Payouts", f"{c}2"] for c in "ABCDEFG"]
    assert row_2 == [
        "Ali 880101-14-5521",
        "00123",
        "2026-04-01",
        "12000.55",
        "Consolidated",
        "1.25%",
        "24h",
    ]
    assert cells["Payouts", "D3"] == "24001.10"
    assert cells["Payouts", "F3"] == "Tiada"
    assert cells["Payouts", "E5"] == "Prices exclude tax"
    assert cells["Payouts", "H1"] == "LexGraph finding"
    assert "RM 12,000.55" in cells["Payouts", "H2"]
    assert "within 2 hours" in cells["Payouts", "H2"]
    assert "own e-invoice" in cells["Payouts", "H3"] and cells["Payouts", "I3"]
    assert cells["Payouts", "H5"] == ""


def test_review_copy_masks_personal_data_unless_asked() -> None:
    output, cells = _review(BROKEN)
    assert cells["Payouts", "A2"].startswith("Ali [MYKAD_")
    with zipfile.ZipFile(io.BytesIO(output)) as archive:
        assert all(b"880101" not in archive.read(n) for n in archive.namelist())


def test_review_copy_restores_masked_data_only_for_the_same_tenant() -> None:
    store = EncryptedPIISessionStore(backend="memory")
    raw = assemble_xlsx_bytes([("Payouts", BROKEN)])
    scan_xlsx_schedule(
        raw, tenant_id="tenant-a", audit_session_id="s1", pii_store=store
    )
    masked: Rows = [["Rider"], ["[MYKAD_01]"]]
    for tenant, expected in (
        ("tenant-a", "880101-14-5521"),
        ("tenant-b", "[MYKAD_01]"),
    ):
        _, cells = _review(
            masked,
            tenant_id=tenant,
            audit_session_id="s1",
            pii_store=store,
            rehydrate_pii=True,
        )
        assert cells["Payouts", "A2"] == expected


def test_summary_and_findings_sheets_state_only_what_was_checked() -> None:
    _, cells = _review(BROKEN)
    assert cells["LexGraph Summary", "B2"] == "Not stated"  # no cap in this file
    assert cells["LexGraph Summary", "B7"] == "4"
    fines, duty, both = (cells["LexGraph Summary", f"B{r}"] for r in (3, 5, 6))
    assert Decimal(both) == Decimal(fines) + Decimal(duty)
    assert cells["LexGraph Findings", "B2"] == "2"
    # Four findings under three laws: only those three are cited.
    cited = [cells.get(("LexGraph Attestation", f"B{r}"), "") for r in range(6, 10)]
    laws = ("BNM", "Act 872", "e-Invoice")
    assert [law in c for law, c in zip(laws, cited, strict=False)] == [True] * 3
    assert cited[3] == ""

    _, clean = _review(ORDINARY["motors"])
    assert "not legal clearance" in clean["LexGraph Findings", "F2"]
    assert not any("COMPLIANT" in v for v in clean.values())


def test_review_copy_says_what_the_security_check_left_out() -> None:
    raw = assemble_xlsx_bytes(
        [("Prices", [["Item", "Note"], ["Server", "=CMD|'/C calc'!A0"]])]
    )
    output, _ = compile_review_workbook(
        raw, as_of_date=TODAY, ledger=AttestationLedger(db_path=":memory:")
    )
    workbook = parse_xlsx_workbook(output)
    findings = [
        c.raw_value for c in workbook.sheets["LexGraph Findings"].cells.values()
    ]
    assert "FORMULA_INJECTION" in findings
    assert "1 item(s) left out of this copy by the security check." in findings


def test_review_of_a_review_keeps_both_sets_of_sheets() -> None:
    first, _ = _review(ORDINARY["motors"])
    second, _ = compile_review_workbook(
        first, as_of_date=TODAY, ledger=AttestationLedger(db_path=":memory:")
    )
    names = parse_xlsx_workbook(second).sheet_order
    assert "LexGraph Summary" in names and "LexGraph Summary (2)" in names


@pytest.mark.parametrize(
    ("value", "kind", "text"),
    [
        ("46113", "date", "2026-04-01"),
        ("46113.75", "datetime", "2026-04-01 18:00"),
        ("0.5", "time", "12:00"),
        ("1.25", "time", "30:00"),
        ("0.0125", "percent", "1.25%"),
        ("1", "percent", "100%"),
        ("46113", "", "46113"),
        ("-5", "date", "-5"),
        ("99999999", "date", "99999999"),
    ],
)
def test_numbers_read_the_way_excel_shows_them(
    value: str, kind: NumberKind, text: str
) -> None:
    assert shown_as(Decimal(value), kind) == text

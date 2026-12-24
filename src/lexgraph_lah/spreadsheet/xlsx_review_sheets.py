"""The sheets of a review copy: the source figures with notes, a summary and the findings."""

from __future__ import annotations

from collections import Counter

from lexgraph_lah.middleware.pii_scrubber import ReversiblePIIVault
from lexgraph_lah.schemas.domain import AttestationLedgerRecord
from lexgraph_lah.spreadsheet.xlsx_columns import SheetView
from lexgraph_lah.spreadsheet.xlsx_models import XlsxAuditReport
from lexgraph_lah.spreadsheet.xlsx_numbers import Figure, shown_as
from lexgraph_lah.spreadsheet.xlsx_xml_helpers import CellSpec

Rows = list[list[CellSpec]]

NO_FINDINGS = "No conflict was found with the rules checked. This is an automated check, not legal clearance."


def source_rows(view: SheetView, vault: ReversiblePIIVault, *, rehydrate: bool) -> Rows:
    """Every cell of a sheet in its place, with personal data masked or restored."""
    rows: Rows = []
    for row in range(1, view.sheet.max_row + 1):
        cells: list[CellSpec] = []
        for col in range(1, view.sheet.max_col + 1):
            cell = view.shown(col, row)
            raw = shown_as(*cell) if isinstance(cell, Figure) else cell
            text = vault.rehydrate(raw) if rehydrate else vault.scrub(raw)[0]
            cells.append(cell if text == raw else text)
        rows.append(cells)
    return rows


def annotated(rows: Rows, notes: dict[int, tuple[str, str]], header_row: int) -> Rows:
    """The same rows with two more columns: what was found, and what to do about it."""
    out: Rows = []
    for number, cells in enumerate(rows, start=1):
        found, action = notes.get(number, ("", ""))
        if number == header_row:
            found = f"LexGraph finding: {found}" if found else "LexGraph finding"
            action = f"Action needed: {action}" if action else "Action needed"
        out.append([*cells, found, action])
    return out


def summary_sheet(audit: XlsxAuditReport) -> Rows:
    exp = audit.exposure_report
    cap, fines = exp.effective_cap_myr, exp.statutory_fine_ceiling_myr
    duty = exp.stamp_duty_assessment.total_payable_myr
    return [
        ["Item", "Value (MYR)", "Notes"],
        [
            "Liability cap in this file",
            "Not stated" if cap is None else cap,
            exp.parsed_cap.cap_kind,
        ],
        [
            "Highest possible fines",
            fines,
            f"The maximum fines of all laws checked, as in force on {audit.as_of_date}. Not an estimate for this schedule.",
        ],
        [
            "Fines above the cap",
            "Not applicable" if cap is None else exp.unhedged_exposure_gap_myr,
            "",
        ],
        ["Stamp duty payable", duty, exp.stamp_duty_assessment.penalty_bracket],
        ["Highest fines plus stamp duty", ("=B3+B5", str(fines + duty)), ""],
        [
            "Findings to resolve",
            len(audit.schedule_findings),
            "Listed on the findings sheet and beside the rows concerned.",
        ],
        [
            "About this copy",
            "",
            "Figures are shown as calculated from the uploaded file. Nothing was corrected: make corrections in your own file.",
        ],
    ]


def findings_sheet(audit: XlsxAuditReport) -> Rows:
    rows: Rows = [["Sheet", "Row", "Rule", "Law", "Severity", "Finding", "Action"]]
    for f in audit.schedule_findings:
        rows.append(
            [f.sheet, f.row, f.rule_id, f.regime, f.severity, f.summary, f.action]
        )
    if not audit.schedule_findings:
        rows.append(["", "", "", "", "", NO_FINDINGS, ""])
    for category, count in Counter(f.category for f in audit.security_findings).items():
        left_out = f"{count} item(s) left out of this copy by the security check."
        action = "Look at them in the original file before relying on it."
        rows.append(["", "", category, "", "CRITICAL", left_out, action])
    return rows


def attestation_sheet(record: AttestationLedgerRecord, citations: list[str]) -> Rows:
    rows: Rows = [
        ["Field", "Value"],
        ["Attestation_Manifest_ID", record.manifest_id],
        ["Signing_Key_ID", record.signing_key_id],
        ["Signature_Ed25519_B64", record.signature_b64],
        ["Chain_Hash_SHA256", record.chain_hash],
    ]
    return rows + [["Law cited in the findings", c] for c in citations]


def free_name(name: str, taken: list[str]) -> str:
    """`name`, or `name (2)` when the uploaded file already has a sheet called that."""
    used = {t.lower() for t in taken}
    options = [name, *(f"{name} ({n})" for n in range(2, len(taken) + 3))]
    return next(o for o in options if o.lower() not in used)

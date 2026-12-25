"""Malformed input is refused with 4xx and a plain message; it used to end in HTTP 500."""

from __future__ import annotations

import io
import json
import zipfile
from typing import Any

import pytest
from fastapi.testclient import TestClient

from lexgraph_lah.main import app

client = TestClient(app)
JSON = {"content-type": "application/json"}
CLAUSE = b"Clause 5: Vendor shall report a personal data breach within 30 days."
BOUNDARY = "----WebKitFormBoundaryAbCdEf"  # as a browser writes it, in mixed case
RECONCILE, UPLOAD = "/api/v1/myinvois/reconcile", "/compliance/upload"
DIFF, SCAN = "/api/v1/deal-room/diff-rounds", "/api/v1/security/scan"


def form(*parts: tuple[str, str | None, bytes]) -> dict[str, Any]:
    body = b""
    for name, filename, data in parts:
        file = f'; filename="{filename}"' if filename else ""
        head = f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"{file}'
        body += head.encode() + b"\r\n\r\n" + data + b"\r\n"
    return {
        "content": body + f"--{BOUNDARY}--\r\n".encode(),
        "headers": {"content-type": f"multipart/form-data; boundary={BOUNDARY}"},
    }


def archive(**parts: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        for name, text in parts.items():
            zf.writestr(name.replace("__", "/") + ".xml", text)
    return out.getvalue()


def invoice(**changes: Any) -> bytes:
    fields = {
        "ID": "INV-1",
        "IssueDate": "2026-08-01",
        "InvoiceLine": [{"ID": "1", "LineExtensionAmount": "100.00"}],
    }
    return json.dumps({**fields, **changes}).encode()


BROKEN_XLSX = archive(xl__workbook="<workbook", xl__worksheets__sheet1="<x")
BROKEN_DOCX = archive(word__document="<w:document")
GOOD_INVOICE = ("invoice", "a.json", invoice())
BASELINE = ("baseline", "a.txt", CLAUSE)

BAD: list[tuple[str, dict[str, Any], str]] = [
    *(
        (path, {"content": body, "headers": JSON}, message)
        for path in (UPLOAD, RECONCILE)
        for body, message in (
            (b"", "not valid JSON"),
            (b'{"raw_text": ', "not valid JSON"),
            (b'{"raw_text": "\xff"}', "not valid JSON"),
            (b"[" * 100_000, "not valid JSON"),
            (b"[]", "must be a JSON object"),
            (b"null", "must be a JSON object"),
        )
    ),
    *(
        (UPLOAD, form(("file", "a.txt", CLAUSE), (field, None, b"x")), message)
        for field, message in (
            ("as_of_date", "'x' is not a date. Write it as YYYY-MM-DD"),
            (
                "territorial_scope",
                "'x' is not a known territorial scope. Use one of: P",
            ),
            ("persona", "'x' is not a known persona. Use one of: PRACTITIONER, RAKYAT"),
        )
    ),
    (UPLOAD, form(("file", "a.xlsx", BROKEN_XLSX)), "The workbook is damaged"),
    (SCAN, form(("file", "a.xlsx", BROKEN_XLSX)), "The workbook is damaged"),
    *(
        (RECONCILE, form(("invoice", "a", data)), message)
        for data, message in (
            (b'{"ID": ', "The e-invoice is not valid JSON"),
            (b'{"ID": "\\ud800"}', "The e-invoice is not valid JSON"),
            (b"<Invoice><a>", "The e-invoice is not valid XML"),
            (b"hello", "expected JSON object or XML"),
            (invoice(IssueDate=None), "INV-1 has no valid IssueDate"),
            (invoice(IssueDate="soon"), "INV-1 has no valid IssueDate"),
            (invoice(InvoiceLine=5), "gives 5 where an invoice line belongs"),
            (invoice(InvoiceLine=[{"unit_price": "x"}]), "'x' where an amount belongs"),
            (invoice(payable_amount="1e999"), "'1e999' where an amount belongs"),
            (invoice(TaxTotal="x"), "'x' where TaxTotal belongs"),
            (invoice(LegalMonetaryTotal=[5]), "5 where LegalMonetaryTotal belongs"),
        )
    ),
    *(
        (RECONCILE, form(GOOD_INVOICE, part), message)
        for part, message in (
            (
                ("annual_turnover_myr", None, b"lots"),
                "annual_turnover_myr: Input should",
            ),
            (("as_of_date", None, b"soon"), "'soon' is not a date"),
            (("schedule", "a.xlsx", b"text"), "schedule cannot be read as an .xlsx"),
            (("schedule", "a.xlsx", BROKEN_XLSX), "The workbook is damaged"),
            (("contract", "a.docx", b"text"), "Malformed or invalid ZIP"),
            (("contract", "a.pdf", b"%PDF-1.7"), "The contract is a PDF"),
            (("contract", "a.txt", b"contract sum RM " + b"9" * 60), "1.00E+60 is too"),
        )
    ),
    (RECONCILE, form(("document_id", None, b"D")), "Nothing to compare"),
    (RECONCILE, {"json": {"invoices_raw": "x"}}, "invoices_raw: Input should be a"),
    *(
        (DIFF, form(BASELINE, ("incoming", *part)), message)
        for part, message in (
            (("a.docx", BROKEN_DOCX), "The file is damaged"),
            (("a.xlsx", BROKEN_XLSX), "The workbook is damaged"),
            (("a.docx", b"text"), "Malformed or invalid ZIP"),
        )
    ),
    (
        "/api/v1/deal-room/verify",
        form(("files", "a.txt", CLAUSE), ("files", "b.docx", BROKEN_DOCX)),
        "The file is damaged",
    ),
    ("/compliance/check", form(("file", "a.png", b"\x89PNG")), "Input should be a"),
    (
        "/api/v1/exposure/calculate",
        {"content": b'{"document_id": "\\ud800"}', "headers": JSON},
        "half a character",
    ),
]


@pytest.mark.parametrize(("path", "request_", "message"), BAD)
def test_malformed_input_is_refused_with_a_plain_message(
    path: str, request_: dict[str, Any], message: str
) -> None:
    response = client.post(path, **request_)

    assert response.status_code == 422
    assert message in str(response.json()["detail"])


def test_an_unknown_territory_in_a_query_is_refused() -> None:
    response = client.get("/api/v1/deontic/envelope?territorial_scope=Mars")

    assert response.status_code == 422
    assert "'Mars' is not a known territorial scope" in response.json()["detail"]


def test_a_refusal_does_not_repeat_the_contract() -> None:
    response = client.post("/compliance/check", json={"text": "the secret price"})

    assert response.status_code == 422
    assert "secret" not in response.text


def test_rounds_can_be_uploaded_from_a_browser() -> None:
    """The boundary was put in lower case, so that no part of the form was found."""
    response = client.post(DIFF, **form(BASELINE, ("incoming", "a.txt", CLAUSE)))

    assert response.status_code == 200


def test_a_turnover_may_be_written_with_commas() -> None:
    turnover = ("annual_turnover_myr", None, b"1,500,000.00")

    assert client.post(RECONCILE, **form(GOOD_INVOICE, turnover)).status_code == 200

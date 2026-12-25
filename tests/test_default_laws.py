"""A contract check that names no laws uses every law that fits the text."""

from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi.testclient import TestClient

from lexgraph_lah.main import app
from tests.word_xml import document, docx, paragraph, paragraphs, part, run

client = TestClient(app)
_GIG = "Clause 3: The Platform may deactivate a rider's account at any time without notice or reasons."
_STAMP = "Clause 9: The Customer shall pay the stamp duty on this Agreement within 90 days of signing."
_BREACH = "Clause 5: The Vendor shall report a personal data breach within 30 days."


def _checked(text: str, **fields: Any) -> dict[str, Any]:
    body = {
        "document_id": "DOC",
        "raw_text": text,
        "reference_date": "2026-12-25",
        **fields,
    }
    answer = client.post("/compliance/check", json=body)
    assert answer.status_code == 200, answer.text
    result: dict[str, Any] = answer.json()
    return result


@pytest.mark.parametrize(
    ("text", "law"), [(_GIG, "ACT_872"), (_STAMP, "ACT_378"), (_BREACH, "ACT_709")]
)
def test_a_check_without_laws_finds_problems_under_any_of_them(
    text: str, law: str
) -> None:
    result = _checked(text)
    assert result["overall_risk"] == "HIGH"
    assert law in result["regimes"] and len(result["regimes"]) > 10


def test_named_laws_and_an_act_filter_still_narrow_the_check() -> None:
    assert _checked(_STAMP, regimes=["ACT_709"])["overall_risk"] == "LOW"
    by_act = _checked(_STAMP, act_filter="Stamp Act 1949")
    assert by_act["regimes"] == ["ACT_378"]
    assert by_act["overall_risk"] == "HIGH"


@pytest.mark.parametrize(
    "text",
    [
        "Boil the rice for ten minutes and serve it with sambal and a fried egg.",
        "Our team trains every Tuesday evening and plays a match on Saturday.",
        "This Agreement is governed by the laws of Delaware and may be signed in counterparts.",
    ],
)
def test_a_text_about_something_else_is_still_refused(text: str) -> None:
    result = _checked(text)
    assert result["is_abstained"] is True and result["findings"] == []


def test_stream_upload_and_word_file_choose_the_laws_in_the_same_way() -> None:
    stream = client.post(
        "/compliance/stream",
        json={"document_id": "DOC", "raw_text": _GIG, "reference_date": "2026-12-25"},
    )
    last = stream.text.rsplit("event: complete\ndata: ", 1)[1].split("\n\n")[0]
    assert json.loads(last)["overall_risk"] == "HIGH"

    word_file = docx(document(paragraph(run(_GIG))))
    upload = client.post(
        "/compliance/upload",
        data={"as_of_date": "2026-12-25"},
        files={"file": ("contract.docx", word_file)},
    )
    assert upload.json()["overall_risk"] == "HIGH"

    export = client.post(
        "/compliance/export-docx",
        json={"document_id": "DOC", "raw_text": _GIG, "as_of_date": "2026-12-25"},
    )
    assert export.status_code == 200
    text = " ".join(paragraphs(part(export.content)))
    assert "[-may deactivate a rider's account" in text and "written notice" in text

"""A contract file is read as what it is, or refused. It is never checked as garbage."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lexgraph_lah.cli.commands import run_cli
from lexgraph_lah.core.text_files import decode_text_file
from lexgraph_lah.deal_room.ingestor import extract_deal_room_docs_from_zip
from lexgraph_lah.graph.portfolio_scanner import extract_contracts_from_zip_archive
from lexgraph_lah.main import app

CAP = "The aggregate liability of the Vendor is capped at RM 100,000."
OLD_WORD = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 600
RTF = rb"{\rtf1\ansi " + CAP.encode() + b"}"


def _zip(files: dict[str, bytes | str]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as packed:
        for name, data in files.items():
            packed.writestr(name, data)
    return out.getvalue()


def _word(text: str) -> bytes:
    main = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    body = f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>"
    document = f'<w:document xmlns:w="{main}"><w:body>{body}</w:body></w:document>'
    return _zip({"word/document.xml": document})


@pytest.mark.parametrize("name", ["contract.docx", "contract.txt"])
def test_the_commands_read_word_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    path = tmp_path / name
    path.write_bytes(_word(CAP) if name.endswith(".docx") else CAP.encode())
    assert run_cli(["exposure", "--file", str(path)]) in (0, 1)
    cap = json.loads(capsys.readouterr().out)["parsed_cap"]
    assert cap["resolved_myr"] == "100000.00"
    assert run_cli(["pareto", "--file", str(path)]) in (0, 1)
    assumed = json.loads(capsys.readouterr().out)["assumptions"]
    assert not any("liability cap" in line for line in assumed)


@pytest.mark.parametrize("command", ["exposure", "pareto", "horizon"])
@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("old.doc", OLD_WORD),
        ("locked.docx", OLD_WORD),
        ("notes.rtf", RTF),
        ("broken.docx", b"PK\x03\x04 cut off"),
        ("renamed.docx", CAP.encode()),
    ],
)
def test_the_commands_refuse_files_they_cannot_read(
    tmp_path: Path, command: str, name: str, data: bytes
) -> None:
    path = tmp_path / name
    path.write_bytes(data)
    try:
        code: object = run_cli([command, "--file", str(path)])
    except (SystemExit, ValueError) as refused:
        code = refused.code if isinstance(refused, SystemExit) else 2
    assert code == 2


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_text_files_from_windows_are_read(encoding: str) -> None:
    text = f"{CAP} “Maklumat Peribadi”"
    assert decode_text_file(text.encode(encoding)) == text


@pytest.mark.parametrize("data", [OLD_WORD, RTF])
@pytest.mark.parametrize(
    "path",
    [
        "/compliance/upload",
        "/api/v1/security/scan",
        "/api/v1/negotiation/diff-docx",
        "/api/v1/deal-room/verify",
    ],
)
def test_uploads_that_cannot_be_read_are_refused(path: str, data: bytes) -> None:
    client = TestClient(app, raise_server_exceptions=False)
    response = client.post(path, files={"file": ("contract.doc", data)})
    assert response.status_code == 422
    assert "Save it as .docx" in response.json()["detail"]


def test_an_unreadable_contract_for_the_invoice_check_is_refused() -> None:
    client = TestClient(app, raise_server_exceptions=False)
    files = {"contract": ("contract.doc", OLD_WORD)}
    response = client.post("/api/v1/myinvois/reconcile", files=files)
    assert response.status_code == 422


@pytest.mark.parametrize("name", ["SLA.doc", "terms/SLA.rtf", "SLA.odt"])
def test_a_packet_never_leaves_a_contract_out_silently(name: str) -> None:
    packet = _zip({"MSA.txt": CAP, name: b"anything"})
    for read in (extract_deal_room_docs_from_zip, extract_contracts_from_zip_archive):
        with pytest.raises(ValueError, match=r"'SLA\.\w+' can't be read"):
            read(packet)


def test_a_folder_check_names_what_it_could_not_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "msa.txt").write_text(CAP, encoding="utf-8")
    (tmp_path / "SLA.doc").write_bytes(OLD_WORD)
    (tmp_path / "~$msa.docx").write_bytes(b"lock file of Word")
    assert run_cli(["audit", str(tmp_path), "--format", "json"]) in (0, 1)
    shown = capsys.readouterr()
    json.loads(shown.out)
    assert "Not checked" in shown.err
    assert "SLA.doc" in shown.err
    assert "~$" not in shown.err

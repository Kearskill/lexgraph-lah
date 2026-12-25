"""Without a date, contracts are checked against the law of today in Malaysia."""

import json
from datetime import UTC, date, datetime, tzinfo
from pathlib import Path
from typing import Any

import pytest

from lexgraph_lah.cli.commands import run_cli
from lexgraph_lah.core import clock
from lexgraph_lah.lsp.server import ContractLSPServer
from lexgraph_lah.myinvois import parse_myinvois_ubl
from lexgraph_lah.pareto.models import ParetoSynthesisRequest


def _set_clock(monkeypatch: pytest.MonkeyPatch, instant: datetime) -> None:
    class _Fixed(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:  # type: ignore[override]
            return instant.astimezone(tz)

    monkeypatch.setattr(clock, "datetime", _Fixed)


@pytest.mark.parametrize(
    ("instant", "expected"),
    [
        (datetime(2025, 5, 31, 15, 59, tzinfo=UTC), date(2025, 5, 31)),
        # Midnight in Malaysia, while a server on UTC is still on the day before.
        (datetime(2025, 5, 31, 16, 0, tzinfo=UTC), date(2025, 6, 1)),
    ],
)
def test_the_day_changes_at_midnight_in_malaysia(
    monkeypatch: pytest.MonkeyPatch, instant: datetime, expected: date
) -> None:
    _set_clock(monkeypatch, instant)
    assert clock.today() == expected
    assert ParetoSynthesisRequest().as_of_date == expected


CLAUSE = "Clause 9: Vendor shall report a personal data breach within 14 days."


@pytest.mark.parametrize(("month", "severity"), [(5, "MEDIUM"), (6, "HIGH")])
def test_the_audit_command_uses_the_law_of_today(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    month: int,
    severity: str,
) -> None:
    """Breach notification became a duty on 1 June 2025."""
    _set_clock(monkeypatch, datetime(2025, month, 15, tzinfo=UTC))
    contract = tmp_path / "contract.txt"
    contract.write_text(CLAUSE, encoding="utf-8")
    code = run_cli(["audit", str(contract), "--regimes", "ACT_709", "--format", "json"])
    report = json.loads(capsys.readouterr().out)
    assert report["as_of_date"] == f"2025-{month:02d}-15"
    assert [f["severity"] for f in report["findings"]] == [severity]
    assert code == (severity == "HIGH")


@pytest.mark.parametrize(
    ("args", "reason"),
    [
        (["audit", "x.txt", "--as-of", "15/3/2026"], "not a date like 2026-12-31"),
        (["audit", "x.txt", "--as-of", "2026-02-30"], "not a date like 2026-12-31"),
        (["audit", "x.txt", "--territory", "Johor"], "Peninsular Malaysia"),
        (["pareto", "--tcv-myr", "lots"], "not an amount in RM"),
        (["pareto", "--tcv-myr", "-5"], "not an amount in RM"),
        (["exposure", "--text", "x", "--as-of", "soon"], "not a date like 2026-12-31"),
        (["horizon", "--text", "x", "--end-date", "2027"], "not a date like"),
        (["diff-statute", "--act", "ACT_709", "--from", "2024-01-01"], "--to"),
    ],
)
def test_unusable_options_are_usage_errors(
    args: list[str], reason: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exit code 1 means findings, so a gate must not see it for a typing mistake."""
    with pytest.raises(SystemExit) as stop:
        run_cli(args)
    assert stop.value.code == 2
    assert reason in capsys.readouterr().err


def test_unusable_input_is_an_error_too(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    invoice = tmp_path / "invoice.json"
    invoice.write_text('{"ID": "INV-7", "line_items": []}', encoding="utf-8")
    assert run_cli(["myinvois-audit", "--invoice", str(invoice)]) == 2
    assert "INV-7 has no valid IssueDate" in capsys.readouterr().err
    assert run_cli(["diff-statute", "--act", "NO-SUCH-ACT", *_YEAR]) == 2
    assert "NO-SUCH-ACT" in capsys.readouterr().err


_YEAR = ["--from", "2024-01-01", "--to", "2026-01-01"]


@pytest.mark.parametrize(
    "invoice",
    [
        '{"ID": "INV-1", "IssueDate": ""}',
        '{"ID": "INV-1", "IssueDate": "15/09/2026"}',
        "<Invoice><ID>INV-1</ID></Invoice>",
    ],
)
def test_an_e_invoice_without_a_date_is_refused(invoice: str) -> None:
    with pytest.raises(ValueError, match="INV-1 has no valid IssueDate"):
        parse_myinvois_ubl(invoice)


def test_an_event_without_an_offset_happened_in_malaysian_time(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    database = str(tmp_path / "ledger.db")
    base = ["obligations", "--db", database, "--ledger-id", "L-1", "--regimes"]
    assert run_cli([*base, "ACT_709", "--action", "compile"]) == 0
    capsys.readouterr()
    event = ["--event-type", "INCIDENT_DECLARED", "--occurred-at", "2026-03-10T10:00"]
    assert run_cli([*base, "ACT_709", "--action", "event", *event]) == 0
    ledger = json.loads(capsys.readouterr().out)
    (notice,) = [o for o in ledger["obligations"] if o["kind"] == "INCIDENT_PDPA_72H"]
    assert notice["raw_due_at"] == "2026-03-13T10:00:00+08:00"


def _open(server: ContractLSPServer, **options: Any) -> list[str]:
    server.handle_message(
        {"id": 1, "method": "initialize", "params": {"initializationOptions": options}}
    )
    document = {"uri": "file:///contract.txt", "text": CLAUSE}
    [message], _ = server.handle_message(
        {"method": "textDocument/didOpen", "params": {"textDocument": document}}
    )
    return [d["message"] for d in message["params"]["diagnostics"]]


def test_the_editor_follows_the_calendar_unless_a_date_is_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = ContractLSPServer()
    _set_clock(monkeypatch, datetime(2025, 5, 31, tzinfo=UTC))
    [before] = _open(server)
    assert before.startswith("No statutory breach-notification deadline was in force")
    _set_clock(monkeypatch, datetime(2025, 6, 2, tzinfo=UTC))
    [after] = _open(server)
    assert "within 72 hours" in after
    assert _open(server, asOfDate="2025-05-31") == [before]
    assert _open(server, asOfDate="tomorrow") == [before]  # not a date: no change
    assert _open(server, asOfDate="") == [after]

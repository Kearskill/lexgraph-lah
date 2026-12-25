"""Shared Decimal, timestamp & PII-masking helpers for MyInvois UBL 2.1 parsing."""

from __future__ import annotations

from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

from lexgraph_lah.middleware.pii_scrubber import ReversiblePIIVault
from lexgraph_lah.runtime.calendar_my import MYT_TZ

SELF_BILLED_CODES = frozenset({"11", "12", "13", "14"})


def dec(val: Any, default: str = "0.00") -> Decimal:
    if val is None or val == "" or isinstance(val, bool):
        return Decimal(default)
    try:
        return Decimal(str(val).strip())
    except (InvalidOperation, ValueError):
        return Decimal(default)


def parse_dt(raw: Any) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        dt = datetime.fromisoformat(raw.strip())
        return dt.replace(tzinfo=MYT_TZ) if dt.tzinfo is None else dt.astimezone(MYT_TZ)
    except ValueError:
        return None


def issue_date(raw: str, invoice_id: str) -> date:
    """The day an invoice was issued, which decides the rules that apply to it."""
    try:
        return date.fromisoformat(raw.strip()[:10])
    except ValueError:
        raise ValueError(
            f"E-invoice {invoice_id} has no valid IssueDate (YYYY-MM-DD)."
        ) from None


def unwrap_ubl(obj: Any) -> Any:
    if isinstance(obj, list):
        return unwrap_ubl(obj[0]) if obj else None
    if isinstance(obj, dict) and "_" in obj:
        return obj["_"]
    return obj


def mask_tin(raw: str, vault: ReversiblePIIVault) -> tuple[str, int]:
    if not raw:
        return "", 0
    masked, summary = vault.scrub(raw)
    if summary.redaction_count == 0 and raw.strip():
        return f"[TIN_MASKED_{len(raw)}]", 1
    return masked, summary.redaction_count

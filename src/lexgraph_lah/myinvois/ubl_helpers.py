"""Shared Decimal, timestamp & PII-masking helpers for MyInvois UBL 2.1 parsing."""

from __future__ import annotations

from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

from lexgraph_lah.middleware.pii_scrubber import ReversiblePIIVault
from lexgraph_lah.runtime.calendar_my import MYT_TZ

SELF_BILLED_CODES = frozenset({"11", "12", "13", "14"})


def _misplaced(value: Any, what: str) -> ValueError:
    return ValueError(f"The e-invoice gives {value!r:.40} where {what} belongs.")


def dec(val: Any, default: str = "0.00") -> Decimal:
    """Reads an amount such as 15000 or "15,000.00". A missing one becomes `default`."""
    if val is None or val == "":
        return Decimal(default)
    try:
        amount = Decimal(str(val).strip().replace(",", ""))
    except InvalidOperation:
        amount = Decimal("NaN")
    if not amount.is_finite() or (amount and abs(amount.adjusted()) > 15):
        raise _misplaced(val, "an amount")
    return amount


def group(obj: Any, name: str) -> dict[str, Any]:
    """A part of an e-invoice that holds other fields, such as its TaxTotal."""
    if isinstance(found := unwrap_ubl(obj), dict):
        return found
    raise _misplaced(found, name)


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

"""RFC 5545 .ics compliance calendar exporter (VTIMEZONE Asia/Kuala_Lumpur & VALARM)."""

from __future__ import annotations

from datetime import UTC, datetime

from lexgraph_lah.runtime.calendar_my import MYT_TZ, to_myt
from lexgraph_lah.runtime.models import ObligationLedgerRecord

_VTIMEZONE_MYT = (
    "BEGIN:VTIMEZONE",
    "TZID:Asia/Kuala_Lumpur",
    "X-LIC-LOCATION:Asia/Kuala_Lumpur",
    "BEGIN:STANDARD",
    "TZOFFSETFROM:+0800",
    "TZOFFSETTO:+0800",
    "TZNAME:+08",
    "DTSTART:19820101T000000",
    "END:STANDARD",
    "END:VTIMEZONE",
)


def _esc(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace(";", "\\;")
        .replace(",", "\\,")
        .replace("\r\n", "\\n")
        .replace("\n", "\\n")
    )


def fold_ics_line(line: str, max_octets: int = 75) -> str:
    """Folds an iCalendar content line safely at UTF-8 <= 75-octet boundaries."""
    if len(line.encode("utf-8")) <= max_octets:
        return line
    chunks, cur, cur_len = list[str](), "", 0
    for ch in line:
        n = len(ch.encode("utf-8"))
        if cur_len + n > max_octets:
            chunks.append(cur)
            cur, cur_len = " " + ch, 1 + n
        else:
            cur, cur_len = cur + ch, cur_len + n
    if cur:
        chunks.append(cur)
    return "\r\n".join(chunks)


def export_obligations_ics(
    record: ObligationLedgerRecord, *, include_dormant: bool = False
) -> str:
    """Exports tenant-scoped ObligationLedgerRecord as valid RFC 5545 .ics calendar."""
    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//lexgraph-lah//v2.0.1 Malaysian Obligation Runtime//EN",
        "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH",
        f"X-WR-CALNAME:{_esc(f'LexGraph Obligations ({record.document_id})')}",
        "X-WR-TIMEZONE:Asia/Kuala_Lumpur",
        *_VTIMEZONE_MYT,
    ]
    dtstamp = record.updated_at.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    for ob in record.obligations:
        if ob.effective_due_at is None:
            if not include_dormant:
                continue
            due = trig = datetime(
                record.as_of_date.year,
                record.as_of_date.month,
                record.as_of_date.day,
                23,
                59,
                59,
                tzinfo=MYT_TZ,
            )
        else:
            due, trig = (
                to_myt(ob.effective_due_at),
                to_myt(ob.triggered_at or ob.effective_due_at),
            )
        ds = due.strftime("%Y%m%dT%H%M%S")
        alarm_m = max(15, max(15, int((due - trig).total_seconds() // 60)) // 4)
        desc = (
            f"Obligation: {ob.obligation_id}\nRegime: {ob.regime_code}\nState: {ob.state}\n"
            f"Territory: {record.territory} ({record.weekend_override})\nCitation: {ob.statutory_citation}\n"
            f"Chain Tip: {record.chain_tip_hash[:16]}"
        )
        lines.extend(
            [
                "BEGIN:VEVENT",
                f"UID:{ob.obligation_id}@{record.ledger_id}.lexgraph-lah",
                f"DTSTAMP:{dtstamp}",
                f"DTSTART;TZID=Asia/Kuala_Lumpur:{ds}",
                f"DTEND;TZID=Asia/Kuala_Lumpur:{ds}",
                f"SUMMARY:{_esc(f'[{ob.state}] {ob.title_en}')}",
                f"DESCRIPTION:{_esc(desc)}",
                f"STATUS:{'COMPLETED' if ob.state == 'SATISFIED' else 'CONFIRMED'}",
                "BEGIN:VALARM",
                "ACTION:DISPLAY",
                f"TRIGGER:-PT{alarm_m}M",
                f"DESCRIPTION:{_esc(f'25% triage buffer: {ob.title_en}')}",
                "END:VALARM",
                "END:VEVENT",
            ]
        )
    lines.append("END:VCALENDAR")
    return "\r\n".join(fold_ics_line(ln) for ln in lines) + "\r\n"

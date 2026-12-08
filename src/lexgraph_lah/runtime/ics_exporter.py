"""RFC 5545 .ics compliance calendar exporter (VTIMEZONE Asia/Kuala_Lumpur & VALARM)."""

from __future__ import annotations

from datetime import UTC, datetime

from lexgraph_lah.runtime.calendar_my import MYT_TZ, to_myt
from lexgraph_lah.runtime.models import ObligationLedgerRecord

_VTIMEZONE_MYT: tuple[str, ...] = (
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


def _escape_ics_text(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace(";", "\\;")
        .replace(",", "\\,")
        .replace("\r\n", "\\n")
        .replace("\n", "\\n")
    )


def fold_ics_line(line: str, max_octets: int = 75) -> str:
    """Folds an iCalendar content line safely at UTF-8 <= 75-octet boundaries."""
    raw_bytes = line.encode("utf-8")
    if len(raw_bytes) <= max_octets:
        return line
    chunks: list[str] = []
    cur = ""
    cur_len = 0
    limit = max_octets
    for ch in line:
        ch_len = len(ch.encode("utf-8"))
        if cur_len + ch_len > limit:
            chunks.append(cur)
            cur = " " + ch
            cur_len = 1 + ch_len
            limit = max_octets
        else:
            cur += ch
            cur_len += ch_len
    if cur:
        chunks.append(cur)
    return "\r\n".join(chunks)


def _fmt_myt_local(dt: datetime) -> str:
    return to_myt(dt).strftime("%Y%m%dT%H%M%S")


def export_obligations_ics(
    record: ObligationLedgerRecord,
    *,
    include_dormant: bool = False,
) -> str:
    """Exports tenant-scoped ObligationLedgerRecord as valid RFC 5545 .ics calendar."""
    lines: list[str] = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//lexgraph-lah//v2.0.0 Malaysian Obligation Runtime//EN",
        "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH",
        f"X-WR-CALNAME:{_escape_ics_text(f'LexGraph Obligations ({record.document_id})')}",
        "X-WR-TIMEZONE:Asia/Kuala_Lumpur",
        *_VTIMEZONE_MYT,
    ]

    for ob in record.obligations:
        if ob.effective_due_at is None:
            if not include_dormant:
                continue
            due_dt = datetime(
                record.as_of_date.year,
                record.as_of_date.month,
                record.as_of_date.day,
                23,
                59,
                59,
                tzinfo=MYT_TZ,
            )
            trig_dt = due_dt
        else:
            due_dt = to_myt(ob.effective_due_at)
            trig_dt = to_myt(ob.triggered_at or due_dt)

        total_mins = max(15, int((due_dt - trig_dt).total_seconds() // 60))
        alarm_mins = max(15, total_mins // 4)
        desc = (
            f"Obligation: {ob.obligation_id}\nRegime: {ob.regime_code}\n"
            f"State: {ob.state}\nTerritory: {record.territory} ({record.weekend_override})\n"
            f"Citation: {ob.statutory_citation}\n"
            f"Chain Tip: {record.chain_tip_hash[:16]}"
        )
        lines.extend(
            [
                "BEGIN:VEVENT",
                f"UID:{ob.obligation_id}@{record.ledger_id}.lexgraph-lah",
                f"DTSTAMP:{record.updated_at.astimezone(UTC).strftime('%Y%m%dT%H%M%SZ')}",
                f"DTSTART;TZID=Asia/Kuala_Lumpur:{_fmt_myt_local(due_dt)}",
                f"DTEND;TZID=Asia/Kuala_Lumpur:{_fmt_myt_local(due_dt)}",
                f"SUMMARY:{_escape_ics_text(f'[{ob.state}] {ob.title_en}')}",
                f"DESCRIPTION:{_escape_ics_text(desc)}",
                f"STATUS:{'COMPLETED' if ob.state == 'SATISFIED' else 'CONFIRMED'}",
                "BEGIN:VALARM",
                "ACTION:DISPLAY",
                f"TRIGGER:-PT{alarm_mins}M",
                f"DESCRIPTION:{_escape_ics_text(f'25% triage buffer: {ob.title_en}')}",
                "END:VALARM",
                "END:VEVENT",
            ]
        )

    lines.append("END:VCALENDAR")
    return "\r\n".join(fold_ics_line(ln) for ln in lines) + "\r\n"

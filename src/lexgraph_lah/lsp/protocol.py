"""Zero-dependency Content-Length JSON-RPC 2.0 LSP framing & UTF-16 offset helpers."""

from __future__ import annotations

import json
from typing import Any, BinaryIO


def utf8_col_to_utf16(line: str, char_idx: int) -> int:
    """Converts a Python `str` character offset within `line` to UTF-16 code units."""
    clamped = max(0, min(char_idx, len(line)))
    return len(line[:clamped].encode("utf-16-le")) // 2


def utf16_col_to_utf8(line: str, utf16_col: int) -> int:
    """Converts a 0-based UTF-16 code-unit offset on `line` to Python `str` index."""
    if utf16_col <= 0:
        return 0
    acc = 0
    for idx, ch in enumerate(line):
        units = len(ch.encode("utf-16-le")) // 2
        if acc + units > utf16_col:
            return idx
        acc += units
        if acc == utf16_col:
            return idx + 1
    return len(line)


def position_to_char_offset(text: str, line: int, utf16_char: int) -> int:
    """Converts an LSP `{line, character}` UTF-16 position to a Python string index."""
    if line <= 0:
        first_ln = text.splitlines(keepends=True)[0] if text else ""
        return utf16_col_to_utf8(first_ln.rstrip("\r\n"), utf16_char)
    lines = text.splitlines(keepends=True)
    if line >= len(lines):
        return len(text)
    prefix_len = sum(len(lines[i]) for i in range(line))
    col_utf8 = utf16_col_to_utf8(lines[line].rstrip("\r\n"), utf16_char)
    return min(len(text), prefix_len + col_utf8)


def char_span_to_lsp_range(
    text: str, start_idx: int, end_idx: int
) -> dict[str, dict[str, int]]:
    """Converts `[start_idx, end_idx)` string offsets into an LSP UTF-16 `Range`."""
    s = max(0, min(start_idx, len(text)))
    e = max(s, min(end_idx, len(text)))

    def _to_pos(offset: int) -> dict[str, int]:
        prefix = text[:offset]
        ln = prefix.count("\n")
        last_nl = prefix.rfind("\n")
        line_slice = prefix[last_nl + 1 :] if last_nl >= 0 else prefix
        return {"line": ln, "character": len(line_slice.encode("utf-16-le")) // 2}

    return {"start": _to_pos(s), "end": _to_pos(e)}


def apply_incremental_change(text: str, change: dict[str, Any]) -> str:
    """Applies either a full-text replacement or an incremental UTF-16 `range` edit."""
    if "range" not in change or change["range"] is None:
        return str(change.get("text", ""))
    rng = change["range"]
    st_p = rng.get("start", {})
    en_p = rng.get("end", {})
    s_off = position_to_char_offset(
        text, int(st_p.get("line", 0)), int(st_p.get("character", 0))
    )
    e_off = position_to_char_offset(
        text, int(en_p.get("line", 0)), int(en_p.get("character", 0))
    )
    e_off = max(e_off, s_off)
    return text[:s_off] + str(change.get("text", "")) + text[e_off:]


def read_lsp_message(stream: BinaryIO) -> dict[str, Any] | None:
    """Reads one `Content-Length`-framed JSON-RPC 2.0 message from binary stream."""
    headers: dict[str, str] = {}
    while True:
        raw_line = stream.readline()
        if not raw_line:
            return None
        line = raw_line.decode("ascii", errors="replace").strip()
        if not line:
            if headers:
                break
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    length_str = headers.get("content-length")
    if not length_str or not length_str.isdigit():
        raise ValueError(f"Missing or invalid Content-Length header: {headers!r}")
    body = stream.read(int(length_str))
    if not body:
        return None
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise TypeError("LSP payload must be a JSON object.")
    return parsed


def write_lsp_message(stream: BinaryIO, payload: dict[str, Any]) -> None:
    """Writes one `Content-Length`-framed JSON-RPC 2.0 message to binary stream."""
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
    stream.write(header + body)
    stream.flush()

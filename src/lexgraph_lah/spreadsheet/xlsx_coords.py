"""Excel column/row coordinate conversion and range-expansion primitives."""

from __future__ import annotations

import re

_CELL_REF_RE = re.compile(r"^\$?([A-Z]{1,3})\$?([1-9][0-9]*)$")
_VALID_COL_RE = re.compile(r"^[A-Z]{1,3}$")


def col_letters_to_index(col: str) -> int:
    """Converts Excel column letters (`A`->1, `Z`->26, `AA`->27) to 1-based index."""
    cleaned = col.strip().upper()
    if not _VALID_COL_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid Excel column letters: {col!r}")
    acc = 0
    for ch in cleaned:
        acc = acc * 26 + (ord(ch) - ord("A") + 1)
    return acc


def index_to_col_letters(idx: int) -> str:
    """Converts 1-based column index (`1`->`A`, `27`->`AA`) to column letters.

    pre: 1 <= idx <= 18278
    post: col_letters_to_index(_) == idx
    """
    if idx < 1:
        raise ValueError(f"Column index must be >= 1, got {idx}")
    chars: list[str] = []
    n = idx
    while n > 0:
        n, rem = divmod(n - 1, 26)
        chars.append(chr(ord("A") + rem))
    return "".join(reversed(chars))


def parse_cell_ref(ref: str) -> tuple[int, int]:
    """Parses `'C12'` or `'$C$12'` into `(col_idx, row_idx)` (both 1-based)."""
    m = _CELL_REF_RE.match(ref.strip().upper())
    if not m:
        raise ValueError(f"Invalid Excel cell reference: {ref!r}")
    return col_letters_to_index(m.group(1)), int(m.group(2))


def expand_range_ref(range_expr: str) -> list[tuple[int, int]]:
    """Expands `'A1:C3'` into row-major `(col_idx, row_idx)` coordinates."""
    if ":" not in range_expr:
        return [parse_cell_ref(range_expr)]
    left, right = range_expr.split(":", 1)
    c1, r1 = parse_cell_ref(left)
    c2, r2 = parse_cell_ref(right)
    c_lo, c_hi = min(c1, c2), max(c1, c2)
    r_lo, r_hi = min(r1, r2), max(r1, r2)
    if (c_hi - c_lo + 1) * (r_hi - r_lo + 1) > 100_000:
        raise ValueError(f"Excel range exceeds 100,000 cells: {range_expr!r}")
    return [(c, r) for r in range(r_lo, r_hi + 1) for c in range(c_lo, c_hi + 1)]

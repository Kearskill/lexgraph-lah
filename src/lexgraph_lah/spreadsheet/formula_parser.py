"""Tokenizer, sheet-reference & comparison/arithmetic helpers for formula_eval."""

from __future__ import annotations

import re
from typing import Any

from lexgraph_lah.spreadsheet.formula_funcs import ZERO, to_decimal

_TOK_RE = re.compile(
    r"\s*(?:"
    r"(?P<QREF>'[^']+'!\$?[A-Z]{1,3}\$?[1-9][0-9]*(?::\$?[A-Z]{1,3}\$?[1-9][0-9]*)?)"
    r"|(?P<SREF>[A-Za-z0-9_]+!\$?[A-Z]{1,3}\$?[1-9][0-9]*(?::\$?[A-Z]{1,3}\$?[1-9][0-9]*)?)"
    r"|(?P<RANGE>\$?[A-Z]{1,3}\$?[1-9][0-9]*:\$?[A-Z]{1,3}\$?[1-9][0-9]*)"
    r"|(?P<CELL>\$?[A-Z]{1,3}\$?[1-9][0-9]*)"
    r"|(?P<STR>\"(?:[^\"]|\"\")*\")"
    r"|(?P<NUM>\d+(?:\.\d+)?)"
    r"|(?P<CMP><=|>=|<>|<|>|=)"
    r"|(?P<OP>[+\-*/^(),])"
    r"|(?P<IDENT>[A-Za-z_][A-Za-z0-9_]*)"
    r")"
)


def split_sheet_ref(raw: str, default_sheet: str) -> tuple[str, str]:
    """Splits optional `'Sheet Name'!A1:B2` into `(sheet_name, upper_coord)`."""
    if "!" not in raw:
        return default_sheet, raw.replace("$", "").upper()
    sh_part, coord_part = raw.split("!", 1)
    sh_clean = sh_part.strip()
    if sh_clean.startswith("'") and sh_clean.endswith("'"):
        sh_clean = sh_clean[1:-1].replace("''", "'")
    return sh_clean, coord_part.replace("$", "").upper()


def tokenize_formula(formula: str) -> list[tuple[str, str]]:
    """Tokenizes an Excel formula string safely without Python eval."""
    src = formula.lstrip()
    src = src.removeprefix("=")
    toks: list[tuple[str, str]] = []
    pos = 0
    while pos < len(src):
        m = _TOK_RE.match(src, pos)
        if not m or m.end() == pos:
            raise ValueError(f"Unexpected formula token near {src[pos : pos + 12]!r}")
        kind = m.lastgroup or ""
        toks.append((kind, m.group(kind)))
        pos = m.end()
    return toks


def apply_cmp(op: str, left: Any, right: Any) -> Any:
    for err in ("#CYCLE!", "#REF!"):
        if left == err or right == err:
            return err
    ld, rd = to_decimal(left), to_decimal(right)
    a: Any = ld if (ld is not None and rd is not None) else str(left or "")
    b: Any = rd if (ld is not None and rd is not None) else str(right or "")
    ops = {
        "=": a == b,
        "<>": a != b,
        "<": a < b,
        "<=": a <= b,
        ">": a > b,
        ">=": a >= b,
    }
    return ops[op]


def apply_binop(op: str, val: Any, rhs: Any) -> Any:
    for err in ("#CYCLE!", "#REF!"):
        if val == err or rhs == err:
            return err
    ld, rd = to_decimal(val) or ZERO, to_decimal(rhs) or ZERO
    if op == "+":
        return ld + rd
    if op == "-":
        return ld - rd
    if op == "*":
        return ld * rd
    if op == "/":
        if rd == ZERO:
            raise ZeroDivisionError
        return ld / rd
    return ld ** int(rd)

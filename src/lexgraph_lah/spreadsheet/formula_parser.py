"""Tokenizer, sheet-reference & comparison/arithmetic helpers for formula_eval."""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from decimal import Decimal, InvalidOperation
from typing import Any

from lexgraph_lah.spreadsheet.formula_funcs import (
    ZERO,
    eval_builtin_func,
    to_bool,
    to_decimal,
)

EXCEL_ERRORS: frozenset[str] = frozenset(
    {"#CYCLE!", "#REF!", "#DIV/0!", "#VALUE!", "#NUM!", "#NAME?", "#N/A"}
)

_TOK_RE = re.compile(
    r"\s*(?:"
    r"(?P<QREF>'(?:[^']|'')+'!\$?[A-Za-z]{1,3}\$?[1-9][0-9]*(?::\$?[A-Za-z]{1,3}\$?[1-9][0-9]*)?)"
    r"|(?P<SREF>[A-Za-z0-9_]+!\$?[A-Za-z]{1,3}\$?[1-9][0-9]*(?::\$?[A-Za-z]{1,3}\$?[1-9][0-9]*)?)"
    r"|(?P<RANGE>\$?[A-Za-z]{1,3}\$?[1-9][0-9]*:\$?[A-Za-z]{1,3}\$?[1-9][0-9]*)"
    r"|(?P<CELL>\$?[A-Za-z]{1,3}\$?[1-9][0-9]*)"
    r"|(?P<STR>\"(?:[^\"]|\"\")*\")"
    r"|(?P<NUM>\d+(?:\.\d+)?)"
    r"|(?P<CMP><=|>=|<>|<|>|=)"
    r"|(?P<OP>[+\-*/^(),])"
    r"|(?P<IDENT>[A-Za-z_][A-Za-z0-9_]*)"
    r")"
)


def first_excel_error(*vals: Any) -> str | None:
    """Returns the first Excel error marker among values/flat lists, if any."""
    for v in vals:
        if isinstance(v, str) and v in EXCEL_ERRORS:
            return v
        if isinstance(v, list):
            for item in v:
                if isinstance(item, str) and item in EXCEL_ERRORS:
                    return item
    return None


def skip_formula_arg(toks: list[tuple[str, str]], pos: int) -> int:
    """Advances `pos` past one parenthesized argument expression without evaluating it."""
    depth = 0
    while pos < len(toks):
        raw = toks[pos][1]
        if raw == "(":
            depth += 1
        elif raw == ")":
            if depth == 0:
                return pos
            depth -= 1
        elif raw == "," and depth == 0:
            return pos
        pos += 1
    return pos


def eval_func_call(
    up: str,
    toks: list[tuple[str, str]],
    idx: list[int],
    parse_cmp: Callable[[], Any],
) -> Any:
    """Evaluates a formula function call, keeping `IF` branch evaluation lazy."""

    def _peek() -> tuple[str, str] | None:
        return toks[idx[0]] if idx[0] < len(toks) else None

    if up == "IF":
        cond_v = parse_cmp() if (t := _peek()) and t[1] != ")" else False
        if isinstance(cond_v, str) and cond_v in EXCEL_ERRORS:
            out: Any = cond_v
        else:
            take_true = to_bool(cond_v)
            out = False
            if (t := _peek()) and t[1] == ",":
                idx[0] += 1
                if take_true:
                    out = parse_cmp()
                else:
                    idx[0] = skip_formula_arg(toks, idx[0])
                    if (t2 := _peek()) and t2[1] == ",":
                        idx[0] += 1
                        out = parse_cmp()
        while (t := _peek()) and t[1] != ")":
            if t[1] == ",":
                idx[0] += 1
            idx[0] = skip_formula_arg(toks, idx[0])
        if (t := _peek()) and t[1] == ")":
            idx[0] += 1
        return out
    args: list[Any] = []
    grids: list[list[list[Any]] | None] = []
    while (t := _peek()) and t[1] != ")":
        av = parse_cmp()
        if isinstance(av, tuple) and len(av) == 2 and isinstance(av[0], list):
            args.append(av[0])
            grids.append(av[1])
        else:
            args.append(av)
            grids.append(None)
        if (t2 := _peek()) and t2[1] == ",":
            idx[0] += 1
    if (t := _peek()) and t[1] == ")":
        idx[0] += 1
    return eval_builtin_func(up, args, grids)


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
    src = formula.strip().removeprefix("=").strip()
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
    if (err := first_excel_error(left, right)) is not None:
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
    if (err := first_excel_error(val, rhs)) is not None:
        return err
    ld = ZERO if val is None else to_decimal(val)
    rd = ZERO if rhs is None else to_decimal(rhs)
    if ld is None or rd is None:
        return "#VALUE!"
    try:
        if op == "+":
            res = ld + rd
        elif op == "-":
            res = ld - rd
        elif op == "*":
            res = ld * rd
        elif op == "/":
            if rd == ZERO:
                raise ZeroDivisionError
            res = ld / rd
        elif op == "^":
            if ld == ZERO and rd == ZERO:
                return "#NUM!"
            if ld == ZERO and rd < ZERO:
                raise ZeroDivisionError
            if rd == int(rd):
                exp_i = int(rd)
                if abs(exp_i) > 10_000:
                    return "#NUM!"
                res = ld**exp_i
            else:
                if ld < ZERO:
                    return "#NUM!"
                fval = float(ld) ** float(rd)
                if not math.isfinite(fval):
                    return "#NUM!"
                res = Decimal(str(fval))
        else:
            return "#VALUE!"
    except (InvalidOperation, OverflowError, ValueError):
        return "#NUM!"
    return res if res.is_finite() else "#NUM!"

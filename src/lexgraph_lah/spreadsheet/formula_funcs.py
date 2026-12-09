"""Pure-Decimal deterministic spreadsheet function evaluator (no eval)."""

from __future__ import annotations

import operator
import re
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any

ZERO = Decimal(0)
CellVal = Decimal | str | bool | None
_ERRS = frozenset({"#CYCLE!", "#REF!", "#DIV/0!", "#VALUE!", "#NUM!", "#NAME?", "#N/A"})
_CMP_OPS = {
    ">=": operator.ge,
    "<=": operator.le,
    "<>": operator.ne,
    ">": operator.gt,
    "<": operator.lt,
    "=": operator.eq,
}


def to_decimal(val: Any) -> Decimal | None:
    if isinstance(val, bool):
        return Decimal(1) if val else ZERO
    if isinstance(val, Decimal):
        return val if val.is_finite() else None
    if isinstance(val, int):
        return Decimal(val)
    if isinstance(val, str):
        s = val.strip()
        if not s or s.startswith("#"):
            return None
        try:
            d = Decimal(s.replace(",", ""))
            return d if d.is_finite() else None
        except InvalidOperation:
            return None
    return None


def to_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, Decimal):
        return val != ZERO
    if isinstance(val, str):
        return val.strip().upper() not in {"", "FALSE", "0"}
    return bool(val)


def _flatten_nums(args: list[Any]) -> list[Decimal]:
    out: list[Decimal] = []
    for a in args:
        if isinstance(a, list):
            for item in a:
                if (d := to_decimal(item)) is not None:
                    out.append(d)
        elif (d := to_decimal(a)) is not None:
            out.append(d)
    return out


def _flatten_all(arg: Any) -> list[Any]:
    return list(arg) if isinstance(arg, list) else [arg]


def match_criteria(val: Any, criteria: Any) -> bool:
    if isinstance(criteria, str):
        cs = criteria.strip()
        for op, cmp_fn in _CMP_OPS.items():
            if cs.startswith(op):
                rhs_s = cs[len(op) :].strip()
                rhs_d, lhs_d = to_decimal(rhs_s), to_decimal(val)
                if rhs_d is not None and lhs_d is not None:
                    return bool(cmp_fn(lhs_d, rhs_d))
                lhs_s = "" if val is None else str(val).strip().lower()
                return bool(cmp_fn(lhs_s, rhs_s.lower()))
        if "*" in cs or "?" in cs:
            pat = re.escape(cs).replace(r"\*", ".*").replace(r"\?", ".")
            txt = "" if val is None else str(val)
            return re.fullmatch(pat, txt, re.IGNORECASE | re.DOTALL) is not None
        c_dec = to_decimal(cs)
        v_dec = to_decimal(val)
        if c_dec is not None and v_dec is not None:
            return v_dec == c_dec
        return ("" if val is None else str(val)).strip().lower() == cs.lower()
    c_dec = to_decimal(criteria)
    v_dec = to_decimal(val)
    if c_dec is not None and v_dec is not None:
        return v_dec == c_dec
    return val == criteria


def _first_err(args: list[Any]) -> str | None:
    for a in args:
        if isinstance(a, str) and a in _ERRS:
            return a
        if isinstance(a, list):
            for x in a:
                if isinstance(x, str) and x in _ERRS:
                    return x
    return None


def eval_builtin_func(
    name: str, args: list[Any], grid_args: list[list[list[Any]] | None]
) -> CellVal:
    fn = name.upper()
    if fn in {"SUM", "AVERAGE", "MIN", "MAX", "ABS", "ROUND", "AND", "OR"} and (
        err := _first_err(args)
    ):
        return err
    if fn == "SUM":
        return sum(_flatten_nums(args), ZERO)
    if fn == "AVERAGE":
        nums = _flatten_nums(args)
        return sum(nums, ZERO) / Decimal(len(nums)) if nums else "#DIV/0!"
    if fn == "MIN":
        nums = _flatten_nums(args)
        return min(nums) if nums else ZERO
    if fn == "MAX":
        nums = _flatten_nums(args)
        return max(nums) if nums else ZERO
    if fn == "ABS":
        d = to_decimal(args[0]) if args else None
        return abs(d) if d is not None else "#VALUE!"
    if fn == "ROUND":
        d = to_decimal(args[0]) if args else None
        dg_dec = to_decimal(args[1]) if len(args) > 1 else ZERO
        if d is None or dg_dec is None:
            return "#VALUE!"
        digits = int(dg_dec)
        if abs(digits) > 28:
            return "#NUM!"
        q = Decimal(1).scaleb(-digits) if digits >= 0 else Decimal(10) ** (-digits)
        try:
            return d.quantize(q, rounding=ROUND_HALF_UP)
        except InvalidOperation:
            return "#NUM!"
    if fn == "IF":
        cond = to_bool(args[0]) if args else False
        return (
            args[1] if cond and len(args) > 1 else (args[2] if len(args) > 2 else False)
        )
    if fn == "AND":
        vals = [x for a in args for x in _flatten_all(a) if x is not None]
        return all(to_bool(v) for v in vals) if vals else False
    if fn == "OR":
        vals = [x for a in args for x in _flatten_all(a) if x is not None]
        return any(to_bool(v) for v in vals)
    if fn == "COUNTIF" and len(args) >= 2:
        return Decimal(
            sum(1 for v in _flatten_all(args[0]) if match_criteria(v, args[1]))
        )
    if fn == "SUMIF" and len(args) >= 2:
        crit_vals = _flatten_all(args[0])
        sum_vals = _flatten_all(args[2]) if len(args) > 2 else crit_vals
        total = ZERO
        for idx, cv in enumerate(crit_vals):
            if idx < len(sum_vals) and match_criteria(cv, args[1]):
                if isinstance(sum_vals[idx], str) and sum_vals[idx] in _ERRS:
                    return str(sum_vals[idx])
                if (d := to_decimal(sum_vals[idx])) is not None:
                    total += d
        return total
    if fn == "VLOOKUP" and len(args) >= 3 and grid_args[1] is not None:
        if isinstance(args[0], str) and args[0] in _ERRS:
            return args[0]
        key, table = args[0], grid_args[1]
        col_d = to_decimal(args[2])
        if col_d is None:
            return "#VALUE!"
        col_idx = int(col_d)
        exact = not to_bool(args[3]) if len(args) > 3 else True
        if col_idx < 1:
            return "#VALUE!"
        if table and col_idx > len(table[0]):
            return "#REF!"
        if exact:
            for row in table:
                if row and match_criteria(row[0], key):
                    return row[col_idx - 1]
            return "#N/A"
        best: CellVal = "#N/A"
        k_dec = to_decimal(key)
        for row in table:
            r0 = to_decimal(row[0]) if row else None
            if k_dec is not None and r0 is not None and r0 <= k_dec:
                best = row[col_idx - 1]
        return best
    return "#NAME?"

"""Pure-Decimal deterministic spreadsheet function evaluator (no eval)."""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any

ZERO = Decimal(0)
CellVal = Decimal | str | bool | None


def to_decimal(val: Any) -> Decimal | None:
    if isinstance(val, bool):
        return Decimal(1) if val else ZERO
    if isinstance(val, Decimal):
        return val
    if isinstance(val, int):
        return Decimal(val)
    if isinstance(val, str):
        s = val.strip()
        if not s or s.startswith("#"):
            return None
        try:
            return Decimal(s.replace(",", ""))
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
        for op in ("<>", ">=", "<=", ">", "<", "="):
            if cs.startswith(op):
                rhs_s = cs[len(op) :].strip()
                rhs_d = to_decimal(rhs_s)
                lhs_d = to_decimal(val)
                if rhs_d is not None and lhs_d is not None:
                    if op == ">":
                        return lhs_d > rhs_d
                    if op == ">=":
                        return lhs_d >= rhs_d
                    if op == "<":
                        return lhs_d < rhs_d
                    if op == "<=":
                        return lhs_d <= rhs_d
                    if op == "<>":
                        return lhs_d != rhs_d
                    return lhs_d == rhs_d
                lhs_s = "" if val is None else str(val).strip().lower()
                rhs_l = rhs_s.lower()
                return lhs_s != rhs_l if op == "<>" else lhs_s == rhs_l
        if "*" in cs:
            pat = cs.lower().replace("*", "")
            return pat in str(val or "").lower()
        c_dec = to_decimal(cs)
        v_dec = to_decimal(val)
        if c_dec is not None and v_dec is not None:
            return v_dec == c_dec
        return str(val or "").strip().lower() == cs.lower()
    c_dec = to_decimal(criteria)
    v_dec = to_decimal(val)
    if c_dec is not None and v_dec is not None:
        return v_dec == c_dec
    return val == criteria


def eval_builtin_func(
    name: str, args: list[Any], grid_args: list[list[list[Any]] | None]
) -> CellVal:
    fn = name.upper()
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
        digits = int(to_decimal(args[1]) or 0) if len(args) > 1 else 0
        if d is None:
            return "#VALUE!"
        q = Decimal(1).scaleb(-digits) if digits >= 0 else Decimal(10) ** (-digits)
        return d.quantize(q, rounding=ROUND_HALF_UP)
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
            if (
                idx < len(sum_vals)
                and match_criteria(cv, args[1])
                and (d := to_decimal(sum_vals[idx])) is not None
            ):
                total += d
        return total
    if fn == "VLOOKUP" and len(args) >= 3 and grid_args[1] is not None:
        key = args[0]
        table = grid_args[1]
        col_idx = int(to_decimal(args[2]) or 1)
        exact = not to_bool(args[3]) if len(args) > 3 else True
        if col_idx < 1 or (table and col_idx > len(table[0])):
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

"""Recursive-descent formula evaluator with O(V+E) cycle detection & cross-sheet refs."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, cast

from lexgraph_lah.spreadsheet.formula_funcs import (
    CellVal,
    eval_builtin_func,
    to_decimal,
)
from lexgraph_lah.spreadsheet.formula_parser import (
    apply_binop,
    apply_cmp,
    split_sheet_ref,
    tokenize_formula,
)
from lexgraph_lah.spreadsheet.xlsx_parser import (
    ParsedWorkbook,
    index_to_col_letters,
    parse_cell_ref,
)


@dataclass(slots=True)
class EvaluatedWorkbook:
    """Workbook holding evaluated `(sheet_name, cell_ref)` scalar values and errors."""

    workbook: ParsedWorkbook
    values: dict[tuple[str, str], CellVal] = field(default_factory=dict)


class _Evaluator:
    def __init__(self, wb: ParsedWorkbook) -> None:
        self.wb = wb
        self.cache: dict[tuple[str, str], CellVal] = {}
        self.visiting: set[tuple[str, str]] = set()

    def eval_cell(self, sheet_name: str, ref: str) -> CellVal:
        sh = self.wb.sheets.get(sheet_name)
        if sh is None:
            return "#REF!"
        norm_ref = ref.replace("$", "").upper()
        key = (sheet_name, norm_ref)
        if key in self.cache:
            return self.cache[key]
        if key in self.visiting:
            return "#CYCLE!"
        cell = sh.cells.get(norm_ref)
        if cell is None:
            return None
        if not cell.formula:
            self.cache[key] = cell.raw_value
            return cell.raw_value
        self.visiting.add(key)
        try:
            val = self._eval_expr(sheet_name, cell.formula)
        except ZeroDivisionError:
            val = "#DIV/0!"
        except ValueError:
            val = "#REF!"
        finally:
            self.visiting.discard(key)
        self.cache[key] = val
        return val

    def _eval_range(
        self, sheet_name: str, range_str: str
    ) -> tuple[list[CellVal], list[list[CellVal]]]:
        if sheet_name not in self.wb.sheets:
            raise ValueError("Missing sheet")
        left, right = range_str.split(":", 1)
        c1, r1 = parse_cell_ref(left)
        c2, r2 = parse_cell_ref(right)
        flat: list[CellVal] = []
        grid: list[list[CellVal]] = []
        for r in range(min(r1, r2), max(r1, r2) + 1):
            row_vals: list[CellVal] = []
            for c in range(min(c1, c2), max(c1, c2) + 1):
                v = self.eval_cell(sheet_name, f"{index_to_col_letters(c)}{r}")
                if v == "#CYCLE!":
                    raise ValueError("Cycle")
                row_vals.append(v)
                flat.append(v)
            grid.append(row_vals)
        return flat, grid

    def _eval_expr(self, sheet: str, formula: str) -> CellVal:
        toks = tokenize_formula(formula)
        idx = [0]

        def peek() -> tuple[str, str] | None:
            return toks[idx[0]] if idx[0] < len(toks) else None

        def consume() -> tuple[str, str]:
            t = toks[idx[0]]
            idx[0] += 1
            return t

        def parse_cmp() -> Any:
            left = parse_add()
            while (t := peek()) and t[0] == "CMP":
                left = apply_cmp(consume()[1], left, parse_add())
            return left

        def parse_add() -> Any:
            val = parse_mul()
            while (t := peek()) and t[1] in {"+", "-"}:
                val = apply_binop(consume()[1], val, parse_mul())
            return val

        def parse_mul() -> Any:
            val = parse_unary()
            while (t := peek()) and t[1] in {"*", "/", "^"}:
                val = apply_binop(consume()[1], val, parse_unary())
            return val

        def parse_unary() -> Any:
            if (t := peek()) and t[1] in {"+", "-"}:
                op = consume()[1]
                sub = parse_unary()
                if isinstance(sub, Decimal):
                    return -sub if op == "-" else sub
                d = to_decimal(sub)
                return (-d if op == "-" else d) if d is not None else sub
            return parse_atom()

        def parse_atom() -> Any:
            t = peek()
            if t is None:
                return None
            kind, raw = consume()
            if kind == "NUM":
                return Decimal(raw)
            if kind == "STR":
                return raw[1:-1].replace('""', '"')
            if kind in {"QREF", "SREF", "RANGE", "CELL"}:
                sh_name, coord = split_sheet_ref(raw, sheet)
                return (
                    self._eval_range(sh_name, coord)
                    if ":" in coord
                    else self.eval_cell(sh_name, coord)
                )
            if kind == "OP" and raw == "(":
                val = parse_cmp()
                if peek() and peek()[1] == ")":  # type: ignore[index]
                    consume()
                return val
            if kind == "IDENT":
                up = raw.upper()
                if up in {"TRUE", "FALSE"} and not (peek() and peek()[1] == "("):  # type: ignore[index]
                    return up == "TRUE"
                if peek() and peek()[1] == "(":  # type: ignore[index]
                    consume()
                    args: list[Any] = []
                    grids: list[list[list[Any]] | None] = []
                    while peek() and peek()[1] != ")":  # type: ignore[index]
                        av = parse_cmp()
                        if (
                            isinstance(av, tuple)
                            and len(av) == 2
                            and isinstance(av[0], list)
                        ):
                            args.append(av[0])
                            grids.append(av[1])
                        else:
                            args.append(av)
                            grids.append(None)
                        if peek() and peek()[1] == ",":  # type: ignore[index]
                            consume()
                    if peek() and peek()[1] == ")":  # type: ignore[index]
                        consume()
                    for err in ("#CYCLE!", "#REF!"):
                        if any(a == err for a in args):
                            return err
                    return eval_builtin_func(up, args, grids)
            return None

        res = parse_cmp()
        if isinstance(res, tuple) and len(res) == 2 and isinstance(res[0], list):
            return cast(CellVal, res[0][0] if res[0] else None)
        return cast(CellVal, res)


def evaluate_workbook_formulas(wb: ParsedWorkbook) -> EvaluatedWorkbook:
    """Evaluates all formulas across `ParsedWorkbook` using pure Decimal arithmetic."""
    evaluator = _Evaluator(wb)
    values: dict[tuple[str, str], CellVal] = {}
    for sname, sheet in wb.sheets.items():
        for ref in sheet.cells:
            values[(sname, ref)] = evaluator.eval_cell(sname, ref)
    return EvaluatedWorkbook(workbook=wb, values=values)

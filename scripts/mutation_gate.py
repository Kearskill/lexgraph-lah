"""Deterministic AST mutation gate (`>= 92.0%` kill rate)."""

from __future__ import annotations

import argparse
import ast
import importlib.abc
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parent.parent
_SPECS: tuple[tuple[str, str], ...] = (
    ("exposure.stamp_duty", "test_exposure_solver.py"),
    ("exposure.witnesses", "test_exposure_solver.py"),
    ("spreadsheet.xlsx_coords", "test_xlsx_engine.py"),
    ("spreadsheet.xlsx_columns", "test_xlsx_schedules.py"),
    ("spreadsheet.xlsx_credit_check", "test_xlsx_schedules.py"),
    ("spreadsheet.xlsx_trap_rules", "test_xlsx_schedules.py"),
    ("spreadsheet.xlsx_trap_sheet_checks", "test_xlsx_schedules.py"),
    ("runtime.calendar_my", "test_obligation_runtime.py"),
    ("runtime.automaton", "test_obligation_runtime.py"),
    ("lsp.protocol", "test_lsp_server.py"),
    ("lsp.actions", "test_lsp_server.py"),
)
_UNCHANGED = -1
_CMP: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Lt: ast.LtE,
    ast.LtE: ast.Lt,
    ast.Gt: ast.GtE,
    ast.GtE: ast.Gt,
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
}


def _iter_fn_nodes(tree: ast.AST) -> list[tuple[ast.AST, str]]:
    nodes: list[tuple[ast.AST, str]] = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for n in ast.walk(fn):
            if (
                isinstance(n, ast.Compare)
                and len(n.ops) == 1
                and type(n.ops[0]) in _CMP
            ):
                nodes.append((n, f"L{n.lineno}:cmp:{type(n.ops[0]).__name__}"))
            elif isinstance(n, ast.BoolOp) and isinstance(n.op, (ast.And, ast.Or)):
                nodes.append((n, f"L{n.lineno}:bool:{type(n.op).__name__}"))
            elif isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Sub)):
                bad = (
                    isinstance(n.left, ast.JoinedStr)
                    or isinstance(n.right, ast.JoinedStr)
                    or any(
                        isinstance(x, ast.Constant) and isinstance(x.value, str)
                        for x in (n.left, n.right)
                    )
                )
                if not bad:
                    nodes.append((n, f"L{n.lineno}:bin:{type(n.op).__name__}"))
    return nodes


def _mutate_tree(tree: ast.AST, idx: int) -> ast.AST:
    if idx == _UNCHANGED:
        return tree
    n = _iter_fn_nodes(tree)[idx][0]
    if isinstance(n, ast.Compare):
        n.ops[0] = _CMP[type(n.ops[0])]()
    elif isinstance(n, ast.BoolOp):
        n.op = ast.Or() if isinstance(n.op, ast.And) else ast.And()
    elif isinstance(n, ast.BinOp):
        n.op = ast.Sub() if isinstance(n.op, ast.Add) else ast.Add()
    return ast.fix_missing_locations(tree)


class _MutantFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, mod: str, code: object, origin: str) -> None:
        self._mod, self._code, self._origin = mod, code, origin

    def find_spec(
        self, fullname: str, path: object = None, target: ModuleType | None = None
    ) -> importlib.machinery.ModuleSpec | None:
        if fullname != self._mod:
            return None
        return importlib.util.spec_from_loader(fullname, self, origin=self._origin)

    def create_module(self, spec: importlib.machinery.ModuleSpec) -> ModuleType | None:
        return None

    def exec_module(self, module: ModuleType) -> None:
        module.__file__ = self._origin
        exec(self._code, module.__dict__)  # type: ignore[arg-type]  # noqa: S102


def _run_child(mod: str, src_rel: str, idx: int, test_rel: str) -> int:
    src = ROOT / src_rel
    tree = ast.parse(src.read_text(encoding="utf-8"), filename=str(src))
    code = compile(_mutate_tree(tree, idx), str(src), "exec")
    sys.meta_path.insert(0, _MutantFinder(mod, code, str(src)))
    import pytest

    return int(
        pytest.main(["-q", "-x", "--no-header", "--tb=no", str(ROOT / test_rel)])
    )


def _probe(task: tuple[str, str, int, str, str]) -> tuple[str, str, str]:
    mod, src_rel, idx, lbl, test_rel = task
    cmd = [sys.executable, __file__, "--child", mod, src_rel, str(idx), test_rel]
    try:
        proc = subprocess.run(
            cmd, cwd=ROOT, capture_output=True, timeout=20, check=False
        )
        return ("KILLED" if proc.returncode != 0 else "SURVIVED", src_rel, lbl)
    except subprocess.TimeoutExpired:
        return ("TIMEOUT", src_rel, lbl)


def _get_targets(suite: str) -> list[tuple[str, str, str]]:
    specs = list(_SPECS) if suite in {"v2", "all"} else []
    for k, mod_n, attr in (
        ("archeology", "tests.property.archeology_mutants", "ARCHEOLOGY_SPECS"),
        ("v21", "tests.property.v21_mutants", "V21_SPECS"),
    ):
        if suite in {k, "all"}:
            sys.path.insert(0, str(ROOT))
            specs.extend(getattr(__import__(mod_n, fromlist=[attr]), attr))
    return [
        (
            f"lexgraph_lah.{m}",
            f"src/lexgraph_lah/{m.replace('.', '/')}.py",
            f"tests/{t}",
        )
        for m, t in specs
    ]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mutation_gate")
    ap.add_argument("--child", nargs=4, default=None)
    ap.add_argument("--threshold", type=float, default=92.0)
    ap.add_argument(
        "--suite", choices=("v2", "v21", "archeology", "all"), default="all"
    )
    ap.add_argument("--json-out", type=Path, default=None)
    args = ap.parse_args(argv)
    if args.child:
        mod, src_rel, idx, test_rel = args.child
        return _run_child(mod, src_rel, int(idx), test_rel)
    targets = _get_targets(args.suite)
    tasks = [
        (m, s, i, lbl, t)
        for m, s, t in targets
        for i, (_, lbl) in enumerate(
            _iter_fn_nodes(ast.parse((ROOT / s).read_text("utf-8")))
        )
    ]
    killed = timeout = 0
    survivors: list[str] = []
    with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as pool:
        # A test that fails on the unchanged code would "kill" every mutant.
        unchanged = {t: (m, s, _UNCHANGED, t, t) for m, s, t in targets}.values()
        if broken := [t for r, _, t in pool.map(_probe, unchanged) if r != "SURVIVED"]:
            print(f"MUTATION GATE: tests fail without any mutation: {broken}")
            return 1
        for res, s_rel, lbl in (
            f.result() for f in as_completed([pool.submit(_probe, t) for t in tasks])
        ):
            if res == "KILLED":
                killed += 1
            elif res == "TIMEOUT":
                timeout += 1
            else:
                survivors.append(f"{s_rel}:{lbl}")
    total, survived = len(tasks), len(survivors)
    rate = round((killed / max(1, total)) * 100.0, 2)
    print(
        f"MUTATION GATE: killed={killed} survived={survived} timeout={timeout} total={total} rate={rate:.2f}%"
    )
    for s in sorted(survivors):
        print(f"  SURVIVED: {s}")
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        out = {"killed": killed, "survived": survived, "timeout": timeout}
        out |= {"total": total, "kill_rate_pct": rate, "survivors": sorted(survivors)}
        args.json_out.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    return 0 if rate >= args.threshold else 1


if __name__ == "__main__":
    raise SystemExit(main())

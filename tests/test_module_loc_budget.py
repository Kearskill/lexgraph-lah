"""Enforces the strict < 200 LOC ceiling across all v2.0.0 subsystems and mutation gate."""

from __future__ import annotations

from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_V2_PACKAGES: tuple[str, ...] = (
    "src/lexgraph_lah/exposure",
    "src/lexgraph_lah/spreadsheet",
    "src/lexgraph_lah/runtime",
    "src/lexgraph_lah/lsp",
    "src/lexgraph_lah/pareto",
    "src/lexgraph_lah/myinvois",
)
_V2_EXACT_MODULES: tuple[str, ...] = (
    "src/lexgraph_lah/api/v2_routes.py",
    "src/lexgraph_lah/api/v2_xlsx_routes.py",
    "src/lexgraph_lah/cli/v2_commands.py",
    "src/lexgraph_lah/cli/v2_exposure_cli.py",
    "src/lexgraph_lah/mcp/v2_schemas.py",
    "src/lexgraph_lah/mcp/v2_tools.py",
    "src/lexgraph_lah/attestation/merkle.py",
    "src/lexgraph_lah/attestation/merkle_verify.py",
    "src/lexgraph_lah/api/v21_routes.py",
    "src/lexgraph_lah/cli/v21_commands.py",
    "src/lexgraph_lah/mcp/v21_schemas.py",
    "src/lexgraph_lah/mcp/v21_tools.py",
    "evals/scenarios_v21.py",
    "evals/v21_checks.py",
    "evals/v21_myinvois.py",
    "evals/v21_runner.py",
    "scripts/mutation_gate.py",
)


def test_v2_modules_strictly_below_200_loc() -> None:
    violations: list[str] = []
    checked = 0

    for pkg_rel in _V2_PACKAGES:
        pkg_dir = _REPO_ROOT / pkg_rel
        if not pkg_dir.is_dir():
            continue
        for py_path in sorted(pkg_dir.glob("*.py")):
            checked += 1
            loc = len(py_path.read_text(encoding="utf-8").splitlines())
            if loc >= 200:
                violations.append(
                    f"{py_path.relative_to(_REPO_ROOT)}: {loc} LOC (>= 200)"
                )

    for mod_rel in _V2_EXACT_MODULES:
        mod_path = _REPO_ROOT / mod_rel
        if not mod_path.is_file():
            continue
        checked += 1
        loc = len(mod_path.read_text(encoding="utf-8").splitlines())
        if loc >= 200:
            violations.append(f"{mod_rel}: {loc} LOC (>= 200)")

    assert checked >= 1, "Expected at least one v2.0.0 module to verify."
    assert violations == [], f"Modules exceeding strict < 200 LOC ceiling: {violations}"

"""Runs the scripts of our pages under Node, outside a browser."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

_HERE = Path(__file__).parent
_UI = _HERE.parent / "src" / "lexgraph_lah" / "ui"
_NODE = shutil.which("node")


@pytest.mark.skipif(_NODE is None, reason="Node is not installed")
@pytest.mark.parametrize(
    ("test_file", "script"), [("workbench_test.js", _UI / "workbench.js")]
)
def test_page_script(test_file: str, script: Path) -> None:
    run = subprocess.run(
        [str(_NODE), str(_HERE / "js" / test_file), str(script)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert run.returncode == 0, run.stderr or run.stdout

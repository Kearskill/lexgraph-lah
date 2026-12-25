"""Runs the scripts of our pages under Node, outside a browser."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

_HERE = Path(__file__).parent
_UI = _HERE.parent / "src" / "lexgraph_lah" / "ui"
_NODE = shutil.which("node")


@pytest.mark.skipif(_NODE is None, reason="Node is not installed")
@pytest.mark.parametrize(
    ("test_file", "scripts"),
    [
        ("workbench_test.js", ["workbench.js"]),
        ("word_bridge_test.js", ["word_addin/word_bridge.js"]),
        ("taskpane_test.js", ["word_addin/word_bridge.js", "word_addin/taskpane.js"]),
    ],
)
def test_page_script(test_file: str, scripts: list[str]) -> None:
    run = subprocess.run(
        [
            str(_NODE),
            str(_HERE / "js" / test_file),
            *(str(_UI / script) for script in scripts),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert run.returncode == 0, run.stderr or run.stdout


@pytest.mark.parametrize("script", sorted(_UI.rglob("*.js")), ids=lambda p: p.name)
def test_no_value_stands_between_quotes_in_a_handler(script: Path) -> None:
    """`onclick="show('${id}')"` runs whatever the id holds, even if it was escaped."""
    source = script.read_text(encoding="utf-8")
    assert re.findall(r"""\bon[a-z]+="[^"\n]*'\$\{[^\n]{0,60}""", source) == []

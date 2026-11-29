"""Capture high-resolution golden UI preview screenshots across all workbench & Word views."""

from __future__ import annotations

import sys

from scripts.visual_regression import main as visual_regression_main


def capture_all() -> None:
    """Delegates golden UI preview generation to `scripts.visual_regression --update-baselines`."""
    code = visual_regression_main(["--update-baselines", *sys.argv[1:]])
    if code != 0:
        raise SystemExit(code)


if __name__ == "__main__":
    capture_all()

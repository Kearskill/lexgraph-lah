"""Documentation hygiene & Markdown integrity regression tests."""

from __future__ import annotations

import re
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_INLINE_CODE_RE = re.compile(r"`([^`]+)`")
_UNESCAPED_PIPE_RE = re.compile(r"(?<!\\)\|")
_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _iter_doc_files() -> list[Path]:
    top_level = [
        _REPO_ROOT / name
        for name in ("README.md", "CHANGELOG.md", "SECURITY.md", "CONTRIBUTING.md")
        if (_REPO_ROOT / name).is_file()
    ]
    docs_files = sorted((_REPO_ROOT / "docs").glob("*.md"))
    return [*top_level, *docs_files]


def _iter_non_fenced_lines(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    in_fence = False
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append((line_no, line))
    return out


def test_markdown_tables_have_no_unescaped_pipes_in_inline_code() -> None:
    violations: list[str] = []
    for md_path in _iter_doc_files():
        for line_no, line in _iter_non_fenced_lines(
            md_path.read_text(encoding="utf-8")
        ):
            if not line.lstrip().startswith("|"):
                continue
            for match in _INLINE_CODE_RE.finditer(line):
                span = match.group(1)
                if _UNESCAPED_PIPE_RE.search(span):
                    rel = md_path.relative_to(_REPO_ROOT)
                    violations.append(f"{rel}:{line_no}: `{span}`")
    assert violations == [], f"Unescaped pipes inside table code spans: {violations}"


def test_markdown_relative_links_resolve() -> None:
    broken: list[str] = []
    for md_path in _iter_doc_files():
        for line_no, line in _iter_non_fenced_lines(
            md_path.read_text(encoding="utf-8")
        ):
            for match in _MD_LINK_RE.finditer(line):
                href = match.group(1).strip().strip("<>")
                if not href or href.startswith(
                    ("http://", "https://", "mailto:", "#", "file:///")
                ):
                    continue
                target_part = href.split("#", 1)[0]
                if not target_part:
                    continue
                resolved = (md_path.parent / target_part).resolve()
                if not resolved.exists():
                    rel = md_path.relative_to(_REPO_ROOT)
                    broken.append(f"{rel}:{line_no}: {href}")
    assert broken == [], f"Broken relative Markdown links: {broken}"


def test_redundant_documentation_dir_removed() -> None:
    assert not (_REPO_ROOT / "documentation").exists()

"""Template assembler and static asset loader for the Word Add-in."""

from __future__ import annotations

from functools import lru_cache
from html import escape as html_escape
from pathlib import Path

from lexgraph_lah.config import settings

_WORD_ADDIN_DIR = Path(__file__).resolve().parent
_UI_ROOT_DIR = _WORD_ADDIN_DIR.parent
_ASSETS_DIR = _WORD_ADDIN_DIR / "assets"

WORD_ADDIN_ASSETS: frozenset[str] = frozenset(
    {"icon-16.png", "icon-32.png", "icon-64.png", "icon-80.png"}
)


@lru_cache(maxsize=16)
def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


@lru_cache(maxsize=8)
def read_word_addin_asset(asset_name: str) -> bytes | None:
    """Safely reads an allowlisted Word Add-in PNG asset from disk."""
    clean = (asset_name or "").strip()
    if clean not in WORD_ADDIN_ASSETS:
        return None
    target = (_ASSETS_DIR / clean).resolve()
    if target.parent != _ASSETS_DIR.resolve() or not target.is_file():
        return None
    return target.read_bytes()


def normalize_public_base_url(base_url: str | None = None) -> str:
    """Normalizes `LEXGRAPH_PUBLIC_BASE_URL` or explicit host base URL without trailing slash."""
    raw = (
        base_url or settings.lexgraph_public_base_url or "https://localhost:8000"
    ).strip()
    return raw.rstrip("/")


def render_manifest_xml(base_url: str | None = None) -> str:
    """Renders the Office TaskPaneApp `manifest.xml` templated with the target HTTPS base URL."""
    template = _read_text(_WORD_ADDIN_DIR / "manifest.xml")
    resolved_base = html_escape(normalize_public_base_url(base_url), quote=True)
    return template.replace("{{BASE_URL}}", resolved_base)


@lru_cache(maxsize=4)
def render_taskpane_html(
    *,
    simulator_mode: bool = False,
    visual_test: bool = False,
) -> str:
    """
    Renders the compact 350px Institutional Word Task Pane reusing `tokens.css`.
    Omits external Office.js CDN script in simulator or visual-test mode so
    `MockOfficeHost` binds deterministically with zero external network flake.
    """
    html_tpl = _read_text(_WORD_ADDIN_DIR / "taskpane.html")
    tokens_css = _read_text(_UI_ROOT_DIR / "tokens.css")
    taskpane_css = _read_text(_WORD_ADDIN_DIR / "taskpane.css")
    word_bridge_js = _read_text(_WORD_ADDIN_DIR / "word_bridge.js")
    taskpane_js = _read_text(_WORD_ADDIN_DIR / "taskpane.js")

    office_script_tag = (
        ""
        if (simulator_mode or visual_test)
        else '<script src="https://appsforoffice.microsoft.com/lib/1/hosted/office.js"></script>'
    )
    return (
        html_tpl.replace("{{TOKENS_CSS}}", tokens_css)
        .replace("{{TASKPANE_CSS}}", taskpane_css)
        .replace("{{OFFICE_SCRIPT_TAG}}", office_script_tag)
        .replace("{{WORD_BRIDGE_JS}}", word_bridge_js)
        .replace("{{TASKPANE_JS}}", taskpane_js)
        .replace("{{SIMULATOR_FLAG}}", "1" if simulator_mode else "0")
    )


@lru_cache(maxsize=2)
def render_simulator_html(*, visual_test: bool = False) -> str:
    """Renders the split-screen Interactive Microsoft Word Simulator + Task Pane harness."""
    html_tpl = _read_text(_WORD_ADDIN_DIR / "simulator.html")
    tokens_css = _read_text(_UI_ROOT_DIR / "tokens.css")
    simulator_css = _read_text(_WORD_ADDIN_DIR / "simulator.css")
    simulator_js = _read_text(_WORD_ADDIN_DIR / "simulator.js")
    visual_qs = "&visual_test=1" if visual_test else ""

    return (
        html_tpl.replace("{{TOKENS_CSS}}", tokens_css)
        .replace("{{SIMULATOR_CSS}}", simulator_css)
        .replace("{{SIMULATOR_JS}}", simulator_js)
        .replace("{{VISUAL_TEST_QS}}", visual_qs)
    )

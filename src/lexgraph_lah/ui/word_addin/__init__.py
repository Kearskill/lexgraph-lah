"""Zero-bloat Microsoft Word Add-in (Office.js Task Pane, Manifest & Simulator)."""

from lexgraph_lah.ui.word_addin.render import (
    WORD_ADDIN_ASSETS,
    read_word_addin_asset,
    render_manifest_xml,
    render_simulator_html,
    render_taskpane_html,
)

__all__ = [
    "WORD_ADDIN_ASSETS",
    "read_word_addin_asset",
    "render_manifest_xml",
    "render_simulator_html",
    "render_taskpane_html",
]

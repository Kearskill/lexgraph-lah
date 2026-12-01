"""
Two-Layer CI Visual Regression & Anti-Vibe Geometry Gate for lexgraph-lah.

Layer A — Anti-Vibe DOM & Geometry Invariants (zero pixel flake):
  Across Desktop (1600x1000), Mobile (390x844), Word Task Pane (350x820), and
  Word Add-in Simulator (1440x900), asserts zero console/page errors, zero
  horizontal overflow, zero purple RGB dominance or gradients, standardized
  {0, 2, 4, 6}px border-radii, zero UI emojis, and non-overlapping layout boxes.

Layer B — Retina (2x) Golden PNG Diffs:
  Captures 8 deterministic screenshots (with `?visual_test=1` disabling animations,
  locking dynamic IDs/timings, and fixing Cytoscape preset coordinates) plus the
  3x2 `00-full-overview-composite.png`, and compares each candidate against
  `docs/ui-preview/*.png` via Pillow with `max_diff_ratio <= 0.005`.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from playwright.sync_api import Frame, Page, sync_playwright

from lexgraph_lah.ui.visual_gate import (
    compare_images_pillow,
    contains_emoji,
    create_overview_composite,
    find_overlapping_boxes,
    has_purple_gradient,
    is_purple_rgb,
    validate_border_radius_values,
)

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE_DIR = ROOT_DIR / "docs" / "ui-preview"
DEFAULT_CANDIDATE_DIR = ROOT_DIR / "artifacts" / "visual-candidates"
DEFAULT_DIFF_DIR = ROOT_DIR / "artifacts" / "visual-diffs"

CAPTURE_FILENAMES: tuple[str, ...] = (
    "00-full-overview-composite.png",
    "01-contract-redline-workbench.png",
    "02-statutory-graph-lineage.png",
    "03-deontic-incident-playbook.png",
    "04-portfolio-attestation-finops.png",
    "05-mobile-responsive.png",
    "06-word-addin-simulator.png",
    "07-deal-room-coherence.png",
    "08-word-safe-harbor-studio.png",
    "09-counter-redline-retrieval-explain.png",
)


def wait_for_health(base_url: str, timeout_seconds: float = 30.0) -> None:
    """Polls `/health` until FastAPI responds HTTP 200."""
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{base_url}/health", timeout=1.5) as resp:
                if resp.status == 200:
                    return
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            time.sleep(0.25)
    raise RuntimeError(
        f"Server did not become healthy at {base_url}/health within {timeout_seconds}s"
    )


def wait_for_settled_fonts(page: Page) -> None:
    """Waits for network idle, Web Fonts, and layout settling."""
    page.wait_for_load_state("networkidle")
    page.evaluate("() => document.fonts.ready")
    page.wait_for_timeout(150)


def _attach_error_collectors(page: Page) -> tuple[list[str], list[str]]:
    console_errors: list[str] = []
    page_errors: list[str] = []

    def _on_console(msg: Any) -> None:
        if msg.type == "error":
            console_errors.append(msg.text)

    def _on_pageerror(err: Any) -> None:
        page_errors.append(str(err))

    page.on("console", _on_console)
    page.on("pageerror", _on_pageerror)
    return console_errors, page_errors


def _run_layer_a_audit(
    page: Page,
    *,
    label: str,
    console_errors: list[str],
    page_errors: list[str],
    min_width_for_shell_zones: int = 1024,
) -> list[str]:
    """Evaluates Layer A anti-vibe & geometric non-overlap invariants on an active Page."""
    failures: list[str] = []
    if console_errors:
        failures.append(
            f"[{label}] console.error count={len(console_errors)}: {console_errors[:3]}"
        )
    if page_errors:
        failures.append(
            f"[{label}] uncaught pageerror count={len(page_errors)}: {page_errors[:3]}"
        )

    dom_metrics = page.evaluate(
        """() => {
            const parseRgb = (str) => {
                if (!str) return null;
                const m = str.match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)/);
                return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
            };
            const isVisible = (el) => {
                const st = getComputedStyle(el);
                if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
                const r = el.getBoundingClientRect();
                return r.width > 1 && r.height > 1;
            };

            const colors = [];
            const bgImages = [];
            const radii = [];
            const radiusSelector = 'button, a.nav-item, a.sim-btn, .panel, .finding-card, .subpanel, .tp-card, .word-clause-block, .margin-comment-card, .status-badge, .tp-badge, input, select, textarea';
            document.querySelectorAll('*').forEach(el => {
                if (!isVisible(el)) return;
                const st = getComputedStyle(el);
                [st.color, st.backgroundColor, st.borderTopColor].forEach(c => {
                    const rgb = parseRgb(c);
                    if (rgb) colors.push(rgb);
                });
                if (st.backgroundImage && st.backgroundImage !== 'none') {
                    bgImages.push(st.backgroundImage);
                }
            });
            document.querySelectorAll(radiusSelector).forEach(el => {
                if (!isVisible(el)) return;
                const r = el.getBoundingClientRect();
                if (r.width < 10 || r.height < 10) return;
                const st = getComputedStyle(el);
                const rad = parseFloat(st.borderTopLeftRadius || '0');
                if (!Number.isNaN(rad)) radii.push(rad);
            });

            // Bounding boxes for topbar interactive controls (must not collide)
            const topbarBoxes = [];
            document.querySelectorAll('.topbar-controls > *, .sim-nav-actions > *, .tp-actions > *').forEach((el, idx) => {
                if (!isVisible(el)) return;
                const r = el.getBoundingClientRect();
                topbarBoxes.push({
                    id: el.id || el.className || `ctrl-${idx}`,
                    left: r.left,
                    top: r.top,
                    right: r.right,
                    bottom: r.bottom
                });
            });

            // Bounding boxes for structural shell panes
            const shellBoxes = [];
            ['navRail', 'worksurface', 'inspectorDrawer', 'wordDocCanvas', 'wordMarginRail', 'wordTaskpaneFrame'].forEach(id => {
                const el = document.getElementById(id);
                if (!el || !isVisible(el)) return;
                const st = getComputedStyle(el);
                if (st.position === 'fixed') return; // responsive off-canvas drawer when closed/open
                const r = el.getBoundingClientRect();
                if (r.width > 4 && r.height > 4) {
                    shellBoxes.push({
                        id,
                        left: r.left,
                        top: r.top,
                        right: r.right,
                        bottom: r.bottom
                    });
                }
            });

            return {
                scrollWidth: document.documentElement.scrollWidth,
                innerWidth: window.innerWidth,
                bodyText: document.body ? document.body.innerText : '',
                colors,
                bgImages,
                radii,
                topbarBoxes,
                shellBoxes
            };
        }"""
    )

    if dom_metrics["scrollWidth"] > dom_metrics["innerWidth"] + 1:
        failures.append(
            f"[{label}] horizontal overflow: scrollWidth={dom_metrics['scrollWidth']} > innerWidth={dom_metrics['innerWidth']}"
        )

    purple_hits = [
        rgb for rgb in dom_metrics["colors"] if is_purple_rgb(rgb[0], rgb[1], rgb[2])
    ]
    if purple_hits:
        failures.append(
            f"[{label}] purple RGB color dominance detected: {purple_hits[:3]}"
        )

    gradient_hits = [bg for bg in dom_metrics["bgImages"] if has_purple_gradient(bg)]
    if gradient_hits:
        failures.append(f"[{label}] purple gradient detected: {gradient_hits[:2]}")

    bad_radii = validate_border_radius_values(dom_metrics["radii"])
    if bad_radii:
        failures.append(
            f"[{label}] non-standard border-radius px values (expected {{0,2,4,6}}): {sorted(set(bad_radii))}"
        )

    emojis = contains_emoji(dom_metrics["bodyText"])
    if emojis:
        failures.append(f"[{label}] emojis detected in UI text: {emojis[:5]}")

    ctrl_overlaps = find_overlapping_boxes(dom_metrics["topbarBoxes"], tolerance_px=1.5)
    if ctrl_overlaps:
        failures.append(f"[{label}] overlapping header controls: {ctrl_overlaps[:5]}")

    if dom_metrics["innerWidth"] >= min_width_for_shell_zones:
        shell_overlaps = find_overlapping_boxes(
            dom_metrics["shellBoxes"], tolerance_px=2.0
        )
        if shell_overlaps:
            failures.append(f"[{label}] overlapping shell panes: {shell_overlaps[:5]}")

    return failures


def _capture_simulator_proof(
    browser: Any,
    base_url: str,
    out_dir: Path,
    *,
    layer_a_failures: list[str],
) -> None:
    """Exercises Word Add-in Simulator (1440x900) end-to-end + captures 06 PNG."""
    sim_ctx = browser.new_context(
        viewport={"width": 1440, "height": 900},
        device_scale_factor=2,
    )
    sim_page = sim_ctx.new_page()
    con_errs, pg_errs = _attach_error_collectors(sim_page)
    try:
        sim_page.goto(
            f"{base_url}/word-addin/simulator?visual_test=1",
            wait_until="domcontentloaded",
        )
        sim_page.wait_for_function(
            "() => window.__LEXGRAPH_SIMULATOR_READY__ === true", timeout=15000
        )
        tp_iframe = sim_page.wait_for_selector("#wordTaskpaneFrame", timeout=15000)
        assert tp_iframe is not None
        tp_frame: Frame | None = tp_iframe.content_frame()
        if tp_frame is None:
            raise RuntimeError("Word Add-in taskpane iframe failed to attach.")
        tp_frame.wait_for_function(
            "() => window.__LEXGRAPH_TP_READY__ === true", timeout=15000
        )
        wait_for_settled_fonts(sim_page)

        layer_a_failures.extend(
            _run_layer_a_audit(
                sim_page,
                label="word-simulator-1440x900",
                console_errors=con_errs,
                page_errors=pg_errs,
            )
        )

        # Click Clause 1 in simulated Word canvas and trigger live SSE audit inside task pane
        sim_page.click('.word-clause-block[data-clause-id="Clause 5.1"]')
        tp_frame.click("#auditSelectedBtn")
        tp_frame.wait_for_selector("#tpFindingsList .tp-card", timeout=20000)
        tp_frame.wait_for_function(
            "() => window.__LEXGRAPH_TP_AUDIT_READY__ === true", timeout=20000
        )

        # 1-Click Tracked Redline + Statutory Margin Comment mutation
        tp_frame.click('button[data-action="apply-redline"]')
        sim_page.wait_for_selector(".word-del", timeout=10000)
        sim_page.wait_for_selector(".word-ins", timeout=10000)

        tp_frame.click('button[data-action="insert-comment"]')
        sim_page.wait_for_selector(
            "#wordMarginRail .margin-comment-card", timeout=10000
        )

        # Hide transient toast overlay inside iframe so screenshot frames card actions crisply
        tp_frame.evaluate(
            "() => { const t = document.getElementById('tpToast'); if (t) t.classList.add('hidden'); }"
        )
        wait_for_settled_fonts(sim_page)
        sim_page.screenshot(path=str(out_dir / "06-word-addin-simulator.png"))

        # Switch Word Task Pane to Safe-Harbor Studio tab & insert tracked safe-harbor clause
        tp_frame.click("#tpTabSafeHarborBtn")
        tp_frame.wait_for_selector("#tpSafeHarborList .tp-sh-card", timeout=10000)
        tp_frame.click('.tp-insert-sh-btn[data-sh-id="SH-MACC-S17A-TRUST"]')
        sim_page.wait_for_selector(
            '.sim-tracked-ins[data-safe-harbor-id="SH-MACC-S17A-TRUST"]',
            timeout=10000,
        )
        tp_frame.evaluate(
            "() => { const t = document.getElementById('tpToast'); if (t) t.classList.add('hidden'); }"
        )
        wait_for_settled_fonts(sim_page)
        layer_a_failures.extend(
            _run_layer_a_audit(
                sim_page,
                label="word-safe-harbor-studio-1440x900",
                console_errors=con_errs,
                page_errors=pg_errs,
            )
        )
        sim_page.screenshot(path=str(out_dir / "08-word-safe-harbor-studio.png"))
    finally:
        sim_ctx.close()


def run_capture_suite(
    base_url: str,
    out_dir: Path,
) -> list[str]:
    """Runs Layer A across 4 viewports + captures all Retina 2x PNGs into `out_dir`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    layer_a_failures: list[str] = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            # 1. Desktop Legal Workbench (1600x1000 @ 2x)
            desktop_ctx = browser.new_context(
                viewport={"width": 1600, "height": 1000},
                device_scale_factor=2,
            )
            page = desktop_ctx.new_page()
            d_con_errs, d_pg_errs = _attach_error_collectors(page)

            page.goto(f"{base_url}/?visual_test=1", wait_until="domcontentloaded")
            page.wait_for_selector("#findingsContainer .finding-card", timeout=15000)
            page.select_option("#fixtureSelect", "05_multi_regime_shadow_override")
            page.click("#runAuditBtn")
            page.wait_for_function(
                """() => {
                    const btn = document.getElementById('runAuditBtn');
                    const card = document.querySelector('#findingsContainer .finding-card');
                    const drawer = document.getElementById('drawerContent');
                    return btn && !btn.disabled && card && drawer && !drawer.querySelector('.skeleton-card');
                }""",
                timeout=15000,
            )
            page.evaluate(
                """() => {
                    const firstCard = document.querySelector('#findingsContainer .finding-card');
                    const ws = document.getElementById('worksurface');
                    if (firstCard && ws) {
                        ws.scrollTop = Math.max(0, firstCard.offsetTop - 96);
                    }
                }"""
            )
            wait_for_settled_fonts(page)
            layer_a_failures.extend(
                _run_layer_a_audit(
                    page,
                    label="desktop-workbench-1600x1000",
                    console_errors=d_con_errs,
                    page_errors=d_pg_errs,
                )
            )
            page.screenshot(path=str(out_dir / "01-contract-redline-workbench.png"))

            # 07: Multi-Document Deal-Room Coherence (5-Doc FinTech packet + Cytoscape DAG + Omnibus)
            page.click('.nav-item[data-view="dealroom"]')
            page.click("#loadFintech5DealRoomBtn")
            page.wait_for_selector("#dealRoomMatrixBody tr", timeout=15000)
            page.wait_for_selector(
                "#dealRoomConflictsContainer .finding-card", timeout=15000
            )
            page.wait_for_function(
                "() => window.__LEXGRAPH_DR_CY_READY__ === true", timeout=15000
            )
            page.click("#compileOmnibusAddendumBtn")
            page.wait_for_function(
                """() => {
                    const rb = document.getElementById('dealRoomReceiptBox');
                    return rb && !rb.classList.contains('hidden') && rb.innerText.includes('Omnibus .docx Ready');
                }""",
                timeout=15000,
            )
            page.evaluate(
                """() => {
                    const toast = document.getElementById('workbenchToast');
                    if (toast) toast.classList.add('hidden');
                    const ws = document.getElementById('worksurface');
                    if (ws) ws.scrollTop = 0;
                }"""
            )
            wait_for_settled_fonts(page)
            layer_a_failures.extend(
                _run_layer_a_audit(
                    page,
                    label="deal-room-coherence-1600x1000",
                    console_errors=d_con_errs,
                    page_errors=d_pg_errs,
                )
            )
            page.screenshot(path=str(out_dir / "07-deal-room-coherence.png"))

            # 09: Counterparty Track-Changes & Retrieval Explainability
            page.click('.nav-item[data-view="audit"]')
            page.click("#subTabNegotiationBtn")
            page.click("#loadCounterpartySampleBtn")
            page.wait_for_selector("#negDeltasContainer .finding-card", timeout=15000)
            page.evaluate(
                """() => {
                    const b = document.getElementById('inspectorTabRetrievalBtn');
                    if (b) b.click();
                }"""
            )
            page.wait_for_selector(
                "#drawerRetrievalContent .retrieval-score-card", timeout=15000
            )
            page.click("#compileCounterDocxBtn")
            page.wait_for_function(
                """() => {
                    const btn = document.getElementById('compileCounterDocxBtn');
                    const box = document.getElementById('negCompileReceiptBox');
                    return btn && !btn.disabled && box && !box.classList.contains('hidden');
                }""",
                timeout=15000,
            )
            page.evaluate(
                """() => {
                    const ws = document.getElementById('worksurface');
                    if (ws) ws.scrollTop = 120;
                }"""
            )
            wait_for_settled_fonts(page)
            page.screenshot(
                path=str(out_dir / "09-counter-redline-retrieval-explain.png")
            )
            page.evaluate(
                """() => {
                    const toast = document.getElementById('workbenchToast');
                    if (toast) toast.classList.add('hidden');
                    const b = document.getElementById('inspectorTabBilingualBtn');
                    if (b) b.click();
                }"""
            )
            page.click("#subTabAuditBtn")

            # 02: Cytoscape Statutory Graph (deterministic preset layout in visual_test=1)
            page.click('.nav-item[data-view="graph"]')
            page.wait_for_function(
                """() => window.__LEXGRAPH_CY_READY__ === true &&
                    document.querySelector('#timeTravelRedlineDiffBox .diff-line') !== null""",
                timeout=20000,
            )
            page.evaluate(
                """() => {
                    if (window.LAST_CY_INSTANCE) {
                        window.LAST_CY_INSTANCE.resize();
                        window.LAST_CY_INSTANCE.fit(undefined, 24);
                    }
                    if (typeof openBilingualDrawer === 'function') {
                        ACTIVE_CLAUSE_CONTEXT = null;
                        openBilingualDrawer('PDPA-2010-SEC-9-V2');
                    }
                    const ws = document.getElementById('worksurface');
                    if (ws) ws.scrollTop = 76;
                }"""
            )
            wait_for_settled_fonts(page)
            page.screenshot(path=str(out_dir / "02-statutory-graph-lineage.png"))

            # 03: Deontic Envelope (with Act 872 + Act 882 PRE_COMMENCEMENT_ADVISORY on 2026-06-15)
            page.fill("#refDateInput", "2026-06-15")
            page.click('.nav-item[data-view="deontic"]')
            page.wait_for_selector("#playbookTimelineBody tr", timeout=15000)
            page.click('button[onclick="applyAllDeonticRegimesPreset()"]')
            page.wait_for_function(
                """() => {
                    const btn = document.getElementById('runIncidentPlaybookBtn');
                    const rows = document.querySelectorAll('#playbookTimelineBody tr');
                    const matrixText = document.getElementById('deonticMatrixBody')?.innerText || '';
                    const advBox = document.getElementById('preCommencementAdvisoryBox');
                    return btn && !btn.disabled && rows.length >= 3 &&
                           matrixText.includes('VOLUNTARY_GUIDELINE') &&
                           advBox && !advBox.classList.contains('hidden');
                }""",
                timeout=15000,
            )
            page.evaluate(
                "() => { const ws = document.getElementById('worksurface'); if (ws) ws.scrollTop = 0; }"
            )
            wait_for_settled_fonts(page)
            page.screenshot(path=str(out_dir / "03-deontic-incident-playbook.png"))

            # Seed a compliant Tenant Playbook rule so 04 displays populated Playbook + DLQ + Attestation
            page.evaluate(
                """async () => {
                    await fetch('/api/v1/hitl/playbook/promote', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json', 'X-Tenant-ID': 'default-tenant' },
                        body: JSON.stringify({
                            original_clause_text: 'SEC-12B Breach Notification: Data Processor notifies within 14 days.',
                            tier_1_preferred: 'Data Processor notifies Controller within 24 hours and Commissioner within 72 hours under Act 709 s. 12B.',
                            tier_2_fallback: 'Data Processor notifies Controller within 48 hours preserving PDPA s. 12B 72h floor.',
                            regimes: ['ACT_709'],
                            as_of_date: '2026-06-15',
                            rationale: 'Standard tenant house SLA precedent.'
                        })
                    });
                }"""
            )

            # 04: Portfolio, DLQ Monitor, Tenant Playbook, Ed25519 & FinOps
            page.click('.nav-item[data-view="portfolio"]')
            page.wait_for_selector("#portfolioBlastTableBody tr", timeout=15000)
            page.wait_for_selector("#spanTableBody tr", timeout=15000)
            page.wait_for_function(
                """() => {
                    const pb = document.getElementById('tenantPlaybookBody')?.innerText || '';
                    const dlq = document.getElementById('portfolioDlqBody')?.innerText || '';
                    return pb.includes('PBR-') && dlq.length > 0;
                }""",
                timeout=15000,
            )
            page.click("#verifyAttestationBtn")
            page.wait_for_function(
                """() => {
                    const badge = document.getElementById('attestVerifyStatusBadge');
                    const sec = document.getElementById('secScanBadge');
                    return badge && badge.textContent.trim() === 'VERIFIED' &&
                           sec && sec.textContent.trim() !== 'READY';
                }""",
                timeout=15000,
            )
            page.evaluate(
                """() => {
                    const dlq = document.getElementById('portfolioDlqPanel');
                    const ws = document.getElementById('worksurface');
                    if (dlq && ws) ws.scrollTop = Math.max(0, dlq.offsetTop - 96);
                }"""
            )
            wait_for_settled_fonts(page)
            page.screenshot(path=str(out_dir / "04-portfolio-attestation-finops.png"))
            desktop_ctx.close()

            # 2. Mobile Workbench (390x844 @ 2x)
            mobile_ctx = browser.new_context(
                viewport={"width": 390, "height": 844},
                device_scale_factor=2,
            )
            m_page = mobile_ctx.new_page()
            m_con_errs, m_pg_errs = _attach_error_collectors(m_page)
            m_page.goto(f"{base_url}/?visual_test=1", wait_until="domcontentloaded")
            m_page.wait_for_selector("#findingsContainer .finding-card", timeout=15000)
            wait_for_settled_fonts(m_page)
            layer_a_failures.extend(
                _run_layer_a_audit(
                    m_page,
                    label="mobile-workbench-390x844",
                    console_errors=m_con_errs,
                    page_errors=m_pg_errs,
                )
            )
            m_page.screenshot(path=str(out_dir / "05-mobile-responsive.png"))
            mobile_ctx.close()

            # 3. Word Task Pane Standalone Narrow Viewport (350x820 @ 2x) Layer A Gate
            tp_ctx = browser.new_context(
                viewport={"width": 350, "height": 820},
                device_scale_factor=2,
            )
            tp_page = tp_ctx.new_page()
            tp_con_errs, tp_pg_errs = _attach_error_collectors(tp_page)
            tp_page.goto(
                f"{base_url}/word-addin/taskpane?simulator=1&visual_test=1",
                wait_until="domcontentloaded",
            )
            tp_page.wait_for_function(
                "() => window.__LEXGRAPH_TP_READY__ === true", timeout=15000
            )
            tp_page.click("#auditSelectedBtn")
            tp_page.wait_for_selector("#tpFindingsList .tp-card", timeout=20000)
            wait_for_settled_fonts(tp_page)
            layer_a_failures.extend(
                _run_layer_a_audit(
                    tp_page,
                    label="word-taskpane-350x820",
                    console_errors=tp_con_errs,
                    page_errors=tp_pg_errs,
                )
            )
            tp_ctx.close()

            # 4. Word Simulator Full Workflow & 06 Capture (1440x900 @ 2x)
            _capture_simulator_proof(
                browser, base_url, out_dir, layer_a_failures=layer_a_failures
            )
        finally:
            browser.close()

    create_overview_composite(out_dir)
    return layer_a_failures


def compare_baselines(
    baseline_dir: Path,
    candidate_dir: Path,
    diff_dir: Path,
    *,
    max_diff_ratio: float = 0.005,
) -> list[dict[str, Any]]:
    """Compares every captured screenshot against golden baselines via Pillow."""
    results: list[dict[str, Any]] = []
    for fname in CAPTURE_FILENAMES:
        base_path = baseline_dir / fname
        cand_path = candidate_dir / fname
        if not cand_path.is_file():
            results.append(
                {
                    "file": fname,
                    "passed": False,
                    "diff_ratio": 1.0,
                    "error": f"Missing candidate screenshot {cand_path}",
                }
            )
            continue
        if not base_path.is_file():
            results.append(
                {
                    "file": fname,
                    "passed": False,
                    "diff_ratio": 1.0,
                    "error": f"Missing baseline screenshot {base_path}",
                }
            )
            continue
        res = compare_images_pillow(
            base_path,
            cand_path,
            diff_output_path=diff_dir / f"diff-{fname}",
            max_diff_ratio=max_diff_ratio,
        )
        res["file"] = fname
        results.append(res)
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run LexGraph two-layer Visual Regression & Anti-Vibe Geometry Gate."
    )
    parser.add_argument(
        "--update-baselines",
        action="store_true",
        help="Capture and write golden screenshots directly into --baseline-dir.",
    )
    parser.add_argument(
        "--baseline-dir",
        type=Path,
        default=DEFAULT_BASELINE_DIR,
    )
    parser.add_argument(
        "--candidate-dir",
        type=Path,
        default=DEFAULT_CANDIDATE_DIR,
    )
    parser.add_argument(
        "--diff-dir",
        type=Path,
        default=DEFAULT_DIFF_DIR,
    )
    parser.add_argument(
        "--max-diff-ratio",
        type=float,
        default=0.005,
    )
    parser.add_argument("--port", type=int, default=8766)
    args = parser.parse_args(argv)

    target_out = args.baseline_dir if args.update_baselines else args.candidate_dir
    base_url = f"http://127.0.0.1:{args.port}"

    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["AUTH_MODE"] = "disabled"
    env["ENV"] = "test"
    env["APP_ENV"] = "test"
    env["GEMINI_API_KEY"] = "mock-key-for-ci"
    env["LEXGRAPH_ATTESTATION_SEED"] = (
        "lexgraph-visual-regression-deterministic-seed-2026"
    )

    server_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "lexgraph_lah.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(args.port),
            "--log-level",
            "warning",
        ],
        cwd=str(ROOT_DIR),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        wait_for_health(base_url, timeout_seconds=30.0)
        layer_a_failures = run_capture_suite(base_url, target_out)
    finally:
        server_proc.terminate()
        try:
            server_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server_proc.kill()
            server_proc.wait(timeout=5)

    if layer_a_failures:
        print("LAYER A (ANTI-VIBE & GEOMETRY INVARIANTS) FAILED:", file=sys.stderr)
        for item in layer_a_failures:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        "LAYER A PASS: Zero console errors, zero overflow, zero purple/emojis, crisp radii & bounding boxes."
    )

    if args.update_baselines:
        print(f"Updated golden baselines in {args.baseline_dir}")
        return 0

    diff_results = compare_baselines(
        args.baseline_dir,
        target_out,
        args.diff_dir,
        max_diff_ratio=args.max_diff_ratio,
    )
    any_fail = False
    for row in diff_results:
        status = "PASS" if row.get("passed") else "FAIL"
        ratio = row.get("diff_ratio", 1.0)
        extra = row.get("error") or (
            f"heatmap={row['diff_heatmap']}" if row.get("diff_heatmap") else ""
        )
        print(f"  [{status}] {row['file']} diff_ratio={ratio:.6f} {extra}".rstrip())
        if not row.get("passed"):
            any_fail = True

    if any_fail:
        print(f"LAYER B FAILED (max_diff_ratio={args.max_diff_ratio})", file=sys.stderr)
        return 1

    print("LAYER B PASS: All golden PNG diffs within tolerance.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

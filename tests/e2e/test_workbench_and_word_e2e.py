"""Behavioral Playwright E2E Suite for Epic 5 Legal Workbench & Word Safe-Harbor Studio."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

ROOT_DIR = Path(__file__).resolve().parents[2]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_health(base_url: str, timeout_s: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{base_url}/health", timeout=1.5) as r:
                if r.status == 200:
                    return
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            time.sleep(0.25)
    raise RuntimeError(
        f"E2E server not healthy at {base_url}/health within {timeout_s}s"
    )


@pytest.fixture(scope="module")
def live_e2e_server() -> Iterator[str]:
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["AUTH_MODE"] = "disabled"
    env["ENV"] = "test"
    env["APP_ENV"] = "test"
    env["GEMINI_API_KEY"] = "mock-key-for-ci"
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "lexgraph_lah.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        cwd=str(ROOT_DIR),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_health(base_url, timeout_s=30.0)
        yield base_url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_workbench_deal_room_omnibus_escape_regpack_and_word_safeharbor_e2e(
    live_e2e_server: str,
    tmp_path: Path,
) -> None:
    console_errors: list[str] = []
    page_errors: list[str] = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1440, "height": 900})
            page = ctx.new_page()
            page.on(
                "console",
                lambda msg: (
                    console_errors.append(msg.text) if msg.type == "error" else None
                ),
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            # 1. Workbench opens at 1440px with Inspector Drawer open; Escape closes, button reopens, Escape closes
            page.goto(live_e2e_server, wait_until="domcontentloaded")
            page.wait_for_selector("#findingsContainer .finding-card", timeout=15000)
            page.wait_for_function(
                "() => !document.getElementById('workbenchBody').classList.contains('inspector-closed')",
                timeout=10000,
            )
            page.keyboard.press("Escape")
            page.wait_for_function(
                "() => document.getElementById('workbenchBody').classList.contains('inspector-closed')",
                timeout=10000,
            )
            page.click("#openBilingualDrawerBtn")
            page.wait_for_function(
                "() => !document.getElementById('workbenchBody').classList.contains('inspector-closed')",
                timeout=10000,
            )
            page.keyboard.press("Escape")
            page.wait_for_function(
                "() => document.getElementById('workbenchBody').classList.contains('inspector-closed')",
                timeout=10000,
            )

            # 1b. Pareto Counter-Offer & MyInvois 3-Way Reconciler sub-tab presets
            page.click("#subTabParetoMyInvoisBtn")
            page.click("#loadParetoPresetBtn")
            page.wait_for_function(
                "() => document.querySelectorAll('#paretoPackagesContainer [data-pareto-profile]').length === 3",
                timeout=30000,
            )
            page.click("#loadMyInvoisPresetBtn")
            page.wait_for_selector(
                '#myInvoisResultContainer [data-myinvois-code="CONSOLIDATED_OVER_10K_PROHIBITED"]',
                timeout=15000,
            )
            assert "15000.00" in page.locator("#myInvoisResultContainer").inner_text()

            # 2. Deal-Room nav item loads 5-Doc FinTech packet, renders Cytoscape DAG & compiles Omnibus .docx
            page.click('.nav-item[data-view="dealroom"]')
            page.wait_for_function(
                "() => document.getElementById('drConflictCount').textContent.trim() === '6'",
                timeout=20000,
            )
            assert page.evaluate("() => window.__LEXGRAPH_DR_CY_READY__ === true")
            page.wait_for_selector(
                "#dealRoomConflictsContainer .finding-card", timeout=10000
            )
            mus_badges = page.locator("#dealRoomConflictsContainer").inner_text()
            assert "MUS:" in mus_badges

            with page.expect_download(timeout=15000) as dl_info:
                page.click("#compileOmnibusAddendumBtn")
            download = dl_info.value
            assert download.suggested_filename.endswith("-omnibus-addendum.docx")
            page.wait_for_function(
                "() => document.getElementById('dealRoomReceiptBox').innerText.includes('Omnibus .docx Ready')",
                timeout=10000,
            )

            # 2b. Raw .zip Deal-Room upload updates #drDocCount=4, renders conflicts, and downloads .lexpack.zip
            from tests.test_zip_deal_room_and_pii_consistency import _build_deal_zip

            deal_zip_path = tmp_path / "e2e_deal_packet.zip"
            deal_zip_path.write_bytes(_build_deal_zip())
            page.locator("#dealRoomZipDropZone").scroll_into_view_if_needed()
            assert not page.is_checked("#dealRoomZipLexpackCheckbox")
            page.set_input_files("#dealRoomZipFileInput", str(deal_zip_path))
            page.wait_for_function(
                "() => document.getElementById('drDocCount').textContent.trim() === '4'",
                timeout=20000,
            )
            page.wait_for_function(
                "() => document.getElementById('dealRoomZipStatus').innerText.includes('Verified 4 archive file(s)')",
                timeout=20000,
            )
            page.check("#dealRoomZipLexpackCheckbox")
            deal_lex_path = tmp_path / "e2e_deal_lexpack.zip"
            deal_lex_path.write_bytes(_build_deal_zip())
            with page.expect_download(timeout=20000) as lp_dl_info:
                page.set_input_files("#dealRoomZipFileInput", str(deal_lex_path))
            lp_download = lp_dl_info.value
            assert lp_download.suggested_filename == "e2e_deal_lexpack.lexpack.zip"

            # 3. Deontic view exports Regulator Filing Pack cleanly
            page.click('.nav-item[data-view="deontic"]')
            page.wait_for_selector("#playbookTimelineBody tr", timeout=15000)
            page.click("#exportRegPackBtn")
            page.wait_for_function(
                "() => document.getElementById('regPackReceiptBox').innerText.includes('REGULATOR PACK READY')",
                timeout=15000,
            )
            ctx.close()

            # 4. Word Add-in Simulator Safe-Harbor Studio inserts tracked clause into simulated doc
            sim_ctx = browser.new_context(viewport={"width": 1440, "height": 900})
            sim_page = sim_ctx.new_page()
            sim_page.on(
                "console",
                lambda msg: (
                    console_errors.append(msg.text) if msg.type == "error" else None
                ),
            )
            sim_page.on("pageerror", lambda err: page_errors.append(str(err)))

            sim_page.goto(
                f"{live_e2e_server}/word-addin/simulator", wait_until="domcontentloaded"
            )
            sim_page.wait_for_function(
                "() => window.__LEXGRAPH_SIMULATOR_READY__ === true", timeout=15000
            )
            tp_iframe = sim_page.wait_for_selector("#wordTaskpaneFrame", timeout=15000)
            assert tp_iframe is not None
            tp_frame = tp_iframe.content_frame()
            assert tp_frame is not None
            tp_frame.wait_for_function(
                "() => window.__LEXGRAPH_TP_READY__ === true", timeout=15000
            )

            # The selected clause is checked, and only its late period is replaced.
            clause = '.word-clause-block[data-clause-id="Clause 5.1"]'
            assert tp_frame.inner_text("#tpHostBadge") == "SIMULATOR"
            sim_page.click(clause)
            tp_frame.click("#auditSelectedBtn")
            tp_frame.click('button[data-action="apply-redline"]', timeout=20000)
            sim_page.wait_for_selector(f"{clause} .word-ins", timeout=10000)
            assert sim_page.inner_text(f"{clause} .word-del") == "10 calendar days"
            assert sim_page.inner_text(f"{clause} .word-ins") == "24 hours"
            tp_frame.click('button[data-action="insert-comment"]')
            sim_page.wait_for_selector("#wordMarginRail .margin-comment-card")
            assert "Act 709 s. 12B" in sim_page.inner_text("#wordMarginRail")
            tp_frame.click('button[data-action="apply-redline"]')
            tp_frame.wait_for_function(
                "() => document.getElementById('tpToast').textContent.includes('already')"
            )
            assert sim_page.locator(f"{clause} .word-ins").count() == 1

            tp_frame.click("#tpTabSafeHarborBtn")
            tp_frame.wait_for_selector("#tpSafeHarborList .tp-sh-card", timeout=10000)
            tp_frame.select_option("#tpSafeHarborRegimeFilter", "ACT_694")
            tp_frame.click('.tp-insert-sh-btn[data-sh-id="SH-MACC-S17A-TRUST"]')
            sim_page.wait_for_selector(
                '.sim-tracked-ins[data-safe-harbor-id="SH-MACC-S17A-TRUST"]',
                timeout=10000,
            )
            inserted_text = sim_page.locator(
                '.sim-tracked-ins[data-safe-harbor-id="SH-MACC-S17A-TRUST"]'
            ).inner_text()
            assert "adequate procedures to prevent corruption" in inserted_text
            sim_ctx.close()
        finally:
            browser.close()

    assert console_errors == []
    assert page_errors == []

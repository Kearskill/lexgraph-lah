"""Tests for Stage 2 zero-bloat Microsoft Word Add-in manifest, taskpane, simulator & security."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lexgraph_lah.config import settings
from lexgraph_lah.main import app
from lexgraph_lah.security.auth import default_api_key_registry
from lexgraph_lah.ui.word_addin.manifest_cli import main as manifest_cli_main

client = TestClient(app)

OFFICE_NS = {
    "app": "http://schemas.microsoft.com/office/appforoffice/1.1",
    "xsi": "http://www.w3.org/2001/XMLSchema-instance",
    "bt": "http://schemas.microsoft.com/office/officeappbasictypes/1.0",
    "ov": "http://schemas.microsoft.com/office/taskpaneappversionoverrides",
}

PURPLE_HEX_RE = re.compile(
    r"#(?:[789a-f][0-9a-f][0-5][0-9a-f][89a-f][0-9a-f]|6d28d9|7c3aed|8b5cf6|9333ea|a855f7|6366f1)",
    re.IGNORECASE,
)


def test_word_addin_manifest_xml_schema_and_templating() -> None:
    """Manifest XML conforms to Office TaskPaneApp + VersionOverridesV1_0 with HTTPS origin."""
    res = client.get("/word-addin/manifest.xml")
    assert res.status_code == 200
    assert "application/xml" in res.headers["content-type"]

    root = ET.fromstring(res.text)
    assert root.tag.endswith("OfficeApp")
    assert root.attrib.get(f"{{{OFFICE_NS['xsi']}}}type") == "TaskPaneApp"

    host = root.find("app:Hosts/app:Host", OFFICE_NS)
    assert host is not None and host.attrib.get("Name") == "Document"

    perms = root.find("app:Permissions", OFFICE_NS)
    assert perms is not None and perms.text == "ReadWriteDocument"

    src_loc = root.find("app:DefaultSettings/app:SourceLocation", OFFICE_NS)
    assert src_loc is not None
    assert (
        src_loc.attrib["DefaultValue"] == "https://localhost:8000/word-addin/taskpane"
    )

    ov = root.find("ov:VersionOverrides", OFFICE_NS)
    assert ov is not None
    assert ov.attrib.get(f"{{{OFFICE_NS['xsi']}}}type") == "VersionOverridesV1_0"

    btn_label = root.find(
        ".//bt:ShortStrings/bt:String[@id='LexGraph.ButtonLabel']", OFFICE_NS
    )
    assert btn_label is not None
    assert btn_label.attrib["DefaultValue"] == "Open LexGraph Audit"

    images = root.findall(".//bt:Images/bt:Image", OFFICE_NS)
    assert len(images) == 3
    for img in images:
        assert img.attrib["DefaultValue"].startswith(
            "https://localhost:8000/word-addin/assets/icon-"
        )

    custom = client.get("/word-addin/manifest.xml?base_url=https://legal.example.my/")
    assert custom.status_code == 200
    custom_root = ET.fromstring(custom.text)
    custom_src = custom_root.find("app:DefaultSettings/app:SourceLocation", OFFICE_NS)
    assert custom_src is not None
    assert (
        custom_src.attrib["DefaultValue"]
        == "https://legal.example.my/word-addin/taskpane"
    )


def test_word_addin_manifest_cli_generation(tmp_path: Path) -> None:
    """CLI writes a valid manifest and blocks insecure http:// unless --allow-http."""
    out_file = tmp_path / "sideload-manifest.xml"
    bad_code = manifest_cli_main(
        ["--base-url", "http://insecure.example.my", "--output", str(out_file)]
    )
    assert bad_code == 2
    assert not out_file.exists()

    ok_code = manifest_cli_main(
        ["--base-url", "https://legal.example.my", "--output", str(out_file)]
    )
    assert ok_code == 0
    assert out_file.is_file()
    root = ET.fromstring(out_file.read_text(encoding="utf-8"))
    src = root.find("app:DefaultSettings/app:SourceLocation", OFFICE_NS)
    assert src is not None
    assert src.attrib["DefaultValue"] == "https://legal.example.my/word-addin/taskpane"


def test_word_addin_taskpane_simulator_and_assets() -> None:
    """Serves taskpane, simulator, PNG icons, CSP frame-ancestors, and CORS headers."""
    tp = client.get("/word-addin/taskpane")
    assert tp.status_code == 200
    assert "https://appsforoffice.microsoft.com/lib/1/hosted/office.js" in tp.text
    assert "LexGraphWordBridge" in tp.text
    assert "Audit Selected Clause" in tp.text
    assert "Scan Full Document" in tp.text
    assert not PURPLE_HEX_RE.search(tp.text)
    # No contract value is made up.
    assert "500000" not in tp.text

    tp_sim = client.get("/word-addin/taskpane?simulator=1&visual_test=1")
    assert tp_sim.status_code == 200
    assert "appsforoffice.microsoft.com" not in tp_sim.text

    sim = client.get("/word-addin/simulator")
    assert sim.status_code == 200
    assert "/word-addin/taskpane?simulator=1" in sim.text
    assert "LexGraph" in sim.text
    assert not PURPLE_HEX_RE.search(sim.text)

    csp = tp.headers.get("content-security-policy", "")
    assert "frame-ancestors 'self'" in csp
    assert "https://*.officeapps.live.com" in csp
    assert "https://*.office.com" in csp
    assert "https://*.sharepoint.com" in csp

    cors_get = client.get(
        "/word-addin/taskpane",
        headers={"Origin": "https://word-edit.officeapps.live.com"},
    )
    assert (
        cors_get.headers.get("access-control-allow-origin")
        == "https://word-edit.officeapps.live.com"
    )

    preflight = client.options(
        "/compliance/stream",
        headers={"Origin": "https://word-edit.officeapps.live.com"},
    )
    assert preflight.status_code == 204
    assert (
        preflight.headers.get("access-control-allow-origin")
        == "https://word-edit.officeapps.live.com"
    )

    for size in (16, 32, 64, 80):
        icon = client.get(f"/word-addin/assets/icon-{size}.png")
        assert icon.status_code == 200
        assert icon.headers["content-type"].startswith("image/png")
        assert icon.content.startswith(b"\x89PNG\r\n\x1a\n")

    assert client.get("/word-addin/assets/nonexistent.png").status_code == 404


def test_word_addin_public_get_exemption_under_api_key_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Office.js desktop/web clients can fetch manifest, icons, and taskpane HTML without API keys."""
    default_api_key_registry.clear()
    default_api_key_registry.register_key(
        "secret-word-key", tenant_id="tenant-word", role="auditor"
    )
    monkeypatch.setattr(settings, "auth_mode", "api_key")
    monkeypatch.setattr(settings, "env", "development")

    try:
        for path in (
            "/word-addin/manifest.xml",
            "/word-addin/taskpane",
            "/word-addin/simulator",
            "/word-addin/assets/icon-32.png",
        ):
            r = client.get(path)
            assert r.status_code == 200, (
                f"Expected 200 on public Word route {path}, got {r.status_code}"
            )

        # API routes still require authentication
        api_unauth = client.post(
            "/compliance/check", json={"document_id": "X", "raw_text": "hello"}
        )
        assert api_unauth.status_code == 401
    finally:
        default_api_key_registry.clear()

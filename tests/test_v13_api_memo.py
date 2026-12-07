"""Integration tests for v1.3.0 REST round-diff, OOXML Sign-Off Memo & Word Studio."""

from __future__ import annotations

import io
import zipfile

import httpx
import pytest

from lexgraph_lah.config import settings
from lexgraph_lah.deal_room.round_diff_presets import (
    get_fintech_corguar_round_diff_preset,
)
from lexgraph_lah.drafting.ooxml_builder import validate_ooxml_package
from lexgraph_lah.main import app


def _zip_from_texts(items: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, txt in items.items():
            zf.writestr(name, txt.encode("utf-8"))
    return buf.getvalue()


@pytest.mark.asyncio
async def test_rest_round_history_diff_memo_and_safe_harbor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "auth_mode", "disabled")
    preset = get_fintech_corguar_round_diff_preset()
    base_docs = preset.baseline_documents or []
    inc_docs = preset.incoming_documents or []
    hdr_a, hdr_b = {"X-Tenant-ID": "t-v13-a"}, {"X-Tenant-ID": "t-v13-b"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        r_pre = await client.get("/api/v1/deal-room/round-diff-preset")
        assert r_pre.status_code == 200
        assert r_pre.json()["baseline_packet_id"] == "FINTECH-CG-R1"

        r1_pay = {
            "packet_id": "V13-R1",
            "round_number": 1,
            "as_of_date": "2026-12-07",
            "regimes": preset.regimes,
            "audit_session_id": "v13-api-sess",
            "documents": [d.model_dump(mode="json") for d in base_docs],
        }
        assert (
            await client.post("/api/v1/deal-room/verify", headers=hdr_a, json=r1_pay)
        ).status_code == 200
        r2_pay = {
            "packet_id": "V13-R2",
            "previous_packet_id": "V13-R1",
            "as_of_date": "2026-12-07",
            "regimes": preset.regimes,
            "documents": [d.model_dump(mode="json") for d in inc_docs],
        }
        assert (
            await client.post("/api/v1/deal-room/verify", headers=hdr_a, json=r2_pay)
        ).status_code == 200
        assert (
            await client.post("/api/v1/deal-room/verify", headers=hdr_b, json=r2_pay)
        ).status_code == 404

        hist = await client.get("/api/v1/deal-room/V13-R2/history", headers=hdr_a)
        assert hist.status_code == 200
        assert [x["packet_id"] for x in hist.json()["rounds"]] == ["V13-R1", "V13-R2"]
        assert (
            await client.get("/api/v1/deal-room/V13-R2/history", headers=hdr_b)
        ).status_code == 404

        diff_r = await client.post(
            "/api/v1/deal-room/diff-rounds",
            headers=hdr_a,
            json={"baseline_packet_id": "V13-R1", "incoming_packet_id": "V13-R2"},
        )
        assert diff_r.status_code == 200
        dj = diff_r.json()
        assert dj["telemetry"]["total_tokens"] == 0
        assert len(dj["evasion_witnesses"]) >= 1
        assert dj["signoff_matrix"]["is_hard_blocked"] is True

        z1 = _zip_from_texts(
            {
                "MSA.txt": base_docs[0].raw_text or "",
                "DPA.txt": base_docs[1].raw_text or "",
            }
        )
        z2 = _zip_from_texts(
            {
                "MSA.txt": inc_docs[0].raw_text or "",
                "DPA.txt": inc_docs[1].raw_text or "",
                "SIDE.txt": inc_docs[3].raw_text or "",
            }
        )
        z_diff = await client.post(
            "/api/v1/deal-room/diff-rounds",
            headers=hdr_a,
            files={
                "baseline_zip": ("r1.zip", z1, "application/zip"),
                "incoming_zip": ("r2.zip", z2, "application/zip"),
            },
            data={"as_of_date": "2026-12-07"},
        )
        assert (
            z_diff.status_code == 200 and len(z_diff.json()["evasion_witnesses"]) >= 1
        )
        bad_zip = await client.post(
            "/api/v1/deal-room/diff-rounds",
            headers=hdr_a,
            files={
                "baseline_zip": ("bad.zip", b"not-a-zip", "application/zip"),
                "incoming_zip": ("r2.zip", z2, "application/zip"),
            },
        )
        assert bad_zip.status_code == 422

        m_json = await client.post(
            "/api/v1/deal-room/V13-R2/compile-signoff-memo?format=json", headers=hdr_a
        )
        assert m_json.status_code == 200 and m_json.json()["pii_rehydrated"] is False
        m_docx = await client.post(
            "/api/v1/deal-room/V13-R2/compile-signoff-memo?format=docx&rehydrate_pii=true",
            headers=hdr_a,
        )
        assert (
            m_docx.status_code == 200
            and validate_ooxml_package(m_docx.content, filename="m.docx")["valid_ooxml"]
        )
        m_lex = await client.post(
            "/api/v1/deal-room/V13-R2/compile-signoff-memo?format=lexpack",
            headers=hdr_a,
        )
        assert m_lex.status_code == 200
        with zipfile.ZipFile(io.BytesIO(m_lex.content), "r") as zf:
            assert {"manifest.json", "signoff_memo.json", "signoff_memo.docx"} <= set(
                zf.namelist()
            )
        assert (
            await client.post(
                "/api/v1/deal-room/V13-R2/compile-signoff-memo", headers=hdr_b
            )
        ).status_code == 404

        for reg in ("ACT_777_BO", "CYBERCRIMES_BILL_2026", "ACT_53"):
            sh = await client.get(f"/word-addin/safe-harbor-clauses?regime={reg}")
            assert sh.status_code == 200 and sh.json()["count"] >= 1

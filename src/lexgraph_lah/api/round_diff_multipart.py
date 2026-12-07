"""Multipart form & archive parser for `/api/v1/deal-room/diff-rounds`."""

from __future__ import annotations

import base64
import json
from datetime import date
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import cast

from fastapi import Request

from lexgraph_lah.deal_room.ingestor import extract_deal_room_docs_from_zip
from lexgraph_lah.deal_room.models import DealRoomDocRole, DealRoomDocumentInput
from lexgraph_lah.deal_room.round_diff_io import RoundSource
from lexgraph_lah.schemas.domain import TerritorialScope
from lexgraph_lah.security.doc_firewall import validate_zip_archive_safety


def _part_to_doc(fname: str | None, raw: bytes, idx: int) -> DealRoomDocumentInput:
    name = fname or f"round-doc-{idx}.txt"
    low = name.lower()
    b64 = base64.b64encode(raw).decode("ascii")
    if low.endswith(".docx") or raw[:2] == b"PK":
        validate_zip_archive_safety(raw)
        return DealRoomDocumentInput(
            doc_id=Path(name).stem or f"DOC-{idx}",
            title=name,
            filename=name,
            docx_base64=b64,
        )
    if low.endswith(".pdf") or raw.startswith(b"%PDF"):
        return DealRoomDocumentInput(
            doc_id=Path(name).stem or f"DOC-{idx}",
            title=name,
            filename=name,
            pdf_base64=b64,
        )
    return DealRoomDocumentInput(
        doc_id=Path(name).stem or f"DOC-{idx}",
        title=name,
        filename=name,
        raw_text=raw.decode("utf-8", errors="replace"),
    )


def _parse_roles(raw_json: str) -> dict[str, DealRoomDocRole] | None:
    if not raw_json.strip():
        return None
    parsed = json.loads(raw_json)
    if not isinstance(parsed, dict):
        raise TypeError("roles_json must be a JSON object.")
    return {str(k): cast(DealRoomDocRole, str(v)) for k, v in parsed.items()}


async def load_multipart_rounds(
    request: Request, content_type: str
) -> tuple[
    RoundSource,
    RoundSource,
    str,
    str,
    date | None,
    TerritorialScope,
    list[str] | None,
    str | None,
    dict[str, DealRoomDocRole] | None,
]:
    body = await request.body()
    msg = BytesParser(policy=policy.default).parsebytes(
        b"Content-Type: " + content_type.encode("latin-1") + b"\r\n\r\n" + body
    )
    fields: dict[str, str] = {}
    b_zip: bytes | None = None
    i_zip: bytes | None = None
    b_docs: list[DealRoomDocumentInput] = []
    i_docs: list[DealRoomDocumentInput] = []
    if msg.is_multipart():
        for part in msg.iter_parts():
            raw_name = part.get_param("name", header="content-disposition")
            name = raw_name if isinstance(raw_name, str) else ""
            fname = part.get_filename()
            raw = part.get_payload(decode=True)
            if not isinstance(raw, bytes):
                continue
            is_zip = bool(fname and fname.lower().endswith(".zip")) or name.endswith(
                "_zip"
            )
            if name.startswith("baseline") and (fname is not None or is_zip):
                if is_zip:
                    b_zip = raw
                else:
                    b_docs.append(_part_to_doc(fname, raw, len(b_docs) + 1))
            elif name.startswith("incoming") and (fname is not None or is_zip):
                if is_zip:
                    i_zip = raw
                else:
                    i_docs.append(_part_to_doc(fname, raw, len(i_docs) + 1))
            elif name:
                fields[name] = raw.decode("utf-8", errors="replace")

    roles = _parse_roles(fields.get("roles_json", ""))
    b_src: RoundSource = (
        extract_deal_room_docs_from_zip(b_zip, role_overrides=roles)
        if b_zip is not None
        else b_docs
    )
    i_src: RoundSource = (
        extract_deal_room_docs_from_zip(i_zip, role_overrides=roles)
        if i_zip is not None
        else i_docs
    )
    if not b_src or not i_src:
        raise ValueError(
            "Multipart diff-rounds requires both baseline and incoming inputs."
        )
    eff_date = (
        date.fromisoformat(fields["as_of_date"].strip())
        if fields.get("as_of_date", "").strip()
        else None
    )
    regs = (
        [r.strip() for r in fields["regimes"].split(",") if r.strip()]
        if fields.get("regimes", "").strip()
        else None
    )
    terr = TerritorialScope(
        fields.get("territorial_scope", "").strip()
        or TerritorialScope.ALL_MALAYSIA.value
    )
    return (
        b_src,
        i_src,
        fields.get("baseline_packet_id") or "ROUND-1",
        fields.get("incoming_packet_id") or "ROUND-2",
        eff_date,
        terr,
        regs,
        (fields.get("audit_session_id") or "").strip() or None,
        roles,
    )

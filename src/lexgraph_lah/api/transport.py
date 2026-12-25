"""Shared transport, multipart parsing, LRU session cache, and HTTP response helpers."""

from __future__ import annotations

import base64
import binascii
import json
import re
import threading
from collections import OrderedDict
from collections.abc import Callable
from datetime import date
from email import policy
from email.parser import BytesParser
from enum import Enum
from typing import Any, Literal
from urllib.parse import quote

from fastapi import HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, ValidationError

from lexgraph_lah.core.text_files import decode_text_file
from lexgraph_lah.graph.deontic_solver import normalize_regimes
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.security.auth import get_request_tenant_id

DOCX_MEDIA = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
ZIP_MEDIA = "application/zip"
_TRUE_SET = frozenset({"1", "true", "yes"})
_VALID_DR_ROLES_RAW = (
    "MSA DPA SLA_SCHEDULE SUBPROCESSOR_FLOWDOWN SOW_PRICING "
    "AMENDMENT_SIDE_LETTER CORPORATE_GUARANTEE UNKNOWN"
)
VALID_DR_ROLES = frozenset(_VALID_DR_ROLES_RAW.split())


def parse_bool_flag(raw: Any, default: bool = False) -> bool:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().lower() in _TRUE_SET if str(raw).strip() else default


def error_text(exc: Exception) -> str:
    """What is wrong with the input, without sending the input itself back."""
    if not isinstance(exc, ValidationError):
        return str(exc)
    return "; ".join(
        f"{'.'.join(map(str, e['loc'])) or 'request'}: {e['msg']}"
        for e in exc.errors(include_url=False, include_context=False)
    )


async def json_object(request: Request) -> dict[str, Any]:
    """The JSON object in the body of a request."""
    try:
        data = json.loads(await request.body())
    except (ValueError, RecursionError) as exc:
        raise HTTPException(
            status_code=422, detail=f"The request body is not valid JSON: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise HTTPException(
            status_code=422, detail="The request body must be a JSON object."
        )
    return data


def parse_date_opt(raw: str | None) -> date | None:
    if not (s := (raw or "").strip()):
        return None
    try:
        return date.fromisoformat(s)
    except ValueError:
        raise HTTPException(
            status_code=422,
            detail=f"'{s}' is not a date. Write it as YYYY-MM-DD, such as 2026-12-25.",
        ) from None


def parse_regimes_field(
    raw_regimes: str | None, *, default: tuple[str, ...] = ("ACT_709",)
) -> list[str]:
    if not (t := (raw_regimes or "").strip()):
        return list(default)
    if t.startswith("["):
        try:
            if isinstance(loaded := json.loads(t), list):
                return normalize_regimes([str(x) for x in loaded])
        except json.JSONDecodeError:
            pass
    return normalize_regimes([p.strip() for p in t.split(",") if p.strip()])


def normalize_lang_literal(raw: str) -> Literal["bm", "ms", "en", "bilingual"]:
    low = raw.strip().lower()
    return low if low in {"bm", "ms", "en"} else "bilingual"  # type: ignore[return-value]


def _one_of[E: Enum](raw: str | None, default: E, what: str) -> E:
    kind = type(default)
    try:
        return kind((raw or "").strip() or default)
    except ValueError:
        known = ", ".join(str(e.value) for e in kind)
        raise HTTPException(
            status_code=422,
            detail=f"'{raw}' is not a known {what}. Use one of: {known}.",
        ) from None


def parse_scope(raw: str | None) -> _d.TerritorialScope:
    return _one_of(raw, _d.TerritorialScope.ALL_MALAYSIA, "territorial scope")


def parse_persona(raw: str | None) -> _d.OutputPersona:
    return _one_of(raw, _d.OutputPersona.PRACTITIONER, "persona")


async def parse_multipart_parts(
    request: Request, *, file_names: frozenset[str] = frozenset({"file"})
) -> tuple[dict[str, str], list[tuple[str, str | None, bytes]], str]:
    ct = request.headers.get("content-type", "")
    if "application/json" in ct.lower():
        data = await json_object(request)
        return (
            {
                k: (",".join(map(str, v)) if isinstance(v, list) else str(v))
                for k, v in data.items()
                if v is not None
            },
            [],
            ct,
        )
    body = await request.body()
    msg = BytesParser(policy=policy.default).parsebytes(
        b"Content-Type: " + ct.encode("latin-1") + b"\r\n\r\n" + body
    )
    fields: dict[str, str] = {}
    files: list[tuple[str, str | None, bytes]] = []
    if msg.is_multipart():
        for part in msg.iter_parts():
            rn = part.get_param("name", header="content-disposition")
            nm, fn, pl = (
                (rn if isinstance(rn, str) else ""),
                part.get_filename(),
                part.get_payload(decode=True),
            )
            if not isinstance(pl, bytes):
                continue
            if fn is not None or nm in file_names:
                files.append((nm, fn, pl))
            elif nm:
                v = pl.decode("utf-8", errors="replace")
                fields[nm] = (
                    f"{fields[nm]},{v}" if nm == "regimes" and nm in fields else v
                )
    return fields, files, ct


async def parse_single_upload(
    request: Request,
) -> tuple[dict[str, str], bytes | None, str | None]:
    fields, files, _ = await parse_multipart_parts(request)
    return (
        (fields, files[-1][2], files[-1][1] or "uploaded_contract.txt")
        if files
        else (fields, None, None)
    )


def files_to_deal_room_docs(
    files: list[tuple[str, str | None, bytes]],
) -> list[_d.DealRoomDocumentInput]:
    out: list[_d.DealRoomDocumentInput] = []
    for idx, (_, fn, raw) in enumerate(files, 1):
        rn, low, did = (
            fn or f"deal-doc-{idx}.txt",
            (fn or f"deal-doc-{idx}.txt").lower(),
            f"DOC-{idx}-{fn or f'deal-doc-{idx}.txt'}",
        )
        if low.endswith(".docx") or raw[:2] == b"PK":
            out.append(
                _d.DealRoomDocumentInput(
                    doc_id=did,
                    title=rn,
                    filename=rn,
                    docx_base64=base64.b64encode(raw).decode("ascii"),
                )
            )
        elif low.endswith(".pdf") or raw.startswith(b"%PDF"):
            out.append(
                _d.DealRoomDocumentInput(
                    doc_id=did,
                    title=rn,
                    filename=rn,
                    pdf_base64=base64.b64encode(raw).decode("ascii"),
                )
            )
        else:
            out.append(
                _d.DealRoomDocumentInput(
                    doc_id=did,
                    title=rn,
                    filename=rn,
                    raw_text=decode_text_file(raw),
                )
            )
    return out


def parse_roles_json(raw: str | None) -> dict[str, _d.DealRoomDocRole] | None:
    if not (t := (raw or "").strip()):
        return None
    try:
        parsed = json.loads(t)
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=422, detail=f"Invalid roles_json: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=422, detail="roles_json must be a JSON object.")
    return {str(k): str(v) for k, v in parsed.items()}  # type: ignore[misc]


def build_dr_req_from_fields(
    fields: dict[str, str], docs: list[_d.DealRoomDocumentInput], default_pid: str
) -> _d.DealRoomVerifyRequest:
    return _d.DealRoomVerifyRequest(
        packet_id=(fields.get("packet_id") or "").strip() or default_pid,
        documents=docs,
        as_of_date=parse_date_opt(fields.get("as_of_date")),
        regimes=parse_regimes_field(rr)
        if (rr := (fields.get("regimes") or "").strip())
        else None,
        territorial_scope=parse_scope(fields.get("territorial_scope")),
        audit_session_id=(fields.get("audit_session_id") or "").strip() or None,
        round_number=int(rn) if (rn := fields.get("round_number", "").strip()) else 1,
        previous_packet_id=(fields.get("previous_packet_id") or "").strip() or None,
    )


async def validate_body_422[M: BaseModel](request: Request, model: type[M]) -> M:
    try:
        return model.model_validate_json(await request.body())
    except (ValidationError, ValueError, json.JSONDecodeError, binascii.Error) as exc:
        raise HTTPException(status_code=422, detail=error_text(exc)) from exc


def actor_from_request(request: Request) -> tuple[str, str, str]:
    tid = get_request_tenant_id(request)
    ctx = getattr(getattr(request, "state", None), "tenant_context", None)
    return (
        tid,
        str(getattr(ctx, "subject", None) or "counsel"),
        str(getattr(ctx, "role", None) or "auditor").strip().lower(),
    )


def lru_put[T](
    cache: OrderedDict[tuple[str, str], T],
    lock: threading.RLock,
    tenant_id: str,
    session_id: str,
    val: T,
    limit: int = 256,
) -> None:
    if not session_id:
        return
    with lock:
        key = (tenant_id, session_id)
        cache[key] = val
        cache.move_to_end(key)
        while len(cache) > limit:
            cache.popitem(last=False)


def lru_get[T](
    cache: OrderedDict[tuple[str, str], T],
    lock: threading.RLock,
    tenant_id: str,
    session_id: str,
) -> T | None:
    with lock:
        return cache.get((tenant_id, session_id))


def header_text(value: str) -> str:
    """HTTP headers hold only Latin-1 and no line breaks; anything else is percent-encoded."""
    return value if value.isascii() and value.isprintable() else quote(value, safe=" ")


def attachment(filename: str) -> str:
    """The Content-Disposition of a download, for file names in any script."""
    plain = re.sub(r"[^\w.,()\[\] -]", "_", filename, flags=re.ASCII)
    header = f'attachment; filename="{plain}"'
    if plain != filename:
        header += f"; filename*=UTF-8''{quote(filename, safe='')}"
    return header


def binary_download(
    data: bytes,
    filename: str,
    media_type: str,
    extra_headers: dict[str, str] | None = None,
) -> Response:
    return Response(
        content=data,
        media_type=media_type,
        headers={
            "Content-Disposition": attachment(filename),
            **{k: header_text(v) for k, v in (extra_headers or {}).items()},
        },
    )


def run_http_mapped[T](
    fn: Callable[..., T], *args: Any, key_status: int | None = 404, **kwargs: Any
) -> T:
    """Answers bad input with 4xx. `key_status=None` is for calls that look nothing up."""
    try:
        return fn(*args, **kwargs)
    except HTTPException:
        raise
    except KeyError as exc:
        if key_status is None:
            raise
        raise HTTPException(status_code=key_status, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=error_text(exc)) from exc
    except SyntaxError as exc:  # what both XML parsers raise
        raise HTTPException(
            status_code=422,
            detail=f"The file is damaged: a part of it is not valid XML ({exc}).",
        ) from exc

"""Deterministic Malaysian PII scrubber, reversible vault, and encrypted session store."""

from __future__ import annotations

import contextlib
import importlib
import re
import sqlite3
import threading
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Literal

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from lexgraph_lah.config import settings
from lexgraph_lah.schemas.domain import PIIScrubSummary
from lexgraph_lah.storage.codec import AESGCMJSONCodec, load_redis_client
from lexgraph_lah.storage.codec import resolve_aes256_key as _resolve_aes256_key
from lexgraph_lah.storage.sql import SQLAdapter


def _any_case(*words: str) -> str:
    """One of these words in any case.

    The first letter is a plain character set, so that Python can reject the word at once.
    """
    return "|".join(f"[{w[0].upper()}{w[0].lower()}](?i:{w[1:]})" for w in words)


_DASH = r"[-\u2010-\u2015\u2212]"  # Word turns " - " into a longer dash
_GAP = rf"(?:[ \u00a0]?(?:{_DASH}|/)[ \u00a0]?|[ \u00a0])"
_BIRTHDAY = r"\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"
_BIRTHPLACE = r"(?:0[1-9]|1[0-6]|2[1-9]|[345]\d|6[0-8]|7[124-9]|8[2-9]|9[0-389])"
_ID_LABEL = _any_case(
    "NRIC",
    "MyKad",
    "MyPR",
    "MyKAS",
    r"I[./]?C",
    r"K[./]?P",
    r"Kad\s+Pengenalan",
    r"Identity\s+Card",
)
_ID_NO = (
    r"(?i:\s*(?:No\b\.?|Numbers?|Nombor|Num\b\.?|Bil\b\.?|Baru|New|Lama|Old"
    r"|\([A-Za-z /.]{1,16}\))){0,3}\s*[:#.-]?\s*"
)
_BANK_LABEL = _any_case(
    "Maybank",
    "CIMB",
    r"Public\s+Bank",
    "RHB",
    r"Hong\s+Leong(?:\s+Bank)?",
    "AmBank",
    r"Bank\s+Islam",
    r"Bank\s+Rakyat",
    "BSN",
    r"Affin\s+Bank",
    r"Alliance\s+Bank",
    "OCBC",
    "UOB",
    "HSBC",
    r"Standard\s+Chartered",
    "DuitNow",
    r"Bank\s+Account",
    "Account",
    r"No\.?\s+Akaun",
    r"Akaun\s+Bank",
)


def _label_no(*more: str) -> str:
    words = ("Account", r"Acc\.?", "Akaun", r"No\.?", "Number", "Nombor", "ID", *more)
    return rf"(?i:\s+(?:{'|'.join(words)}|Ref(?:erence)?)){{0,3}}\s*[:#-]?\s*"


def _phone(area: str, rest: str) -> str:
    """'+60 12-345 6789', '(+60) 12...', '+60 (0)12...', '012...', '(012) ...'"""
    country = r"(?:\((?:\+\s?)?60\)|(?:\+\s?)?60)[ .-]{0,3}(?:\(0\)\s?)?"
    start = rf"(?:{country}(?:\({area}\)|{area})|\(0{area}\)|0{area})"
    return rf"{start}[ .-]{{0,3}}{rest}"


# Each pattern ends with the group that is masked; a label before it stays readable.
# "MY_NRIC__2" is another way of writing MY_NRIC. At the same place the first one wins.
_NUMBERS = "|".join(
    [
        # 880101-14-5521 after "NRIC", "IC No." or "No. K/P", also without dashes, and
        # the old, police and army numbers (A1234567, T/123456)
        rf"(?:{_ID_LABEL})(?![A-Za-z]){_ID_NO}(?P<MY_NRIC>\d{{6}}{_GAP}\d{{2}}{_GAP}\d{{4}}|[A-Z]{{0,3}}[ /-]?\d{{5,12}})\b",
        rf"(?:{_BANK_LABEL}){_label_no()}(?P<MY_BANK>\d(?:[ -]?\d){{8,16}})\b",
        rf"(?:{_any_case('KWSP', 'EPF')}){_label_no('Member', 'Ahli')}(?P<MY_KWSP>\d{{7,9}}(?:-\d{{1,2}})?)\b",
        rf"(?:{_any_case('PERKESO', 'SOCSO')}){_label_no('Employer', 'Employee', 'Majikan')}(?P<MY_PERKESO>[A-Za-z]?\d{{8,12}}[A-Za-z]?)\b",
        rf"(?:{_any_case('Passport', 'Pasport')}){_ID_NO}(?P<MY_PASSPORT>[A-Z]{{0,2}}\d{{6,9}}[A-Z]?)\b",
        # Without a label: a birthday, a place of birth, then four digits
        rf"(?P<MY_NRIC__2>{_BIRTHDAY}(?:{_DASH}\d{{2}}{_DASH}|{_GAP}{_BIRTHPLACE}{_GAP})\d{{4}})\b",
        r"(?P<MY_SSM>(?:19|20)\d{2}0[1-6]\d{6}(?:\s*\(\d{5,7}-[A-HJ-NP-Z]\)|\b))",
        r"(?<!-)(?P<MY_SSM__2>\d{6,7}-[A-HJ-NP-Z])\b",
        rf"(?P<MY_NRIC__3>{_BIRTHDAY}{_BIRTHPLACE}\d{{4}})\b",
        r"(?P<MY_TIN>(?:IG|CS|SG|OG|TC|TP|TA|TF|TN|TR|PT|LE|FA)[ -]?\d{9,12}|[CDEFJ](?:\d{9,12}|[ -]\d{9,12}))\b",
        r"(?P<MY_PASSPORT__2>[AHK]\d{8})\b",
        r"(?P<PAYMENT_CARD>(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2})(?:[ -]?\d{4}){3})\b",
        rf"(?P<MY_PHONE>{_phone('(?:1[0-9]|[3-79])', '[0-9]{3,4}[ .-]?[0-9]{4}')}|{_phone('8[0-9]', '[0-9]{3}[ .-]?[0-9]{3}')})\b",
    ]
)
_NUMBER_RE = re.compile(rf"(?<![A-Za-z0-9_])(?=[A-Za-z0-9+(])(?:{_NUMBERS})", re.ASCII)
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])(?P<EMAIL>[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b",
    re.ASCII,
)
_DIGIT_RE = re.compile(r"\d", re.ASCII)
_VAULT_TOKEN_LABELS: dict[str, str] = {
    "MY_NRIC": "MYKAD",
    "MY_SSM": "SSM_REG",
    "MY_TIN": "TIN_MY",
    "MY_KWSP": "KWSP",
    "MY_PERKESO": "PERKESO",
    "MY_PASSPORT": "PASSPORT",
    "MY_PHONE": "PHONE_MY",
    "EMAIL": "EMAIL",
    "MY_BANK": "BANK_MY",
    "PAYMENT_CARD": "CARD",
}
_TOKEN_LABEL_TO_ENTITY = {v: k for k, v in _VAULT_TOKEN_LABELS.items()}
_VAULT_TOK_PARSE_RE = re.compile(r"^\[([A-Z0-9_]+)_(\d+)\]$", re.ASCII)
_LEGACY_TOK_PARSE_RE = re.compile(r"^<([A-Z0-9_]+)_(\d+)>$", re.ASCII)


class ReversiblePIIVault:
    """Thread-safe reversible Malaysian PII token vault."""

    def __init__(
        self,
        initial_mapping: dict[str, str] | None = None,
        token_style: Literal["vault", "legacy"] = "vault",
    ) -> None:
        self._lock = threading.RLock()
        self._token_to_raw: dict[str, str] = dict(initial_mapping or {})
        self._raw_to_token: dict[tuple[str, str], str] = {}
        self._entity_counts: dict[str, int] = {}
        self._token_style = token_style
        self._rehydrate_re: re.Pattern[str] | None = None
        self._rehydrate_map: dict[str, str] = {}
        self._rehydrate_dirty: bool = True
        for tok, raw_val in self._token_to_raw.items():
            if mv := _VAULT_TOK_PARSE_RE.match(tok):
                lbl, idx = _TOKEN_LABEL_TO_ENTITY.get(mv[1], mv[1]), int(mv[2])
            elif ml := _LEGACY_TOK_PARSE_RE.match(tok):
                lbl, idx = ml[1], int(ml[2])
            else:
                continue
            self._raw_to_token[(lbl, raw_val)] = tok
            self._entity_counts[lbl] = max(self._entity_counts.get(lbl, 0), idx)

    @property
    def token_map(self) -> dict[str, str]:
        with self._lock:
            return dict(self._token_to_raw)

    def scrub(self, text: str) -> tuple[str, PIIScrubSummary]:
        t0, masked = time.perf_counter(), text
        seen: dict[str, str] = {}
        counts: dict[str, int] = {}

        def mask(m: re.Match[str]) -> str:
            group = m.lastgroup or ""
            entity, raw = group.partition("__")[0], m[group]
            token = self._token_for(entity, raw, text)
            if token not in seen:
                seen[token] = raw
                counts[entity] = counts.get(entity, 0) + 1
            return m[0][: -len(raw)] + token

        with self._lock:
            if "@" in masked:
                masked = _EMAIL_RE.sub(mask, masked)
            if _DIGIT_RE.search(masked):
                masked = _NUMBER_RE.sub(mask, masked)
        return masked, PIIScrubSummary(
            original_length=len(text),
            masked_text=masked,
            redaction_count=len(seen),
            placeholders=seen,
            entity_counts=counts,
            scrub_latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )

    def _token_for(self, entity: str, raw: str, text: str) -> str:
        """The token that stands for `raw`; a new one never repeats what `text` contains."""
        if token := self._raw_to_token.get((entity, raw)):
            return token
        label = _VAULT_TOKEN_LABELS.get(entity, entity)
        number = self._entity_counts.get(entity, 0)
        while True:
            number += 1
            token = (
                f"<{entity}_{number}>"
                if self._token_style == "legacy"
                else f"[{label}_{number:02d}]"
            )
            if token not in text and token not in self._token_to_raw:
                break
        self._entity_counts[entity] = number
        self._raw_to_token[(entity, raw)] = token
        self._token_to_raw[token] = raw
        self._rehydrate_dirty = True
        return token

    def rehydrate(self, text: str) -> str:
        """Restores original PII locally from ephemeral vault tokens in one pass."""
        with self._lock:
            if not self._token_to_raw:
                return text
            if self._rehydrate_dirty or self._rehydrate_re is None:
                items = sorted(
                    self._token_to_raw.items(), key=lambda kv: len(kv[0]), reverse=True
                )
                mapping = {tok: raw for tok, raw in items if tok}
                self._rehydrate_map = mapping
                self._rehydrate_re = (
                    re.compile("|".join(re.escape(k) for k, _ in items if k))
                    if mapping
                    else None
                )
                self._rehydrate_dirty = False
            pat = self._rehydrate_re
            mapping = self._rehydrate_map
        if pat is None or not mapping:
            return text
        if (
            self._token_style == "vault"
            and "[" not in text
            and all(k.startswith("[") for k in mapping)
        ):
            return text
        if (
            self._token_style == "legacy"
            and "<" not in text
            and all(k.startswith("<") for k in mapping)
        ):
            return text
        return pat.sub(lambda m: mapping[m[0]], text)

    def persist_session(
        self,
        tenant_id: str,
        audit_session_id: str,
        store: EncryptedPIISessionStore | None = None,
        ttl_seconds: int | None = None,
    ) -> None:
        (store or default_pii_session_store).save_session(
            tenant_id=tenant_id,
            audit_session_id=audit_session_id,
            token_map=self.token_map,
            ttl_seconds=ttl_seconds,
        )

    @classmethod
    def from_session(
        cls,
        tenant_id: str,
        audit_session_id: str,
        store: EncryptedPIISessionStore | None = None,
        token_style: Literal["vault", "legacy"] | None = None,
    ) -> ReversiblePIIVault | None:
        mapping = (store or default_pii_session_store).load_session(
            tenant_id=tenant_id, audit_session_id=audit_session_id
        )
        if mapping is None:
            return None
        style: Literal["vault", "legacy"] = token_style or (
            "legacy"
            if mapping and all(_LEGACY_TOK_PARSE_RE.match(k) for k in mapping)
            else "vault"
        )
        return cls(initial_mapping=mapping, token_style=style)


class EncryptedPIISessionStore:
    """AES-256-GCM encrypted, TTL-bound cross-worker PII token vault."""

    def __init__(
        self,
        *,
        backend: Literal["memory", "sqlite", "redis"] | None = None,
        db_path: str | Path | None = None,
        redis_url: str | None = None,
        redis_client: Any | None = None,
        encryption_key: bytes | None = None,
        ttl_seconds: int | None = None,
    ) -> None:
        ch = (backend or settings.pii_vault_backend or "memory").strip().lower()
        self.backend: Literal["memory", "sqlite", "redis"] = (
            ch if ch in {"memory", "sqlite", "redis"} else "memory"  # type: ignore[assignment]
        )
        self._db_path = str(
            db_path if db_path is not None else settings.pii_vault_db_path
        )
        self._redis_url = redis_url or settings.pii_vault_redis_url
        self._redis_client = redis_client
        self._default_ttl = max(
            1,
            int(
                ttl_seconds
                if ttl_seconds is not None
                else settings.pii_vault_ttl_seconds
            ),
        )
        self._key = _resolve_aes256_key(
            encryption_key, settings.pii_vault_encryption_key_b64
        )
        self._codec = AESGCMJSONCodec(self._key)
        self._mem: dict[tuple[str, str], tuple[str, float]] = {}
        self._sql: SQLAdapter | None = None
        self._conn: sqlite3.Connection | None = None
        if self.backend == "sqlite":
            self._sql = SQLAdapter("sqlite", db_path=self._db_path)
            self._sql.ensure_schema(("pii_sessions",))
            self._conn, self._lock = self._sql._sqlite_conn, self._sql.lock
        else:
            self._lock = threading.RLock()
            if self.backend == "redis" and self._redis_client is None:
                self._redis_client = load_redis_client(self._redis_url)

    @staticmethod
    def _session_aad(tenant_id: str, audit_session_id: str) -> bytes:
        return f"{len(tenant_id)}:{tenant_id}:{len(audit_session_id)}:{audit_session_id}".encode()

    @staticmethod
    def _redis_key(tenant_id: str, audit_session_id: str) -> str:
        return f"lexgraph:pii:{len(tenant_id)}:{tenant_id}:{len(audit_session_id)}:{audit_session_id}"

    def _encrypt(self, tid: str, sid: str, token_map: dict[str, str]) -> str:
        return self._codec.encrypt_json(token_map, self._session_aad(tid, sid))

    def _decrypt(self, tid: str, sid: str, payload_b64: str) -> dict[str, str] | None:
        parsed = self._codec.decrypt_json(payload_b64, self._session_aad(tid, sid))
        return (
            {str(k): str(v) for k, v in parsed.items()}
            if isinstance(parsed, dict)
            else None
        )

    def _ttl(self, ttl_seconds: int | None) -> int:
        return max(
            1, int(ttl_seconds if ttl_seconds is not None else self._default_ttl)
        )

    def save_session(
        self,
        tenant_id: str,
        audit_session_id: str,
        token_map: dict[str, str],
        ttl_seconds: int | None = None,
    ) -> None:
        ttl, payload = (
            self._ttl(ttl_seconds),
            self._encrypt(tenant_id, audit_session_id, token_map),
        )
        exp = time.time() + ttl
        with self._lock:
            if self.backend == "sqlite" and self._sql is not None:
                with self._sql.tx():
                    self._sql.upsert(
                        "pii_sessions",
                        ("tenant_id", "audit_session_id", "payload_b64", "expires_at"),
                        ("tenant_id", "audit_session_id"),
                        (tenant_id, audit_session_id, payload, exp),
                    )
            elif self.backend == "redis" and self._redis_client is not None:
                self._redis_client.setex(
                    self._redis_key(tenant_id, audit_session_id),
                    ttl,
                    payload.encode("ascii"),
                )
            else:
                self._mem[(tenant_id, audit_session_id)] = (payload, exp)

    def merge_session(
        self,
        tenant_id: str,
        audit_session_id: str,
        token_map: dict[str, str],
        ttl_seconds: int | None = None,
    ) -> dict[str, str]:
        with self._lock:
            if (
                self.backend == "redis"
                and self._redis_client is not None
                and hasattr(self._redis_client, "pipeline")
            ):
                rkey, ttl = (
                    self._redis_key(tenant_id, audit_session_id),
                    self._ttl(ttl_seconds),
                )
                try:
                    watch_err: type[BaseException] = importlib.import_module(
                        "redis.exceptions"
                    ).WatchError
                except ImportError:
                    watch_err = RuntimeError
                for attempt in range(8):
                    with self._redis_client.pipeline() as pipe:  # type: ignore[attr-defined]
                        pipe.watch(rkey)
                        rv = pipe.get(rkey)
                        sv = (
                            rv.decode("ascii")
                            if isinstance(rv, (bytes, bytearray))
                            else (str(rv) if rv is not None else "")
                        )
                        ex = (
                            (self._decrypt(tenant_id, audit_session_id, sv) or {})
                            if rv is not None
                            else {}
                        )
                        merged = {**ex, **token_map}
                        pipe.multi()
                        pipe.setex(
                            rkey,
                            ttl,
                            self._encrypt(tenant_id, audit_session_id, merged).encode(
                                "ascii"
                            ),
                        )
                        try:
                            pipe.execute()
                            return merged
                        except watch_err:
                            if attempt == 7:
                                raise
                            time.sleep(0.0)
            ctx = (
                self._sql.tx()
                if (self.backend == "sqlite" and self._sql is not None)
                else contextlib.nullcontext()
            )
            with ctx:
                merged = {
                    **(self.load_session(tenant_id, audit_session_id) or {}),
                    **token_map,
                }
                self.save_session(
                    tenant_id, audit_session_id, merged, ttl_seconds=ttl_seconds
                )
                return merged

    def load_session(
        self, tenant_id: str, audit_session_id: str
    ) -> dict[str, str] | None:
        now = time.time()
        with self._lock:
            if self.backend == "sqlite" and self._sql is not None:
                row = self._sql.fetchone(
                    "SELECT payload_b64, expires_at FROM pii_sessions WHERE tenant_id = ? AND audit_session_id = ?",
                    (tenant_id, audit_session_id),
                )
                if row is None:
                    return None
                if now >= float(row[1]):
                    self.delete_session(tenant_id, audit_session_id)
                    return None
                return self._decrypt(tenant_id, audit_session_id, str(row[0]))
            if self.backend == "redis" and self._redis_client is not None:
                if (
                    raw := self._redis_client.get(
                        self._redis_key(tenant_id, audit_session_id)
                    )
                ) is None:
                    return None
                return self._decrypt(
                    tenant_id,
                    audit_session_id,
                    raw.decode("ascii")
                    if isinstance(raw, (bytes, bytearray))
                    else str(raw),
                )
            if (entry := self._mem.get((tenant_id, audit_session_id))) is None:
                return None
            if now >= entry[1]:
                self._mem.pop((tenant_id, audit_session_id), None)
                return None
            return self._decrypt(tenant_id, audit_session_id, entry[0])

    def delete_session(self, tenant_id: str, audit_session_id: str) -> None:
        with self._lock:
            if self.backend == "sqlite" and self._sql is not None:
                self._sql.delete_where(
                    "pii_sessions",
                    "tenant_id = ? AND audit_session_id = ?",
                    (tenant_id, audit_session_id),
                )
            elif self.backend == "redis" and self._redis_client is not None:
                self._redis_client.delete(self._redis_key(tenant_id, audit_session_id))
            else:
                self._mem.pop((tenant_id, audit_session_id), None)

    def close(self) -> None:
        with self._lock:
            if self._sql is not None:
                self._sql.close()
                self._sql = self._conn = None


default_pii_session_store = EncryptedPIISessionStore()


def scrub_malaysian_pii(text: str) -> PIIScrubSummary:
    """Deterministic pre-flight Malaysian PII scrubber (`<MY_NRIC_1>`, etc.)."""
    return ReversiblePIIVault(token_style="legacy").scrub(text)[1]


class PIIScrubberMiddleware(BaseHTTPMiddleware):
    """FastAPI pre-flight middleware attaching PII scrubbing telemetry headers."""

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        t0 = time.perf_counter()
        if q := request.query_params.get("q"):
            request.state.pii_query_scrub = scrub_malaysian_pii(q)
        lat = round((time.perf_counter() - t0) * 1000.0, 4)
        resp = await call_next(request)
        resp.headers["X-PII-Scrub-Active"] = "true"
        resp.headers["X-PII-Scrub-Latency-Ms"] = str(
            getattr(request.state, "pii_scrub_latency_ms", lat)
        )
        return resp

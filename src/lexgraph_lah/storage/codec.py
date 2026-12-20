"""Shared AES-256-GCM JSON codec and memory/Redis TTL primitives."""

from __future__ import annotations

import base64
import hashlib
import importlib
import json
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def resolve_aes256_key(explicit_key: bytes | None, config_key_b64: str) -> bytes:
    """Resolve a 32-byte AES-256-GCM key from explicit bytes, base64 env, or CSPRNG."""
    if explicit_key is not None:
        return (
            explicit_key
            if len(explicit_key) == 32
            else hashlib.sha256(explicit_key).digest()
        )
    raw = config_key_b64.strip()
    if raw:
        try:
            decoded = base64.b64decode(raw, validate=True)
        except ValueError:
            decoded = b""
        return (
            decoded
            if len(decoded) == 32
            else hashlib.sha256(raw.encode("utf-8")).digest()
        )
    return AESGCM.generate_key(bit_length=256)


class AESGCMJSONCodec:
    """AES-256-GCM authenticated encryption bound to caller-provided AAD."""

    def __init__(self, key: bytes) -> None:
        self._key = key
        self._aead = AESGCM(key)

    @property
    def key(self) -> bytes:
        return self._key

    def encrypt_json(self, payload: Any, aad: bytes) -> str:
        nonce = AESGCM.generate_key(bit_length=128)[:12]
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        return base64.b64encode(nonce + self._aead.encrypt(nonce, raw, aad)).decode(
            "ascii"
        )

    def decrypt_json(self, payload_b64: str, aad: bytes) -> Any | None:
        try:
            raw = base64.b64decode(payload_b64)
            if len(raw) < 28:
                return None
            return json.loads(
                self._aead.decrypt(raw[:12], raw[12:], aad).decode("utf-8")
            )
        except (InvalidTag, ValueError, json.JSONDecodeError):
            return None


def load_redis_client(url: str) -> Any:
    """Import `redis` lazily and construct a client from URL."""
    return importlib.import_module("redis").Redis.from_url(url)


class MemoryTTLCache:
    """Thread-safe bounded LRU + monotonic TTL memory dictionary."""

    def __init__(
        self, max_entries: int = 2048, *, clock: Callable[[], float] | None = None
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._clock = clock or time.monotonic
        self._lock = threading.RLock()
        self._data: OrderedDict[str, tuple[float | None, str]] = OrderedDict()

    def get(self, key: str) -> str | None:
        now = self._clock()
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            exp, val = entry
            if exp is not None and now >= exp:
                self._data.pop(key, None)
                return None
            self._data.move_to_end(key)
            return val

    def set(self, key: str, value: str, *, ttl_seconds: int = 0) -> None:
        exp = (self._clock() + ttl_seconds) if ttl_seconds > 0 else None
        with self._lock:
            self._data[key] = (exp, value)
            self._data.move_to_end(key)
            while len(self._data) > self._max_entries:
                self._data.popitem(last=False)

    def delete(self, key: str) -> None:
        with self._lock:
            self._data.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def size(self) -> int:
        now = self._clock()
        with self._lock:
            for k in [
                k
                for k, (exp, _) in self._data.items()
                if exp is not None and now >= exp
            ]:
                self._data.pop(k, None)
            return len(self._data)

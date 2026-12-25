"""Enterprise AuthN/RBAC, multi-tenant isolation, and sliding-window rate limiting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import threading
import time
from collections import defaultdict, deque
from contextvars import ContextVar
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from pydantic import BaseModel, Field
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from lexgraph_lah.config import settings

AuthRole = Literal["viewer", "auditor", "admin"]
VALID_AUTH_ROLES: set[str] = {"viewer", "auditor", "admin"}
_EXEMPT_RAW = (
    "/ /health /demo /dashboard /docs /openapi.json /redoc "
    "/api/v1/attestation/public-key /word-addin/manifest.xml /word-addin/taskpane "
    "/word-addin/simulator /word-addin/safe-harbor-clauses "
    "/api/v1/word-addin/safe-harbor-clauses"
)
PUBLIC_EXEMPT_GET_PATHS: set[str] = set(_EXEMPT_RAW.split())
PUBLIC_EXEMPT_GET_PREFIXES: tuple[str, ...] = ("/word-addin/assets/",)
MCP_VIEWER_METHODS: set[str] = {
    "initialize",
    "notifications/initialized",
    "tools/list",
    "ping",
}
_ADMIN_ONLY_PATHS: set[str] = {"/api/v1/portfolio/dlq", "/api/v1/hitl/export-jsonl"}
_VIEWER_POST_PATHS: set[str] = {
    "/api/v1/attestation/verify",
    "/api/v1/retrieval/explain",
}


class JWTValidationError(ValueError):
    """Raised when a Bearer JWT fails structural, signature, or claim checks."""


class TenantAuthContext(BaseModel):
    tenant_id: str = "default-tenant"
    subject: str = "anonymous"
    role: AuthRole = "admin"
    auth_method: Literal["disabled", "api_key", "jwt"] = "disabled"
    claims: dict[str, Any] = Field(default_factory=dict)


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(segment + "=" * ((4 - len(segment) % 4) % 4))
    except Exception as exc:
        raise JWTValidationError("Malformed base64url JWT segment.") from exc


def _role(raw: Any) -> str:
    """The role as it was written. A key or token that names none is an auditor's."""
    return str(raw or "auditor").strip().lower()


def _unknown_role(role: str) -> str:
    return f"unknown role '{role}'. Use one of: {', '.join(sorted(VALID_AUTH_ROLES))}."


def _load_key(pem: str | None, expected: type, label: str, *, private: bool) -> Any:
    if not pem:
        msg = (
            f"{label} token creation requires `private_key_pem`."
            if private
            else f"{label} JWT received but JWT_PUBLIC_KEY_PEM is missing."
        )
        raise (ValueError if private else JWTValidationError)(msg)
    fn = (
        (lambda b: serialization.load_pem_private_key(b, password=None))
        if private
        else serialization.load_pem_public_key
    )
    key = fn(pem.encode("utf-8"))
    if not isinstance(key, expected):
        msg = (
            f"{label} requires a matching private key."
            if private
            else f"Configured public key is not matching {label}."
        )
        raise (ValueError if private else JWTValidationError)(msg)
    return key


def create_jwt_token(
    payload: dict[str, Any],
    *,
    secret: str | None = None,
    private_key_pem: str | None = None,
    algorithm: Literal["HS256", "EdDSA", "RS256"] = "HS256",
    expires_in_seconds: int = 3600,
) -> str:
    """Signs a compact JWS/JWT using HS256, EdDSA (Ed25519), or RS256."""
    now = int(time.time())
    hdr = _b64url_encode(
        json.dumps({"alg": algorithm, "typ": "JWT"}, separators=(",", ":")).encode()
    )
    pl = _b64url_encode(
        json.dumps(
            {"iat": now, "exp": now + expires_in_seconds, **payload},
            separators=(",", ":"),
            default=str,
        ).encode()
    )
    sig_in = f"{hdr}.{pl}".encode("ascii")
    if algorithm == "HS256":
        if not secret:
            raise ValueError("HS256 token creation requires a non-empty `secret`.")
        sig = hmac.new(secret.encode("utf-8"), sig_in, hashlib.sha256).digest()
    elif algorithm == "EdDSA":
        sig = _load_key(private_key_pem, Ed25519PrivateKey, "EdDSA", private=True).sign(
            sig_in
        )
    elif algorithm == "RS256":
        sig = _load_key(private_key_pem, RSAPrivateKey, "RS256", private=True).sign(
            sig_in, PKCS1v15(), hashes.SHA256()
        )
    else:
        raise ValueError(f"Unsupported JWT algorithm: {algorithm}")
    return f"{hdr}.{pl}.{_b64url_encode(sig)}"


def verify_jwt_token(
    token: str,
    *,
    secret: str | None = None,
    public_key_pem: str | None = None,
    issuer: str | None = None,
    audience: str | None = None,
) -> dict[str, Any]:
    """Verifies a compact JWS/JWT signature and standard `exp`/`nbf`/`iss`/`aud` claims.

    A token without an expiry is refused: a leaked one would be good for ever.
    """
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise JWTValidationError("JWT must consist of three dot-separated segments.")
    raw_h, raw_p, sig_bytes = (_b64url_decode(p) for p in parts)
    try:
        header, claims = json.loads(raw_h.decode()), json.loads(raw_p.decode())
    except Exception as exc:
        raise JWTValidationError(
            "JWT header or payload is not valid UTF-8 JSON."
        ) from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise JWTValidationError("JWT header and payload must be JSON objects.")
    if not (alg := str(header.get("alg") or "").strip()) or alg.lower() == "none":
        raise JWTValidationError("JWT 'none' or missing algorithm is rejected.")
    sig_in = f"{parts[0]}.{parts[1]}".encode("ascii")
    if alg == "HS256":
        if not secret:
            raise JWTValidationError(
                "HS256 JWT received but JWT_SECRET is not configured."
            )
        exp_sig = hmac.new(secret.encode("utf-8"), sig_in, hashlib.sha256).digest()
        if not hmac.compare_digest(sig_bytes, exp_sig):
            raise JWTValidationError("Invalid HS256 JWT signature.")
    elif alg in {"EdDSA", "RS256"}:
        pub = _load_key(
            public_key_pem,
            Ed25519PublicKey if alg == "EdDSA" else RSAPublicKey,
            alg,
            private=False,
        )
        try:
            pub.verify(sig_bytes, sig_in) if alg == "EdDSA" else pub.verify(
                sig_bytes, sig_in, PKCS1v15(), hashes.SHA256()
            )
        except InvalidSignature as exc:
            raise JWTValidationError(f"Invalid {alg} JWT signature.") from exc
    else:
        raise JWTValidationError(f"Unsupported JWT algorithm '{alg}'.")
    if claims.get("exp") is None:
        raise JWTValidationError("JWT has no expiry ('exp' claim).")
    now = time.time()
    for fld, is_bad, msg in (
        ("exp", lambda v: now >= v, "JWT token has expired."),
        ("nbf", lambda v: now < v, "JWT token is not yet valid ('nbf')."),
    ):
        if (val := claims.get(fld)) is not None:
            try:
                num = float(val)
            except (TypeError, ValueError, OverflowError):
                num = math.nan
            if not math.isfinite(num):
                raise JWTValidationError(f"JWT '{fld}' claim must be a number.")
            if is_bad(num):
                raise JWTValidationError(msg)
    if issuer and claims.get("iss") != issuer:
        raise JWTValidationError("JWT 'iss' claim mismatch.")
    if audience:
        aud = claims.get("aud")
        aud_l = (
            [str(a) for a in aud]
            if isinstance(aud, list)
            else ([str(aud)] if aud is not None else [])
        )
        if audience not in aud_l:
            raise JWTValidationError("JWT 'aud' claim mismatch.")
    return claims


def read_api_keys(config: str) -> tuple[dict[str, dict[str, str]], list[str]]:
    """The configured API keys by SHA-256 digest, and what is wrong with the setting.

    Either `{"<sha256>": {"tenant_id": …, "role": …, "subject": …}}` or
    `key:tenant:role:subject,…`. Nothing in the problems gives away a key.
    """
    entries: list[tuple[str, str, str, str]] = []
    problems: list[str] = []
    if (text := (config or "").strip()).startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            return {}, [f"the JSON cannot be read ({exc}), so no key is accepted."]
        for digest, entry in parsed.items():
            en = entry if isinstance(entry, dict) else {}
            entries.append(
                (
                    str(digest).strip().lower(),
                    str(en.get("tenant_id") or "").strip(),
                    _role(en.get("role")),
                    str(en.get("subject") or "api-key-user"),
                )
            )
    else:
        for item in filter(None, (t.strip() for t in text.split(","))):
            key, tenant, role, subject = (
                [p.strip() for p in item.split(":")] + [""] * 4
            )[:4]
            is_digest = len(key) == 64 and all(
                c in "0123456789abcdef" for c in key.lower()
            )
            entries.append(
                (
                    key.lower() if is_digest else hash_api_key(key) if key else "",
                    tenant,
                    _role(role),
                    subject or "api-key-user",
                )
            )
    keys: dict[str, dict[str, str]] = {}
    for n, (digest, tenant, role, subject) in enumerate(entries, 1):
        if not digest or not tenant:
            problems.append(f"entry {n} has no key or no tenant and is ignored.")
            continue
        if role not in VALID_AUTH_ROLES:
            problems.append(
                f"entry {n} (tenant '{tenant}') is refused: {_unknown_role(role)}"
            )
        keys[digest] = {"tenant_id": tenant, "role": role, "subject": subject}
    return keys, problems


class APIKeyRegistry:
    """Thread-safe registry mapping SHA-256 key digests to tenant & role metadata."""

    def __init__(self) -> None:
        self._lock, self._keys = threading.RLock(), dict[str, dict[str, str]]()

    def register_hash(
        self,
        key_sha256: str,
        *,
        tenant_id: str,
        role: AuthRole = "auditor",
        subject: str = "api-client",
    ) -> None:
        with self._lock:
            self._keys[key_sha256.strip().lower()] = {
                "tenant_id": tenant_id,
                "role": role,
                "subject": subject,
            }

    def register_key(
        self,
        raw_key: str,
        *,
        tenant_id: str,
        role: AuthRole = "auditor",
        subject: str = "api-client",
    ) -> str:
        self.register_hash(
            dg := hash_api_key(raw_key),
            tenant_id=tenant_id,
            role=role,
            subject=subject,
        )
        return dg

    def clear(self) -> None:
        with self._lock:
            self._keys.clear()

    def lookup(self, raw_key: str, *, extra_json: str = "") -> dict[str, str] | None:
        pres, (cands, _) = hash_api_key(raw_key), read_api_keys(extra_json)
        with self._lock:
            cands.update(self._keys)
        return next(
            (dict(m) for h, m in cands.items() if hmac.compare_digest(pres, h)), None
        )


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by tenant and client IP."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._events: dict[str, deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        with self._lock:
            self._events.clear()

    def allow(
        self, key: str, *, limit: int | None = None, window_seconds: int | None = None
    ) -> tuple[bool, int, float]:
        max_r = max(1, limit if limit is not None else settings.rate_limit_rpm)
        win = float(
            max(
                1,
                window_seconds
                if window_seconds is not None
                else settings.rate_limit_window_seconds,
            )
        )
        now = time.monotonic()
        cutoff = now - win
        with self._lock:
            q = self._events[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= max_r:
                return False, 0, round(max(0.01, (q[0] + win) - now), 3)
            q.append(now)
            if len(self._events) > 4096:
                for k in [
                    k for k, ev in self._events.items() if not ev or ev[-1] <= cutoff
                ]:
                    self._events.pop(k, None)
            return True, max(0, max_r - len(q)), 0.0


default_api_key_registry = APIKeyRegistry()
default_rate_limiter = SlidingWindowRateLimiter()
_CURRENT_TENANT_CTX: ContextVar[TenantAuthContext | None] = ContextVar(
    "lexgraph_tenant_ctx", default=None
)


def get_request_tenant_id(request: Any = None) -> str:
    if request is not None and isinstance(
        ctx := getattr(getattr(request, "state", None), "tenant_context", None),
        TenantAuthContext,
    ):
        return ctx.tenant_id
    if isinstance(cv := _CURRENT_TENANT_CTX.get(), TenantAuthContext):
        return cv.tenant_id
    if (
        request is not None
        and (hdrs := getattr(request, "headers", None)) is not None
        and (hdr := (hdrs.get("X-Tenant-ID") or "").strip())
    ):
        return hdr
    return "default-tenant"


def get_current_tenant_context() -> TenantAuthContext | None:
    return _CURRENT_TENANT_CTX.get()


def _normalize_path(path: str) -> str:
    return path.rstrip("/") if len(path) > 1 and path.endswith("/") else path


def _extract_bearer_token(headers: Headers) -> str | None:
    parts = (headers.get("authorization") or "").strip().split(None, 1)
    return (
        parts[1].strip()
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip()
        else None
    )


def _is_role_authorized(
    *, role: AuthRole, method: str, path: str, body_bytes: bytes | None
) -> tuple[bool, str]:
    if role == "admin":
        return True, ""
    np, um = _normalize_path(path), method.upper()
    if np.startswith("/api/v1/admin") or np in _ADMIN_ONLY_PATHS:
        return False, f"Role '{role}' cannot invoke admin-only endpoint {um} {np}."
    if (
        role == "auditor"
        or um in {"GET", "HEAD", "OPTIONS"}
        or (um == "POST" and np in _VIEWER_POST_PATHS)
    ):
        return True, ""
    if np == "/mcp" and um == "POST":
        if body_bytes is None:
            return False, "Viewer role cannot execute mutating MCP calls."
        try:
            rpc = json.loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False, "Malformed JSON-RPC body on MCP request."
        if isinstance(rpc, list):
            ms = [str(i.get("method") or "") for i in rpc if isinstance(i, dict)]
            return (
                (True, "")
                if ms and all(m in MCP_VIEWER_METHODS for m in ms)
                else (
                    False,
                    "Viewer role is restricted to read-only MCP discovery methods.",
                )
            )
        if isinstance(rpc, dict):
            rm = str(rpc.get("method") or "")
            return (
                (True, "")
                if rm in MCP_VIEWER_METHODS
                else (False, f"Viewer role cannot invoke MCP method '{rm}'.")
            )
        return False, "Invalid JSON-RPC payload."
    return False, f"Role '{role}' does not have write permission for {um} {np}."


def _err(code: int, detail: str, bearer: bool = False) -> JSONResponse:
    return JSONResponse(
        status_code=code,
        content={"detail": detail},
        headers={"WWW-Authenticate": "Bearer"} if bearer else None,
    )


def _authenticate_principal(
    headers: Headers, auth_mode: str, is_pub: bool, hdr_tid: str
) -> TenantAuthContext | JSONResponse:
    if auth_mode == "disabled" or is_pub:
        return TenantAuthContext(
            tenant_id=hdr_tid or "default-tenant",
            subject="anonymous" if is_pub else "local-dev",
            role="viewer" if is_pub and auth_mode != "disabled" else "admin",
            auth_method="disabled",
        )
    if auth_mode == "api_key":
        rk = (headers.get("x-api-key") or "").strip() or (
            _extract_bearer_token(headers) or ""
        )
        if not rk:
            return _err(401, "Missing API key credential.", bearer=True)
        if not (
            en := default_api_key_registry.lookup(
                rk, extra_json=settings.resolved_api_keys_raw()
            )
        ):
            return _err(401, "Invalid API key credential.", bearer=True)
        if hdr_tid and hdr_tid != en["tenant_id"]:
            return _err(
                403, "Cross-tenant X-Tenant-ID spoofing rejected for API key principal."
            )
        if en["role"] not in VALID_AUTH_ROLES:
            return _err(403, f"This API key has the {_unknown_role(en['role'])}")
        return TenantAuthContext(
            tenant_id=en["tenant_id"],
            subject=en["subject"],
            role=en["role"],  # type: ignore[arg-type]
            auth_method="api_key",
        )
    if auth_mode == "jwt":
        if not (tok := _extract_bearer_token(headers)):
            return _err(401, "Missing Bearer JWT token.", bearer=True)
        try:
            cl = verify_jwt_token(
                tok,
                secret=settings.jwt_secret or None,
                public_key_pem=settings.jwt_public_key_pem or None,
                issuer=settings.jwt_issuer,
                audience=settings.jwt_audience,
            )
        except JWTValidationError as exc:
            return _err(401, f"Invalid Bearer JWT: {exc}", bearer=True)
        ctid = str(
            cl.get("tenant_id") or cl.get("tid") or cl.get("org_id") or ""
        ).strip()
        if not ctid:
            return _err(403, "JWT missing required tenant_id claim.")
        if hdr_tid and hdr_tid != ctid:
            return _err(
                403, "Cross-tenant X-Tenant-ID spoofing rejected for JWT principal."
            )
        if (role := _role(cl.get("role"))) not in VALID_AUTH_ROLES:
            return _err(403, f"This JWT has the {_unknown_role(role)}")
        return TenantAuthContext(
            tenant_id=ctid,
            subject=str(cl.get("sub") or "jwt-subject"),
            role=role,  # type: ignore[arg-type]
            auth_method="jwt",
            claims=cl,
        )
    return _err(503, f"Unsupported AUTH_MODE configuration '{auth_mode}'.")


class EnterpriseSecurityMiddleware:
    """Pure ASGI AuthN/RBAC/tenant/rate-limit middleware."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = str(scope.get("method") or "GET").upper()
        path = _normalize_path(str(scope.get("path") or "/"))
        headers, mode = Headers(scope=scope), settings.auth_mode.strip().lower()
        if settings.is_production and mode == "disabled" and path != "/health":
            await _err(
                503,
                "Service unavailable: ENV=production requires AUTH_MODE=api_key or jwt.",
            )(scope, receive, send)
            return
        is_pub = method in {"GET", "HEAD", "OPTIONS"} and (
            path in PUBLIC_EXEMPT_GET_PATHS
            or path.startswith(PUBLIC_EXEMPT_GET_PREFIXES)
        )
        res = _authenticate_principal(
            headers, mode, is_pub, (headers.get("x-tenant-id") or "").strip()
        )
        if isinstance(res, JSONResponse):
            await res(scope, receive, send)
            return
        if isinstance(st := scope.setdefault("state", {}), dict):
            st["tenant_context"] = res
        d_recv, buf = receive, None
        if (
            not is_pub
            and mode != "disabled"
            and path == "/mcp"
            and method == "POST"
            and res.role == "viewer"
        ):
            chunks: list[bytes] = []
            while True:
                msg = await receive()
                if msg["type"] == "http.request":
                    chunks.append(msg.get("body", b""))
                    if not msg.get("more_body", False):
                        break
                elif msg["type"] == "http.disconnect":
                    break
            buf, sent = b"".join(chunks), False

            async def _replay() -> Message:
                nonlocal sent
                if not sent:
                    sent = True
                    return {
                        "type": "http.request",
                        "body": buf or b"",
                        "more_body": False,
                    }
                return await receive()

            d_recv = _replay
        if not is_pub and mode != "disabled":
            ok, reason = _is_role_authorized(
                role=res.role, method=method, path=path, body_bytes=buf
            )
            if not ok:
                await JSONResponse(
                    status_code=403,
                    content={"detail": reason},
                    headers={"X-Tenant-ID": res.tenant_id},
                )(scope, d_recv, send)
                return
        rh: list[tuple[bytes, bytes]] = [
            (b"x-tenant-id", res.tenant_id.encode("latin-1"))
        ]
        if settings.rate_limit_enabled and path != "/health":
            ci = scope.get("client")
            cip = str(ci[0]) if isinstance(ci, (tuple, list)) and ci else "local"
            ok_rl, rem, retry = default_rate_limiter.allow(f"{res.tenant_id}:{cip}")
            if not ok_rl:
                await JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Retry later."},
                    headers={
                        "Retry-After": str(max(1, int(retry) + 1)),
                        "X-RateLimit-Limit": str(max(1, settings.rate_limit_rpm)),
                        "X-RateLimit-Remaining": "0",
                        "X-Tenant-ID": res.tenant_id,
                    },
                )(scope, d_recv, send)
                return
            rh.extend(
                [
                    (
                        b"x-ratelimit-limit",
                        str(max(1, settings.rate_limit_rpm)).encode("latin-1"),
                    ),
                    (b"x-ratelimit-remaining", str(rem).encode("latin-1")),
                ]
            )

        async def _send_hdr(msg: Message) -> None:
            if msg["type"] == "http.response.start":
                raw_h: list[tuple[bytes, bytes]] = list(msg.get("headers") or [])
                ex = {k.lower() for k, _ in raw_h}
                for hk, hv in rh:
                    if hk.lower() not in ex:
                        raw_h.append((hk, hv))
                        ex.add(hk.lower())
                msg = {**msg, "headers": raw_h}
            await send(msg)

        tok = _CURRENT_TENANT_CTX.set(res)
        try:
            await self.app(scope, d_recv, _send_hdr)
        finally:
            _CURRENT_TENANT_CTX.reset(tok)

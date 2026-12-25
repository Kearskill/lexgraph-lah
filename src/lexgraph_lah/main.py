from __future__ import annotations

import json
import logging
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import urlparse

import uvicorn
from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from pydantic_core import PydanticSerializationError
from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from lexgraph_lah import __version__
from lexgraph_lah.agents.graph import _DEFAULT_TEMPORAL_STORE
from lexgraph_lah.api.routes import router
from lexgraph_lah.config import settings
from lexgraph_lah.db.bootstrap import bootstrap_configured_backends
from lexgraph_lah.graph.deontic_solver import UnknownLawError
from lexgraph_lah.middleware.pii_scrubber import PIIScrubberMiddleware
from lexgraph_lah.middleware.request_size import RequestSizeMiddleware
from lexgraph_lah.security.auth import EnterpriseSecurityMiddleware, read_api_keys
from lexgraph_lah.telemetry.tracer import telemetry_registry

logger = logging.getLogger(__name__)
WORD_ADDIN_FRAME_ANCESTORS_CSP = (
    "frame-ancestors 'self' https://*.officeapps.live.com "
    "https://*.office.com https://*.sharepoint.com"
)


def _is_allowed_office_origin(origin: str) -> bool:
    """Checks whether an HTTP Origin belongs to Office Web, localhost, or configured host."""
    raw = origin.strip().rstrip("/")
    if not raw:
        return False
    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return False

    configured = urlparse(settings.lexgraph_public_base_url.strip())
    if (
        configured.hostname
        and scheme == configured.scheme.lower()
        and host == configured.hostname.lower()
        and parsed.port == configured.port
    ):
        return True

    if host in {"localhost", "127.0.0.1"} and scheme in {"http", "https"}:
        return True

    return scheme == "https" and (
        host.endswith((".officeapps.live.com", ".office.com", ".sharepoint.com"))
        or host in {"officeapps.live.com", "office.com", "sharepoint.com"}
    )


class WordAddinHeadersMiddleware:
    """
    Pure ASGI middleware setting Office Web `frame-ancestors` CSP on `/word-addin/*`
    and CORS headers for Office.js Task Pane requests without buffering SSE streams.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "/")
        method = str(scope.get("method") or "GET").upper()
        req_headers = Headers(scope=scope)
        origin = (req_headers.get("origin") or "").strip()
        origin_allowed = _is_allowed_office_origin(origin)
        is_word_addin = path.startswith("/word-addin")

        if method == "OPTIONS" and origin_allowed:
            preflight_headers = {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                "Access-Control-Allow-Headers": (
                    "Content-Type, Authorization, X-API-Key, X-Tenant-ID"
                ),
                "Access-Control-Max-Age": "600",
                "Vary": "Origin",
            }
            if is_word_addin:
                preflight_headers["Content-Security-Policy"] = (
                    WORD_ADDIN_FRAME_ANCESTORS_CSP
                )
            resp = Response(status_code=204, headers=preflight_headers)
            await resp(scope, receive, send)
            return

        async def _send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                if is_word_addin:
                    headers["Content-Security-Policy"] = WORD_ADDIN_FRAME_ANCESTORS_CSP
                if origin_allowed:
                    headers["Access-Control-Allow-Origin"] = origin
                    headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
                    headers["Access-Control-Allow-Headers"] = (
                        "Content-Type, Authorization, X-API-Key, X-Tenant-ID"
                    )
                    headers["Vary"] = "Origin"
            await send(message)

        await self.app(scope, receive, _send_wrapper)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Bootstraps configured DB schemas idempotently at startup and closes cleanly."""
    if settings.auto_bootstrap_db:
        bootstrap_configured_backends()
    for problem in read_api_keys(settings.resolved_api_keys_raw())[1]:
        logger.error("Configured API keys: %s", problem)
    if settings.app_env.strip().lower() != "test":
        telemetry_registry.init_otel(endpoint=settings.phoenix_collector_endpoint)
    yield
    backend = getattr(_DEFAULT_TEMPORAL_STORE, "backend", None)
    if backend is not None and hasattr(backend, "close"):
        backend.close()


async def _refuse_invalid_request(_request: Request, exc: Exception) -> Response:
    """Names the mistakes. FastAPI's own answer repeats the input, which may be a whole
    contract, and fails (HTTP 500) on input that is not text."""
    errors = exc.errors() if isinstance(exc, RequestValidationError) else []
    detail = [{k: e[k] for k in ("type", "loc", "msg")} for e in errors]
    return Response(
        json.dumps({"detail": detail}), status_code=422, media_type="application/json"
    )


async def _refuse_half_characters(_request: Request, exc: Exception) -> Response:
    """Half of an emoji, as left by cutting a text, can be read but not sent back."""
    if "surrogates not allowed" not in str(exc):
        raise exc
    return JSONResponse(
        {"detail": "The request contains half a character, such as a cut emoji."},
        status_code=422,
    )


async def _refuse_unknown_law(_request: Request, exc: Exception) -> Response:
    return JSONResponse({"detail": str(exc)}, status_code=422)


def create_app() -> FastAPI:
    app = FastAPI(
        title="lexgraph-lah",
        description=(
            "Point-in-Time Legal Graph-RAG, Automated Entity/Citation Verification, "
            "and FinOps-Instrumented Compliance Engine"
        ),
        version=__version__,
        lifespan=lifespan,
    )
    app.add_exception_handler(RequestValidationError, _refuse_invalid_request)
    app.add_exception_handler(PydanticSerializationError, _refuse_half_characters)
    app.add_exception_handler(UnknownLawError, _refuse_unknown_law)
    app.add_middleware(PIIScrubberMiddleware)
    app.add_middleware(EnterpriseSecurityMiddleware)
    app.add_middleware(RequestSizeMiddleware)
    app.add_middleware(WordAddinHeadersMiddleware)
    app.include_router(router)
    return app


app = create_app()


def main(argv: list[str] | None = None) -> None:
    """Runs a CLI command, or starts the API server when called without arguments."""
    if cli_args := list(sys.argv[1:] if argv is None else argv):
        from lexgraph_lah.cli.commands import run_cli

        raise SystemExit(run_cli(cli_args))

    uvicorn.run(
        "lexgraph_lah.main:app",
        host="0.0.0.0",
        port=8000,
        reload=False,
        timeout_graceful_shutdown=30,
    )


if __name__ == "__main__":
    main()

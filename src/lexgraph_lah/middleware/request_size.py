"""Refuses requests that are too large before they fill the memory."""

from __future__ import annotations

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from lexgraph_lah.config import settings


class RequestSizeMiddleware:
    """Answers HTTP 413 when a request is larger than `settings.max_request_bytes`."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit, size, answered = settings.max_request_bytes, 0, False
        detail = (
            f"The request is larger than {limit / 2**20:.3g} MB, the most that "
            "this server accepts (MAX_REQUEST_BYTES)."
        )

        async def counted() -> Message:
            nonlocal size
            message = await receive()
            size += len(message.get("body", b""))
            if size > limit and not answered:
                raise OverflowError(detail)
            return message

        async def answer(message: Message) -> None:
            """Passes on the app's answer, but not the one to a request that was cut off."""
            nonlocal answered
            if answered or size <= limit:
                answered = True
                await send(message)

        declared = Headers(scope=scope).get("content-length", "")
        if declared.isdecimal() and int(declared) > limit:
            size = int(declared)
        else:
            try:
                await self.app(scope, counted, answer)
            except Exception:
                if answered or size <= limit:
                    raise
        if size > limit and not answered:
            refusal = JSONResponse({"detail": detail}, status_code=413)
            await refusal(scope, receive, send)

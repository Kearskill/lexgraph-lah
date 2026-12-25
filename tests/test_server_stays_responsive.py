"""Heavy requests run apart from the server's event loop, and requests have a size limit."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import AsyncIterator, Iterator
from contextvars import ContextVar
from typing import Any

import httpx
import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from lexgraph_lah.api import routes
from lexgraph_lah.api.offload import iterate_apart, run_apart
from lexgraph_lah.api.v2_routes import v2_router
from lexgraph_lah.api.v2_xlsx_routes import v2_xlsx_router
from lexgraph_lah.api.v21_routes import v21_router
from lexgraph_lah.config import settings
from lexgraph_lah.main import app

CONTRACT = {"document_id": "D", "raw_text": "Clause 1: Vendor keeps personal data."}


@pytest.mark.asyncio
async def test_the_server_answers_while_a_heavy_request_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started, go_on = threading.Event(), threading.Event()

    def slow(text: str) -> Any:
        started.set()
        assert go_on.wait(20), "the server did not answer during the heavy request"
        return scrub(text)

    scrub = routes.scrub_malaysian_pii
    monkeypatch.setattr(routes, "scrub_malaysian_pii", slow)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        heavy = asyncio.create_task(
            client.post("/api/v1/pii/scrub", json={"text": "hello"})
        )
        while not started.is_set():
            await asyncio.sleep(0.01)
        health = await client.get("/health")
        go_on.set()

        assert health.status_code == 200
        assert (await heavy).json()["masked_text"] == "hello"


def test_every_post_handler_runs_apart() -> None:
    routers = (routes.router, v2_router, v2_xlsx_router, v21_router)
    posts = [
        route
        for router in routers
        for route in router.routes
        if isinstance(route, APIRoute) and "POST" in (route.methods or ())
    ]

    assert {"/compliance/check", "/api/v1/myinvois/reconcile"} < {r.path for r in posts}
    assert [r.path for r in posts if not hasattr(r.endpoint, "__wrapped__")] == []


def test_a_check_is_streamed_to_its_end() -> None:
    events = TestClient(app).post("/compliance/stream", json=CONTRACT).text

    assert events.count("event: node_update") > 2
    assert events.rstrip().splitlines()[-2] == "event: complete"


@pytest.mark.asyncio
async def test_work_keeps_the_context_of_its_request_and_reports_errors() -> None:
    tenant: ContextVar[str] = ContextVar("tenant")
    tenant.set("firm-a")

    async def read() -> tuple[str, str]:
        return tenant.get(), threading.current_thread().name

    async def fail() -> None:
        raise ValueError("no such law")

    async def items() -> AsyncIterator[int]:
        yield 1
        yield 2
        raise ValueError("cut off")

    assert await run_apart(read()) == ("firm-a", "heavy-work")
    with pytest.raises(ValueError, match="no such law"):
        await run_apart(fail())
    seen = []
    with pytest.raises(ValueError, match="cut off"):
        async for item in iterate_apart(items()):
            seen.append(item)
    assert seen == [1, 2]


@pytest.mark.parametrize("path", ["/compliance/check", "/compliance/upload", "/mcp"])
@pytest.mark.parametrize("chunked", [False, True])
def test_a_request_that_is_too_large_is_refused(
    monkeypatch: pytest.MonkeyPatch, path: str, chunked: bool
) -> None:
    monkeypatch.setattr(settings, "max_request_bytes", 2 * 2**20)

    def chunks() -> Iterator[bytes]:
        for _ in range(3):
            yield b" " * 2**20

    response = TestClient(app).post(
        path,
        content=chunks() if chunked else b" " * (3 * 2**20),
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 413
    assert response.json()["detail"].startswith("The request is larger than 2 MB")


def test_a_request_within_the_limit_is_accepted() -> None:
    assert settings.max_request_bytes == 50 * 2**20
    assert TestClient(app).post("/compliance/check", json=CONTRACT).status_code == 200

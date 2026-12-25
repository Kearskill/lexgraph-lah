"""Runs heavy requests apart from the server's event loop, so that it goes on answering.

Checking a contract is a long calculation with waits for the model in between. It runs on an
event loop in a thread of its own. There is one such thread, so that heavy requests still take
turns: Z3 and the caches were never used by two of them at once.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import AsyncIterator, Callable, Coroutine
from functools import cache, wraps
from typing import Any

from fastapi import Request

_DONE = object()


@cache
def _work_loop() -> asyncio.AbstractEventLoop:
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, name="heavy-work", daemon=True).start()
    return loop


async def run_apart[T](work: Coroutine[Any, Any, T]) -> T:
    if asyncio.get_running_loop() is _work_loop():
        return await work
    return await asyncio.wrap_future(
        asyncio.run_coroutine_threadsafe(work, _work_loop())
    )


def apart[**P, T](
    handler: Callable[P, Coroutine[Any, Any, T]],
) -> Callable[P, Coroutine[Any, Any, T]]:
    """Marks a request handler as heavy. It goes below the `@router` line."""

    @wraps(handler)
    async def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
        for value in (*args, *kwargs.values()):
            if isinstance(value, Request):
                await value.body()  # only the server's loop can read it; it is kept
        return await run_apart(handler(*args, **kwargs))

    return wrapper


async def iterate_apart[T](items: AsyncIterator[T]) -> AsyncIterator[T]:
    """Hands over the items of a stream one by one while they are made apart."""
    here, ready = asyncio.get_running_loop(), asyncio.Queue[Any]()

    async def fill() -> None:
        try:
            async for item in items:
                here.call_soon_threadsafe(ready.put_nowait, item)
        finally:
            here.call_soon_threadsafe(ready.put_nowait, _DONE)

    work = asyncio.run_coroutine_threadsafe(fill(), _work_loop())
    try:
        while (item := await ready.get()) is not _DONE:
            yield item
        await asyncio.wrap_future(work)  # raises what the work raised
    finally:
        work.cancel()

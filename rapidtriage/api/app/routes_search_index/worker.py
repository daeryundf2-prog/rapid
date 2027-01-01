"""Cancellable query work in a thread, and the answers to a missing index or a bad query."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from ....core.search_index.build import read_index_meta
from ....core.search_index.query import QueryError
from ..search_index_service import CORRUPT_INDEX, NO_INDEX, QuerySlot


def query_error(exc: QueryError) -> JSONResponse:
    """400 ``{"detail": "질의 7번째 글자: …", "position": 7}``; 404 for a missing hash set, 409 for an outdated or
    damaged index, 503 when the index or the case DB cannot be read now."""
    if exc.status == 404:
        return JSONResponse(status_code=404, content={"detail": exc.detail})
    return JSONResponse(status_code=exc.status, content={"detail": exc.detail, "position": exc.position, "message": exc.message})


class RequestGone(Exception):
    """The request ended before its worker started (the slot was already given back)."""


def _forget_result(worker: asyncio.Task[dict[str, object]]) -> None:
    """Take the error of a worker whose request is gone, so that asyncio does not warn that nobody read it."""
    if not worker.cancelled():
        worker.exception()


async def run_cancellable(request: Request, work: Callable[[threading.Event], dict[str, object]], slot: QuerySlot) -> dict[str, object]:
    """Run ``work(cancel_event)`` in a worker thread holding ``slot``.

    A client disconnect or a cancelled request task sets the cancel event (the engine
    stops at its next progress check). The slot is released in the worker's ``finally``
    -- so it is held exactly as long as the work runs -- or here when the worker never
    started; it is never leaked.
    """
    cancel = threading.Event()

    def runner() -> dict[str, object]:
        if not slot.claim():
            raise RequestGone()
        try:
            return work(cancel)
        finally:
            slot.release()

    async def watch() -> None:
        # WHY: format: Request.is_disconnected() never tells it below an HTTP middleware (the token check), so the message itself is awaited.
        while (await request.receive())["type"] != "http.disconnect":
            pass
        cancel.set()

    watcher = asyncio.create_task(watch())
    # WHY: format: a cancelled run_in_threadpool may return only after its thread has ended (anyio 4.17, and every version when an anyio
    # cancel scope is cancelled), too late to tell the thread. So the thread has a task of its own and this one only waits for it.
    worker = asyncio.create_task(run_in_threadpool(runner))
    worker.add_done_callback(_forget_result)
    try:
        await asyncio.wait({worker})
        return worker.result()
    except BaseException:
        cancel.set()
        raise
    finally:
        watcher.cancel()
        if slot.release_unstarted():
            worker.cancel()


def load_meta(index_path: Path) -> dict[str, object]:
    """Index meta or 404 (no index) / 409 (unreadable); a short lock is retried (never a false 404)."""
    meta, unreadable = read_index_meta(index_path)
    if meta is None:
        if unreadable is not None:
            raise HTTPException(status_code=409, detail=CORRUPT_INDEX.format(reason=unreadable))
        raise HTTPException(status_code=404, detail=NO_INDEX)
    return meta

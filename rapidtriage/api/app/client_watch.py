"""Stop the long reads of a request whose client has gone (:mod:`rapidtriage.core.client_waiting`)."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import AsyncIterator

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from ...core.client_waiting import CLIENT_GONE, ClientGone


async def watch_client(request: Request) -> AsyncIterator[None]:
    """Route dependency: :func:`raise_if_client_gone` stops the endpoint once the client has closed the request."""
    gone = threading.Event()

    async def watch() -> None:
        # WHY: is_disconnected() never tells it below the auth middleware, and evidence rows would be read for no one.
        while (await request.receive())["type"] != "http.disconnect":
            pass
        gone.set()

    CLIENT_GONE.set(gone)
    watcher = asyncio.create_task(watch())
    try:
        yield
    finally:
        watcher.cancel()


def install_client_gone(api: FastAPI) -> None:
    @api.exception_handler(ClientGone)
    async def client_gone(_request: Request, _exc: ClientGone) -> JSONResponse:
        return JSONResponse(status_code=499, content={"detail": "요청한 화면이 닫혀 읽기를 멈췄습니다"})

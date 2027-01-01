"""Whether the screen that asked for a long read still waits for the answer."""

from __future__ import annotations

import threading
from contextvars import ContextVar

CLIENT_GONE: ContextVar[threading.Event | None] = ContextVar("rapidtriage_client_gone", default=None)


class ClientGone(Exception):
    """No one reads the answer any more."""


def raise_if_client_gone() -> None:
    """Stop a scan of evidence rows whose answer no one waits for; outside a watched request this does nothing."""
    gone = CLIENT_GONE.get()
    if gone is not None and gone.is_set():
        raise ClientGone

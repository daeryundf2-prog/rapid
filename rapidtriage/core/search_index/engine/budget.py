"""Wall-clock budget and client cancellation of one query."""

from __future__ import annotations

import threading
import time

from ..schema import QUERY_BUDGET_SECONDS

DEFAULT_BUDGET_SECONDS = QUERY_BUDGET_SECONDS


class Interrupted(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Budget:
    """Wall-clock budget + client cancellation, polled by the SQLite progress handler and Python loops."""

    def __init__(self, seconds: float, cancel_event: threading.Event | None = None) -> None:
        self.started = time.monotonic()
        self.deadline = self.started + max(0.0, seconds)
        self.seconds = seconds
        self.cancel_event = cancel_event
        self.reason: str | None = None

    def expired(self) -> bool:
        if self.reason is not None:
            return True
        if self.cancel_event is not None and self.cancel_event.is_set():
            self.reason = "클라이언트 연결이 끊겨 검색을 중단했습니다"
        elif time.monotonic() >= self.deadline:
            self.reason = f"시간 예산({self.seconds:g}초)을 넘어 검색을 중단했습니다"
        return self.reason is not None

    def check(self) -> None:
        if self.expired():
            raise Interrupted(self.reason or "")

    def elapsed_ms(self) -> int:
        return int((time.monotonic() - self.started) * 1000)

    @property
    def cancelled(self) -> bool:
        return self.cancel_event is not None and self.cancel_event.is_set()

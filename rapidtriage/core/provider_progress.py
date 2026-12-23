"""Phase messages from inside a provider's ``collect`` (run progress).

A provider's progress is otherwise only its row count, which stands still
while the provider walks a large tree without yielding (``windows-filesystem``
reads the header of every file and buffers its few mismatch rows until the
scan totals are known: close to an hour without a new row on a full volume).
``stream_artifact_collection`` installs a sink for the thread that runs
``collect``; providers call :func:`report_provider_progress` with a short
Korean phase message. Without a sink (CLI, tests) the call does nothing.

The run's own long stages (fingerprint, docs, files, timeline) run on the
pipeline thread instead of a provider thread. :func:`stage_control` installs
the plan's cancel check and the task's message reporter for that thread:
their loops ask :func:`stage_tick` once per file, and the hash loops call
:func:`raise_if_stage_cancelled` once per chunk so a cancel also lands inside
one large file. Outside a stage (CLI commands, API threads) both do nothing.
"""

from __future__ import annotations

import contextlib
import threading
import time
from collections.abc import Callable, Iterator
from typing import TypeVar

ProviderMessageSink = Callable[[str], None]
Result = TypeVar("Result")

# Files between two scan messages of a provider's tree walk.
PROVIDER_SCAN_REPORT_EVERY = 2_000

STAGE_REPORT_SECONDS = 1.0
"""Seconds between two progress messages of a run stage; the state file is not rewritten per file."""

_state = threading.local()


@contextlib.contextmanager
def provider_progress_sink(sink: ProviderMessageSink | None) -> Iterator[None]:
    """Route :func:`report_provider_progress` calls of this thread to ``sink``."""
    previous = getattr(_state, "sink", None)
    _state.sink = sink
    try:
        yield
    finally:
        _state.sink = previous


def report_provider_progress(message: str) -> None:
    sink = getattr(_state, "sink", None)
    if sink is not None:
        sink(message)


class CountMessage(str):
    """``<label> <done>/<total>개`` that also carries its numbers, so the run can measure the speed.

    ``total`` is ``None`` when it is not known. ``detail`` follows the count in the text."""

    label: str
    done: int
    total: int | None

    def __new__(cls, label: str, done: int, total: int | None = None, *, unit: str = "개", detail: str = "") -> CountMessage:
        count = f"{done:,}" if total is None else f"{done:,}/{total:,}"
        message = super().__new__(cls, f"{label} {count}{unit}{detail}")
        message.label, message.done, message.total = label, done, total
        return message

    def __reduce__(self) -> tuple[object, ...]:
        return _restore_count_message, (str(self), self.label, self.done, self.total)


def _restore_count_message(text: str, label: str, done: int, total: int | None) -> CountMessage:
    message = str.__new__(CountMessage, text)
    message.label, message.done, message.total = label, done, total
    return message


class StageCancelled(Exception):
    """The examiner cancelled the running stage; raised between two chunks of one read."""


class StageControl:
    """Cancel check and progress reporter of the stage running on this thread.

    ``interrupted`` turns true once a loop of the stage was told to stop, so
    the stage's output is known to be incomplete. A cancel that arrives after
    the last loop leaves it false: that output is complete.
    """

    def __init__(self, check_cancel: Callable[[], bool], on_message: ProviderMessageSink) -> None:
        self._check_cancel = check_cancel
        self._on_message = on_message
        self._next_report = 0.0
        self.interrupted = False

    def cancelled(self) -> bool:
        if not self.interrupted and self._check_cancel():
            self.interrupted = True
        return self.interrupted

    def report(self, label: str, done: int, total: int | None) -> None:
        now = time.monotonic()
        if now < self._next_report:
            return
        self._next_report = now + STAGE_REPORT_SECONDS
        self._on_message(CountMessage(label, done, total))


@contextlib.contextmanager
def stage_control(check_cancel: Callable[[], bool], on_message: ProviderMessageSink) -> Iterator[StageControl]:
    """Make the stage run inside the block cancellable and let it report file counts."""
    previous = getattr(_state, "stage", None)
    control = StageControl(check_cancel, on_message)
    _state.stage = control
    try:
        yield control
    finally:
        _state.stage = previous


def current_stage() -> StageControl | None:
    """The run stage of this thread, for :func:`adopt_stage`."""
    return getattr(_state, "stage", None)


def adopt_stage(stage: StageControl | None, function: Callable[..., Result], *args: object) -> Result:
    """``function(*args)`` on a helper thread of ``stage``: a cancel of the stage reaches it too."""
    previous = getattr(_state, "stage", None)
    _state.stage = stage
    try:
        return function(*args)
    finally:
        _state.stage = previous


def stage_tick(label: str, done: int, total: int | None = None) -> bool:
    """Report ``done`` files at most once a second; ``True`` when the stage must stop here."""
    control: StageControl | None = getattr(_state, "stage", None)
    if control is None:
        return False
    if control.cancelled():
        return True
    control.report(label, done, total)
    return False


def stage_cancelled() -> bool:
    """Whether the stage on this thread must stop (no progress message)."""
    control: StageControl | None = getattr(_state, "stage", None)
    return control is not None and control.cancelled()


def raise_if_stage_cancelled() -> None:
    if stage_cancelled():
        raise StageCancelled

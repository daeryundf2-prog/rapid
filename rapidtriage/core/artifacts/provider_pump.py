"""Run a provider in its own thread so a cancel can land while it is busy."""

from __future__ import annotations

import contextlib
import threading
from collections import deque
from collections.abc import Callable, Iterator
from pathlib import Path

from ...artifacts import collect_rows
from ..collection_scope import evidence_kind, evidence_scratch, provider_decoders
from ..collection_scope import scopes as collection_scopes
from ..provider_progress import ProviderMessageSink, provider_progress_sink

# A cancellable collection runs the provider in its own daemon thread
# ("rapidtriage-provider-<kind>") so a cancel lands even while the provider
# is inside one long call: the writer closes and finishes the JSONL with the
# rows received so far, then waits at most PROVIDER_STOP_GRACE_SECONDS for
# the provider thread. A provider still inside its call after that is
# reported (``provider_stop_timeout``) and left behind; it holds none of the
# run's output files and its later rows are dropped.
PROVIDER_THREAD_PREFIX = "rapidtriage-provider-"
_PUMP_MAX_PENDING = 1024
_PUMP_LOW_WATER = _PUMP_MAX_PENDING // 2
_PUMP_WAIT_SECONDS = 0.25


class _ProviderPump:
    """Run ``collector.collect`` in a daemon thread; hand rows over a bounded deque.

    The consumer (the writer) never blocks on the provider for longer than
    ``_PUMP_WAIT_SECONDS`` without asking ``check_cancel``. The generator is
    advanced and closed only by the provider thread.
    """

    def __init__(
        self, collector: object, root: Path, *, kind: str, on_message: ProviderMessageSink | None = None
    ) -> None:
        self._collector = collector
        self._root = root
        self._on_message = on_message
        self._items: deque[object] = deque()
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._space = threading.Event()
        self._consumer_waiting = False
        self._producer_waiting = False
        self._done = False
        self._error: BaseException | None = None
        self.cancelled = False
        self._collection_scopes = collection_scopes.get()
        self._evidence_scratch = evidence_scratch.get()
        self._evidence_kind = evidence_kind.get()
        self._decoder_counts = provider_decoders.get()
        self.thread = threading.Thread(target=self._produce, name=f"{PROVIDER_THREAD_PREFIX}{kind}", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def _produce(self) -> None:
        collection_scopes.set(self._collection_scopes)
        evidence_scratch.set(self._evidence_scratch)
        evidence_kind.set(self._evidence_kind)
        provider_decoders.set(self._decoder_counts)
        with provider_progress_sink(self._on_message):
            self._produce_rows()

    def _produce_rows(self) -> None:
        generator = None
        try:
            generator = collect_rows(self._collector, self._root)
            for item in generator:
                if self._stop.is_set():
                    break  # cancelled while the provider was inside its call: drop the row
                self._items.append(item)
                if self._consumer_waiting:
                    self._ready.set()
                while len(self._items) >= _PUMP_MAX_PENDING and not self._stop.is_set():
                    self._producer_waiting = True
                    self._space.clear()
                    if len(self._items) >= _PUMP_MAX_PENDING and not self._stop.is_set():
                        self._space.wait(_PUMP_WAIT_SECONDS)
                    self._producer_waiting = False
        except BaseException as exc:  # handed to the writer thread (isolated failure)
            self._error = exc
        finally:
            if self._stop.is_set() and generator is not None:
                close = getattr(generator, "close", None)
                # Cleanup errors of a cancelled provider are not parser errors.
                with contextlib.suppress(Exception):
                    if callable(close):
                        close()
            self._done = True
            self._ready.set()

    def iterate(self, check_cancel: Callable[[], bool]) -> Iterator[object]:
        """Provider rows in order; stops early (``cancelled``) when ``check_cancel`` says so."""
        items = self._items
        while True:
            try:
                item = items.popleft()
            except IndexError:
                if self._done:
                    if items:
                        continue
                    if self._error is not None:
                        raise self._error
                    return
                self._consumer_waiting = True
                self._ready.clear()
                if not items and not self._done:
                    self._ready.wait(_PUMP_WAIT_SECONDS)
                self._consumer_waiting = False
                if not items and check_cancel():
                    self.cancelled = True
                    return
                continue
            if self._producer_waiting and len(items) <= _PUMP_LOW_WATER:
                self._space.set()
            yield item

    def request_stop(self) -> None:
        self._stop.set()
        self._space.set()

    def stop(self, grace_seconds: float) -> bool:
        """Ask the provider thread to stop; ``True`` once it has ended within ``grace_seconds``."""
        self.request_stop()
        self.thread.join(max(0.0, grace_seconds))
        return not self.thread.is_alive()

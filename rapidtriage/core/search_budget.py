"""Wall-clock budget for unified search (scan and index backends).

A search never blocks for minutes: every source scan checks a deadline per
row and stops when it passes, and the response then reports
``truncated: true`` with per-source ``scanned`` counters.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .client_waiting import raise_if_client_gone

SCAN_BUDGET_ENV = "RAPIDTRIAGE_SEARCH_SCAN_BUDGET_SECONDS"
DEFAULT_SCAN_BUDGET_SECONDS = 20.0
FINALIZE_RESERVE_FRACTION = 0.1
FINALIZE_RESERVE_MAX_SECONDS = 2.0
WAITING_CHECK_SECONDS = 0.25


def resolve_scan_budget_seconds(value: float | None = None) -> float:
    """Budget in seconds: explicit value, else the environment, else 20 s.

    ``0`` (or a negative value) disables the budget (unbounded scan).
    """
    if value is None:
        raw = os.environ.get(SCAN_BUDGET_ENV, "").strip()
        try:
            value = float(raw) if raw else DEFAULT_SCAN_BUDGET_SECONDS
        except ValueError:
            value = DEFAULT_SCAN_BUDGET_SECONDS
    return max(0.0, float(value))


class SourceScan:
    """Per-source scan slice: counts rows and enforces the slice deadline.

    ``unchecked`` counts the rows that were read but not searched to their end in time,
    ``unread_documents`` the documents whose text could not be read again.
    """

    __slots__ = (
        "deadline", "elapsed", "matches", "rows", "source", "started", "stopped", "unchecked", "unread_documents", "unread_outputs",
    )

    def __init__(self, source: str, deadline: float | None) -> None:
        self.source = source
        self.deadline = deadline
        self.rows = 0
        self.matches = 0
        self.unchecked = 0
        self.stopped = ""
        self.unread_documents = 0
        self.unread_outputs: list[str] = []
        self.started = time.monotonic()
        self.elapsed = 0.0

    def tick(self) -> bool:
        """Count one scanned row; False once the slice deadline has passed."""
        raise_if_client_gone()
        if self.deadline is not None and time.monotonic() >= self.deadline:
            self.stopped = "budget"
            return False
        self.rows += 1
        return True

    def unreadable(self, path: Path) -> None:
        """Note an output file that is missing or damaged: what it held was not searched."""
        if path.name not in self.unread_outputs:
            self.unread_outputs.append(path.name)

    def finish(self, *, matches: int, limit_reached: bool) -> None:
        self.matches = matches
        if not self.stopped and limit_reached:
            self.stopped = "limit"
        self.elapsed = time.monotonic() - self.started

    def to_dict(self) -> dict[str, object]:
        return {
            "rows": self.rows,
            "matches": self.matches,
            "complete": not (self.stopped or self.unchecked or self.unread_documents or self.unread_outputs),
            "unchecked_rows": self.unchecked,
            "stopped": self.stopped or None,
            "elapsed_ms": round(self.elapsed * 1000, 1),
            **({"unread_documents": self.unread_documents} if self.unread_documents else {}),
            **({"unread_outputs": list(self.unread_outputs)} if self.unread_outputs else {}),
        }


class SearchBudget:
    """Overall search deadline, split fairly across the sources still to run."""

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self.started = time.monotonic()
        # The budget covers the whole request: source scans stop early enough
        # to leave time for building the response (enrichment, analysis).
        reserve = min(FINALIZE_RESERVE_MAX_SECONDS, seconds * FINALIZE_RESERVE_FRACTION)
        self.deadline = self.started + seconds - reserve if seconds > 0 else None
        self.sources: dict[str, SourceScan] = {}

    def start_source(self, source: str, *, sources_left: int = 1) -> SourceScan:
        """Begin a source scan with an equal share of the remaining budget.

        Time a fast source does not use carries over to the next ones, so a
        slow source (documents re-extracting text) cannot starve the rest.
        """
        deadline = None
        if self.deadline is not None:
            now = time.monotonic()
            deadline = now + max(0.0, self.deadline - now) / max(1, sources_left)
        scan = SourceScan(source, deadline)
        self.sources[source] = scan
        return scan

    @contextmanager
    def preparing(self, lock: threading.Lock) -> Iterator[None]:
        """Hold ``lock`` for work that every search of the index needs once.

        WHY: evidence: its time is not the time of the scan, which would leave rows unsearched in the first search only."""
        began = time.monotonic()
        while not lock.acquire(timeout=WAITING_CHECK_SECONDS):
            raise_if_client_gone()
        try:
            yield
        finally:
            lock.release()
            spent = time.monotonic() - began
            for limited in (self, *self.sources.values()):
                if limited.deadline is not None:
                    limited.deadline += spent

    def skip_source(self, source: str, reason: str) -> None:
        scan = SourceScan(source, None)
        scan.stopped = reason
        self.sources[source] = scan

    @property
    def truncated(self) -> bool:
        return any(scan.stopped == "budget" or scan.unchecked for scan in self.sources.values())

    @property
    def unread_outputs(self) -> list[str]:
        return sorted({name for scan in self.sources.values() for name in scan.unread_outputs})

    @property
    def unread_documents(self) -> int:
        return sum(scan.unread_documents for scan in self.sources.values())

    def elapsed_ms(self) -> float:
        return round((time.monotonic() - self.started) * 1000, 1)

    def scanned(self) -> dict[str, dict[str, object]]:
        return {source: scan.to_dict() for source, scan in self.sources.items()}

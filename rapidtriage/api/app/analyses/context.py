"""Kind spec and the context a kind runner works with: progress, rows, cancellation."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel

from ....core.analysis_state import STATE_FILE_NAME
from ....core.json_safe import json_default
from ....core.run.plan import owner_record
from .scope import RunScope
from .state import (
    ACTIVE_STATUSES,
    LOGGER,
    PROGRESS_WRITE_INTERVAL_SECONDS,
    ROWS_FILE_NAME,
    RUNNING_PERCENT_CAP,
    AnalysisCancelled,
    AnalysisFailure,
    atomic_write_json,
    write_terminal_json,
)

# --- kind registry ------------------------------------------------------------


@dataclass(frozen=True)
class AnalysisSpec:
    """One analysis kind: option model, path preparation and runner."""

    kind: str
    label: str
    unit: str
    options_model: type[BaseModel]
    run: Callable[[AnalysisContext], None]
    # Validates/normalizes options against the run (403 for paths outside roots).
    prepare: Callable[[BaseModel, RunScope], dict[str, object]] | None = None
    field_labels: Mapping[str, str] = field(default_factory=dict)


# --- context ------------------------------------------------------------------


@dataclass(frozen=True, slots=True, eq=False)
class AnalysisOwner:
    """An app's job identity and automatic follow-up policy."""

    auto_search_index: bool


class AnalysisContext:
    """What a kind runner sees: options, run scope, progress, rows, cancellation."""

    def __init__(
        self,
        *,
        scope: RunScope,
        spec: AnalysisSpec,
        state: dict[str, object],
        directory: Path,
        options: BaseModel,
        owner: object | None = None,
    ) -> None:
        self.scope = scope
        self.spec = spec
        # The app (``create_app`` token) that submitted it; its shutdown cancels only these.
        self.owner = owner
        self.state = state
        self.directory = directory
        self.options = options
        self.cancel_event = threading.Event()
        self._shutdown_requested = False
        self.lock = threading.RLock()
        self.summary: dict[str, object] = state.setdefault("summary", {})  # type: ignore[assignment]
        self._rows_handle = None
        self._pending_rows = 0
        self._saved_row_count = 0
        self._rows_error: str | None = None
        self._bytes_written = 0
        self._last_write = 0.0

    # -- state persistence ---------------------------------------------------

    @property
    def state_path(self) -> Path:
        return self.directory / STATE_FILE_NAME

    @property
    def rows_path(self) -> Path:
        return self.directory / ROWS_FILE_NAME

    def _record_rows_error_locked(self, exc: OSError) -> None:
        if self._rows_error is None:
            self._rows_error = f"분석 결과 행을 저장하지 못했습니다: {exc}"
            LOGGER.warning("analysis rows write failed for %s: %s", self.rows_path, exc)
        # WHY: a failed write or flush can leave a partial JSONL tail; its rows are not published.
        self._pending_rows = 0

    def _commit_rows_locked(self) -> None:
        if self._pending_rows:
            self.state["row_count"] = int(self.state.get("row_count") or 0) + self._pending_rows
            self._pending_rows = 0

    def _flush_rows_locked(self) -> None:
        if self._rows_error is not None:
            return
        if self._rows_handle is not None:
            try:
                self._rows_handle.flush()
            except OSError as exc:
                self._record_rows_error_locked(exc)
                return
        self._commit_rows_locked()

    def write_state(self, *, force: bool = True, terminal: bool = False) -> bool:
        """Return whether a checkpoint recording the flushed rows was saved."""
        with self.lock:
            now = time.monotonic()
            if not force and now - self._last_write < PROGRESS_WRITE_INTERVAL_SECONDS:
                return False
            self._flush_rows_locked()
            self._last_write = now
            if self.state.get("status") in ACTIVE_STATUSES:
                self.state["_owner"] = owner_record()
            else:
                self.state.pop("_owner", None)
            try:
                if terminal:
                    write_terminal_json(self.state_path, self.state)
                else:
                    atomic_write_json(self.state_path, self.state)
            except OSError as exc:  # state bookkeeping must not kill the analysis
                LOGGER.warning("analysis state write failed for %s: %s", self.state_path, exc)
                return False
            self._saved_row_count = int(self.state.get("row_count") or 0)
            return True

    def snapshot(self) -> dict[str, object]:
        with self.lock:
            return json.loads(json.dumps(self.state, default=json_default))

    # -- runner API ----------------------------------------------------------

    def check_cancel(self) -> None:
        if self._rows_error is not None:
            raise AnalysisFailure(self._rows_error)
        if self.cancel_event.is_set():
            raise AnalysisCancelled()

    def _progress(self) -> dict[str, object]:
        progress = self.state.get("progress")
        if not isinstance(progress, dict):
            progress = new_progress(self.spec.unit)
            self.state["progress"] = progress
        return progress

    def progress_done(self) -> int:
        with self.lock:
            return int(self._progress().get("done") or 0)

    def set_total(self, total: int | None, *, unit: str | None = None, message: str | None = None) -> None:
        """Set the unit total; it never drops below the units already done."""
        with self.lock:
            progress = self._progress()
            done = int(progress.get("done") or 0)
            progress["total"] = None if total is None else max(done, int(total))
            if unit:
                progress["unit"] = unit
            if message is not None:
                progress["message"] = message
            refresh_percent(progress)
        self.write_state(force=False)

    def advance(self, count: int = 1, *, message: str | None = None) -> None:
        with self.lock:
            progress = self._progress()
            done = int(progress.get("done") or 0) + max(0, count)
            progress["done"] = done
            total = progress.get("total")
            if isinstance(total, int) and total < done:
                progress["total"] = done
            if message is not None:
                progress["message"] = message
            refresh_percent(progress)
        self.write_state(force=False)

    def extend(self, count: int, *, message: str | None = None) -> None:
        """Grow total and done together (units found and finished in one step)."""
        with self.lock:
            progress = self._progress()
            done = int(progress.get("done") or 0) + max(0, count)
            total = progress.get("total")
            progress["done"] = done
            progress["total"] = max(done, (int(total) if isinstance(total, int) else 0) + max(0, count))
            if message is not None:
                progress["message"] = message
            refresh_percent(progress)
        self.write_state(force=False)

    def set_message(self, message: str) -> None:
        with self.lock:
            self._progress()["message"] = message
        self.write_state(force=False)

    def open_rows(self) -> None:
        with self.lock:
            if self._rows_error is not None:
                raise AnalysisFailure(self._rows_error)
            if self._rows_handle is None:
                self._rows_handle = self.rows_path.open("ab")

    def write_row(self, row: Mapping[str, object]) -> None:
        line = json.dumps(row, ensure_ascii=False, default=json_default).encode("utf-8", "backslashreplace") + b"\n"
        with self.lock:
            self.open_rows()
            assert self._rows_handle is not None
            try:
                self._rows_handle.write(line)
            except OSError as exc:
                self._record_rows_error_locked(exc)
                raise AnalysisFailure(self._rows_error) from exc
            self._pending_rows += 1
            self._bytes_written += len(line)

    def close_rows(self) -> None:
        with self.lock:
            handle, self._rows_handle = self._rows_handle, None
            if handle is None:
                return
            try:
                handle.close()
            except OSError as exc:
                self._record_rows_error_locked(exc)
            else:
                self._commit_rows_locked()

    @property
    def rows_bytes_written(self) -> int:
        """Bytes written to ``rows.jsonl`` by this context: the byte offset of the next row."""
        with self.lock:
            return self._bytes_written

    @property
    def rows_written(self) -> int:
        """Rows written so far (flushed + pending): the ``record_index`` the next row gets."""
        with self.lock:
            return int(self.state.get("row_count") or 0) + self._pending_rows

    def row(
        self, details: Mapping[str, object], *, path: str | None = None, artifact_type: str | None = None
    ) -> dict[str, object]:
        """Build a ``<kind>-row`` record (``artifact_type`` names a typed row of the kind, e.g.
        ``ntfs-timestamp-mismatch`` of ``ntfs-meta``)."""
        record: dict[str, object] = {"artifact_type": artifact_type or f"{self.spec.kind}-row"}
        if path:
            record["path"] = path
        record["details"] = dict(details)
        return record


def new_progress(unit: str) -> dict[str, object]:
    return {"done": 0, "total": None, "unit": unit, "message": "", "percent": None}


def refresh_percent(progress: dict[str, object], *, finished: bool = False) -> None:
    """Percent of done/total, capped at ``RUNNING_PERCENT_CAP`` until the analysis completes."""
    if finished:
        progress["percent"] = 100.0
        return
    total = progress.get("total")
    done = int(progress.get("done") or 0)
    if isinstance(total, int) and total > 0:
        progress["percent"] = round(min(RUNNING_PERCENT_CAP, done * 100.0 / total), 1)
    elif total == 0:
        progress["percent"] = RUNNING_PERCENT_CAP
    else:
        progress["percent"] = None

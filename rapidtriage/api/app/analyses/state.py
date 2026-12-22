"""Analysis constants, exceptions and the state file: atomic writes, ownership, directories."""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re
import threading
import time
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path

from fastapi import HTTPException

from ....core.analysis_state import REPLACE_ATTEMPTS, TERMINAL_STATE_FILE_NAME
from ....core.json_safe import json_default
from ....core.run.plan import boot_id, pid_alive

LOGGER = logging.getLogger(__package__)

ANALYSES_DIR_NAME = "analyses"
ROWS_FILE_NAME = "rows.jsonl"
ANALYSIS_STATE_VERSION = "analysis-state-v1"
ANALYSIS_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ACTIVE_STATUSES = frozenset({"queued", "running"})
RUN_READY_STATUSES = frozenset({"completed", "failed"})
RESTART_MESSAGE = "서버 재시작으로 중단"
ALREADY_RUNNING_MESSAGE = "이미 실행 중인 분석이 있습니다"
PROGRESS_WRITE_INTERVAL_SECONDS = 1.0
HEARTBEAT_INTERVAL_SECONDS = 15.0
HEARTBEAT_STALE_SECONDS = 90.0
BOOT_ID_TOLERANCE_SECONDS = 120
ANALYSIS_MAX_WORKERS = 2
TERMINAL_REPLACE_ATTEMPTS = 40
RUNNING_PERCENT_CAP = 99.9
_BACKSLASH = "\\"


class AnalysisCancelled(Exception):
    """Raised by ``AnalysisContext.check_cancel`` at a unit boundary."""


class AnalysisFailure(Exception):
    """A kind runner's expected failure; ``str(exc)`` is the Korean error shown to the examiner."""


def _state_text(payload: Mapping[str, object]) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2, default=json_default) + "\n"


def atomic_write_json(path: Path, payload: Mapping[str, object], *, attempts: int = REPLACE_ATTEMPTS) -> None:
    """Write ``payload`` as JSON via temp file + ``os.replace`` (retried on Windows sharing errors)."""
    tmp_path = path.with_name(f"{path.name}.{threading.get_ident()}.tmp")
    try:
        tmp_path.write_text(_state_text(payload), encoding="utf-8", errors="backslashreplace")
        for attempt in range(attempts):
            try:
                os.replace(tmp_path, path)
                return
            except PermissionError:
                # Windows refuses to replace a file another reader holds open.
                if attempt == attempts - 1:
                    raise
                time.sleep(0.05)
    except OSError:
        with suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def write_terminal_json(path: Path, payload: Mapping[str, object]) -> None:
    """Publish a terminal checkpoint without truncating a locked progress file."""
    try:
        atomic_write_json(path, payload, attempts=TERMINAL_REPLACE_ATTEMPTS)
    except PermissionError:
        atomic_write_json(path.with_name(TERMINAL_STATE_FILE_NAME), payload)


# --- process ownership ----------------------------------------------------------


def orphan_reason(owner: object, *, now: float | None = None) -> str | None:
    """Why an active state's owner can no longer finish it (``None``: still owned elsewhere)."""
    if not isinstance(owner, Mapping):
        return "owner-missing"
    now = time.time() if now is None else now
    try:
        pid = int(owner.get("pid") or 0)
        owner_boot = int(owner.get("boot_id") or 0)
        heartbeat = float(owner.get("heartbeat_at") or 0.0)
    except (TypeError, ValueError):
        return "owner-invalid"
    if abs(owner_boot - boot_id()) > BOOT_ID_TOLERANCE_SECONDS:
        return "rebooted"
    if pid == os.getpid():
        return "not-active-in-owner"  # this process owns it but no longer runs it
    if not pid_alive(pid):
        return "owner-dead"
    if now - heartbeat > HEARTBEAT_STALE_SECONDS:
        return "heartbeat-stale"
    return None


# --- store --------------------------------------------------------------------


def analyses_root(output_dir: Path) -> Path:
    return Path(output_dir) / ANALYSES_DIR_NAME


def analysis_directory(output_dir: Path, analysis_id: str) -> Path:
    if not ANALYSIS_ID_PATTERN.fullmatch(analysis_id or ""):
        raise HTTPException(status_code=404, detail="분석을 찾을 수 없습니다")
    return analyses_root(output_dir) / analysis_id


def public_state(state: Mapping[str, object]) -> dict[str, object]:
    """AnalysisState as served by the API (internal keys dropped)."""
    return {key: value for key, value in state.items() if not str(key).startswith("_")}


def elapsed_seconds(started_at: object, finished_at: str | None) -> float | None:
    if not started_at or not finished_at:
        return None
    try:
        start = dt.datetime.fromisoformat(str(started_at))
        end = dt.datetime.fromisoformat(finished_at)
    except ValueError:
        return None
    return round(max(0.0, (end - start).total_seconds()), 3)

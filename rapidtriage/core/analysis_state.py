"""Read the persisted analysis checkpoint shared by the workbench, review, and search."""

from __future__ import annotations

import json
import time
from pathlib import Path

from .atomic_files import PROGRESS_REPLACE_ATTEMPTS, REPLACE_RETRY_SECONDS

STATE_FILE_NAME = "analysis.json"
TERMINAL_STATE_FILE_NAME = "analysis.terminal.json"
TERMINAL_STATUSES = ("completed", "cancelled", "failed")


def read_analysis_state(path: Path, *, attempts: int = PROGRESS_REPLACE_ATTEMPTS) -> dict[str, object] | None:
    """Prefer a finished primary checkpoint, then a finished alternate, then progress."""
    state = _read_checkpoint(path, attempts=attempts)
    if state is not None and state.get("status") in TERMINAL_STATUSES:
        return state
    terminal = _read_checkpoint(path.with_name(TERMINAL_STATE_FILE_NAME), attempts=attempts)
    if terminal is not None and terminal.get("status") in TERMINAL_STATUSES:
        return terminal
    return state


def _read_checkpoint(path: Path, *, attempts: int) -> dict[str, object] | None:
    """Retry Windows sharing errors so a concurrent replace does not hide the analysis."""
    for attempt in range(attempts):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except PermissionError:
            if attempt + 1 < attempts:
                time.sleep(REPLACE_RETRY_SECONDS)
        except (OSError, ValueError):
            return None
        else:
            return payload if isinstance(payload, dict) else None
    return None

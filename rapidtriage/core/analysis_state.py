"""Read the persisted analysis checkpoint shared by the workbench, review, and search."""

from __future__ import annotations

import json
import time
from pathlib import Path

STATE_FILE_NAME = "analysis.json"
TERMINAL_STATE_FILE_NAME = "analysis.terminal.json"
TERMINAL_STATUSES = ("completed", "cancelled", "failed")
REPLACE_ATTEMPTS = 5


def read_analysis_state(path: Path, *, attempts: int = REPLACE_ATTEMPTS) -> dict[str, object] | None:
    """Prefer a finished primary checkpoint, then a finished alternate, then progress.

    ``analysis_id`` is the name of the folder that the checkpoint lies in, whatever the checkpoint says."""
    state = _preferred_checkpoint(path, attempts=attempts)
    if state is not None:
        # WHY: evidence: readers join this id to a folder that they read or delete, and a checkpoint can come from someone else.
        state["analysis_id"] = path.parent.name
    return state


def _preferred_checkpoint(path: Path, *, attempts: int) -> dict[str, object] | None:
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
                time.sleep(0.05)
        except (OSError, ValueError):
            return None
        else:
            return payload if isinstance(payload, dict) else None
    return None

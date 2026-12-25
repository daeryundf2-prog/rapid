"""Run checkpoint recording."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import (
    Mapping,
    Sequence,
)
from pathlib import Path

from ..docs import write_result

__all__ = [
    "record_run_checkpoint",
    "write_run_checkpoints",
]


def record_run_checkpoint(
    records: list[dict[str, object]],
    stage: str,
    path: Path,
    *,
    reused: bool,
    delta_merged: bool = False,
    plan_status: str | None = None,
    plan_reason: str | None = None,
) -> None:
    """Append a stage checkpoint; ``plan_status`` (``cancelled``/``skipped``/``partial``)
    records a run-plan cancel or skip, which ``--resume`` never reuses."""
    records.append({
        "stage": stage,
        "status": plan_status or ("delta-merged" if delta_merged else ("reused" if reused else "completed")),
        "delta_merged": delta_merged,
        "output": str(path),
        "exists": path.is_file(),
        "size_bytes": path.stat().st_size if path.is_file() else None,
        "reused": reused,
        **({"plan_status": plan_status, "plan_reason": plan_reason or ""} if plan_status else {}),
        "recorded_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    })


def write_run_checkpoints(
    path: Path,
    *,
    output_dir: Path,
    input_fingerprint: Mapping[str, object],
    resume_requested: bool,
    resume_effective: bool,
    resume_disabled_reason: str,
    checkpoints: Sequence[Mapping[str, object]],
) -> None:
    # Stage checkpoints are recorded right before the stage output is written,
    # so ``exists``/``size_bytes`` were stale (exists=False for written
    # outputs, contradicting missing_output_stages). Re-read them from disk.
    checkpoints = [refresh_checkpoint_output_state(item) for item in checkpoints]
    payload = {
        "command": "run-checkpoints",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "output_dir": str(output_dir),
        "resume": {
            "requested": resume_requested,
            "effective": resume_effective,
            "disabled_reason": resume_disabled_reason,
        },
        "input_fingerprint": dict(input_fingerprint),
        "summary": {
            "checkpoint_count": len(checkpoints),
            "status_counts": dict(Counter(str(item.get("status") or "unknown") for item in checkpoints)),
            "reused_count": sum(1 for item in checkpoints if item.get("reused")),
            "missing_output_stages": [str(item.get("stage") or "") for item in checkpoints if not item["exists"]],
        },
        "checkpoints": checkpoints,
    }
    write_result(payload, path)


def refresh_checkpoint_output_state(record: Mapping[str, object]) -> dict[str, object]:
    output = str(record.get("output") or "")
    path = Path(output) if output else None
    exists = bool(path is not None and path.is_file())
    return {**record, "exists": exists, "size_bytes": path.stat().st_size if exists and path is not None else None}

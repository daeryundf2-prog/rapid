"""Entry point that carries review decisions into a new run."""

from __future__ import annotations

import datetime as dt
import json
import re
from collections.abc import Mapping
from pathlib import Path

from ..bookmark_state import EARLIER_KEY
from ..case_db.output_contents import output_contents, outputs_id
from .bookmarks import _carry_case_bookmarks
from .case_db_marks import _carry_case_db_marks
from .case_memory import _carry_case_memory
from .matching import _original_outputs
from .rows import CARRYOVER_FILE_NAME, _Rows


def carry_review_decisions(
    *,
    original_output: Path,
    recorded_output_dir: str,
    recorded_root: str,
    replay_output: Path,
    replay_summary: Mapping[str, object],
    unproven: str = "",
) -> dict[str, object]:
    """Carry the original run's review decisions into the replay and write the record.

    ``original_output`` is where the audited run's folder is now (the audit's
    folder); ``recorded_output_dir``/``recorded_root`` are the output folder and
    scan root the audit recorded. ``unproven`` says why both runs are not proven to have read the same
    evidence: every decision is then recorded with it and none is carried."""
    original = _Rows(original_output, recorded_output_dir, recorded_root)
    replay = _Rows(replay_output, str(replay_output), str(replay_summary.get("scan_scope_root") or replay_summary.get("root") or ""))
    replay_outputs = replay_summary.get("outputs") if isinstance(replay_summary.get("outputs"), Mapping) else {}
    original_outputs = _original_outputs(original_output)
    marks = _carry_case_db_marks(original, replay, original_outputs, replay_outputs, replay_output, unproven)
    original.forget()
    replay.forget()
    bookmarks = _carry_case_bookmarks(original, replay, original_output, replay_output, unproven)
    # WHY: carry marks first so the memory events can also identify the replay's starting verdict versions.
    memory = _carry_case_memory(original, replay, original_outputs, replay_outputs, replay_output, unproven)
    record = {
        "command": "review-carryover",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "original_output_dir": str(original_output),
        "recorded_output_dir": recorded_output_dir,
        "replay_output_dir": str(replay_output),
        "summary": {"case_db_marks": _counts(marks), "case_bookmarks": _counts(bookmarks), "case_memory": _counts(memory)},
        "case_db_marks": marks,
        "case_bookmarks": bookmarks,
        "case_memory": memory,
    }
    (replay_output / CARRYOVER_FILE_NAME).write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", errors="backslashreplace")
    return record


def original_outputs_id(original_output: Path, recorded_output_dir: str) -> str:
    """The mark of the outputs that are in the folder of the original run now."""
    original = _Rows(original_output, recorded_output_dir, "")
    return outputs_id(output_contents({name: str(original.local(str(raw))) for name, raw in _original_outputs(original_output).items() if raw}))


REPLAY_ROW_NOT_FOUND = "증거는 같지만 재분석 결과에 같은 행이 없거나 하나로 정해지지 않습니다"
REPLAY_NOT_READ = "재분석한 결과나 원래 결과의 일부를 읽거나 쓰지 못해 옮기지 못했습니다"


def _shown_reason(reason: str) -> str:
    """The reason of the record in Korean; the record itself keeps its codes."""
    if not reason.isascii():
        return reason if re.match("[가-힣]", reason) else REPLAY_NOT_READ
    return REPLAY_NOT_READ if re.match(r"\S*(unreadable|missing|failed)", reason) else REPLAY_ROW_NOT_FOUND


def not_carried_by_replay(output_dir: Path) -> list[dict[str, object]]:
    """The decisions of the original run that a replay did not carry, in the shape of case bookmarks that wait."""
    try:
        record = json.loads((output_dir / CARRYOVER_FILE_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [
        {
            "bookmark_id": str(entry.get("citation_id") or entry.get("bookmark_id") or ""),
            "summary": str(entry.get("summary") or ""), "note": str(entry.get("note") or ""), "tags": [],
            "review": {"status": str(entry.get("status") or ""), "include_in_report": bool(entry.get("include_in_report"))},
            EARLIER_KEY: {"reason": _shown_reason(str(entry.get("reason") or "")), "replayed_from": str(record.get("original_output_dir") or "")},
        }
        for section in ("case_db_marks", "case_bookmarks", "case_memory")
        for entry in record.get(section) or []
        if isinstance(entry, dict) and not entry.get("carried")
    ]


def _counts(entries: list[dict[str, object]]) -> dict[str, int]:
    carried = sum(1 for entry in entries if entry.get("carried"))
    return {"found": len(entries), "carried": carried, "not_carried": len(entries) - carried}

"""Korean names of the kinds of time a timeline event can have, the same list as the console's."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path

_NUMBERED = re.compile(r"(.+)-(\d+)")


@lru_cache(maxsize=1)
def _labels() -> Mapping[str, str]:
    return json.loads(Path(__file__).with_name("time_kinds.json").read_text(encoding="utf-8"))


def time_kind_label(kind: str) -> str:
    """``대상 생성`` for ``target-created``; empty for a kind that has no name."""
    known = _labels()
    if label := known.get(kind) or known.get(kind.replace("_", "-")):
        return label
    numbered = _NUMBERED.fullmatch(kind)
    if numbered is None or numbered[1] not in known:
        return ""
    # WHY: timestamp: Prefetch keeps its last eight runs, the newest first; ``run-1`` is not the first run of the program.
    return f"최근 {numbered[2]}번째 실행" if numbered[1] == "run" else f"{known[numbered[1]]} {numbered[2]}"

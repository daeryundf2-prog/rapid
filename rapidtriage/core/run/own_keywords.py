"""The words a run looks for in documents, when the examiner changed those of its mode."""

from __future__ import annotations

from collections.abc import Iterable

from ..textnorm import normalize_search_text
from .profiles import RUN_PROFILES, RunModeError

MAX_KEYWORDS, MAX_KEYWORD_CHARS = 200, 100


def own_keywords(mode: str, words: Iterable[str] | None) -> tuple[str, ...] | None:
    """``words`` as the run looks for them; None when they are those of the mode.

    WHY: evidence: words that were not changed leave no trace, so such a run has the results and the record of any other."""
    if words is None:
        return None
    found: dict[str, str] = {}
    for word in words:
        shown = " ".join(str(word).split())
        if len(shown) > MAX_KEYWORD_CHARS:
            raise RunModeError(f"키워드 하나는 {MAX_KEYWORD_CHARS}자까지 쓸 수 있습니다: {shown[:40]}…")
        if shown:
            found.setdefault(normalize_search_text(shown), shown)
    if len(found) > MAX_KEYWORDS:
        raise RunModeError(f"키워드는 {MAX_KEYWORDS}개까지 쓸 수 있습니다(지금 {len(found)}개).")
    profile = RUN_PROFILES.get(mode.lower())
    if profile is not None and found.keys() == {normalize_search_text(word) for word in profile.keywords}:
        return None
    return tuple(found.values())


def keyword_changes(mode: str, words: Iterable[str]) -> tuple[list[str], list[str]]:
    """``(added, removed)`` against the words of the mode."""
    profile = RUN_PROFILES.get(mode.lower())
    usual = {normalize_search_text(word): word for word in profile.keywords} if profile is not None else {}
    used = {normalize_search_text(word): word for word in words}
    return [word for key, word in used.items() if key not in usual], [word for key, word in usual.items() if key not in used]

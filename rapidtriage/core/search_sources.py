"""The result sources a search can be limited to; an unknown name is refused, never searched as nothing."""

from __future__ import annotations

from collections.abc import Collection, Iterable

CASE_SEARCH_SOURCES = ("documents", "files", "artifacts", "indicators", "timeline")
RUN_SEARCH_SOURCES = (*CASE_SEARCH_SOURCES, "web", "ocr")
# WHY: the run's row lists and output files name the same evidence rows ``docs``.
_ALIASES = {"docs": "documents"}


class SearchSourceError(ValueError):
    """A source condition without a usable source name."""


def checked_search_sources(values: Iterable[str] | None, allowed: Collection[str]) -> set[str]:
    """The named sources; empty only when no source condition was sent."""
    sent = list(values or ())
    names = {str(value).strip().lower() for value in sent} - {""}
    if sent and not names:
        raise SearchSourceError(f"검색 범위(source) 값이 비어 있습니다. 가능한 값: {', '.join(allowed)}")
    names = {_ALIASES.get(name, name) for name in names}
    unknown = sorted(names - set(allowed))
    if unknown:
        raise SearchSourceError(f"알 수 없는 검색 범위(source)입니다: {', '.join(unknown)}. 가능한 값: {', '.join(allowed)}")
    return names

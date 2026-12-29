"""File times found again by the path of the file."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Generic, TypeVar

from .evidence_text import path_key


def timestamp_is_of_file(details: Mapping[str, object]) -> bool:
    """Whether ``timestamp`` is when the file the row was read from was last modified, by the row's own words."""
    source = details.get("timestamp_source")
    if isinstance(source, str) and source:
        # WHY: artifact format: "target_modified_at" is a time inside a shortcut; an export in a ZIP has the time of its entry.
        return source.endswith("_modified_at") and not source.startswith("target_") and not details.get("archive_entry_modified_at")
    return details.get("timestamp_label") == "modified" and details.get("timestamp") == details.get("modified_at")

TimeT = TypeVar("TimeT")


class TimesByPath(Generic[TimeT]):
    """The first time given for each path, ``None`` for a listed file without one.

    A path is found in another spelling (upper and lower case) only when the listing has no file of that very spelling
    and one candidate alone.
    """

    __slots__ = ("_first", "_others")

    def __init__(self) -> None:
        self._first: dict[str, tuple[str, TimeT | None]] = {}
        # WHY: evidence of a case-sensitive file system can hold "A.jpg" beside "a.jpg": two files with a time each.
        self._others: dict[str, dict[str, TimeT | None]] = {}

    def __len__(self) -> int:
        return len(self._first) + sum(map(len, self._others.values()))

    def __contains__(self, path: str) -> bool:
        return self._find(path) is not None

    def add(self, path: str, time: TimeT | None) -> None:
        key, spelled = path_key(path), path.replace("\\", "/")
        held = self._first.setdefault(key, (spelled, time))
        if held[0] != spelled:
            self._others.setdefault(key, {}).setdefault(spelled, time)

    def get(self, path: str) -> TimeT | None:
        found = self._find(path)
        return found[0] if found is not None else None

    def of_row(self, path: str) -> TimeT | None:
        """The time of the file a row at ``path`` was read from."""
        return self.get(self.file_of_row(path))

    def file_of_row(self, path: str) -> str:
        """``path``, or the file before ``::`` when ``path`` names a member of it."""
        # WHY: a file name of the evidence can hold "::" itself; only a path that is not listed names a member.
        return path if path in self else path.partition("::")[0]

    def _find(self, path: str) -> tuple[TimeT | None] | None:
        key, spelled = path_key(path), path.replace("\\", "/")
        held = self._first.get(key)
        if held is None:
            return None
        others = self._others.get(key)
        if others is None or held[0] == spelled:
            return (held[1],)
        return (others[spelled],) if spelled in others else None

"""The known-good files of a run, for the search rows that stand for one of them."""

from __future__ import annotations

from collections.abc import Mapping
from functools import cached_property, lru_cache
from pathlib import Path

from ..json_stream import JsonStreamError, iter_array_items, read_member
from ..search_index.row_values import WHOLE_FILE_KINDS

KNOWN_GOOD_STATUS = "known-good-feed-match"
# WHY: provenance: a mail row is read from the mail file at its path, one row or many (a mailbox).
_FILE_KINDS = WHOLE_FILE_KINDS | {"email"}
_FILE_OUTPUTS = frozenset({"files", "docs"})


def is_known_good_search_match(match: Mapping[str, object]) -> bool:
    """Whether the files stage marked the row itself."""
    metadata = match.get("metadata")
    if not isinstance(metadata, Mapping):
        return False
    status = str(metadata.get("known_good_status") or "").lower()
    if status in {KNOWN_GOOD_STATUS, "known-good", "known_good"}:
        return True
    known_good_match = metadata.get("known_good_match")
    return isinstance(known_good_match, Mapping) and bool(known_good_match)


class KnownGoodFiles:
    """Which matches of a run's search are known-good: marked file rows, and the document, mail, media, metadata and
    file time rows of such a file (same path)."""

    def __init__(self, outputs: Mapping[str, object]) -> None:
        self._files = outputs.get("files")

    def __contains__(self, match: object) -> bool:
        return isinstance(match, Mapping) and self.known_match(match) is not None

    def known_match(self, match: Mapping[str, object]) -> Mapping[str, object] | None:
        """The list entry a match is known-good by (``None``: it is not)."""
        if is_known_good_search_match(match):
            metadata = match["metadata"]
            found = metadata.get("known_good_match")  # type: ignore[attr-defined]
            return found if isinstance(found, Mapping) else {}
        if not _stands_for_file(match):
            return None
        digest = self._listed[0].get(str(match.get("path") or ""))
        return dict(zip(("algorithm", "value"), digest, strict=True)) if digest is not None else None

    @property
    def unnamed_count(self) -> int:
        """Files the run left out as known-good without keeping their names: their other rows cannot be told."""
        return self._listed[1]

    @cached_property
    def _listed(self) -> tuple[Mapping[str, tuple[str, str]], int]:
        if not self._files:
            return {}, 0
        path = Path(str(self._files)).expanduser()
        try:
            state = path.stat()
            return _known_good_files(path, state.st_mtime_ns, state.st_size)
        except (JsonStreamError, OSError):
            return {}, 0


@lru_cache(maxsize=2)
def _known_good_files(path: Path, _modified: int, _size: int) -> tuple[Mapping[str, tuple[str, str]], int]:
    profile = read_member(path, "known_good_suppression_profile")
    if not isinstance(profile, Mapping) or not profile.get("match_count"):
        return {}, 0
    listed: dict[str, tuple[str, str]] = {}
    for member in ("known_good_suppressed_candidates", "candidates"):
        for row in iter_array_items(path, member):
            found = row.get("known_good_match") if isinstance(row, Mapping) else None
            if isinstance(found, Mapping) and found:
                listed[str(row.get("path") or "")] = (str(found.get("algorithm") or ""), str(found.get("value") or ""))
    return listed, max(0, int(profile["match_count"]) - len(listed))


def _stands_for_file(match: Mapping[str, object]) -> bool:
    source = match.get("source")
    if source == "documents":
        return True
    if source == "artifacts":
        return match.get("kind") in _FILE_KINDS
    event = match.get("metadata")
    if source != "timeline" or not isinstance(event, Mapping):
        return False
    details = event.get("details")
    record = details.get("source_record") if isinstance(details, Mapping) else None
    output = str(record.get("output") or "") if isinstance(record, Mapping) else ""
    return event.get("source") in _FILE_OUTPUTS or output.removeprefix("artifacts_") in _FILE_KINDS

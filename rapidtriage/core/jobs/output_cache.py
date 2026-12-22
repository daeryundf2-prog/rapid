"""Shared LRU cache of parsed run-output JSON files."""

from __future__ import annotations

import json
import os
import threading
from collections import OrderedDict
from collections.abc import Mapping
from pathlib import Path

# Parsed run-output payloads are large (a real manifest is ~57 MB), so
# RunJobStore.read_output memoizes parsed JSON in a small LRU bounded by both
# entry count and an approximate byte budget (source file size is used as a
# cheap proxy for parsed-payload memory).
OUTPUT_JSON_CACHE_MAX_ENTRIES = 4
OUTPUT_JSON_CACHE_MAX_BYTES = 200 * 1024 * 1024


Revision = tuple[int, int, int, int, int]


def file_revision(stat: os.stat_result) -> Revision:
    """Cache identity, not a content digest or evidence timestamp.

    Device/inode catch atomic replacements. Where supported, metadata change
    time also detects same-inode writes whose original mtime was restored.
    """
    return (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)


def open_file_revision(path: os.PathLike[str] | str) -> Revision:
    """:func:`file_revision` read through an open handle (``os.fstat``).

    WHY: On Windows ``os.stat(path)`` and ``os.fstat`` of the same file can report different
    device/inode fields, so a revision compared with one taken from an open handle (the byte
    offsets of a row index) must come from a handle too.
    """
    with open(path, "rb") as handle:
        return file_revision(os.fstat(handle.fileno()))


class OutputJsonCache:
    """Small thread-safe LRU for parsed run-output JSON payloads.

    Entries are keyed by resolved path and :func:`file_revision` so a rewritten
    output file self-invalidates on the next read — stale revisions simply age
    out through LRU eviction. The cache is shared by every ``RunJobStore`` in
    the process so the memory bound applies globally.

    Cached payloads are returned as the same object across hits: callers must
    treat the result as read-only. All current consumers were audited and copy
    before mutating (``paginate_payload`` copies into a new page dict,
    ``build_indicator_ti_enrichment_package`` copies each indicator row, the
    remaining callers only read).
    """

    def __init__(self, *, max_entries: int = OUTPUT_JSON_CACHE_MAX_ENTRIES, max_bytes: int = OUTPUT_JSON_CACHE_MAX_BYTES) -> None:
        self._max_entries = max(1, int(max_entries))
        self._max_bytes = max(0, int(max_bytes))
        self._entries: OrderedDict[tuple[str, Revision], tuple[dict[str, object], int]] = OrderedDict()
        self._total_bytes = 0
        self._lock = threading.Lock()

    def read(self, path: Path) -> dict[str, object]:
        resolved = Path(path).expanduser().resolve()
        stat = resolved.stat()  # raises FileNotFoundError like read_text would
        key = (str(resolved), file_revision(stat))
        with self._lock:
            hit = self._entries.get(key)
            if hit is not None:
                self._entries.move_to_end(key)
                return hit[0]
        payload = json.loads(resolved.read_text(encoding="utf-8"))
        with self._lock:
            previous = self._entries.get(key)
            if previous is not None:
                self._total_bytes -= previous[1]
            self._entries[key] = (payload, stat.st_size)
            self._entries.move_to_end(key)
            self._total_bytes += stat.st_size
            self._evict()
        return payload

    def invalidate(self, path: Path | str | None = None) -> None:
        """Drop every entry, or every cached revision of one resolved path."""
        with self._lock:
            if path is None:
                self._entries.clear()
                self._total_bytes = 0
                return
            target = str(Path(path).expanduser().resolve())
            stale = [key for key in self._entries if key[0] == target]
            for key in stale:
                self._total_bytes -= self._entries[key][1]
                del self._entries[key]

    def _evict(self) -> None:
        while self._entries and (
            len(self._entries) > self._max_entries or self._total_bytes > self._max_bytes
        ):
            _key, (_payload, size) = self._entries.popitem(last=False)
            self._total_bytes -= size

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {"entries": len(self._entries), "bytes": self._total_bytes}


_output_json_cache = OutputJsonCache()


def read_output_json(path: Path) -> dict[str, object]:
    """Parse a run-output JSON file through the shared LRU cache."""
    return _output_json_cache.read(path)


def invalidate_output_json_cache(path: Path | str | None = None) -> None:
    """Invalidate cached payloads — every entry, or all revisions of ``path``."""
    _output_json_cache.invalidate(path)


def _invalidate_summary_outputs(summary: Mapping[str, object] | None) -> None:
    outputs = summary.get("outputs") if isinstance(summary, Mapping) else None
    if not isinstance(outputs, Mapping):
        return
    for raw_path in outputs.values():
        invalidate_output_json_cache(Path(str(raw_path)))

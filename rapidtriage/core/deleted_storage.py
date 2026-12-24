"""Recovered deleted files whose storage other files have taken since: as the image extraction listed them."""

from __future__ import annotations

import os
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path

from . import collection_index
from .e01_native.output_names import DELETED_SWEEP_DIR
from .extraction_failures import extraction_stage_for_root
from .extraction_failures.stage_files import DELETED_REUSED_NAME, _load_json

STORAGE_REUSED_FLAG = "signature-mismatch-class:storage-reused"
POSSIBLY_REUSED_FLAG = "deleted-storage-possibly-reused"
POSSIBLY_REUSED_NOTE = (
    "덮였을 가능성: 다른 삭제 파일과 저장 자리가 겹치는데 어느 쪽이 나중에 썼는지 확인되지 않습니다. "
    "이 삭제 파일의 내용이 아닐 수 있습니다."
)
OTHER_HEADER_NOTE = (
    "덮였을 가능성: 앞부분은 확장자와 다른 형식인데 끝에는 확장자에 맞는 끝표시가 있습니다. "
    "앞부분만 나중에 다른 파일이 덮었거나, 끝표시를 일부러 붙인 것일 수 있습니다."
)
_END_MARKS = {
    ".png": b"\x00\x00\x00\x00IEND\xaeB`\x82",
    ".jpg": b"\xff\xd9",
    ".jpeg": b"\xff\xd9",
    ".pdf": b"%%EOF",
}
_NOT_TOLD_BY_THE_END = frozenset({"text", "zero-filled", "mostly-zero", "high-entropy-binary", "binary-unknown"})
_USUAL_CLUSTER_BYTES = 4096


def mismatch_reuse_note(path: Path, detected_kind: str) -> str:
    """Why the header of a recovered deleted file, of ``detected_kind`` and not of its extension, may be another file's; ``""`` without a sign of it.

    WHY: the later file's own record can be gone too. This is a hint and never clears a disguise: an end mark is easily added."""
    if possibly_reused(path):
        return POSSIBLY_REUSED_NOTE
    mark = _END_MARKS.get(path.suffix.lower())
    if mark is None or path.parent.name != DELETED_SWEEP_DIR or detected_kind in _NOT_TOLD_BY_THE_END:
        return ""
    try:
        with collection_index.open_content(path) as handle:
            size = handle.seek(0, os.SEEK_END)
            # WHY: a file within one cluster is overwritten from its start to its end or not at all.
            if size <= _USUAL_CLUSTER_BYTES:
                return ""
            handle.seek(size - len(mark) - 2)
            return OTHER_HEADER_NOTE if handle.read().rstrip(b"\r\n").endswith(mark) else ""
    except OSError:
        return ""


def storage_reuse(path: Path) -> str:
    """``start`` when other files have taken the first cluster of the deleted file ``path`` was recovered from, ``part`` when only a later one, else ``""``."""
    taken, _possible = _lists(path)
    return taken.get(path.name, "")


def possibly_reused(path: Path) -> bool:
    """Whether another deleted file had clusters of the deleted file ``path``, with no proof of which of the two wrote last."""
    _taken, possible = _lists(path)
    return path.name in possible


def _lists(path: Path) -> tuple[Mapping[str, str], frozenset[str]]:
    if path.parent.name != DELETED_SWEEP_DIR:
        return {}, frozenset()
    stage = extraction_stage_for_root(path.parent.parent)
    if stage is None:
        return {}, frozenset()
    listing = stage / DELETED_REUSED_NAME
    try:
        version = listing.stat().st_mtime_ns
    except OSError:
        return {}, frozenset()
    return _reused(listing, version)


@lru_cache(maxsize=2)
def _reused(listing: Path, _version: int) -> tuple[dict[str, str], frozenset[str]]:
    payload = _load_json(listing) or {}

    def rows(key: str) -> list[Mapping[str, object]]:
        found = payload.get(key)
        return [row for row in found if isinstance(row, Mapping)] if isinstance(found, list) else []

    return (
        {str(row.get("name")): "start" if row.get("start_reused") else "part" for row in rows("files")},
        frozenset(str(row.get("name")) for row in rows("possible")),
    )

"""What the log of deleted files says about files of an extracted tree: reused storage, and copies of deleted records."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

from . import collection_index
from .extraction_failures.deleted_listing import (
    CONTENT_PARTLY_REUSED,
    CONTENT_REUSED,
    CONTENT_UNKNOWN,
    deleted_log_path,
    is_extraction_root,
    load_deleted_listing,
    load_possibly_reused,
)
from .extraction_failures.stage_files import (
    DELETED_POSSIBLY_REUSED_NAME,
    DELETED_SWEEP_DIR,
    normalize_relative_key,
)


class RecycledFile(NamedTuple):
    """A recovered deleted file that was in the Recycle Bin, by the path the log gives it."""

    output_path: str
    parts: tuple[str, ...]
    content: str
    record: int

    def bin_entry(self) -> tuple[str, str, bool]:
        """``(SID, name in the bin, whether the file was in a recycled folder of that name)``; the SID is empty when its folder is not known."""
        at = next(index for index, part in enumerate(self.parts) if _is_bin_name(part))
        before = self.parts[at - 1] if at else ""
        return before if before.upper().startswith("S-1-") else "", self.parts[at], at < len(self.parts) - 1


class _Listing(NamedTuple):
    reused: Mapping[str, str]
    possible: frozenset[str]
    in_place: Mapping[str, int]
    recycled: Mapping[str, RecycledFile]

STORAGE_REUSED_FLAG = "signature-mismatch-class:storage-reused"
POSSIBLY_REUSED_FLAG = "deleted-storage-possibly-reused"
STORAGE_REUSED_NOTE = (
    "덮임: 이 삭제 파일의 저장 자리를 나중에 다른 파일이 썼습니다. 앞부분은 그 파일의 것으로 보이지만, "
    "위장이 아니라고 단정하지 말고 내용을 확인하십시오."
)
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


def mismatch_reuse(path: Path, detected_kind: str) -> tuple[str, str]:
    """Risk flag and note when the header of a recovered deleted file, of ``detected_kind`` and not of its extension, is
    or may be another file's; ``("", "")`` without a sign of it.

    WHY: this is added to a disguise and never clears one. The traces it rests on can be forged, and a wrongly cleared
    program costs more than one more file to look at."""
    if storage_reuse(path) == "start":
        return STORAGE_REUSED_FLAG, STORAGE_REUSED_NOTE
    if possibly_reused(path):
        return POSSIBLY_REUSED_FLAG, POSSIBLY_REUSED_NOTE
    return (POSSIBLY_REUSED_FLAG, OTHER_HEADER_NOTE) if _ends_as_named(path, detected_kind) else ("", "")


def _ends_as_named(path: Path, detected_kind: str) -> bool:
    """Whether a recovered deleted file still ends as its extension says; the record of a later file can be gone too."""
    mark = _END_MARKS.get(path.suffix.lower())
    if mark is None or path.parent.name != DELETED_SWEEP_DIR or detected_kind in _NOT_TOLD_BY_THE_END:
        return False
    try:
        with collection_index.open_content(path) as handle:
            size = handle.seek(0, os.SEEK_END)
            # WHY: evidence claim: a file within one cluster is overwritten from its start to its end or not at all.
            if size <= _USUAL_CLUSTER_BYTES:
                return False
            handle.seek(size - len(mark) - 2)
            return handle.read().rstrip(b"\r\n").endswith(mark)
    except OSError:
        return False


def storage_reuse(path: Path) -> str:
    """``start`` when other files have taken the first cluster of the deleted file ``path`` was recovered from, ``part`` when only a later one, else ``""``."""
    listing, key = _listing_of(path)
    return listing.reused.get(key, "") if listing else ""


def possibly_reused(path: Path) -> bool:
    """Whether another deleted file had clusters of the deleted file ``path``, with no proof of which of the two wrote last."""
    listing, key = _listing_of(path)
    return listing is not None and key in listing.possible


def deleted_record_of(path: Path) -> int | None:
    """MFT record of the deleted file that ``path``, in the folder it was deleted from, is a copy of.

    WHY: a folder index of the evidence can still list a deleted file, which is then extracted there and in the deleted-file
    folder; Sleuth Kit writes every deleted file to its old path."""
    listing, key = _listing_of(path)
    return listing.in_place.get(key) if listing else None


def holds_only_deleted_files(folder: Path) -> bool:
    """Whether every file below ``folder`` is a copy of a deleted record; false for a folder without files."""
    listing, _key = _listing_of(folder / "x")
    if listing is None or not listing.in_place:
        return False
    found = False
    for base, _folders, names in os.walk(folder):
        for name in names:
            if deleted_record_of(Path(base, name)) is None:
                return False
            found = True
    return found


def recycled_files(volume: Path) -> Mapping[str, RecycledFile]:
    """The recovered deleted files of ``volume`` that were in the Recycle Bin, by ``normalize_relative_key`` of their path below it."""
    listing, _key = _listing_of(volume / DELETED_SWEEP_DIR)
    return listing.recycled if listing else {}


def deleted_content(path: Path) -> str:
    """The log's word (``CONTENT_*``) on the content of a deleted ``$I`` or ``$R`` file; ``""`` for a file that is not deleted.

    A file of the deleted-file folder that no log describes is ``unknown``."""
    listing, key = _listing_of(path)
    if listing and key in listing.recycled:
        return listing.recycled[key].content
    return CONTENT_UNKNOWN if path.parent.name == DELETED_SWEEP_DIR else ""


def _is_bin_name(part: str) -> bool:
    lowered = part.lower()
    return lowered[:2] in ("$i", "$r") and lowered != "$recycle.bin"


def _listing_of(path: Path) -> tuple[_Listing | None, str]:
    for root in path.parents:
        if is_extraction_root(root):
            versions = _version_of(deleted_log_path(root.parent)), _version_of(root.parent / DELETED_POSSIBLY_REUSED_NAME)
            if versions == (None, None):
                continue
            return _load(root, versions), normalize_relative_key(path.relative_to(root).as_posix())
    return None, ""


def _version_of(file: Path) -> tuple[int, int] | None:
    try:
        written = file.stat()
    except OSError:
        return None
    return written.st_mtime_ns, written.st_ino


@lru_cache(maxsize=2)
def _load(root: Path, _versions: tuple[tuple[int, int] | None, ...]) -> _Listing:
    reused: dict[str, str] = {}
    possible = set(load_possibly_reused(root.parent))
    in_place: dict[str, int] = {}
    recycled: dict[str, RecycledFile] = {}
    for key, line in load_deleted_listing(root).rows.items():
        row = json.loads(line)
        if row["content"] in (CONTENT_REUSED, CONTENT_PARTLY_REUSED):
            reused[key] = "start" if row["content"] == CONTENT_REUSED or row.get("start_reused") else "part"
        if row.get("possibly_reused_clusters"):
            possible.add(key)
        if not key.startswith(f"{DELETED_SWEEP_DIR}/"):
            in_place[key] = int(row["record"])
        parts = tuple(str(row.get("source_path") or "").split("/"))
        if row.get("written", True) and any(map(_is_bin_name, parts)):
            recycled[key] = RecycledFile(str(row["output_path"]), parts, str(row["content"]), int(row["record"]))
    return _Listing(reused, frozenset(possible), in_place, recycled)

"""The names, times and sizes ``$MFT`` records for the files that exist on an NTFS volume, and its change journal.

Read from the ``$MFT`` copy of the extraction in the pass that lists the deleted files, so both engines
and the on-demand tree get the same rows and the image is not walked again.
"""

from __future__ import annotations

import os
from collections import Counter, deque
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple

from ..extraction_failures.deleted_listing import (
    SOURCE_MFT,
    open_file_log,
    write_deleted_log,
)
from ..extraction_failures.existing_listing import (
    EXISTING_FILE_LOG_VERSION,
    existing_log_path,
)
from ..extraction_failures.stage_files import extended_length_path
from ..ntfs_unalloc import NtfsUnallocError
from ..ntfs_volume import apply_fixups
from .limits import ExtractSpaceGuard
from .media import NativeImageError
from .ntfs_deleted import (
    _IN_USE,
    PARENT_CACHE_RECORDS,
    DeletedFiles,
    _Name,
    _names,
    iso_times,
)
from .ntfs_streams import (
    _DOS_NAMESPACE,
    _MAX_PATH_DEPTH,
    EXTEND_RECORD,
    ROOT_RECORD,
    USN_JOURNAL_NAME,
    NtfsMetadataStreams,
)
from .ntfs_volume_facts import (
    _ATTR_DATA,
    _ATTR_STANDARD_INFORMATION,
    _Attribute,
    _restorable_times,
)
from .output_names import (
    _OUTPUT_NAME_ATTEMPTS,
    OUTPUT_NAME_COLLISION_REPORT_LIMIT,
    _safe_component,
    _tagged_name,
)

USN_STREAM_NAME = "$J"
USN_OUTPUT_PATH = f"$Extend/{USN_JOURNAL_NAME}/{USN_STREAM_NAME}"
"""Where an exported tree holds the journal; the collectors look there."""


class _Place(NamedTuple):
    source: str
    output: str


def _stream_size(attributes: list[_Attribute], name: str = "") -> int:
    parts = [a for a in attributes if a.type_code == _ATTR_DATA and a.named == bool(name) and (not name or a.name() == name)]
    if not parts:
        return 0
    first = min(parts, key=lambda part: 0 if part.resident else int.from_bytes(part.raw[0x10:0x18], "little"))
    return len(first.value()) if first.resident else first.data_size()


def _used_names(names: list[_Name]) -> list[_Name]:
    """The names the extraction writes the record under: a DOS name only in a folder without another one."""
    folders = {name.parent for name in names if name.namespace != _DOS_NAMESPACE}
    return [name for name in names if name.namespace != _DOS_NAMESPACE or name.parent not in folders]


class _ExistingFiles:
    """Writes a row for each name of each record in use."""

    def __init__(
        self, write: Callable[[Mapping[str, object]], object], collisions: Sequence[Mapping[str, object]], extract_dir: Path,
        renamed: dict[tuple[int, str], str] | None = None,
    ) -> None:
        self.files: DeletedFiles
        self._write = write
        self.renamed = renamed if renamed is not None else {
            (row["mft_segment"], row["source_path"]): str(row["output_path"]) for row in collisions if row["status"] == "renamed"
        }
        # WHY: NTFS evidence paths are recorded in full only by newer readers. A literal tagged filename is not proof of a rename.
        self._probe_root = extract_dir if renamed is None and len(collisions) >= OUTPUT_NAME_COLLISION_REPORT_LIMIT else None
        self._places: dict[tuple[int, int], _Place | None] = {}
        self.counts: Counter[str] = Counter()
        self.journal: int | None = None

    def add(self, number: int, raw: bytes) -> None:
        if not raw[0x16] & _IN_USE or any(raw[0x20:0x26]):
            return
        record = apply_fixups(raw)
        if record is None:
            self.counts["unreadable"] += 1
            return
        attributes, _whole = self.files.all_attributes(number, record)
        names = _used_names(_names(attributes))
        standard = next((a.value() for a in attributes if a.type_code == _ATTR_STANDARD_INFORMATION and a.resident), b"")
        folder = bool(record[0x16] & 2)
        for name in names:
            journal = name.parent == EXTEND_RECORD and name.text == USN_JOURNAL_NAME
            if journal:
                self.journal = number
            above = self._place((name.parent, name.parent_sequence)) if number != ROOT_RECORD else None
            if above is None:
                if number != ROOT_RECORD:
                    self.counts["without-path"] += 1
                continue
            place = self._below(above, number, name.text)
            times = standard if len(standard) >= 36 else name.times
            row: dict[str, object] = {
                "output_path": place.output,
                "source_path": place.source,
                "record": number,
                "sequence": int.from_bytes(record[0x10:0x12], "little"),
                "size": 0 if folder else _stream_size(attributes),
                **iso_times(times),
                "time_source": "$STANDARD_INFORMATION" if times is standard else "$FILE_NAME",
                "attributes": int.from_bytes(standard[32:36], "little"),
            }
            if folder:
                row["folder"] = True
            if times[:32] != name.times:
                recorded = iso_times(name.times)
                row["name_times"] = {key: text for key, text in recorded.items() if text != row[key]}
            self.counts["folders" if folder else "files"] += 1
            self._write(row)
            if journal:
                size = _stream_size(attributes, USN_STREAM_NAME)
                self._write({**row, "output_path": USN_OUTPUT_PATH, "source_path": f"{place.source}:{USN_STREAM_NAME}", "size": size})

    def _place(self, reference: tuple[int, int]) -> _Place | None:
        """The folder ``(record, sequence)`` in the volume and in the extracted tree; ``None`` when a folder above is gone."""
        climbed: list[tuple[tuple[int, int], str]] = []
        place: _Place | None = _Place("", "")
        while reference[0] != ROOT_RECORD:
            if reference in self._places:
                place = self._places[reference]
                break
            folder = self.files.folder(reference[0])
            usable = folder is not None and folder.in_use and folder.is_dir and folder.sequence == reference[1]
            if not usable or folder.name is None or len(climbed) >= _MAX_PATH_DEPTH:
                place = None
                break
            climbed.append((reference, folder.name.text))
            reference = (folder.name.parent, folder.name.parent_sequence)
        if len(self._places) >= PARENT_CACHE_RECORDS:
            self._places.clear()
        for reference, name in reversed(climbed):
            if place is not None:
                place = self._below(place, reference[0], name)
            self._places[reference] = place
        return place

    def _below(self, place: _Place, number: int, name: str) -> _Place:
        """Record ``number`` as ``name`` in the folder ``place``, under the name the extraction gave it."""
        if not place.source:
            source, output = name, _safe_component(name)
        else:
            source, output = f"{place.source}/{name}", f"{place.output}/{_safe_component(name)}"
        renamed = self.renamed.get((number, source)) if self.renamed else None
        if renamed is None and self._probe_root is not None:
            renamed = _tagged_on_disk(self._probe_root, place, number, _safe_component(name))
        return _Place(source, renamed or output)


def _tagged_on_disk(root: Path, place: _Place, number: int, base: str) -> str | None:
    """The tagged output name the extraction gave record ``number`` in ``place``, ``None`` when it has none."""
    # WHY: the extraction takes the first free tagged name (~mft<n>, ~mft<n>-2, ... output_names); every earlier one was
    # taken, so the record's evidence copy is the last existing name of that run of names on disk.
    found: str | None = None
    for attempt in range(1, _OUTPUT_NAME_ATTEMPTS):
        tagged = _tagged_name(base, number, attempt)
        candidate = f"{place.output}/{tagged}" if place.source else tagged
        if not os.path.lexists(extended_length_path(root / candidate)):
            break
        found = candidate
    return found


def write_ntfs_file_logs(
    volume: NtfsMetadataStreams,
    mft_path: Path,
    extract_dir: Path,
    collisions: Sequence[Mapping[str, object]],
    *,
    include_deleted: bool,
    indexed_deleted: dict[int, list[str]] | None = None,
    renamed: dict[tuple[int, str], str] | None = None,
) -> tuple[dict[str, object], dict[str, object], int | None]:
    """Log what exists and what is deleted on the volume next to ``extract_dir``.

    Returns the counts of each and the record of the change journal. ``collisions``: the names the
    extraction had to change."""
    stage = extract_dir.parent
    with mft_path.open("rb") as mft, open_file_log(existing_log_path(stage), EXISTING_FILE_LOG_VERSION, SOURCE_MFT) as write:
        existing = _ExistingFiles(write, collisions, extract_dir, renamed)
        existing.files = files = DeletedFiles(volume, mft, extract_dir, existing.add)
        if include_deleted:
            write_deleted_log(stage, SOURCE_MFT, files.rows(indexed_deleted, existing.renamed))
        else:
            deque(files.rows(), maxlen=0)
    deleted: dict[str, object] = {"profile_version": "ntfs-deleted-files-v1", "counts": dict(files.counts)}
    listed: dict[str, object] = {"profile_version": EXISTING_FILE_LOG_VERSION, "counts": dict(existing.counts)}
    return listed, deleted if include_deleted else {}, existing.journal


def extract_usn_journal(
    volume: NtfsMetadataStreams, number: int | None, extract_dir: Path, guard: ExtractSpaceGuard
) -> dict[str, object]:
    """Copy the stored part of ``$UsnJrnl:$J`` into the tree; the hole NTFS leaves before it is not written."""
    if number is None:
        return {"status": "absent"}
    target = Path(extended_length_path(extract_dir / USN_OUTPUT_PATH))
    try:
        stream = volume.open_stream(number, USN_STREAM_NAME)
        if stream is None:
            return {"status": "absent"}
        stored = sum(count for lcn, count in stream.runs if lcn is not None) * volume.cluster_size
        if stored > volume._volume_bytes:
            raise NativeImageError("저널이 볼륨보다 크게 적혀 있습니다")
        if not guard.allows(stored):
            return {"status": "skipped", "reason": f"출력 드라이브의 여유 공간이 모자랍니다({stored:,}바이트 필요)"}
        entry = volume.copy_stream(stream, target, skip_holes=True)
        times = _restorable_times(volume.record(number))
        if times is not None:
            os.utime(target, ns=times)
    except (NativeImageError, NtfsUnallocError, OSError) as exc:
        return {"status": "failed", "reason": str(exc)}
    return {"status": "partial" if entry.get("incomplete_reason") else "extracted", **entry, "path": str(extract_dir / USN_OUTPUT_PATH)}


def existing_file_notes(existing: Mapping[str, object], journal: Mapping[str, object]) -> list[str]:
    """Korean statements on what is missing from the file times and the change journal."""
    notes = []
    if existing.get("error"):
        notes.append(
            f"기존 파일의 시각을 $MFT에서 읽지 못했습니다({existing['error']}). 파일 목록의 시각은 추출 사본의 시각이고 타임라인에는 넣지 않습니다."
        )
    reason = journal.get("reason") or journal.get("incomplete_reason")
    if reason:
        what = "끝까지 추출하지 못했습니다" if journal["status"] == "partial" else "추출하지 못했습니다"
        notes.append(f"파일 변경 기록($UsnJrnl)을 {what}({reason}). 이름 변경과 삭제 기록이 빠졌을 수 있습니다.")
    return notes

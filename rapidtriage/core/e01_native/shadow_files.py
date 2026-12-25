"""Files of the shadow copies of an NTFS volume that are gone or different on the volume now.

Every shadow copy is compared with the volume as it is: by MFT record first, by the blocks its store keeps for a file
changed in place, and by content where both still have the file. Only what differs is listed and copied, next to the
recovered tree and never into it: ``_system/vss/files/<time of the copy>-<store>/<path of that time>``.

WHY: a block that Windows did not keep reads as whatever is on the volume today. A file is copied only when each of its
clusters is proven old: kept in a store, or still on the volume and given to no other file since. Everything else is
listed with the reason and without content.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import time
from array import array
from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..ewf_chunks import overlap
from ..extraction_failures.deleted_listing import open_file_log
from ..extraction_failures.stage_files import extended_length_path
from ..files.categories import CATEGORY_RULES
from ..ntfs_timestamps import FULL_PATH_STATUS, in_os_folder
from ..ntfs_unalloc import NtfsUnallocError
from ..ntfs_volume import apply_fixups
from ..vss_snapshot import (
    FROM_STORE,
    FROM_VOLUME,
    NOT_KEPT,
    ReadAt,
    ShadowVolume,
    ShadowVolumeError,
    open_shadow_volume,
)
from ..vss_store import (
    BLOCK_BYTES,
    SHADOW_FILE_LOG_NAME,
    SHADOW_FILE_LOG_VERSION,
    SHADOW_FILES_DIR,
    VSS_IDENTIFIER,
    CatalogEntry,
    creation_time_fields,
)
from .limits import ExtractSpaceGuard, native_min_free_bytes
from .media import NativeImageError, ewf_sector_size
from .ntfs_deleted import _names, iso_times
from .ntfs_streams import (
    _DOS_NAMESPACE,
    FIRST_USER_RECORD,
    NtfsMetadataStreams,
    NtfsStream,
    written_runs,
)
from .ntfs_volume_facts import (
    _ATTR_DATA,
    _ATTR_STANDARD_INFORMATION,
    _COPY_BYTES,
    _Attribute,
    _restorable_times,
    record_attributes,
)
from .output_names import _safe_component, _tagged_name

MAX_SHADOW_COPIES_READ = 64
MAX_LISTED_FILES = 20_000
MAX_FILE_BYTES = 1 << 30
MAX_TOTAL_BYTES = 4 << 30
MAX_SECONDS = 1800
"""No further shadow copy is started after this time."""

DELETED, CHANGED, UNKNOWN = "deleted", "changed", "unknown"
"""``UNKNOWN``: the present record of the file is damaged."""

CONTENT_COPIED = "copied"
CONTENT_NOT_KEPT = "not-kept"
CONTENT_REUSED = "clusters-reused"
CONTENT_UNPROVEN = "not-proven"
CONTENT_REPARSE = "stored-elsewhere"
CONTENT_DAMAGED = "image-damaged"
CONTENT_UNREADABLE = "unreadable"
CONTENT_NOT_WRITTEN = "not-written"
CONTENT_TOO_LARGE = "too-large"
CONTENT_LIMIT = "limit"
CONTENT_NO_SPACE = "no-space"

_IN_USE, _DIRECTORY = 1, 2
_REPARSE_POINT = 0x400
_ENCRYPTED = 0x4000
_ATTR_BITMAP = 0xB0
_VSS_NAME = str(VSS_IDENTIFIER).encode("utf-16-le")
# WHY: format: the flags of the catalog entries of Windows Vista and 7 (format documentation, "Catalog entry type 0x02").
_WHOLE_VOLUME_FLAGS = 0x40
_LISTED_FIRST = tuple(
    sorted({ext for name in ("documents", "archives", "databases", "emails", "images", "videos") for ext in CATEGORY_RULES[name]["extensions"]})
)
_MACHINE_FOLDERS = frozenset({"appdata", "local settings", "application data"})
_READ_ERRORS = (NativeImageError, NtfsUnallocError, OSError, ValueError)


@dataclass(frozen=True)
class _File:
    """What the record of a file says at one point in time."""

    number: int
    sequence: int
    path: str
    parent: int
    name: str
    stream: NtfsStream | None
    times: Mapping[str, str | None]
    attributes: int
    restorable: tuple[int, int] | None

    @property
    def size(self) -> int:
        return self.stream.size if self.stream is not None else 0

    def facts(self) -> dict[str, object]:
        return {"path": self.path, "size": self.size, "record": self.number, "sequence": self.sequence, **self.times}


class _Owners:
    """Which file of the volume holds a cluster now."""

    def __init__(self, volume: NtfsMetadataStreams) -> None:
        starts, ends, numbers = array("Q"), array("Q"), array("Q")
        self.damaged_records: list[int] = []
        for number, record in volume.iter_records(damaged=self.damaged_records):
            owner = int.from_bytes(record[0x20:0x26], "little") or number
            # WHY: format: the store files hold their data below NTFS, which records no valid data for them.
            store = _VSS_NAME in record.lower()
            for attribute in record_attributes(record):
                if attribute.resident:
                    continue
                end = 1 << 63 if store else None
                for first, count in written_runs(attribute, volume.cluster_size, end):
                    if first >= 0:
                        starts.append(first)
                        ends.append(first + count)
                        numbers.append(owner)
        order = sorted(range(len(starts)), key=starts.__getitem__)
        self._starts = array("Q", (starts[index] for index in order))
        self._ends = array("Q", (ends[index] for index in order))
        self._numbers = array("Q", (numbers[index] for index in order))

    def of(self, first: int, count: int) -> set[int]:
        """The files with any of ``count`` clusters from ``first``."""
        found = set()
        # WHY: evidence identity: only a damaged volume gives a cluster to two files, so the runs before this one end before it.
        index = max(bisect_right(self._starts, first) - 1, 0)
        while index < len(self._starts) and self._starts[index] < first + count:
            if self._ends[index] > first:
                found.add(self._numbers[index])
            index += 1
        return found


def _record(volume: NtfsMetadataStreams, number: int) -> bytes | None:
    return apply_fixups(volume.read_mft(number * volume.record_size, volume.record_size))


def _open_file(volume: NtfsMetadataStreams, number: int) -> _File | None:
    """The file of base record ``number``; ``None`` for a folder, a free record and one without a name."""
    record = _record(volume, number)
    if record is None:
        raise NativeImageError(f"MFT 레코드 #{number}가 손상되었습니다")
    if record[0x16] & (_IN_USE | _DIRECTORY) != _IN_USE or any(record[0x20:0x26]):
        return None
    attributes: list[_Attribute] = volume.whole_record(number)
    names = _names(attributes)
    if not names:
        return None
    name = next((item for item in names if item.namespace != _DOS_NAMESPACE), names[0])
    standard = next((a.value() for a in attributes if a.type_code == _ATTR_STANDARD_INFORMATION and a.resident), b"")
    return _File(
        number=number,
        sequence=int.from_bytes(record[0x10:0x12], "little"),
        path=volume.path_of([a for a in attributes if a.type_code != _ATTR_DATA]),
        parent=name.parent,
        name=name.text.casefold(),
        stream=volume.open_stream(number),
        times=iso_times(standard if len(standard) >= 36 else name.times),
        attributes=int.from_bytes(standard[32:36], "little"),
        restorable=_restorable_times(attributes),
    )


def _stored_runs(volume: NtfsMetadataStreams, stream: NtfsStream) -> Iterator[tuple[int, int]]:
    """``(volume offset, byte count)`` of the clusters the content of ``stream`` is read from."""
    unit = max(stream.unit_clusters, 1)
    left = -(-min(stream.valid_size, stream.size) // (volume.cluster_size * unit)) * unit
    for lcn, count in stream.runs:
        used = min(count, left)
        left -= used
        if lcn is not None and used:
            yield lcn * volume.cluster_size, used * volume.cluster_size


def _digest(volume: NtfsMetadataStreams, stream: NtfsStream) -> str | None:
    """SHA-256 of ``stream``; ``None`` when it cannot be read to its end."""
    digest = hashlib.sha256()
    for _offset, piece in volume._pieces(stream, False):
        if isinstance(piece, str):
            return None
        digest.update(piece)
    return digest.hexdigest()


def _priority(row: Mapping[str, object]) -> tuple[int, str]:
    """Files a user made come first, then application data, then what the system wrote."""
    path = str(row["path"])
    backslashed = "\\" + path.replace("/", "\\")
    parts = path.casefold().split("/")
    known = parts[-1].endswith(_LISTED_FIRST)
    if in_os_folder(backslashed, FULL_PATH_STATUS):
        rank = 3
    elif _MACHINE_FOLDERS.intersection(parts):
        rank = 1 if known else 2
    else:
        rank = 0
    return rank, path


@dataclass
class _Reader:
    """Reads the old files of one volume within the limits."""

    volume: NtfsMetadataStreams
    read: ReadAt
    folder: Path
    guard: ExtractSpaceGuard
    damaged: Callable[[], Sequence[tuple[int, int]]]
    owners: _Owners
    written: int = 0
    versions: dict[tuple[object, ...], dict[str, object]] = field(default_factory=dict)
    """The rows by the version of the file they name."""

    def copy(self, shadow: _Shadow, label: str) -> Counter[str]:
        """List what differs in ``shadow``; returns the counts."""
        counts: Counter[str] = Counter()
        found = []
        for old in shadow.candidates(self.owners):
            now, known = self._now(shadow, old)
            if now is not None:
                try:
                    same = self._same(shadow, old, now)
                except _READ_ERRORS:
                    same = None
                if same or same is None:
                    counts["uncompared" if same is None else "moved" if now.path != old.path else "same"] += 1
                    continue
            status = UNKNOWN if not known else DELETED if now is None else CHANGED
            counts[status] += 1
            found.append((_priority({"path": old.path}), status, old, now))
        found.sort(key=lambda item: item[0])
        for _rank, status, old, now in found:
            row = {
                "status": status,
                **old.facts(),
                "attributes": old.attributes,
                "encrypted": bool(old.attributes & _ENCRYPTED),
                "current": now.facts() if now is not None else None,
                **shadow.facts,
            }
            # WHY: provenance: a version that a newer copy holds as well is one row, read from the newest.
            key = (old.number, old.sequence, old.path, old.size, *old.times.values())
            earlier = self.versions.get(key)
            if earlier is not None and earlier["content"] == CONTENT_COPIED and self._digest_or_none(shadow, old) == earlier["sha256"]:
                earlier["also_in"].append(shadow.facts["shadow_copy_created_at"])  # type: ignore[union-attr,attr-defined]
                counts["also-in-newer"] += 1
                continue
            content = self._content(shadow, old, label) if len(self.versions) < MAX_LISTED_FILES else {}
            if earlier is not None and CONTENT_COPIED != content.get("content") == earlier["content"]:
                earlier["also_in"].append(shadow.facts["shadow_copy_created_at"])  # type: ignore[union-attr,attr-defined]
                counts["also-in-newer"] += 1
                continue
            if not content:
                counts["not-listed"] += 1
                continue
            row |= {"also_in": [], **content}
            counts[f"content-{row['content']}"] += 1
            if earlier is not None:
                key = (*key, shadow.facts["store_identifier"])
            self.versions[key] = row
        return counts

    def _now(self, shadow: _Shadow, old: _File) -> tuple[_File | None, bool]:
        """The file on the volume now, the same record or another one that took its name in the same folder, and whether its record
        could be read."""
        with contextlib.suppress(*_READ_ERRORS):
            now = _open_file(self.volume, old.number)
            if now is not None and now.sequence == old.sequence:
                return now, True
            other = shadow.new_names.get((old.parent, old.name))
            return _open_file(self.volume, other) if other is not None else None, True
        return None, False

    def _same(self, shadow: _Shadow, old: _File, now: _File) -> bool | None:
        """Whether the content is the same; ``None`` when that cannot be told and size and time of change are equal."""
        if old.size != now.size:
            return False
        if old.stream is None or now.stream is None or old.stream.content is not None:
            return old.stream == now.stream or (
                old.stream is not None and now.stream is not None and self._equal(shadow, old.stream, now.stream)
            )
        unproven = None if old.times["modified"] == now.times["modified"] else False
        if old.stream == now.stream:
            whole = not self._reason(shadow, old)
            for start, count in _stored_runs(self.volume, old.stream):
                for offset, (kind, place, size) in shadow.volume.kept_pieces(start, count, _COPY_BYTES):
                    if kind not in (FROM_STORE, FROM_VOLUME):
                        whole = False
                    elif shadow.volume.read_at(offset, size) != self.read(offset, size):
                        damaged = self.damaged()
                        if not overlap(damaged, place, size) and not overlap(damaged, offset, size):
                            return False
                        whole = False
            return True if whole else unproven
        if self._reason(shadow, old) or old.size > MAX_FILE_BYTES:
            return unproven
        return self._equal(shadow, old.stream, now.stream)

    def _equal(self, shadow: _Shadow, old: NtfsStream, now: NtfsStream) -> bool | None:
        before, after = _digest(shadow.files, old), _digest(self.volume, now)
        return None if before is None or after is None else before == after

    def _digest_or_none(self, shadow: _Shadow, old: _File) -> str | None:
        if old.stream is None or self._reason(shadow, old):
            return None
        with contextlib.suppress(*_READ_ERRORS):
            return _digest(shadow.files, old.stream)
        return None

    def _reason(self, shadow: _Shadow, old: _File) -> str:
        """Why the content of ``old`` is not proven to be the old one; empty when it is."""
        if old.attributes & _REPARSE_POINT:
            return CONTENT_REPARSE
        if old.stream is None or old.stream.content is not None:
            return ""
        cluster = self.volume.cluster_size
        damaged = self.damaged()
        for start, count in _stored_runs(shadow.files, old.stream):
            if start < 0 or start + count > shadow.volume.size:
                return CONTENT_UNREADABLE
            for kind, place, size in shadow.volume.origins(start, count):
                if kind == FROM_VOLUME:
                    if not shadow.whole:
                        return CONTENT_UNPROVEN
                    last = -(-(place + size) // cluster)
                    if self.owners.of(place // cluster, last - place // cluster) - {old.number}:
                        return CONTENT_REUSED
                elif kind != FROM_STORE:
                    return CONTENT_NOT_KEPT if kind == NOT_KEPT else CONTENT_UNPROVEN
                if damaged and overlap(damaged, place, size):
                    return CONTENT_DAMAGED
        return ""

    def _content(self, shadow: _Shadow, old: _File, label: str) -> dict[str, object]:
        if old.stream is None:
            return {"content": CONTENT_UNREADABLE}
        reason = self._reason(shadow, old)
        if not reason and old.size > MAX_FILE_BYTES:
            reason = CONTENT_TOO_LARGE
        if not reason and self.written + old.size > MAX_TOTAL_BYTES:
            reason = CONTENT_LIMIT
        if not reason and not self.guard.allows(old.size):
            reason = CONTENT_NO_SPACE
        if reason:
            return {"content": reason}
        parts = [_safe_component(part) for part in old.path.split("/")]
        target = self.folder.joinpath(SHADOW_FILES_DIR, label, *parts)
        for attempt in range(1, 9):
            if not os.path.lexists(extended_length_path(target)):
                break
            target = target.with_name(_tagged_name(parts[-1], old.number, attempt))
        place = Path(extended_length_path(target))
        try:
            place.parent.mkdir(parents=True, exist_ok=True)
            place.touch()
        except (OSError, ValueError) as exc:
            return {"content": CONTENT_NOT_WRITTEN, "content_error": str(exc)}
        try:
            entry = shadow.files.copy_stream(old.stream, place)
        except _READ_ERRORS as exc:
            place.unlink(missing_ok=True)
            return {"content": CONTENT_UNREADABLE, "content_error": str(exc)}
        # WHY: damage of the image shows only when it is read, and the zeros in its place are no evidence.
        reason = CONTENT_UNREADABLE if entry.get("incomplete_reason") else self._reason(shadow, old)
        if reason:
            place.unlink(missing_ok=True)
            return {"content": reason, "content_error": str(entry.get("incomplete_reason") or "")}
        if old.restorable is not None:
            with contextlib.suppress(OSError, OverflowError):
                os.utime(place, ns=old.restorable)
        self.written += old.size
        return {
            "content": CONTENT_COPIED,
            "output_path": target.relative_to(self.folder).as_posix(),
            "sha256": entry["sha256"],
        }


class _Shadow:
    """One shadow copy opened next to the volume as it is now."""

    def __init__(self, volume: NtfsMetadataStreams, shadow: ShadowVolume, facts: dict[str, object], *, whole: bool) -> None:
        self.volume, self.facts, self.whole = shadow, facts, whole
        self.files = NtfsMetadataStreams(shadow)
        if self.files.record_size != volume.record_size or self.files.cluster_size != volume.cluster_size:
            raise ShadowVolumeError("쉐도 복사본의 NTFS 구조가 지금 볼륨과 다릅니다(그 뒤에 포맷한 볼륨일 수 있습니다)")
        self._now = volume
        self.unreadable = 0
        self.new_names: dict[tuple[int, str], int] = {}
        self._in_use = self._records_in_use()
        self._changed = self._changed_records()

    def _records_in_use(self) -> bytes:
        """The bitmap of the old ``$MFT``: which of its records belong to a file; empty when it cannot be read."""
        try:
            parts = [a for a in self.files.whole_record(0) if a.type_code == _ATTR_BITMAP]
            if len(parts) == 1 and not parts[0].resident:
                size = min(parts[0].data_size(), self.files.mft_record_count // 8 + 8)
                return self.files._read_runs(parts[0].runs(), 0, size)
            return parts[0].value() if len(parts) == 1 else b""
        except _READ_ERRORS:
            return b""

    def _lost(self, number: int) -> bool:
        """Whether the old record ``number``, which cannot be read, belonged to a file or folder."""
        raw = self.files.read_mft(number * self.files.record_size, self.files.record_size)
        at = number >> 3
        listed = at < len(self._in_use) and self._in_use[at] >> (number & 7) & 1
        return bool(raw) and bool(listed or raw[:4] == b"BAAD" or (raw[:4] == b"FILE" and raw[0x16] & _IN_USE))

    def _changed_records(self) -> set[int]:
        """The base records whose old or present record differs; fills ``new_names`` with the present names."""
        size = self.files.record_size
        step = _COPY_BYTES // size * size
        changed = set()
        for start in range(0, max(self.files.mft_size, self._now.mft_size), step):
            old, now = self.files.read_mft(start, step), self._now.read_mft(start, step)
            changed.update((start + at) // size for at in range(0, len(old), size) if old[at : at + 4] != b"FILE")
            if old == now:
                continue
            for offset in range(0, max(len(old), len(now)), size):
                before, after = old[offset : offset + size], now[offset : offset + size]
                if before == after:
                    continue
                number = (start + offset) // size
                for raw in (before, after):
                    if raw[:4] == b"FILE":
                        changed.add(int.from_bytes(raw[0x20:0x26], "little") or number)
                record = apply_fixups(after) if after[:4] == b"FILE" and after[0x16] & _IN_USE else None
                if record is not None:
                    base = int.from_bytes(record[0x20:0x26], "little") or number
                    for name in _names(list(record_attributes(record))):
                        self.new_names[name.parent, name.text.casefold()] = base
        return changed

    def candidates(self, owners: _Owners) -> Iterator[_File]:
        """The files of the shadow copy whose record or clusters are not the present ones."""
        cluster = self.files.cluster_size
        numbers = self._changed.union(owners.damaged_records)
        for block in self.volume.listed_blocks():
            numbers |= owners.of(block // cluster, -(-BLOCK_BYTES // cluster))
        for number in sorted(numbers):
            if number < FIRST_USER_RECORD:
                continue
            if _record(self.files, number) is None:
                self.unreadable += self._lost(number)
                continue
            try:
                old = _open_file(self.files, number)
            except _READ_ERRORS:
                self.unreadable += 1
                continue
            if old is not None and not old.path.startswith("$Extend/") and str(VSS_IDENTIFIER) not in old.name:
                yield old


def _damaged_ranges(reader: Any) -> Callable[[], Sequence[tuple[int, int]]]:
    """The byte ranges of the volume that the image does not hold, as far as it has been read."""
    damage, base = getattr(reader, "damage", None), getattr(reader, "_base", 0)
    if damage is None:
        return lambda: ()
    sector = ewf_sector_size(reader._handle)

    def ranges() -> Sequence[tuple[int, int]]:
        sectors = [*damage.damaged_sectors(), *damage.container.acquisition_errors]
        return [(start * sector - base, count * sector) for start, count in sectors]

    return ranges


def write_shadow_files(
    folder: Path, reader: Any, read: ReadAt, copies: Sequence[CatalogEntry], *, version: int, catalog_whole: bool,
    catalog_blocks: Sequence[int],
) -> dict[str, object]:
    """List and copy the files of every shadow copy in ``copies`` that are gone or different now.

    ``folder``: the VSS folder of the extraction. ``catalog_blocks``: volume offsets of the blocks ``copies`` come from. Returns a summary with one entry per shadow copy."""
    newest_first = sorted(copies, key=lambda entry: entry.creation_filetime, reverse=True)
    states: list[dict[str, object]] = []
    summary: dict[str, object] = {"copies": states}
    if not catalog_whole:
        # WHY: provenance: old content passes through every newer store, and a missing entry of the catalog may be one.
        return {**summary, "error": "카탈로그를 끝까지 읽지 못해 쉐도 복사본의 순서를 확인할 수 없습니다"}
    damaged = _damaged_ranges(reader)

    def read_lists(offset: int, size: int) -> bytes:
        data = read(offset, size)
        # WHY: provenance: a sector the image lacks reads as zeros, which in these lists means "nothing kept here".
        if overlap(damaged(), offset, size):
            raise ShadowVolumeError(f"쉐도 복사본의 관리 정보가 이미지에서 손상됐거나 읽지 못한 자리에 있습니다(볼륨 오프셋 {offset})")
        return data

    try:
        for block in catalog_blocks:
            read_lists(block, BLOCK_BYTES)
    except ShadowVolumeError as exc:
        return {**summary, "error": str(exc)}
    try:
        volume = NtfsMetadataStreams(reader)
        owners = _Owners(volume)
    except _READ_ERRORS as exc:
        return {**summary, "error": f"지금 볼륨의 파일 목록을 읽지 못해 비교하지 못했습니다: {exc}"}
    guard = ExtractSpaceGuard(folder, native_min_free_bytes())
    work = _Reader(volume, read, folder, guard, damaged, owners)
    started = time.monotonic()
    for index, entry in enumerate(newest_first):
        created = str(creation_time_fields(entry.creation_filetime)["shadow_copy_created_at"])
        facts: dict[str, object] = {"store_identifier": entry.store_identifier, "shadow_copy_created_at": created}
        state: dict[str, object] = {**facts, "status": "compared"}
        states.append(state)
        if index >= MAX_SHADOW_COPIES_READ:
            state.update(status="limit", reason=f"최근 {MAX_SHADOW_COPIES_READ}개까지만 읽습니다")
            continue
        if time.monotonic() - started > MAX_SECONDS:
            state.update(status="limit", reason=f"더 새로운 복사본을 읽는 데 {MAX_SECONDS // 60}분이 지나 읽지 않았습니다")
            continue
        # WHY: since Windows 8 a shadow copy may cover only some files (format documentation, "Scope snapshots"), and
        # nothing says which: a block missing in its store proves nothing then.
        whole = version == 1 and all(not item.catalog_flags & ~_WHOLE_VOLUME_FLAGS for item in newest_first[: index + 1])
        try:
            # WHY: format: NTFS counts its volume without the last sector.
            if not 0 <= entry.volume_size_bytes - volume._volume_bytes <= BLOCK_BYTES:
                raise ShadowVolumeError(f"카탈로그에 적힌 볼륨 크기({entry.volume_size_bytes:,})가 이 볼륨과 맞지 않습니다")
            opened = open_shadow_volume(read, copies, entry, entry.volume_size_bytes, read_lists=read_lists)
            shadow = _Shadow(volume, opened, facts, whole=whole)
            moment = created[:19].replace("-", "").replace(":", "") + "Z" if created else "no-time"
            counts = work.copy(shadow, f"{moment}-{entry.store_identifier[:8]}")
        except (ShadowVolumeError, *_READ_ERRORS) as exc:
            state.update(status="not-read", reason=str(exc))
            continue
        state.update(whole_volume=whole, counts=dict(counts), unreadable_records=shadow.unreadable)
    with open_file_log(folder / SHADOW_FILE_LOG_NAME, SHADOW_FILE_LOG_VERSION, "vss") as write:
        for row in sorted(work.versions.values(), key=_priority):
            write(row)
    return {**summary, "listed": len(work.versions), "copied_bytes": work.written}

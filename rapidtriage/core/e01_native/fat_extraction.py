"""Recovers the files of one FAT12/16/32, exFAT, UDF or ISO 9660 volume.

The output tree, stats and collision report are those of native NTFS extraction: allocated files under
their own paths, deleted ones as ``_deleted_mft/<entry>-<name>``. ``fat_entries.jsonl`` lists every
file with the times exactly as stored, how a deleted file was recovered, and every skipped entry; the
file rows of a run take their deletion state and times from it (``extraction_failures.fat_listing``).
"""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any, TextIO

from ..extraction_failures.fat_listing import (
    FAT_ENTRY_LOG_NAME,
    STATUS_ALLOCATED,
    STATUS_EARLIER_STATE,
    STATUS_FOREIGN,
    STATUS_LOCATION_LOST,
    STATUS_MOVED,
    STATUS_OVERWRITTEN,
    STATUS_RECOVERED,
)
from .damaged_files import FOLDER, TABLE, TABLE_COPY, DamagedContent
from .disc_sessions import open_udf_disc
from .disc_volume import DiscNode, DiscVolume
from .exfat_volume import ExfatVolume, parse_exfat_boot_sector
from .fat_volume import (
    BROKEN_CHAIN,
    CHAIN_LOOP,
    CROSS_LINKED,
    INVALID_ENTRY,
    OUT_OF_VOLUME,
    SKIP_REASONS,
    UNREAD_LISTS,
    UNREADABLE,
    ClusterMap,
    FatEntryError,
    FatFamilyVolume,
    FatNode,
    FatTime,
    FatVolume,
    parse_fat_boot_sector,
)
from .iso_volume import IsoVolume
from .limits import (
    NATIVE_MAX_EXTRACT_FILES_ENV,
    NATIVE_MIN_FREE_GB_ENV,
    ExtractSpaceGuard,
    native_extract_file_limit,
)
from .ntfs_walk import ExtractProgress, _notify_progress
from .output_names import (
    DELETED_SWEEP_DIR,
    _OutputEntry,
    _OutputNames,
    _safe_component,
)
from .udf_volume import UdfVolume

FAT_FILESYSTEMS = frozenset({"fat12", "fat16", "fat32", "exfat"})
DISC_FILESYSTEMS = frozenset({"udf", "iso9660"})
WALKED_FILESYSTEMS = FAT_FILESYSTEMS | DISC_FILESYSTEMS
"""Read by ``extract_fat_partition``; NTFS has engines of its own."""
FAT_REPORT_LIMIT = 1000
_MAX_DEPTH = 64
_FAT_COUNTERS = (
    *SKIP_REASONS,
    UNREAD_LISTS,
    "deleted_recorded_files",
    "deleted_partial_files",
    "deleted_gap_files",
    "deleted_overwritten",
    "deleted_location_lost",
    "deleted_moved",
    "deleted_start_doubtful",
    "deleted_folders_incomplete",
    "fat_orphan_folders",
    "fat_foreign_folders",
    "deleted_foreign",
    "fat_label_files",
    "fat_zoneless_time_files",
    "past_partition_files",
)
_SKIP_TEXT_KO = {
    CHAIN_LOOP: "클러스터 체인이 되돌아와 끝나지 않는 항목",
    CROSS_LINKED: "다른 항목과 같은 클러스터를 가리키는 항목",
    BROKEN_CHAIN: "클러스터 체인이 중간에 끊긴 항목",
    OUT_OF_VOLUME: "크기나 위치가 볼륨을 벗어난 항목",
    UNREADABLE: "이미지에서 읽지 못한 항목",
    INVALID_ENTRY: "디렉터리 기록이 규격에 맞지 않는 항목",
}
_ASSUMPTION_KO = (
    "삭제하면 클러스터 연결 정보가 지워지므로, 남은 시작 위치부터 비어 있는 자리에 차례로 저장됐다고 가정하고 복구했습니다. "
    "조각나 있었거나 덮어쓴 뒤 다시 지운 영역이면 다른 파일의 내용이 섞일 수 있습니다."
)


def fat_family_filesystem(boot: bytes) -> str:
    """``fat12``/``fat16``/``fat32``/``exfat`` when ``boot`` is a usable boot sector of one, else empty."""
    if parse_exfat_boot_sector(boot) is not None:
        return "exfat"
    geometry = parse_fat_boot_sector(boot)
    return geometry.filesystem.lower() if geometry is not None else ""


def open_fat_volume(handle: Any, base: int, size: int, filesystem: str) -> FatFamilyVolume:
    readers: dict[str, Callable[[Any, int, int], FatFamilyVolume]] = {"exfat": ExfatVolume, "udf": open_udf_disc, "iso9660": IsoVolume}
    return readers.get(filesystem, FatVolume)(handle, base, size)


def _host_zone() -> str:
    offset = dt.datetime.now(dt.timezone.utc).astimezone().strftime("%z")
    return f"UTC{offset[:3]}:{offset[3:5]}"


def _time_text(time: FatTime | None) -> str | None:
    return None if time is None else time.text()


class _FatWalk:
    """Writes the files of one volume; every entry it leaves out is counted, logged and reported."""

    def __init__(
        self,
        volume: FatFamilyVolume,
        names: _OutputNames,
        stats: dict[str, int],
        *,
        guard: ExtractSpaceGuard,
        on_progress: ExtractProgress | None,
        log: TextIO | None,
        damaged: DamagedContent | None = None,
    ) -> None:
        self.volume = volume
        self.names = names
        self.stats = stats
        self.guard = guard
        self.on_progress = on_progress
        self.log = log
        self.damaged = damaged
        self.claims = volume.live_clusters
        self.live: dict[int, tuple[object, str]] = {}
        """``_identity`` and path of each existing file and folder by its first cluster."""
        self.deleted: deque[tuple[FatNode, str, bool]] = deque()
        """Deleted entries still to recover: the entry, its folder, and whether that folder is an orphan."""
        self.queued_offsets: set[int] = set()
        self.recovered: list[dict[str, object]] = []
        self.skipped: list[dict[str, object]] = []

    def _record(self, status: str, node: FatNode | None, source_path: str, **facts: object) -> dict[str, object]:
        row: dict[str, object] = {"status": status, "source_path": source_path}
        if node is not None:
            row.update(
                size=node.size,
                first_cluster=node.first_cluster,
                directory_entry_offset=node.entry_offset,
                attributes=node.attributes,
                created=_time_text(node.created),
                modified=_time_text(node.modified),
                accessed=_time_text(node.accessed),
                time_zone_recorded=node.modified is not None and node.modified.utc_offset_minutes is not None,
            )
        row.update(facts)
        if self.log is not None:
            self.log.write(json.dumps(row, ensure_ascii=False) + "\n")
        return row

    def _skip(self, reason: str, source_path: str, node: FatNode | None = None) -> None:
        self.stats["errors"] += 1
        self.stats[reason] += 1
        self.stats[UNREAD_LISTS] += reason == UNREADABLE and (node is None or node.is_dir)
        row = self._record("skipped", node, source_path, reason=reason, deleted=node is not None and node.deleted)
        if len(self.skipped) < FAT_REPORT_LIMIT:
            self.skipped.append(row)

    def _remember_deleted(self, node: FatNode, parent: str, *, orphan: bool = False) -> None:
        if node.entry_offset in self.queued_offsets:
            return
        if len(self.queued_offsets) < self.stats["file_limit"]:
            self.queued_offsets.add(node.entry_offset)
            self.deleted.append((node, parent, orphan))
        else:
            self.stats["truncated"] += 1

    def walk(self, directory: FatNode | None, out_dir: _OutputEntry, depth: int = 0) -> None:
        """Write the allocated files below ``directory`` and queue its deleted entries."""
        if depth > _MAX_DEPTH:
            self.stats["depth_skips"] += 1
            return
        source = out_dir.source_path or ""
        try:
            for entry in self._listed(directory, source):
                if isinstance(entry, FatEntryError):
                    self._skip(entry.reason, source)
                elif entry.deleted:
                    self._remember_deleted(entry, source)
                elif entry.is_dir:
                    target = out_dir.child(_safe_component(entry.name), entry, entry.name)
                    self.live[entry.first_cluster] = (self._identity(entry), target.source_path or entry.name)
                    self.walk(entry, target, depth + 1)
                else:
                    self._live_file(entry, out_dir)
                    _notify_progress(self.on_progress, self.stats)
        except FatEntryError as exc:
            self._skip(exc.reason, source, directory)

    def _listed(self, directory: FatNode | None, source: str) -> Iterator[FatNode | FatEntryError]:
        """The entries of a folder; the damaged parts of its list are noted before the content of an entry is read."""
        self.volume.content_ranges.clear()
        entries = self.volume.entries(directory, self.claims)
        while (entry := next(entries, None)) is not None:
            self._note_list(source)
            yield entry
            self.volume.content_ranges.clear()
        self._note_list(source)

    def _note_list(self, source: str) -> None:
        if self.damaged is not None:
            self.damaged.note(source, self.volume.content_ranges, deleted=False, stream=FOLDER)

    @staticmethod
    def _identity(node: FatNode) -> tuple[bool, int, FatTime | None, FatTime | None]:
        """What renaming and moving keep, along with the first cluster."""
        return node.is_dir, node.size, node.created, node.modified

    def _live_file(self, node: FatNode, out_dir: _OutputEntry) -> None:
        if self.stats["files"] >= self.stats["file_limit"]:
            self.stats["truncated"] += 1
            return
        target = out_dir.child(_safe_component(node.name), node, node.name)
        source = target.source_path or node.name
        if node.size:
            self.live[node.first_cluster] = (self._identity(node), source)
        if node.size > self.volume.heap_bytes:
            self._skip(OUT_OF_VOLUME, source, node)
        elif self._write(node, target, source, node.size, self.volume.read_file(node, self.claims)):
            facts = self._past_partition(node)
            if node.label_entry:
                facts["volume_label_entry"] = True
                self.stats["fat_label_files"] += 1
            self._record(STATUS_ALLOCATED, node, source, output_path=self._relative(target), **facts)

    def _past_partition(self, node: FatNode) -> dict[str, object]:
        if not isinstance(node, DiscNode) or not node.past_partition:
            return {}
        self.stats["past_partition_files"] += 1
        return {"content_past_partition": True}

    def _relative(self, target: _OutputEntry) -> str:
        root = self.names.root.path
        assert root is not None and target.path is not None
        return target.path.relative_to(root).as_posix()

    def _write(self, node: FatNode, target: _OutputEntry, source: str, size: int, content: Iterable[bytes]) -> bool:
        """Write ``size`` bytes, zeros past the end of ``content``. A file that fails midway is removed."""
        if not self.guard.allows(size):
            self.stats["disk_space_skips"] += 1
            return False
        assert target.parent is not None
        self.volume.content_ranges.clear()
        try:
            parent = self.names.directory(target.parent)
            fd = None if parent is None else self.names.create_file(target, parent)
            if fd is None:
                self.names.unresolved(target)
                self.stats["errors"] += 1
                return False
            try:
                with os.fdopen(fd, "wb") as out:
                    for piece in content:
                        out.write(piece)
                    if out.tell() < size:
                        out.truncate(size)
            except BaseException:
                self.names.discard(target)
                raise
        except FatEntryError as exc:
            self._skip(exc.reason, source, node)
            return False
        except OSError as exc:
            self.stats["errors"] += 1
            self._record("write-failed", node, source, error=str(exc))
            return False
        assert target.path is not None
        self._restore_times(node, target.path)
        if self.damaged is not None:
            self.damaged.note(source, self.volume.content_ranges, deleted=node.deleted)
        self.stats["files"] += 1
        self.stats["bytes"] += size
        if node.valid_size is not None and node.valid_size < size:
            self.stats["uninitialized_tail_files"] += 1
            self.names.uninitialized_tail(target, size, node.valid_size)
        return True

    def _restore_times(self, node: FatNode, path: Path) -> None:
        modified = node.modified
        if modified is not None:
            try:
                os.utime(path, ns=((node.accessed or modified).unix_ns(), modified.unix_ns()))
            except (OSError, OverflowError, ValueError):
                pass
            else:
                self.stats["fat_zoneless_time_files"] += modified.utc_offset_minutes is None
                return
        self.stats["time_restore_skips"] += 1

    def recover_deleted(self) -> None:
        """Recover the deleted entries the walk met, then those of folders no entry leads to any more."""
        listed = ClusterMap(self.volume.last_cluster)
        self._recover_queued(listed)
        try:
            orphans = list(self.volume.orphan_directories(listed, lambda: _notify_progress(self.on_progress, self.stats)))
            # WHY: evidence naming: an orphan folder below another one is listed through it, which gives it its name.
            inner = {
                entry.first_cluster
                for cluster, foreign in orphans
                if not foreign
                for entry in self.volume.orphan_entries(cluster)[0]
                if isinstance(entry, FatNode) and entry.is_dir
            }
            for cluster, foreign in sorted(orphans, key=lambda orphan: orphan[0] in inner):
                if foreign:
                    self._list_foreign(cluster)
                elif self.volume.cluster_offset(cluster) not in self.queued_offsets and listed.claim(cluster, 1):
                    self._list_orphan(cluster)
                    self._recover_queued(listed)
        except FatEntryError as exc:
            self._skip(exc.reason, "")
        for node, path, current_path in self.volume.earlier_entries():
            if current_path:
                self._moved(node, path, current_path)
            elif self.stats["deleted_files"] >= self.stats["file_limit"]:
                self.stats["truncated"] += 1
            else:
                self._deleted_file(node, path, orphan=False)
            _notify_progress(self.on_progress, self.stats)

    def _moved(self, node: FatNode, source: str, current_path: str) -> None:
        self.stats["deleted_moved"] += 1
        self._record(STATUS_MOVED, node, source, current_path=current_path, is_folder=node.is_dir)

    def _recover_queued(self, listed: ClusterMap) -> None:
        stats = self.stats
        while self.deleted:
            node, parent, orphan = self.deleted.popleft()
            source = "/".join(filter(None, (parent, node.name)))
            identity, current = self.live.get(node.first_cluster, (None, ""))
            if identity == self._identity(node):
                self._moved(node, source, current)
            elif node.is_dir:
                self._list_deleted_directory(node, source, listed, orphan=orphan)
            elif stats["deleted_files"] + stats["deleted_read_errors"] >= stats["file_limit"]:
                stats["truncated"] += 1
            else:
                errors = stats["errors"]
                self._deleted_file(node, source, orphan=orphan)
                stats["deleted_read_errors"] += stats["errors"] != errors
            _notify_progress(self.on_progress, stats)

    def _list_orphan(self, cluster: int) -> None:
        source = f"(이름 없는 삭제 폴더 {cluster})"
        self.stats["fat_orphan_folders"] += 1
        self._record("orphan-folder", None, source, first_cluster=cluster)
        entries, complete = self.volume.orphan_entries(cluster)
        self._queue_entries(entries, source, complete=complete, orphan=True)

    def _list_foreign(self, cluster: int) -> None:
        source = f"(이전 포맷의 폴더 {cluster})"
        self.stats["fat_foreign_folders"] += 1
        self._record("foreign-folder", None, source, first_cluster=cluster)
        for entry in self.volume.orphan_entries(cluster)[0]:
            if isinstance(entry, FatNode):
                if entry.is_dir:
                    self._record("foreign-folder", entry, f"{source}/{entry.name}")
                else:
                    self._without_content(STATUS_FOREIGN, "deleted_foreign", entry, f"{source}/{entry.name}")

    def _queue_entries(
        self, entries: Iterable[FatNode | FatEntryError], source: str, *, complete: bool, orphan: bool, node: FatNode | None = None
    ) -> None:
        if not complete:
            self.stats["deleted_folders_incomplete"] += 1
            self._record("deleted-folder-incomplete", node, source)
        for entry in entries:
            if isinstance(entry, FatEntryError):
                self._skip(entry.reason, source)
            else:
                self._remember_deleted(entry, source, orphan=orphan)

    def _list_deleted_directory(self, node: FatNode, source: str, listed: ClusterMap, *, orphan: bool) -> None:
        try:
            entries, complete = self.volume.deleted_entries(node)
            if node.first_cluster and not listed.claim(node.first_cluster, 1):
                self._record("deleted-folder-already-listed", node, source)
                return
            self._queue_entries(entries, source, complete=complete, orphan=orphan, node=node)
        except FatEntryError as exc:
            self._skip(exc.reason, source, node)

    def _without_content(self, status: str, counter: str, node: FatNode, source: str) -> None:
        self.stats[counter] += 1
        self._record(status, node, source, listed_path=f"{DELETED_SWEEP_DIR}/{self._deleted_name(node)}")

    @staticmethod
    def _deleted_name(node: FatNode) -> str:
        return f"{node.segment}-{_safe_component(node.name)}"

    def _deleted_file(self, node: FatNode, source: str, *, orphan: bool) -> None:
        if isinstance(node, DiscNode) and node.content_error:
            self._skip(node.content_error, source, node)
            return
        content: Iterable[bytes] = ()
        size, method = 0, "empty"
        if node.size and not node.first_cluster:
            self._without_content(STATUS_LOCATION_LOST, "deleted_location_lost", node, source)
            return
        if node.size:
            try:
                content, size, method = self.volume.deleted_content(node)
            except FatEntryError as exc:
                self._skip(exc.reason, source, node)
                return
        if node.size and not size:
            self._without_content(STATUS_OVERWRITTEN, "deleted_overwritten", node, source)
            return
        target = self.names.deleted_dir.child(self._deleted_name(node), node, node.name)
        if not self._write(node, target, source, size, content):
            return
        recorded = method == "earlier-state-recorded"
        self.stats["deleted_recorded_files"] += recorded
        self.stats["deleted_files"] += 1
        self.stats["deleted_partial_files"] += size < node.size
        self.stats["deleted_gap_files"] += method == "next-free-assumed"
        self.stats["deleted_start_doubtful"] += node.first_cluster_doubtful
        row = self._record(
            STATUS_EARLIER_STATE if recorded else STATUS_RECOVERED,
            node,
            source,
            output_path=self._relative(target),
            certainty="recorded" if recorded else "assumed",
            method=method,
            recovered_bytes=size,
            start_cluster_doubtful=node.first_cluster_doubtful,
            checksum_failed=node.checksum_failed,
            orphan=orphan,
            **self._past_partition(node),
        )
        if len(self.recovered) < FAT_REPORT_LIMIT:
            self.recovered.append(row)


def extract_fat_partition(
    volume: FatFamilyVolume,
    extract_dir: Path,
    stats: dict[str, int],
    *,
    guard: ExtractSpaceGuard,
    include_deleted: bool,
    on_progress: ExtractProgress | None,
    system_dir: Path | None,
    damaged: DamagedContent | None = None,
) -> dict[str, Any]:
    """Copy ``volume`` into ``extract_dir``; the facts, collision report and entry log of the run."""
    # WHY: a FAT volume stores no file count; every file with content takes at least one cluster, which
    # bounds the count the way the $MFT record count does for NTFS.
    stats.update(dict.fromkeys(_FAT_COUNTERS, 0), file_limit=native_extract_file_limit(volume.last_cluster - 1))
    names = _OutputNames(extract_dir, stats, reserve_deleted_dir=include_deleted, tag="fat")
    log_path = None if system_dir is None else system_dir / FAT_ENTRY_LOG_NAME
    with contextlib.ExitStack() as cleanup:
        log = None
        if log_path is not None:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log = cleanup.enter_context(log_path.open("w", encoding="utf-8", newline="\n"))
        walk = _FatWalk(volume, names, stats, guard=guard, on_progress=on_progress, log=log, damaged=damaged)
        walk.walk(None, names.root)
        if include_deleted:
            walk.recover_deleted()
    table = getattr(volume, "table", None)
    if damaged is not None and table is not None:
        for stream, ranges in ((TABLE, table.lost), (TABLE_COPY, table.copied)):
            if ranges:
                damaged.note("", list(dict.fromkeys(ranges)), deleted=False, stream=stream)
    problem, doubt = volume.missing_end(unread=bool(stats[OUT_OF_VOLUME])) if isinstance(volume, DiscVolume) else ("", "")
    facts: dict[str, object] = {
        "profile_version": "fat-extraction-v1",
        "filesystem": volume.filesystem,
        "bitlocker_to_go": volume.bitlocker_to_go,
        "volume_label": volume.volume_name,
        **(
            {"udf_revision": f"{volume.revision >> 8}.{volume.revision & 0xFF:02x}"}
            if isinstance(volume, UdfVolume)
            else {}
            if isinstance(volume, DiscVolume)
            else {
                "volume_serial": f"{volume.serial:08X}",
                "short_name_code_page": "cp949 (assumed; the volume does not record one)",
            }
        ),
        "cluster_size_bytes": volume.cluster_size,
        "cluster_count": volume.last_cluster - 1,
        "time_basis": {
            "stored_as": "local wall clock",
            "zone": (
                "UTC offset recorded per file"
                if volume.filesystem == "exFAT" or isinstance(volume, DiscVolume)
                else "not recorded by the filesystem"
            ),
            "utc_verified": False,
            "files_without_zone": stats["fat_zoneless_time_files"],
            "output_file_times_read_as": _host_zone(),
        },
        "deleted_recovery": {
            **(
                {"certainty": "recorded"}
                if isinstance(volume, DiscVolume)
                else {"certainty": "assumed", "assumption_ko": _ASSUMPTION_KO}
            ),
            "files": walk.recovered,
        },
        "skipped_entries": walk.skipped,
        **({"disc_end_problem": problem} if problem else {}),
        **({"disc_end_doubt": doubt} if doubt else {}),
        "listing_damaged": damaged is not None and any(row["stream"] in (FOLDER, TABLE) for row in damaged.files),
    }
    return {
        "fat_extraction": facts,
        "output_name_collisions": names.report,
        "uninitialized_tails": names.uninitialized,
        "system_artifacts": {} if log_path is None else {"fat_entries": str(log_path)},
        "volume_name": volume.volume_name,
        "serial": volume.serial,
    }


def fat_extraction_notes(facts: Mapping[str, Any], stats: Mapping[str, int]) -> list[str]:
    """Korean statements on what the examiner must not read into the recovered tree."""
    notes = []
    if facts["bitlocker_to_go"]:
        notes.append(
            "이 파티션은 BitLocker To Go로 암호화되어 있습니다. 추출된 것은 암호화되지 않은 안내용 파일뿐이며 "
            "사용자 파일은 들어 있지 않습니다. 적법한 권한으로 잠금을 해제해 내보낸 폴더나 이미지를 분석하십시오."
        )
    zone = facts["time_basis"]["output_file_times_read_as"]
    if stats["fat_zoneless_time_files"]:
        notes.append(
            f"{facts['filesystem']} 파일 {stats['fat_zoneless_time_files']:,}개는 시각에 시간대 기록이 없습니다. "
            f"추출한 사본의 파일 시각은 저장된 시각을 이 PC의 시간대({zone})로 읽은 값이며 UTC로 확인된 시각이 아닙니다. "
            f"저장된 그대로의 시각은 {FAT_ENTRY_LOG_NAME}에 있습니다."
        )
    if stats["deleted_recorded_files"]:
        notes.append(
            f"디스크에 남은 이전 상태의 기록에서 지금은 없거나 내용이 바뀐 파일 {stats['deleted_recorded_files']:,}개를 복구했습니다. "
            "한 번만 쓰는 디스크는 파일을 지워도 앞서 기록한 내용이 남습니다. 경로, 시각, 내용은 그때 기록된 그대로입니다."
        )
    if stats["deleted_files"] > stats["deleted_recorded_files"]:
        text = f"삭제 파일 {stats['deleted_files']:,}개는 가정에 따른 복구이며 내용이 맞는지 확인되지 않았습니다. {_ASSUMPTION_KO}"
        if stats["deleted_partial_files"]:
            text += f" 이 가운데 {stats['deleted_partial_files']:,}개는 이어지는 자리가 남아 있지 않아 앞부분만 복구했습니다."
        if stats["deleted_gap_files"]:
            text += (
                f" {stats['deleted_gap_files']:,}개는 중간에 다른 파일이 쓰는 자리가 있어 "
                "그 자리를 건너뛰고 이어 붙였습니다(method: next-free-assumed). 원래 이어져 있던 파일이면 뒷부분이 틀립니다."
            )
        if stats["deleted_start_doubtful"]:
            text += (
                f" {stats['deleted_start_doubtful']:,}개는 시작 위치의 상위 값이 0입니다. "
                "삭제하면서 이 값을 지우는 시스템이 있어 시작 위치 자체가 틀릴 수 있습니다."
            )
        notes.append(text)
    lost = stats["deleted_overwritten"] + stats["deleted_location_lost"]
    if lost:
        notes.append(
            f"삭제 파일 {lost:,}개는 저장 위치를 다른 파일이 쓰고 있거나 위치 기록이 지워져 내용을 복구하지 못했습니다. "
            "파일 목록에는 이름, 크기, 시각만 있습니다."
        )
    # WHY: provenance: with a damaged table or folder list the walk loses files that exist, and meets their entries again
    # in what then looks like free space.
    damaged = facts.get("listing_damaged")
    if stats["deleted_moved"]:
        notes.append(
            f"이전 이름으로 남은 항목 {stats['deleted_moved']:,}개는 저장 위치, 크기, 시각이 다른 이름의 항목과 같습니다. "
            + (
                "이미지에서 파일 위치를 적은 자리가 손상되어 이전 기록인지 지금 있는 파일인지 구별하지 못했습니다. 삭제 파일로 세지 않았습니다. "
                if damaged
                else "이름을 바꾸거나 옮기기 전의 기록으로 보이므로 삭제 파일로 세지 않았습니다. "
            )
            +
            f"이전 경로(source_path)와 나중 경로(current_path)는 {FAT_ENTRY_LOG_NAME}에 있습니다."
        )
    if stats["fat_orphan_folders"]:
        notes.append(
            (
                f"어느 폴더에도 속하지 않은 폴더 {stats['fat_orphan_folders']:,}개를 찾아 그 안의 파일을 삭제 파일로 복구했습니다. "
                "이미지에서 파일 위치를 적은 자리가 손상되어, 삭제된 것이 아니라 지금 있는 폴더일 수도 있습니다. "
                if damaged
                else f"빈 공간에서 어느 폴더에도 속하지 않은 삭제 폴더 {stats['fat_orphan_folders']:,}개를 찾아 그 안의 파일을 삭제 파일로 복구했습니다. "
                "빠른 포맷을 했거나 상위 폴더 기록이 지워졌을 때 남습니다. "
            )
            + "폴더 이름은 알 수 없어 시작 클러스터 번호로 적었습니다."
        )
    if stats["fat_foreign_folders"]:
        notes.append(
            f"지금과 다르게 포맷되어 있던 때의 폴더 {stats['fat_foreign_folders']:,}개가 빈 공간에 남아 있습니다. "
            f"그 안의 파일 {stats['deleted_foreign']:,}개는 이름, 크기, 시각만 목록에 넣었습니다. "
            "저장 위치 번호가 지금 볼륨과 맞지 않아 내용은 이 목록으로 찾을 수 없으므로 카빙으로 확인하십시오."
        )
    if stats["fat_label_files"]:
        notes.append(
            f"볼륨 이름 항목 {stats['fat_label_files']:,}개에 파일 내용이 붙어 있어 파일로 추출했습니다. "
            "Windows 탐색기에는 보이지 않으므로 일부러 숨긴 자료인지 확인하십시오."
        )
    if stats["deleted_folders_incomplete"]:
        notes.append(
            f"삭제 폴더 {stats['deleted_folders_incomplete']:,}개는 파일 목록의 일부나 전부를 읽지 못했습니다. "
            f"그 안에 있던 삭제 파일이 결과에 빠졌을 수 있습니다. 목록은 {FAT_ENTRY_LOG_NAME}에 있습니다."
        )
    if stats["uninitialized_tail_files"]:
        notes.append(
            f"파일 {stats['uninitialized_tail_files']:,}개는 크기보다 앞부분까지만 기록됐습니다(exFAT ValidDataLength). 그 뒤는 Windows에서처럼 "
            "0으로 채웠고, 같은 위치의 클러스터에 남아 있을 수 있는 이전 파일의 내용은 넣지 않았습니다. "
            "목록은 native_uninitialized_tails에 있습니다(앞 1,000개)."
        )
    if stats["past_partition_files"]:
        notes.append(
            f"파일 {stats['past_partition_files']:,}개는 끝부분이 디스크에 적힌 파티션 밖에 있습니다. 적힌 파티션 크기나 파일 크기가 틀린 것입니다. "
            "이미지에 있는 내용을 끝까지 꺼냈지만 끝부분은 다른 자료일 수 있으니 내용을 확인하세요. "
            f"목록은 {FAT_ENTRY_LOG_NAME}에 있습니다(content_past_partition)."
        )
    skipped = [f"{_SKIP_TEXT_KO[reason]} {stats[reason]:,}개" for reason in SKIP_REASONS if stats[reason]]
    if skipped:
        text = f"읽을 수 없어 건너뛴 항목이 있습니다: {', '.join(skipped)}. 나머지는 계속 추출했습니다. 목록은 {FAT_ENTRY_LOG_NAME}에 있습니다."
        if stats[CROSS_LINKED]:
            text += " 같은 클러스터를 가리킨 항목은 먼저 추출한 쪽의 내용도 틀릴 수 있습니다."
        notes.append(text)
    if stats["depth_skips"]:
        notes.append(f"폴더 깊이가 {_MAX_DEPTH}단계를 넘어 {stats['depth_skips']:,}개 폴더를 추출하지 않았습니다.")
    if stats["truncated"]:
        notes.append(
            f"추출 파일 수 상한({stats['file_limit']:,}개)에 걸려 {stats['truncated']:,}개 항목을 추출하지 않았습니다. "
            f"모두 필요하면 {NATIVE_MAX_EXTRACT_FILES_ENV} 값을 올려 다시 실행하십시오."
        )
    if stats["disk_space_skips"]:
        notes.append(
            f"출력 드라이브 여유 공간이 예약치({stats['min_free_bytes'] / (1 << 30):.0f} GB)에 가까워 "
            f"{stats['disk_space_skips']:,}개 항목을 추출하지 않았습니다. 공간을 비우거나 다른 드라이브를 고르거나 "
            f"{NATIVE_MIN_FREE_GB_ENV} 값을 낮춰 다시 실행하십시오."
        )
    if stats["name_collision_renames"] or stats["name_collisions_unresolved"]:
        notes.append(
            f"출력 폴더에서 이름이 겹쳐 {stats['name_collision_renames']:,}개를 <이름>~fat<번호>로 바꿔 저장했고 "
            f"{stats['name_collisions_unresolved']:,}개는 저장하지 못했습니다(native_output_name_collisions)."
        )
    if stats["time_restore_skips"]:
        notes.append(f"{stats['time_restore_skips']:,}개 파일은 저장된 시각이 없거나 잘못되어 추출한 시각이 파일 시각으로 남았습니다.")
    counted = sum(stats[reason] for reason in SKIP_REASONS) + stats["name_collisions_unresolved"]
    if stats["errors"] > counted:
        notes.append(f"{stats['errors'] - counted:,}개 파일은 출력 드라이브에 쓰지 못했습니다. 목록은 {FAT_ENTRY_LOG_NAME}에 있습니다.")
    return notes

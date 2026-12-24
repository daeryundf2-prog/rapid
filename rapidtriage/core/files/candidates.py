"""FileCandidate rows: times, attributes, deletion state and inventory records."""

from __future__ import annotations

import datetime as dt
import os
import stat as stat_module
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..deleted_storage import POSSIBLY_REUSED_NOTE, possibly_reused, storage_reuse
from ..evidence_text import flagged
from ..extraction_failures import (
    ADS_SOURCE_ID,
    CONTENT_LOST_STATUSES,
    FAT_ENTRY_SOURCE_ID,
    FLS_LISTING_NAME,
    LONG_PATH_SOURCE_ID,
    NATIVE_ADS_SOURCE_ID,
    STATUS_ALLOCATED,
    ZERO_BYTE_SOURCE_ID,
    SidecarFile,
    extraction_stage_for_root,
    fat_entry_times,
    has_wall_clock,
    iso_to_epoch,
    iter_fls_listing,
    stored_listing_times,
)
from ..filetime import UNDECLARED_WALL_CLOCK_TIMEZONE, unix_ns_to_iso
from ..models import FileCandidate
from ..recovery import (
    CANDIDATE_KIND_DELETED_ENTRY,
    CANDIDATE_KIND_EXISTING,
    CANDIDATE_KIND_ORPHAN_RECORD,
    CANDIDATE_KIND_PARTIAL_CORRUPT,
    build_recovery_record,
)
from .categories import FileClassification, classify_file_categories

WINDOWS_FILE_ATTRIBUTE_NAMES: tuple[tuple[int, str], ...] = (
    (0x1, "readonly"),
    (0x2, "hidden"),
    (0x4, "system"),
    (0x20, "archive"),
    (0x100, "temporary"),
    (0x200, "sparse"),
    (0x400, "reparse-point"),
    (0x800, "compressed"),
    (0x1000, "offline"),
    (0x2000, "not-content-indexed"),
    (0x4000, "encrypted"),
)
# Where file times in files.json come from (``time_origin``):
#   filesystem        - stat of the original filesystem (live system, mounted image)
#   acquisition-copy  - stat of an extracted copy: host times are the copy/extraction
#                       times, kept as ``source_file_*`` and never used as events
#   listing           - filesystem times read from an image listing (fls/MFT)
TIME_ORIGIN_FILESYSTEM = "filesystem"
TIME_ORIGIN_ACQUISITION_COPY = "acquisition-copy"
TIME_ORIGIN_LISTING = "listing"
FILESYSTEM_TIME_INPUT_KINDS = frozenset({"live", "mounted-image"})
DELETION_STATE_UNKNOWN = "unknown"


def deletion_state_for(is_deleted: bool | None) -> str:
    """``recovery.deletion_state`` that agrees with ``is_deleted`` (None = unknown)."""
    if is_deleted is True:
        return "deleted"
    if is_deleted is False:
        return "allocated"
    return DELETION_STATE_UNKNOWN


def sync_deletion_state(candidate: FileCandidate) -> None:
    if isinstance(candidate.recovery, dict):
        candidate.recovery["deletion_state"] = deletion_state_for(candidate.is_deleted)


INVENTORY_RECORD_KEYS: tuple[str, ...] = (
    "path",
    "name",
    "extension",
    "size",
    "relative_path",
    "categories",
    "time_origin",
    "modified_at_origin",
    "source_file_mtime",
    "source_file_ctime",
    "source_file_atime",
    "fs_modified_at",
    "fs_created_at",
    "fs_accessed_at",
    "fs_changed_at",
    "attributes",
    "attributes_origin",
    "is_deleted",
)


def file_inventory_record(candidate: FileCandidate, *, reason: str) -> dict[str, object]:
    """Lightweight inventory row for a scanned file that is not a candidate."""
    data = candidate.to_dict()
    record = {key: data.get(key) for key in INVENTORY_RECORD_KEYS}
    record["inventory_only"] = True
    record["inventory_reason"] = reason
    record["deletion_state"] = deletion_state_for(candidate.is_deleted)
    mft_ref = candidate.recovery.get("mft_ref") if isinstance(candidate.recovery, Mapping) else None
    if mft_ref is not None:
        record["mft_ref"] = mft_ref
    if candidate.fs_timezone:
        record["fs_timezone"] = candidate.fs_timezone
    if candidate.recovery.get("candidate_kind") != CANDIDATE_KIND_EXISTING or "content_status" in candidate.recovery:
        record["recovery"] = candidate.recovery
    return flagged(record, candidate.path)


_SIDECAR_LIMITATIONS = {
    LONG_PATH_SOURCE_ID: (
        "tsk_recover could not create this file (Windows MAX_PATH); content was recovered by inode with "
        "icat into recovery.content_path. Path is the original NTFS path decoded from the fls listing."
    ),
    ZERO_BYTE_SOURCE_ID: (
        "Zero-byte $DATA file listed by fls -rpl; tsk_recover writes no file for it. Existence and "
        "timestamps come from the listing; the name is code-page decoded and '?' marks lost characters."
    ),
    ADS_SOURCE_ID: (
        "Alternate data stream recovered by inode-attribute id with icat into recovery.content_path "
        "(size cap 1 MB). Path is host path + ':' + stream name."
    ),
    NATIVE_ADS_SOURCE_ID: (
        "이미지의 NTFS에서 내장 엔진이 읽은 대체 스트림입니다(1 MB까지). 경로는 파일 경로 뒤에 ':'과 스트림 이름을 붙인 것입니다."
    ),
}


def build_sidecar_file_candidate(root: Path, sidecar: SidecarFile, categories: Sequence[str]) -> FileCandidate | None:
    """FileCandidate for a file recovered or listed outside the extraction tree."""
    relative = sidecar.relative_path.strip("/")
    if not relative:
        return None
    path = root.joinpath(*relative.split("/"))
    modified_epoch = max(0.0, iso_to_epoch(sidecar.modified_at))
    pseudo_stat = os.stat_result((stat_module.S_IFREG | 0o644, 0, 0, 1, 0, 0, sidecar.size, modified_epoch, modified_epoch, modified_epoch))
    candidate = build_file_candidate(path, pseudo_stat, categories, root=root, time_origin=TIME_ORIGIN_LISTING)
    if candidate is None:
        return None
    # Listing rows carry the filesystem's own MAC times (no host copy exists
    # for zero-byte rows; recovered content files have copy times only).
    candidate.source_file_mtime = candidate.source_file_atime = candidate.source_file_ctime = None
    apply_listing_times(candidate, dict(sidecar.timestamps))
    size_limitation = ""
    confidence = "medium" if sidecar.name_lossy or not sidecar.size_matches or sidecar.source_id == ZERO_BYTE_SOURCE_ID else "high"
    extra: dict[str, object] = {
        "mft_ref": sidecar.inode,
        "content_path": sidecar.content_path,
        "original_relative_path": relative,
        "listing_timestamps": dict(sidecar.timestamps),
        "name_lossy": sidecar.name_lossy,
    }
    if not sidecar.size_matches:
        extra["listing_size"] = sidecar.listing_size
        size_limitation = (
            f"The copy has {sidecar.size:,} bytes, the file system lists {sidecar.listing_size:,}: its content "
            "is incomplete or changed, and its hash is not that of the original."
        )
    if sidecar.sha256:
        extra["sha256"] = sidecar.sha256
    if sidecar.stream_name:
        extra["stream_name"] = sidecar.stream_name
    candidate.recovery = build_recovery_record(
        CANDIDATE_KIND_EXISTING,
        confidence=confidence,
        deletion_state=deletion_state_for(candidate.is_deleted),
        source_id=sidecar.source_id,
        source_path=sidecar.content_path or str(path),
        source_record_id=sidecar.inode,
        limitation=_SIDECAR_LIMITATIONS.get(sidecar.source_id),
        limitations=(size_limitation,),
        extra=extra,
    )
    return candidate


def file_time_origin_for_input_kind(input_kind: str | None) -> str:
    """``filesystem`` for live/mounted roots, else ``acquisition-copy``.

    A folder, extracted E01/disk/archive tree or VSC copy carries the host
    times of the copy, not of the original filesystem object.
    """
    return TIME_ORIGIN_FILESYSTEM if str(input_kind or "") in FILESYSTEM_TIME_INPUT_KINDS else TIME_ORIGIN_ACQUISITION_COPY


def _epoch_to_iso(epoch: float | None) -> str | None:
    """Host stat epoch -> ISO UTC (``+00:00``), pre-1970 safe on Windows."""
    if epoch is None:
        return None
    try:
        return dt.datetime.fromtimestamp(float(epoch), tz=dt.timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError, TypeError):
        pass
    try:
        return (_UNIX_EPOCH + dt.timedelta(seconds=float(epoch))).isoformat()
    except (OverflowError, ValueError, TypeError):
        return None


_UNIX_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)


def _stat_time_iso(entry_stat: os.stat_result, field: str) -> str | None:
    """ISO text of a stat time from its integer ``<field>_ns`` (100 ns kept),
    falling back to the float only where the platform has no ``_ns`` form."""
    nanoseconds = getattr(entry_stat, f"{field}_ns", None)
    if isinstance(nanoseconds, int):
        return unix_ns_to_iso(nanoseconds)
    value = getattr(entry_stat, field, None)
    return _epoch_to_iso(value) if isinstance(value, (int, float)) else None


def _stat_birth_iso(entry_stat: os.stat_result) -> str | None:
    if isinstance(getattr(entry_stat, "st_birthtime", None), (int, float)):
        return _stat_time_iso(entry_stat, "st_birthtime")
    if os.name == "nt":
        # Before Python 3.12 st_ctime is the creation time on Windows.
        return _stat_time_iso(entry_stat, "st_ctime")
    return None


def file_attribute_names(entry_stat: os.stat_result) -> list[str]:
    raw = getattr(entry_stat, "st_file_attributes", None)
    if not isinstance(raw, int):
        return []
    return [name for bit, name in WINDOWS_FILE_ATTRIBUTE_NAMES if raw & bit]


def build_file_candidate(
    path: Path,
    entry_stat: os.stat_result,
    categories: Sequence[str],
    *,
    root: Path | None = None,
    time_origin: str = TIME_ORIGIN_ACQUISITION_COPY,
    classification: FileClassification | None = None,
) -> FileCandidate | None:
    """FileCandidate for ``path`` when it belongs to a selected category.

    ``time_origin`` decides what the host stat times mean: ``filesystem``
    times become ``fs_*`` (and ``modified_at``); an ``acquisition-copy``
    keeps them as ``source_file_*`` only (``modified_at`` stays the host
    mtime for compatibility, flagged by ``modified_at_origin``).
    """
    all_categories, all_reasons, _magic = classification or classify_file_categories(path, root=root)
    selected = set(categories)
    matched_categories = [category for category in all_categories if category in selected]
    if not matched_categories:
        return None
    reasons = {category: all_reasons[category] for category in matched_categories}
    mtime_iso = _stat_time_iso(entry_stat, "st_mtime")
    candidate = FileCandidate(
        path=str(path),
        name=path.name,
        extension=path.suffix.lower(),
        size=entry_stat.st_size,
        modified_at=mtime_iso or "",
        modified_epoch=entry_stat.st_mtime,
        categories=matched_categories,
        reasons=reasons,
        recovery=build_recovery_record(
            CANDIDATE_KIND_EXISTING,
            confidence="high",
            # Corrected below from is_deleted: an acquisition copy does not
            # say whether the original was allocated (unknown).
            deletion_state=DELETION_STATE_UNKNOWN,
            source_id="filesystem-scan",
            source_path=str(path),
            limitation=(
                "Allocated filesystem object observed during scan; byte-level "
                "content integrity is not verified unless a hash profile ran."
            ),
        ),
    )
    if root is not None:
        try:
            candidate.relative_path = path.relative_to(root).as_posix()
        except ValueError:
            candidate.relative_path = ""
    candidate.attributes = file_attribute_names(entry_stat)
    candidate.time_origin = time_origin
    if time_origin == TIME_ORIGIN_FILESYSTEM:
        candidate.fs_modified_at = mtime_iso
        candidate.fs_accessed_at = _stat_time_iso(entry_stat, "st_atime")
        candidate.fs_created_at = _stat_birth_iso(entry_stat)
        if os.name != "nt":
            candidate.fs_changed_at = _stat_time_iso(entry_stat, "st_ctime")
        candidate.modified_at_origin = TIME_ORIGIN_FILESYSTEM
        candidate.attributes_origin = TIME_ORIGIN_FILESYSTEM if candidate.attributes else ""
        candidate.is_deleted = False
    else:
        candidate.source_file_mtime = mtime_iso
        candidate.source_file_atime = _stat_time_iso(entry_stat, "st_atime")
        candidate.source_file_ctime = _stat_birth_iso(entry_stat) or _stat_time_iso(entry_stat, "st_ctime")
        candidate.modified_at_origin = TIME_ORIGIN_ACQUISITION_COPY
        candidate.attributes_origin = "host-copy" if candidate.attributes else ""
    sync_deletion_state(candidate)
    return candidate


def apply_listing_times(candidate: FileCandidate, listing: Mapping[str, object]) -> None:
    """Fill ``fs_*`` / ``is_deleted`` / ``attributes`` from an image listing row (fls/MFT).

    ``listing`` keys: ``mtime``/``atime``/``ctime``/``crtime`` (fls), the
    ``$STANDARD_INFORMATION`` times ``si_modified_at``/``si_accessed_at``/
    ``si_mft_modified_at``/``si_created_at`` (an NTFS join entry), or merged
    ``modified_at``/``accessed_at``/``changed_at``/``mft_modified_at``/
    ``created_at``; ``$FILE_NAME`` times (``fn_*``) are the last fallback.
    Deletion comes from ``deleted``/``is_deleted`` (bool) or ``in_use``
    (``is_deleted = not in_use``); ``attributes`` (list of names) replaces
    the candidate's host attributes; ``timezone`` labels times without a
    UTC offset. ``modified_at`` then reflects the filesystem time.
    """
    def pick(*keys: str) -> str | None:
        for key in keys:
            value = listing.get(key)
            if isinstance(value, str) and value:
                return value
        return None

    modified = pick("mtime", "si_modified_at", "modified_at", "fn_modified_at")
    candidate.fs_modified_at = modified
    candidate.fs_accessed_at = pick("atime", "si_accessed_at", "accessed_at", "fn_accessed_at")
    candidate.fs_changed_at = pick("ctime", "si_mft_modified_at", "changed_at", "mft_modified_at", "fn_mft_modified_at")
    candidate.fs_created_at = pick("crtime", "si_created_at", "created_at", "fn_created_at")
    if modified:
        candidate.modified_at = modified
        candidate.modified_at_origin = TIME_ORIGIN_LISTING
    if listing.get("timezone"):
        candidate.fs_timezone = str(listing["timezone"])
    deleted = listing.get("deleted")
    if not isinstance(deleted, bool):
        deleted = listing.get("is_deleted")
    if not isinstance(deleted, bool) and isinstance(listing.get("in_use"), bool):
        deleted = not listing["in_use"]
    if isinstance(deleted, bool):
        candidate.is_deleted = deleted
    sync_deletion_state(candidate)
    attributes = listing.get("attributes")
    if isinstance(attributes, list) and all(isinstance(item, str) for item in attributes):
        candidate.attributes = list(attributes)
        candidate.attributes_origin = TIME_ORIGIN_LISTING


_FAT_DELETED_LIMITATION = (
    "삭제된 파일입니다. 내용은 남은 시작 위치부터 비어 있는 자리에 차례로 저장됐다고 가정하고 복구한 것이며 확인되지 않았습니다."
)
_FAT_CONTENT_LOST_LIMITATION = (
    "삭제된 파일입니다. 저장 위치를 다른 파일이 쓰고 있거나 위치 기록이 없어 내용은 복구하지 못했고 이름, 크기, 시각만 있습니다."
)


_MFT_DELETED_LIMITATION = (
    "삭제된 파일입니다. MFT에 남은 삭제 기록이 가리키는 자리에서 읽은 내용이며, 원래 내용 그대로인지는 확인되지 않았습니다."
)
_STORAGE_REUSE_LIMITATIONS = {
    "start": "저장 자리를 나중에 다른 파일이 썼습니다. 사본의 내용과 해시, 파일 안의 시각은 이 삭제 파일의 것으로 보지 마십시오.",
    "part": "저장 자리의 일부를 나중에 다른 파일이 썼습니다. 사본의 내용과 해시는 원본의 값이 아닙니다.",
}


def apply_deleted_record(candidate: FileCandidate) -> None:
    """Mark a file the built-in reader recovered from a deleted MFT record as ``<record>-<name>``."""
    number = candidate.name.partition("-")[0]
    candidate.is_deleted = True
    candidate.recovery = build_recovery_record(
        CANDIDATE_KIND_DELETED_ENTRY,
        confidence="medium",
        deletion_state=deletion_state_for(True),
        source_path=candidate.path,
        source_record_id=number,
        limitation=_MFT_DELETED_LIMITATION,
        extra={"mft_ref": int(number)} if number.isdecimal() else None,
    )


def apply_storage_reuse(candidate: FileCandidate) -> None:
    """State on a recovered deleted file that other files have taken its storage since."""
    path = Path(candidate.path)
    limitation = _STORAGE_REUSE_LIMITATIONS.get(storage_reuse(path)) or (POSSIBLY_REUSED_NOTE if possibly_reused(path) else "")
    if limitation:
        candidate.recovery["confidence"] = "low"
        candidate.recovery["limitations"] = [limitation, *candidate.recovery.get("limitations", ())]


def apply_fat_entry(candidate: FileCandidate, row: Mapping[str, object]) -> None:
    """Fill times, attributes and deletion state from the FAT/exFAT reader's entry log."""
    deleted = row["status"] != STATUS_ALLOCATED
    times = fat_entry_times(row)
    bits = int(str(row["attributes"]))
    attributes = [name for bit, name in WINDOWS_FILE_ATTRIBUTE_NAMES if bits & bit]
    apply_listing_times(candidate, {**times, "deleted": deleted, "attributes": attributes})
    if has_wall_clock(times):
        candidate.fs_timezone = UNDECLARED_WALL_CLOCK_TIMEZONE
    if not deleted:
        return
    lost = row["status"] in CONTENT_LOST_STATUSES
    candidate.recovery = build_recovery_record(
        CANDIDATE_KIND_PARTIAL_CORRUPT
        if lost
        else CANDIDATE_KIND_ORPHAN_RECORD
        if row.get("orphan")
        else CANDIDATE_KIND_DELETED_ENTRY,
        subtype=row["status"],
        confidence="low" if lost or row["start_cluster_doubtful"] or row["checksum_failed"] else "medium",
        deletion_state=deletion_state_for(deleted),
        source_id=FAT_ENTRY_SOURCE_ID,
        source_path=candidate.path,
        source_offset=row["directory_entry_offset"],
        boundary_method=row.get("method"),
        limitation=_FAT_CONTENT_LOST_LIMITATION if lost else _FAT_DELETED_LIMITATION,
        extra={
            "original_relative_path": row["source_path"],
            "original_size": row["size"],
            "recovered_size": row.get("recovered_bytes", 0),
        },
    )


def apply_incomplete_copy(candidate: FileCandidate, row: Mapping[str, object]) -> None:
    """Mark a file the extraction could not copy in full: what the scan reads from it is not the original."""
    listed = row.get("listing_size")
    candidate.recovery["content_status"] = row["reason"]
    candidate.recovery["listing_size"] = listed
    candidate.recovery["confidence"] = "low"
    original = f"원본은 {listed:,}바이트인데 " if isinstance(listed, int) else ""
    candidate.recovery["limitations"] = [
        *candidate.recovery.get("limitations", ()),
        f"내용을 끝까지 꺼내지 못했습니다(확인 못 함). {original}사본은 {candidate.size:,}바이트이며, 크기와 해시는 원본의 값이 아닙니다.",
    ]


def build_fat_lost_candidate(root: Path, row: Mapping[str, object], categories: Sequence[str]) -> FileCandidate | None:
    """FileCandidate of a deleted FAT/exFAT file of which only the directory entry is left."""
    path = root.joinpath(*str(row["listed_path"]).split("/"))
    pseudo_stat = os.stat_result((stat_module.S_IFREG | 0o644, 0, 0, 1, 0, 0, int(str(row["size"])), 0, 0, 0))
    candidate = build_file_candidate(path, pseudo_stat, categories, root=root, time_origin=TIME_ORIGIN_LISTING)
    if candidate is None:
        return None
    candidate.source_file_mtime = candidate.source_file_atime = candidate.source_file_ctime = None
    apply_fat_entry(candidate, row)
    candidate.modified_epoch = max(0.0, iso_to_epoch(candidate.fs_modified_at))
    return candidate


def load_listing_time_index(root: Path) -> dict[int, dict[str, object]]:
    """inode -> listing times/deleted from the E01 stage ``fls-rpl.txt`` (if any)."""
    stage = extraction_stage_for_root(root)
    if stage is None:
        return {}
    listing_path = stage / FLS_LISTING_NAME
    if not listing_path.is_file():
        return {}
    index: dict[int, dict[str, object]] = {}
    try:
        for entry in iter_fls_listing(listing_path):
            if not entry.is_regular or entry.is_ads:
                continue
            existing = index.get(entry.inode)
            if existing is not None and existing.get("deleted") is False:
                continue  # an allocated name wins over a deleted one for the same inode
            index[entry.inode] = {**entry.timestamps(), "deleted": bool(entry.deleted)}
        for inode, times in stored_listing_times(stage).items():
            index.setdefault(inode, {}).update(times)
    except OSError:
        return {}
    return index

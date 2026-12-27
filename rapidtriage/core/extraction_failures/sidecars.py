"""Readers of the sidecar files written next to an extraction root."""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from .incomplete_copies import is_incomplete_copy
from .stage_files import (
    ADS_MAP_NAME,
    ADS_SOURCE_ID,
    CONTENT_STATUSES,
    E01_EXTRACT_DIR_NAME,
    E01_LEGACY_EXTRACT_DIR_NAMES,
    E01_STAGE_STATUS_NAME,
    EXTRACTION_FAILURES_NAME,
    EXTRACTION_INODE_MAP_NAME,
    FLS_LISTING_NAME,
    GAP_RECOVERY_SUMMARY_NAME,
    LONG_PATH_MAP_NAME,
    LONG_PATH_SOURCE_ID,
    SIZE_MISMATCH_STATUS,
    ZERO_BYTE_LISTING_NAME,
    ZERO_BYTE_SOURCE_ID,
    _load_json,
    extended_length_path,
    normalize_relative_key,
)
from .stored_times import stored_listing_times

# --------------------------------------------------------------------------
# Sidecar readers (files index / artifact providers)
# --------------------------------------------------------------------------


def extraction_stage_for_root(root: Path) -> Path | None:
    """Return the image stage dir when ``root`` is its extraction root."""
    parent = root.parent
    if root.name not in (E01_EXTRACT_DIR_NAME, *E01_LEGACY_EXTRACT_DIR_NAMES):
        return None
    if not any((parent / name).is_file() for name in (E01_STAGE_STATUS_NAME, GAP_RECOVERY_SUMMARY_NAME, ADS_MAP_NAME)):
        return None
    return parent


def is_extracted_copy(path: Path) -> bool:
    """Whether ``path`` was written by our image extraction, so times it did not restore are those of the copy."""
    return any(extraction_stage_for_root(parent) is not None for parent in path.parents)


def has_unrestored_times(path: Path) -> bool:
    """Whether ``path`` was written by Sleuth Kit, which leaves every file the time of the extraction."""
    stages = (extraction_stage_for_root(parent) for parent in path.parents)
    return any(stage is not None and (stage / FLS_LISTING_NAME).is_file() for stage in stages)


def iso_to_epoch(value: object) -> float:
    if not value:
        return 0.0
    try:
        parsed = dt.datetime.fromisoformat(str(value))
    except ValueError:
        return 0.0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    try:
        return parsed.timestamp()
    except (OverflowError, OSError, ValueError):
        return 0.0


@dataclass(frozen=True, slots=True)
class SidecarFile:
    relative_path: str
    size: int
    modified_at: str | None
    source_id: str
    inode: int | None
    content_path: str | None
    sha256: str | None
    timestamps: Mapping[str, object]
    name_lossy: bool
    stream_name: str | None = None
    listing_size: int | None = None
    size_matches: bool = True


def _stored_sidecar_times(stage: Path, *payloads: Mapping[str, object] | None) -> dict[int | None, Mapping[str, object]]:
    """Times of FAT, exFAT and ISO 9660 rows; the sidecar files of earlier versions call their wall clock UTC."""
    rows = [row for payload in payloads if payload for row in payload.get("files") or () if isinstance(row, Mapping)]  # type: ignore[attr-defined]
    inodes = {inode for row in rows if (inode := _optional_int(row.get("inode"))) is not None}
    return {**stored_listing_times(stage, inodes)} if inodes else {}


def iter_extraction_sidecar_files(root: Path) -> Iterator[SidecarFile]:
    """Yield long-path, zero-byte, and ADS rows recorded next to ``root``."""
    stage = extraction_stage_for_root(root)
    if stage is None:
        return
    long_map = _load_json(stage / LONG_PATH_MAP_NAME)
    zero = _load_json(stage / ZERO_BYTE_LISTING_NAME)
    stored = _stored_sidecar_times(stage, long_map, zero)
    if long_map:
        for row in long_map.get("files") or ():
            if not isinstance(row, Mapping) or row.get("status") not in CONTENT_STATUSES:
                continue
            listed = row.get("timestamps") if isinstance(row.get("timestamps"), Mapping) else {}
            times = stored.get(_optional_int(row.get("inode")), listed)
            yield SidecarFile(
                relative_path=str(row.get("original_relative_path") or ""),
                size=int(row.get("size") or 0),
                modified_at=times.get("mtime") if isinstance(times.get("mtime"), str) else None,
                source_id=LONG_PATH_SOURCE_ID,
                inode=_optional_int(row.get("inode")),
                content_path=str(row.get("recovered_path") or "") or None,
                sha256=str(row.get("sha256") or "") or None,
                timestamps=dict(times),
                name_lossy=bool(row.get("name_lossy")),
                listing_size=_optional_int(row.get("listing_size")),
                size_matches=row.get("status") != SIZE_MISMATCH_STATUS,
            )
    if zero:
        for row in zero.get("files") or ():
            if not isinstance(row, Mapping):
                continue
            listed = row.get("timestamps") if isinstance(row.get("timestamps"), Mapping) else {}
            times = stored.get(_optional_int(row.get("inode")), listed)
            yield SidecarFile(
                relative_path=str(row.get("relative_path") or ""),
                size=0,
                modified_at=times.get("mtime") if isinstance(times.get("mtime"), str) else None,
                source_id=ZERO_BYTE_SOURCE_ID,
                inode=_optional_int(row.get("inode")),
                content_path=None,
                sha256=None,
                timestamps=dict(times),
                name_lossy=bool(row.get("name_lossy")),
            )
    ads = _load_json(stage / ADS_MAP_NAME)
    if ads:
        for row in ads.get("streams") or ():
            if not isinstance(row, Mapping) or row.get("status") not in CONTENT_STATUSES:
                continue
            times = row.get("timestamps") if isinstance(row.get("timestamps"), Mapping) else {}
            stream = str(row.get("stream_name") or "")
            yield SidecarFile(
                relative_path=f"{row.get('host_relative_path') or ''}:{stream}",
                size=int(row.get("size") or 0),
                modified_at=times.get("mtime") if isinstance(times.get("mtime"), str) else None,
                source_id=str(ads.get("source_id") or ADS_SOURCE_ID),
                inode=_optional_int(row.get("inode")),
                content_path=str(row.get("recovered_path") or "") or None,
                sha256=str(row.get("sha256") or "") or None,
                timestamps=dict(times),
                name_lossy=bool(row.get("name_lossy")),
                stream_name=stream,
                listing_size=_optional_int(row.get("listing_size")),
                size_matches=row.get("status") != SIZE_MISMATCH_STATUS,
            )


def load_extraction_inode_index(root: Path) -> dict[str, int]:
    """Map casefolded relative path -> inode from the run's inode map, if any."""
    stage = extraction_stage_for_root(root)
    if stage is None:
        return {}
    path = stage / EXTRACTION_INODE_MAP_NAME
    index: dict[str, int] = {}
    try:
        with open(extended_length_path(path), encoding="utf-8") as handle:
            for line in handle:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                inode = row.get("inode")
                if isinstance(inode, int):
                    index[normalize_relative_key(str(row.get("relative_path") or ""))] = inode
    except OSError:
        return {}
    return index


def load_incomplete_copy_index(root: Path) -> dict[str, Mapping[str, object]]:
    """Normalized relative path -> failure row of each copy the extraction could not write in full."""
    stage = extraction_stage_for_root(root)
    payload = _load_json(stage / EXTRACTION_FAILURES_NAME) if stage is not None else None
    rows = [row for row in (payload or {}).get("failures") or () if isinstance(row, Mapping)]  # type: ignore[attr-defined]
    return {
        normalize_relative_key(str(row["relative_path"])): row
        for row in rows
        if is_incomplete_copy(row) and row.get("relative_path")
    }


def iter_recovered_ads_rows(root: Path) -> Iterator[Mapping[str, object]]:
    stage = extraction_stage_for_root(root)
    if stage is None:
        return
    ads = _load_json(stage / ADS_MAP_NAME)
    if not ads:
        return
    for row in ads.get("streams") or ():
        if isinstance(row, Mapping) and row.get("status") in CONTENT_STATUSES and row.get("recovered_path"):
            yield {"source_id": ads.get("source_id") or ADS_SOURCE_ID, **row}


def _optional_int(value: object) -> int | None:
    try:
        return int(value) if value is not None and value != "" else None
    except (TypeError, ValueError):
        return None

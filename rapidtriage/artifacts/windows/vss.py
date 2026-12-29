"""Volume Shadow Snapshot (VSS) discovery rows of the ``windows-filesystem`` kind.

An NTFS volume keeps its persistent shadow copies in ``\\System Volume Information``;
the catalog metadata file lists every shadow copy and **when it was taken**. Finding
them is what tells the analyst that an image carries past points in time (deleted
files, older registry hives and browser databases) before any of it is extracted.

Two row types:

* ``vss-store-catalog`` -- one row per VSS metadata folder: what was found, how the
  catalog parsed, how many shadow copies it lists, and the VSS volume header when the
  volume's ``$Boot`` is part of the evidence. Written even when the catalog is broken
  or lists nothing, so "no shadow copies" is a stated result and not a blank screen.
  A volume whose ``System Volume Information`` was not extracted gets this row from its
  ``$Boot`` alone (an image extraction's, or the ``ntfs-meta`` analysis's): the VSS
  volume header at offset 0x1E00 says whether VSS is on and where the catalog sits in
  the volume, which is the E01 case where nothing else here can be read.
* ``vss-shadow-copy`` -- one row per catalog entry: creation time, store identifier,
  volume size and the store metadata file that holds its data. Never written without
  a catalog entry behind it.

The diff area (store block list) is not decoded: every shadow copy row carries
``block_remap_status`` and says the previous file contents are not reconstructed
here. ``core.vss_store`` holds the format decoding and the references to it.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path

from ...core.files import iter_evidence_paths
from ...core.models import ArtifactRecord
from ...core.vss_store import (
    BLOCK_REMAP_NOTE,
    BLOCK_REMAP_STATUS,
    CONTENT_ZERO_STATUS,
    MAX_CATALOG_BYTES,
    MAX_VSS_DIRECTORIES,
    SYSTEM_VOLUME_INFORMATION,
    VOLUME_HEADER_OFFSET,
    CatalogEntry,
    CatalogResult,
    VssDirectory,
    VssVolumeCopy,
    classify_vss_file,
    group_vss_directories,
    load_vss_volume_copy,
    read_catalog,
    read_store_information,
    read_vss_volume_header,
)
from .system_extras import analysis_ntfs_folders, make_record, sha256_of

PARSER = "windows-vss"
PARSER_VERSION = "vss-discovery-v2"
CATALOG_TYPE = "vss-store-catalog"
SHADOW_COPY_TYPE = "vss-shadow-copy"
SOURCE_FORMAT = "vss-metadata"
CATALOG_LABEL = "볼륨 쉐도 카탈로그"
SHADOW_COPY_LABEL = "볼륨 쉐도 복사본"
CATALOG_NOTE = (
    "Windows는 볼륨의 \\System Volume Information 안에 쉐도 복사본을 보관합니다. "
    "이 행은 그 카탈로그 메타데이터 파일({3808876b-c176-4e48-b7ae-04046e6cc752})을 읽은 결과이며, "
    "쉐도 복사본이 있으면 이미지 안에 과거 시점의 파일·레지스트리·브라우저 DB가 함께 들어 있다는 뜻입니다."
)
SHADOW_COPY_NOTE = (
    "쉐도 복사본 생성 시각은 그 시점의 볼륨 상태가 보존되기 시작한 때입니다. "
    "생성 시각 이후에 삭제·변경된 파일의 이전 내용이 이 스토어 안에 남아 있을 수 있습니다."
)
HEADER_ONLY_NOTE = (
    "이 볼륨의 $Boot 오프셋 0x1E00에 VSS 볼륨 헤더가 있어 VSS가 켜져 있는 것은 확인했지만, "
    "\\System Volume Information의 카탈로그 파일이 증거에 없어 쉐도 복사본 목록은 읽지 못했습니다. "
    "카탈로그는 이 행의 카탈로그 볼륨 오프셋 위치에 있습니다(오프셋 0이면 저장된 쉐도 복사본이 없다는 뜻입니다)."
)
CONTENT_ZERO_NOTE = (
    "파일 내용이 모두 0입니다. Windows는 VSS 카탈로그와 스토어를 파일 시스템을 거치지 않고 볼륨에 직접 쓰므로"
    "(NTFS 초기화 크기 0) 폴더로 복사하거나 추출한 사본에는 내용이 남지 않습니다. "
    "쉐도 복사본이 없다는 뜻이 아니며, 원본 디스크 이미지를 새 출력 폴더로 분석하면 읽을 수 있습니다."
)
CONTENT_FROM_FILE = "file"
CONTENT_FROM_VOLUME = "volume-clusters"
# Why a shadow copy's contents are not readable from this row.
READ_STATUS_DISCOVERY_ONLY = "discovery-only"


def _base_details(path: Path, *, hashes: bool) -> dict[str, object]:
    """Row contract fields of a VSS metadata source (cf. ``system_extras.base_details``)."""
    return {
        "parser": PARSER,
        "parser_version": PARSER_VERSION,
        "coverage_status": "mapped",
        "reportability": "triage",
        "recovery_method": "parsed",
        "source_path": str(path.resolve()),
        "source_format": SOURCE_FORMAT,
        "source_hashes": sha256_of(path) if hashes and path.is_file() else {},
    }


def collect_vss_shadow_copies(root: Path, provider: str, notes: list[str] | None = None) -> Iterable[ArtifactRecord]:
    """``vss-store-catalog`` + ``vss-shadow-copy`` rows of every VSS metadata folder in ``root``.

    A volume whose ``System Volume Information`` was not part of the extraction still answers the
    first question -- *is VSS on, and is there a catalog?* -- through the VSS volume header at
    offset 0x1E00 of its ``$Boot``, which an image extraction or the ``ntfs-meta`` analysis keeps.
    Those volumes get a catalog row stating the catalog's volume offset and that it was not read.

    The catalog and store files of an image extraction are read from the blocks it took from the volume,
    because their file view holds zeros. ``notes`` receives why a volume's shadow copies could not be listed.
    """
    notes = notes if notes is not None else []
    metadata: list[Path] = []
    boot_files: list[Path] = []
    for path in iter_evidence_paths(root, "*"):
        if _is_vss_metadata_file(path):
            metadata.append(path)
        elif _is_boot_file(path):
            boot_files.append(path)
    if root.is_dir():
        boot_files.extend(
            members["$boot"] for _folder, members in analysis_ntfs_folders(root) if "$boot" in members
        )
    groups, groups_truncated = group_vss_directories(metadata, limit=MAX_VSS_DIRECTORIES)
    volume_copy = load_vss_volume_copy(root)
    if volume_copy is not None and volume_copy.catalog_path and not any(g.volume_root == root for g in groups):
        folder = root / SYSTEM_VOLUME_INFORMATION
        boot = next((path for path in boot_files if path.parent == root), None)
        groups.append(VssDirectory(directory=folder, catalog_path=None, store_paths={}, boot_path=boot))
    seen: set[str] = set()
    for group in groups:
        volume_header = read_vss_volume_header(group.boot_path)
        if group.boot_path is not None:
            seen.add(str(group.boot_path.resolve()))
        seen.update(key for key in (_volume_key(volume_header),) if key)
        kept = volume_copy if group.volume_root == root else None
        yield from _rows_for_directory(group, provider, groups_truncated, volume_header, kept, notes)
    for record in _header_only_rows(boot_files, seen, provider):
        if record.details["catalog_parse_status"] != "vss-enabled-no-catalog":
            notes.append(f"볼륨 쉐도 복사본(VSS): {record.path}: {record.details['evidence_note']}")
        yield record


def _is_vss_metadata_file(path: Path) -> bool:
    name = path.name
    # Cheap reject first: the VSS GUID is in every metadata file name.
    if "3808876b-c176-4e48-b7ae-04046e6cc752" not in name.lower():
        return False
    return bool(classify_vss_file(path)[0]) and path.is_file() and not path.is_symlink()


def _is_boot_file(path: Path) -> bool:
    return path.name.lower() == "$boot" and path.is_file() and not path.is_symlink()


def _volume_key(header: dict[str, object]) -> str:
    """Identity of the volume a VSS volume header describes (empty when it was not decoded)."""
    identifier = str(header.get("vss_volume_identifier") or "")
    return f"volume:{identifier}:{header.get('vss_catalog_offset')}" if identifier else ""


def _header_only_rows(boot_files: list[Path], seen: set[str], provider: str) -> Iterable[ArtifactRecord]:
    """One row per ``$Boot`` whose volume shows VSS but whose VSS metadata files are not here."""
    for boot_path in sorted(boot_files, key=lambda item: str(item).lower()):
        resolved = str(boot_path.resolve())
        if resolved in seen:
            continue
        seen.add(resolved)
        header = read_vss_volume_header(boot_path)
        if header.get("vss_volume_header_status") != "parsed":
            continue  # no VSS volume header: the volume says nothing about shadow copies
        key = _volume_key(header)
        if key and key in seen:
            continue  # the same volume already has a row (another copy of its $Boot)
        seen.add(key)
        yield _header_only_row(boot_path, header, provider)


def _header_only_row(boot_path: Path, header: dict[str, object], provider: str) -> ArtifactRecord:
    catalog_offset = int(header.get("vss_catalog_offset") or 0)
    # Format documentation, section "Catalog": a volume with VSS enabled but no stored snapshot
    # has no catalog, so offset 0 is "VSS on, nothing captured" -- not a read failure.
    status = "vss-enabled-no-catalog" if catalog_offset == 0 else "catalog-not-read-from-image"
    details = _base_details(boot_path, hashes=False)
    details.update(
        {
            "catalog_parse_status": status,
            "catalog_block_count": 0,
            "shadow_copy_count": None if catalog_offset else 0,
            "unused_catalog_entry_count": 0,
            "scan_truncated": False,
            "scan_truncated_reason": "",
            "volume_root_path": str(boot_path.parent.resolve()),
            "vss_directory": "",
            "catalog_path": "",
            "catalog_size_bytes": 0,
            "catalog_bytes_read": 0,
            "store_file_count": 0,
            "orphan_store_file_count": 0,
            "orphan_store_identifiers": [],
            "missing_store_file_count": 0,
            "missing_store_identifiers": [],
            "in_system_volume_information": False,
            "block_remap_status": BLOCK_REMAP_STATUS,
            **header,
            "source_offset": VOLUME_HEADER_OFFSET,
            "label": CATALOG_LABEL,
            "evidence_note": HEADER_ONLY_NOTE,
            "raw_preview": (
                f"VSS 사용 중 · 카탈로그 볼륨 오프셋 {catalog_offset} · 카탈로그 파일 미수집"
                if catalog_offset
                else "VSS 사용 중 · 저장된 쉐도 복사본 없음(카탈로그 없음)"
            ),
        }
    )
    if catalog_offset:
        details["risk_flags"] = ["vss-catalog-not-collected"]
    return make_record(provider, CATALOG_TYPE, boot_path, details)


def _rows_for_directory(
    group: VssDirectory,
    provider: str,
    groups_truncated: bool,
    volume_header: dict[str, object],
    volume_copy: VssVolumeCopy | None,
    notes: list[str],
) -> Iterable[ArtifactRecord]:
    content_path = volume_copy.catalog_path if volume_copy and volume_copy.catalog_path else group.catalog_path
    if content_path is None:
        row = _catalog_row(group, provider, None, 0, 0, volume_header, groups_truncated)
        notes.append(f"볼륨 쉐도 복사본(VSS): {group.directory}: 카탈로그 파일이 증거에 없어 쉐도 복사본 목록을 읽지 못했습니다.")
        yield row
        return
    result, read_bytes, file_size = read_catalog(content_path, max_bytes=MAX_CATALOG_BYTES)
    from_volume = content_path != group.catalog_path
    content: dict[str, object] = {"catalog_content_source": CONTENT_FROM_VOLUME if from_volume else CONTENT_FROM_FILE}
    if from_volume:
        assert volume_copy is not None
        content |= {
            "source_path": str(content_path.resolve()),
            "catalog_volume_offset": volume_copy.catalog_volume_offset,
            "catalog_location_method": volume_copy.method,
        }
    row = _catalog_row(group, provider, result, read_bytes, file_size, volume_header, groups_truncated, content_path)
    reason = _unread_reason(result, volume_copy)
    if reason:
        notes.append(f"볼륨 쉐도 복사본(VSS) 카탈로그 {row.path}: {reason}")
    yield replace(row, details={**row.details, **content, "catalog_unread_reason": reason})
    for index, entry in enumerate(result.shadow_copies, start=1):
        store_content = volume_copy.store_paths.get(entry.store_identifier) if volume_copy else None
        copy_row = _shadow_copy_row(group, provider, entry, index, len(result.shadow_copies), content_path, store_content)
        if copy_row.details["store_information_status"] == "truncated-store-information":
            notes.append(f"볼륨 쉐도 복사본(VSS) 스토어 {entry.store_identifier}: 선언된 정보 길이와 블록 범위에서 모든 필드를 읽지 못했습니다.")
        if copy_row.details["store_information_status"] == CONTENT_ZERO_STATUS:
            notes.append(f"볼륨 쉐도 복사본(VSS) 스토어 {entry.store_identifier}: {CONTENT_ZERO_NOTE}")
        yield replace(copy_row, details={**copy_row.details, **content})


def _unread_reason(result: CatalogResult, volume_copy: VssVolumeCopy | None) -> str:
    """Why the shadow copy list is missing or cut; empty when the whole catalog was read."""
    if result.status == "parsed":
        return ""
    parts = [volume_copy.reason] if volume_copy and volume_copy.reason else []
    if result.status == CONTENT_ZERO_STATUS:
        parts.append(CONTENT_ZERO_NOTE)
    else:
        parts.append(f"카탈로그를 끝까지 해석하지 못했습니다(상태 {result.status}). 쉐도 복사본이 더 있을 수 있습니다.")
    return " ".join(part if part.endswith(".") else f"{part}." for part in parts)


def _catalog_row(
    group: VssDirectory,
    provider: str,
    result: CatalogResult | None,
    catalog_read_bytes: int,
    catalog_size: int,
    volume_header: dict[str, object],
    groups_truncated: bool,
    content_path: Path | None = None,
) -> ArtifactRecord:
    stores = next(iter(sorted(group.store_paths.values(), key=str)), None)
    primary = group.catalog_path or content_path or stores or group.directory
    details = _base_details(content_path or primary, hashes=True)
    store_identifiers = sorted(group.store_paths)
    if result is None:
        summary: dict[str, object] = {
            "catalog_parse_status": "catalog-file-not-found",
            "catalog_block_count": 0,
            "shadow_copy_count": None,
            "unused_catalog_entry_count": 0,
            "scan_truncated": False,
            "scan_truncated_reason": "",
        }
        listed: list[str] = []
    else:
        summary = result.summary()
        if result.status in {"empty-file", "not-a-vss-catalog", CONTENT_ZERO_STATUS}:
            # WHY: format: NTFS keeps the catalog file with initialized size 0, so a copy made file by file holds only
            # zeros; the number of shadow copies is then unknown, not 0.
            summary["shadow_copy_count"] = None
        listed = [entry.store_identifier for entry in result.shadow_copies]
    orphans = [identifier for identifier in store_identifiers if identifier not in set(listed)]
    missing = [identifier for identifier in listed if identifier not in group.store_paths]
    if groups_truncated:
        summary["scan_truncated"] = True
        summary["scan_truncated_reason"] = (
            f"{summary.get('scan_truncated_reason') or ''} vss-directory-limit-{MAX_VSS_DIRECTORIES}"
        ).strip()
    details.update(
        {
            **summary,
            "vss_directory": str(group.directory.resolve()),
            "volume_root_path": str(group.volume_root.resolve()),
            "in_system_volume_information": group.in_system_volume_information,
            "catalog_path": str(group.catalog_path.resolve()) if group.catalog_path else "",
            "catalog_size_bytes": catalog_size,
            "catalog_bytes_read": catalog_read_bytes,
            "store_file_count": len(group.store_paths),
            "orphan_store_file_count": len(orphans),
            "orphan_store_identifiers": orphans,
            "missing_store_file_count": len(missing),
            "missing_store_identifiers": missing,
            "block_remap_status": BLOCK_REMAP_STATUS,
            **volume_header,
            "source_offset": 0,
            "label": CATALOG_LABEL,
            "evidence_note": CATALOG_NOTE,
            "raw_preview": _catalog_preview(summary, len(group.store_paths)),
        }
    )
    if summary.get("shadow_copy_count"):
        details["risk_flags"] = ["vss-shadow-copies-present"]
    return make_record(provider, CATALOG_TYPE, primary, details)


def _catalog_preview(summary: dict[str, object], store_files: int) -> str:
    count = summary.get("shadow_copy_count")
    return (
        f"쉐도 복사본 {'수 확인 불가' if count is None else f'{count}개'} · 스토어 파일 {store_files}개 · "
        f"카탈로그 {summary.get('catalog_parse_status') or '-'}"
    )


def _shadow_copy_row(
    group: VssDirectory,
    provider: str,
    entry: CatalogEntry,
    index: int,
    total: int,
    catalog_content: Path,
    store_content: Path | None,
) -> ArtifactRecord:
    store_path = group.store_paths.get(entry.store_identifier)
    primary = group.catalog_path or catalog_content
    details = _base_details(primary, hashes=False)
    payload = entry.payload()
    store_fields: dict[str, object] = {
        "store_file_path": str(store_path.resolve()) if store_path else "",
        "store_file_size_bytes": _file_size(store_path),
        "store_file_present": store_path is not None,
    }
    if store_content is not None:
        store_fields |= {**read_store_information(store_content), "store_content_path": str(store_content.resolve())}
        # WHY: the kept block states no position inside the store file, only the catalog entry's volume offset.
        store_fields.pop("store_header_block_index", None)
        store_fields.pop("store_header_file_offset", None)
    elif store_path is None:
        store_fields["store_information_status"] = "store-file-not-found"
    else:
        store_fields.update(read_store_information(store_path))
    created = str(payload.get("shadow_copy_created_at") or "")
    details.update(
        {
            **payload,
            **store_fields,
            "shadow_copy_index": index,
            "shadow_copy_total": total,
            "catalog_path": str(group.catalog_path.resolve()) if group.catalog_path else "",
            "vss_directory": str(group.directory.resolve()),
            "volume_root_path": str(group.volume_root.resolve()),
            "shadow_copy_contents_status": READ_STATUS_DISCOVERY_ONLY,
            "block_remap_status": BLOCK_REMAP_STATUS,
            "block_remap_note": BLOCK_REMAP_NOTE,
            "timestamp": created,
            "timestamp_kind": "created" if created else "",
            "timestamp_timezone": "UTC",
            "source_offset": entry.catalog_entry_offset,
            "label": SHADOW_COPY_LABEL,
            "evidence_note": SHADOW_COPY_NOTE,
            "risk_flags": ["vss-shadow-copy-available"]
            if created
            else ["vss-shadow-copy-available", "vss-creation-time-undecoded"],
            "raw_preview": _shadow_copy_preview(entry, payload, created),
        }
    )
    return make_record(provider, SHADOW_COPY_TYPE, primary, details)


def _shadow_copy_preview(entry: CatalogEntry, payload: dict[str, object], created: str) -> str:
    when = created or f"생성 시각 없음({payload.get('creation_time_status') or '-'})"
    return f"{when} · 스토어 {entry.store_identifier} · 볼륨 {entry.volume_size_bytes}바이트"


def _file_size(path: Path | None) -> int:
    if path is None:
        return 0
    try:
        return path.stat().st_size
    except OSError:
        return 0


__all__ = ["CATALOG_TYPE", "SHADOW_COPY_TYPE", "collect_vss_shadow_copies"]

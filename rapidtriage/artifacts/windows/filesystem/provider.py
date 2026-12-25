"""The windows-filesystem provider and its native $MFT and $UsnJrnl scan."""

from __future__ import annotations

import contextlib
import re
from collections.abc import Collection, Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.ntfs_native import PYTHON_ONLY_FIELDS, resolve_ntfs_engine
from ....core.ntfs_volume import volume_folder
from ....core.provider_progress import report_provider_progress
from ..._coverage import isolated_files, isolated_rows
from ..._walk import sorted_evidence_files
from ..system_extras import collect_ntfs_volume_information
from ..vss import collect_vss_shadow_copies
from .ads import collect_ads_stream_artifacts, collect_recovered_ads_artifacts
from .constants import NATIVE_SCAN_LIMIT, PROVIDER_NAME
from .imports import SUPPORTED_SUFFIXES, _collect_import_records, artifact_family
from .indx import collect_ntfs_indx_artifacts
from .logfile import collect_ntfs_logfile_artifacts
from .mft_paths import build_mft_bounded_path_cache
from .mft_records import parse_mft_record_headers
from .mft_rows import build_mft_inventory_record, build_native_mft_record
from .mft_timestamps import mft_file_key, set_back_mft_records
from .recycle_bin import collect_recycle_bin_artifacts
from .recycler_info2 import collect_recycler_index_artifacts
from .signature_mismatch import collect_signature_mismatch_artifacts
from .source_files import HashedPrefix, read_hashed_prefix
from .usn_changes import FILE_EVENT_LIMIT, RENAME_LIMIT, find_later_changes
from .usn_records import scan_usn_journal
from .usn_rows import build_native_usn_record, build_usn_journal_inventory_record


class WindowsFilesystemProvider:
    name = PROVIDER_NAME
    collector_kind = "windows-filesystem"
    description = "Windows MFT, USN Journal and $I30 index imports plus bounded native NTFS inventory"
    target_platform = "windows"

    def __init__(self) -> None:
        self.collection_notes: list[str] = []

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = []
        # Each phase walks the whole evidence tree; on a full volume most of them yield few or
        # no rows for minutes, so the phase is reported (run progress message) as it starts.
        # WHY: evidence completeness: One that fails is one row: the collectors isolate their files, and this keeps the later phases.
        table_read = journal_read = False
        for message, subject, collect in (
            ("$MFT·$UsnJrnl 원본 검사 중", "$MFT·$UsnJrnl을", lambda root: collect_native_ntfs_artifacts(root, self.collection_notes)),
            ("$LogFile 검사 중", "$LogFile을", collect_ntfs_logfile_artifacts),
            ("디렉터리 인덱스($I30) 검사 중", "디렉터리 인덱스($I30)를", collect_ntfs_indx_artifacts),
            ("휴지통 검사 중", "휴지통을", lambda root: collect_recycle_bin_artifacts(root, self.collection_notes)),
            ("휴지통 검사 중", "휴지통을", collect_recycler_index_artifacts),
            ("대체 데이터 스트림(ADS) 검사 중", "대체 데이터 스트림(ADS)을", collect_ads_stream_artifacts),
            ("대체 데이터 스트림(ADS) 검사 중", "대체 데이터 스트림(ADS)을", collect_recovered_ads_artifacts),
            ("파일 서명 검사 준비 중 · 파일 목록 정리", "파일 서명을", collect_signature_mismatch_artifacts),
            # R5 L2: $Boot VBR + $MFT record 3 ($Volume) -> ntfs-volume-information.
            ("NTFS 볼륨 정보 확인 중", "NTFS 볼륨 정보를", lambda root: collect_ntfs_volume_information(root, self.name)),
            # \System Volume Information VSS catalog -> vss-store-catalog / vss-shadow-copy.
            ("볼륨 쉐도 복사본(VSS) 카탈로그 확인 중", "볼륨 쉐도 복사본(VSS) 카탈로그를", lambda root: collect_vss_shadow_copies(root, self.name, self.collection_notes)),
            ("MFT·USN 내보내기 파일(CSV/JSON) 검사 중", "MFT·USN 내보내기 파일을", collect_import_artifacts),
        ):
            report_provider_progress(message)
            for record in isolated_rows(self.name, root, lambda collect=collect: collect(root), subject_ko=subject):
                table_read = table_read or record.artifact_type == "mft-file"
                journal_read = journal_read or record.artifact_type == "usn-record"
                yield record
        if table_read and not journal_read:
            self.collection_notes.append(JOURNAL_ABSENT_NOTE)


def collect_import_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    yield from isolated_files(
        PROVIDER_NAME,
        (path for path in sorted_evidence_files(root) if path.suffix.lower() in SUPPORTED_SUFFIXES and artifact_family(path)),
        lambda path: _collect_import_records(path, artifact_family(path), root),
    )


# WHY: the journal is the $J stream of an evidence file without other data: a copy made by a tool other than our image extraction lacks it.
JOURNAL_ABSENT_NOTE = (
    "$MFT는 있지만 변경 저널($UsnJrnl:$J)에서 읽은 기록이 없습니다(증거 폴더에 없거나, 비었거나, 읽지 못함). "
    "파일 이름 바꾸기·생성·삭제 이력이 결과에 없습니다. "
    "디스크 이미지라면 콘솔의 'NTFS 메타 분석'으로 저널 전체를 읽으세요."
)


# WHY: evidence tools that export the $J stream write its name into a file name: "$UsnJrnl_$J", "$UsnJrnl%3A$J", "$UsnJrnl.$J.bin".
JOURNAL_NAME = re.compile(r"\$j|\$?usnjrnl(?:(?:%3a|[^0-9a-z])*j)?(?:\.bin)?")


def collect_native_ntfs_artifacts(root: Path, notes: list[str] | None = None) -> Iterable[ArtifactRecord]:
    seen: set[Path] = set()
    # The review profiles and record samples read every Python-only field (hashes,
    # attribute-list resolution, the USN cursor window), so this collector always
    # parses with Python; a RAPIDTRIAGE_NTFS_ENGINE=rust request is recorded with why.
    engine = resolve_ntfs_engine(reads_python_only=PYTHON_ONLY_FIELDS)
    candidate_paths = sorted_evidence_files(root)
    sources: dict[Path, HashedPrefix] = {}
    mft_records_by_path: dict[Path, list[dict[str, object]]] = {}
    mft_paths_by_volume: dict[Path, Path] = {}
    mft_path_caches_by_volume: dict[Path, dict[int, dict[str, object]]] = {}
    for path in candidate_paths:
        if is_native_mft_path(path):
            resolved = path.resolve()
            try:
                sources[resolved] = read_hashed_prefix(path, NATIVE_SCAN_LIMIT)
                mft_records = parse_mft_record_headers(sources[resolved].data)
            except OSError:
                # WHY: evidence completeness: reading its rows below fails the same way and reports it.
                continue
            mft_records_by_path[resolved] = mft_records
            mft_paths_by_volume[resolved.parent] = resolved
            mft_path_caches_by_volume[resolved.parent] = build_mft_bounded_path_cache(mft_records)
    usn_scans = scan_journals_of_volumes(candidate_paths, mft_path_caches_by_volume, sources)
    usn_records_by_volume: dict[Path, list[dict[str, object]]] = {}
    for path, scan in usn_scans.items():
        usn_records_by_volume.setdefault(volume_folder(path), []).extend(scan["records"])

    def file_rows(path: Path) -> Iterable[ArtifactRecord]:
        if not path.is_file():
            return
        resolved = path.resolve()
        if resolved in seen:
            return
        source = sources.pop(resolved, None) or read_hashed_prefix(path, NATIVE_SCAN_LIMIT)
        if is_native_mft_path(path):
            inventory = build_mft_inventory_record(path, source=source)
            inventory.details.update(engine.provenance("mft"))
            yield inventory
            mft_records = mft_records_by_path.get(resolved) or parse_mft_record_headers(source.data)
            bounded_path_cache = mft_path_caches_by_volume.get(resolved.parent) or build_mft_bounded_path_cache(mft_records)
            set_back = set_back_mft_records(mft_records, usn_records_by_volume.get(resolved.parent, ()))
            for index, record in enumerate(mft_records):
                yield build_native_mft_record(
                    path, record, index, bounded_path_cache,
                    source_hashes=source.hashes, resolved_source_path=str(resolved),
                    set_back=set_back.get(mft_file_key(record)), journal_read=resolved.parent in usn_records_by_volume,
                )
            seen.add(resolved)
            yield from source.refusals
        elif is_native_usn_path(path):
            # WHY: Record format: a file reference is a record number of its own volume, so only the $MFT of the same volume names it.
            bounded_path_cache = mft_path_caches_by_volume.get(volume_folder(resolved), {})
            scan = usn_scans.get(resolved) or scan_usn_journal(path, source.data)[1]
            later = find_later_changes(
                path, int(scan["last_scanned_offset"]), mft_paths_by_volume.get(volume_folder(resolved)), scan["records"]
            )
            inventory = build_usn_journal_inventory_record(
                path, bounded_path_cache, source=source,
                event_paths={record["record_offset"]: record["event_path"] for record in scan["records"] if "event_path" in record},
            )
            inventory.details.update(engine.provenance("usn"))
            inventory.details.update(
                later_rename_count=later.renames, later_listed_rename_count=min(later.renames_to_list, RENAME_LIMIT),
                later_create_count=later.created, later_delete_count=later.deleted, later_listed_event_count=min(later.events_to_list, FILE_EVENT_LIMIT),
            )
            yield inventory
            if notes is not None:
                notes.extend(later.notes())
            for index, record in enumerate([*scan["records"], *later.listed]):
                yield build_native_usn_record(
                    path, record, index, bounded_path_cache,
                    source_hashes=source.hashes, resolved_source_path=str(resolved),
                )
            seen.add(resolved)
            yield from source.refusals

    # WHY: evidence completeness: only the $MFT and $UsnJrnl sources give rows and the name decides that, so no other path costs a stat and a realpath.
    native_paths = (path for path in candidate_paths if is_native_mft_path(path) or is_native_usn_path(path))
    yield from isolated_files(PROVIDER_NAME, native_paths, file_rows)


def scan_journals_of_volumes(
    paths: Iterable[Path], volumes: Collection[Path], sources: dict[Path, HashedPrefix]
) -> dict[Path, dict[str, object]]:
    """Journal scans of the volumes whose $MFT is in the evidence too; what was read goes to ``sources``. Keys: resolved paths."""
    scans = {}
    for path in paths:
        if is_native_usn_path(path) and path.is_file() and volume_folder(path.resolve()) in volumes:
            # WHY: evidence completeness: reading the rows of a journal that cannot be opened fails the same way and reports it.
            with contextlib.suppress(OSError):
                resolved = path.resolve()
                sources[resolved] = read_hashed_prefix(path, NATIVE_SCAN_LIMIT)
                scans[resolved] = scan_usn_journal(path, sources[resolved].data)[1]
    return scans


def is_native_mft_path(path: Path) -> bool:
    return path.name.lower() == "$mft"


def is_native_usn_path(path: Path) -> bool:
    name = path.name.lower()
    parent_blob = str(path.parent).lower()
    return JOURNAL_NAME.fullmatch(name) is not None or (name.endswith(".usn") and "usn" in parent_blob)

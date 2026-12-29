"""The windows-filesystem provider and its native $MFT and $UsnJrnl scan."""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.ntfs_native import PYTHON_ONLY_FIELDS, resolve_ntfs_engine
from ....core.ntfs_volume import volume_folder
from ....core.provider_progress import report_provider_progress
from ..._walk import sorted_evidence_files
from ..system_extras import collect_ntfs_volume_information
from ..vss import collect_vss_shadow_copies
from .ads import collect_ads_stream_artifacts, collect_recovered_ads_artifacts
from .constants import NATIVE_SCAN_LIMIT, PROVIDER_NAME
from .imports import SUPPORTED_SUFFIXES, _collect_import_records, artifact_family
from .indx import collect_ntfs_indx_artifacts
from .mft_paths import build_mft_bounded_path_cache
from .mft_records import parse_mft_record_headers
from .mft_rows import build_mft_inventory_record, build_native_mft_record
from .mft_timestamps import mft_file_key, set_back_mft_records
from .recycle_bin import collect_recycle_bin_artifacts
from .signature_mismatch import collect_signature_mismatch_artifacts
from .source_files import file_hashes, read_prefix
from .usn_records import scan_usn_journal
from .usn_renames import find_later_renames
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
        report_provider_progress("$MFT·$UsnJrnl 원본 검사 중")
        table_read = journal_read = False
        for record in collect_native_ntfs_artifacts(root, self.collection_notes):
            table_read = table_read or record.artifact_type == "mft-file"
            journal_read = journal_read or record.artifact_type == "usn-record"
            yield record
        report_provider_progress("디렉터리 인덱스($I30) 검사 중")
        yield from collect_ntfs_indx_artifacts(root)
        report_provider_progress("휴지통($Recycle.Bin) 검사 중")
        yield from collect_recycle_bin_artifacts(root, self.collection_notes)
        report_provider_progress("대체 데이터 스트림(ADS) 검사 중")
        yield from collect_ads_stream_artifacts(root)
        yield from collect_recovered_ads_artifacts(root)
        report_provider_progress("파일 서명 검사 준비 중 · 파일 목록 정리")
        yield from collect_signature_mismatch_artifacts(root)
        report_provider_progress("NTFS 볼륨 정보 확인 중")
        # R5 L2: $Boot VBR + $MFT record 3 ($Volume) -> ntfs-volume-information.
        yield from collect_ntfs_volume_information(root, self.name)
        report_provider_progress("볼륨 쉐도 복사본(VSS) 카탈로그 확인 중")
        # \System Volume Information VSS catalog -> vss-store-catalog / vss-shadow-copy.
        yield from collect_vss_shadow_copies(root, self.name, self.collection_notes)
        report_provider_progress("MFT·USN 내보내기 파일(CSV/JSON) 검사 중")
        by_folder: list[str] = []
        for path in sorted_evidence_files(root):
            if path.suffix.lower() not in SUPPORTED_SUFFIXES:
                continue
            family = artifact_family(path)
            if not family:
                continue
            taken_for_records = False
            for record in _collect_import_records(path, family, root):
                journal_read = journal_read or record.artifact_type == "usn-record"
                taken_for_records = taken_for_records or record.artifact_type in ("mft-record", "usn-record")
                yield record
            if taken_for_records and not artifact_family(Path(path.name)):
                by_folder.append(path.name)
        if by_folder:
            self.collection_notes.append(_read_by_folder_note(by_folder))
        if table_read and not journal_read:
            self.collection_notes.append(JOURNAL_ABSENT_NOTE)


def _read_by_folder_note(names: list[str]) -> str:
    # WHY: evidence: exports of these tools have no name or column in common, so none of the tables is left out; what they were taken for is said.
    more = f" 외 {len(names) - 3:,}개" if len(names) > 3 else ""
    return (
        f"표 {len(names):,}개를 폴더 이름에 mft나 usn이 있어 MFT·USN 기록으로 읽었습니다: {', '.join(names[:3])}{more}. "
        "관계없는 표라면 그 행은 파일 기록이 아닙니다. 사건 폴더나 출력 폴더의 이름에 mft나 usn이 있으면 다른 이름의 폴더에서 다시 처리하세요."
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
    mft_records_by_path: dict[Path, list[dict[str, object]]] = {}
    mft_path_caches_by_volume: dict[Path, dict[int, dict[str, object]]] = {}
    for path in candidate_paths:
        if is_native_mft_path(path):
            resolved = path.resolve()
            mft_records = parse_mft_record_headers(read_prefix(path, NATIVE_SCAN_LIMIT))
            mft_records_by_path[resolved] = mft_records
            mft_path_caches_by_volume[resolved.parent] = build_mft_bounded_path_cache(mft_records)
    usn_scans = scan_journals_of_volumes(candidate_paths, mft_path_caches_by_volume)
    usn_records_by_volume: dict[Path, list[dict[str, object]]] = {}
    for path, scan in usn_scans.items():
        usn_records_by_volume.setdefault(volume_folder(path), []).extend(scan["records"])
    for path in candidate_paths:
        # WHY: Only the $MFT/$UsnJrnl NTFS sources can yield rows here and the file name
        # decides that, so every other path is skipped before its stat and before the
        # one-realpath-per-component resolution below (previously one of each per file).
        if not (is_native_mft_path(path) or is_native_usn_path(path)):
            continue
        if not path.is_file():
            continue
        resolved = path.resolve()
        if resolved in seen:
            continue
        if is_native_mft_path(path):
            mft_source_hashes = file_hashes(path)
            inventory = build_mft_inventory_record(path, source_hashes=mft_source_hashes)
            inventory.details.update(engine.provenance("mft"))
            if not mft_source_hashes:
                inventory.details.update(parser_error=True, read_error="MFT content or hash unavailable",
                                         collection_status="unreadable-partial")
                if notes is not None:
                    notes.append(f"{path.name} 원본을 모두 읽지 못해 레코드 수를 확인할 수 없습니다.")
            yield inventory
            mft_records = mft_records_by_path.get(resolved) or parse_mft_record_headers(read_prefix(path, NATIVE_SCAN_LIMIT))
            bounded_path_cache = mft_path_caches_by_volume.get(resolved.parent) or build_mft_bounded_path_cache(mft_records)
            journal = usn_records_by_volume.get(resolved.parent, ())
            set_back = set_back_mft_records(mft_records, journal)
            for index, record in enumerate(mft_records):
                yield build_native_mft_record(
                    path, record, index, bounded_path_cache,
                    source_hashes=mft_source_hashes, resolved_source_path=str(resolved),
                    set_back=set_back.get(mft_file_key(record)), journal_read=bool(journal),
                )
            seen.add(resolved)
        elif is_native_usn_path(path):
            # WHY: Record format: a file reference is a record number of its own volume, so only the $MFT of the same volume names it.
            bounded_path_cache = mft_path_caches_by_volume.get(volume_folder(resolved), {})
            usn_source_hashes = file_hashes(path)
            inventory = build_usn_journal_inventory_record(path, bounded_path_cache, source_hashes=usn_source_hashes)
            inventory.details.update(engine.provenance("usn"))
            scan = usn_scans.get(resolved) or scan_usn_journal(
                path, read_prefix(path, NATIVE_SCAN_LIMIT), inventory.details["scan_start_offset"]
            )[1]
            later = find_later_renames(path, int(scan["last_scanned_offset"]))
            inventory.details.update(later_rename_count=later.found, later_user_file_rename_count=later.of_user_files)
            yield inventory
            if notes is not None and (note := later.note()):
                notes.append(note)
            for index, record in enumerate([*scan["records"], *later.listed]):
                yield build_native_usn_record(
                    path, record, index, bounded_path_cache,
                    source_hashes=usn_source_hashes, resolved_source_path=str(resolved),
                )
            seen.add(resolved)


def scan_journals_of_volumes(paths: Iterable[Path], volumes: Collection[Path]) -> dict[Path, dict[str, object]]:
    """Journal scans of the volumes whose $MFT is in the evidence too; keys: resolved paths."""
    return {
        path.resolve(): scan_usn_journal(path, read_prefix(path, NATIVE_SCAN_LIMIT))[1]
        for path in paths
        if is_native_usn_path(path) and path.is_file() and volume_folder(path.resolve()) in volumes
    }


def is_native_mft_path(path: Path) -> bool:
    return path.name.lower() == "$mft"


def is_native_usn_path(path: Path) -> bool:
    name = path.name.lower()
    parent_blob = str(path.parent).lower()
    return JOURNAL_NAME.fullmatch(name) is not None or (name.endswith(".usn") and "usn" in parent_blob)

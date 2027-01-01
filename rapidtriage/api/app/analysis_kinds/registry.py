"""Kind registry: label, unit, options, runner and preparer of every analysis kind."""

from __future__ import annotations

from ..analyses import AnalysisSpec
from .carve import CarveOptions, prepare_carve, run_carve
from .cross_case import CrossCaseOptions, prepare_cross_case, run_cross_case
from .ntfs_inputs import NtfsMetaOptions, prepare_ntfs_meta
from .ntfs_meta import run_ntfs_meta
from .ocr import OcrBatchOptions, prepare_ocr_batch, run_ocr_batch
from .run_engines import (
    ArtifactExportOptions,
    DerivedOptions,
    MemoryImportOptions,
    SearchIndexOptions,
    SelectionExportOptions,
    TriageFlagsOptions,
    prepare_memory_import,
    prepare_selection_export,
    run_artifact_export_kind,
    run_derived_kind,
    run_memory_import,
    run_search_index,
    run_selection_export_kind,
    run_triage_flags_kind,
)
from .url_carve import UrlCarveOptions, prepare_url_carve, run_url_carve
from .vsc import (
    VscCompareOptions,
    VscDiscoverOptions,
    VscExtractOptions,
    prepare_vsc_compare,
    prepare_vsc_extract,
    run_vsc_compare,
    run_vsc_discover,
    run_vsc_extract,
)

_COMMON_LABELS = {
    "ext": "확장자",
    "kinds": "시그니처 종류",
    "max_scan_bytes": "파일당 최대 스캔 바이트",
    "max_carve_bytes": "후보당 최대 카빙 바이트",
    "max_candidates": "최대 후보 수",
    "extract": "카빙 파일 저장",
    "include_rejected": "거부된 후보 행 포함",
    "max_depth": "최대 탐색 깊이",
    "snapshot_root": "스냅샷 루트",
    "hash": "해시 비교",
    "case_sensitive": "대소문자 구분",
    "max_records": "최대 기록 수",
    "status": "변경 상태",
    "max_file_count": "최대 파일 수",
    "max_total_bytes": "최대 총 바이트",
    "overwrite": "덮어쓰기",
    "output_dir": "출력 디렉터리",
    "partition_start_sector": "파티션 시작 섹터",
    "full_journal": "전체 저널",
    "timestamp_mismatch": "타임스탬프 불일치 행",
    "logfile": "$LogFile 파싱",
    "logfile_path": "$LogFile 파일",
    "boot_path": "$Boot 파일",
    "parse": "파싱",
    "image_path": "디스크 이미지",
    "target": "대상",
    "target.kind": "대상 종류",
    "target.locators": "대상 로케이터",
    "max_items": "최대 이미지 수",
    "languages": "OCR 언어",
    "retry_failures": "실패 재시도",
    "volatility_output_dir": "Volatility 출력 디렉터리",
    "case_ids": "비교 케이스",
    "max_shared": "최대 공유 지표 수",
    "mode": "색인 방식",
    "analysis_ids": "분석 id",
    "rows": "선택한 행",
    "rows.collection": "목록",
    "rows.locator": "행의 위치",
    "format": "형식",
    "include_files": "원본 파일 포함",
    "incident_start": "사건 시작 시각",
    "incident_end": "사건 종료 시각",
    "include_analyses": "분석 결과 포함",
    "sources": "소스 종류",
    "ascii_urls": "ASCII URL",
    "utf16_urls": "UTF-16LE URL",
}

KIND_RUNNERS: dict[str, AnalysisSpec] = {
    spec.kind: spec
    for spec in (
        AnalysisSpec("carve", "카빙", "파일", CarveOptions, run_carve, prepare_carve, _COMMON_LABELS),
        AnalysisSpec("vsc-discover", "볼륨 섀도우 탐색", "디렉터리", VscDiscoverOptions, run_vsc_discover, None, _COMMON_LABELS),
        AnalysisSpec(
            "vsc-compare", "볼륨 섀도우 비교", "파일 인덱스 항목", VscCompareOptions, run_vsc_compare, prepare_vsc_compare, _COMMON_LABELS
        ),
        AnalysisSpec("vsc-extract", "볼륨 섀도우 추출", "파일", VscExtractOptions, run_vsc_extract, prepare_vsc_extract, _COMMON_LABELS),
        AnalysisSpec("ntfs-meta", "NTFS 메타(MFT/USN)", "단계·레코드", NtfsMetaOptions, run_ntfs_meta, prepare_ntfs_meta, _COMMON_LABELS),
        AnalysisSpec("ocr-batch", "OCR 일괄", "이미지", OcrBatchOptions, run_ocr_batch, prepare_ocr_batch, _COMMON_LABELS),
        AnalysisSpec(
            "memory-import", "메모리(Volatility 가져오기)", "출력 파일", MemoryImportOptions, run_memory_import, prepare_memory_import, _COMMON_LABELS
        ),
        AnalysisSpec("cross-case", "교차 케이스", "케이스 쌍", CrossCaseOptions, run_cross_case, prepare_cross_case, _COMMON_LABELS),
        AnalysisSpec("search-index", "검색 색인", "출력 파일", SearchIndexOptions, run_search_index, None, _COMMON_LABELS),
        AnalysisSpec("triage-flags", "특이사항", "행 소스", TriageFlagsOptions, run_triage_flags_kind, None, _COMMON_LABELS),
        AnalysisSpec("derived", "통합 보기", "행 소스", DerivedOptions, run_derived_kind, None, _COMMON_LABELS),
        AnalysisSpec("url-carve", "URL 카빙", "파일", UrlCarveOptions, run_url_carve, prepare_url_carve, _COMMON_LABELS),
        AnalysisSpec("artifact-export", "전체 아티팩트 내보내기", "행", ArtifactExportOptions, run_artifact_export_kind, None, _COMMON_LABELS),
        AnalysisSpec("selection-export", "선택 항목 내보내기", "행", SelectionExportOptions, run_selection_export_kind, prepare_selection_export, _COMMON_LABELS),
    )
}

ARTIFACT_EXPORT_KIND = "artifact-export"
SELECTION_EXPORT_KIND = "selection-export"

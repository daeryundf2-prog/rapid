"""분석 못 한 데이터: run problems reshaped into what the run could not read, and why.

``run_problems.py`` already classifies every warning, parser error and skipped
step by a stable ``reason_id``; an examiner opening a case needs the subset of
those groups that mean "이 데이터는 읽지 못했습니다", each with the one thing
missing to read it (압축 해석, 문서 암호, 섀도 복사본 접근, ...), not every
informational notice mixed in. This module reshapes ``group_problems`` output
instead of re-deriving reason codes (plan: extend the existing payload).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from ...core.app_data_coverage import scan_unclaimed_app_data
from ...core.evidence_display import EvidenceDisplay
from ...core.moved_run import evidence_locator
from ...core.report_disclosures import stopped_tasks, unread_files
from ...core.report_run_record import mapping, rows
from ...core.report_text import step_label
from ...core.task_labels import TASK_LABELS
from ...core.unread_partitions import partition_label, recorded_unread_partitions

# WHY: keyed by the run_problems.py groups schema's reason_id; only "could not read" reasons appear.
MISSING_KO: dict[str, str] = {
    "parser-error-locked": "섀도 복사본(VSS) 접근",
    "parser-error-permission": "권한 상승 후 재수집",
    "parser-error-busy": "잠금 해제 후 재수집",
    "parser-error-io": "입출력 재시도",
    "parser-error-corrupt": "손상 복구·전용 도구",
    "parser-error-source-cut": "온전한 원본 파일",
    "parser-error-sqlite-read-in-part": "온전한 원본 파일",
    "parser-error-unsupported-compression": "해당 압축 방식을 지원하는 판독기",
    "parser-error-unknown": "원인 분석",
    "parser-error": "파서 원인 분석",
    "output-unreadable": "산출물 파일 복구 또는 다시 처리",
}

# WHY: these reason_id values (run_problems.py schema) all mean a parser read only part of the data.
PARTIAL_PARSER_REASON_IDS = frozenset(
    {"row-truncated", "records-not-read", "preview-truncated", "cap-truncated", "size-cap", "binary-rejected", "file-count-cap"}
)
PARTIAL_PARSER_REASON_ID = "parser-partial"
PARTIAL_PARSER_LABEL_KO = "일부만 읽은 자료"
PARTIAL_PARSER_MISSING_KO = "건너뛴 항목 해석"

DOC_ENCRYPTED_REASON_ID = "doc-encrypted"
DOC_ENCRYPTED_LABEL_KO = "암호 걸린 문서"
DOC_ENCRYPTED_MISSING_KO = "문서 암호"

APP_DATA_NO_PARSER_REASON_ID = "app-data-no-parser"
APP_DATA_NO_PARSER_LABEL_KO = "해석기 없는 앱 데이터"
APP_DATA_NO_PARSER_MISSING_KO = "앱별 파서"
APP_DATA_DETAIL_LIMIT = 10


def _documents_encrypted_count(summary: Mapping[str, object] | None) -> int:
    if not isinstance(summary, Mapping):
        return 0
    disclosures = summary.get("disclosures")
    documents = disclosures.get("documents") if isinstance(disclosures, Mapping) else None
    count = documents.get("encrypted_count") if isinstance(documents, Mapping) else None
    return int(count) if isinstance(count, int) and not isinstance(count, bool) and count > 0 else 0


def _image_files_left_out(summary: Mapping[str, object] | None) -> int:
    source = summary.get("source") if isinstance(summary, Mapping) else None
    count = source.get("extraction_left_out") if isinstance(source, Mapping) else None
    return count if isinstance(count, int) else 0


def _unclaimed_app_data_counts(summary: Mapping[str, object] | None) -> dict[str, int]:
    """``{app folder: unclaimed store count}`` (N11); ``{}`` on a missing/unreadable root."""
    if not isinstance(summary, Mapping):
        return {}
    # WHY: E01 runs narrow scan_scope_root to the evidence Users folder; AppData lives below the filesystem root.
    root = summary.get("root") or summary.get("scan_scope_root")
    if not root:
        return {}
    try:
        return scan_unclaimed_app_data(Path(evidence_locator(summary)(str(root))))
    except OSError:
        # WHY: a request-time scan must never fail the problems endpoint on evidence it cannot read.
        return {}


def _not_opened(summary: Mapping[str, object] | None) -> list[dict[str, Any]]:
    """The folders, files and parts of the image that no step could read, as the run disclosed them, and which they are."""
    recorded = mapping((summary or {}).get("disclosures"))
    if not recorded:
        return []
    unopened = mapping(recorded.get("unopened_folders"))
    folders = int(str(unopened.get("count") or 0))
    unread, named = unread_files(recorded)
    in_folders = [str(row["path"]) for row in rows(unopened.get("listed")) if row.get("path")]
    display = EvidenceDisplay.for_run(summary or {})
    damage = [str(note) for note in recorded.get("image_damage_notes") or ()]  # type: ignore[union-attr]
    found = (
        ("folder-not-opened", "열지 못한 폴더", folders, "읽을 권한", [display.show(path) for path in in_folders]),
        ("file-not-read", "읽지 못한 파일", max(unread - folders, 0), "‘처리 문제’에 적힌 이유 해소",
         [display.show(path) for path in named if path not in in_folders]),
        ("image-damaged", "이미지의 손상된 부분", len(damage), "온전한 이미지", damage),
    )
    return [
        {"reason_id": reason, "label_ko": name, "count": count, "missing_ko": missing,
         **({"detail_ko": details[:APP_DATA_DETAIL_LIMIT]} if details else {})}
        for reason, name, count, missing, details in found
        if count
    ]


def build_unanalyzed_summary(
    groups: Sequence[Mapping[str, Any]], *, run_summary: Mapping[str, object] | None
) -> dict[str, Any]:
    """``{total, groups: [{reason_id, label_ko, count, missing_ko}]}``, biggest first.

    ``groups`` is ``run_problems.group_problems`` output (already deduplicated
    and counted per run); this only selects the "could not read" reasons and
    adds the one count the problems payload does not carry: documents a parser
    found but could not decrypt.
    """
    items: list[dict[str, Any]] = []
    partial_count = 0
    # WHY: evidence of which limit and which provider hit it is each group's own label_ko and steps.
    partial_limit_labels: set[str] = set()
    partial_providers: set[str] = set()
    for group in groups:
        reason_id = str(group["reason_id"])
        count = int(group["count"])
        if reason_id in PARTIAL_PARSER_REASON_IDS:
            partial_count += count
            partial_limit_labels.add(str(group["label_ko"]))
            for step in group.get("steps") or []:
                kind = str(step).removeprefix("artifacts-")
                partial_providers.add(TASK_LABELS.get(kind, kind))
        elif reason_id in MISSING_KO:
            items.append(
                {
                    "reason_id": reason_id,
                    "label_ko": str(group["label_ko"]),
                    "count": count,
                    "missing_ko": MISSING_KO[reason_id],
                }
            )
    if partial_count:
        items.append(
            {
                "reason_id": PARTIAL_PARSER_REASON_ID,
                "label_ko": PARTIAL_PARSER_LABEL_KO,
                "count": partial_count,
                "missing_ko": ", ".join(sorted(partial_limit_labels)) or PARTIAL_PARSER_MISSING_KO,
                "detail_ko": sorted(partial_providers),
            }
        )
    stopped = stopped_tasks(run_summary) if run_summary else []
    if stopped:
        items.append(
            {
                "reason_id": "task-stopped",
                "label_ko": "멈춰서 처리하지 않은 항목",
                "count": len(stopped),
                "missing_ko": "이어서 실행",
                "detail_ko": [step_label(task) for task in stopped],
            }
        )
    left_out = _image_files_left_out(run_summary)
    if left_out:
        items.append(
            {
                "reason_id": "image-not-copied",
                "label_ko": "증거 이미지에서 꺼내지 못한 파일",
                "count": left_out,
                "missing_ko": "출력 드라이브의 공간 확보나 파일 수 상한 조정 뒤 다시 처리",
            }
        )
    recorded = (run_summary or {}).get("disclosures") or {}
    documents = recorded.get("documents") if isinstance(recorded, Mapping) else None
    limits = documents.get("unread_files") if isinstance(documents, Mapping) else None
    if isinstance(limits, Mapping) and limits.get("possible_count"):
        display = EvidenceDisplay.for_run(run_summary or {})
        items.append({
            "reason_id": "document-possibly-partial",
            "label_ko": "본문 일부가 빠졌을 수 있음",
            "count": limits["possible_count"],
            "missing_ko": "원문과 색인된 본문 대조",
            "detail_ko": [display.show(row["path"]) for row in limits.get("listed") or [] if isinstance(row, Mapping) and row.get("issue") == "possible" and row.get("path")][:APP_DATA_DETAIL_LIMIT],
        })
    partitions = recorded_unread_partitions(run_summary or {})
    if partitions:
        items.append(
            {
                "reason_id": "partition-not-processed",
                "label_ko": "처리하지 않은 파티션",
                "count": len(partitions),
                "missing_ko": "증거 소스의 [이 파티션 처리], 버튼이 없으면 다른 도구로 내보낸 폴더",
                "detail_ko": [partition_label(row) for row in partitions],
            }
        )
    items += _not_opened(run_summary)
    encrypted = _documents_encrypted_count(run_summary)
    if encrypted:
        items.append(
            {
                "reason_id": DOC_ENCRYPTED_REASON_ID,
                "label_ko": DOC_ENCRYPTED_LABEL_KO,
                "count": encrypted,
                "missing_ko": DOC_ENCRYPTED_MISSING_KO,
            }
        )
    app_data_counts = _unclaimed_app_data_counts(run_summary)
    if app_data_counts:
        top = sorted(app_data_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:APP_DATA_DETAIL_LIMIT]
        items.append(
            {
                "reason_id": APP_DATA_NO_PARSER_REASON_ID,
                "label_ko": APP_DATA_NO_PARSER_LABEL_KO,
                "count": sum(app_data_counts.values()),
                "missing_ko": APP_DATA_NO_PARSER_MISSING_KO,
                "detail_ko": [f"{folder} ({count}개)" for folder, count in top],
            }
        )
    items.sort(key=lambda item: (-int(item["count"]), str(item["reason_id"])))
    return {"total": sum(int(item["count"]) for item in items), "groups": items}

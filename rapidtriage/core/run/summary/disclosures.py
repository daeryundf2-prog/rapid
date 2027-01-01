"""Report-facing limits of a run."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from types import MappingProxyType

from ...artifacts.row_checks import registry_context_of
from ...collector_errors import is_recycle_record
from ...doc_text import CUT_SHORT_NOTE, UNREAD_PART_NOTE
from ...docs.extraction import UNREAD_OUTLOOK_FILE

MISSING_TOOL_NOTES = {
    "yara": "YARA 엔진 없음: .yar 규칙은 텍스트 문자열 규칙으로만 적용(정규식·16진 문자열·모듈 규칙은 건너뛰고 경고)",
    "tesseract": "Tesseract OCR 없음: 이미지 전용 PDF·이미지 텍스트는 색인되지 않음",
    "sleuthkit": "Sleuth Kit(fls/icat) 없음: 폴더 입력은 파일시스템 목록·삭제 파일 정보 없이 분석",
}


def detect_missing_tools() -> dict[str, dict[str, object]]:
    import importlib.util
    import shutil

    yara_module = importlib.util.find_spec("yara") is not None
    tools = {
        "yara": yara_module or shutil.which("yara") is not None,
        "tesseract": shutil.which("tesseract") is not None,
        "sleuthkit": shutil.which("fls") is not None and shutil.which("icat") is not None,
    }
    return {
        name: {"available": available, "note": "" if available else MISSING_TOOL_NOTES[name]}
        for name, available in tools.items()
    }


def not_indexed_document_status_counts(docs_payload: Mapping[str, object]) -> dict[str, int] | None:
    """``text_status`` counts of the document candidates whose text was not indexed (no text extracted).

    ``ok`` with empty text counts as ``no-text``. ``None`` when the payload has no candidate list.
    """
    candidates = docs_payload.get("candidates")
    if not isinstance(candidates, list):
        return None
    counts: Counter[str] = Counter()
    for item in candidates:
        if isinstance(item, Mapping) and not int(item.get("text_length") or 0):
            status = str(item.get("text_status") or "unknown")
            counts["no-text" if status == "ok" else status] += 1
    return dict(sorted(counts.items()))


UNREAD_FILES_LISTED = 20


def _not_read_whole(document: Mapping[str, object]) -> bool:
    if is_recycle_record(str(document.get("path") or "")):
        return False
    status, reason = document.get("text_status"), str(document.get("text_reason") or "")
    if document.get("extraction_method") == UNREAD_OUTLOOK_FILE:
        return True
    return status in ("error", "encrypted") or status == "ok" and any(note in reason for note in (CUT_SHORT_NOTE, UNREAD_PART_NOTE))


def unread_document_files(docs_payload: Mapping[str, object]) -> dict[str, object]:
    """The files whose text could not be read, or not whole: how many, and the first ones with the reason the reader gave."""
    candidates = docs_payload.get("candidates")
    summary = docs_payload.get("summary")
    files = [
        {"path": str(item.get("path") or ""), "reason": str(item.get("text_reason") or "")}
        for item in (candidates if isinstance(candidates, list) else [])
        if isinstance(item, Mapping) and _not_read_whole(item)
    ]
    more = 0
    for name in ("archives", "mailboxes"):
        containers = summary.get(name) if isinstance(summary, Mapping) else None
        unopened = containers.get("unreadable") if isinstance(containers, Mapping) else None
        listed = [item for item in unopened if isinstance(item, Mapping)] if isinstance(unopened, list) else []
        files += [{"path": str(item.get("path") or ""), "reason": str(item.get("reason") or "")} for item in listed]
        more += int(containers.get("unreadable_count") or 0) - len(listed) if isinstance(containers, Mapping) else 0
    # WHY: a file system lists the evidence in its own order; the names that the report has room for must not depend on it.
    files = [row for _place_of, row in sorted({_place(row["path"]): row for row in reversed(files)}.items())]
    return {"count": len(files) + max(more, 0), "listed": files[:UNREAD_FILES_LISTED]}


def files_no_step_read(
    documents: Mapping[str, object],
    artifact_payloads: Mapping[str, Mapping[str, object]],
    file_list: Mapping[str, object] = MappingProxyType({}),
) -> dict[str, object]:
    """The files that the file list or a collector in passing could not read, without those that the step in need of them names."""
    listed = documents.get("listed")
    named = {_place(row.get("path")) for row in (listed if isinstance(listed, list) else [])}
    files: dict[str, dict[str, str]] = {}
    for payload in artifact_payloads.values():
        errors, summary = payload.get("parser_errors"), payload.get("summary")
        named |= {_place(error.get("path")) for error in (errors if isinstance(errors, list) else []) if isinstance(error, Mapping)}
        passed = summary.get("opened_in_passing") if isinstance(summary, Mapping) else None
        for row in passed if isinstance(passed, list) else []:
            files.setdefault(_place(row.get("path")), {"path": str(row.get("path") or ""), "reason": str(row.get("reason") or "")})
    looked_at = file_list.get("listed")
    for row in looked_at if isinstance(looked_at, list) else []:
        files.setdefault(_place(row.get("path")), {"path": str(row.get("path") or ""), "reason": str(row.get("reason") or "")})
    unnamed = [row for place, row in files.items() if place not in named]
    more = int(str(file_list.get("count") or 0)) - len(looked_at) if isinstance(looked_at, list) else 0
    return {"count": len(unnamed) + more, "listed": unnamed[:UNREAD_FILES_LISTED]}


def _place(path: object) -> str:
    return str(path or "").replace("\\", "/").casefold()


def build_run_disclosures(
    *,
    files_payload: Mapping[str, object],
    docs_payload: Mapping[str, object],
    timeline_payload: Mapping[str, object],
    indicators_payload: Mapping[str, object],
    artifact_payloads: Mapping[str, Mapping[str, object]],
    steps: Sequence[Mapping[str, object]],
    image_extraction_notes: Sequence[str] = (),
    image_reading_notes: Sequence[str] = (),
    image_damage_notes: Sequence[str] = (),
    unread_partitions: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Report-facing limits of this run (parser-quality r1, plan section 2)."""
    files_summary = files_payload.get("summary") if isinstance(files_payload.get("summary"), Mapping) else {}
    docs_summary = docs_payload.get("summary") if isinstance(docs_payload.get("summary"), Mapping) else {}
    timeline_summary = timeline_payload.get("summary") if isinstance(timeline_payload.get("summary"), Mapping) else {}
    indicator_summary = indicators_payload.get("summary") if isinstance(indicators_payload.get("summary"), Mapping) else {}
    registry_context: dict[str, object] = {}
    collection_notes: dict[str, list[str]] = {}
    for kind, payload in artifact_payloads.items():
        summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
        notes = summary.get("collection_notes")
        if isinstance(notes, list) and notes:
            collection_notes[kind] = [str(item) for item in notes]
        if kind == "windows-registry" and not registry_context:
            registry_context = dict(summary.get("registry_context") or {}) or next(
                (
                    registry_context_of(row)
                    for row in payload.get("artifacts") or []
                    if isinstance(row, Mapping) and row.get("artifact_type") == "registry-summary"
                ),
                {},
            )
    unread_documents = unread_document_files(docs_payload)
    timezone = timeline_summary.get("timezone") if isinstance(timeline_summary.get("timezone"), Mapping) else {}
    return {
        "image_extraction_notes": [str(note) for note in image_extraction_notes],
        "image_reading_notes": [str(note) for note in image_reading_notes],
        "image_damage_notes": [str(note) for note in image_damage_notes],
        "unread_partitions": dict(unread_partitions or {}),
        "time_origin": files_summary.get("time_origin"),
        "acquisition_copy_note": (
            "폴더(추출 사본) 입력: 파일의 호스트 수정·생성·접근 시각은 취득/복사 시각이므로 "
            "source_file_* 로만 기록하고 타임라인 이벤트로 쓰지 않았습니다."
            if files_summary.get("time_origin") == "acquisition-copy"
            else ""
        ),
        "atime_note": ACCESS_TIME_NOTE,
        "timezone": dict(timezone),
        "registry_context": registry_context,
        "missing_tools": detect_missing_tools(),
        "caps": {
            str(step.get("name")): list(step.get("cap_disclosures") or [])
            for step in steps
            if step.get("cap_disclosures")
        },
        "timeline_excluded": {
            "out_of_range": timeline_summary.get("out_of_range_excluded_count", 0),
            "duplicates": timeline_summary.get("duplicate_events_removed", 0),
            "copy_time_candidates": timeline_summary.get("acquisition_copy_time_candidates_not_emitted", 0),
            # Artifact rows with evidence times that produced no timeline event, by type.
            "unmapped_artifact_type_counts": dict(timeline_summary.get("unmapped_artifact_type_counts") or {}),
            "excluded_artifact_type_counts": dict(timeline_summary.get("excluded_artifact_type_counts") or {}),
        },
        "documents": {
            "candidate_count": docs_summary.get("candidate_count", 0),
            "match_count": docs_summary.get("match_count", 0),
            "indexed_with_text_count": docs_summary.get("indexed_with_text_count"),
            "encrypted_count": docs_summary.get("encrypted_count"),
            "zero_text_count": docs_summary.get("zero_text_count"),
            "text_status_counts": docs_summary.get("text_status_counts", {}),
            # Why the documents without text were not indexed, by text_status (D26 #6).
            "not_indexed_status_counts": not_indexed_document_status_counts(docs_payload),
            # Text-extraction byte caps (core/docs.py build_docs_size_cap_disclosure).
            "attachments": dict(docs_summary.get("attachments") or {}),
            "archives": dict(docs_summary.get("archives") or {}),
            "mailboxes": dict(docs_summary.get("mailboxes") or {}),
            "unread_files": unread_documents,
            "size_caps": dict(docs_summary["size_caps"]) if isinstance(docs_summary.get("size_caps"), Mapping) else None,
        },
        "indicators": {
            **({"kernel": indicators_payload["indicator_kernel"]} if "indicator_kernel" in indicators_payload else {}),
            "display_label": indicator_summary.get("display_label"),
            "rule_count": indicator_summary.get("rule_count", 0),
            "total_before_cap": indicator_summary.get("total_before_cap"),
            "truncated": indicator_summary.get("truncated"),
            "rule_status_message": indicator_summary.get("rule_status_message"),
            # Indicator cap (core/indicators.py indicator_cap_policy).
            "cap_policy": dict(indicator_summary["cap_policy"]) if isinstance(indicator_summary.get("cap_policy"), Mapping) else None,
        },
        "files": {
            "excluded_file_count": files_summary.get("excluded_file_count"),
            "exclusion_reason_counts": files_summary.get("exclusion_reason_counts", {}),
            "excluded_category_counts": files_summary.get("excluded_category_counts", {}),
        },
        "collection_notes": collection_notes,
        "unopened_folders": dict(files_summary.get("unopened_folders") or {}),
        "unread_in_passing": files_no_step_read(unread_documents, artifact_payloads, files_summary.get("unread_files") or {}),
        "input_row_truncation": summarize_input_row_truncation(steps),
    }


def _whole_counts(value: object) -> dict[str, int]:
    if not isinstance(value, Mapping):
        return {}
    return {str(name): item for name, item in value.items() if isinstance(item, int) and not isinstance(item, bool)}


def cut_row_counts(disclosure: Mapping[str, object]) -> tuple[int, int]:
    """Rows of one step's ``row_truncation`` that keep part of a value, and rows with only a shortened preview.

    The per-file tallies ``payload_truncated_rows`` and ``text_truncated_rows``
    (all cut rows) count the rows that also carry their own flags, so a row is
    not added a second time from the tally.
    """
    cut = _whole_counts(disclosure.get("count_fields"))
    previews = _whole_counts(disclosure.get("preview_count_fields"))
    cut_tally = cut.pop("payload_truncated_rows", 0)
    preview_tally = previews.pop("text_truncated_rows", 0) - cut_tally
    return (
        max(int(disclosure.get("rows_with_truncation") or 0), cut_tally) + sum(cut.values()),
        max(int(disclosure.get("preview_only_rows") or 0), preview_tally) + sum(previews.values()),
    )


def summarize_input_row_truncation(steps: Sequence[Mapping[str, object]]) -> dict[str, object]:
    """Aggregate of the per-step ``row_truncation`` (core/run/steps.py).

    ``payload_truncated_rows`` counts rows whose stored value is only part of
    the original (plus ``*_truncated_rows``/``*_truncated_count`` counters);
    any payload cut is ``level=warning``. ``preview_truncated_rows`` counts
    display-preview cuts only (record value kept): ``level=notice``.
    """
    by_step: dict[str, dict[str, object]] = {}
    payload_rows = 0
    preview_rows = 0
    for step in steps:
        disclosure = step.get("row_truncation")
        if not isinstance(disclosure, Mapping):
            continue
        by_step[str(step.get("name") or "")] = dict(disclosure)
        cut, previewed = cut_row_counts(disclosure)
        payload_rows += cut
        preview_rows += previewed
    return {
        "payload_truncated_rows": payload_rows,
        "preview_truncated_rows": preview_rows,
        "level": "warning" if payload_rows else ("notice" if preview_rows else "none"),
        "by_step": by_step,
    }


ACCESS_TIME_NOTE = (
    "source_file_atime(마지막 접근 시각)은 호스트에서 마지막 접근 시각 갱신이 켜져 있으면 "
    "이 도구가 파일을 읽은 시각을 반영할 수 있으므로 사용자 행위 증거로 쓰지 마십시오."
)

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from .filetime import LOCAL_TIMEZONE_LABELS
from .report_markdown import markdown_code
from .report_text import (
    CATEGORY_LABELS,
    CHECKLIST_ACTIONS,
    CHECKLIST_LABELS,
    LEVEL_LABELS,
    MODE_DESCRIPTIONS,
    MODE_LABELS,
    PROFILE_LABELS,
    SKIP_REASON_LABELS,
    SOURCE_KIND_LABELS,
    STAGE_LABELS,
    STATUS_LABELS,
    counts_text,
    detail_text,
    event_text,
    label,
    labels,
    message_text,
    output_text,
    step_label,
    step_text,
    yes_no,
)
from .timeline import activity_count_lines


def build_run_report_context(
    summary_payload: Mapping[str, object],
    *,
    docs_payload: Mapping[str, object] | None = None,
    files_payload: Mapping[str, object] | None = None,
    docs_extract_payload: Mapping[str, object] | None = None,
    files_extract_payload: Mapping[str, object] | None = None,
    artifact_payloads: Mapping[str, Mapping[str, object]] | None = None,
    timeline_payload: Mapping[str, object] | None = None,
    indicators_payload: Mapping[str, object] | None = None,
) -> dict[str, object]:
    profile = summary_payload["profile"]
    outputs = summary_payload["outputs"]
    summary = summary_payload["summary"]
    steps = summary_payload["steps"]
    processing = summary_payload.get("processing", {})
    highlights = summary_payload["highlights"]
    docs_payload = docs_payload or {}
    files_payload = files_payload or {}
    docs_extract_payload = docs_extract_payload or {}
    files_extract_payload = files_extract_payload or {}
    artifact_payloads = artifact_payloads or {}
    timeline_payload = timeline_payload or {}
    indicators_payload = indicators_payload or {}
    ordered_artifact_payloads = order_artifact_payloads(artifact_payloads, summary_payload)

    windows_counts = summary.get("windows_provider_artifact_counts", {})
    artifact_outputs = summary.get("artifacts", {})
    keyword_counts = summary.get("matched_keyword_counts", {})
    file_category_counts = summary.get("file_category_counts", {})
    silent_failure = summary_payload.get("silent_failure_detection", {})

    return {
        "overview": {
            "mode": summary_payload["mode"],
            "root": summary_payload["root"],
            "scan_scope_root": summary_payload["scan_scope_root"],
            "generated_at": summary_payload["generated_at"],
            "output_dir": summary_payload["output_dir"],
            "document_match_count": summary["document_match_count"],
            "file_candidate_count": summary["file_candidate_count"],
            "timeline_event_count": summary.get("timeline_event_count", 0),
        },
        "profile": {
            "description": profile["description"],
            "keywords": list(profile["keywords"]),
            "docs_extract_kinds": list(profile["docs_extract_kinds"]),
            "file_extract_categories": list(profile["file_extract_categories"]),
            "file_scan_categories": list(profile["file_scan_categories"]),
        },
        "steps": [
            {
                "name": step["name"],
                "status": step["status"],
                "output": step["output"],
                "details": {key: value for key, value in step.items() if key not in {"name", "status", "output"}},
            }
            for step in steps
        ],
        "processing": build_processing_context(steps, processing if isinstance(processing, Mapping) else {}),
        "workflow": build_workflow_report_context(summary_payload.get("workflow", {})),
        "silent_failure_detection": build_silent_failure_context(
            silent_failure if isinstance(silent_failure, Mapping) else {}
        ),
        "summary": {
            "document_candidate_count": summary["document_candidate_count"],
            "document_match_count": summary["document_match_count"],
            "scanned_file_count": summary["scanned_file_count"],
            "file_candidate_count": summary["file_candidate_count"],
            "docs_extracted_count": summary["docs_extracted_count"],
            "files_extracted_count": summary["files_extracted_count"],
            "preferred_location_candidate_count": summary["preferred_location_candidate_count"],
            "timeline_event_count": summary.get("timeline_event_count", 0),
            "windows_provider_artifact_counts": [
                {"name": name, "count": count}
                for name, count in sorted(windows_counts.items())
            ],
            "artifact_outputs": [
                {
                    "kind": kind,
                    "artifact_count": details["artifact_count"],
                    "output": details["output"],
                }
                for kind, details in artifact_outputs.items()
            ],
            "matched_keyword_counts": [
                {"keyword": keyword, "count": count}
                for keyword, count in keyword_counts.items()
            ],
            "file_category_counts": [
                {"category": category, "count": count}
                for category, count in file_category_counts.items()
            ],
        },
        "key_hits": build_key_hit_rows(
            summary_payload,
            docs_payload=docs_payload,
            files_payload=files_payload,
            artifact_payloads=ordered_artifact_payloads,
            timeline_payload=timeline_payload,
        ),
        "matched_rules": [str(item) for item in summary_payload.get("matched_rules", [])],
        "ioc_hits": [
            {
                "type": hit.get("type"),
                "value": hit.get("value"),
                "rule_id": hit.get("rule_id"),
                "count": hit.get("count", 1),
            }
            for hit in summary_payload.get("ioc_hits", [])
            if isinstance(hit, dict)
        ],
        "indicator_summary": build_indicator_summary_rows(indicators_payload),
        "related_documents": summarize_document_hits(docs_payload.get("results", []), limit=10),
        "recent_file_candidates": list(highlights.get("recent_file_candidates", [])),
        "large_file_candidates": list(highlights.get("large_file_candidates", [])),
        "preferred_location_candidates": list(highlights.get("preferred_location_candidates", [])),
        "artifact_summary": build_artifact_summary_rows(ordered_artifact_payloads),
        "timeline": build_timeline_rows(timeline_payload),
        "activity_counts": build_activity_count_lines(timeline_payload),
        "extracts": [
            build_extract_context("### 문서 추출", docs_extract_payload),
            build_extract_context("### 파일 추출", files_extract_payload),
        ],
        "compare_results": build_compare_rows(summary_payload.get("compare_results")),
        "outputs": [{"name": name, "path": path} for name, path in outputs.items()],
    }


def build_processing_context(steps: object, processing: Mapping[str, object]) -> dict[str, object]:
    reused_outputs = processing.get("reused_outputs", [])
    warnings = processing.get("warnings", [])
    return {
        "profile_label": processing.get("profile_label", "unknown"),
        "dry_run": processing.get("dry_run", False),
        "read_only": processing.get("read_only", False),
        "overwrite": processing.get("overwrite", False),
        "resume": processing.get("resume", False),
        "reused_output_count": processing.get("reused_output_count", 0),
        "reused_outputs": list(reused_outputs) if isinstance(reused_outputs, list) else [],
        "caps": processing.get("caps", {}),
        "warning_count": processing.get("warning_count", 0),
        "highest_warning_level": processing.get("highest_warning_level", "none"),
        "warnings": list(warnings) if isinstance(warnings, list) else [],
        "decisions": build_processing_decision_rows(steps, processing),
    }


def order_artifact_payloads(
    artifact_payloads: Mapping[str, Mapping[str, object]],
    summary_payload: Mapping[str, object],
) -> dict[str, Mapping[str, object]]:
    profile = summary_payload.get("profile", {})
    preferred: list[str] = []
    if isinstance(profile, Mapping):
        preferred = [str(kind) for kind in profile.get("artifacts_kinds", [])]
    ordered: dict[str, Mapping[str, object]] = {}
    for kind in preferred:
        if kind in artifact_payloads:
            ordered[kind] = artifact_payloads[kind]
    for kind in sorted(str(kind) for kind in artifact_payloads):
        if kind not in ordered:
            ordered[kind] = artifact_payloads[kind]
    return ordered


def build_indicator_summary_rows(payload: Mapping[str, object], *, limit: int = 15) -> list[dict[str, object]]:
    indicators = payload.get("indicators")
    if not isinstance(indicators, list):
        return []
    rows: list[dict[str, object]] = []
    for item in indicators[:limit]:
        if not isinstance(item, Mapping):
            continue
        risk_flags = item.get("risk_flags")
        matched_rules = item.get("matched_rules")
        rows.append(
            {
                "type": str(item.get("type") or ""),
                "value": str(item.get("value") or ""),
                "count": int(item.get("count") or 0),
                "classification": str(item.get("classification") or ""),
                "risk_flags": [str(flag) for flag in risk_flags] if isinstance(risk_flags, list) else [],
                "matched_rules": [str(rule) for rule in matched_rules] if isinstance(matched_rules, list) else [],
            }
        )
    return rows


def build_silent_failure_context(payload: Mapping[str, object]) -> dict[str, object]:
    checks = payload.get("checks", [])
    risk_checks = []
    if isinstance(checks, list):
        risk_checks = [
            dict(item)
            for item in checks
            if isinstance(item, Mapping) and str(item.get("level")) in {"warning", "failed"}
        ]
    return {
        "status": str(payload.get("status") or "unknown"),
        "silent_failure_risk": bool(payload.get("silent_failure_risk")),
        "check_count": int(payload.get("check_count") or 0),
        "risk_check_count": int(payload.get("risk_check_count") or 0),
        "risk_checks": risk_checks,
    }


def build_workflow_report_context(payload: object) -> dict[str, object]:
    if not isinstance(payload, Mapping):
        return {"available": False, "stages": [], "summary": {}}

    summary = payload.get("analyst_checklist_summary", {})
    if not isinstance(summary, Mapping):
        summary = {}

    stages: list[dict[str, object]] = []
    raw_stages = payload.get("stages", [])
    if isinstance(raw_stages, list):
        for stage in raw_stages:
            if not isinstance(stage, Mapping):
                continue
            raw_checklist = stage.get("analyst_checklist", [])
            checklist: list[dict[str, object]] = []
            if isinstance(raw_checklist, list):
                for item in raw_checklist:
                    if not isinstance(item, Mapping):
                        continue
                    checklist.append(
                        {
                            "id": str(item.get("id") or ""),
                            "label": str(item.get("label") or ""),
                            "status": str(item.get("status") or "pending"),
                            "severity": str(item.get("severity") or "unknown"),
                            "matched_outputs": [
                                str(name)
                                for name in item.get("matched_outputs", [])
                            ]
                            if isinstance(item.get("matched_outputs", []), list)
                            else [],
                            "action": str(item.get("action") or ""),
                        }
                    )
            stages.append(
                {
                    "id": str(stage.get("id") or ""),
                    "label": str(stage.get("label") or stage.get("id") or ""),
                    "status": str(stage.get("status") or "pending"),
                    "warning_count": int(stage.get("warning_count") or 0),
                    "output_keys": [
                        str(name)
                        for name in stage.get("output_keys", [])
                    ]
                    if isinstance(stage.get("output_keys", []), list)
                    else [],
                    "checklist": checklist,
                }
            )

    return {
        "available": True,
        "source_type": str(payload.get("source_type") or ""),
        "source_path": str(payload.get("source_path") or ""),
        "stage_count": int(payload.get("stage_count") or len(stages)),
        "completed_stage_count": int(payload.get("completed_stage_count") or 0),
        "summary": {
            "item_count": int(summary.get("item_count") or 0),
            "ready_count": int(summary.get("ready_count") or 0),
            "warning_count": int(summary.get("warning_count") or 0),
            "blocked_count": int(summary.get("blocked_count") or 0),
            "pending_count": int(summary.get("pending_count") or 0),
        },
        "stages": stages,
    }


def render_run_markdown_report(report_context: Mapping[str, object]) -> str:
    overview = report_context["overview"]
    profile = report_context["profile"]
    steps = report_context["steps"]
    processing = report_context["processing"]
    silent_failure = report_context.get("silent_failure_detection", {})
    summary = report_context["summary"]

    lines = [
        "# Rapid 자동 분석 보고서",
        "",
        "> 자동 분석 결과를 정리한 문서입니다. 증거 원본과 대조하기 전에는 결론으로 쓰지 마십시오.",
        "",
        "## 사건 개요",
        "",
        f"- 분석 모드: {label(MODE_LABELS, overview['mode'])} ({markdown_code(overview['mode'])})",
        f"- 분석 대상 경로: {markdown_code(overview['root'])}",
        f"- 검색 범위 경로: {markdown_code(overview['scan_scope_root'])}",
        f"- 생성 시각: {markdown_code(overview['generated_at'])}",
        f"- 산출물 폴더: {markdown_code(overview['output_dir'])}",
        f"- 문서 키워드 일치: {overview['document_match_count']}",
        f"- 파일 후보: {overview['file_candidate_count']}",
        f"- 타임라인 이벤트: {overview['timeline_event_count']}",
        "",
        *report_context.get("activity_counts", []),
        "",
        "## 분석 모드 설정",
        "",
        f"- 설명: {label(MODE_DESCRIPTIONS, profile['description'])}",
        f"- 검색 키워드: {', '.join(profile['keywords']) or '없음'}",
        f"- 문서 추출 형식: {', '.join(profile['docs_extract_kinds']) or '없음'}",
        f"- 파일 추출 범주: {labels(CATEGORY_LABELS, profile['file_extract_categories'])}",
        f"- 파일 검색 범주: {labels(CATEGORY_LABELS, profile['file_scan_categories'])}",
        "",
        "## 처리 설정과 경고",
        "",
        f"- 처리 방식: {label(PROFILE_LABELS, processing['profile_label'])}",
        f"- 읽기 전용 실행: {yes_no(processing['read_only'])}",
        f"- 시험 실행: {yes_no(processing['dry_run'])}",
        f"- 기존 추출물 덮어쓰기: {yes_no(processing['overwrite'])}",
        f"- 이전 결과 재사용: {yes_no(processing['resume'])} ({processing['reused_output_count']}건 재사용)",
        f"- 추출 크기 상한: {cap_text(processing['caps'].get('max_extract_size_bytes'), '바이트')}",
        f"- 추출 파일 수 상한: {cap_text(processing['caps'].get('max_file_count'), '개')}",
        f"- 가장 높은 경고 수준: {label(LEVEL_LABELS, processing['highest_warning_level'])}"
        f" (참고·경고 {processing['warning_count']}건)",
        f"- 재사용한 산출물: {', '.join(step_text(item) for item in processing['reused_outputs']) or '없음'}",
    ]
    append_processing_sections(lines, processing, silent_failure)
    append_workflow_checklist_section(lines, report_context.get("workflow", {}))

    lines.extend(["", "## 단계별 결과", ""])
    lines.extend(step_line(step) for step in steps)

    append_summary_sections(lines, summary)
    append_hit_sections(lines, report_context)

    lines.extend(["", "## 관련 문서", ""])
    append_related_document_rows(lines, report_context["related_documents"])

    lines.extend(["", "## 최근 파일 후보", ""])
    append_candidate_rows(lines, report_context["recent_file_candidates"])

    lines.extend(["", "## 큰 파일 후보", ""])
    append_candidate_rows(lines, report_context["large_file_candidates"])

    lines.extend(["", "## 우선 확인 위치의 파일 후보", ""])
    append_candidate_rows(lines, report_context["preferred_location_candidates"])

    lines.extend(["", "## 아티팩트 요약", ""])
    append_artifact_rows(lines, report_context["artifact_summary"])

    lines.extend(["", "## 타임라인", ""])
    append_timeline_section_rows(lines, report_context["timeline"])

    lines.extend(["", "## 추출 결과", ""])
    for extract in report_context["extracts"]:
        append_extract_section(lines, extract)

    lines.extend(["", "## 비교 결과", ""])
    if report_context["compare_results"]:
        for item in report_context["compare_results"][:10]:
            lines.append(
                f"- `{item.get('timestamp')}` {label(STATUS_LABELS, item.get('status'))} `{item.get('path')}`"
                f" — {item.get('summary')}"
            )
    else:
        lines.append("- 첨부한 비교 결과 없음")

    lines.extend(["", "## 산출물 위치", ""])
    for item in report_context["outputs"]:
        lines.append(f"- {output_text(item['name'])}: `{item['path']}`")
    return "\n".join(lines) + "\n"


def cap_text(value: object, unit: str) -> str:
    return f"{int(value):,}{unit}" if value else "없음"


STEP_DETAIL_LABELS = {
    "provider_count": "수집기",
    "candidate_count": "후보",
    "match_count": "키워드 일치",
    "document_count": "색인 문서",
    "term_count": "색인어",
    "scanned_file_count": "스캔 파일",
    "artifact_count": "저장된 행",
    "parser_error_count": "파서 오류",
    "event_count": "이벤트",
    "indicator_count": "지표",
    "matched_indicator_count": "규칙 일치 지표",
    "selected_count": "선택",
    "extracted_count": "추출",
    "skipped_count": "건너뜀",
    "check_count": "점검",
    "risk_check_count": "위험 점검",
}
# WHY: step_line already states these in the evidence report as the step's status, reasons and messages.
STEP_DETAIL_SPOKEN = frozenset(
    {
        "warning_level", "warning_messages", "reused", "started_at", "finished_at", "duration_ms", "collection_notes",
        "skip_reasons", "silent_failure_checks", "silent_failure_risk", "disabled", "disabled_reason", "plan_reason",
        "report", "strategy",
    }
)


def step_line(step: Mapping[str, object]) -> str:
    """One step with its status, counts, reasons and every recorded message."""
    details = step["details"]
    parts = [f"{text} {details[key]}" for key, text in STEP_DETAIL_LABELS.items() if key in details]
    if isinstance(details.get("duration_ms"), int):
        parts.append(f"소요 {details['duration_ms'] / 1000:.1f}초")
    skip_reasons = details.get("skip_reasons")
    if isinstance(skip_reasons, Mapping) and skip_reasons:
        parts.append(f"건너뛴 사유: {counts_text(skip_reasons, SKIP_REASON_LABELS)}")
    parts.extend(
        message_text(details[key]) for key in ("disabled_reason", "plan_reason") if details.get(key)
    )
    messages = details.get("warning_messages")
    if isinstance(messages, list) and messages:
        level = label(LEVEL_LABELS, details.get("warning_level"))
        parts.append(f"{level}: {' / '.join(message_text(item, step=step['name']) for item in messages)}")
    parts.extend(
        markdown_code(f"{key}={value}")
        for key, value in details.items()
        if key not in STEP_DETAIL_LABELS and key not in STEP_DETAIL_SPOKEN
    )
    output = f": {markdown_code(step['output'])}" if step["output"] else ""
    return f"- {step_text(step['name'])} — {label(STATUS_LABELS, step['status'])}{output} — {', '.join(parts) or '기록된 수치 없음'}"


PROCESSING_WARNING_LIMIT = 20


def processing_warning_lines(warnings: list[object], total: object) -> list[str]:
    """At most :data:`PROCESSING_WARNING_LIMIT` warnings, the notices last, and how many are left out."""
    rows = sorted((item for item in warnings if isinstance(item, Mapping)), key=lambda item: item.get("level") == "notice")
    lines = [
        f"- {step_text(item.get('step'))} [{label(LEVEL_LABELS, item.get('level'))}]: {message_text(item.get('message'), step=item.get('step'))}"
        for item in rows[:PROCESSING_WARNING_LIMIT]
    ]
    left_out = max(int(total or 0), len(rows)) - len(lines)
    if left_out > 0:
        lines.append(f"- 나머지 {left_out}건은 표시하지 않음. `rapidtriage-run-summary.json`의 `processing.warnings`에 모두 있음")
    return lines or ["- 없음"]


def append_processing_sections(lines: list[str], processing: Mapping[str, object], silent_failure: object) -> None:
    lines.extend(["", "### 처리 경고", ""])
    lines.extend(processing_warning_lines(processing["warnings"], processing["warning_count"]))

    if isinstance(silent_failure, Mapping):
        lines.extend(
            [
                "",
                "### 산출물 누락 점검",
                "",
                f"- 결과: {label(STATUS_LABELS, silent_failure.get('status', 'unknown'))}",
                f"- 누락 위험: {'있음' if silent_failure.get('silent_failure_risk') else '찾지 못함'}",
                f"- 위험이 있는 점검: {silent_failure.get('check_count', 0)}개 중 {silent_failure.get('risk_check_count', 0)}개",
            ]
        )
        risk_checks = silent_failure.get("risk_checks", [])
        if isinstance(risk_checks, list) and risk_checks:
            for item in risk_checks[:10]:
                if isinstance(item, Mapping):
                    lines.append(
                        f"- `{item.get('id', '')}` [{label(LEVEL_LABELS, item.get('level', ''))}]: "
                        f"{message_text(item.get('message'))} ({detail_text(item.get('detail'))})"
                    )
            if len(risk_checks) > 10:
                lines.append(f"- 나머지 {len(risk_checks) - 10}건은 표시하지 않음")

    lines.extend(["", "### 건너뜀·상한 적용·재사용 기록", ""])
    if processing.get("decisions"):
        lines.extend(report_decision_lines(processing["decisions"]))
    else:
        lines.append("- 건너뛰거나 상한을 적용하거나 재사용한 처리가 기록되지 않음")


def append_rows_or_none(lines: list[str], rows: Iterable[object], render: Callable[[Any], str]) -> None:
    if rows:
        lines.extend(render(row) for row in rows)
    else:
        lines.append("- 없음")


def append_summary_sections(lines: list[str], summary: Mapping[str, object]) -> None:
    lines.extend(
        [
            "",
            "## 요약",
            "",
            f"- 문서 후보: {summary['document_candidate_count']}",
            f"- 문서 키워드 일치(후보 중): {summary['document_match_count']}",
            f"- 스캔 파일: {summary['scanned_file_count']}",
            f"- 파일 후보: {summary['file_candidate_count']}",
            f"- 추출한 문서: {summary['docs_extracted_count']}",
            f"- 추출한 파일: {summary['files_extracted_count']}",
            f"- 우선 확인 위치의 파일 후보: {summary['preferred_location_candidate_count']}",
            f"- 타임라인 이벤트: {summary['timeline_event_count']}",
            "",
            "### Windows 수집기별 아티팩트 수",
            "",
        ]
    )
    append_rows_or_none(
        lines, summary["windows_provider_artifact_counts"], lambda row: f"- `{row['name']}`: {row['count']}"
    )
    lines.extend(["", "### 종류별 아티팩트 산출물", ""])
    append_rows_or_none(
        lines,
        summary["artifact_outputs"],
        lambda row: f"- {step_text(row['kind'])}: {row['artifact_count']}건, `{row['output']}`",
    )
    lines.extend(["", "### 일치한 키워드 수", ""])
    append_rows_or_none(lines, summary["matched_keyword_counts"], lambda row: f"- `{row['keyword']}`: {row['count']}")
    lines.extend(["", "### 파일 범주별 수", ""])
    append_rows_or_none(
        lines, summary["file_category_counts"], lambda row: f"- {label(CATEGORY_LABELS, row['category'])}: {row['count']}"
    )


def append_hit_sections(lines: list[str], report_context: Mapping[str, object]) -> None:
    lines.extend(["", "## 주요 적중 항목", ""])
    append_rows_or_none(lines, report_context["key_hits"], lambda row: f"- {row}")
    lines.extend(["", "## 일치한 규칙", ""])
    append_rows_or_none(lines, report_context["matched_rules"], lambda rule_id: f"- `{rule_id}`")
    lines.extend(["", "## IOC 적중", ""])
    append_rows_or_none(
        lines,
        report_context["ioc_hits"][:10],
        lambda hit: f"- `{hit.get('type')}` `{hit.get('value')}` (규칙 `{hit.get('rule_id')}`, {hit.get('count', 1)}건)",
    )
    lines.extend(["", "## 지표 후보", ""])
    append_rows_or_none(
        lines,
        report_context["indicator_summary"],
        lambda item: (
            f"- `{item.get('type')}` `{item.get('value')}` {item.get('count', 0)}건"
            f" (분류 `{item.get('classification', '')}`, 표시 {', '.join(item.get('risk_flags', [])) or '없음'},"
            f" 규칙 {', '.join(item.get('matched_rules', [])) or '없음'})"
        ),
    )


def append_workflow_checklist_section(lines: list[str], workflow: object) -> None:
    if not isinstance(workflow, Mapping) or not workflow.get("available"):
        return

    summary = workflow.get("summary", {})
    if not isinstance(summary, Mapping):
        summary = {}

    lines.extend(
        [
            "",
            "## 분석자 확인 목록",
            "",
            f"- 입력 종류: {label(SOURCE_KIND_LABELS, workflow.get('source_type', ''))}",
            f"- 끝난 단계: {workflow.get('stage_count', 0)}개 중 {workflow.get('completed_stage_count', 0)}개",
            f"- 확인 항목: 확인 가능 {summary.get('ready_count', 0)}, 경고 {summary.get('warning_count', 0)},"
            f" 실패로 막힘 {summary.get('blocked_count', 0)}, 산출물 없음 {summary.get('pending_count', 0)}",
            "",
            "### 단계별 확인 항목",
            "",
        ]
    )

    stages = workflow.get("stages", [])
    if not isinstance(stages, list) or not stages:
        lines.append("- 단계별 확인 항목이 기록되지 않음")
        return

    for stage in stages:
        if not isinstance(stage, Mapping):
            continue
        lines.append(
            f"- {STAGE_LABELS.get(str(stage.get('id')), stage.get('label'))}: {label(STATUS_LABELS, stage.get('status'))},"
            f" 경고 {stage.get('warning_count', 0)}건, 산출물 {format_bounded_names(stage.get('output_keys', []), limit=8)}"
        )
        checklist = stage.get("checklist", [])
        if not isinstance(checklist, list) or not checklist:
            lines.append("  - 확인 항목 없음")
            continue
        for item in checklist:
            if not isinstance(item, Mapping):
                continue
            status = str(item.get("status"))
            action = "" if status == "ready" else f". {CHECKLIST_ACTIONS.get(status, item.get('action'))}"
            lines.append(
                f"  - [{label(LEVEL_LABELS, item.get('severity'))}] {CHECKLIST_LABELS.get(str(item.get('id')), item.get('label'))}"
                f" (`{item.get('id')}`): {label(STATUS_LABELS, status)}{action}"
            )


def format_bounded_names(value: object, *, limit: int) -> str:
    names = [str(item) for item in value if str(item)] if isinstance(value, list) else []
    if not names:
        return "없음"
    suffix = f" 외 {len(names) - limit}개" if len(names) > limit else ""
    return ", ".join(markdown_code(name) for name in names[:limit]) + suffix


REPORT_DECISION_LIMIT = 30


def report_decision_lines(decisions: object, limit: int = REPORT_DECISION_LIMIT) -> list[str]:
    """Markdown bullets for at most ``limit`` processing decisions.

    Informational notices (``[참고]``, e.g. no rows collected) are listed after skips, failures,
    caps and loss warnings, so a growing number of notices cannot push those out of the report;
    omitted rows are counted, never dropped silently.
    """
    rows = [str(item) for item in decisions] if isinstance(decisions, list) else []
    shown = sorted(rows, key=lambda item: f"[{LEVEL_LABELS['notice']}]" in item)[:limit]
    lines = [f"- {item}" for item in shown]
    if len(rows) > len(shown):
        lines.append(f"- 나머지 {len(rows) - len(shown)}건은 표시하지 않음. `rapidtriage-run-summary.json`의 `steps`에 모두 있음")
    return lines


def build_processing_decision_rows(steps: object, processing: Mapping[str, object]) -> list[str]:
    rows: list[str] = []
    caps = processing.get("caps", {}) if isinstance(processing.get("caps"), Mapping) else {}
    if processing.get("read_only"):
        rows.append("읽기 전용으로 실행해 추출 단계를 건너뛰었을 수 있음")
    if processing.get("dry_run"):
        rows.append("시험 실행이라 증거를 추출해 쓰지 않고 대상만 미리 확인함")
    max_extract = int(caps.get("max_extract_size_bytes") or 0)
    max_files = int(caps.get("max_file_count") or 0)
    if max_extract:
        rows.append(f"추출 크기 상한 {max_extract:,}바이트를 적용함")
    if max_files:
        rows.append(f"추출 파일 수 상한 {max_files:,}개를 적용함")
    if processing.get("reused_outputs"):
        reused = ", ".join(step_text(item) for item in processing.get("reused_outputs", []))
        rows.append(f"이전 산출물을 재사용함: {reused}. 실행 결과끼리 비교할 때는 시각을 확인해야 함")

    if not isinstance(steps, list):
        return rows
    for step in steps:
        if not isinstance(step, Mapping):
            continue
        name = step_text(step.get("name") or "step")
        status = str(step.get("status") or "")
        if status in {"skipped", "reused"}:
            output = f": {markdown_code(step['output'])}" if step.get("output") else ""
            rows.append(f"{name} {label(STATUS_LABELS, status)}{output}")
        skip_reasons = step.get("skip_reasons")
        if isinstance(skip_reasons, Mapping) and skip_reasons:
            rows.append(f"{name} 건너뛴 사유: {counts_text(skip_reasons, SKIP_REASON_LABELS)}")
        warning_messages = step.get("warning_messages")
        if isinstance(warning_messages, list):
            # WHY: the step's own level word, so a notice (no evidence rows found) is not read as a parser failure.
            level = str(step.get("warning_level") or "none")
            level = label(LEVEL_LABELS, "notice" if level == "none" else level)
            for message in warning_messages[:3]:
                rows.append(f"{name} [{level}] {message_text(message, step=step.get('name'))}")
    return list(dict.fromkeys(rows))


def summarize_document_hits(results: object, *, limit: int) -> list[dict[str, object]]:
    if not isinstance(results, list):
        return []
    items: list[dict[str, object]] = []
    for row in results[:limit]:
        if not isinstance(row, dict):
            continue
        items.append(
            {
                "path": row.get("path"),
                "kind": row.get("kind"),
                "matched_keywords": list(row.get("matched_keywords", [])),
                "preview": row.get("preview"),
            }
        )
    return items


def build_key_hit_rows(
    summary_payload: Mapping[str, object],
    *,
    docs_payload: Mapping[str, object],
    files_payload: Mapping[str, object],
    artifact_payloads: Mapping[str, Mapping[str, object]],
    timeline_payload: Mapping[str, object],
) -> list[str]:
    rows: list[str] = []
    matched_rules = summary_payload.get("matched_rules", [])
    if isinstance(matched_rules, list) and matched_rules:
        rows.append(f"일치한 규칙: {', '.join(str(item) for item in matched_rules[:5])}")

    ioc_hits = summary_payload.get("ioc_hits", [])
    if isinstance(ioc_hits, list):
        for hit in ioc_hits[:3]:
            if not isinstance(hit, dict):
                continue
            rows.append(f"IOC `{hit.get('value')}`: 종류 `{hit.get('type')}`, 규칙 `{hit.get('rule_id')}`")

    for item in docs_payload.get("results", [])[:3]:
        if not isinstance(item, dict):
            continue
        keywords = ", ".join(str(keyword) for keyword in item.get("matched_keywords", []))
        rows.append(f"문서 `{item.get('path')}`: 키워드 {keywords or '없음'}")

    for item in files_payload.get("candidates", [])[:2]:
        if not isinstance(item, dict):
            continue
        rows.append(f"파일 후보 `{item.get('path')}`: 범주 {labels(CATEGORY_LABELS, item.get('categories', []))}")

    for kind, payload in artifact_payloads.items():
        artifact_count = int(payload.get("summary", {}).get("artifact_count", 0))
        rows.append(f"{step_text(kind)}: 아티팩트 {artifact_count}건")

    events = timeline_payload.get("events", [])
    if isinstance(events, list):
        for event in events[:2]:
            if not isinstance(event, dict):
                continue
            rows.append(f"타임라인 `{event.get('timestamp')}` `{event.get('event_type')}`: `{event.get('path')}`")
    return rows[:12]


def build_artifact_summary_rows(artifact_payloads: Mapping[str, Mapping[str, object]]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for kind, payload in artifact_payloads.items():
        for item in payload.get("artifacts", [])[:10]:
            if not isinstance(item, dict):
                continue
            rows.append(
                {
                    "kind": kind,
                    "artifact_type": item.get("artifact_type"),
                    "path": item.get("path"),
                    "provider": item.get("provider"),
                    "supported": item.get("supported"),
                    "reading": artifact_reading_label(item.get("details")),
                }
            )
    return rows


RECYCLE_BODY_LABELS = {"present": "대응 $R 본문 있음", "missing": "대응 본문 없음"}


def artifact_reading_label(details: object) -> str:
    """Record state a reader must not miss: live vs recovered EventLog record, $R body present or missing."""
    if not isinstance(details, Mapping):
        return ""
    bits: list[str] = []
    state = str(details.get("evtx_record_state") or "")
    if state:
        bits.append(f"레코드 상태: {'활성' if state == 'live' else f'복원 후보({state})'}")
        if details.get("timestamp"):
            bits.append(f"시각: {details.get('timestamp')}")
    body = str(details.get("recycle_body_status") or "")
    if body:
        label = RECYCLE_BODY_LABELS.get(body, body)
        payload = str(details.get("paired_payload_path") or "")
        bits.append(f"{label}: {Path(payload).name}" if body == "present" and payload else label)
    return ", ".join(bits)


def build_activity_count_lines(timeline_payload: Mapping[str, object]) -> list[str]:
    events = timeline_payload.get("events")
    return activity_count_lines([event for event in events if isinstance(event, Mapping)] if isinstance(events, list) else [])


def build_timeline_rows(timeline_payload: Mapping[str, object]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for item in timeline_payload.get("events", [])[:20]:
        if not isinstance(item, dict):
            continue
        rows.append(
            {
                "timestamp": item.get("timestamp"),
                "timezone": item.get("timezone"),
                "source": item.get("source"),
                "event_type": item.get("event_type"),
                "path": item.get("path"),
                "summary": item.get("summary"),
            }
        )
    return rows


def build_extract_context(title: str, payload: Mapping[str, object]) -> dict[str, object]:
    summary = payload.get("summary", {}) if isinstance(payload, Mapping) else {}
    return {
        "title": title,
        "source_command": payload.get("source_command"),
        "output_dir": payload.get("output_dir"),
        "selected_count": summary.get("selected_count", 0),
        "extracted_count": summary.get("extracted_count", 0),
        "skipped_count": summary.get("skipped_count", 0),
        "entries": list(payload.get("entries", [])) if isinstance(payload, Mapping) else [],
        "skipped": list(payload.get("skipped", [])) if isinstance(payload, Mapping) else [],
    }


def build_compare_rows(compare_results: object) -> list[dict[str, object]]:
    if not isinstance(compare_results, list):
        return []
    return [item for item in compare_results if isinstance(item, dict)]


def append_related_document_rows(lines: list[str], rows: object) -> None:
    if isinstance(rows, list) and rows:
        for item in rows:
            if not isinstance(item, dict):
                continue
            lines.append(f"- `{item['path']}` 형식 {item['kind']}, 키워드 {', '.join(item['matched_keywords']) or '없음'}")
            lines.append(f"  - 미리보기: {item['preview']}")
    else:
        lines.append("- 없음")


def candidate_modified_text(item: Mapping[str, object]) -> str:
    """Filesystem (evidence) modification time only; an acquisition-copy host
    mtime is never printed as "modified"."""
    fs_modified = item.get("fs_modified_at")
    if fs_modified:
        return f"수정 시각 {fs_modified}"
    origin = str(item.get("modified_at_origin") or "")
    if origin == "acquisition-copy" or "fs_modified_at" in item:
        return "수정 시각: 취득 사본(원본 아님)"
    return f"수정 시각 {item.get('modified_at')}"


def append_candidate_rows(lines: list[str], rows: object) -> None:
    if isinstance(rows, list) and rows:
        for item in rows:
            if not isinstance(item, dict):
                continue
            lines.append(
                f"- `{item['path']}` 범주 {labels(CATEGORY_LABELS, item['categories'])}, 크기 {item['size']}바이트,"
                f" {candidate_modified_text(item)}"
            )
    else:
        lines.append("- 없음")


def append_artifact_rows(lines: list[str], rows: object) -> None:
    if isinstance(rows, list) and rows:
        for item in rows:
            if not isinstance(item, dict):
                continue
            unsupported = "" if item["supported"] else " — 지원하지 않는 항목"
            reading = f" — {item['reading']}" if item.get("reading") else ""
            lines.append(
                f"- [{step_label(item['kind'])}] `{item['artifact_type']}` `{item['path']}`"
                f" (수집기 `{item['provider']}`){unsupported}{reading}"
            )
    else:
        lines.append("- 없음")


def append_timeline_section_rows(lines: list[str], rows: object) -> None:
    if isinstance(rows, list) and rows:
        for item in rows:
            if not isinstance(item, dict):
                continue
            zone = " (시간대 미확정: 오프셋 없는 현지 시각 원문)" if item.get("timezone") in LOCAL_TIMEZONE_LABELS else ""
            lines.append(
                f"- `{item['timestamp']}`{zone} `{item['source']}` `{item['event_type']}` `{item['path']}`"
                f" — {event_text(item['summary'])}"
            )
    else:
        lines.append("- 없음")


def append_extract_section(lines: list[str], section: Mapping[str, object]) -> None:
    lines.extend(
        [
            section["title"],
            "",
            f"- 대상 목록: `{section['source_command']}`",
            f"- 추출 폴더: `{section['output_dir']}`",
            f"- 선택: {section['selected_count']}",
            f"- 추출: {section['extracted_count']}",
            f"- 건너뜀: {section['skipped_count']}",
        ]
    )

    entries = section.get("entries", [])
    if isinstance(entries, list) and entries:
        lines.append("- 추출한 항목:")
        for item in entries[:10]:
            if not isinstance(item, dict):
                continue
            lines.append(
                f"  - `{item.get('original_path')}` → `{item.get('extracted_path')}` SHA-256 `{item.get('sha256')}`"
            )
        if len(entries) > 10:
            lines.append(f"  - 나머지 {len(entries) - 10}건은 표시하지 않음")
    else:
        lines.append("- 추출한 항목: 없음")

    skipped = section.get("skipped", [])
    if isinstance(skipped, list) and skipped:
        lines.append("- 건너뛴 항목:")
        for item in skipped[:10]:
            if not isinstance(item, dict):
                continue
            lines.append(f"  - `{item.get('original_path')}`: {label(SKIP_REASON_LABELS, item.get('reason'))}")
        if len(skipped) > 10:
            lines.append(f"  - 나머지 {len(skipped) - 10}건은 표시하지 않음")
    lines.append("")

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from .filetime import LOCAL_TIMEZONE_LABELS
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
            "keywords": list(profile["keywords"]),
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
            build_extract_context("### 문서", docs_extract_payload),
            build_extract_context("### 파일", files_extract_payload),
        ],
        "compare_results": build_compare_rows(summary_payload.get("compare_results")),
        "outputs": [{"name": name, "path": path} for name, path in outputs.items()],
    }


def build_processing_context(steps: object, processing: Mapping[str, object]) -> dict[str, object]:
    reused_outputs = processing.get("reused_outputs", [])
    warnings = processing.get("warnings", [])
    return {
        "dry_run": processing.get("dry_run", False),
        "read_only": processing.get("read_only", False),
        "resume": processing.get("resume", False),
        "reused_output_count": processing.get("reused_output_count", 0),
        "reused_outputs": list(reused_outputs) if isinstance(reused_outputs, list) else [],
        "caps": processing.get("caps", {}),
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


def step_label(name: object) -> str:
    """Korean name of a processing step or collector; the id when it has none (a plug-in collector)."""
    from .run.plan.catalog import TASK_LABELS

    key = str(name or "").removeprefix("artifacts-")
    return {**TASK_LABELS, "docs-index": "문서 색인", "silent-failure-detector": "누락 위험 점검"}.get(key, key)


def yes_no(value: object) -> str:
    return "예" if value else "아니요"


def limit_text(value: object, unit: str) -> str:
    return f"{int(value):,}{unit}" if isinstance(value, int) and value else "제한 없음"


def render_run_markdown_report(report_context: Mapping[str, object]) -> str:
    overview = report_context["overview"]
    profile = report_context["profile"]
    processing = report_context["processing"]
    caps = processing["caps"]

    lines = [
        "# Rapid 처리 결과 요약",
        "",
        "> 처리 작업이 자동으로 만든 요약입니다. 보고서에 옮기기 전에 원본과 대조하세요.",
        "",
        "## 사건 개요 / Case overview",
        "",
        f"- 처리 목적: {RUN_MODE_LABELS.get(str(overview['mode']), overview['mode'])} (`{overview['mode']}`)",
        f"- 증거 위치: `{overview['root']}`",
        f"- 스캔 범위: `{overview['scan_scope_root']}`",
        f"- 작성 시각: `{overview['generated_at']}`",
        f"- 결과 폴더: `{overview['output_dir']}`",
        f"- Document matches: {overview['document_match_count']}",
        f"- 파일 후보: {overview['file_candidate_count']}",
        f"- 타임라인 이벤트: {overview['timeline_event_count']}",
        "",
        *report_context.get("activity_counts", []),
        "",
        "## 처리 설정",
        "",
        f"- 키워드: {', '.join(profile['keywords'])}",
        f"- 파일 스캔 분류: {', '.join(profile['file_scan_categories'])}",
        f"- 읽기 전용: {yes_no(processing['read_only'])}",
        f"- 미리보기만 실행: {yes_no(processing['dry_run'])}",
        f"- 이전 결과 이어서 처리: {yes_no(processing['resume'])} (재사용 {processing['reused_output_count']}개)",
        f"- 추출 크기 상한: {limit_text(caps.get('max_extract_size_bytes'), '바이트')}",
        f"- 추출 파일 수 상한: {limit_text(caps.get('max_file_count'), '개')}",
    ]
    if processing["reused_outputs"]:
        lines.append(f"- 재사용한 결과: {', '.join(str(item) for item in processing['reused_outputs'])}")
    append_processing_sections(lines, processing, report_context.get("silent_failure_detection", {}))
    append_step_table(lines, report_context["steps"])
    append_summary_sections(lines, report_context["summary"])
    append_hit_sections(lines, report_context)

    lines.extend(["", "## 관련 문서 / Related documents", ""])
    append_related_document_rows(lines, report_context["related_documents"])

    for title, key in (
        ("## 최근 파일 후보", "recent_file_candidates"),
        ("## 큰 파일 후보", "large_file_candidates"),
        ("## 주요 위치의 파일 후보", "preferred_location_candidates"),
    ):
        lines.extend(["", title, ""])
        append_candidate_rows(lines, report_context[key])

    lines.extend(["", "## 아티팩트 / Artifacts (수집 항목마다 처음 10건)", ""])
    append_artifact_rows(lines, report_context["artifact_summary"])

    lines.extend(["", "## 타임라인 / Timeline (처음 20건)", ""])
    append_timeline_section_rows(lines, report_context["timeline"])

    lines.extend(["", "## 추출 결과", ""])
    for extract in report_context["extracts"]:
        append_extract_section(lines, extract)

    if report_context["compare_results"]:
        lines.extend(["", "## 파일 비교 결과", ""])
        for item in report_context["compare_results"][:10]:
            lines.append(
                f"- `{item.get('timestamp')}` `{item.get('status')}` `{item.get('path')}` — {item.get('summary')}"
            )

    lines.extend(["", "## 결과 파일", ""])
    for item in report_context["outputs"]:
        lines.append(f"- `{item['name']}`: `{item['path']}`")
    return "\n".join(lines) + "\n"


def append_processing_sections(lines: list[str], processing: Mapping[str, object], silent_failure: object) -> None:
    lines.extend(["", "### 경고", ""])
    warnings = [item for item in processing["warnings"] if isinstance(item, dict)]
    serious = sorted((item for item in warnings if item.get("level") != "notice"), key=lambda item: item.get("level") != "failed")
    for item in serious[:REPORT_WARNING_LIMIT]:
        lines.append(f"- {step_label(item.get('step'))} [{LEVEL_LABELS.get(str(item.get('level')), item.get('level'))}]: {item.get('message')}")
    if len(serious) > REPORT_WARNING_LIMIT:
        lines.append(f"- … 경고 {len(serious) - REPORT_WARNING_LIMIT}건 더 있음: rapidtriage-run-summary.json의 `warnings`를 보세요.")
    if not serious:
        lines.append("- 없음")

    if isinstance(silent_failure, Mapping):
        risk_checks = [item for item in silent_failure.get("risk_checks") or [] if isinstance(item, Mapping)]
        lines.extend(["", "### 누락 위험 점검", ""])
        lines.append(f"- 점검 {silent_failure.get('check_count', 0)}건 중 확인이 필요한 항목 {len(risk_checks)}건")
        lines.extend(
            f"- [{LEVEL_LABELS.get(str(item.get('level')), item.get('level'))}] {item.get('message', '')} ({item.get('detail', '')})"
            for item in risk_checks[:10]
        )

    lines.extend(["", "### 건너뛴 처리, 상한, 재사용", ""])
    if processing.get("decisions"):
        lines.extend(report_decision_lines(processing["decisions"]))
    else:
        lines.append("- 없음")


def append_step_table(lines: list[str], steps: Iterable[Mapping[str, object]]) -> None:
    """One table row per step that produced rows or needs a look; collectors without rows share one line."""
    empty: list[str] = []
    rows: list[str] = []
    for step in steps:
        details = step["details"]
        name = str(step["name"])
        status = str(step["status"])
        if name.startswith("artifacts-") and status == "completed" and not details.get("artifact_count") and details.get("warning_level") in {"none", "notice"}:
            empty.append(step_label(name))
            continue
        count = next((details[key] for key in STEP_COUNT_KEYS if key in details), None)
        duration = details.get("duration_ms")
        rows.append(
            f"| {step_label(name)} | {STATUS_LABELS.get(status, status)} | {f'{count:,}' if isinstance(count, int) else '-'} |"
            f" {f'{duration / 1000:.1f}초' if isinstance(duration, (int, float)) else '-'} |"
        )
    lines.extend(["", "## 단계별 결과", "", "| 단계 | 상태 | 건수 | 걸린 시간 |", "|---|---|---|---|", *rows])
    if empty:
        lines.extend(["", f"- 기록이 없던 수집 항목 {len(empty)}개: {', '.join(empty)}"])


def append_rows_or_none(lines: list[str], rows: Iterable[object], render: Callable[[Any], str]) -> None:
    if rows:
        lines.extend(render(row) for row in rows)
    else:
        lines.append("- 없음")


def append_summary_sections(lines: list[str], summary: Mapping[str, object]) -> None:
    lines.extend(
        [
            "",
            "## 집계",
            "",
            f"- 문서 후보: {summary['document_candidate_count']}",
            f"- Document matches: {summary['document_match_count']}",
            f"- 스캔 파일: {summary['scanned_file_count']}",
            f"- 파일 후보: {summary['file_candidate_count']}",
            f"- 추출한 문서: {summary['docs_extracted_count']}",
            f"- 추출한 파일: {summary['files_extracted_count']}",
            f"- 주요 위치의 파일 후보: {summary['preferred_location_candidate_count']}",
            f"- 타임라인 이벤트: {summary['timeline_event_count']}",
            "",
            "### 수집 항목별 건수",
            "",
        ]
    )
    append_rows_or_none(
        lines,
        [row for row in summary["artifact_outputs"] if row["artifact_count"]],
        lambda row: f"- {step_label(row['kind'])}: {row['artifact_count']:,}",
    )
    lines.extend(["", "### 키워드별 문서 수", ""])
    append_rows_or_none(lines, summary["matched_keyword_counts"], lambda row: f"- `{row['keyword']}`: {row['count']}")
    lines.extend(["", "### 분류별 파일 수", ""])
    append_rows_or_none(lines, summary["file_category_counts"], lambda row: f"- `{row['category']}`: {row['count']}")


def append_hit_sections(lines: list[str], report_context: Mapping[str, object]) -> None:
    lines.extend(["", "## 먼저 볼 항목 / Key hits", ""])
    append_rows_or_none(lines, report_context["key_hits"], lambda row: f"- {row}")
    lines.extend(["", "## 일치한 규칙 / Matched rules", ""])
    append_rows_or_none(lines, report_context["matched_rules"], lambda rule_id: f"- `{rule_id}`")
    lines.extend(["", "## 침해지표 일치 / IOC hits", ""])
    append_rows_or_none(
        lines,
        report_context["ioc_hits"][:10],
        lambda hit: (
            f"- `{hit.get('type')}` `{hit.get('value')}`"
            f" (규칙 `{hit.get('rule_id')}`, {hit.get('count', 1)}건)"
        ),
    )
    lines.extend(["", "## 추출한 지표 / Indicators (처음 15건)", ""])
    append_rows_or_none(lines, report_context["indicator_summary"], indicator_line)


def indicator_line(item: Mapping[str, object]) -> str:
    rules = ", ".join(str(rule) for rule in item.get("matched_rules", []))
    return f"- `{item.get('type')}` `{item.get('value')}` {item.get('count', 0)}건" + (f" (규칙 {rules})" if rules else "")


REPORT_WARNING_LIMIT = 20
NO_ROWS_NOTICE = "수집된 행 없음"
RUN_MODE_LABELS = {"fraud": "문서·부정 조사", "hacking": "침해사고", "recovery": "복구", "seizure": "전체 처리"}
LEVEL_LABELS = {"notice": "알림", "warning": "경고", "failed": "실패"}
STATUS_LABELS = {
    "completed": "완료",
    "completed_with_warnings": "완료(경고 있음)",
    "reused": "이전 결과 사용",
    "skipped": "건너뜀",
    "cancelled": "취소",
    "partial": "일부 완료",
    "failed": "실패",
    "failed_isolated": "일부 읽기 실패",
    "warning": "확인 필요",
    "notice": "알림",
    "pass": "이상 없음",
}
STEP_COUNT_KEYS = (
    "artifact_count",
    "match_count",
    "candidate_count",
    "document_count",
    "event_count",
    "indicator_count",
    "extracted_count",
    "provider_count",
    "flagged_rows",
    "risk_check_count",
)
REPORT_DECISION_LIMIT = 30


def report_decision_lines(decisions: object, limit: int = REPORT_DECISION_LIMIT) -> list[str]:
    """Markdown bullets for at most ``limit`` processing decisions.

    Informational ``notice`` rows (e.g. "no rows collected") are listed after skips, failures,
    caps and loss warnings, so a growing number of notices cannot push those out of the report;
    omitted rows are counted, never dropped silently.
    """
    rows = [str(item) for item in decisions] if isinstance(decisions, list) else []
    shown = sorted(rows, key=lambda item: " [알림]: " in item)[:limit]
    lines = [f"- {item}" for item in shown]
    if len(rows) > len(shown):
        lines.append(f"- … {len(rows) - len(shown)} 건 더 있음: rapidtriage-run-summary.json의 `steps`를 보세요.")
    return lines


def build_processing_decision_rows(steps: object, processing: Mapping[str, object]) -> list[str]:
    rows: list[str] = []
    caps = processing.get("caps", {}) if isinstance(processing.get("caps"), Mapping) else {}
    if processing.get("read_only"):
        rows.append("읽기 전용으로 처리해 추출 단계를 건너뛰었을 수 있습니다.")
    if processing.get("dry_run"):
        rows.append("미리보기만 실행해 추출 파일을 저장하지 않았습니다.")
    max_extract = int(caps.get("max_extract_size_bytes") or 0)
    max_files = int(caps.get("max_file_count") or 0)
    if max_extract:
        rows.append(f"추출 크기를 {max_extract:,}바이트로 제한했습니다.")
    if max_files:
        rows.append(f"추출 파일 수를 {max_files:,}개로 제한했습니다.")
    if processing.get("reused_outputs"):
        reused = ", ".join(str(item) for item in processing.get("reused_outputs", []))
        rows.append(f"이전 처리의 결과를 다시 썼습니다: {reused}. 처리 시각을 비교할 때 주의하세요.")

    if not isinstance(steps, list):
        return rows
    for step in steps:
        if not isinstance(step, Mapping):
            continue
        name = str(step.get("name") or "step")
        status = str(step.get("status") or "")
        if status in {"skipped", "reused"}:
            rows.append(f"{step_label(name)}: {STATUS_LABELS[status]}")
        skip_reasons = step.get("skip_reasons")
        if isinstance(skip_reasons, Mapping) and skip_reasons:
            reasons = ", ".join(f"{key}={value}" for key, value in skip_reasons.items())
            rows.append(f"{step_label(name)} 건너뛴 사유: {reasons}")
        warning_messages = step.get("warning_messages")
        if isinstance(warning_messages, list):
            # The step's own level word (notice/warning/failed), not "warning" for all.
            level = str(step.get("warning_level") or "none")
            level = "notice" if level == "none" else level
            for message in warning_messages[:3]:
                if str(message).endswith(NO_ROWS_NOTICE):
                    continue
                rows.append(f"{step_label(name)} [{LEVEL_LABELS.get(level, level)}]: {message}")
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
            rows.append(
                f"침해지표 `{hit.get('value')}` (`{hit.get('type')}`, 규칙 `{hit.get('rule_id')}`)"
            )

    for item in docs_payload.get("results", [])[:3]:
        if not isinstance(item, dict):
            continue
        keywords = ", ".join(str(keyword) for keyword in item.get("matched_keywords", []))
        rows.append(f"문서 `{item.get('path')}` 키워드 {keywords or '없음'}")

    for item in files_payload.get("candidates", [])[:2]:
        if not isinstance(item, dict):
            continue
        rows.append(
            f"파일 `{item.get('path')}` 분류 {', '.join(str(value) for value in item.get('categories', []))}"
        )

    for kind, payload in artifact_payloads.items():
        artifact_count = int(payload.get("summary", {}).get("artifact_count", 0))
        if artifact_count:
            rows.append(f"{step_label(kind)} {artifact_count:,}건")

    events = timeline_payload.get("events", [])
    if isinstance(events, list):
        for event in events[:2]:
            if not isinstance(event, dict):
                continue
            rows.append(
                f"타임라인 `{event.get('timestamp')}` `{event.get('event_type')}` `{event.get('path')}`"
            )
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
            lines.append(
                f"- `{item['path']}` ({item['kind']}) 키워드 {', '.join(item['matched_keywords']) or '없음'}"
            )
            lines.append(f"  - 미리보기: {item['preview']}")
    else:
        lines.append("- 없음")


def candidate_modified_text(item: Mapping[str, object]) -> str:
    """Filesystem (evidence) modification time only; an acquisition-copy host
    mtime is never printed as "modified"."""
    fs_modified = item.get("fs_modified_at")
    if fs_modified:
        return f"수정 시각: {fs_modified}"
    origin = str(item.get("modified_at_origin") or "")
    if origin == "acquisition-copy" or "fs_modified_at" in item:
        return "수정 시각: 취득 사본(원본 아님)"
    return f"수정 시각: {item.get('modified_at')}"


def append_candidate_rows(lines: list[str], rows: object) -> None:
    if isinstance(rows, list) and rows:
        for item in rows:
            if not isinstance(item, dict):
                continue
            lines.append(
                f"- `{item['path']}` 분류 {', '.join(item['categories'])}, {item['size']:,}바이트, {candidate_modified_text(item)}"
            )
    else:
        lines.append("- 없음")


def append_artifact_rows(lines: list[str], rows: object) -> None:
    if isinstance(rows, list) and rows:
        for item in rows:
            if not isinstance(item, dict):
                continue
            reading = "" if item["supported"] is not False else " (읽기를 지원하지 않음)"
            reading += f" — {item['reading']}" if item.get("reading") else ""
            lines.append(
                f"- [{step_label(item['kind'])}] `{item['artifact_type']}` `{item['path']}`{reading}"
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
                f"- `{item['timestamp']}`{zone} `{item['source']}` `{item['event_type']}` `{item['path']}` — {item['summary']}"
            )
    else:
        lines.append("- 없음")


def append_extract_section(lines: list[str], section: Mapping[str, object]) -> None:
    lines.extend(
        [
            section["title"],
            "",
            f"- 폴더: `{section['output_dir']}`",
            f"- 선택 {section['selected_count']}, 추출 {section['extracted_count']}, 건너뜀 {section['skipped_count']}",
        ]
    )

    entries = section.get("entries", [])
    if isinstance(entries, list) and entries:
        lines.append("- 추출한 파일(처음 10개):")
        for item in entries[:10]:
            if not isinstance(item, dict):
                continue
            lines.append(
                f"  - `{item.get('original_path')}` -> `{item.get('extracted_path')}` sha256=`{item.get('sha256')}`"
            )

    skipped = section.get("skipped", [])
    if isinstance(skipped, list) and skipped:
        lines.append("- 건너뛴 파일(처음 10개):")
        for item in skipped[:10]:
            if not isinstance(item, dict):
                continue
            lines.append(f"  - `{item.get('original_path')}` 사유 {item.get('reason')}")
    lines.append("")

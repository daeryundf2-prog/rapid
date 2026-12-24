"""Run markdown report assembly helpers."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping

from ..evidence_text import visible_direction
from ..report_markdown import markdown_code, markdown_line, table_cell
from ..report_text import (
    CATEGORY_LABELS,
    SKIP_REASON_LABELS,
    TEXT_STATUS_LABELS,
    counts_text,
    step_text,
    yes_no,
)
from ..reporting import (
    build_run_report_context,
    render_run_markdown_report,
)
from ..windows_versions import windows_os_name

__all__ = [
    "apply_report_disclosures",
    "build_disclosure_section",
    "build_markdown_report",
    "build_plan_section",
    "document_index_counts",
]


def build_markdown_report(
    summary_payload: Mapping[str, object],
    *,
    docs_payload: Mapping[str, object] | None = None,
    files_payload: Mapping[str, object] | None = None,
    docs_extract_payload: Mapping[str, object] | None = None,
    files_extract_payload: Mapping[str, object] | None = None,
    artifact_payloads: Mapping[str, Mapping[str, object]] | None = None,
    timeline_payload: Mapping[str, object] | None = None,
    indicators_payload: Mapping[str, object] | None = None,
) -> str:
    report_context = build_run_report_context(
        summary_payload,
        docs_payload=docs_payload,
        files_payload=files_payload,
        docs_extract_payload=docs_extract_payload,
        files_extract_payload=files_extract_payload,
        artifact_payloads=artifact_payloads,
        timeline_payload=timeline_payload,
        indicators_payload=indicators_payload,
    )
    return apply_report_disclosures(render_run_markdown_report(report_context), summary_payload)


# WHY: rows of evidence links the report shows; the carving output has all of them.
_SHOWN_LINKS = 200
_DOC_MATCH_LINE_RE = re.compile(r"^- 문서 키워드 일치: (\d+)$", re.MULTILINE)


def document_index_counts(documents: Mapping[str, object]) -> dict[str, object]:
    """Indexed / not-indexed document counts of ``disclosures.documents`` (D26 #6).

    ``indexed_count``: candidates whose text was extracted and indexed; ``not_indexed_count``:
    the rest, with ``not_indexed_status_counts`` (``binary-rejected``, ``encrypted``, ...) as the
    reasons. A summary without the per-status split falls back to the non-``ok`` statuses.
    """
    candidate_count = int(documents.get("candidate_count") or 0)
    status_counts = documents.get("text_status_counts") if isinstance(documents.get("text_status_counts"), Mapping) else {}
    indexed = documents.get("indexed_with_text_count")
    indexed_count = int(indexed) if isinstance(indexed, int) else int(status_counts.get("ok") or 0)
    reasons = documents.get("not_indexed_status_counts")
    if not isinstance(reasons, Mapping):
        reasons = {status: count for status, count in status_counts.items() if status != "ok"}
    return {
        "candidate_count": candidate_count,
        "indexed_count": indexed_count,
        "not_indexed_count": max(0, candidate_count - indexed_count),
        "not_indexed_status_counts": {str(status): int(count) for status, count in sorted(reasons.items()) if count},
        "match_count": int(documents.get("match_count") or 0),
    }


DOCUMENT_STATUS_TEXT = {
    "archive": "압축 파일",
    "audio": "음성",
    "binary-rejected": "비인쇄 문자 비율 초과",
    "database": "데이터베이스",
    "document": "설정·로그·마크업 파일",
    "email": "메일 보관 파일",
    "empty": "빈 첨부",
    "encrypted": "암호화",
    "error": "추출 실패",
    "executable": "실행 파일",
    "image": "이미지",
    "no-text": "본문 텍스트 없음",
    "other": "기타",
    "too-large": "크기 상한 초과",
    "unsupported": "지원하지 않는 형식",
    "video": "영상",
}


def attachment_and_archive_lines(documents: Mapping[str, object]) -> str:
    """Report lines for the mail attachments and the ZIP members, with what was not read (``""`` without either)."""

    def counts_text(counts: object) -> str:
        rows = counts.items() if isinstance(counts, Mapping) else ()
        return ", ".join(f"{DOCUMENT_STATUS_TEXT.get(str(name), name)} {count:,}" for name, count in rows)

    lines = ""
    attachments = documents.get("attachments")
    if isinstance(attachments, Mapping) and attachments.get("count"):
        unread = counts_text(attachments.get("not_indexed_status_counts"))
        missing = int(attachments["count"]) - int(attachments["indexed_count"])
        lines += (
            f"\n- 메일 첨부: {attachments['count']:,} (텍스트 색인 {attachments['indexed_count']:,},"
            f" 미색인 {missing:,}{f' [{unread}]' if unread else ''})"
        )
    archives = documents.get("archives")
    if isinstance(archives, Mapping) and archives.get("archive_count"):
        unread = counts_text(archives.get("unread_member_kind_counts"))
        lines += (
            f"\n- ZIP 파일: {archives['archive_count']:,} (안의 문서·메일 {archives['document_count']:,}개를 문서 후보에 포함,"
            f" 열지 못한 ZIP {archives['unreadable_count']:,}{f', 읽지 않은 항목 [{unread}]' if unread else ''})"
        )
    return lines


def _quoted_path(path: object) -> str:
    """A path as one JSON string on its line; a direction control is shown, so it cannot reverse the numbers behind it."""
    return visible_direction(json.dumps(path, ensure_ascii=False))


def apply_report_disclosures(markdown: str, summary_payload: Mapping[str, object]) -> str:
    """Insert the processing-limit section and fold the keyword-hit line into the document counts.

    The keyword-hit count is not a headline: the overview shows the scanned
    files, the document candidates, how many were indexed with text and why
    the others were not, with matches as a detail.
    """
    disclosures = summary_payload.get("disclosures") if isinstance(summary_payload.get("disclosures"), Mapping) else {}
    documents = disclosures.get("documents") if isinstance(disclosures.get("documents"), Mapping) else {}
    run_summary = summary_payload.get("summary") if isinstance(summary_payload.get("summary"), Mapping) else {}

    def doc_line(match: re.Match[str]) -> str:
        counts = document_index_counts(documents) if documents else None
        reasons = counts_text(counts["not_indexed_status_counts"], TEXT_STATUS_LABELS) if counts and counts["not_indexed_status_counts"] else ""
        scanned = f"- 스캔 파일: {run_summary['scanned_file_count']}\n" if "scanned_file_count" in run_summary else ""
        return (
            f"{scanned}- 문서 후보: {documents.get('candidate_count', '?')}"
            f" (텍스트 색인 {counts['indexed_count'] if counts else '?'},"
            f" 미색인 {counts['not_indexed_count'] if counts else '?'}{f' [{reasons}]' if reasons else ''},"
            f" 암호화 {documents.get('encrypted_count', '?')}, 키워드 일치 {match.group(1)})"
            f"{attachment_and_archive_lines(documents)}"
        )

    markdown = _DOC_MATCH_LINE_RE.sub(doc_line, markdown, count=1)
    section = build_disclosure_section(disclosures)
    for step in summary_payload.get("steps") or []:
        if isinstance(step, Mapping) and step.get("name") == "persist" and step.get("warning_messages"):
            section = section.rstrip("\n") + "\n" + "\n".join(f"- 케이스 DB: {markdown_line(message)}" for message in step["warning_messages"]) + "\n"
    plan_section = build_plan_section(summary_payload.get("plan"))
    if plan_section:
        section = section.rstrip("\n") + "\n\n" + plan_section
    carving = summary_payload.get("carving")
    if isinstance(carving, Mapping) and carving.get("skipped"):
        paths = [_quoted_path(row["path"]) for row in carving["skipped"]]
        section += "\n\n### 카빙에서 건너뛴 경로\n\n"
        section += "\n".join(f"    {path}" for path in paths) + "\n"
    if isinstance(carving, Mapping) and carving.get("partly_searched"):
        section += "\n\n### 카빙에서 일부만 본 파일\n\n"
        section += "\n".join(
            f"    {_quoted_path(row['path'])}: {row['size']:,}바이트 중 앞 {row['searched_bytes']:,}바이트"
            for row in carving["partly_searched"]
        ) + "\n"
    if isinstance(carving, Mapping) and carving.get("skipped_links"):
        links = carving["skipped_links"]
        section += f"\n\n### 카빙에서 따라가지 않은 링크 ({len(links):,}개)\n\n"
        section += "입력 폴더 밖을 가리켜 그 내용은 보지 않았습니다.\n\n"
        section += "\n".join(f"    {_quoted_path(path)}" for path in links[:_SHOWN_LINKS]) + "\n"
        if len(links) > _SHOWN_LINKS:
            section += f"    … 외 {len(links) - _SHOWN_LINKS:,}개(카빙 결과의 skipped_links)\n"
    anchor = "\n## 처리 설정"
    if anchor in markdown:
        return markdown.replace(anchor, "\n" + section + anchor, 1)
    return markdown.rstrip("\n") + "\n\n" + section


PLAN_STATUS_TEXT = {"skipped": "건너뜀", "cancelled": "취소", "partial": "일부 완료"}
PLAN_OUTCOME_TEXT = {"complete": "전부 완료", "partial": "부분 완료", "cancelled": "모두 취소", "failed": "실패"}
PLAN_OPTION_REASONS = frozenset({"옵션 꺼짐", "케이스 DB 꺼짐", "폴더 입력"})


def build_plan_section(plan: object) -> str:
    """"건너뛴·취소된 처리" section (plan P2 U-P2-6): every task the examiner skipped or cancelled."""
    if not isinstance(plan, Mapping):
        return ""
    rows: list[str] = []
    for group in plan.get("groups") or []:
        if not isinstance(group, Mapping):
            continue
        for task in group.get("tasks") or []:
            if not isinstance(task, Mapping):
                continue
            status = str(task.get("status") or "")
            if status not in PLAN_STATUS_TEXT or task.get("reason") in PLAN_OPTION_REASONS:
                continue
            requested = task.get("requested_by") if isinstance(task.get("requested_by"), Mapping) else {}
            who = f"{requested.get('actor', '')} · {requested.get('at', '')}" if requested else "-"
            rows_text = f"{int(task.get('artifact_count') or 0):,}" if status == "partial" else "-"
            rows.append(
                f"| {group.get('label')} | {task.get('label')} | {PLAN_STATUS_TEXT[status]} | {rows_text} |"
                f" {table_cell(str(task.get('reason') or ''))} | {table_cell(who)} |"
            )
    counts = plan.get("counts") if isinstance(plan.get("counts"), Mapping) else {}
    tasks = counts.get("tasks") if isinstance(counts.get("tasks"), Mapping) else {}
    outcome = str(plan.get("outcome") or "")
    if not rows and outcome in {"", "complete"}:
        return ""
    lines = [
        "## 건너뛴·취소된 처리",
        "",
        f"- 처리 결과: {PLAN_OUTCOME_TEXT.get(outcome, outcome or '-')}"
        f" (태스크 {tasks.get('total', 0)} · 완료 {tasks.get('completed', 0)} · 일부 {tasks.get('partial', 0)}"
        f" · 건너뜀 {tasks.get('skipped', 0)} · 취소 {tasks.get('cancelled', 0)} · 실패 {tasks.get('failed', 0)})",
        "- 일부 완료 태스크의 ‘남은 행’은 저장된 결과의 수입니다.",
        "",
    ]
    if rows:
        lines.extend(["| 그룹 | 태스크 | 상태 | 남은 행 | 사유 | 요청(누가·언제) |", "|---|---|---|---|---|---|", *rows, ""])
    return "\n".join(lines)


def build_disclosure_section(disclosures: Mapping[str, object]) -> str:
    lines = ["## 처리 한계·공개 사항", ""]
    timezone = disclosures.get("timezone") if isinstance(disclosures.get("timezone"), Mapping) else {}
    evidence_tz = timezone.get("evidence_timezone") if isinstance(timezone, Mapping) else None
    lines.append("- 시각 저장 기준: 오프셋이 확인된 시각은 UTC (ISO 8601, +00:00)")
    wall_clock_count = timezone.get("local_wall_clock_event_count") if isinstance(timezone, Mapping) else None
    if isinstance(wall_clock_count, int) and wall_clock_count:
        lines.append(
            f"- 시간대 미확정 현지 벽시계 시각 {wall_clock_count}건: 오프셋 없이 원문 그대로 저장 (UTC 아님, 타임라인 행마다 timezone 표시)"
        )
    if isinstance(evidence_tz, Mapping) and evidence_tz:
        lines.append(
            f"- 증거 시스템 시간대: {markdown_code(evidence_tz.get('name') or evidence_tz.get('label'))}"
            f" (UTC 오프셋 {evidence_tz.get('utc_offset') or evidence_tz.get('bias_minutes')}, 레지스트리 TimeZoneInformation)"
        )
    else:
        lines.append("- 증거 시스템 시간대: 레지스트리에서 확인되지 않음")
    lines.extend(f"- 이미지 추출: {markdown_line(item)}" for item in disclosures.get("image_extraction_notes") or ())
    note = str(disclosures.get("acquisition_copy_note") or "")
    if note:
        lines.append(f"- 취득 사본 시각: {note}")
    atime_note = str(disclosures.get("atime_note") or "")
    if atime_note:
        lines.append(f"- 마지막 접근 시각: {atime_note}")
    registry = disclosures.get("registry_context") if isinstance(disclosures.get("registry_context"), Mapping) else {}
    labels = {
        "computer_name": "컴퓨터 이름",
        "os_version": "OS 버전",
        "current_control_set": "현재 ControlSet",
        "last_shutdown_at": "마지막 종료 시각",
        "transaction_log_disclosures": "하이브 트랜잭션 로그",
        "cap_disclosure": "레지스트리 상한",
    }
    for key, label in labels.items():
        value = registry.get(key)
        if key == "os_version" and isinstance(value, Mapping) and value.get("product_name"):
            # WHY: provenance: runs made before os_name existed hold the registry's ProductName and build only.
            value = {**value, "os_name": windows_os_name(str(value["product_name"]), str(value.get("current_build") or ""))}
        if value not in (None, "", [], {}):
            lines.append(f"- {label}: {markdown_code(value)}")
    tools = disclosures.get("missing_tools") if isinstance(disclosures.get("missing_tools"), Mapping) else {}
    missing = [f"{name} — {info.get('note')}" for name, info in tools.items() if isinstance(info, Mapping) and not info.get("available")]
    if tools:
        lines.append("- 누락 도구: " + ("; ".join(missing) if missing else "없음"))
    else:
        lines.append("- 누락 도구: 알 수 없음(기록 없음)")
    caps = disclosures.get("caps") if isinstance(disclosures.get("caps"), Mapping) else {}
    if caps:
        lines.append("- 상한/절단 적용 단계 (결과가 전수가 아님):")
        for step, flags in caps.items():
            shown = ", ".join(markdown_code(item) for item in list(flags)[:8])
            more = f" 외 {len(flags) - 8}개" if len(flags) > 8 else ""
            lines.append(f"  - {step_text(step)}: {shown}{more}")
    elif "caps" in disclosures:
        lines.append("- 상한/절단 적용 단계: 없음")
    else:
        lines.append("- 상한/절단 적용 단계: 알 수 없음(기록 없음)")
    excluded = disclosures.get("timeline_excluded") if isinstance(disclosures.get("timeline_excluded"), Mapping) else {}
    if excluded:
        lines.append(
            f"- 타임라인 제외: 범위 밖 시각 {excluded.get('out_of_range', 0)}건, 중복 {excluded.get('duplicates', 0)}건,"
            f" 사본 시각만 있는 파일 {excluded.get('copy_time_candidates', 0)}건"
        )
        unmapped = excluded.get("unmapped_artifact_type_counts") if isinstance(excluded.get("unmapped_artifact_type_counts"), Mapping) else {}
        dropped = excluded.get("excluded_artifact_type_counts") if isinstance(excluded.get("excluded_artifact_type_counts"), Mapping) else {}

        def by_type(counts: Mapping[str, object]) -> str:
            total = sum(int(value or 0) for value in counts.values())
            return f"{total}건" + (f" ({', '.join(f'{name} {count}' for name, count in sorted(counts.items()))})" if counts else "")

        lines.append(
            f"- 타임라인 미반영 아티팩트 행: 매핑 없음 {by_type(unmapped)}, 설계상 제외 {by_type(dropped)}"
        )
    indicators = disclosures.get("indicators") if isinstance(disclosures.get("indicators"), Mapping) else {}
    if indicators:
        lines.append(
            f"- {indicators.get('display_label') or '지표'}: {indicators.get('rule_status_message') or ''}"
            f" (상한 전 {indicators.get('total_before_cap')}건, 절단 {yes_no(indicators.get('truncated'))})"
        )
        cap_policy = indicators.get("cap_policy") if isinstance(indicators.get("cap_policy"), Mapping) else {}
        if cap_policy.get("note"):
            lines.append(f"- 지표 상한: {cap_policy.get('note')}")
    files = disclosures.get("files") if isinstance(disclosures.get("files"), Mapping) else {}
    if files.get("excluded_file_count"):
        lines.append(
            f"- 파일 후보 제외: {files.get('excluded_file_count')}건 (사유: {counts_text(files.get('exclusion_reason_counts') or {}, SKIP_REASON_LABELS)};"
            f" 범주: {counts_text(files.get('excluded_category_counts') or {}, CATEGORY_LABELS)})"
        )
    documents = disclosures.get("documents") if isinstance(disclosures.get("documents"), Mapping) else {}
    if documents.get("text_status_counts"):
        lines.append(f"- 문서 텍스트 추출 상태: {counts_text(documents['text_status_counts'], TEXT_STATUS_LABELS)}")
    size_caps = documents.get("size_caps") if isinstance(documents.get("size_caps"), Mapping) else {}
    if size_caps.get("too_large_count") or size_caps.get("binary_rejected_count"):
        lines.append(f"- 문서 크기 상한: {size_caps.get('note')}")
    row_truncation = disclosures.get("input_row_truncation") if isinstance(disclosures.get("input_row_truncation"), Mapping) else {}
    if row_truncation.get("payload_truncated_rows") or row_truncation.get("preview_truncated_rows"):
        steps = ", ".join(step_text(name) for name in (row_truncation.get("by_step") or {}))
        lines.append(
            f"- 행 단위 절단: 원문 일부만 보존 {row_truncation.get('payload_truncated_rows', 0)}건,"
            f" 표시용 미리보기만 절단 {row_truncation.get('preview_truncated_rows', 0)}건 ({steps})"
        )
    for name, builds in (disclosures.get("reused_from_other_builds") or {}).items():
        shown = ", ".join(f"{str(build['package_source_sha256'])[:12]} (Python {build['python_version']})" if build["package_source_sha256"] else "기록 없음" for build in builds)
        lines.append(f"- `{name}`: 다른 빌드가 만든 산출물 재사용 — 만든 빌드 {shown}")
    notes = disclosures.get("collection_notes") if isinstance(disclosures.get("collection_notes"), Mapping) else {}
    for kind, items in notes.items():
        lines.append(f"- {step_text(kind)} 수집 메모: {'; '.join(markdown_line(item) for item in items)}")
    lines.append("")
    return "\n".join(lines)

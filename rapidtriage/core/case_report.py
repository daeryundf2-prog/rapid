from __future__ import annotations

import datetime as dt
import html
import json
import re
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from .audit import compute_sha256
from .filetime import LOCAL_TIMEZONE_LABELS
from .korean_report import TEMPLATE_ID as KOREAN_EXPERT_TEMPLATE_ID
from .korean_report import (
    TEMPLATE_LIMITS,
    TEMPLATE_NAME,
    TEMPLATE_SCOPE,
    build_korean_expert_report,
)
from .report_markdown import (
    CONTROL_PICTURES,
    MarkdownTable,
    inline_segments,
    markdown_blocks,
    markdown_code,
    markdown_text,
)
from .report_pdf import render_report_pdf
from .report_run_record import run_record_sections
from .report_text import (
    LEVEL_LABELS,
    MODE_LABELS,
    PROFILE_LABELS,
    REVIEW_LABELS,
    SOURCE_KIND_LABELS,
    STATUS_LABELS,
    event_text,
    label,
    step_text,
    yes_no,
)
from .reporting import cap_text, processing_warning_lines
from .submission import SKIP_REASON_LABELS

CASE_REPORT_EXPORTS = {
    "md": "rapidtriage-case-report.md",
    "html": "rapidtriage-case-report.html",
    "docx": "rapidtriage-case-report.docx",
    "pdf": "rapidtriage-case-report.pdf",
    "manifest": "rapidtriage-case-report.exports.json",
}
RUN_FOLDER_FILES = (
    ("rapidtriage-case.json", "검토/북마크/분류 기록"),
    ("rapidtriage-submission-manifest.json", "제출 후보 증거 해시 목록"),
    ("rapidtriage-submission-manifest.audit.json", "제출 해시 매니페스트 생성 감사 기록"),
    ("rapidtriage-run-report.md", "자동 분석 요약 보고서"),
)
DEFAULT_REPORT_TITLE = "디지털 증거 분석 보고서"
RUN_FOLDER_NOTE = "아래 파일은 처리 작업 폴더에 있으며 이 보고서에 포함되지 않음. 함께 제출하려면 따로 첨부해야 함."


def build_case_report_markdown(
    *,
    run_summary: Mapping[str, object],
    case_payload: Mapping[str, object],
    submission_manifest: Mapping[str, object],
    metadata: Mapping[str, object] | None = None,
    run_audit: Mapping[str, object] | None = None,
    attachments: Sequence[tuple[str, str]] = RUN_FOLDER_FILES,
    attachments_note: str = RUN_FOLDER_NOTE,
) -> str:
    """The report of one run in the template named by ``metadata``.

    ``run_audit`` (:func:`~rapidtriage.core.report_run_record.load_run_audit`) names the tool build,
    engines and source hashes; what neither it nor ``run_summary`` records is printed as unknown.
    ``attachments`` lists the files delivered or kept beside the report, ``attachments_note`` where."""
    metadata = metadata or {}
    case_title = str(metadata.get("title") or case_payload.get("title") or DEFAULT_REPORT_TITLE)
    case_id = str(metadata.get("case_number") or case_payload.get("case_id") or "")
    template = str(metadata.get("template") or "legal-handoff")
    if template == KOREAN_EXPERT_TEMPLATE_ID:
        return build_korean_expert_report(
            run_summary=run_summary,
            case_payload=case_payload,
            submission_manifest=submission_manifest,
            metadata=metadata,
            run_audit=run_audit,
        )
    investigator = str(metadata.get("investigator") or "")
    organization = str(metadata.get("organization") or "")
    requester = str(metadata.get("requester") or "")
    scope = str(metadata.get("scope") or "검토 대상으로 지정된 증거 파일과 Rapid 분석 산출물을 기준으로 작성함.")
    conclusion = str(metadata.get("conclusion") or "검토 결과와 증거 해시는 제4장과 제5장에 적음.")

    lines = [
        "# 디지털 포렌식 분석 보고서",
        "",
        f"> 보고서 양식: {template_name(template)}",
        f"> 담긴 내용: {template_scope(template)}",
        "",
        "## 1. 사건 정보",
        "",
        f"- 보고서 제목: {markdown_text(case_title)}",
        f"- 사건 번호: {markdown_text(case_id or '미기재')}",
        f"- 분석자: {markdown_text(investigator or '미기재')}",
        f"- 소속/기관: {markdown_text(organization or '미기재')}",
        f"- 의뢰자/의뢰기관: {markdown_text(requester or '미기재')}",
        f"- 생성 시각: {markdown_code(submission_manifest.get('generated_at', ''))}",
        "",
    ]

    if template == "hash-only":
        return build_hash_only_report(
            lines=lines,
            submission_manifest=submission_manifest,
            run_summary=run_summary,
            run_audit=run_audit,
        )

    if template == "executive-summary":
        lines.extend(
            [
                "## 요약",
                "",
                "검토를 거쳐 보고서에 넣기로 한 증거를 중심으로 정리함. 증거별 해시는 제5장에 있음.",
                "",
            ]
        )

    lines.extend(
        [
            "## 2. 분석 대상 및 범위",
            "",
            f"- 분석 모드: {coded(MODE_LABELS, run_summary.get('mode', ''))}",
            f"- 원본/분석 루트: {markdown_code(run_summary.get('root', ''))}",
            f"- 분석 범위 루트: {markdown_code(run_summary.get('scan_scope_root', ''))}",
            f"- 산출물 디렉터리: {markdown_code(run_summary.get('output_dir', ''))}",
            "",
            markdown_text(scope),
            "",
            "## 3. 분석 절차 요약",
            "",
        ]
    )

    if template == "executive-summary":
        lines.append("- 단계별 산출물 경로는 요약 보고서에서 생략함. 필요하면 기술 부록 양식으로 보고서를 만들어 확인해야 함.")
    else:
        _append_step_lines(lines, run_summary)
    lines.extend(run_record_sections(run_summary, run_audit, number="3"))

    lines.extend(
        [
            "",
            "## 4. 주요 검토 결과",
            "",
        ]
    )
    case_summary = case_payload.get("summary") if isinstance(case_payload.get("summary"), Mapping) else {}
    lines.extend(
        [
            f"- 검토 항목 수: {case_summary.get('bookmark_count', 0)}",
            f"- 보고서 포함 후보 수: {case_summary.get('report_item_count', 0)}",
            f"- 해시 산출 항목 수: {submission_manifest.get('summary', {}).get('hashed_item_count', 0)}",
            f"- 해시 산출 제외 항목 수: {submission_manifest.get('summary', {}).get('skipped_count', 0)}",
            "",
        ]
    )
    lines.extend(["### 검토한 지표(IOC)", ""])
    lines.extend(_review_pivot_lines(build_case_indicator_rows(case_payload), "- 검토한 지표 없음"))
    lines.extend(["### 검토한 파일 비교(A/B)", ""])
    lines.extend(_review_pivot_lines(build_case_compare_rows(case_payload), "- 검토한 파일 비교 없음"))

    lines.extend(["## 5. 제출 증거 및 해시값", ""])
    items = submission_manifest.get("items")
    if isinstance(items, list) and items:
        for index, item in enumerate(items, start=1):
            if not isinstance(item, Mapping):
                continue
            lines.extend(_evidence_item_lines(index, item))
    else:
        lines.append("- 제출 후보로 지정되어 해시 산출된 증거가 없음.")
        lines.append("")

    lines.extend(["## 6. 해시 산출 제외 항목", ""])
    lines.extend(_skipped_item_lines(submission_manifest))

    lines.extend(
        [
            "",
            "## 7. 결론 및 의견",
            "",
            markdown_text(conclusion),
            "",
            "## 8. 관련 산출물",
            "",
            attachments_note,
            "",
            *(f"- {markdown_code(name)}: {description}" for name, description in attachments),
            "",
        ]
    )
    if template == "technical-appendix":
        lines.extend(_technical_appendix_lines(run_summary))
    return "\n".join(lines)


def _append_step_lines(lines: list[str], run_summary: Mapping[str, object]) -> None:
    for step in run_summary.get("steps", []):
        if not isinstance(step, Mapping):
            continue
        # WHY: evidence (N4) of each step's own duration is its plan-derived duration_ms, reused as-is.
        duration_ms = step.get("duration_ms")
        duration_suffix = (
            f", 소요 {int(duration_ms) / 1000:.1f}초" if isinstance(duration_ms, int) else ""
        )
        output_suffix = f", 산출물 {markdown_code(step['output'])}" if step.get("output") else ""
        lines.append(
            f"- {step_text(step.get('name'))}: {markdown_text(label(STATUS_LABELS, step.get('status')))}"
            f"{output_suffix}{duration_suffix}"
        )
    if not any(isinstance(step, Mapping) for step in run_summary.get("steps", [])):
        lines.append("- 절차 정보 없음")


def _review_pivot_lines(rows: list[dict[str, object]], empty: str) -> list[str]:
    lines = [
        f"- {markdown_code(item.get('summary'))}: {markdown_text(label(REVIEW_LABELS, item.get('status')))},"
        f" 보고서 포함 {yes_no(item.get('include_in_report'))}, 태그 {markdown_text(item.get('tags') or '없음')},"
        f" 메모 {markdown_text(item.get('note') or '없음')}"
        for item in rows
    ]
    return [*(lines or [empty]), ""]


def _evidence_item_lines(index: int, item: Mapping[str, object]) -> list[str]:
    evidence = item.get("evidence") if isinstance(item.get("evidence"), Mapping) else {}
    hashes = evidence.get("hashes") if isinstance(evidence.get("hashes"), Mapping) else {}
    review = item.get("review") if isinstance(item.get("review"), Mapping) else {}
    source_hits = extract_source_hit_notes(str(item.get("note") or ""))
    lines = [
        f"### 5.{index}. {markdown_text(event_text(item.get('summary') or evidence.get('name') or '증거'))}",
        "",
        f"- 북마크 ID: {markdown_code(item.get('bookmark_id', ''))}",
        f"- 파일명: {markdown_code(evidence.get('name', ''))}",
        f"- 경로: {markdown_code(evidence.get('path', ''))}",
        *deleted_file_lines(evidence),
        f"- 크기: {evidence.get('size', 0)}바이트",
        *modified_time_lines(evidence),
        f"- 검토 상태: {markdown_text(label(REVIEW_LABELS, review.get('status') or 'unreviewed'))}",
        f"- 태그: {markdown_text(', '.join(str(tag) for tag in item.get('tags', [])) or '없음')}",
        f"- 분석자 메모: {markdown_text(item.get('note') or '없음')}",
    ]
    record_time_line = bookmark_record_time_line(item)
    if record_time_line:
        lines.append(record_time_line)
    if source_hits:
        lines.append("- 원문 검색에서 인용한 결과:")
        for hit in source_hits:
            lines.append(f"  - 인용: {markdown_text(hit.get('citation', ''))}")
            if hit.get("source_type"):
                lines.append(f"    - 검색 위치: {label(HIT_SOURCE_LABELS, hit.get('source_type'))}")
            if hit.get("structured_citation"):
                lines.append(f"    - 상세 인용: {markdown_text(hit.get('structured_citation'))}")
            if hit.get("source_locator"):
                lines.append(f"    - 원본 위치: {markdown_code(hit.get('source_locator'))}")
            if hit.get("matched_terms"):
                lines.append(f"    - 일치한 검색어: {markdown_text(hit.get('matched_terms'))}")
            if hit.get("result_hash"):
                lines.append(f"    - 결과 해시: {markdown_code(hit.get('result_hash'))}")
            if hit.get("snippet"):
                lines.append(f"    - 원문 일부: {markdown_text(hit.get('snippet'))}")
            if hit.get("review_hint"):
                lines.append(f"    - 확인할 점: {markdown_text(hit.get('review_hint'))}")
    lines.extend(
        [
            f"- MD5: {markdown_code(hashes.get('md5', ''))}",
            f"- SHA1: {markdown_code(hashes.get('sha1', ''))}",
            f"- SHA256: {markdown_code(hashes.get('sha256', ''))}",
            "",
        ]
    )
    return lines


def _skipped_item_lines(submission_manifest: Mapping[str, object]) -> list[str]:
    skipped = submission_manifest.get("skipped")
    if not isinstance(skipped, list) or not skipped:
        return ["- 없음"]
    return [
        f"- {markdown_code(item.get('path', ''))}: {markdown_text(label(SKIP_REASON_LABELS, item.get('reason', '')))}"
        for item in skipped
        if isinstance(item, Mapping)
    ]


def _technical_appendix_lines(run_summary: Mapping[str, object]) -> list[str]:
    processing = run_summary.get("processing") if isinstance(run_summary.get("processing"), Mapping) else {}
    source = run_summary.get("source") if isinstance(run_summary.get("source"), Mapping) else {}
    warnings = processing.get("warnings") if isinstance(processing.get("warnings"), list) else []
    caps = processing.get("caps") if isinstance(processing.get("caps"), Mapping) else {}
    lines = [
        "## 9. 기술 부록",
        "",
        f"- 처리 방식: {markdown_text(label(PROFILE_LABELS, processing.get('profile_label') or 'unknown'))}",
        f"- 처리 경고 수: {processing.get('warning_count', 0)}",
        f"- 가장 높은 경고 수준: {markdown_text(label(LEVEL_LABELS, processing.get('highest_warning_level', 'none')))}",
        f"- 추출 크기 상한: {cap_text(caps.get('max_extract_size_bytes'), '바이트')}",
        f"- 추출 파일 수 상한: {cap_text(caps.get('max_file_count'), '개')}",
        f"- 입력 종류: {markdown_text(label(SOURCE_KIND_LABELS, source.get('type') or '미기재'))}",
        f"- 입력 경로: {markdown_code(source.get('source_path', ''))}",
        f"- 분석 범위 루트: {markdown_code(run_summary.get('scan_scope_root', ''))}",
        "",
    ]
    if warnings:
        lines.extend(["### 9.1 처리 경고", "", *processing_warning_lines(warnings), ""])
    return lines


def bookmark_record_time_line(item: Mapping[str, object]) -> str:
    """The bookmarked row's own time with its record state (live vs recovered) next to it."""
    snapshot = item.get("snapshot") if isinstance(item.get("snapshot"), Mapping) else {}
    timestamp = str(snapshot.get("timestamp") or item.get("timestamp") or "")
    state = str(snapshot.get("record_state") or item.get("record_state") or "")
    if not timestamp and not state:
        return ""
    if not state:
        state_text = ""
    elif state == "live":
        state_text = " (레코드 상태: 활성)"
    else:
        state_text = f" (레코드 상태: 복원 후보 `{state}` — 활성 기록이 아니며 활성 합계에 넣지 않음)"
    return f"- 기록 시각: `{timestamp or '미상'}`{state_text}"


# WHY: which listing gave the run's recorded original mtime (submission evidence original_modified_at_origin), named so the timestamp's provenance is not mistaken.
MODIFIED_AT_ORIGIN_LABELS = {"filesystem": "원본 파일시스템", "listing": "이미지 목록(fls/MFT/FAT)"}


def deleted_file_lines(evidence: Mapping[str, object]) -> list[str]:
    """That the evidence file is a recovered deleted one, where it was, and what its content does not prove."""
    deleted = evidence.get("deleted_file")
    if not isinstance(deleted, Mapping):
        return []
    original = deleted.get("original_path")
    limits = " ".join(str(item) for item in deleted.get("limits") or ())
    return [
        "- 삭제 상태: 삭제된 파일을 복구한 사본",
        *([f"- 삭제 전 경로: {markdown_code(original)}"] if original else []),
        *([f"- 복구 한계: {markdown_text(limits)}"] if limits else []),
    ]


def modified_time_lines(evidence: Mapping[str, object]) -> list[str]:
    """The stat'd file's mtime under what was stat'd, then the run's recorded original mtime."""
    label = str(evidence.get("modified_at_label") or "파일 수정 시각")
    lines = [f"- {label}: {markdown_code(evidence.get('modified_at', ''))}"]
    original = evidence.get("original_modified_at")
    if original:
        origin = MODIFIED_AT_ORIGIN_LABELS.get(str(evidence.get("original_modified_at_origin") or ""))
        suffix = f" ({origin})" if origin else ""
        if evidence.get("original_modified_at_timezone") in LOCAL_TIMEZONE_LABELS:
            suffix += " (시간대 미확정: 오프셋 없는 현지 시각 원문)"
        lines.append(f"- 원본 수정 시각(런 기록): {markdown_code(original)}{suffix}")
    return lines


HIT_SOURCE_LABELS = {"docs-index": "문서 색인", "source-search": "원본 파일"}
TEMPLATES = {
    "executive-summary": ("요약 보고서", "검토를 마친 증거 중심. 단계별 산출물 경로는 생략함"),
    "legal-handoff": ("법률 검토용", "분석 절차와 증거 해시를 함께 담음. 원시 JSON은 싣지 않음"),
    "technical-appendix": ("기술 부록 포함", "법률 검토용 내용에 처리 상한, 경고, 입력 경로를 더함"),
    "hash-only": ("해시 목록", "제출 증거의 해시와 처리 기록만 담음. 분석 내용은 싣지 않음"),
}


REVIEW_DRAFT_LIMIT = "검토용 초안입니다. 내용과 시각, 해시를 확인하고 고친 뒤 제출하세요."


def report_templates() -> list[dict[str, object]]:
    """The report templates an examiner can pick, each with what it holds and its limits."""
    return [
        {"id": template, "name": name, "scope": scope, "limits": [REVIEW_DRAFT_LIMIT]}
        for template, (name, scope) in TEMPLATES.items()
    ] + [
        {
            "id": KOREAN_EXPERT_TEMPLATE_ID,
            "name": TEMPLATE_NAME,
            "scope": TEMPLATE_SCOPE,
            "limits": list(TEMPLATE_LIMITS),
        }
    ]


def template_name(template: str) -> str:
    return TEMPLATES[template][0] if template in TEMPLATES else markdown_code(template)


def template_scope(template: str) -> str:
    return TEMPLATES.get(template, TEMPLATES["legal-handoff"])[1]


def coded(table: Mapping[str, str], code: object) -> str:
    """The Korean label and the code; the code alone when it has no label."""
    shown = label(table, code)
    return markdown_code(code) if shown == str(code) else f"{shown} ({markdown_code(code)})"


_SOURCE_HIT_FIELDS = (
    ("snippet:", "snippet", 240),
    ("structured citation:", "structured_citation", 360),
    ("source locator:", "source_locator", 96),
    ("matched terms:", "matched_terms", 180),
    ("result hash:", "result_hash", 96),
    ("review hint:", "review_hint", 240),
)


def extract_source_hit_notes(note: str) -> list[dict[str, str]]:
    hits: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for line in note.splitlines():
        cleaned = line.strip()
        if cleaned.lower().startswith("current-file hit:") or cleaned.lower().startswith("docs-index hit:"):
            is_docs_index = cleaned.lower().startswith("docs-index hit:")
            prefix = r"^docs-index hit:\s*" if is_docs_index else r"^current-file hit:\s*"
            hit = re.sub(prefix, "", cleaned, flags=re.IGNORECASE)
            if hit:
                current = {"citation": hit, "source_type": "docs-index" if is_docs_index else "source-search"}
                hits.append(current)
            continue
        if not current or not cleaned:
            continue
        for prefix, field, limit in _SOURCE_HIT_FIELDS:
            if cleaned.lower().startswith(prefix):
                value = re.sub(rf"^{re.escape(prefix)}\s*", "", cleaned, flags=re.IGNORECASE)
                current[field] = trim_report_inline_text(value, limit=limit)
                break
        else:
            if "verify" in cleaned.lower() or "review" in cleaned.lower():
                current.setdefault("review_hint", trim_report_inline_text(cleaned))
    return hits


def trim_report_inline_text(value: str, *, limit: int = 240) -> str:
    normalized = re.sub(r"\s+", " ", str(value)).strip()
    if len(normalized) <= limit:
        return normalized
    return f"{normalized[: limit - 3]}..."


def build_case_indicator_rows(case_payload: Mapping[str, object], *, limit: int = 20) -> list[dict[str, object]]:
    return build_case_source_review_rows(case_payload, "indicators", limit=limit)


def build_case_compare_rows(case_payload: Mapping[str, object], *, limit: int = 20) -> list[dict[str, object]]:
    return build_case_source_review_rows(case_payload, "compare", limit=limit)


def build_case_source_review_rows(
    case_payload: Mapping[str, object],
    source_command: str,
    *,
    limit: int = 20,
) -> list[dict[str, object]]:
    bookmarks = case_payload.get("bookmarks")
    if not isinstance(bookmarks, list):
        return []
    rows: list[dict[str, object]] = []
    for bookmark in bookmarks:
        if not isinstance(bookmark, Mapping):
            continue
        reference = bookmark.get("reference") if isinstance(bookmark.get("reference"), Mapping) else {}
        if reference.get("command") != source_command:
            continue
        review = bookmark.get("review") if isinstance(bookmark.get("review"), Mapping) else {}
        rows.append(
            {
                "summary": str(bookmark.get("summary") or bookmark.get("bookmark_id") or source_command),
                "status": str(review.get("status") or "unreviewed"),
                "include_in_report": bool(review.get("include_in_report")),
                "tags": ", ".join(str(tag) for tag in bookmark.get("tags", []) if tag),
                "note": str(bookmark.get("note") or ""),
            }
        )
        if len(rows) >= limit:
            break
    return rows


def build_hash_only_report(
    *,
    lines: list[str],
    submission_manifest: Mapping[str, object],
    run_summary: Mapping[str, object],
    run_audit: Mapping[str, object] | None,
) -> str:
    lines.extend(["## 2. 제출 증거 해시 목록", ""])
    items = submission_manifest.get("items")
    if isinstance(items, list) and items:
        for index, item in enumerate(items, start=1):
            if not isinstance(item, Mapping):
                continue
            evidence = item.get("evidence") if isinstance(item.get("evidence"), Mapping) else {}
            hashes = evidence.get("hashes") if isinstance(evidence.get("hashes"), Mapping) else {}
            lines.extend(
                [
                    f"### 2.{index}. {markdown_text(event_text(item.get('summary') or evidence.get('name') or '증거'))}",
                    "",
                    f"- 경로: {markdown_code(evidence.get('path', ''))}",
                    f"- MD5: {markdown_code(hashes.get('md5', ''))}",
                    f"- SHA1: {markdown_code(hashes.get('sha1', ''))}",
                    f"- SHA256: {markdown_code(hashes.get('sha256', ''))}",
                    "",
                ]
            )
    else:
        lines.append("- 해시 산출된 제출 증거가 없음.")
        lines.append("")
    lines.extend(["## 3. 해시 산출 제외 항목", ""])
    lines.extend(_skipped_item_lines(submission_manifest))
    lines.extend(["", "## 4. 도구·원본·처리 기록"])
    lines.extend(run_record_sections(run_summary, run_audit, number="4"))
    return "\n".join(lines)


def write_case_report_exports(markdown: str, markdown_path: Path, *, generated_by: str | None = None) -> dict[str, str]:
    """Write markdown plus portable HTML, DOCX, PDF, and hash manifest variants.

    ``generated_by`` (the web server's actor) is recorded in the hash manifest."""
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    paths = case_report_export_paths(markdown_path)
    for variant in ("md", "html", "docx", "pdf"):
        write_case_report_variant(markdown, paths[variant], variant)
    manifest = build_case_report_export_manifest(paths)
    if generated_by:
        manifest["generated_by"] = generated_by
    paths["manifest"].write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {key: str(path) for key, path in paths.items()}


def write_case_report_variant(markdown: str, path: Path, variant: str) -> None:
    if variant == "md":
        path.write_text(markdown, encoding="utf-8")
    elif variant == "html":
        path.write_text(render_case_report_html(markdown), encoding="utf-8")
    elif variant == "docx":
        write_case_report_docx(markdown, path)
    elif variant == "pdf":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(render_report_pdf(markdown))
    else:
        raise ValueError(f"Unsupported case report variant: {variant}")


def case_report_export_paths(markdown_path: Path) -> dict[str, Path]:
    base_dir = markdown_path.parent
    return {
        "md": markdown_path,
        "html": base_dir / CASE_REPORT_EXPORTS["html"],
        "docx": base_dir / CASE_REPORT_EXPORTS["docx"],
        "pdf": base_dir / CASE_REPORT_EXPORTS["pdf"],
        "manifest": base_dir / CASE_REPORT_EXPORTS["manifest"],
    }


def build_case_report_export_manifest(paths: Mapping[str, Path]) -> dict[str, object]:
    files: dict[str, object] = {}
    for format_name in ("md", "html", "docx", "pdf"):
        path = paths[format_name]
        files[format_name] = {
            "path": str(path),
            "filename": path.name,
            "size": path.stat().st_size,
            "sha256": compute_sha256(path),
        }
    return {
        "command": "case-report.exports",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "formats": list(files),
        "security": {
            "html_escaped": True,
            "xml_escaped": True,
            "pdf_hex_encoded": True,
            "content_security_policy": report_export_csp(),
        },
        "files": files,
    }


def render_case_report_html(markdown: str) -> str:
    title = DEFAULT_REPORT_TITLE
    body: list[str] = []
    in_list = False
    in_code = False
    code_lines: list[str] = []

    for block in markdown_blocks(markdown):
        if isinstance(block, MarkdownTable):
            in_list = close_list(body, in_list)
            body.extend(html_table_lines(block))
            continue
        line = block.rstrip()
        stripped = line.strip()
        if stripped.startswith("```"):
            if in_code:
                body.append(f"<pre><code>{html.escape(chr(10).join(code_lines))}</code></pre>")
                code_lines = []
                in_code = False
            else:
                in_list = close_list(body, in_list)
                in_code = True
            continue
        if in_code:
            code_lines.append(line)
            continue
        if not stripped:
            in_list = close_list(body, in_list)
            continue
        if stripped.startswith("# "):
            in_list = close_list(body, in_list)
            title = strip_markdown_inline(stripped[2:])
            body.append(f"<h1>{html.escape(title)}</h1>")
        elif stripped.startswith("## "):
            in_list = close_list(body, in_list)
            body.append(f"<h2>{html.escape(strip_markdown_inline(stripped[3:]))}</h2>")
        elif stripped.startswith("### "):
            in_list = close_list(body, in_list)
            body.append(f"<h3>{html.escape(strip_markdown_inline(stripped[4:]))}</h3>")
        elif stripped.startswith("- "):
            if not in_list:
                body.append("<ul>")
                in_list = True
            body.append(f"<li>{render_inline_markdown(stripped[2:])}</li>")
        elif stripped.startswith("> "):
            in_list = close_list(body, in_list)
            body.append(f"<blockquote>{render_inline_markdown(stripped[2:])}</blockquote>")
        else:
            in_list = close_list(body, in_list)
            body.append(f"<p>{render_inline_markdown(stripped)}</p>")
    if in_code:
        body.append(f"<pre><code>{html.escape(chr(10).join(code_lines))}</code></pre>")
    close_list(body, in_list)
    return "\n".join(
        [
            "<!doctype html>",
            '<html lang="ko">',
            "<head>",
            '<meta charset="utf-8" />',
            '<meta name="viewport" content="width=device-width, initial-scale=1" />',
            '<meta name="referrer" content="no-referrer" />',
            f'<meta http-equiv="Content-Security-Policy" content="{html.escape(report_export_csp(), quote=True)}" />',
            f"<title>{html.escape(title)}</title>",
            "<style>",
            "body{margin:0;background:#f4efe6;color:#1d2528;font:16px/1.65 'Noto Serif KR','Apple SD Gothic Neo',Georgia,serif}",
            "main{max-width:980px;margin:32px auto;padding:36px;background:#fff;border:1px solid #dccfbd;border-radius:16px;box-shadow:0 18px 48px rgba(32,28,20,.08)}",
            "h1,h2,h3{line-height:1.25;color:#162326}h1{font-size:2rem;margin-top:0}h2{margin-top:2rem;border-bottom:1px solid #eadfce;padding-bottom:.35rem}",
            "blockquote{margin:1rem 0;padding:.75rem 1rem;border-left:4px solid #9f7b4d;background:#faf6ef}",
            "code{background:#f4efe6;padding:.1rem .3rem;border-radius:4px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#162326;color:#f6efe1;padding:1rem;border-radius:10px}",
            "li{margin:.25rem 0;overflow-wrap:anywhere}ul{padding-left:1.35rem}",
            "table{width:100%;border-collapse:collapse;margin:1rem 0;font-size:.92rem}th,td{border:1px solid #cfc3b1;padding:.4rem .55rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#f4efe6;overflow-wrap:normal;word-break:keep-all}",
            ".meta{margin-bottom:1.5rem;color:#5b645f;font-size:.92rem}",
            "</style>",
            "</head>",
            "<body><main>",
            '<p class="meta">Rapid로 만든 보고서입니다. 법원·수사기관에 제출하기 전에 원본 증거와 해시를 대조하십시오.</p>',
            *body,
            "</main></body></html>",
            "",
        ]
    )


def html_table_lines(table: MarkdownTable) -> list[str]:
    head = "".join(f"<th>{render_inline_markdown(cell)}</th>" for cell in table.header)
    return [
        "<table>",
        f"<thead><tr>{head}</tr></thead>",
        "<tbody>",
        *("<tr>" + "".join(f"<td>{render_inline_markdown(cell)}</td>" for cell in row) + "</tr>" for row in table.rows),
        "</tbody>",
        "</table>",
    ]


def report_export_csp() -> str:
    return "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"


def close_list(body: list[str], in_list: bool) -> bool:
    if in_list:
        body.append("</ul>")
    return False


def render_inline_markdown(value: str) -> str:
    return "".join(
        html.escape(text) if kind == "text" else f"<{kind}>{html.escape(text)}</{kind}>"
        for kind, text in inline_segments(value)
    )


def strip_markdown_inline(value: str) -> str:
    return "".join(text for _kind, text in inline_segments(value)).strip()


def write_case_report_docx(markdown: str, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    members = (
        ("[Content_Types].xml", DOCX_CONTENT_TYPES),
        ("_rels/.rels", DOCX_RELS),
        ("docProps/core.xml", docx_core_properties()),
        ("docProps/app.xml", DOCX_APP_PROPERTIES),
        ("word/document.xml", docx_document_xml(markdown)),
    )
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in members:
            # WHY: a missing export can be restored without changing its recorded SHA-256 only
            # if DOCX member metadata does not depend on the time or platform of the re-export.
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            archive.writestr(info, content, compress_type=zipfile.ZIP_DEFLATED)


def docx_document_xml(markdown: str) -> str:
    paragraphs: list[str] = []
    for block in markdown_blocks(markdown):
        if isinstance(block, MarkdownTable):
            paragraphs.append(docx_table(block))
            continue
        line = block.strip()
        if not line:
            paragraphs.append("<w:p/>")
            continue
        kind = "body"
        if line.startswith("# "):
            kind = "title"
            line = line[2:].strip()
        elif line.startswith("## "):
            kind = "heading1"
            line = line[3:].strip()
        elif line.startswith("### "):
            kind = "heading2"
            line = line[4:].strip()
        elif line.startswith("- "):
            kind = "bullet"
            line = "• " + line[2:].strip()
        elif line.startswith("> "):
            kind = "quote"
            line = line[2:].strip()
        paragraphs.append(docx_paragraph(strip_markdown_inline(line), kind))
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body>"
        + "".join(paragraphs)
        + '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440"/></w:sectPr>'
        "</w:body></w:document>"
    )


# WHY: XML 1.0 forbids C0 controls other than tab, LF and CR, and Word refuses a document.xml that carries
# one. Evidence names keep them visible as control pictures, as markdown_code does, instead of dropping them.
DOCX_CONTROL_PICTURES = {code: picture for code, picture in CONTROL_PICTURES.items() if code < 0x20 and code not in (0x09, 0x0A, 0x0D)}


DOCX_TEXT_WIDTH = 9026


def docx_table(table: MarkdownTable) -> str:
    """A bordered fixed-layout table as wide as the text area; the header row repeats on every page."""
    longest = [max(4, *(len(strip_markdown_inline(cell)) for cell in column)) for column in zip(table.header, *table.rows, strict=True)]
    weights = [min(length, 40) for length in longest]
    widths = [DOCX_TEXT_WIDTH * weight // sum(weights) for weight in weights]
    borders = "".join(
        f'<w:{edge} w:val="single" w:sz="4" w:space="0" w:color="808080"/>'
        for edge in ("top", "left", "bottom", "right", "insideH", "insideV")
    )

    def row(cells: tuple[str, ...], *, header: bool) -> str:
        return (
            f'<w:tr>{"<w:trPr><w:tblHeader/></w:trPr>" if header else ""}'
            + "".join(
                f'<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/></w:tcPr>'
                f'{docx_paragraph(strip_markdown_inline(cell), "table-header" if header else "table")}</w:tc>'
                for cell, width in zip(cells, widths, strict=True)
            )
            + "</w:tr>"
        )

    return (
        f'<w:tbl><w:tblPr><w:tblW w:w="{sum(widths)}" w:type="dxa"/><w:tblBorders>{borders}</w:tblBorders>'
        '<w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>'
        + "".join(f'<w:gridCol w:w="{width}"/>' for width in widths)
        + "</w:tblGrid>"
        + row(table.header, header=True)
        + "".join(row(cells, header=False) for cells in table.rows)
        + "</w:tbl>"
    )


def docx_paragraph(text: str, kind: str) -> str:
    sizes = {"title": "36", "heading1": "28", "heading2": "24", "quote": "22", "body": "21", "bullet": "21", "table": "18", "table-header": "18"}
    bold = kind in {"title", "heading1", "heading2", "table-header"}
    italic = kind == "quote"
    indent = '<w:ind w:left="360" w:hanging="180"/>' if kind == "bullet" else ""
    spacing = f'<w:spacing w:after="{40 if kind.startswith("table") else 160}"/>'
    run_props = f'<w:rPr>{"<w:b/>" if bold else ""}{"<w:i/>" if italic else ""}<w:sz w:val="{sizes.get(kind, "21")}"/></w:rPr>'
    safe_text = text.translate(DOCX_CONTROL_PICTURES)
    return (
        f"<w:p><w:pPr>{spacing}{indent}</w:pPr><w:r>{run_props}"
        f'<w:t xml:space="preserve">{xml_escape(safe_text)}</w:t></w:r></w:p>'
    )


def docx_core_properties() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" '
        'xmlns:dcterms="http://purl.org/dc/terms/" '
        'xmlns:dcmitype="http://purl.org/dc/dcmitype/" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        "<dc:title>디지털 포렌식 분석 보고서</dc:title>"
        "<dc:creator>Rapid</dc:creator>"
        "<cp:lastModifiedBy>Rapid</cp:lastModifiedBy>"
        "</cp:coreProperties>"
    )


DOCX_CONTENT_TYPES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>
"""


DOCX_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>
"""


DOCX_APP_PROPERTIES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">
  <Application>Rapid</Application>
</Properties>
"""

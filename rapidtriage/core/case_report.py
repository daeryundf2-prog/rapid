from __future__ import annotations

import datetime as dt
import hashlib
import html
import io
import re
import unicodedata
import zipfile
from collections.abc import Mapping
from functools import cache
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from .atomic_files import atomic_write_bytes, atomic_write_json, atomic_write_text
from .json_safe import escape_lone_surrogates
from .korean_report import TEMPLATE_ID as KOREAN_EXPERT_TEMPLATE_ID
from .korean_report import build_korean_expert_report
from .pdf_cid import collection_text
from .report_markdown import (
    CONTROL_PICTURES,
    inline_segments,
    markdown_code,
    markdown_line,
    markdown_note,
    markdown_text,
)

CASE_REPORT_EXPORTS = {
    "md": "rapidtriage-case-report.md",
    "html": "rapidtriage-case-report.html",
    "docx": "rapidtriage-case-report.docx",
    "pdf": "rapidtriage-case-report.pdf",
    "manifest": "rapidtriage-case-report.exports.json",
}


def build_case_report_markdown(
    *,
    run_summary: Mapping[str, object],
    case_payload: Mapping[str, object],
    submission_manifest: Mapping[str, object],
    metadata: Mapping[str, object] | None = None,
) -> str:
    metadata = metadata or {}
    case_title = str(metadata.get("title") or case_payload.get("title") or "rapidtriage case report")
    case_id = str(metadata.get("case_number") or case_payload.get("case_id") or "")
    template = str(metadata.get("template") or "legal-handoff")
    if template == KOREAN_EXPERT_TEMPLATE_ID:
        return build_korean_expert_report(
            run_summary=run_summary,
            case_payload=case_payload,
            submission_manifest=submission_manifest,
            metadata=metadata,
        )
    investigator = str(metadata.get("investigator") or "")
    organization = str(metadata.get("organization") or "")
    requester = str(metadata.get("requester") or "")
    scope = str(metadata.get("scope") or "검토 대상으로 지정된 증거 파일과 rapidtriage 분석 산출물을 기준으로 작성함.")
    conclusion = str(metadata.get("conclusion") or "검토 결과 및 증거 해시는 아래 항목과 같음.")

    lines = [
        "# 디지털 포렌식 분석 보고서",
        "",
        f"> Report template: {markdown_code(template)}",
        f"> Noise policy: {template_noise_policy(template)}",
        "",
        "## 1. 사건 정보",
        "",
        f"- 보고서 제목: {markdown_line(case_title)}",
        f"- 사건 번호: {markdown_line(case_id or '미기재')}",
        f"- 분석자: {markdown_line(investigator or '미기재')}",
        f"- 소속/기관: {markdown_line(organization or '미기재')}",
        f"- 의뢰자/의뢰기관: {markdown_line(requester or '미기재')}",
        f"- 생성 시각: {markdown_code(submission_manifest.get('generated_at', ''))}",
        "",
    ]

    if template == "hash-only":
        return build_hash_only_report(
            lines=lines,
            submission_manifest=submission_manifest,
        )

    if template == "executive-summary":
        lines.extend(
            [
                "## Executive summary",
                "",
                "This report highlights reviewed evidence selected for decision-makers. Technical hash details remain attached to each evidence item.",
                "",
            ]
        )

    lines.extend(
        [
            "## 2. 분석 대상 및 범위",
            "",
            f"- 분석 모드: {markdown_code(run_summary.get('mode') or '미기재')}",
            f"- 원본/분석 루트: {markdown_code(run_summary.get('root') or '미기재')}",
            f"- 분석 범위 루트: {markdown_code(run_summary.get('scan_scope_root') or '미기재')}",
            f"- 산출물 디렉터리: {markdown_code(run_summary.get('output_dir') or '미기재')}",
            "",
            markdown_text(scope),
            "",
            "## 3. 분석 절차 요약",
            "",
        ]
    )

    if template == "executive-summary":
        lines.append("- 상세 parser/output 경로는 executive summary에서 생략함. 필요 시 technical appendix 템플릿을 생성해 검증한다.")
    else:
        for step in run_summary.get("steps", []):
            if not isinstance(step, Mapping):
                continue
            # WHY: evidence (N4) of each step's own duration is its plan-derived duration_ms, reused as-is.
            duration_ms = step.get("duration_ms")
            duration_suffix = (
                f", 소요={int(duration_ms) / 1000:.1f}s" if isinstance(duration_ms, int) else ""
            )
            lines.append(
                f"- {markdown_code(step.get('name'))}: {markdown_line(step.get('status'))} "
                f"(output={markdown_code(step.get('output', ''))}{duration_suffix})"
            )
        if not any(line.startswith("- `") for line in lines[-20:]):
            lines.append("- 절차 정보 없음")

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
    lines.extend(["### IOC/Indicator review pivots", ""])
    lines.extend(review_pivot_lines(build_case_indicator_rows(case_payload, limit=None)))
    lines.append("")

    lines.extend(["### A/B compare review pivots", ""])
    lines.extend(review_pivot_lines(build_case_compare_rows(case_payload, limit=None), kind="compare"))
    lines.append("")

    lines.extend(["## 5. 제출 증거 및 해시값", ""])
    items = submission_manifest.get("items")
    if isinstance(items, list) and items:
        for index, item in enumerate(items, start=1):
            if not isinstance(item, Mapping):
                continue
            evidence = item.get("evidence") if isinstance(item.get("evidence"), Mapping) else {}
            hashes = evidence.get("hashes") if isinstance(evidence.get("hashes"), Mapping) else {}
            review = item.get("review") if isinstance(item.get("review"), Mapping) else {}
            source_hits = extract_source_hit_notes(str(item.get("note") or ""))
            lines.extend(
                [
                    f"### 5.{index}. {markdown_line(item.get('summary') or evidence.get('name') or 'Evidence')}",
                    "",
                    f"- 북마크 ID: {markdown_code(item.get('bookmark_id', ''))}",
                    f"- 파일명: {markdown_code(evidence.get('name', ''))}",
                    f"- 경로: {markdown_code(evidence.get('path', ''))}",
                    f"- 크기: {evidence.get('size', 0)} bytes",
                    *modified_time_lines(evidence),
                    f"- 검토 상태: {markdown_code(review.get('status', ''))}",
                    f"- 태그: {markdown_line(', '.join(str(tag) for tag in item.get('tags', [])) or '없음')}",
                    *markdown_note("분석자 메모", item.get("note") or "없음"),
                ]
            )
            record_time_line = bookmark_record_time_line(item)
            if record_time_line:
                lines.append(record_time_line)
            if source_hits:
                lines.append("- Source-search cited hits:")
                for hit in source_hits:
                    lines.append(f"  - Citation: {markdown_line(hit.get('citation', ''))}")
                    if hit.get("source_type"):
                        lines.append(f"    - Source type: {markdown_code(hit.get('source_type'))}")
                    if hit.get("structured_citation"):
                        lines.append(f"    - Structured citation: {markdown_text(hit.get('structured_citation'))}")
                    if hit.get("source_locator"):
                        lines.append(f"    - Source locator: {markdown_code(hit.get('source_locator'))}")
                    if hit.get("matched_terms"):
                        lines.append(f"    - Matched terms: {markdown_text(hit.get('matched_terms'))}")
                    if hit.get("result_hash"):
                        lines.append(f"    - Result hash: {markdown_code(hit.get('result_hash'))}")
                    if hit.get("snippet"):
                        lines.append(f"    - Snippet: {markdown_text(hit.get('snippet'))}")
                    if hit.get("review_hint"):
                        lines.append(f"    - Review hint: {markdown_text(hit.get('review_hint'))}")
            lines.extend(
                [
                    f"- MD5: {markdown_code(hashes.get('md5', ''))}",
                    f"- SHA1: {markdown_code(hashes.get('sha1', ''))}",
                    f"- SHA256: {markdown_code(hashes.get('sha256', ''))}",
                    "",
                ]
            )
    else:
        lines.append("- 제출 후보로 지정되어 해시 산출된 증거가 없음.")
        lines.append("")

    skipped = submission_manifest.get("skipped")
    lines.extend(["## 6. 해시 산출 제외 항목", ""])
    if isinstance(skipped, list) and skipped:
        for item in skipped:
            if isinstance(item, Mapping):
                lines.append(f"- {markdown_code(item.get('path', ''))}: {markdown_line(item.get('reason', ''))}")
    else:
        lines.append("- 없음")

    lines.extend(
        [
            "",
            "## 7. 결론 및 의견",
            "",
            markdown_text(conclusion),
            "",
            "## 8. 첨부 산출물",
            "",
            "- `rapidtriage-case.json`: 검토/북마크/분류 기록",
            "- `rapidtriage-submission-manifest.json`: 제출 후보 증거 해시 목록",
            "- `rapidtriage-submission-manifest.audit.json`: 제출 해시 매니페스트 생성 감사 기록",
            "- `rapidtriage-run-report.md`: 자동 분석 요약 보고서",
            "",
        ]
    )
    if template == "technical-appendix":
        processing = run_summary.get("processing") if isinstance(run_summary.get("processing"), Mapping) else {}
        source = run_summary.get("source") if isinstance(run_summary.get("source"), Mapping) else {}
        warnings = processing.get("warnings") if isinstance(processing.get("warnings"), list) else []
        caps = processing.get("caps") if isinstance(processing.get("caps"), Mapping) else {}
        lines.extend(
            [
                "## 9. Technical appendix",
                "",
                f"- Processing profile: {markdown_code(processing.get('profile_label', ''))}",
                f"- Processing warning count: {processing.get('warning_count', 0)}",
                f"- Highest warning level: {markdown_code(processing.get('highest_warning_level', 'none'))}",
                f"- Max extract bytes: {markdown_code(caps.get('max_extract_size_bytes', 0))}",
                f"- Max extract files: {markdown_code(caps.get('max_file_count', 0))}",
                f"- Source kind: {markdown_code(source.get('kind', ''))}",
                f"- Source path: {markdown_code(source.get('source_path', ''))}",
                f"- Scan scope root: {markdown_code(run_summary.get('scan_scope_root', ''))}",
                "",
            ]
        )
        if warnings:
            lines.extend(["### 9.1 Processing warnings", ""])
            for item in warnings[:20]:
                if isinstance(item, Mapping):
                    lines.append(
                        f"- {markdown_code(item.get('step', ''))} [{markdown_line(item.get('level', ''))}]: "
                        f"{markdown_line(item.get('message', ''))}"
                    )
            if len(warnings) > 20:
                lines.append(f"- 전체 {len(warnings)}건 중 처음 20건만 표시함.")
            lines.append("")
    return "\n".join(lines)


REPORT_PIVOT_ROWS = 20


def review_pivot_lines(rows: list[dict[str, object]], *, kind: str = "indicator") -> list[str]:
    """The first :data:`REPORT_PIVOT_ROWS` rows as list items, and how many more there are."""
    if not rows:
        return [f"- 저장된 {kind} 리뷰 항목 없음."]
    lines = [
        f"- {markdown_code(item.get('summary'))} status={markdown_code(item.get('status'))}"
        f" report={item.get('include_in_report')} tags={markdown_line(item.get('tags') or '없음')}"
        f" note={markdown_line(item.get('note') or '없음')}"
        for item in rows[:REPORT_PIVOT_ROWS]
    ]
    if len(rows) > REPORT_PIVOT_ROWS:
        lines.append(f"- 전체 {len(rows)}건 중 처음 {REPORT_PIVOT_ROWS}건만 표시함. 나머지는 검토 기록에 있음.")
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
        state_text = f" (레코드 상태: 복원 후보 {markdown_code(state)} — 활성 기록이 아니며 활성 합계에 넣지 않음)"
    return f"- 기록 시각: {markdown_code(timestamp or '미상')}{state_text}"


# WHY: which listing gave the run's recorded original mtime (submission evidence original_modified_at_origin), named so the timestamp's provenance is not mistaken.
MODIFIED_AT_ORIGIN_LABELS = {"filesystem": "원본 파일시스템", "listing": "이미지 목록(fls/MFT)"}


def modified_time_lines(evidence: Mapping[str, object]) -> list[str]:
    """The stat'd file's mtime under what was stat'd, then the run's recorded original mtime."""
    label = str(evidence.get("modified_at_label") or "파일 수정 시각")
    lines = [f"- {label}: {markdown_code(evidence.get('modified_at', ''))}"]
    original = evidence.get("original_modified_at")
    if original:
        origin = MODIFIED_AT_ORIGIN_LABELS.get(str(evidence.get("original_modified_at_origin") or ""))
        suffix = f" ({origin})" if origin else ""
        lines.append(f"- 원본 수정 시각(런 기록): {markdown_code(original)}{suffix}")
    return lines


def template_noise_policy(template: str) -> str:
    policies = {
        "executive-summary": "decision-maker view; parser paths and low-level step output are intentionally summarized.",
        "legal-handoff": "balanced handoff; includes procedure and evidence hashes while avoiding raw JSON dumps.",
        "technical-appendix": "fuller technical appendix; includes processing caps, warnings, source path, and parser context.",
        "hash-only": "hash appendix only; omits narrative analysis and most metadata.",
        "korean-expert": "court-submission draft; 감정서 structure with CoC, tool validation, legal checklist, and limitations.",
    }
    return policies.get(template, policies["legal-handoff"])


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
        if cleaned.lower().startswith("snippet:"):
            current["snippet"] = trim_report_inline_text(
                re.sub(r"^snippet:\s*", "", cleaned, flags=re.IGNORECASE)
            )
            continue
        if cleaned.lower().startswith("structured citation:"):
            current["structured_citation"] = trim_report_inline_text(
                re.sub(r"^structured citation:\s*", "", cleaned, flags=re.IGNORECASE),
                limit=360,
            )
            continue
        if cleaned.lower().startswith("source locator:"):
            current["source_locator"] = trim_report_inline_text(
                re.sub(r"^source locator:\s*", "", cleaned, flags=re.IGNORECASE),
                limit=96,
            )
            continue
        if cleaned.lower().startswith("matched terms:"):
            current["matched_terms"] = trim_report_inline_text(
                re.sub(r"^matched terms:\s*", "", cleaned, flags=re.IGNORECASE),
                limit=180,
            )
            continue
        if cleaned.lower().startswith("result hash:"):
            current["result_hash"] = trim_report_inline_text(
                re.sub(r"^result hash:\s*", "", cleaned, flags=re.IGNORECASE),
                limit=96,
            )
            continue
        if cleaned.lower().startswith("review hint:"):
            current["review_hint"] = trim_report_inline_text(
                re.sub(r"^review hint:\s*", "", cleaned, flags=re.IGNORECASE)
            )
            continue
        if "verify" in cleaned.lower() or "review" in cleaned.lower():
            current.setdefault("review_hint", trim_report_inline_text(cleaned))
    return hits


def trim_report_inline_text(value: str, *, limit: int = 240) -> str:
    normalized = re.sub(r"\s+", " ", str(value)).strip()
    if len(normalized) <= limit:
        return normalized
    return f"{normalized[: limit - 3]}..."


def build_case_indicator_rows(case_payload: Mapping[str, object], *, limit: int | None = 20) -> list[dict[str, object]]:
    return build_case_source_review_rows(case_payload, "indicators", limit=limit)


def build_case_compare_rows(case_payload: Mapping[str, object], *, limit: int | None = 20) -> list[dict[str, object]]:
    return build_case_source_review_rows(case_payload, "compare", limit=limit)


def build_case_source_review_rows(
    case_payload: Mapping[str, object],
    source_command: str,
    *,
    limit: int | None = 20,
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
        if limit is not None and len(rows) >= limit:
            break
    return rows


def build_hash_only_report(
    *,
    lines: list[str],
    submission_manifest: Mapping[str, object],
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
                    f"### 2.{index}. {markdown_line(item.get('summary') or evidence.get('name') or 'Evidence')}",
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
    skipped = submission_manifest.get("skipped")
    lines.extend(["## 3. 해시 산출 제외 항목", ""])
    if isinstance(skipped, list) and skipped:
        for item in skipped:
            if isinstance(item, Mapping):
                lines.append(f"- {markdown_code(item.get('path', ''))}: {markdown_line(item.get('reason', ''))}")
    else:
        lines.append("- 없음")
    lines.append("")
    return "\n".join(lines)


def write_case_report_exports(markdown: str, markdown_path: Path, *, generated_by: str | None = None) -> dict[str, str]:
    """Write markdown plus portable HTML, DOCX, PDF, and hash manifest variants.

    ``generated_by`` (the web server's actor) is recorded in the hash manifest."""
    # WHY: UTF-8 cannot hold a lone surrogate of an evidence file name; the exports write its \udXXX text.
    markdown = str(escape_lone_surrogates(markdown)[0])
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    paths = case_report_export_paths(markdown_path)
    for variant in ("md", "html", "docx", "pdf"):
        write_case_report_variant(markdown, paths[variant], variant)
    manifest = build_case_report_export_manifest(paths)
    if generated_by:
        manifest["generated_by"] = generated_by
    atomic_write_json(paths["manifest"], manifest)
    return {key: str(path) for key, path in paths.items()}


def write_case_report_variant(markdown: str, path: Path, variant: str) -> None:
    """Replace one export of the report atomically (a crash mid-write never leaves a partial export)."""
    if variant == "md":
        atomic_write_text(path, markdown)
    elif variant == "html":
        atomic_write_text(path, render_case_report_html(markdown))
    elif variant == "docx":
        write_case_report_docx(markdown, path)
    elif variant == "pdf":
        write_case_report_pdf(markdown, path)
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
            "sha256": hash_path(path),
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


def hash_path(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def render_case_report_html(markdown: str) -> str:
    title = "Rapid Case Report"
    body: list[str] = []
    in_list = False
    in_code = False
    code_lines: list[str] = []

    # WHY: Only CR, LF and CRLF delimit Markdown lines. A Unicode separator in an
    # evidence filename must stay inside its field in HTML, DOCX and PDF.
    for raw_line in io.StringIO(markdown, newline=None):
        line = raw_line.rstrip()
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
            "li{margin:.25rem 0}ul{padding-left:1.35rem}",
            ".meta{margin-bottom:1.5rem;color:#5b645f;font-size:.92rem}",
            "</style>",
            "</head>",
            "<body><main>",
            '<p class="meta">Generated by Rapid. Verify source evidence and hashes before legal submission.</p>',
            *body,
            "</main></body></html>",
            "",
        ]
    )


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
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in members:
            # WHY: a missing export can be restored without changing its recorded SHA-256 only
            # if DOCX member metadata does not depend on the time or platform of the re-export.
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            archive.writestr(info, content, compress_type=zipfile.ZIP_DEFLATED)
    atomic_write_bytes(path, buffer.getvalue())


def write_case_report_pdf(markdown: str, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pdf_lines = markdown_to_pdf_lines(markdown)
    pages = paginate_pdf_lines(pdf_lines)
    atomic_write_bytes(path, build_pdf_document(pages))


def markdown_to_pdf_lines(markdown: str) -> list[tuple[str, int]]:
    lines: list[tuple[str, int]] = []
    for raw_line in io.StringIO(markdown, newline=None):
        line = raw_line.strip()
        if not line:
            lines.append(("", 10))
            continue
        size = 10
        prefix = ""
        if line.startswith("# "):
            size = 18
            line = line[2:].strip()
        elif line.startswith("## "):
            size = 14
            line = line[3:].strip()
        elif line.startswith("### "):
            size = 12
            line = line[4:].strip()
        elif line.startswith("- "):
            prefix = "- "
            line = line[2:].strip()
        elif line.startswith("> "):
            prefix = "> "
            line = line[2:].strip()
        cleaned = pdf_visible_text(prefix + strip_markdown_inline(line))
        # WHY: the font declares no glyph widths, so every character advances one em (PDF 32000-1 DW default 1000);
        # a longer line runs off the page and cuts evidence paths and SHA-256 values.
        for wrapped in wrap_pdf_text(cleaned, max_chars=PDF_TEXT_WIDTH // size):
            lines.append((wrapped, size))
    return lines


# WHY: PDF points between the 72 pt left and right margins of the 612 pt wide page of the case report.
PDF_TEXT_WIDTH = 468


@cache
def _pdf_font_characters() -> frozenset[str]:
    return frozenset(collection_text("Korea1").values())


def pdf_visible_text(text: str) -> str:
    """``text`` with every character the PDF font cannot draw written as ``[U+XXXX]``.

    WHY: the font covers Adobe-Korea1 only; any other character (emoji, decomposed Hangul of a macOS file name)
    was left out or drawn as an unrelated glyph, so an evidence name read as a different name.
    """
    known = _pdf_font_characters()
    return "".join(
        character if character in known else " " if character in "\t\xa0" else f"[U+{ord(character):04X}]"
        for character in unicodedata.normalize("NFC", text)
    )


def wrap_pdf_text(text: str, *, max_chars: int) -> list[str]:
    if len(text) <= max_chars:
        return [text]
    chunks = []
    remaining = text
    while remaining:
        chunks.append(remaining[:max_chars])
        remaining = remaining[max_chars:]
    return chunks


def paginate_pdf_lines(lines: list[tuple[str, int]]) -> list[list[tuple[str, int, float]]]:
    pages: list[list[tuple[str, int, float]]] = []
    current: list[tuple[str, int, float]] = []
    y = 760.0
    for text, size in lines:
        height = 10.0 if not text else max(13.0, size * 1.55)
        if y - height < 48 and current:
            pages.append(current)
            current = []
            y = 760.0
        if text:
            current.append((text, size, y))
        y -= height
    pages.append(current)
    return pages


def build_pdf_document(pages: list[list[tuple[str, int, float]]]) -> bytes:
    objects: list[bytes] = [
        b"",
        b"",
        b"<< /Type /Font /Subtype /Type0 /BaseFont /HYGoThic-Medium /Encoding /UniKS-UCS2-H /DescendantFonts [4 0 R] >>",
        b"<< /Type /Font /Subtype /CIDFontType0 /BaseFont /HYGoThic-Medium /CIDSystemInfo << /Registry (Adobe) /Ordering (Korea1) /Supplement 2 >> /FontDescriptor 5 0 R >>",
        b"<< /Type /FontDescriptor /FontName /HYGoThic-Medium /Flags 4 /FontBBox [-1000 -1000 1000 1000] /ItalicAngle 0 /Ascent 880 /Descent -120 /CapHeight 700 /StemV 80 >>",
    ]
    page_ids: list[int] = []
    for page in pages:
        content = build_pdf_page_content(page)
        content_id = len(objects) + 1
        objects.append(b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"\nendstream")
        page_id = len(objects) + 1
        objects.append(
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
            ).encode("ascii")
        )
        page_ids.append(page_id)
    objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
    return serialize_pdf(objects)


def build_pdf_page_content(page: list[tuple[str, int, float]]) -> bytes:
    commands: list[str] = []
    for text, size, y in page:
        commands.append(f"BT /F1 {size} Tf 72 {y:.2f} Td {pdf_hex_text(text)} Tj ET")
    return "\n".join(commands).encode("ascii")


def pdf_hex_text(text: str) -> str:
    return "<" + text.encode("utf-16-be", errors="replace").hex().upper() + ">"


def serialize_pdf(objects: list[bytes]) -> bytes:
    output = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for object_id, payload in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(f"{object_id} 0 obj\n".encode("ascii"))
        output.extend(payload)
        output.extend(b"\nendobj\n")
    xref_start = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_start}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(output)


def docx_document_xml(markdown: str) -> str:
    paragraphs: list[str] = []
    for raw_line in io.StringIO(markdown, newline=None):
        line = raw_line.strip()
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


def docx_paragraph(text: str, kind: str) -> str:
    sizes = {"title": "36", "heading1": "28", "heading2": "24", "quote": "22", "body": "21", "bullet": "21"}
    bold = kind in {"title", "heading1", "heading2"}
    italic = kind == "quote"
    indent = '<w:ind w:left="360" w:hanging="180"/>' if kind == "bullet" else ""
    spacing = '<w:spacing w:after="160"/>'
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
        "<dc:title>RapidTriage Case Report</dc:title>"
        "<dc:creator>RapidTriage</dc:creator>"
        "<cp:lastModifiedBy>RapidTriage</cp:lastModifiedBy>"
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
  <Application>RapidTriage</Application>
</Properties>
"""

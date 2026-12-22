"""Korean expert-opinion (감정서) report template (R4-3).

Produces a court-submission-oriented markdown draft following domestic
디지털포렌식 감정서 conventions: 사건 개요, 감정물 인계·인수(CoC), 분석 도구와
검증 상태, 감정 결과, 법적 검토 대조표, 제한사항, 해시 부록.

The draft is a *review candidate* — 감정인의 최종 검토·서명 전까지 법적 효력이
없다는 점을 본문에 명시한다.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone

from .. import __version__
from .report_markdown import CONTROL_PICTURES, markdown_code, markdown_text
from .source_handling import NOT_RECORDED, source_handling_lines

TEMPLATE_ID = "korean-expert"


def _text(value: object, default: str = "미기재") -> str:
    text = str(value or "").strip()
    return text or default


def _cell(value: object) -> str:
    """Text of one table cell: a ``|`` or a line break of the value must not end the cell."""
    return markdown_text(str(value).translate(CONTROL_PICTURES)).replace("|", "\\|")


def _code_cell(value: object) -> str:
    """Code span of a cell; a value with ``|`` is written as escaped text, which every reader of the markdown decodes alike."""
    return _cell(value) if "|" in str(value) else markdown_code(value)


def _manifest_name_and_sha256(item: Mapping[str, object]) -> tuple[str, str]:
    """Evidence path and SHA-256 of one submission-manifest item (nested under
    ``evidence`` in manifests; flat ``path``/``sha256`` in older callers)."""
    evidence = item.get("evidence") if isinstance(item.get("evidence"), Mapping) else {}
    hashes = evidence.get("hashes") if isinstance(evidence.get("hashes"), Mapping) else {}
    name = _text(item.get("path") or evidence.get("path") or item.get("name") or evidence.get("name") or item.get("source"))
    sha = _text(item.get("sha256") or hashes.get("sha256") or item.get("hash"), "-")
    return name, sha


def _bookmark_rows(case_payload: Mapping[str, object]) -> list[dict[str, object]]:
    bookmarks = case_payload.get("bookmarks")
    rows: list[dict[str, object]] = []
    if not isinstance(bookmarks, list):
        return rows
    for bookmark in bookmarks:
        if not isinstance(bookmark, Mapping):
            continue
        review = bookmark.get("review") if isinstance(bookmark.get("review"), Mapping) else {}
        if not review.get("include_in_report"):
            continue
        reference = bookmark.get("reference") if isinstance(bookmark.get("reference"), Mapping) else {}
        rows.append(
            {
                "summary": str(bookmark.get("summary") or bookmark.get("bookmark_id") or "항목"),
                "source": str(reference.get("command") or bookmark.get("source") or ""),
                "status": str(review.get("status") or "unreviewed"),
                "tags": ", ".join(str(tag) for tag in bookmark.get("tags", []) if tag),
                "note": str(bookmark.get("note") or ""),
            }
        )
    return rows


def _validation_flags(run_summary: Mapping[str, object]) -> list[str]:
    flags: list[str] = []
    validation = run_summary.get("validation")
    if isinstance(validation, Mapping):
        for key in ("commercial_grade_ready", "validation_required"):
            if validation.get(key) is not None:
                flags.append(f"{key}={validation.get(key)}")
    issues = run_summary.get("validation_issues") or run_summary.get("issues")
    if isinstance(issues, int) and issues:
        flags.append(f"validation_issues={issues}")
    elif issues is None:
        summary = run_summary.get("summary")
        counts = summary.get("counts") if isinstance(summary, Mapping) else None
        if isinstance(counts, Mapping) and isinstance(counts.get("validation_issues"), int):
            flags.append(f"validation_issues={counts['validation_issues']}")
    return flags


def build_korean_expert_report(
    *,
    run_summary: Mapping[str, object],
    case_payload: Mapping[str, object],
    submission_manifest: Mapping[str, object],
    metadata: Mapping[str, object] | None = None,
) -> str:
    """Render the 감정서 draft markdown for a completed run."""
    metadata = metadata or {}
    generated_at = str(submission_manifest.get("generated_at") or datetime.now(timezone.utc).isoformat())
    case_number = _text(metadata.get("case_number") or case_payload.get("case_id"))
    case_title = _text(metadata.get("title") or case_payload.get("title"), "디지털 증거 감정")
    examiner = _text(metadata.get("investigator"))
    organization = _text(metadata.get("organization"))
    requester = _text(metadata.get("requester"))
    scope = _text(
        metadata.get("scope"),
        "감정 대상 디지털 증거에서 지정 아티팩트를 추출·분석하고 관련 행위 흔적을 감정함.",
    )
    conclusion = _text(metadata.get("conclusion"), "감정 결과는 제4장 및 부록과 같음.")

    manifest_items = submission_manifest.get("items") if isinstance(submission_manifest.get("items"), list) else []
    manifest_summary = submission_manifest.get("summary") if isinstance(submission_manifest.get("summary"), Mapping) else {}
    steps = [step for step in run_summary.get("steps", []) if isinstance(step, Mapping)]
    flags = _validation_flags(run_summary)
    bookmark_rows = _bookmark_rows(case_payload)
    case_summary = case_payload.get("summary") if isinstance(case_payload.get("summary"), Mapping) else {}

    lines: list[str] = [
        "# 감 정 서",
        "",
        f"- 사건번호: {markdown_text(case_number)}",
        f"- 사건명: {markdown_text(case_title)}",
        f"- 감정인: {markdown_text(examiner)}",
        f"- 감정기관: {markdown_text(organization)}",
        f"- 의뢰기관: {markdown_text(requester)}",
        f"- 작성일시: {markdown_text(generated_at)}",
        "",
        "> 본 문서는 분석 도구 산출물을 바탕으로 한 감정서 **초안**이다. "
        "감정인의 최종 검토와 서명이 있기 전까지 법적 감정서로서의 효력이 없다.",
        "",
        "## 1. 감정의 취지",
        "",
        markdown_text(scope),
        "",
        "## 2. 감정물의 내역 및 인계·인수",
        "",
        f"- 분석 대상 루트: {markdown_code(_text(run_summary.get('root'), '미기재'))}",
        f"- 분석 모드: {markdown_code(_text(run_summary.get('mode'), '미기재'))}",
        f"- 산출물 디렉터리: {markdown_code(_text(run_summary.get('output_dir'), '미기재'))}",
        *source_handling_lines(run_summary, case_payload),
        "- 인계·인수 시각과 인수자: 기록 없음. 별도의 인계·인수 문서로 확인한다.",
        f"- 해시를 계산한 제출 항목 수: {manifest_summary.get('hashed_item_count', 0)}",
        f"- 제출 항목 해시 목록을 만든 시각: {markdown_text(generated_at)}",
        "",
        "| 순번 | 제출 항목 | SHA-256 |",
        "|---|---|---|",
    ]
    for index, item in enumerate(manifest_items[:50], start=1):
        if not isinstance(item, Mapping):
            continue
        name, sha = _manifest_name_and_sha256(item)
        lines.append(f"| {index} | {_code_cell(name)} | {_code_cell(sha)} |")
    if not manifest_items:
        lines.append("| - | 제출 항목 해시 없음 | - |")
    if len(manifest_items) > 50:
        lines += ["", f"> 표에는 앞의 50건만 적었다. 전체 {len(manifest_items)}건은 부록의 해시 목록에 있다."]

    lines += [
        "",
        "> 표의 해시는 제출 항목으로 지정한 파일을 읽어 계산한 값이다. 원본의 해시는 위의 원본 해시 항목에 적힌 것만 기록되어 있다.",
        "",
        "## 3. 감정 방법 및 사용 도구",
        "",
        f"- 보고서를 만든 도구: Rapid (rapidtriage {__version__})",
        f"- 처리 작업을 실행한 도구 버전: {markdown_text(run_summary.get('tool_version') or NOT_RECORDED)}",
        "- 처리 절차:",
    ]
    if steps:
        for step in steps:
            lines.append(
                f"  - {markdown_code(_text(step.get('name')))}: {markdown_text(_text(step.get('status')))} "
                f"(output={markdown_code(_text(step.get('output'), '-'))})"
            )
    else:
        lines.append("  - 절차 정보 없음")
    lines += [
        "- 검증 상태: " + (", ".join(flags) if flags else "검증 플래그 미기록"),
        "",
        "> 검증 상태는 처리 작업의 요약에 기록된 값이다. 기록이 없으면 검증했다는 뜻이 아니다. 파서 결과의 제한은 제6장에 적는다.",
        "",
        "## 4. 감정 결과",
        "",
        f"- 검토 항목 수: {case_summary.get('bookmark_count', 0)}",
        f"- 보고서 포함 항목 수: {case_summary.get('report_item_count', 0)}",
        "",
        "### 4.1 보고 포함 심사 항목",
        "",
    ]
    if bookmark_rows:
        lines += ["| 항목 | 출처 | 상태 | 태그 | 비고 |", "|---|---|---|---|---|"]
        for row in bookmark_rows:
            lines.append(
                f"| {_cell(row['summary'])} | {_code_cell(row['source'])} | {_cell(row['status'])} "
                f"| {_cell(row['tags'] or '-')} | {_cell(row['note'] or '-')} |"
            )
    else:
        lines.append("- 보고서 포함으로 지정된 심사 항목 없음.")

    lines += [
        "",
        "## 5. 법적 검토 대조표",
        "",
        "| 요건 | 관련 근거 | 본 감정의 대응 |",
        "|---|---|---|",
        "| 증거 동일성 | 형사소송법상 증거의 동일성·무결성 확보 필요 | "
        + ("제출 항목의 SHA-256을 제2장과 부록에 기재" if manifest_items else "해시를 계산한 제출 항목 없음")
        + ". 원본의 해시와 쓰기 방지는 제2장에 기록된 범위까지만 확인됨 |",
        "| 적법 절차 | 압수·수색 영장 및 절차 적법성 | 이 보고서는 수집의 적법성을 판단하지 않음. 별도 확인 필요 |",
        "| 개인정보 | 개인정보 보호법·정보통신망법상 최소 처리 | 제4장에는 보고서 포함으로 지정한 항목만 기재. 처리 중 외부 전송 여부는 처리 작업에 기록되지 않음 |",
        "| 재현 가능성 | 감정 결과의 검증 가능성 | 처리 절차와 도구 버전을 제3장에, 해시를 부록에 기재 |",
        "",
        "## 6. 제한사항",
        "",
        "- `validation_required`로 표기된 파서 결과는 검증 대조 기록이 없는 결과다.",
        "- 복호화되지 않은 메신저 데이터베이스는 파일이 있다는 사실만 보여 주며, 대화 내용은 확인되지 않은 것이다.",
        "- 상용 도구(EnCase/AXIOM 등)와의 교차 검증 기록이 없는 항목은 보고 전 추가 대조가 필요하다.",
        "",
        "## 7. 결론",
        "",
        markdown_text(conclusion),
        "",
        "## 부록. 증거 해시 목록",
        "",
    ]
    if manifest_items:
        for index, item in enumerate(manifest_items, start=1):
            if not isinstance(item, Mapping):
                continue
            name, sha = _manifest_name_and_sha256(item)
            lines.append(f"{index}. {markdown_code(name)} — {markdown_code(sha)}")
    else:
        lines.append("- 해시 목록 없음")

    return "\n".join(lines) + "\n"

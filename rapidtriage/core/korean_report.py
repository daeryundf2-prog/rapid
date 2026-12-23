"""Korean expert-opinion (감정서) report template (R4-3).

Produces a court-submission-oriented markdown draft following domestic
디지털포렌식 감정서 conventions: 사건 개요, 감정물 내역, 분석 도구와 처리 기록,
감정 결과, 법적 검토 대조표, 제한사항, 해시 부록.

The draft is a *review candidate* — 감정인의 최종 검토·서명 전까지 법적 효력이
없다는 점을 본문에 명시한다. Every sentence about how the evidence was handled is
written from the run's records; what they do not hold is named as not recorded,
for the examiner to fill in.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone

from .report_markdown import markdown_code, markdown_line, markdown_table, markdown_text
from .report_run_record import (
    IMAGE_SOURCE_TYPES,
    UNKNOWN,
    incomplete_steps,
    mapping,
    rows,
    run_record_sections,
    tool_build,
)
from .report_text import (
    MODE_LABELS,
    REVIEW_LABELS,
    SOURCE_KIND_LABELS,
    STATUS_LABELS,
    event_text,
    label,
    step_text,
)

TEMPLATE_ID = "korean-expert"
TEMPLATE_NAME = "감정서 초안"
TEMPLATE_SCOPE = "감정물 내역, 감정 방법과 도구, 감정 결과, 법적 검토 대조표, 제한사항을 감정서 순서로 담음"
TEMPLATE_LIMITS = (
    "감정인이 검토하고 서명하기 전에는 감정서로서 효력이 없는 초안입니다.",
    "압수·인계 과정, 봉인, 쓰기방지 장치 사용은 처리 기록에 없으므로 감정인이 확인해 적어야 합니다.",
    "다른 도구와 대조한 결과는 들어 있지 않습니다.",
)
MANIFEST_TABLE_LIMIT = 50
BOOKMARK_SOURCE_LABELS = {
    "files": "파일 목록",
    "docs": "문서 검색",
    "timeline": "타임라인",
    "artifacts": "아티팩트",
    "indicators": "지표",
    "compare": "파일 비교",
    "search": "검색",
}


def _text(value: object, default: str = "미기재") -> str:
    text = str(value or "").strip()
    return text or default


def _manifest_name_and_sha256(item: Mapping[str, object]) -> tuple[str, str]:
    """Evidence path and SHA-256 of one submission-manifest item (nested under
    ``evidence`` in manifests; flat ``path``/``sha256`` in older callers)."""
    evidence = mapping(item.get("evidence"))
    hashes = mapping(evidence.get("hashes"))
    name = _text(item.get("path") or evidence.get("path") or item.get("name") or evidence.get("name") or item.get("source"))
    sha = _text(item.get("sha256") or hashes.get("sha256") or item.get("hash"), "-")
    return name, sha


def _bookmark_rows(case_payload: Mapping[str, object]) -> list[list[str]]:
    """Table cells of every bookmark marked for the report."""
    table: list[list[str]] = []
    for bookmark in rows(case_payload.get("bookmarks")):
        review = mapping(bookmark.get("review"))
        if not review.get("include_in_report"):
            continue
        reference = mapping(bookmark.get("reference"))
        tags = bookmark.get("tags")
        table.append(
            [
                markdown_text(event_text(bookmark.get("summary")) or bookmark.get("bookmark_id") or "항목"),
                _text(label(BOOKMARK_SOURCE_LABELS, reference.get("command") or bookmark.get("source") or ""), "-"),
                markdown_text(label(REVIEW_LABELS, review.get("status") or "unreviewed")),
                markdown_text(", ".join(str(tag) for tag in tags if tag) if isinstance(tags, list) else "") or "-",
                markdown_text(bookmark.get("note") or "") or "-",
            ]
        )
    return table


def _validation_lines(run_summary: Mapping[str, object]) -> list[str]:
    """What the run recorded about checking its parsers, for the examiner."""
    lines = []
    if mapping(run_summary.get("validation")).get("validation_required") is True:
        lines.append("실행 기록이 파서 결과의 대조를 요구함: 보고 전에 다른 도구나 원본과 대조해야 함")
    issues = run_summary.get("validation_issues") or run_summary.get("issues")
    if isinstance(issues, int) and issues:
        lines.append(f"검증 중 발견한 문제 {issues}건")
    return lines


def _handling_lines(run_summary: Mapping[str, object]) -> list[str]:
    """How the evidence was read, as far as the run recorded it."""
    source = mapping(run_summary.get("source"))
    kind = str(source.get("type") or "")
    lines = []
    if kind in IMAGE_SOURCE_TYPES:
        lines.append(
            f"- 분석 대상: {IMAGE_SOURCE_TYPES[kind]} 파일에서 추출한 파일을 분석한 것으로 기록됨"
            f" (추출 위치: {markdown_code(_text(source.get('analysis_root'), UNKNOWN))})."
        )
    elif kind:
        lines.append(
            f"- 분석 대상: 입력 경로를 직접 읽어 분석한 것으로 기록됨 (입력 종류: {markdown_text(label(SOURCE_KIND_LABELS, kind))})."
            " 이 경로가 원본 매체인지 사본인지는 기록에 없음."
        )
    else:
        lines.append("- 분석 대상: 원본을 직접 읽었는지 추출 사본을 분석했는지 기록이 없어 알 수 없음.")
    read_only = mapping(run_summary.get("safety")).get("read_only")
    if read_only is True:
        lines.append("- 읽기 전용 실행 옵션: 켜짐으로 기록됨 (문서·파일 추출 사본을 만들지 않고 입력 폴더 안에 산출물을 쓰지 않는 도구 옵션).")
    elif read_only is False:
        lines.append("- 읽기 전용 실행 옵션: 꺼짐으로 기록됨.")
    else:
        lines.append("- 읽기 전용 실행 옵션: 기록이 없어 알 수 없음.")
    lines.append(
        "- 원본 매체의 쓰기방지 장치 사용 여부, 인계·인수 일시와 담당자, 봉인 상태: 이 도구의 실행 기록에 없음."
        " 감정인이 확인하여 기재해야 함."
    )
    return lines


def _limitation_lines(
    run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None, validation: list[str]
) -> list[str]:
    lines = [f"- {line}." for line in validation]
    if not mapping(run_summary.get("validation")):
        lines.append("- 이 실행 기록에는 파서별 검증 결과가 없음. 어느 파서가 독립 도구와 대조됐는지 이 문서만으로 알 수 없음.")
    issues = mapping(mapping(run_summary.get("summary")).get("counts")).get("validation_issues")
    if isinstance(issues, int) and issues:
        lines.append(f"- 실행 기록에 단계 경고와 파서 오류가 모두 {issues:,}건 있음. 해당 단계의 결과는 빠진 것이 있을 수 있음.")
    lines.append("- 다른 포렌식 도구와 교차 검증한 기록은 이 문서의 입력 자료에 없음. 교차 검증을 했다면 감정인이 결과를 첨부해야 함.")
    steps = rows(run_summary.get("steps"))
    if not steps:
        lines.append("- 단계별 처리 상태 기록이 없어 누락된 수집·분석 단계가 있는지 알 수 없음.")
    elif incomplete_steps(steps):
        lines.append("- 실패하거나 일부만 끝났거나 건너뛰었거나 경고가 있는 단계가 있음 (제3장 `3.3`). 해당 영역에 흔적이 없다고 판단할 수 없음.")
    disclosures = run_summary.get("disclosures")
    if not isinstance(disclosures, Mapping) or "caps" not in disclosures:
        lines.append("- 상한·절단 적용 여부의 기록이 없어 결과가 전수인지 알 수 없음.")
    elif disclosures["caps"]:
        lines.append("- 상한·절단이 적용된 단계가 있어 결과가 전수가 아님 (제3장 `3.2`).")
    messengers = [
        step for step in steps
        if step.get("artifact_count") and any(word in str(step.get("name")) for word in ("kakaotalk", "messenger", "chat"))
    ]
    if messengers:
        names = ", ".join(markdown_code(step.get("name")) for step in messengers)
        lines.append(f"- 메신저 수집 결과가 있음 ({names}). 복호화하지 못한 항목은 대화 내용의 증거가 아니므로 항목별 상태를 확인해야 함.")
    if run_audit is None:
        lines.append("- 실행 감사 기록을 읽지 못해 분석에 쓴 도구 버전과 원본 해시를 이 문서로 증명할 수 없음.")
    return lines


def _legal_rows(
    submission_manifest: Mapping[str, object], run_audit: Mapping[str, object] | None, hashed: int
) -> list[tuple[str, str, str]]:
    include_all = mapping(submission_manifest.get("options")).get("include_all")
    if include_all is False:
        scope = "제출 해시 목록에는 보고서 포함으로 지정된 항목만 들어 있음"
    elif include_all is True:
        scope = "제출 해시 목록에 보고서 포함으로 지정되지 않은 항목도 들어 있음"
    else:
        scope = "제출 해시 목록의 선별 기준은 기록이 없어 알 수 없음"
    return [
        (
            "증거 동일성",
            "형사소송법상 증거의 동일성·무결성 확보 필요",
            "제출 해시 목록의 SHA-256을 제2장과 부록에 기재함. 압수 당시 해시와의 일치 여부는 별도 대조 필요"
            if hashed
            else "기재할 증거 해시가 없음. 동일성은 이 문서로 확인할 수 없음",
        ),
        ("적법 절차", "압수·수색 영장 및 절차 적법성", "수집 절차의 적법성은 실행 기록에 없음. 영장·동의서 등으로 별도 확인 필요"),
        (
            "개인정보",
            "개인정보 보호법·정보통신망법상 최소 처리",
            f"{scope}. 외부 전송 여부는 실행 기록에 없으므로 감정 환경의 네트워크 상태를 별도 기재해야 함",
        ),
        (
            "재현 가능성",
            "감정 결과의 검증 가능성",
            "처리 절차·도구 버전·엔진을 제3장에, 증거 해시를 부록에 기재함"
            if tool_build(run_audit).get("version")
            else "분석에 쓴 도구 버전의 기록이 없어 같은 조건의 재현을 보장할 수 없음",
        ),
    ]


def build_korean_expert_report(
    *,
    run_summary: Mapping[str, object],
    case_payload: Mapping[str, object],
    submission_manifest: Mapping[str, object],
    metadata: Mapping[str, object] | None = None,
    run_audit: Mapping[str, object] | None = None,
) -> str:
    """Render the 감정서 draft markdown for a completed run."""
    metadata = metadata or {}
    generated_at = str(submission_manifest.get("generated_at") or datetime.now(timezone.utc).isoformat())
    case_number = _text(metadata.get("case_number") or case_payload.get("case_id"))
    case_title = _text(metadata.get("title") or case_payload.get("title"), "디지털 증거 감정")
    scope = _text(
        metadata.get("scope"),
        "감정 대상 디지털 증거에서 지정 아티팩트를 추출·분석하고 관련 행위 흔적을 감정함.",
    )
    conclusion = _text(metadata.get("conclusion"), "감정 결과는 제4장 및 부록과 같음.")

    manifest_rows = [_manifest_name_and_sha256(item) for item in rows(submission_manifest.get("items"))]
    manifest_summary = mapping(submission_manifest.get("summary"))
    steps = rows(run_summary.get("steps"))
    validation = _validation_lines(run_summary)
    bookmark_rows = _bookmark_rows(case_payload)
    case_summary = mapping(case_payload.get("summary"))

    lines: list[str] = [
        "# 감 정 서",
        "",
        f"- 사건번호: {markdown_line(case_number)}",
        f"- 사건명: {markdown_line(case_title)}",
        f"- 감정인: {markdown_line(_text(metadata.get('investigator')))}",
        f"- 감정기관: {markdown_line(_text(metadata.get('organization')))}",
        f"- 의뢰기관: {markdown_line(_text(metadata.get('requester')))}",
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
        f"- 분석 대상 루트: {markdown_code(_text(run_summary.get('root')))}",
        f"- 분석 모드: {markdown_text(label(MODE_LABELS, _text(run_summary.get('mode'))))}",
        f"- 산출물 디렉터리: {markdown_code(_text(run_summary.get('output_dir')))}",
        f"- 인계 증거 항목 수: {manifest_summary.get('hashed_item_count', 0)}",
        f"- 제출 해시 목록 생성 시각: {markdown_text(generated_at)} (인계·인수 시각이 아님)",
        *_handling_lines(run_summary),
        "",
    ]
    if manifest_rows:
        lines += markdown_table(
            ("순번", "증거물", "SHA-256"),
            (
                (str(index), markdown_code(name), markdown_code(sha))
                for index, (name, sha) in enumerate(manifest_rows[:MANIFEST_TABLE_LIMIT], start=1)
            ),
        )
        if len(manifest_rows) > MANIFEST_TABLE_LIMIT:
            lines += [
                "",
                f"> 위 표는 전체 `{len(manifest_rows)}`건 중 앞의 `{MANIFEST_TABLE_LIMIT}`건만 표시한 것이다. "
                "전체 목록은 부록(증거 해시 목록)에 있다.",
            ]
        fresh = mapping(submission_manifest.get("hash_verification")).get("hash_source") == "fresh-file-read"
        origin = "제출 해시 목록을 만들 때 파일을 다시 읽어 계산한 값이다" if fresh else "언제 어떤 파일을 읽어 계산했는지 기록이 없다"
        lines += ["", f"> 위 해시는 {origin}. 인계받은 해시와 일치하는지는 감정인이 대조해야 한다."]
    else:
        lines.append("- 제출 해시 목록이 비어 있음")

    lines += [
        "",
        "## 3. 감정 방법 및 사용 도구",
        "",
        "- 분석 도구: Rapid (로컬에서 실행하는 디지털포렌식 선별·아티팩트 분석 도구)",
        "- 처리 절차:",
    ]
    if steps:
        for step in steps:
            lines.append(
                f"  - {step_text(_text(step.get('name')))}: {markdown_text(label(STATUS_LABELS, _text(step.get('status'))))}"
                + (f", 산출물 {markdown_code(step['output'])}" if step.get("output") else "")
            )
    else:
        lines.append("  - 절차 정보 없음")
    lines.append("- 파서 결과 대조 기록: " + ("; ".join(validation) if validation else "실행 기록에 없음"))
    lines += run_record_sections(run_summary, run_audit, number="3")
    lines += [
        "## 4. 감정 결과",
        "",
        f"- 검토 항목 수: {case_summary.get('bookmark_count', 0)}",
        f"- 보고서 포함 항목 수: {case_summary.get('report_item_count', 0)}",
        "",
        "### 4.1 보고 포함 심사 항목",
        "",
    ]
    if bookmark_rows:
        lines += markdown_table(("항목", "출처", "상태", "태그", "비고"), bookmark_rows)
    else:
        lines.append("- 보고서 포함으로 지정된 심사 항목 없음.")

    lines += [
        "",
        "## 5. 법적 검토 대조표",
        "",
        *markdown_table(
            ("요건", "관련 근거", "본 감정의 대응"), _legal_rows(submission_manifest, run_audit, len(manifest_rows))
        ),
        "",
        "## 6. 제한사항",
        "",
        *_limitation_lines(run_summary, run_audit, validation),
        "",
        "## 7. 결론",
        "",
        markdown_text(conclusion),
        "",
        "## 부록. 증거 해시 목록",
        "",
    ]
    if manifest_rows:
        lines += [
            f"{index}. {markdown_code(name)} — {markdown_code(sha)}"
            for index, (name, sha) in enumerate(manifest_rows, start=1)
        ]
    else:
        lines.append("- 해시 목록 없음")

    return "\n".join(lines) + "\n"

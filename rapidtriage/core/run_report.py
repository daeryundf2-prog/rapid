"""The automatic report of one run (``rapidtriage-run-report.md``): what was examined, what may be missing, what to open first."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence

from .evidence_display import EvidenceDisplay
from .failures import partial_result_failure
from .report_disclosures import RunDisclosures, collect_disclosures
from .report_document import meta_line
from .report_evidence import evidence_facts, evidence_name, size_text
from .report_markdown import (
    LINE_BREAK,
    markdown_code,
    markdown_lines,
    markdown_text,
)
from .report_run_record import mapping, rows
from .report_sections import (
    absent_section,
    bullets,
    check_result,
    fact_table,
    location_section,
    output_path,
    settings_facts,
    side_notes,
    step_table,
    table,
)
from .report_text import (
    CATEGORY_LABELS,
    MODE_LABELS,
    STATUS_LABELS,
    label,
    labels,
    output_label,
)
from .report_times import short_time, time_cell
from .run.plan import settled_run_plan, unfinished_tasks
from .timeline import ActivityCounts

DOCUMENT_LIMIT = 10
# WHY: evidence of a developer's Windows 10 PC: the first ten of 3,116 documents with a search word were licence texts and
# class descriptions below Program Files.
_INSTALLED_FOLDERS = frozenset({
    "windows", "program files", "program files (x86)", "programdata", "$windows.~bt",
    "usr", "applications", "library", "system",
})
INDICATOR_LIMIT = 10
COMPARE_LIMIT = 10
PLAN_OUTCOME_TEXT = {
    "complete": "전부 완료",
    "partial": "일부 완료",
    "cancelled": "모두 취소",
    "interrupted": "일부 완료(중단됨)",
    "failed": "실패",
}
_HASH_KINDS = frozenset({"md5", "sha1", "sha256"})
_INDICATOR_KINDS = {"url": "URL", "domain": "도메인", "ip": "IP 주소", "ipv4": "IP 주소", "ipv6": "IP 주소", "email": "이메일 주소"}


def document_index_counts(documents: Mapping[str, object]) -> dict[str, object]:
    """Indexed / not-indexed document counts of ``disclosures.documents`` (D26 #6).

    ``indexed_count``: candidates whose text was extracted and indexed; ``not_indexed_count``:
    the rest, with ``not_indexed_status_counts`` (``binary-rejected``, ``encrypted``, ...) as the
    reasons. A summary without the per-status split falls back to the non-``ok`` statuses.
    """
    candidate_count = int(documents.get("candidate_count") or 0)  # type: ignore[call-overload]
    status_counts = mapping(documents.get("text_status_counts"))
    indexed = documents.get("indexed_with_text_count")
    indexed_count = int(indexed) if isinstance(indexed, int) else int(status_counts.get("ok") or 0)  # type: ignore[call-overload]
    reasons = documents.get("not_indexed_status_counts")
    if not isinstance(reasons, Mapping):
        reasons = {status: count for status, count in status_counts.items() if status != "ok"}
    return {
        "candidate_count": candidate_count,
        "indexed_count": indexed_count,
        "not_indexed_count": max(0, candidate_count - indexed_count),
        "not_indexed_status_counts": {str(status): int(count) for status, count in sorted(reasons.items()) if count},
        "match_count": int(documents.get("match_count") or 0),  # type: ignore[call-overload]
    }


def build_run_report(
    summary: Mapping[str, object],
    *,
    docs_payload: Mapping[str, object] | None = None,
    docs_extract_payload: Mapping[str, object] | None = None,
    files_extract_payload: Mapping[str, object] | None = None,
    timeline_payload: Mapping[str, object] | None = None,
    indicators_payload: Mapping[str, object] | None = None,
) -> str:
    disclosures = collect_disclosures(summary)
    display = EvidenceDisplay.for_run(summary)
    chapters = [
        ("요약", _summary(summary, disclosures, timeline_payload or {})),
        ("결과에 영향을 주는 것", _limits(disclosures)),
        ("찾은 자료", [*step_table(summary, disclosures), *_keyword_counts(summary)]),
        ("먼저 볼 항목", _first_look(summary, display, docs_payload or {}, indicators_payload or {})),
        ("추출한 파일", _extracted((("문서", docs_extract_payload), ("파일", files_extract_payload)))),
    ]
    named = {str(name): path for name, path in mapping(summary.get("outputs")).items() if path}
    outputs = [(output_path(summary, path), output_label(name)) for name, path in named.items() if not name.startswith("artifacts_")]
    if len(outputs) < len(named):
        outputs.append((r"artifacts\rapidtriage-artifacts-*.json", f"수집 항목별 결과 {len(named) - len(outputs)}개"))
    appendices = [
        ("그 밖의 처리 기록", side_notes(disclosures, None)),
        ("처리 설정", fact_table(settings_facts(summary))),
        ("파일 위치", location_section(summary, None, outputs, "아래 파일은 처리 결과 폴더 안에 있습니다.")),
    ]
    title = "자동 분석 보고서"
    lines = [
        meta_line(title=f"{title} {evidence_name(summary)}".strip(), case_number="", report_id=""),
        "",
        f"# {title}",
        "",
        "> 자동 분석 결과를 정리한 문서입니다. 증거 원본과 대조하기 전에는 결론으로 쓰지 마십시오.",
        "",
    ]
    filled = [(heading, body) for heading, body in chapters if body]
    for number, (heading, body) in enumerate(filled, start=1):
        lines += [f"## {number}. {heading}", "", *body]
    for number, (heading, body) in enumerate(((heading, body) for heading, body in appendices if body), start=1):
        lines += [f"## 부록 {number}. {heading}", "", *body]
    return "\n".join(lines).rstrip("\n") + "\n"


def phone_evidence_unread(summary: Mapping[str, object]) -> list[str]:
    """The sentences on phone databases and packages of the evidence that no collector read."""
    checks = rows(mapping(summary.get("silent_failure_detection")).get("checks"))
    return [str(check.get("message")) for check in checks if str(check.get("id") or "").startswith("phone-")]


def run_outcome(summary: Mapping[str, object]) -> str:
    """Whether every stage ran to its end; otherwise which one did not and what the results lack."""
    plan = settled_run_plan(summary)
    outcome = str(plan.get("outcome") or "") if plan else ""
    if not outcome:
        return ""
    if outcome == "complete" and phone_evidence_unread(summary):
        return "모든 단계를 실행했지만 휴대폰 원본 일부를 읽지 못했습니다. 아래 ‘확인할 점’에 무엇이 빠졌는지 있습니다."
    text = PLAN_OUTCOME_TEXT.get(outcome, outcome)
    return text if outcome in ("complete", "cancelled") else f"{text}. {partial_result_failure(unfinished_tasks(plan or {}))['cause']}"


def _summary(summary: Mapping[str, object], disclosures: RunDisclosures, timeline: Mapping[str, object]) -> list[str]:
    counts = mapping(summary.get("summary"))
    documents = document_index_counts(mapping(mapping(summary.get("disclosures")).get("documents")))
    events = counts.get("timeline_event_count")
    lines = fact_table(
        [
            *evidence_facts(summary, None),
            ("분석 모드", markdown_text(label(MODE_LABELS, summary.get("mode") or ""))),
            ("분석 시각", time_cell(summary.get("generated_at"))),
            ("처리 결과", markdown_text(run_outcome(summary))),
            ("누락 위험 점검", check_result(summary)),
        ]
    )
    lines += fact_table(
        [
            ("파일", _count(counts.get("scanned_file_count"), "개")),
            ("문서", f"{documents['candidate_count']:,}건 (본문 색인 {documents['indexed_count']:,}건, 색인 못 함 {documents['not_indexed_count']:,}건)"),
            ("검색어 일치 문서", _count(counts.get("document_match_count"), "건")),
            ("파일 후보", _count(counts.get("file_candidate_count"), "건")),
            ("타임라인 사건", _count(events, "건")),
        ]
    )
    if disclosures.checks_to_review:
        lines += ["### 확인할 점", "", *bullets(disclosures.checks_to_review)]
    activity = ActivityCounts()
    for event in timeline.get("events") or ():  # type: ignore[union-attr]
        if isinstance(event, Mapping):
            activity.add(event)
    active = [line.replace(" — ", ". ") for line in activity.lines() if line.startswith("- ") and line != "- 해당 없음"]
    return [*lines, *(["### 로그온과 휴지통", "", *active, ""] if active else [])]


def _count(value: object, unit: str) -> str:
    return f"{value:,}{unit}" if isinstance(value, int) else ""


def _limits(disclosures: RunDisclosures) -> list[str]:
    affecting = bullets(finding.line for finding in disclosures.affecting)
    if not affecting:
        affecting = ["기록된 것이 없습니다." if disclosures.recorded else "처리 한계 기록이 없어 결과가 증거 전체를 담은 것인지 알 수 없습니다.", ""]
    return [*affecting, *absent_section(disclosures)]


def _keyword_counts(summary: Mapping[str, object]) -> list[str]:
    counts = mapping(mapping(summary.get("summary")).get("matched_keyword_counts"))
    body = [[markdown_text(word), f"{count:,}건"] for word, count in counts.items() if count]
    return ["### 검색어별 일치 문서", "", *table(("검색어", "문서"), body)] if body else []


def _reading_order(shown: str) -> int:
    """How late a document is worth reading: 0 for a user's own, 1 for application data, 2 for what an installer put there.

    ``shown`` is a place as the report writes it, ``image.E01 › /folder/archive.zip › member``."""
    parts = shown.replace("\\", "/").lower().split("› ")
    place = next((part for part in parts if part.startswith("/")), parts[0])
    folders = place.strip("/").split("/")[:-1]
    # WHY: evidence collected as folders starts with the drive ("C/Users"), and an upgrade moves the old disk to Windows.old.
    if folders and (folders[0] == "windows.old" or re.fullmatch(r"[a-z][:_]?", folders[0])):
        folders = folders[1:]
    if folders and folders[0] in _INSTALLED_FOLDERS:
        return 2
    return int("appdata" in folders[:4])


def _first_look(
    summary: Mapping[str, object], display: EvidenceDisplay, documents: Mapping[str, object], indicators: Mapping[str, object]
) -> list[str]:
    highlights = mapping(summary.get("highlights"))
    lines: list[str] = []
    rules = summary.get("matched_rules")
    if isinstance(rules, list) and rules:
        lines += ["### 일치한 규칙", "", *(f"- {markdown_code(rule)}" for rule in rules), ""]
    hits = [
        [markdown_text(_kind(hit)), markdown_code(hit.get("value")), markdown_code(hit.get("rule_id") or ""), f"{hit.get('count', 1)}건"]
        for hit in rows(summary.get("ioc_hits"))
    ]
    if hits:
        lines += ["### 침해 지표 일치", "", *table(("종류", "값", "규칙", "건수"), hits[:INDICATOR_LIMIT]), *_more(hits, INDICATOR_LIMIT)]
    places = [(display.show(str(row.get("path") or "")), row) for row in rows(documents.get("results"))]
    order = {_reading_order(place) for place, _row in places}
    matched = [
        [
            markdown_code(place),
            markdown_text(", ".join(map(str, row.get("matched_keywords") or ()))),  # type: ignore[call-overload]
            markdown_lines(row.get("preview") or "") or "-",
        ]
        for place, row in sorted(places, key=lambda found: _reading_order(found[0]))
    ]
    if matched:
        sorting = ["운영체제나 프로그램이 설치한 폴더의 문서는 뒤에 적었습니다.", ""] if len(order) > 1 else []
        lines += ["### 검색어가 나온 문서", "", *sorting, *table(("문서", "검색어", "앞부분"), matched[:DOCUMENT_LIMIT]), *_more(matched, DOCUMENT_LIMIT)]
    for key, title in (
        ("preferred_location_candidates", "바탕 화면·내려받기 폴더 등에 있는 파일"),
        ("recent_file_candidates", "최근에 수정된 파일"),
        ("large_file_candidates", "큰 파일"),
    ):
        # WHY: the copy of an artifact carries the time of the copying, which says nothing about when the file last changed.
        listed = [row for row in rows(highlights.get(key)) if key != "recent_file_candidates" or _changed_at(row)]
        body = [_file_row(row, display) for row in listed]
        if body:
            lines += [f"### {title}", "", *table(("파일", "종류", "크기", "수정 시각(한국 표준시)"), body)]
    lines += _indicator_lines(rows(indicators.get("indicators")))
    compared = [
        [
            markdown_text(short_time(row.get("timestamp"))),
            markdown_text(label(STATUS_LABELS, row.get("status"))),
            markdown_code(display.show(str(row.get("path") or ""))),
            markdown_text(row.get("summary") or ""),
        ]
        for row in rows(summary.get("compare_results"))
    ]
    if compared:
        lines += ["### 비교 결과", "", *table(("시각", "상태", "파일", "내용"), compared[:COMPARE_LIMIT]), *_more(compared, COMPARE_LIMIT)]
    return lines


def _more(listed: Sequence[object], limit: int) -> list[str]:
    rest = len(listed) - limit
    return [f"그 밖에 {rest:,}건이 더 있습니다.", ""] if rest > 0 else []


def _kind(row: Mapping[str, object]) -> str:
    kind = str(row.get("type") or "")
    return _INDICATOR_KINDS.get(kind, kind.upper())


def _changed_at(row: Mapping[str, object]) -> str:
    """When the evidence says the file last changed; empty when only the time of its copy is known."""
    if row.get("fs_modified_at"):
        return short_time(row["fs_modified_at"], row.get("fs_timezone"))
    if "fs_modified_at" in row or row.get("modified_at_origin") == "acquisition-copy":
        return ""
    return short_time(row.get("modified_at"))


def _file_row(row: Mapping[str, object], display: EvidenceDisplay) -> list[str]:
    stored = str(row.get("path") or "")
    original = str(row.get("original_path") or "") if row.get("is_deleted") else ""
    shown = display.show(stored)
    if original and shown == stored:
        shown = original
    deleted = f"{LINE_BREAK}삭제된 파일" if row.get("is_deleted") else ""
    when = markdown_text(_changed_at(row) or "사본의 시각뿐임")
    kinds = labels(CATEGORY_LABELS, row.get("categories") or ())  # type: ignore[arg-type]
    return [f"{markdown_code(shown)}{deleted}", markdown_text(kinds), size_text(row.get("size")).partition(" (")[0], when]


def _indicator_lines(indicators: Sequence[Mapping[str, object]]) -> list[str]:
    """Addresses found in the evidence; the hashes of files are only counted."""
    named = [row for row in indicators if row.get("type") not in _HASH_KINDS]
    hashes = len(indicators) - len(named)
    body = [
        [
            markdown_text(_kind(row)),
            markdown_code(row.get("value") or ""),
            f"{row.get('count', 0):,}건",
            markdown_text(", ".join(map(str, row.get("matched_rules") or ()))) or "-",  # type: ignore[call-overload]
        ]
        for row in named
    ]
    if not body:
        return []
    note = f"그 밖에 파일 해시 {hashes:,}건이 지표 목록에 있습니다." if hashes else ""
    return [
        "### 증거에 나온 주소",
        "",
        *table(("종류", "값", "건수", "일치한 규칙"), body[:INDICATOR_LIMIT]),
        *_more(body, INDICATOR_LIMIT),
        *([note, ""] if note else []),
    ]


def _extracted(payloads: Iterable[tuple[str, Mapping[str, object] | None]]) -> list[str]:
    """How many files were copied out; the lists with their hashes are named in the appendix."""
    body = []
    for name, payload in payloads:
        counts = mapping((payload or {}).get("summary"))
        if counts.get("selected_count"):
            body.append([name, *(f"{int(counts.get(key) or 0):,}개" for key in ("selected_count", "extracted_count", "skipped_count"))])  # type: ignore[call-overload]
    return table(("종류", "고름", "추출함", "건너뜀"), body)

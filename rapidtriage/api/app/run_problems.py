"""Processing problems of a run: what was not read, what limits the result, what was absent or not run.

``GET /api/runs/{id}/problems`` lists each fact once, with the sentence the reports print
(``core/report_disclosures.py``), so the run list, the case overview, the 처리 screen and the report
name the same things. Errors are the parser errors of the artifact outputs and the failed steps.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from ...core.collector_errors import (
    PARSER_ERROR_REASONS,
    REASON_LABELS_KO,
    REASON_LOCKED,
    REASON_PERMISSION,
    UNREAD_REASONS,
    without_exception,
)
from ...core.evidence_display import EVIDENCE_SEPARATOR, EvidenceDisplay
from ...core.evidence_state import mixed_evidence
from ...core.jobs import RunJob, RunJobStore
from ...core.merged_results import MERGED_RESULT_NOTICE
from ...core.moved_run import evidence_locator
from ...core.report_codes import message_sentences
from ...core.report_disclosures import (
    SILENT_STEP,
    absent_sentence,
    collect_disclosures,
    failure_checks,
    grouped_lines,
)
from ...core.report_evidence import evidence_timezone
from ...core.report_run_record import mapping
from ...core.report_text import (
    PROFILE_LABELS,
    detail_text,
    label,
    message_text,
    parser_error_text,
    step_label,
)
from ...core.run_summary_file import OUTPUTS_LEFT_OUT
from .earlier_decisions import earlier_decision_count
from .helpers import allowed_source_roots, get_job, get_output_path
from .tree import read_output_key
from .unanalyzed import build_unanalyzed_summary
from .unread_outputs import (
    has_rows,
    unread_output_message,
    unread_output_step,
    unread_outputs,
)

PROBLEM_PREVIEW_LIMIT = 20
PROBLEM_MAX_LIMIT = 5000

LEVEL_RANK = {"error": 0, "warning": 1, "notice": 2}
PARSER_CHECK = "parser-errors-"
_RESTATED = re.compile(r"(?:누락 위험 점검|무응답 실패 점검)|파서 오류 \d+건")
_UNFINISHED = ("끝까지 처리하지 못했습니다", "처리하지 못했습니다")


_REFUSED = frozenset({REASON_LOCKED, REASON_PERMISSION})
_KOREAN = re.compile("[가-힣]")


def _level(value: object) -> str:
    # WHY: the run summary format writes "failed" for a gap found in the evidence results; the list says 오류 for it.
    level = str(value or "")
    return "error" if level in ("failed", "fail") else level


WARNING_REASONS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("row-truncated", "긴 값의 일부만 저장", re.compile(r"행 단위 절단")),
    ("preview-truncated", "화면용 미리보기만 줄임", re.compile(r"미리보기 절단")),
    ("records-not-read", "일부만 읽어 빠진 기록이 있음", re.compile(r"일부만 읽음|앞부분의 기록만 읽음")),
    ("cap-truncated", "상한까지만 읽음", re.compile(r"상한/절단 적용|truncat", re.IGNORECASE)),
    ("size-cap", "크기 상한을 넘은 문서", re.compile(r"크기 상한 초과|too-large")),
    ("binary-rejected", "글자가 아닌 내용의 문서", re.compile(r"비인쇄 문자|binary-rejected")),
    ("file-count-cap", "파일 수 상한", re.compile(r"파일 수 상한|미선별")),
)
FIXED_REASONS = {
    "merged-result": "다시 처리해야 하는 예전 결과",
    "parser-error": "파서 오류",
    "step-failed": "실패한 단계",
    "step-skipped": "실행하지 않은 처리",
    "silent-failure": "놓친 기록이 있을 수 있음",
    "earlier-decisions": "다시 확인할 이전 판정",
    "limit": "결과에 영향을 주는 한계",
    "reading-note": "결과를 읽을 때 알아 둘 점",
    "no-rows": "확인했으나 기록이 없는 항목",
    "internal-code": "내부 코드 (제조사 문의용)",
    "output-unreadable": "읽지 못한 산출물",
    "run-failed": "처리 작업 실패",
    "run-cancelled": "처리 작업 취소됨",
    "other-error": "그 밖의 오류",
    "other-warning": "그 밖의 경고",
    "other-notice": "그 밖의 알림",
}
#: A collection failure the collector could classify groups by its reason code,
#: so "잠긴 파일 12건" does not sit in the same bucket as 12 corrupt files.
PARSER_ERROR_REASON_IDS = {reason: f"parser-error-{reason}" for reason in PARSER_ERROR_REASONS}
PARSER_ERROR_REASON_LABELS = {
    reason_id: f"파서 오류 - {REASON_LABELS_KO[reason]}" for reason, reason_id in PARSER_ERROR_REASON_IDS.items()
}
ALL_REASON_LABELS = {
    **{rid: label for rid, label, _ in WARNING_REASONS},
    **FIXED_REASONS,
    **PARSER_ERROR_REASON_LABELS,
}


def _item(reason_id: str, level: str, message: str, *, step: str = "", source: str = "disclosure", count: int = 1) -> dict[str, Any]:
    return {"reason_id": reason_id, "source": source, "step": step, "level": level, "message": message, "count": count}


def _rows(value: object) -> list[Mapping[str, Any]]:
    return [item for item in value if isinstance(item, Mapping)] if isinstance(value, list) else []


def _warnings(summary: Mapping[str, object]) -> list[Mapping[str, object]]:
    warnings = summary.get("warnings")
    if not isinstance(warnings, list):
        processing = summary.get("processing")
        warnings = processing.get("warnings") if isinstance(processing, Mapping) else None
    return _rows(warnings)


def partial_items(summary: Mapping[str, object]) -> list[dict[str, Any]]:
    """The warnings that say only a part of the data was read, by reason: what 분석 못 한 데이터 counts."""
    return [
        _item(reason_id, "warning", message, step=str(warning.get("step") or ""), source="warning")
        for warning in _warnings(summary)
        if (message := str(warning.get("message") or ""))
        and (reason_id := next((rid for rid, _label, pattern in WARNING_REASONS if pattern.search(message)), ""))
    ]


def _failed_step_items(summary: Mapping[str, object], unread: set[str]) -> Iterator[dict[str, Any]]:
    case_db = summary.get("case_db")
    case_db_error = {"persist": case_db.get("error")} if isinstance(case_db, Mapping) else {}
    for step in _rows(summary.get("steps")):
        name, status = str(step.get("name") or ""), str(step.get("status") or "")
        # WHY: a verdict on a step repeats the evidence errors and failed checks that are already listed.
        if "fail" not in status or name == SILENT_STEP and failure_checks(summary) or status == "failed_isolated" and name in unread:
            continue
        message = str(step.get("error") or step.get("message") or case_db_error.get(name) or "끝까지 처리하지 못했습니다.")
        yield _item("step-failed", "error", message_text(message, step=name), step=name, source="step")


def _unsaid_warnings(summary: Mapping[str, object]) -> Iterator[dict[str, Any]]:
    """Warnings that no step row holds, as older runs wrote them; the reports read the step rows."""
    said = {
        (str(step.get("name") or ""), str(message))
        for step in _rows(summary.get("steps"))
        for message in step.get("warning_messages") or []
    }
    for warning in _warnings(summary):
        step, message = str(warning.get("step") or ""), str(warning.get("message") or "")
        shown = message_text(message, step=step)
        if (step, message) in said or step == SILENT_STEP or failure_checks(summary) and shown.startswith("누락 위험 점검"):
            continue
        level = _level(warning.get("level") or "warning")
        sentences, unknown = message_sentences(message, step)
        text = shown if unknown else " ".join(sentences)
        yield _item(f"other-{level}", level, text, step=step, source="warning")


def summary_problem_items(summary: Mapping[str, object]) -> list[dict[str, Any]]:
    """The problems the run summary holds itself, each once: failed steps, failing checks, limits, notes, absent records."""
    found = collect_disclosures(summary)
    unread = {str(step.get("name")) for step in _rows(summary.get("steps")) if step.get("parser_error_count")}
    items = [*_failed_step_items(summary, unread), *_unsaid_warnings(summary)]
    if left_out := [name for name in summary.get(OUTPUTS_LEFT_OUT) or () if not has_rows(str(name))]:  # type: ignore[attr-defined]
        names = ", ".join(map(str, left_out))
        items.append(_item("output-unreadable", "error", f"실행 요약이 결과 폴더 밖의 파일을 가리켜 열지 않은 결과: {names}", source="output"))
    for check in failure_checks(summary):
        level = _level(check.get("level"))
        kind = str(check.get("id") or "").removeprefix(PARSER_CHECK)
        # WHY: the files step says the same of the unread evidence with its counts.
        if level not in ("error", "warning") or check.get("id") == "files-readable" or f"artifacts-{kind}" in unread and str(check.get("id")).startswith(PARSER_CHECK):
            continue
        detail = detail_text(check.get("detail"))
        items.append(_item("silent-failure", level, message_text(check.get("message")) + (f" ({detail})" if detail else ""), source="silent_failure"))
    failed = {item["step"] for item in items if item["reason_id"] == "step-failed"}
    items += [
        _item("merged-result" if finding.text == MERGED_RESULT_NOTICE else "limit", "warning", finding.text, step=finding.step)
        for finding in found.affecting
        if not (finding.step in unread and _RESTATED.match(finding.text) or finding.step in failed and finding.text.startswith(_UNFINISHED))
    ]
    if found.recorded and not evidence_timezone(summary):
        items.append(_item("limit", "warning", "증거에 설정된 시간대를 확인하지 못했습니다. 화면의 시각은 UTC로 저장한 값을 고른 시간대로 바꾼 것입니다."))
    if mixed := mixed_evidence(summary):
        items.append(_item("limit", "warning", f"{mixed}."))
    items += [_item("reading-note", "notice", text) for text in _reading_notes(summary, found.reading, found.idle_tools)]
    items += [_item("step-skipped", "notice", line) for line in grouped_lines(found.left_out)]
    if found.absent:
        items.append(_item("no-rows", "notice", absent_sentence(found.absent), count=len(found.absent)))
    # WHY: the timeline codes are the artifact types behind a count that the limits already state.
    items += [_item("internal-code", "notice", code.text, step=code.step) for code in found.codes if code.step != "timeline"]
    return items


def _beside_parser_errors(summary: Mapping[str, object]) -> list[dict[str, Any]]:
    """:func:`summary_problem_items` without the step notes on single evidence files: ``parser_errors`` holds the same sentences."""
    unread = {str(step.get("name")) for step in _rows(summary.get("steps")) if step.get("parser_error_count")}
    named = f"{EvidenceDisplay.for_run(summary).evidence}{EVIDENCE_SEPARATOR}"
    return [
        item
        for item in summary_problem_items(summary)
        if not (item["reason_id"] == "limit" and item["step"] in unread and item["message"].startswith(named) and " — " in item["message"])
    ]


def _reading_notes(summary: Mapping[str, object], reading: list[str], idle_tools: list[str]) -> Iterator[str]:
    yield from reading
    if idle_tools:
        yield f"이 컴퓨터에 없는 보조 프로그램: {', '.join(idle_tools)}. 이번 증거의 결과에는 영향이 없습니다."
    disclosures = summary.get("disclosures")
    documents = disclosures.get("documents") if isinstance(disclosures, Mapping) else None
    caps = documents.get("size_caps") if isinstance(documents, Mapping) else None
    if isinstance(caps, Mapping):
        limits = [
            f"{name} {caps[key] / 1_000_000:,.0f} MB"
            for key, name in (
                ("max_input_bytes", "파일"),
                ("max_archive_member_bytes", "압축 안의 파일"),
                ("max_archive_total_bytes", "압축 합계"),
            )
            if isinstance(caps.get(key), int) and caps[key]
        ]
        if limits:
            yield f"문서 본문은 {', '.join(limits)}까지만 읽습니다."
    processing = summary.get("processing")
    profile = processing.get("profile_label") if isinstance(processing, Mapping) else None
    if profile:
        yield f"처리 방식: {label(PROFILE_LABELS, profile)}."


def problem_level_counts(summary: Mapping[str, object]) -> dict[str, int]:
    """``by_level`` of :func:`build_run_problems` for errors and warnings, without opening an output file.

    An output that was lost after the run is therefore only in the problem list."""
    counts = {"error": 0, "warning": 0}
    for item in _beside_parser_errors(summary):
        if item["level"] in counts:
            counts[item["level"]] += item["count"]
    counts["error"] += sum(
        int(step.get("parser_error_count") or 0)
        for step in _rows(summary.get("steps"))
        if str(step.get("name")).startswith("artifacts-")
    )
    return counts


def _parser_error_items(
    store: RunJobStore, run_id: str, summary: Mapping[str, object], unread: Mapping[str, str]
) -> Iterator[dict[str, Any]]:
    # Steps already count each provider's parser errors: outputs with a recorded 0 are not opened
    # (24 artifact JSONs, some tens of MB, on a real run).
    recorded = {str(step.get("name")): step.get("parser_error_count") for step in _rows(summary.get("steps"))}
    display = EvidenceDisplay.for_run(summary)
    outputs = summary.get("outputs")
    kinds = {str(name).removeprefix("artifacts_") for name in outputs if str(name).startswith("artifacts_")} if isinstance(outputs, Mapping) else set()
    kinds |= {name.removeprefix("artifacts-") for name, count in recorded.items() if count and name.startswith("artifacts-")}
    for kind in sorted(kinds):
        step = f"artifacts-{kind}"
        if recorded.get(step) == 0:
            continue
        name = f"artifacts_{kind}"
        try:
            errors = None if name in unread else read_output_key(get_output_path(store, run_id, name), "parser_errors")
        except HTTPException:
            errors = None
        if not isinstance(errors, list) or not errors:
            missing = recorded.get(step)
            if isinstance(missing, int) and missing:
                yield _item("parser-error", "error", f"오류 {missing:,}건의 내용을 담은 결과 파일을 읽지 못했습니다.", step=step, source="parser_error", count=missing)
            continue
        for error in errors:
            named = isinstance(error, Mapping)
            shown = {**error, "path": display.show(str(error["path"]))} if named and error.get("path") else error
            if named and error.get("reason") in _REFUSED and not _KOREAN.search(str(error.get("message") or "")):
                # WHY: provenance: such a message is that of the system, which gives a file in use as one without permission.
                shown = {**shown, "message": f"{REASON_LABELS_KO[error['reason']]}."}
            message = error if isinstance(error, str) else without_exception(parser_error_text(shown)) or json.dumps(error, ensure_ascii=False)
            reason_id = PARSER_ERROR_REASON_IDS.get(str(error.get("reason")), "parser-error") if named else "parser-error"
            omitted = error.get("truncated_row_errors") if named else None
            item = _item(reason_id, "error", display.show_in(message_text(message, step=step)), step=step, source="parser_error", count=1 + int(omitted or 0))
            yield {**item, "path": str(error.get("path") or "")} if named else item


def collect_problem_items(store: RunJobStore, run_id: str, job: RunJob) -> list[dict[str, Any]]:
    """Every problem item ``{reason_id, source, step, level, message, count}`` of the run."""
    summary = job.summary
    if summary is None:
        if job.status not in ("failed", "cancelled", "canceled"):
            return []
        failure = job.stated_failure
        return [_item("run-failed", "error", f"{failure['cause']} {failure['action']}", source="run")
                if failure else _item("run-cancelled", "error", "처리 작업이 취소되었습니다", source="run")]
    outputs = summary.get("outputs")
    unread = unread_outputs(store, run_id, outputs) if isinstance(outputs, Mapping) else {}
    return [
        *(
            _item("output-unreadable", "error", unread_output_message(reason), step=unread_output_step(name), source="output")
            for name, reason in unread.items()
        ),
        *_parser_error_items(store, run_id, summary, unread),
        *_beside_parser_errors(summary),
        *_earlier_decision_items(store, run_id),
    ]


def _earlier_decision_items(store: RunJobStore, run_id: str) -> list[dict[str, Any]]:
    waiting = earlier_decision_count(store, run_id)
    if not waiting:
        return []
    message = (
        f"이전 결과에서 한 판정, 메모, 북마크 {waiting}건은 지금 결과의 행에 붙이지 않았습니다. "
        "보고 화면의 '다시 확인할 이전 판정'에서 이유를 보고 지금 행을 확인하세요."
    )
    return [_item("earlier-decisions", "warning", message, count=waiting)]


def group_problems(items: list[dict[str, Any]], *, limit: int) -> list[dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}
    steps_of: dict[tuple[str, str], list[str]] = {}
    for item in items:
        reason_id = str(item["reason_id"])
        group = groups.setdefault(
            reason_id,
            {"reason_id": reason_id, "label_ko": ALL_REASON_LABELS.get(reason_id, reason_id), "level": item["level"],
             "count": 0, "steps": [], "items": [], "more": False},
        )
        group["count"] += item["count"]
        if LEVEL_RANK.get(str(item["level"]), 3) < LEVEL_RANK.get(str(group["level"]), 3):
            group["level"] = item["level"]
        if item["step"] and item["step"] not in group["steps"]:
            group["steps"].append(item["step"])
        # WHY: provenance: a folder or file that several collectors read is one loss, which each of them reports.
        steps = steps_of.setdefault((reason_id, item["message"]), [])
        steps.append(item["step"])
        if len(steps) > 1:
            continue
        if len(group["items"]) < limit:
            shown = {key: item[key] for key in ("source", "step", "level", "message")}
            group["items"].append({**shown, "step_label": step_label(item["step"])})
        else:
            group["more"] = True
    for group in groups.values():
        for shown in group["items"]:
            others = len(set(steps_of[group["reason_id"], shown["message"]])) - 1
            if others:
                shown["step_label"] += f" 외 {others}개"
    return sorted(
        groups.values(),
        key=lambda g: (LEVEL_RANK.get(str(g["level"]), 3), -int(g["count"]), str(g["reason_id"])),
    )


def _not_told_as_unread(store: RunJobStore, run_id: str, items: list[dict[str, Any]], summary: Mapping[str, object]) -> list[dict[str, Any]]:
    """WHY: evidence: a document that could not be opened is one loss, counted among the unread files and not again as an error of a parser."""
    documents = mapping(mapping(mapping(summary.get("disclosures")).get("documents")).get("unread_files"))
    listed = _rows(documents.get("listed"))
    if int(documents.get("count") or 0) > len(listed):
        # WHY: evidence: the summary names the first files only, and the output of the document step all of them.
        try:
            errors = read_output_key(get_output_path(store, run_id, "docs"), "extraction_errors")
        except HTTPException:
            errors = None
        listed = [row for row in _rows(errors) if row.get("read_reason") in UNREAD_REASONS] or listed
    told = {os.path.normcase(str(row.get("path"))) for row in listed}
    return [item for item in items if not item.get("path") or os.path.normcase(str(item["path"])) not in told]


def build_run_problems(store: RunJobStore, run_id: str, *, reason_id: str | None = None,
                       limit: int = PROBLEM_PREVIEW_LIMIT) -> dict[str, Any]:
    job = get_job(store, run_id)
    if job.summary is None and job.status in ("queued", "running"):
        raise HTTPException(status_code=409, detail="처리 작업이 아직 끝나지 않았습니다")
    items = every = collect_problem_items(store, run_id, job)
    if reason_id:
        items = [item for item in items if item["reason_id"] == reason_id]
    groups = group_problems(items, limit=limit)
    by_level: dict[str, int] = {}
    for item in items:
        by_level[str(item["level"])] = by_level.get(str(item["level"]), 0) + item["count"]
    return {
        "command": "run.problems",
        "run_id": run_id,
        "total": sum(by_level.values()),
        "by_level": by_level,
        "limit": limit,
        "groups": groups,
        "unanalyzed": build_unanalyzed_summary(
            group_problems([*_not_told_as_unread(store, run_id, every, job.summary or {}), *partial_items(job.summary or {})], limit=0),
            run_summary=_readable_summary(job),
        ),
    }


def _readable_summary(job: RunJob) -> Mapping[str, object] | None:
    """The run summary without evidence folders this request may not read (the app-data scan walks them)."""
    if job.summary is None:
        return None
    roots = {str(root) for root in allowed_source_roots(job.summary, job=job)}
    locate = evidence_locator(job.summary)
    hidden = {
        key for key in ("root", "scan_scope_root")
        if job.summary.get(key) and str(Path(locate(str(job.summary[key]))).expanduser().resolve()) not in roots
    }
    return {key: value for key, value in job.summary.items() if key not in hidden}

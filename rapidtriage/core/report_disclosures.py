"""What a run did not do or cut short, sorted for a reader: what may change the result, how to read it, what was absent.

Both reports state the limits of a run from here. Nothing the run recorded is dropped: a key without Korean
text ends up in :attr:`RunDisclosures.codes`, which the appendix lists as internal codes.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path

from .ai_agent_kinds import AI_AGENT_LABELS
from .artifacts.row_checks import MAX_COVERAGE_NOTES
from .collector_errors import REASON_CUT, read_failure_text, without_exception
from .doc_text import CUT_SHORT_NOTE, UNREAD_PART_NOTE
from .evidence_display import EVIDENCE_SEPARATOR, EvidenceDisplay
from .merged_results import MERGED_RESULT_NOTICE, is_merged_result
from .report_codes import (
    NOT_CHOSEN,
    limit_sentences,
    message_sentences,
    reasons_text,
    row_cut_sentences,
    states_unread_evidence,
)
from .report_evidence import file_name
from .report_run_record import mapping, rows
from .report_text import (
    CATEGORY_LABELS,
    NO_ROWS_NOTICE,
    counts_text,
    step_label,
)
from .report_times import time_lines
from .run.later_run import STATE_UNKNOWN, later_run_failure, later_unfinished_run
from .run.plan import (
    REASON_DAMAGED_IMAGE,
    REASON_SOURCE_NOT_READ,
    REASON_UNREAD_PARTITION,
    UNREAD_REASONS,
    iter_tasks,
    settled_run_plan,
    unfinished_tasks,
    unread_document_count,
)
from .run.steps import NTFS_METADATA_SCAN_FLAGS, SCAN_CAP_FLAGS, partly_read_text
from .run.summary.disclosures import cut_row_counts
from .unread_partitions import (
    chosen_by_examiner,
    recorded_unread_partitions,
    unread_partitions_sentence,
)

SILENT_STEP = "silent-failure-detector"
FINISHED_STATUSES = frozenset({"completed", "reused", "ok"})
_NOT_RUN = frozenset({"skipped", "cancelled", "queued"})
_PLAN_NOTE = re.compile(r".+ (?:건너뜀|취소|일부 완료): ")
_CAP_MESSAGE = "상한/절단 적용"
_CHECK_MESSAGE = "누락 위험 점검"
_ROW_CUT_MESSAGE = re.compile("행 단위 절단|일부만 읽음 ")
_ACTORS = {"cli": "명령줄"}
# WHY: provenance: the collector also writes a row that names each cut evidence file, except for the copies of deleted ones.
_NAMED_WHEN_CUT = frozenset({"hive_incomplete", "jumplist_incomplete", "lnk_incomplete", "message_incomplete", "native_records_truncated", "prefetch_incomplete", "truncated_records"})
_NAMED_FILES = 5
NAMED = " \u2014 "
"""Between the evidence file and what the step says about it."""
COUNTED_ERRORS = re.compile(r"파서 오류 \d+건")
_NOT_READ_NOTE = re.compile(f"일부 완료: {REASON_SOURCE_NOT_READ}")
_COUNTED_DOCUMENTS = re.compile(r"문서 .*건: |ZIP [\d,]+개를 열지 못해|Outlook 메일함|MSG 파일 |메일 첨부 [\d,]+개의 본문을 색인하지")
_CUT_MAIL = re.compile(r"메일 [\d,]+통은 (?:끝이 없는 첨부|중간에서 끝)")
_NO_KEYWORD = "문서에서 설정한 키워드가 나오지 않았습니다."
_TOOL_NAMES = {"tesseract": "글자 인식(Tesseract)", "yara": "YARA", "sleuthkit": "Sleuth Kit"}
_TOOL_NOTES = {
    "tesseract": "글자 인식 프로그램(Tesseract)이 없어 사진과 스캔 문서 속 글자는 검색 색인에 넣지 못했습니다.",
    "yara": "YARA 엔진이 없어 YARA 규칙은 텍스트 문자열만 쓰는 것만 적용했습니다. 정규식, 16진 문자열, 모듈을 쓰는 규칙은 건너뛰었습니다.",
    "sleuthkit": "Sleuth Kit이 없어 폴더 입력에서는 파일시스템 목록과 삭제 파일 정보를 확인하지 못했습니다.",
}


@dataclass(frozen=True, slots=True)
class Finding:
    """One limit. ``step`` is the step it concerns; empty for the run as a whole."""

    text: str
    step: str = ""
    missing: bool = False
    """The evidence itself is damaged, cut or unread there; such a limit comes before all others."""
    also: tuple[str, ...] = ()
    """The other steps that say the same."""

    @property
    def line(self) -> str:
        return f"{', '.join(step_label(step) for step in self.steps)}: {self.text}" if self.step else self.text

    @property
    def steps(self) -> tuple[str, ...]:
        return (self.step, *self.also)

    @property
    def place(self) -> str:
        """The evidence file that the limit is about, ``""`` when it names none that way."""
        before, dash, _after = self.text.partition(NAMED)
        return before if dash and EVIDENCE_SEPARATOR in before else ""


@dataclass(slots=True)
class RunDisclosures:
    affecting: list[Finding] = field(default_factory=list)
    reading: list[str] = field(default_factory=list)
    left_out: list[Finding] = field(default_factory=list)
    absent: list[str] = field(default_factory=list)
    idle_tools: list[str] = field(default_factory=list)
    codes: list[Finding] = field(default_factory=list)
    checks_to_review: list[str] = field(default_factory=list)
    unread_heading: str = "읽지 못한 파일"
    unread_remainders: list[str] = field(default_factory=list)
    skipped_paths: list[str] = field(default_factory=list)
    unread_files: list[tuple[str, str]] = field(default_factory=list)
    """``(path, why)`` of the folders and files that did not open or are damaged; ``why`` is empty when only that is known."""
    partly_searched: list[tuple[str, int, int]] = field(default_factory=list)
    skipped_links: list[str] = field(default_factory=list)
    unread_partitions: str = ""
    """The limit about the partitions of the image that were left out."""
    partly_read: list[str] = field(default_factory=list)
    """The sources of which this program read a part up to its own limit, with the counts."""
    recorded: bool = True

    @property
    def lack_evidence(self) -> bool:
        """Whether a part of the evidence was not read, although the run may have reached its end."""
        return bool(self.partly_read) or any(finding.missing for finding in self.affecting)

    def add(self, text: str, step: str = "", *, missing: bool = False) -> None:
        finding = Finding(text, step, missing)
        same = next((index for index, other in enumerate(self.affecting) if other.text == text and (finding.place or step in other.steps)), None)
        if same is None:
            if text:
                self.affecting.append(finding)
        elif step not in self.affecting[same].steps:
            self.affecting[same] = replace(self.affecting[same], also=(*self.affecting[same].also, step))

    def add_codes(self, codes: Iterable[str], step: str = "") -> None:
        for code in codes:
            finding = Finding(code, step)
            if finding not in self.codes:
                self.codes.append(finding)


def collect_disclosures(run_summary: Mapping[str, object], *, for_report: bool = False) -> RunDisclosures:
    """``for_report``: a report stays as it is written, so a folder that cannot be read is tried again before it says so."""
    found = RunDisclosures(recorded="disclosures" in run_summary)
    recorded = mapping(run_summary.get("disclosures"))
    planned = _plan_tasks(run_summary)
    files = mapping(run_summary.get("outputs")).get("files")
    later = later_unfinished_run(run_summary, Path(str(files)).parent, wait=for_report) if files else None
    if later is not None:
        failure = later_run_failure(later)
        found.add(f"{failure['cause']} {failure['action']}", missing=True)
    if later is not None and later["status"] != STATE_UNKNOWN:
        left = [str(task.get("id")) for task in unfinished_tasks({**mapping(later.get("plan")), "outcome": "interrupted"})]
        found.add(f"끝나지 않은 단계가 {len(left):,}개입니다: {_task_names(left)}.", missing=True)
    if _holds_merged_results(run_summary):
        found.add(MERGED_RESULT_NOTICE)
    found.unread_partitions = unread_partitions_sentence(recorded_unread_partitions(run_summary))
    found.add(found.unread_partitions, missing=not chosen_by_examiner(run_summary))
    if recorded.get("resume_restarted"):
        found.reading.append(str(recorded["resume_restarted"]))
    display = EvidenceDisplay.for_run(run_summary)
    _add_checks(found, run_summary)
    notes: list[Finding] = []
    for step in rows(run_summary.get("steps")):
        if step.get("name") != SILENT_STEP:
            _add_step(found, notes, step, recorded, planned, display)
    found.reading += grouped_lines(notes)
    if later is None or later["status"] == STATE_UNKNOWN:
        _add_unfinished_tasks(found, run_summary, planned)
    named = {step.get("name") for step in rows(run_summary.get("steps"))}
    for name, codes in mapping(recorded.get("caps")).items():
        if name not in named and isinstance(codes, list):
            _add_limits(found, codes, str(name))
    _add_documents(found, mapping(recorded.get("documents")))
    documents = mapping(mapping(recorded.get("documents")).get("unread_files"))
    _add_unread_files(found, documents, display, step="docs", listed_in=" 전체 목록은 처리 결과 폴더의 rapidtriage-docs.json에 있습니다.")
    _add_unread_files(found, mapping(recorded.get("unread_in_passing")), display)
    named_places = {place for place, _ in found.unread_files}
    explained = {item.place for item in found.affecting}
    for path, reason in mapping(recorded.get("unread_sources")).items():
        place = display.show(str(path))
        if place not in named_places:
            found.unread_files.append((place, "해당 단계의 읽기 오류 참조" if place in explained else str(reason)))
            named_places.add(place)
    for text in unopened_folder_lines(recorded, display):
        found.add(text, "files", missing=True)
    _add_timeline(found, mapping(recorded.get("timeline_excluded")))
    _add_indicators(found, mapping(recorded.get("indicators")))
    display = EvidenceDisplay.for_run(run_summary)
    _add_reading_notes(found, recorded, display)
    _add_tools(found, run_summary, recorded)
    _add_carving(found, mapping(run_summary.get("carving")), display)
    return found


def _legacy_unread_files(recorded: Mapping[str, object]) -> tuple[int, dict[str, str]]:
    """How many folders, files and documents the listing and the document search of a run could not read, and
    ``{path: why}`` of those it named. What a collector named as its own parser error is left out.

    ``recorded`` is ``disclosures`` of the run summary."""
    files, documents = mapping(recorded.get("files")), mapping(recorded.get("documents"))
    counts = mapping(files.get("exclusion_reason_counts"))
    count = sum(int(counts.get(reason) or 0) for reason in UNREAD_REASONS) + unread_document_count(documents)  # type: ignore[call-overload]
    refused = mapping(documents.get("unread")).get("refused_count")
    if isinstance(refused, int):
        count -= min(refused, int(counts.get("file-unreadable") or 0))  # type: ignore[call-overload]
    named = [(str(path), "") for path in files.get("unread_paths") or ()]  # type: ignore[attr-defined]
    named += [(str(row.get("path")), str(row.get("reason") or "")) for row in rows(mapping(documents.get("unread")).get("files"))]
    collected = mapping(recorded.get("unread_sources"))
    found: dict[str, str] = {}
    seen: set[str] = set()
    for path, why in named:
        # WHY: runs recorded before refused_count count a refused document of the evidence in both lists; only the names tell.
        if path in collected if path not in seen else refused is None:
            count -= 1
        seen.add(path)
        if path not in collected:
            found[path] = why or found.get(path, "")
    return count, found


def unread_files(recorded: Mapping[str, object]) -> tuple[int, dict[str, str]]:
    documents = mapping(mapping(recorded.get("documents")).get("unread_files"))
    if not documents and "unread" in mapping(recorded.get("documents")):
        return _legacy_unread_files(recorded)
    other = (mapping(recorded.get("unread_in_passing")), mapping(recorded.get("unopened_folders")))
    named = {
        str(row["path"]): str(row.get("reason") or "")
        for group in (documents, *other) for row in rows(group.get("listed")) if row.get("path") and not row.get("issue")
    }
    count = unread_document_count(mapping(recorded.get("documents")))
    return count + sum(int(group.get("count") or 0) for group in other), named


def _holds_merged_results(run_summary: Mapping[str, object]) -> bool:
    files = mapping(run_summary.get("outputs")).get("files")
    return bool(mapping(run_summary.get("safety")).get("delta_applied_outputs")) or bool(files) and is_merged_result(
        Path(str(files)).parent, run_summary.get("generated_at")
    )


def absent_sentence(kinds: list[str]) -> str:
    """The collectors that found nothing, in one sentence; the developer tools are one group."""
    if not kinds:
        return ""
    return f"다음 {len(kinds)}개 항목은 확인했으나 증거에서 해당 기록을 찾지 못했습니다: {_task_names(kinds)}."


def _task_names(kinds: list[str]) -> str:
    names = [step_label(kind) for kind in kinds if kind not in AI_AGENT_LABELS]
    agents = sum(kind in AI_AGENT_LABELS for kind in kinds)
    return ", ".join([*names, *([f"AI 코딩 도구 사용 기록({agents}종)"] if agents else [])])


def _plan_tasks(run_summary: Mapping[str, object]) -> dict[str, Mapping[str, object]]:
    plan = settled_run_plan(run_summary)
    return {str(task.get("id")): task for task in iter_tasks(plan)} if plan else {}


def stopped_tasks(run_summary: Mapping[str, object]) -> list[str]:
    """The tasks the examiner stopped before they gave anything."""
    return [task_id for task_id, task in _plan_tasks(run_summary).items() if task.get("status") == "cancelled"]


def step_kind(name: object) -> str:
    return str(name or "").removeprefix("artifacts-")


def _found_nothing(step: Mapping[str, object]) -> bool:
    """Whether the step is a collector that ran to its end without a row, with no sign of a miss."""
    return (
        str(step.get("name") or "").startswith("artifacts-")
        and step.get("status") in FINISHED_STATUSES
        and not step.get("artifact_count")
        and not step.get("cap_disclosures")
        and str(step.get("warning_level") or "none") in ("none", "notice")
    )


def grouped_lines(findings: Iterable[Finding]) -> list[str]:
    """One line for the steps that say the same thing."""
    steps: dict[str, list[str]] = {}
    for finding in findings:
        steps.setdefault(finding.text, []).append(step_label(finding.step))
    return [f"{', '.join(labels)}: {text}" for text, labels in steps.items()]


def _add_step(
    found: RunDisclosures,
    notes: list[Finding],
    step: Mapping[str, object],
    recorded: Mapping[str, object],
    planned: Mapping[str, Mapping[str, object]],
    display: EvidenceDisplay,
) -> None:
    """``notes`` takes what the step says about reading its result."""
    name = str(step.get("name") or "")
    kind = step_kind(name)
    messages = [str(item) for item in step.get("warning_messages") or [] if item]  # type: ignore[union-attr]
    # WHY: the summary counts every document by reason and every shortened evidence row by field, so the
    # step messages about them would say the same thing twice with fewer numbers.
    counted_rows = mapping(mapping(mapping(recorded.get("input_row_truncation")).get("by_step")).get(name))
    counted_documents = name == "docs" and bool(mapping(recorded.get("documents")))
    sentences: list[str] = []
    for message in messages:
        if message.startswith(_CAP_MESSAGE) and step.get("cap_disclosures"):
            continue
        if found.checks_to_review and message.startswith(_CHECK_MESSAGE):
            continue
        if _PLAN_NOTE.match(message) and planned.get(kind, {}).get("requested_by"):
            continue
        if counted_rows and _ROW_CUT_MESSAGE.search(message) or counted_documents and _COUNTED_DOCUMENTS.match(message):
            continue
        said, unknown = message_sentences(message, name)
        found.add_codes(unknown, name)
        said = [without_exception(display.show_in(text)) if kind != name else display.show_in(text) for text in said]
        sentences.extend(text for text in said if text and text.rstrip(".") != NO_ROWS_NOTICE and text not in sentences)
    codes = [str(code) for code in step.get("cap_disclosures") or mapping(recorded.get("caps")).get(name) or []]  # type: ignore[union-attr]
    if counted_rows:
        codes = [code for code in codes if not code.startswith(("row-truncation:", "records-not-read:"))]
    said, unknown = limit_sentences([code for code in codes if not (sentences and ":" in code) and not (counted_documents and code.startswith("docs:"))])
    found.add_codes(unknown, name)
    limits = [text for text in said if text not in sentences]
    if counted_rows:
        limits += _row_cut_lines(found, counted_rows, step)
    if name.endswith("-extract") and step.get("skip_reasons"):
        reasons, unknown = reasons_text(mapping(step["skip_reasons"]))
        found.add_codes(unknown, name)
        sentences.append(f"추출하지 않은 항목의 사유: {reasons}.")
    status = str(step.get("status") or "")
    sentences, limits = _said_once(step, sentences, limits, f"{display.evidence}{EVIDENCE_SEPARATOR}")
    if status in _NOT_RUN:
        reason = str(step.get("disabled_reason") or planned.get(kind, {}).get("reason") or step.get("plan_reason") or "")
        if not sentences and reason:
            sentences, _none = message_sentences(reason, name)
        unchosen = [text for text in sentences if text.endswith(NOT_CHOSEN)][:1] and [NOT_CHOSEN]
        found.left_out.append(Finding(" ".join(dict.fromkeys(unchosen or sentences)) or "실행하지 않았습니다.", name))
        return
    # WHY: a collector without a row that left a note may have met evidence records it did not read; it is not reported as absent.
    if _found_nothing(step) and not sentences:
        found.absent.append(kind)
        return
    level = str(step.get("warning_level") or "none")
    if status not in FINISHED_STATUSES and not sentences:
        rows_kept = step.get("artifact_count")
        kept = f"저장된 기록은 {rows_kept:,}건입니다." if isinstance(rows_kept, int) and rows_kept else ""
        task = planned.get(kind, {})
        said, unknown = message_sentences(str(task.get("message") or task.get("reason") or ""), name)
        found.add_codes(unknown, name)
        # WHY: provenance: such an image was read to its end; the evidence lacks what the notes about the image name.
        ending = {
            REASON_DAMAGED_IMAGE: "이미지에서 읽을 수 있는 파일은 꺼냈으나, 이미지에 없거나 손상된 부분이 있습니다.",
            REASON_UNREAD_PARTITION: "프로그램이 고른 파티션의 파일은 꺼냈으나, 처리하지 않은 파티션이 있습니다.",
        }.get(str(task.get("reason")), "끝까지 처리하지 못했습니다.")
        sentences = [" ".join(text for text in (ending, *said, kept) if text)]
    for text in sentences:
        cut_mail = _names_cut_mail(text)
        if not cut_mail and (text == _NO_KEYWORD or (status in FINISHED_STATUSES and level in ("none", "notice"))):
            notes.append(Finding(text, name))
        else:
            found.add(text, name, missing=cut_mail or bool(step.get("parser_error_count")))
    for text in limits:
        found.add(text, name, missing=states_unread_evidence(text))


def _names_cut_mail(text: str) -> bool:
    return NAMED in text and "메일" in text and "중간에서 끝" in text


def _said_once(
    step: Mapping[str, object], sentences: list[str], limits: list[str], evidence: str
) -> tuple[list[str], list[str]]:
    """Without the counts of what the step also names: the line with the file and the reason tells the loss."""
    named = [text for text in sentences if text.startswith(evidence) and NAMED in text]
    if any(map(_names_cut_mail, named)):
        limits = [text for text in limits if not _CUT_MAIL.match(text)]
    errors = step.get("parser_error_count")
    if not isinstance(errors, int) or not errors:
        return sentences, limits
    counted = [text for text in sentences if COUNTED_ERRORS.match(text)]
    if named or counted:
        sentences = [text for text in sentences if not _NOT_READ_NOTE.search(text)]
    if len(named) >= errors or len(named) >= MAX_COVERAGE_NOTES:
        sentences = [text for text in sentences if text not in counted]
    return sentences, limits


def _add_limits(found: RunDisclosures, codes: Iterable[object], step: str) -> None:
    said, unknown = limit_sentences([str(code) for code in codes])
    found.add_codes(unknown, step)
    for text in said:
        found.add(text, step, missing=states_unread_evidence(text))


def _row_cut_lines(found: RunDisclosures, disclosure: Mapping[str, object], recorded_step: Mapping[str, object]) -> list[str]:
    step = str(recorded_step.get("name") or "")
    lines: list[str] = []
    for source, counts in mapping(disclosure.get("partly_read")).items():
        found.partly_read.append(partly_read_text(file_name(source), counts))
    total, previews = cut_row_counts(disclosure)
    recorded = mapping(disclosure.get("flag_counts"))
    flags = {name: count for name, count in recorded.items() if not _is_scan_cap(name, disclosure)}
    fields = {name: count for name, count in mapping(disclosure.get("count_fields")).items() if name != "payload_truncated_rows"}
    if len(flags) < len(recorded):
        # WHY: a scan that stopped early cut the list of evidence rows, not a value inside one; the step's own message says so.
        total = 0
    if "collection-error.truncated" in flags:
        # WHY: provenance: the note of that evidence row already names the file and how far it was read.
        flags.pop("collection-error.truncated")
        total = 0
    named = mapping(recorded_step.get("parser_error_reasons")).get(REASON_CUT)
    if isinstance(named, int):
        damaged = {name: count for name, count in flags.items() if name.rsplit(".", 1)[-1] in _NAMED_WHEN_CUT}
        if damaged and sum(damaged.values()) <= named:
            flags = {name: count for name, count in flags.items() if name not in damaged}
            total = 0
    if flags or fields or total:
        texts, unknown = row_cut_sentences({**flags, **{name.replace("_truncated_rows", "_truncated"): count for name, count in fields.items()}}, total)
        found.add_codes(unknown, step)
        lines += texts
    if previews:
        found.reading.append(Finding(f"기록 {previews:,}건은 화면용 미리보기만 줄였습니다. 전체 값은 원본 파일에 있습니다.", step).line)
    return lines


def _is_scan_cap(flag: str, disclosure: Mapping[str, object]) -> bool:
    return flag in NTFS_METADATA_SCAN_FLAGS or bool(disclosure.get("scan_coverage")) and flag.rsplit(".", 1)[-1] in SCAN_CAP_FLAGS


def _add_unfinished_tasks(
    found: RunDisclosures, run_summary: Mapping[str, object], planned: Mapping[str, Mapping[str, object]]
) -> None:
    """Tasks of the plan that did not finish and have no step row of their own."""
    named = {step_kind(step.get("name")) for step in rows(run_summary.get("steps"))}
    stopped: dict[str, list[str]] = {}
    for task_id, task in planned.items():
        status = str(task.get("status") or "")
        requested = mapping(task.get("requested_by"))
        asked = ""
        if requested:
            when = time_lines(requested.get("at"))
            actor = str(requested.get("actor") or "기록 없음")
            asked = f" 요청: {_ACTORS.get(actor, actor)}{f', {when[0]}' if when else ''}."
        if status in ("completed", "reused", "") or (task_id in named and not requested):
            continue
        said, unknown = message_sentences(str(task.get("reason") or task.get("message") or ""), task_id)
        found.add_codes(unknown, task_id)
        reason = " ".join(text for text in said if text)
        kept = task.get("artifact_count") if status == "partial" else None
        text = {
            "partial": "일부만 처리했습니다.",
            "failed": "처리하지 못했습니다.",
            "cancelled": "사용자가 중간에 멈췄습니다.",
            "skipped": "실행하지 않았습니다.",
        }.get(status, "시작하지 못했습니다.")
        kept_text = f" 저장된 기록은 {kept:,}건입니다." if isinstance(kept, int) else ""
        if NOT_CHOSEN in said:
            text, reason = NOT_CHOSEN, ""
        if status == "skipped" and reason:
            text, reason = reason, ""
        if status == "cancelled":
            stopped.setdefault(f"{f' 사유: {reason}.' if reason else ''}{asked}".replace("..", "."), []).append(task_id)
            continue
        finding = Finding(f"{text}{kept_text}{f' 사유: {reason}' if reason else ''}{asked}", task_id)
        if status == "skipped":
            found.left_out = [item for item in found.left_out if step_kind(item.step) != task_id] + [finding]
        elif finding not in found.affecting:
            found.affecting.append(finding)
    for said_once, tasks in stopped.items():
        found.add(f"사용자가 멈춰 처리하지 않은 항목이 {len(tasks):,}개 있습니다: {_task_names(tasks)}.{said_once}")


def failure_checks(run_summary: Mapping[str, object]) -> list[Mapping[str, object]]:
    """The checks for missed records, without those an unfinished task explains: it did not run, so nothing was missed."""
    planned = _plan_tasks(run_summary)
    stopped = {task_id for task_id, task in planned.items() if task.get("status") in ("cancelled", "skipped")}
    if planned.get("image-extract", {}).get("status") == "partial":
        stopped.add("files")
    explained = {f"artifact-yield-{task_id}" for task_id in stopped} | ({"files-scanned"} if "files" in stopped else set())
    checks = rows(mapping(run_summary.get("silent_failure_detection")).get("checks"))
    return [check for check in checks if str(check.get("id") or "") not in explained]


def _add_carving(found: RunDisclosures, carving: Mapping[str, object], display: EvidenceDisplay) -> None:
    skipped, partly, links = rows(carving.get("skipped")), rows(carving.get("partly_searched")), carving.get("skipped_links") or []
    if restarted := mapping(carving.get("restarted")):
        examples = ", ".join(display.show(str(path)) for path in restarted.get("examples") or [])  # type: ignore[attr-defined]
        found.reading.append(
            "앞 카빙의 기록과 맞지 않는 파일이 있어 카빙을 처음부터 다시 했습니다. "
            f"새로 생기거나 달라진 것 {restarted.get('changed_count', 0):,}개, 없어진 것 {restarted.get('gone_count', 0):,}개(예: {examples}). "
            "내용이 같아도 파일을 다시 복사했으면 맞지 않는 것으로 봅니다."
        )
        if missing := restarted.get("missing_candidate_count"):
            places = ", ".join(display.show(str(place)) for place in (restarted.get("missing_candidates") or [])[:3])  # type: ignore[index]
            found.add(f"앞 카빙이 찾은 후보 {missing:,}건은 같은 내용이 이 결과에 없습니다(파일@위치, 예: {places}).", "carve")
        if unread := [display.show(str(name)) for name in restarted.get("unread_and_replaced") or []]:  # type: ignore[attr-defined]
            named = ", ".join(unread[:10]) + (f" 외 {len(unread) - 10:,}개" if len(unread) > 10 else "")
            found.add(f"앞 카빙에서 내용을 확인하지 못한 {len(unread):,}개가 그 뒤 없어지거나 다른 것으로 바뀌어, 원래 내용에서는 찾지 못했습니다: {named}.", "carve")
    not_reached = sum(row.get("reason") == "candidate-cap-reached" for row in skipped)
    if skipped_count := len(skipped) - not_reached:
        found.add(f"읽지 못한 파일 {skipped_count:,}개는 카빙에서 건너뛰었습니다.", "carve")
    if not_reached:
        found.add(f"후보 수가 상한에 닿아 남은 파일 {not_reached:,}개에서는 찾지 않았습니다.", "carve")
    if skipped:
        found.skipped_paths = [display.show(str(row.get("path") or "")) for row in skipped]
    if partly:
        found.add(f"파일 {len(partly):,}개는 앞부분에서만 찾았고 그 뒤는 확인하지 못했습니다.", "carve")
        found.partly_searched = [(display.show(str(row["path"])), row["size"], row["searched_bytes"]) for row in partly]  # type: ignore[misc]
    if links:
        found.add(f"입력 폴더 밖을 가리키는 링크 {len(links):,}개는 따라가지 않아 그 내용은 보지 않았습니다.", "carve")  # type: ignore[arg-type]
        found.skipped_links = [display.show(str(path)) for path in links]  # type: ignore[attr-defined]


def _add_checks(found: RunDisclosures, run_summary: Mapping[str, object]) -> None:
    for check in failure_checks(run_summary):
        if check.get("level") not in ("warning", "failed"):
            continue
        said, unknown = message_sentences(str(check.get("message") or ""), "")
        found.add_codes(unknown, SILENT_STEP)
        found.checks_to_review.extend(text for text in said if text)


def _add_documents(found: RunDisclosures, documents: Mapping[str, object]) -> None:
    counts = documents.get("not_indexed_status_counts")
    if not isinstance(counts, Mapping):
        counts = {status: count for status, count in mapping(documents.get("text_status_counts")).items() if status != "ok"}
    missing = sum(count for count in counts.values() if isinstance(count, int))
    if missing:
        reasons, unknown = reasons_text(counts)
        found.add_codes(unknown, "docs")
        found.add(
            f"문서 {documents.get('candidate_count', 0):,}건 중 {missing:,}건은 본문을 검색 색인에 넣지 못해 검색 결과에 나오지 않습니다. 사유: {reasons}.",
            "docs",
        )
    elif mapping(documents.get("size_caps")).get("too_large_count"):
        found.add(f"크기 상한을 넘어 본문을 추출하지 않은 문서가 {documents['size_caps']['too_large_count']:,}건 있습니다.", "docs")  # type: ignore[index]
    for name, count_key, items_key, text in (
        ("attachments", "count", "indexed_count", "메일 첨부 {:,}건 중 {:,}건은 본문을 검색 색인에 넣었습니다."),
        ("archives", "archive_count", "document_count", "ZIP 파일 {:,}개에서 문서와 메일 {:,}개를 찾아 문서 후보에 넣었습니다."),
        ("mailboxes", "mailbox_count", "item_count", "Outlook 메일함(PST·OST) {:,}개에서 메일·일정·연락처 {:,}개를 읽어 문서 후보에 넣었습니다."),
    ):
        held = mapping(documents.get(name))
        if held.get(count_key):
            found.reading.append(text.format(held[count_key], held.get(items_key) or 0))
    chats = documents.get("chat_export_count")
    if isinstance(chats, int) and chats:
        found.absent = [kind for kind in found.absent if not kind.startswith("kakaotalk")]
        if unread_chats := chats - int(documents.get("chat_export_read_count") or 0):
            found.add(
                f"카카오톡에서 내보낸 대화로 보이는 파일 {unread_chats:,}개는 메시지 목록에 넣지 못했습니다. 문서에서 확인하세요.",
                "docs",
            )
    attachments = mapping(documents.get("attachments"))
    unread, unknown = reasons_text(mapping(attachments.get("not_indexed_status_counts")))
    found.add_codes(unknown, "docs")
    if unread:
        found.add(f"메일 첨부 {attachments.get('count', 0):,}건 중 본문을 색인하지 못한 것이 있습니다({unread}).", "docs")
    archives = mapping(documents.get("archives"))
    unread, unknown = reasons_text(mapping(archives.get("unread_member_kind_counts")))
    found.add_codes(unknown, "docs")
    named = bool(mapping(documents.get("unread_files")).get("listed"))
    if archives.get("unreadable_count") and not named:
        found.add(f"압축 파일 {archives['unreadable_count']:,}개를 열지 못해 안의 문서를 확인하지 못했습니다.", "docs", missing=True)
    if unread:
        found.reading.append(f"압축 파일 안에서 문서로 읽지 않은 항목: {unread}.")
    mailboxes = mapping(documents.get("mailboxes"))
    for key, text in (
        ("unreadable_count", "Outlook 메일함 {:,}개를 열지 못했습니다."),
        ("unread_item_count", "Outlook 메일함에서 항목 {:,}개를 읽지 못했습니다."),
        ("damaged", "손상이 있는 Outlook 메일함 {:,}개는 빠진 메일이 있을 수 있습니다."),
        ("truncated", "Outlook 메일함 {:,}개는 항목 상한까지만 색인했습니다."),
    ):
        value = mailboxes.get(key)
        count = len(value) if isinstance(value, list) else value
        if isinstance(count, int) and count and not (named and key == "unreadable_count"):
            found.add(text.format(count), "docs", missing=True)


def _add_unread_files(found: RunDisclosures, unread: Mapping[str, object], display: EvidenceDisplay, *, step: str = "", listed_in: str = "") -> None:
    listed, count = rows(unread.get("listed")), unread.get("count")
    if not isinstance(count, int) or not count:
        return
    if unread.get("possible_count"):
        found.unread_heading = "원문 확인이 필요한 파일"
    if count > len(listed):
        if listed_in:
            note = f"그 밖에 {count - len(listed):,}개가 더 있습니다. 문서 검색 결과는 `rapidtriage-docs.json`에서 확인하세요."
        elif listed:
            note = f"파일 목록에서 읽지 못한 {count:,}개 중 경로는 처음 {len(listed):,}개만 기록했습니다."
        else:
            note = f"읽지 못한 파일 {count:,}개의 경로는 기록되지 않았습니다."
        found.unread_remainders.append(note)
    files = [(display.show(str(row.get("path") or "")), read_failure_text(str(row.get("reason") or ""))) for row in listed]
    found.unread_files += files
    # WHY: provenance: the collector of the mail in a ZIP or mailbox names the same file with the same loss.
    told = {finding.place for finding in found.affecting}
    count -= sum(place in told for place, _reason in files)
    files = [row for row in files if row[0] not in told]
    if not files:
        return
    named = ", ".join(f"{place} ({reason})" for place, reason in files[:_NAMED_FILES])
    more = f" 외 {count - _NAMED_FILES:,}개" if count > _NAMED_FILES else ""
    partly = any(note in reason for _place, reason in files for note in (CUT_SHORT_NOTE, UNREAD_PART_NOTE))
    if unread.get("possible_count") == unread.get("count"):
        paths = ", ".join(place for place, _ in files[:_NAMED_FILES])
        found.add(f"{paths}{more}에서 본문 일부가 빠졌을 수 있습니다.", step)
    else:
        found.add(f"{'읽지 못했거나 일부만 읽은' if partly else '읽지 못한'} 파일 {count:,}개: {named}{more}.{listed_in}", step, missing=True)


def unopened_folder_lines(recorded: Mapping[str, object], display: EvidenceDisplay) -> list[str]:
    """The folders of the evidence that could not be listed: those that a user can be let into, and those Windows keeps."""
    unopened = mapping(recorded.get("unopened_folders"))
    lines: list[str] = []
    listed, count = rows(unopened.get("listed")), unopened.get("count")
    if listed and isinstance(count, int):
        named = ", ".join(f"{display.show(str(row.get('path') or ''))} ({row.get('reason')})" for row in listed[:_NAMED_FILES])
        more = f" 외 {count - _NAMED_FILES:,}개" if count > _NAMED_FILES else ""
        lines.append(
            f"폴더 {count:,}개를 열지 못했습니다: {named}{more}. 그 안의 파일은 파일 목록, 문서 검색, 흔적 수집 어디에도 없으므로 "
            "기록이 없다고 판단하지 마세요. 접근 권한을 확인한 뒤 다시 처리하거나 디스크 이미지 분석을 검토하세요."
        )
    kept = unopened.get("system_only")
    if isinstance(kept, list) and kept:
        named = ", ".join(display.show(str(path)) for path in kept)
        lines.append(
            f"보통 Windows만 여는 폴더라 보지 못했습니다: {named}. "
            "복원 지점이나 오프라인 파일의 사본, 그 밖의 자료가 들어 있을 수 있습니다. 확인하려면 디스크 이미지로 분석하세요."
        )
    return lines


def _add_timeline(found: RunDisclosures, excluded: Mapping[str, object]) -> None:
    parts = [
        text.format(int(excluded[key]))  # type: ignore[call-overload]
        for key, text in (
            ("out_of_range", "날짜로 볼 수 없는 시각 {:,}건"),
            ("duplicates", "중복 {:,}건"),
            ("copy_time_candidates", "사본의 시각만 있는 파일 {:,}개"),
        )
        if excluded.get(key)
    ]
    if parts:
        found.add(f"다음은 타임라인에 넣지 않았습니다: {', '.join(parts)}.", "timeline")
    for key, text in (
        ("unmapped_artifact_type_counts", "시각이 있지만 타임라인에 아직 연결되지 않은 기록이 {:,}건 있습니다. 이 기록은 종류별 목록에서 볼 수 있습니다."),
        ("excluded_artifact_type_counts", "요약·상태 기록 {:,}건은 사건이 아니라서 타임라인에 넣지 않았습니다."),
    ):
        counts = mapping(excluded.get(key))
        total = sum(count for count in counts.values() if isinstance(count, int))
        if not total:
            continue
        if key.startswith("unmapped"):
            found.add(text.format(total), "timeline")
        else:
            found.reading.append(text.format(total))
        found.add_codes((f"{name} {count}" for name, count in sorted(counts.items())), "timeline")


def _add_indicators(found: RunDisclosures, indicators: Mapping[str, object]) -> None:
    total = indicators.get("total_before_cap")
    if indicators.get("truncated"):
        found.add(f"지표 후보 {total or 0:,}건 중 상한까지만 저장했습니다.", "indicators")
    if indicators and not indicators.get("rule_count"):
        count = f" {total:,}건" if isinstance(total, int) else ""
        found.reading.append(f"증거에서 뽑은 URL·도메인·IP·해시{count}은 탐지 규칙과 일치한 것이 아니라 확인할 후보입니다.")


def _add_reading_notes(found: RunDisclosures, recorded: Mapping[str, object], display: EvidenceDisplay) -> None:
    for name, builds in mapping(recorded.get("reused_from_other_builds")).items():
        shown = ", ".join(
            f"{str(build['package_source_sha256'])[:12]} (Python {build.get('python_version')})" if build.get("package_source_sha256") else "기록 없음"
            for build in rows(builds)
        )
        found.add(f"다른 버전의 프로그램이 만든 결과를 다시 썼습니다. 만든 빌드 {shown}", str(name))
    for note in recorded.get("image_damage_notes") or ():  # type: ignore[union-attr]
        found.add(str(note), "image-extract", missing=True)
    for note in recorded.get("image_extraction_notes") or ():  # type: ignore[union-attr]
        found.add(re.sub(r"\s*목록은 \S+에 있습니다\.", "", str(note)), "image-extract")
    found.reading.extend(str(note) for note in recorded.get("image_reading_notes") or ())  # type: ignore[union-attr]
    if recorded.get("acquisition_copy_note"):
        found.reading.append("이미지나 폴더에서 추출한 사본을 분석했습니다. 사본에 남은 생성·접근 시각은 복사한 시각일 수 있어 타임라인에 쓰지 않았습니다.")
    if recorded.get("atime_note"):
        found.reading.append("파일의 마지막 접근 시각은 분석 중 파일을 읽으면서 바뀔 수 있으므로 사용자 행위의 근거로 쓰면 안 됩니다.")
    registry = mapping(recorded.get("registry_context"))
    if registry.get("cap_disclosure"):
        found.reading.append("레지스트리 요약 목록은 종류마다 최대 100개까지만 미리 보여 줍니다. 자동 실행 항목과 USB 장치는 모두 담았습니다.")
    for row in rows(registry.get("transaction_log_disclosures")):
        found.add(f"{row.get('hive_mount') or '레지스트리'}: {row.get('message_ko') or '적용하지 않은 변경 기록이 있습니다.'}", "artifacts-windows-registry", missing=bool(row.get("keys_not_read")))
    zone = mapping(recorded.get("timezone"))
    wall_clock = zone.get("local_wall_clock_event_count")
    if isinstance(wall_clock, int) and wall_clock:
        found.reading.append(f"시간대를 알 수 없는 현지 시각 {wall_clock:,}건은 바꾸지 않고 기록된 그대로 저장했습니다.")
    files = mapping(recorded.get("files"))
    if files.get("excluded_file_count"):
        kinds = counts_text(mapping(files.get("excluded_category_counts")), CATEGORY_LABELS)
        excluded = {reason: count for reason, count in mapping(files.get("exclusion_reason_counts")).items() if reason not in UNREAD_REASONS}
        reasons, unknown = reasons_text(excluded)
        found.add_codes(unknown, "files")
        found.reading.append(
            f"파일 {files['excluded_file_count']:,}개는 후보 목록에 넣지 않았습니다(사유: {reasons or '기록 없음'}, 종류: {kinds}). 전체 파일 목록에는 있습니다."
        )


def _add_tools(found: RunDisclosures, run_summary: Mapping[str, object], recorded: Mapping[str, object]) -> None:
    folder_input = mapping(run_summary.get("source")).get("type") in (None, "", "folder", "directory")
    documents = mapping(recorded.get("documents"))
    unread = mapping(documents.get("not_indexed_status_counts") or documents.get("text_status_counts"))
    matters = {
        "tesseract": bool(unread.get("no-text") or mapping(mapping(run_summary.get("summary")).get("file_category_counts")).get("images")),
        "yara": bool(mapping(recorded.get("indicators")).get("rule_count")),
        "sleuthkit": folder_input,
    }
    for name, info in mapping(recorded.get("missing_tools")).items():
        if not isinstance(info, Mapping) or info.get("available"):
            continue
        text = _TOOL_NOTES.get(name, f"{name}: {info.get('note') or '없음'}")
        if matters.get(name, True):
            found.add(text)
        else:
            found.idle_tools.append(_TOOL_NAMES.get(name, name))

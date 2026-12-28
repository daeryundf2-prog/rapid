"""What a run did not do or cut short, sorted for a reader: what may change the result, how to read it, what was absent.

Both reports state the limits of a run from here. Nothing the run recorded is dropped: a key without Korean
text ends up in :attr:`RunDisclosures.codes`, which the appendix lists as internal codes.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from .ai_agent_kinds import AI_AGENT_LABELS
from .evidence_display import EvidenceDisplay
from .report_codes import (
    NOT_CHOSEN,
    limit_sentences,
    message_sentences,
    reasons_text,
    row_cut_sentence,
)
from .report_run_record import mapping, rows
from .report_text import (
    CATEGORY_LABELS,
    NO_ROWS_NOTICE,
    counts_text,
    message_text,
    step_label,
)
from .report_times import time_lines
from .run.plan import (
    UNREAD_REASONS,
    iter_tasks,
    settled_run_plan,
    unread_document_count,
)
from .run.steps import NTFS_METADATA_SCAN_FLAGS, SCAN_CAP_FLAGS
from .run.summary.disclosures import cut_row_counts

SILENT_STEP = "silent-failure-detector"
FINISHED_STATUSES = frozenset({"completed", "reused", "ok"})
_NOT_RUN = frozenset({"skipped", "cancelled", "queued"})
_PLAN_NOTE = re.compile(r".+ (?:건너뜀|취소|일부 완료): ")
_CAP_MESSAGE = "상한/절단 적용"
_CHECK_MESSAGE = "누락 위험 점검"
_ACTORS = {"cli": "명령줄"}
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

    @property
    def line(self) -> str:
        return f"{step_label(self.step)}: {self.text}" if self.step else self.text


@dataclass(slots=True)
class RunDisclosures:
    affecting: list[Finding] = field(default_factory=list)
    reading: list[str] = field(default_factory=list)
    left_out: list[Finding] = field(default_factory=list)
    absent: list[str] = field(default_factory=list)
    idle_tools: list[str] = field(default_factory=list)
    codes: list[Finding] = field(default_factory=list)
    checks_to_review: list[str] = field(default_factory=list)
    skipped_paths: list[str] = field(default_factory=list)
    unread_files: list[tuple[str, str]] = field(default_factory=list)
    """``(path, why)`` of the folders and files that did not open or are damaged; ``why`` is empty when only that is known."""
    partly_searched: list[tuple[str, int, int]] = field(default_factory=list)
    skipped_links: list[str] = field(default_factory=list)
    recorded: bool = True

    def add(self, text: str, step: str = "") -> None:
        finding = Finding(text, step)
        if text and finding not in self.affecting:
            self.affecting.append(finding)

    def add_codes(self, codes: Iterable[str], step: str = "") -> None:
        for code in codes:
            finding = Finding(code, step)
            if finding not in self.codes:
                self.codes.append(finding)


def collect_disclosures(run_summary: Mapping[str, object]) -> RunDisclosures:
    found = RunDisclosures(recorded="disclosures" in run_summary)
    recorded = mapping(run_summary.get("disclosures"))
    planned = _plan_tasks(run_summary)
    _add_checks(found, run_summary)
    notes: list[Finding] = []
    for step in rows(run_summary.get("steps")):
        if step.get("name") != SILENT_STEP:
            _add_step(found, notes, step, recorded, planned)
    found.reading += grouped_lines(notes)
    _add_unfinished_tasks(found, run_summary, planned)
    named = {step.get("name") for step in rows(run_summary.get("steps"))}
    for name, codes in mapping(recorded.get("caps")).items():
        if name not in named and isinstance(codes, list):
            _add_limits(found, codes, str(name))
    _add_documents(found, mapping(recorded.get("documents")))
    _add_timeline(found, mapping(recorded.get("timeline_excluded")))
    _add_indicators(found, mapping(recorded.get("indicators")))
    display = EvidenceDisplay.for_run(run_summary)
    _add_reading_notes(found, recorded, display)
    _add_tools(found, run_summary, recorded)
    _add_carving(found, mapping(run_summary.get("carving")), display)
    return found


def unread_files(recorded: Mapping[str, object]) -> tuple[int, dict[str, str]]:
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
) -> None:
    """``notes`` takes what the step says about reading its result."""
    name = str(step.get("name") or "")
    kind = step_kind(name)
    messages = [str(item) for item in step.get("warning_messages") or [] if item]  # type: ignore[union-attr]
    # WHY: the summary counts every document by reason and every shortened evidence row by field, so the
    # step messages about them would say the same thing twice with fewer numbers.
    counted_rows = mapping(mapping(mapping(recorded.get("input_row_truncation")).get("by_step")).get(name))
    counted_documents = name == "docs" and bool(mapping(recorded.get("documents")).get("text_status_counts"))
    sentences: list[str] = []
    for message in messages:
        if message.startswith(_CAP_MESSAGE) and step.get("cap_disclosures"):
            continue
        if found.checks_to_review and message.startswith(_CHECK_MESSAGE):
            continue
        if _PLAN_NOTE.match(message) and planned.get(kind, {}).get("requested_by"):
            continue
        if counted_rows and "행 단위 절단" in message or counted_documents and message.startswith("문서 ") and "건: " in message:
            continue
        said, unknown = message_sentences(message, name)
        found.add_codes(unknown, name)
        said = [text.removeprefix(f"{step_label(name)} ") for text in said]
        sentences.extend(text for text in said if text and text.rstrip(".") != NO_ROWS_NOTICE and text not in sentences)
    codes = [str(code) for code in step.get("cap_disclosures") or mapping(recorded.get("caps")).get(name) or []]  # type: ignore[union-attr]
    said, unknown = limit_sentences([code for code in codes if not (sentences and ":" in code) and not (counted_documents and code.startswith("docs:"))])
    found.add_codes(unknown, name)
    limits = [text for text in said if text not in sentences]
    if counted_rows:
        limits += _row_cut_lines(found, counted_rows, name)
    if name.endswith("-extract") and step.get("skip_reasons"):
        reasons, unknown = reasons_text(mapping(step["skip_reasons"]))
        found.add_codes(unknown, name)
        sentences.append(f"추출하지 않은 항목의 사유: {reasons}.")
    status = str(step.get("status") or "")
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
        sentences = [" ".join(text for text in ("끝까지 처리하지 못했습니다.", *said, kept) if text)]
    for text in sentences:
        if text == _NO_KEYWORD or (status in FINISHED_STATUSES and level in ("none", "notice")):
            notes.append(Finding(text, name))
        else:
            found.add(text, name)
    for text in limits:
        found.add(text, name)


def _add_limits(found: RunDisclosures, codes: Iterable[object], step: str) -> None:
    said, unknown = limit_sentences([str(code) for code in codes])
    found.add_codes(unknown, step)
    for text in said:
        found.add(text, step)


def _row_cut_lines(found: RunDisclosures, disclosure: Mapping[str, object], step: str) -> list[str]:
    lines = []
    total, previews = cut_row_counts(disclosure)
    recorded = mapping(disclosure.get("flag_counts"))
    flags = {name: count for name, count in recorded.items() if not _is_scan_cap(name)}
    fields = {name: count for name, count in mapping(disclosure.get("count_fields")).items() if name != "payload_truncated_rows"}
    if len(flags) < len(recorded):
        # WHY: a scan that stopped early cut the list of evidence rows, not a value inside one; the step's own message says so.
        total = 0
    if flags or fields or total:
        text, unknown = row_cut_sentence({**flags, **{name.replace("_truncated_rows", "_truncated"): count for name, count in fields.items()}}, total)
        found.add_codes(unknown, step)
        lines.append(text)
    if previews:
        found.reading.append(Finding(f"기록 {previews:,}건은 화면용 미리보기만 줄였고 원래 값은 그대로 보존했습니다.", step).line)
    return lines


def _is_scan_cap(flag: str) -> bool:
    return flag in NTFS_METADATA_SCAN_FLAGS or flag.rsplit(".", 1)[-1] in SCAN_CAP_FLAGS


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
    not_reached = sum(row.get("reason") == "candidate-cap-reached" for row in skipped)
    if unread := len(skipped) - not_reached:
        found.add(f"읽지 못한 파일 {unread:,}개는 카빙에서 건너뛰었습니다.", "carve")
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
        found.add(
            f"카카오톡에서 내보낸 대화로 보이는 파일 {chats:,}개(이름이 KakaoTalk으로 시작)는 대화로 해석하지 않았습니다. 문서로만 넣었으니 문서에서 확인하세요.",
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
    if archives.get("unreadable_count"):
        found.add(f"압축 파일 {archives['unreadable_count']:,}개를 열지 못해 안의 문서를 확인하지 못했습니다.", "docs")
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
        if isinstance(count, int) and count:
            found.add(text.format(count), "docs")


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
        found.add(f"{row.get('hive_mount') or '레지스트리'}: {row.get('message_ko') or '적용하지 않은 변경 기록이 있습니다.'}", "artifacts-windows-registry")
    zone = mapping(recorded.get("timezone"))
    wall_clock = zone.get("local_wall_clock_event_count")
    if isinstance(wall_clock, int) and wall_clock:
        found.reading.append(f"시간대를 알 수 없는 현지 시각 {wall_clock:,}건은 바꾸지 않고 기록된 그대로 저장했습니다.")
    files = mapping(recorded.get("files"))
    found.unread_files = [(display.show(path), message_text(why)) for path, why in unread_files(recorded)[1].items()]
    found.unread_files += [
        (display.show(str(path)), message_text(why)) for path, why in mapping(recorded.get("unread_sources")).items()
    ]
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

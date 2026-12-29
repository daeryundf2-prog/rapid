"""The sections both reports are made of: evidence, findings, limits, processing record, hashes, file locations.

Every sentence is written from the records of the run. What a record does not hold is named as unknown, and
the limits that matter for the included items come before the complete list in the appendix.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence

from .evidence_state import changed_since, mixed_evidence
from .merged_results import MERGED_RESULT_NOTICE
from .report_codes import comparison_text, comparison_warning
from .report_disclosures import (
    COUNTED_ERRORS,
    FINISHED_STATUSES,
    SILENT_STEP,
    Finding,
    RunDisclosures,
    absent_sentence,
    collect_disclosures,
    grouped_lines,
    step_kind,
)
from .report_document import BLANK, FACT_HEADER, image_line
from .report_evidence import evidence_timezone, size_text, source_parts
from .report_items import ReportItem
from .report_markdown import (
    LINE_BREAK,
    markdown_code,
    markdown_line,
    markdown_lines,
    markdown_table,
    markdown_text,
)
from .report_run_record import (
    UNKNOWN,
    engine_fallback_reasons,
    mapping,
    rows,
    tool_facts,
    used_tool_version,
)
from .report_text import (
    CATEGORY_LABELS,
    LEVEL_LABELS,
    MODE_LABELS,
    PROFILE_LABELS,
    REVIEW_LABELS,
    STATUS_LABELS,
    label,
    labels,
    step_label,
    yes_no,
)
from .report_times import UNKNOWN_TIME, instant, korean_date, short_time, time_cell
from .submission import SKIP_REASON_LABELS
from .unread_partitions import chosen_by_examiner, recorded_unread_partitions

LIMIT_COUNT = 8
_NAMED_SOURCES = 5
_SHOWN_LINKS = 200
_PARSER_ERROR = "파서 오류가 있습니다"
_STEP_COUNT_KEYS = (
    "artifact_count",
    "candidate_count",
    "document_count",
    "event_count",
    "indicator_count",
    "extracted_count",
    "provider_count",
    "flagged_rows",
)
_UPKEEP_STEPS = frozenset({"manifest", "fingerprint", "persist", "report", "derived", "image-extract"})
_HASH_NAMES = (("sha256", "SHA-256"), ("sha1", "SHA-1"), ("md5", "MD5"))

Fact = tuple[str, str]


def fact_table(facts: Iterable[Fact], *, blanks: bool = False) -> list[str]:
    """A label and value sheet. ``blanks``: an empty value is a rule to fill in; otherwise its row is left out."""
    rows = [(name, value) for name, value in facts if value or blanks]
    if not rows:
        return []
    empty = ",".join(str(i) for i, (_, value) in enumerate(rows) if not value)
    form = [f"<!-- rapid-blank-rows {empty} -->"] if empty else []
    return [*form, *markdown_table(FACT_HEADER, ((name, value or BLANK) for name, value in rows)), ""]


def table(header: Sequence[str], body: Sequence[Sequence[str]]) -> list[str]:
    return [*markdown_table(header, body), ""] if body else []


def bullets(lines: Iterable[str]) -> list[str]:
    listed = [f"- {markdown_line(line)}" for line in lines if line]
    return [*listed, ""] if listed else []


def time_heading(items: Sequence[ReportItem]) -> str:
    """WHY: evidence times: a list that also holds a clock of an unknown zone names the zone at each time instead."""
    zoned = [instant(item.time, item.time_zone) is not None for item in items if item.time]
    return "시각(한국 표준시)" if zoned and all(zoned) else "시각"


def time_sentence(items: Sequence[ReportItem]) -> str:
    """How the times of these items are written; only what is true of them."""
    zoned = [instant(item.time, item.time_zone) is not None for item in items if item.time]
    said = "시각은 한국 표준시(KST)로 적고 UTC를 함께 적었습니다." if any(zoned) else ""
    if all(zoned):
        return said
    return f"{said} 시간대를 알 수 없는 시각은 증거에 적힌 대로 적고 그 사실을 표시했습니다.".strip()


def summary_table(items: Sequence[ReportItem], number: str) -> list[str]:
    tagged = any(item.tags for item in items)
    mixed = any(item.time and instant(item.time, item.time_zone) is None for item in items)
    header = ["번호", "내용", "종류", time_heading(items), "판정", *(["태그"] if tagged else [])]
    body = [
        [
            f"{number}.{index}",
            markdown_text(item.title) + (" (삭제됨)" if item.deleted else ""),
            item.kind,
            markdown_text(short_time(item.time, item.time_zone, with_zone=mixed)) + (" (사본)" if item.copy_time else ""),
            markdown_text(item.status),
            *([markdown_text(", ".join(item.tags)) or "-"] if tagged else []),
        ]
        for index, item in enumerate(items, start=1)
    ]
    return table(header, body)


def item_blocks(items: Sequence[ReportItem], number: str, *, detail: str, first_picture: int = 1) -> tuple[list[str], list[bytes]]:
    """One block per item, under a heading per tag when the examiner used tags; the pictures the blocks refer to."""
    lines: list[str] = []
    pictures: list[bytes] = []
    tagged = any(item.tags for item in items)
    group: str | None = None
    for index, item in enumerate(items, start=1):
        tag = item.tags[0] if item.tags else ""
        if tagged and tag != group:
            group = tag
            count = sum(1 for other in items if (other.tags[0] if other.tags else "") == tag)
            lines += [f"### {markdown_line(f'태그: {tag}' if tag else '태그 없음')} ({count}건)", ""]
        lines += [f"{'####' if tagged else '###'} {number}.{index} {markdown_line(item.title)}", "", *fact_table(_item_facts(item, detail))]
        if item.picture:
            pictures.append(item.picture)
            lines += [image_line(item.title, first_picture + len(pictures) - 1), ""]
    return lines, pictures


def _item_facts(item: ReportItem, detail: str) -> list[Fact]:
    """``detail``: ``brief`` (summary report), ``full`` or ``technical``."""
    note = f"{LINE_BREAK}{markdown_text(item.time_note)}" if item.time_note else ""
    when = time_cell(item.time, item.time_zone)
    tags = markdown_text(", ".join(item.tags[1:])) if len(item.tags) > 1 else ""
    reviewed = ", ".join(part for part in (item.reviewer, korean_date(item.reviewed_at)) if part)
    facts: list[Fact] = [
        ("파일 대조", item.file_warning),
        ("종류", item.kind),
        ("증거 안 위치", item.place),
        (item.time_label or "시각", f"{when}{note}" if when else UNKNOWN_TIME),
        ("상태", item.state),
        ("읽지 못한 부분", item.unread),
    ]
    if detail != "brief":
        facts.append(("크기", size_text(item.size) if not item.hash_note else ""))
    facts.append(item.incomplete)
    if detail != "brief":
        facts.extend(item.details)
        if item.excerpt and ("본문", item.excerpt) not in item.details:
            facts.append(("본문 일부", item.excerpt))
    # WHY: verdict: the name stands for who chose the item; without a verdict it must not read as "looked at, not reviewed".
    chosen = f" ({'' if item.judged else '보고서에 넣은 사람: '}{reviewed})" if reviewed else ""
    facts += [("판정", markdown_text(f"{item.status}{chosen}")), ("분석관 메모", item.note)]
    if detail != "brief":
        facts += [(f"검색 인용 {index}" if len(item.quotes) > 1 else "검색 인용", quote) for index, quote in enumerate(item.quotes, start=1)]
        digest = item.hashes.get("sha256")
        facts.append(("SHA-256", LINE_BREAK.join(part for part in (markdown_code(digest) if digest else "", item.hash_note, *item.hash_limits) if part) or UNKNOWN))
    facts += [("그 밖의 태그", tags), ("인용 번호", markdown_code(item.citation))]
    return facts


def skipped_items(manifest: Mapping[str, object]) -> list[str]:
    skipped = rows(manifest.get("skipped"))
    if not skipped:
        return []
    return [
        "### 담지 못한 항목",
        "",
        *(
            f"- {markdown_line(item.get('summary') or item.get('path') or item.get('bookmark_id'))}:"
            f" {markdown_line(label(SKIP_REASON_LABELS, item.get('reason', '')))}"
            for item in skipped
        ),
        "",
    ]


def key_limits(
    disclosures: RunDisclosures, items: Sequence[ReportItem], run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None
) -> list[str]:
    """The limits that bear on the included items and this evidence, most relevant first."""
    limits = [finding.line for finding in disclosures.affecting if finding.text == MERGED_RESULT_NOTICE]
    limits += [finding.line for finding in disclosures.affecting if finding.missing or finding.text == disclosures.unread_partitions]
    if disclosures.partly_read:
        limits.append(partly_read_sentence(disclosures.partly_read))
    deleted = sum(item.deleted and not item.name_only for item in items)
    names = sum(item.deleted and item.name_only for item in items)
    if names:
        limits.append(f"이 보고서의 항목 중 {names}건은 삭제된 파일의 이름과 기록만 남은 것입니다. 내용은 복구하지 못해 확인할 수 없습니다.")
    if deleted:
        limits.append(
            f"이 보고서의 항목 중 {deleted}건은 삭제된 파일에서 복구한 것입니다. 삭제된 뒤 그 자리에 다른 내용이 기록되었을 수 있어,"
            " 내용이 삭제 당시와 같다고 단정할 수 없습니다."
        )
    recovered = sum(item.recovered_record for item in items)
    if recovered:
        limits.append(f"이 보고서의 항목 중 {recovered}건은 비활성 영역에서 복원한 후보 기록입니다. 정상 기록과 같은 신뢰도로 볼 수 없습니다.")
    unknown = sum(item.activity_unknown for item in items)
    if unknown:
        limits.append(f"이 보고서의 항목 중 {unknown}건은 이벤트 로그 파일의 헤더가 손상되어 활성 기록인지 확인하지 못했습니다.")
    incomplete = sum(bool(item.incomplete[1]) for item in items)
    if incomplete:
        limits.append(
            f"이 보고서의 항목 중 {incomplete}건은 증거에서 끝까지 꺼내지 못한 파일의 것입니다. 사본의 크기와 해시는 원본의 값이 아니며, 사본에 없는 내용은 확인하지 못했습니다."
        )
    unread = sum(bool(item.unread) for item in items)
    if unread:
        limits.append(f"이 보고서의 항목 중 {unread}건은 내용의 전부나 일부를 읽지 못한 것입니다. 항목마다 읽지 못한 부분을 적었습니다.")
    copied = sum(item.copy_time for item in items)
    if copied:
        limits.append(f"파일 {copied}건의 수정 시각은 분석한 사본의 것만 있습니다. 증거의 파일시스템에 기록된 시각과 대조해야 합니다.")
    kinds = {item.step for item in items} - {"files"}
    related = [finding.line for finding in disclosures.affecting if kinds.intersection(finding.steps)]
    failed = _failed_steps(run_summary, kinds)
    if failed:
        limits.append(f"다음 단계는 일부 자료를 읽지 못했습니다: {failed}. 해당 자료에 흔적이 없다고 판단할 수 없습니다.")
    limits += [*related, *(finding.line for finding in disclosures.affecting if finding.step == "docs" and "docs" not in kinds)]
    limits += [f"{text} 기록이 없는 것인지 읽지 못한 것인지 확인이 필요합니다." for text in disclosures.checks_to_review if _PARSER_ERROR not in text]
    limits += [finding.line for finding in disclosures.affecting if not finding.step]
    limits += _record_limits(disclosures, run_summary, run_audit)
    return list(dict.fromkeys(limits))


def lacking_evidence(run_summary: Mapping[str, object]) -> list[str]:
    """What of the evidence was not read, one line for each limit that says so."""
    found = collect_disclosures(run_summary)
    lines = [finding.line for finding in found.affecting if finding.missing and not COUNTED_ERRORS.match(finding.text)]
    return [*lines, *([partly_read_sentence(found.partly_read)] if found.partly_read else [])]


def partly_read_sentence(sources: Sequence[str]) -> str:
    """Which sources this program read only up to its own limit; the first few by name."""
    more = f" 외 {len(sources) - _NAMED_SOURCES:,}개" if len(sources) > _NAMED_SOURCES else ""
    return f"다음 자료는 프로그램의 상한까지만 읽어 나머지 기록이 결과에 없습니다: {', '.join(sources[:_NAMED_SOURCES])}{more}."


def evidence_limits(case_payload: Mapping[str, object], run_summary: Mapping[str, object]) -> list[str]:
    """Whether the evidence was written to while it was read, and how many earlier decisions the report leaves out because
    their evidence is not proven the same."""
    mixed = mixed_evidence(run_summary)
    limits = [f"{mixed}."] if mixed else []
    if _is_of_present_outputs(run_summary) and changed_since(run_summary):
        limits.append(
            "이 결과를 만든 뒤에 증거 파일에 변경 기록이 생겼습니다. 판정은 처리할 때의 내용을 본 것이고, 항목의 파일 해시는 지금 파일의 값일 수 있습니다. "
            "증거를 다시 처리해 확인하세요."
        )
    waiting = rows(case_payload.get("earlier_decisions"))
    if not waiting:
        return limits
    marked = sum(bool(mapping(item.get("review")).get("include_in_report")) for item in waiting)
    return [
        *limits,
        f"이전 결과에서 한 판정과 북마크 {len(waiting)}건(보고서 포함으로 표시한 것 {marked}건)은 지금 결과와 같은 증거에서 나왔다는 것이 "
        "확인되지 않아 이 보고서에 넣지 않았습니다. '다시 확인할 이전 판정' 목록에 있습니다."
    ]


def _is_of_present_outputs(run_summary: Mapping[str, object]) -> bool:
    """``False`` when a stopped run left newer outputs beside the summary: what it says about the evidence is not about them."""
    from .case_db.output_contents import output_contents, outputs_id

    return mapping(run_summary.get("evidence_state")).get("outputs_id") == outputs_id(output_contents(mapping(run_summary.get("outputs"))))


def _failed_steps(run_summary: Mapping[str, object], related: set[str]) -> str:
    """Steps with read errors that the related findings do not name."""
    named = []
    for step in rows(run_summary.get("steps")):
        errors = step.get("parser_error_count")
        if isinstance(errors, int) and errors and step.get("name") not in related:
            named.append(f"{step_label(step.get('name'))} {errors:,}건")
    return ", ".join(named)


def _record_limits(
    disclosures: RunDisclosures, run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None
) -> list[str]:
    limits = []
    if not disclosures.recorded or not rows(run_summary.get("steps")):
        limits.append("처리 한계 기록이 없어 결과가 증거 전체를 담은 것인지 확인할 수 없습니다.")
    if not evidence_timezone(run_summary):
        limits.append("증거에 설정된 시간대를 확인하지 못했습니다. 한국 표준시로 바꿔 적은 시각은 UTC 시각과 함께 보아야 합니다.")
    if not any(digest for _path, _size, digest in source_parts(run_summary, run_audit)):
        limits.append("증거 원본의 해시 기록이 없어 취득 당시와 같은 자료인지 이 보고서로 확인할 수 없습니다.")
    if not used_tool_version(run_summary, run_audit):
        limits.append("분석에 쓴 프로그램 버전의 기록이 없어 같은 조건으로 재현할 수 있는지 확인할 수 없습니다.")
    if mapping(run_summary.get("validation")).get("validation_required") is True:
        limits.append("처리 기록이 결과를 다른 도구나 원본과 대조하도록 요구합니다.")
    limits.append("다른 포렌식 도구와 결과를 대조한 기록은 없습니다. 중요한 사실은 원본이나 다른 도구로 확인해야 합니다.")
    return limits


def limits_section(limits: Sequence[str], disclosures: RunDisclosures, *, appendix: str) -> list[str]:
    """The first limits in words, then how many more the appendix lists."""
    rest = len({*limits, *(finding.line for finding in disclosures.affecting)}) - min(len(limits), LIMIT_COUNT)
    more = f"결과에 영향을 줄 수 있는 그 밖의 한계 {rest}건은 {appendix}에 있습니다."
    return [*bullets(limits[:LIMIT_COUNT]), more if rest else f"결과를 읽을 때 알아 둘 점은 {appendix}에 있습니다.", ""]


def disclosure_section(
    disclosures: RunDisclosures, run_audit: Mapping[str, object] | None, *, limits: Sequence[str] = ()
) -> list[str]:
    """Everything else the run disclosed, grouped. ``limits``: the list of which :func:`limits_section` prints the start."""
    shown = limits[:LIMIT_COUNT]
    lines = dict.fromkeys([*limits, *(finding.line for finding in disclosures.affecting)])
    affecting = bullets([line for line in lines if line not in shown])
    return [
        "### 결과에 영향을 주는 것",
        "",
        *(["한계를 적은 장에 있는 것은 다시 적지 않았습니다.", ""] if shown else []),
        *(affecting or ["그 밖에 기록된 것이 없습니다." if shown else "기록된 것이 없습니다.", ""]),
        *absent_section(disclosures),
        *side_notes(disclosures, run_audit),
    ]


def absent_section(disclosures: RunDisclosures) -> list[str]:
    lines = []
    if disclosures.absent:
        lines += ["### 해당 자료가 없어 넘어간 것", "", markdown_text(absent_sentence(disclosures.absent)), ""]
    if disclosures.left_out:
        lines += ["### 실행하지 않은 처리", "", *bullets(grouped_lines(disclosures.left_out))]
    return lines


def side_notes(disclosures: RunDisclosures, run_audit: Mapping[str, object] | None) -> list[str]:
    """How to read the result, the files carving left out, and the keys that have no Korean text."""
    lines = []
    idle = ", ".join(disclosures.idle_tools)
    reading = [*disclosures.reading]
    if idle:
        reading.append(f"분석한 컴퓨터에 없던 보조 프로그램: {idle}. 이번 증거의 결과에는 영향이 없습니다.")
    if reading:
        lines += ["### 결과를 읽을 때 알아 둘 점", "", *bullets(reading)]
    if disclosures.unread_files or disclosures.unread_remainders:
        lines += [f"### {disclosures.unread_heading}", "", *(f"- {markdown_code(place)}: {markdown_line(reason)}" for place, reason in disclosures.unread_files), ""]
        for note in disclosures.unread_remainders:
            lines += [note, ""]
    if disclosures.skipped_paths:
        lines += ["### 카빙에서 건너뛴 파일", "", *(f"- {markdown_code(path)}" for path in disclosures.skipped_paths), ""]
    if disclosures.partly_searched:
        ranges = (f"- {markdown_code(path)}: {size:,}바이트 중 앞 {searched:,}바이트" for path, size, searched in disclosures.partly_searched)
        lines += ["### 카빙에서 일부만 본 파일", "", *ranges, ""]
    if disclosures.skipped_links:
        lines += ["### 카빙에서 따라가지 않은 링크", "", *(f"- {markdown_code(path)}" for path in disclosures.skipped_links[:_SHOWN_LINKS]), ""]
        more = len(disclosures.skipped_links) - _SHOWN_LINKS
        if more > 0:
            lines += [f"그 밖에 {more:,}개가 더 있습니다. 전체 목록은 카빙 결과 파일의 `skipped_links`에 있습니다.", ""]
    codes = [*disclosures.codes, *(Finding(reason) for reason in engine_fallback_reasons(run_audit))]
    by_step: dict[str, list[str]] = {}
    for code in codes:
        by_step.setdefault(code.step, []).append(markdown_code(code.text))
    if codes:
        lines += [
            "### 내부 코드",
            "",
            "> 프로그램이 남긴 기록 원문입니다. 제조사에 문의할 때 쓰입니다.",
            "",
            *(f"- {f'{step_label(step)}: ' if step else ''}{', '.join(texts)}" for step, texts in by_step.items()),
            "",
        ]
    return lines


def step_count(step: Mapping[str, object]) -> int | None:
    """How many records a step kept; ``None`` when it does not count any."""
    return next((count for key in _STEP_COUNT_KEYS if isinstance(count := step.get(key), int)), None)


def _seconds(duration: object) -> str:
    if not isinstance(duration, (int, float)):
        return "-"
    return f"{duration / 1000:.1f}초" if duration >= 100 else "0.1초 미만"


def _carving_step(run_summary: Mapping[str, object]) -> list[Mapping[str, object]]:
    """Carving that ran, as a step row: the run summary keeps its result beside the steps, not among them."""
    carving = mapping(run_summary.get("carving"))
    if not carving:
        return []
    # WHY: a run that read every file still searched only the start of an evidence file above the scan limit.
    status = carving.get("status")
    if status == "complete":
        status = "partial" if carving.get("search_coverage") == "partial" else "completed"
    return [{"name": "carve", "status": status, "artifact_count": mapping(carving.get("summary")).get("candidate_count")}]


def step_table(run_summary: Mapping[str, object], disclosures: RunDisclosures) -> list[str]:
    """The steps that ran and produced something or need a look; :func:`absent_section` names the rest."""
    steps = [*rows(run_summary.get("steps")), *_carving_step(run_summary)]
    if not steps:
        return [f"단계별 처리 기록: {UNKNOWN}", ""]
    unlisted = {*disclosures.absent, *(step_kind(finding.step) for finding in disclosures.left_out)}
    body = []
    upkeep = []
    for step in steps:
        name = str(step.get("name") or "")
        if name == SILENT_STEP or step_kind(name) in unlisted:
            continue
        if name in _UPKEEP_STEPS and step_status(step) == STATUS_LABELS["completed"]:
            upkeep.append(step_label(name))
            continue
        duration = step.get("duration_ms")
        count = step_count(step)
        body.append(
            [
                markdown_text(step_label(name)),
                step_status(step),
                f"{count:,}" if count is not None else "-",
                _seconds(duration),
            ]
        )
    lines = table(("단계", "상태", "건수", "걸린 시간"), body)
    if upkeep:
        lines += [f"준비와 저장 단계({', '.join(upkeep)})는 모두 끝났습니다.", ""]
    return lines


def step_status(step: Mapping[str, object]) -> str:
    status = str(step.get("status") or "")
    errors = step.get("parser_error_count")
    if isinstance(errors, int) and errors:
        return f"일부 읽지 못함({errors:,}건)"
    if status in FINISHED_STATUSES and str(step.get("warning_level") or "none") not in ("none", "notice"):
        return "완료, 한계 있음"
    return markdown_text(STATUS_LABELS.get(status) or status or UNKNOWN)


def check_result(run_summary: Mapping[str, object], disclosures: RunDisclosures | None = None) -> str:
    """What the check for silent failures found: how many points need a look, not whether the check ran."""
    report = mapping(run_summary.get("silent_failure_detection"))
    step = next((row for row in rows(run_summary.get("steps")) if row.get("name") == SILENT_STEP), {})
    count = report.get("risk_check_count", mapping(step).get("risk_check_count"))
    if not count and report.get("check_count") == 0:
        return "점검 기록 없음"
    if not isinstance(count, int):
        return ""
    if disclosures is not None:
        # WHY: provenance: the check reads the outputs of the steps; damage of the evidence image is recorded beside them.
        count += len(mapping(run_summary.get("disclosures")).get("image_damage_notes") or ())  # type: ignore[arg-type]
        count += 0 if chosen_by_examiner(run_summary) else len(recorded_unread_partitions(run_summary))
        if not count and disclosures.lack_evidence:
            return "점검한 항목에는 이상이 없으나, 읽지 못한 자료가 있습니다."
    return f"확인 필요 {count}건" if count else "이상 없음"


def settings_facts(run_summary: Mapping[str, object]) -> list[Fact]:
    """The options the run was started with."""
    processing, profile = mapping(run_summary.get("processing")), mapping(run_summary.get("profile"))
    caps = {**mapping(run_summary.get("resource_caps")), **mapping(processing.get("caps"))}

    def cap(key: str, unit: str) -> str:
        value = caps.get(key)
        if not isinstance(value, int):
            return UNKNOWN
        return (size_text(value) if unit == "바이트" else f"{value:,}{unit}") if value else "제한 없음"

    def option(value: object) -> str:
        return yes_no(value) if isinstance(value, bool) else UNKNOWN

    keywords, categories = profile.get("keywords"), profile.get("file_scan_categories")
    reused = processing.get("reused_outputs")
    return [
        ("분석 모드", markdown_text(label(MODE_LABELS, run_summary.get("mode") or UNKNOWN))),
        ("처리 방식", markdown_text(label(PROFILE_LABELS, processing.get("profile_label") or "unknown"))),
        ("검색어", markdown_text(", ".join(map(str, keywords))) if isinstance(keywords, list) else ""),
        ("파일 종류", markdown_text(labels(CATEGORY_LABELS, categories)) if isinstance(categories, list) else ""),
        ("추출 크기 상한", cap("max_extract_size_bytes", "바이트")),
        ("추출 파일 수 상한", cap("max_file_count", "개")),
        ("메모리 상한", cap("memory_cap_bytes", "바이트")),
        (
            "읽기 전용 실행",
            f"{option(mapping(run_summary.get('safety')).get('read_only'))}{LINE_BREAK}추출한 사본을 저장하지 않는 설정이며 쓰기방지 장치가 아닙니다.",
        ),
        ("시험 실행", option(processing.get("dry_run"))),
        ("다시 쓴 결과", markdown_text(", ".join(step_label(name) for name in reused)) if isinstance(reused, list) else ""),
        ("처리 경고 수", f"{processing.get('warning_count', 0)}건"),
        ("가장 높은 경고", markdown_text(label(LEVEL_LABELS, processing.get("highest_warning_level", "none")))),
    ]


def review_facts(case_payload: Mapping[str, object], manifest: Mapping[str, object]) -> list[Fact]:
    case, summary = mapping(case_payload.get("summary")), mapping(manifest.get("summary"))
    selection = ("보고서 포함 항목 수", f"{case.get('report_item_count', 0)}건")
    if mapping(manifest.get("options")).get("include_all"):
        selection = ("전체 제출 대상 수", f"{summary.get('report_candidate_count', 0)}건")
    return [
        ("표시한 항목 수(북마크·판정·보고서 포함)", f"{case.get('bookmark_count', 0)}건"),
        selection,
        ("해시 산출 항목 수", f"{summary.get('hashed_item_count', 0)}건"),
        ("해시 산출 제외 항목 수", f"{summary.get('skipped_count', 0)}건"),
        ("해시를 계산하지 못한 파일 수", f"{summary['unhashed_item_count']}건" if summary.get("unhashed_item_count") else ""),
        ("폴더 기록 항목 수(해시 없음)", f"{summary['folder_item_count']}건" if summary.get("folder_item_count") else ""),
    ]


def reviewed_pivots(manifest: Mapping[str, object]) -> list[str]:
    """Only indicators and file comparisons selected for this submission."""
    names = {"indicators": "지표", "compare": "파일 비교"}
    body = []
    for bookmark in rows(manifest.get("items")):
        kind = names.get(str(mapping(bookmark.get("reference")).get("command")))
        if not kind:
            continue
        review = mapping(bookmark.get("review"))
        warning = comparison_warning(mapping(bookmark.get("reference")))
        summary = comparison_text(bookmark.get("summary")) or str(bookmark.get("bookmark_id") or "")
        body.append(
            [
                kind,
                markdown_text(f"{warning} {summary}".strip()),
                markdown_text(label(REVIEW_LABELS, review.get("status") or "unreviewed")),
                "예" if review.get("include_in_report") else "아니요",
                markdown_lines(bookmark.get("note") or "") or "-",
            ]
        )
    return ["### 검토한 지표와 파일 비교", "", *table(("종류", "내용", "판정", "보고서 포함", "메모"), body)] if body else []


def tool_section(run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None) -> list[str]:
    unread = "프로그램 해시" if used_tool_version(run_summary, run_audit) else "프로그램 버전"
    missing = (
        [f"처리 작업의 감사 기록을 읽지 못해 분석에 쓴 {unread}, 엔진, 원본 해시를 확인하지 못했습니다.", ""] if run_audit is None else []
    )
    return [*missing, *fact_table(tool_facts(run_summary, run_audit))]


def hash_section(items: Sequence[ReportItem], number: str) -> list[str]:
    """Every included file with all recorded digests and the time as recorded, to the last digit."""
    body = []
    for index, item in enumerate(items, start=1):
        values = [f"{name} {markdown_code(item.hashes[key])}" for key, name in _HASH_NAMES if item.hashes.get(key)]
        described = [f"{size_text(item.size) or '크기 기록 없음'}{f'{LINE_BREAK}{item.hash_note}' if item.hash_note else ''}", *(values or [UNKNOWN])]
        if not values and item.hash_note:
            described = [item.hash_note]
        if item.file_warning:
            described.insert(0, item.file_warning)
        if item.hash_limits:
            described = [*(described if values else described[:-1]), *item.hash_limits]
        if item.incomplete[1]:
            described.append(" ".join(item.incomplete))
        if item.time:
            described.append(f"기록된 시각 원문 {markdown_code(item.time)}")
        # WHY: this list also stands alone (hash-only report); the citation ties the size to its evidence item in the manifest.
        if item.citation:
            described.append(f"인용 번호 {markdown_code(item.citation)}")
        body.append([f"{number}.{index}", LINE_BREAK.join([item.file_place, *described])])
    if not body:
        return ["해시를 계산한 파일이 없습니다.", ""]
    fresh = "해시는 보고서를 만들 때 분석 사본을 다시 읽어 계산했습니다. 삭제된 파일은 복구한 사본의 해시입니다."
    if not any(item.hashes.get(key) for item in items for key, _ in _HASH_NAMES):
        fresh = "해시를 계산한 파일이 없습니다."
    unverified = sum(item.unverified and bool(item.hashes) for item in items)
    if unverified:
        fresh += (
            f" 파일 {unverified}건은 처리하거나 검토할 때 계산한 해시가 없어 현재 해시와 비교하지 못했습니다."
            " 처리할 때 기록한 크기와 다른 파일은 그 가운데 없습니다."
        )
    return [fresh, "", *table(("번호", "파일과 해시"), body)]


def location_section(
    run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None, attachments: Sequence[tuple[str, str]], note: str
) -> list[str]:
    """Where the evidence and the result are on the examiner's computer; no other section prints such a path."""
    source = mapping(run_summary.get("source"))
    images = [path for path, _size, _digest in source_parts(run_summary, run_audit) if path] or [
        str(source.get("source_path") or run_summary.get("root") or "")
    ]
    analysis = str(source.get("analysis_root") or "")
    facts = [
        ("증거 원본", LINE_BREAK.join(markdown_code(path) for path in images if path) or UNKNOWN),
        ("추출한 사본", markdown_code(analysis) if analysis and analysis not in images else ""),
        ("처리 결과", markdown_code(run_summary.get("output_dir") or "") or UNKNOWN),
    ]
    files = [[markdown_code(name), markdown_text(text)] for name, text in attachments]
    return ["분석한 컴퓨터에서의 위치입니다.", "", *fact_table(facts), *([markdown_text(note), ""] if note else []), *table(("파일", "내용"), files)]


def output_path(run_summary: Mapping[str, object], path: object) -> str:
    """``path`` below the result folder that :func:`location_section` names; any other path as it is."""
    folder, text = str(run_summary.get("output_dir") or "").rstrip("\\/"), str(path or "")
    return text[len(folder) :].lstrip("\\/") if folder and text.startswith(folder) else text

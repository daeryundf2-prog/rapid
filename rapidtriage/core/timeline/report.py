"""Timeline report text and the timeline.json writer."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path

from ..audit import replaced_atomically
from ..evidence_json import decimal_number
from ..evidence_text import JSON_ERRORS, PLAIN_ERRORS
from ..filetime import LOCAL_TIMEZONE_LABELS
from ..report_grade import as_mapping
from ..report_markdown import markdown_code, markdown_line
from ..report_text import TIME_ORIGIN_LABELS, event_text, label, row_limits
from .spool import EventSpool, encode_event
from .times import _is_wall_clock
from .timezones import TimeBasisCounts, time_basis_header


def build_timeline_report(payload: Mapping[str, object]) -> str:
    return "\n".join(_report_lines(payload)) + "\n"


def write_timeline_report(payload: Mapping[str, object], output: Path) -> None:
    # WHY: a --resume writes the report again over the finished one; a write cut by a full disk keeps the earlier report's bytes.
    with replaced_atomically(output, errors=PLAIN_ERRORS) as handle:
        for line in _report_lines(payload):
            handle.write(line)
            handle.write("\n")


def _report_lines(payload: Mapping[str, object]) -> Iterator[str]:
    inputs = payload.get("inputs", {})
    summary = as_mapping(payload.get("summary", {}))
    events: Iterable[object] = payload.get("events") or ()
    timezone = as_mapping(summary.get("timezone"))
    evidence_tz = timezone.get("evidence_timezone")
    basis = TimeBasisCounts()
    activity = ActivityCounts(summary)
    undetermined_count = 0
    for event in events:
        if isinstance(event, Mapping):
            basis.add(event)
            activity.add(event)
            undetermined_count += event.get("timezone") in LOCAL_TIMEZONE_LABELS

    lines = [
        "# Rapid 타임라인 보고서",
        "",
        f"- 생성 시각: `{payload.get('generated_at', '')}`",
        f"- 이벤트 수: {summary.get('event_count', 0)}",
        f"- 가장 이른 이벤트: `{summary.get('earliest_event_at')}`",
        f"- 가장 늦은 이벤트: `{summary.get('latest_event_at')}`",
        *(
            [
                f"- 시간대 미확정 현지 시각 범위: `{timezone.get('local_wall_clock_earliest')}` ~ "
                f"`{timezone.get('local_wall_clock_latest')}` (벽시계 원문, 위 UTC 범위와 비교·정렬하지 않음)"
            ]
            if timezone.get("local_wall_clock_earliest")
            else []
        ),
        "",
        "## 시각 기준",
        "",
        time_basis_header(basis),
        (
            f"- 증거 시스템 시간대: {markdown_code(evidence_tz.get('name'))} ("
            + (f"UTC{evidence_tz.get('utc_offset')}, " if evidence_tz.get("utc_offset") else "")
            + f"bias {evidence_tz.get('bias_minutes')} min, 레지스트리 보고)"
            if isinstance(evidence_tz, Mapping)
            else "- 증거 시스템 시간대: 보고되지 않음 (레지스트리 TimeZoneInformation 없음)"
        ),
        f"- 파일 시각 출처: {label(TIME_ORIGIN_LABELS, summary.get('file_time_origin') or 'unknown')}",
        "- 취득 사본 시각(호스트 mtime/ctime/atime)은 증거 시각이 아니므로 이벤트로 넣지 않았습니다"
        f" (사본 시각만 있는 파일 후보 {summary.get('acquisition_copy_time_candidates_not_emitted', 0)}건,"
        f" 선택하지 않은 범주라 시각을 싣지 않은 파일 {summary.get('unselected_category_files_not_emitted', 0)}건).",
        f"- 범위 밖 시각 제외: {summary.get('out_of_range_excluded_count', 0)}건 (1980-01-01 이전, DOS 0 시각, "
        f"{_valid_range_max_text(summary)} 이후)",
        f"- 해석 불가 시각: {summary.get('unparseable_timestamp_count', 0)}건",
        f"- 중복 제거: {summary.get('duplicate_events_removed', 0)}건, 라벨 변형 병합: {summary.get('label_variants_merged', 0)}건, "
        f"키 단위 병합: {summary.get('key_level_events_collapsed', 0)}건, 탐지-이벤트 병합: {summary.get('eventlog_detections_merged', 0)}건",
        f"- PE 링크/컴파일 시각(빌드 스탬프)은 이벤트 아님: {sum((summary.get('build_stamp_fields_not_emitted') or {}).values())}개 필드",
    ]
    unmapped = as_mapping(summary.get("unmapped_artifact_type_counts"))
    excluded_types = as_mapping(summary.get("excluded_artifact_type_counts"))
    lines += [
        f"- 타임라인 미반영 아티팩트 행: 매핑 없음 {sum(int(value or 0) for value in unmapped.values())}건"
        f" (시각 필드는 있으나 이벤트 규칙 없음), 설계상 제외 {sum(int(value or 0) for value in excluded_types.values())}건"
        " (요약·재기록 행 등). 유형별 내역은 아래에 있습니다.",
        f"- 시간대 미확정 이벤트: {undetermined_count}건"
        " (오프셋 없는 현지 벽시계 시각을 원문 그대로 저장, KST/UTC 오프셋을 붙이지 않음)",
        "",
        *activity.lines(),
        "",
    ]
    if unmapped:
        lines += [
            "### 타임라인 매핑이 없는 아티팩트 유형 (시각 필드 있음, 이벤트 미생성)",
            "",
            *[f"- `{name}`: {count}" for name, count in sorted(unmapped.items())],
            "",
        ]
    if excluded_types:
        lines += [
            "### 타임라인에서 설계상 제외한 아티팩트 유형",
            "",
            *[f"- `{name}`: {count}" for name, count in sorted(excluded_types.items())],
            "",
        ]

    lines += ["## 입력 자료", ""]
    if isinstance(inputs, dict):
        for key, title in (("files", "파일 목록"), ("docs", "문서 검색 결과"), ("artifacts", "아티팩트")):
            rows = [str(row) for row in inputs.get(key) or []]
            folders = sorted({str(Path(row).parent) for row in rows})
            if len(rows) > 1 and len(folders) == 1:
                lines.append(f"- {title}: `{folders[0]}` 폴더의 파일 {len(rows)}개")
            else:
                lines += [f"- {title}: `{row}`" for row in rows] or [f"- {title}: 없음"]
        lines.append("")

    lines.extend(["## 이벤트 종류별 수", ""])
    event_type_counts = summary.get("event_type_counts", {})
    if isinstance(event_type_counts, dict) and event_type_counts:
        merged = as_mapping(summary.get("merged_event_type_counts"))
        for name in sorted({*event_type_counts, *merged}):
            note = f" (같은 시각의 다른 종류 이벤트에 합쳐진 {merged[name]}건 별도)" if merged.get(name) else ""
            lines.append(f"- `{name}`: {event_type_counts.get(name, 0)}{note}")
    else:
        lines.append("- 없음")

    lines.extend(["", "## 타임라인", ""])
    if not events:
        lines.append("- 없음")
    yield from lines
    for event in events:
        if isinstance(event, dict):
            yield _event_line(event)


def _event_line(event: Mapping[str, object]) -> str:
    caveat = timeline_report_caveat(event)
    suffix = f" — {caveat}" if caveat else ""
    kind = event.get("timestamp_kind")
    labels = event.get("labels")
    if isinstance(labels, list) and len(labels) > 1:
        kind = "/".join(str(label) for label in labels)
    kind_text = f" [{kind}]" if kind else ""
    return (
        f"- `{event.get('timestamp')}`{kind_text} `{event.get('source')}` `{event.get('event_type')}` "
        f"{markdown_code(event.get('path'))}: {markdown_line(event_text(event.get('summary')))}{suffix}"
    )


_OTHER_RECYCLE_BODIES = {
    "empty": "$R이 비었음",
    "zero-filled": "$R 내용이 전부 0",
    "size-mismatch": "$R 크기가 기록과 다름",
    "reused": "$R 저장 자리를 다른 파일이 씀",
    "partly-reused": "$R 저장 자리 일부를 다른 파일이 씀",
    "unconfirmed": "복구한 $R이 원래 내용인지 확인 못 함",
    "incomplete-copy": "$R을 이미지에서 끝까지 꺼내지 못함",
    "folder-files": "지워진 폴더 안의 파일을 복구함",
    "unreadable": "$R을 읽지 못함",
    "unlisted": "휴지통 폴더 목록을 읽지 못해 $R이 있는지 모름",
    "ambiguous": "$R이 어느 것인지 알 수 없음",
}


class ActivityCounts:
    """Lawyer-facing activity counts that must not be misread: active logons apart from
    recovered (slack/inactive) logon candidates, Recycle Bin entries with/without a body."""

    def __init__(self, timeline_summary: Mapping[str, object] | None = None) -> None:
        unread = (timeline_summary or {}).get("recycle_indexes_without_time")
        self.unread_indexes = unread if isinstance(unread, int) else 0
        self.active: Counter[str] = Counter()
        self.recovered: Counter[str] = Counter()
        self.unknown: Counter[str] = Counter()
        self.recycle: Counter[str] = Counter()

    def add(self, event: Mapping[str, object]) -> None:
        details = event.get("details") if isinstance(event.get("details"), Mapping) else {}
        event_type = str(event.get("event_type") or "")
        if event_type == "eventlog-logon-success":
            self.active[str(details.get("logon_type") or "?")] += 1
        elif event_type == "eventlog-recovery-candidate" and details.get("event_category") == "logon-success":
            self.recovered[str(details.get("logon_type") or "?")] += 1
        elif event_type == "eventlog-activity-unknown" and details.get("event_category") == "logon-success":
            self.unknown[str(details.get("logon_type") or "?")] += 1
        elif details.get("artifact_type") == "recycle-bin-entry":
            self.recycle[str(details.get("recycle_body_status") or "unknown")] += 1

    def lines(self) -> list[str]:
        active, recovered, recycle = self.active, self.recovered, self.recycle

        def by_type(counter: Counter[str]) -> str:
            ordered = sorted(counter.items(), key=lambda item: ((number := decimal_number(item[0])) is None, number or 0, item[0]))
            return ", ".join(f"유형 {name}: {count}건" for name, count in ordered) or "없음"

        lines = ["## 활동 집계", ""]
        if active or recovered:
            lines.append(
                f"- 로그온 성공(4624): 활성 {sum(active.values())}건 ({by_type(active)})"
                f" / 복원 후보 {sum(recovered.values())}건 ({by_type(recovered)})"
                ": 복원 후보(슬랙·비활성 레코드)는 활성 로그온 합계에 넣지 않습니다."
            )
        if self.unknown:
            lines.append(
                f"- 로그온 성공(4624), 활성 여부 미상: {sum(self.unknown.values())}건 ({by_type(self.unknown)})"
                ": 이벤트 로그 파일의 헤더가 손상되어 활성 기록인지 확인하지 못했으며, 위 합계에 넣지 않습니다."
            )
        if recycle:
            unknown = sum(count for status, count in recycle.items() if status not in ("present", "missing", *_OTHER_RECYCLE_BODIES))
            lines.append(
                f"- 휴지통($I) 항목: {sum(recycle.values())}건. 대응 $R 본문 있음 {recycle['present']}건,"
                f" 대응 본문 없음 {recycle['missing']}건"
                + "".join(f", {shown} {recycle[status]}건" for status, shown in _OTHER_RECYCLE_BODIES.items() if recycle[status])
                + (f", 확인 불가 {unknown}건" if unknown else "")
            )
        if self.unread_indexes:
            lines.append(
                f"- 휴지통 기록($I) {self.unread_indexes}건은 지운 시각을 읽지 못해 위 휴지통 항목 수와 타임라인에 없습니다."
            )
        if len(lines) == 2:
            lines.append("- 해당 없음")
        return lines


def _valid_range_max_text(summary: Mapping[str, object]) -> str:
    valid = as_mapping(summary.get("valid_range"))
    basis = str(valid.get("max_basis") or "now + 1 day")
    return f"{valid.get('max') or '?'} ({basis})"


def write_timeline_result(payload: Mapping[str, object], output: Path) -> None:
    """Write ``timeline.json``: head keys indented, one compact event per line.

    Same JSON document as ``json.dump`` (readers and the streaming importer
    are unchanged) without the indentation overhead of 300k+ events. A failed
    write (full disk, killed process) leaves the earlier ``output`` of a re-run as it was.
    """
    output.parent.mkdir(parents=True, exist_ok=True)
    head = {key: value for key, value in payload.items() if key != "events"}
    events: Iterable[object] = payload.get("events") or ()
    encoded = events.encoded() if isinstance(events, EventSpool) else map(encode_event, events)
    head_text = json.dumps(head, ensure_ascii=False, indent=2, default=str)
    with replaced_atomically(output, errors=JSON_ERRORS, newline="\n", buffering=4 * 1024 * 1024) as handle:
        handle.write(head_text[:-1].rstrip())
        handle.write(',\n  "events": [')
        for index, text in enumerate(encoded):
            handle.write("\n    " if index == 0 else ",\n    ")
            handle.write(text)
        handle.write("\n  ]\n}\n" if events else "]\n}\n")


def timeline_report_caveat(event: Mapping[str, object]) -> str:
    details = event.get("details")
    if not isinstance(details, Mapping):
        return ""
    bits: list[str] = []
    timezone_label = str(event.get("timezone") or "")
    if timezone_label in LOCAL_TIMEZONE_LABELS:
        undeclared = ", 원문에 시간대 표기 없음: UTC로 간주하지 않음" if details.get("timezone_declared") is False else ""
        bits.append(f"시간대 표기 `{timezone_label}` (시간대 미확정: 오프셋 없는 현지 시각 원문{undeclared})")
    elif _is_wall_clock(event):
        bits.append(f"시간대 표기 `{timezone_label or '-'}` (오프셋 없는 원문 시각: UTC 미확인)")
    elif timezone_label and timezone_label != "UTC":
        bits.append(f"시간대 표기 `{timezone_label}`")
    if details.get("validation_required") is True:
        bits.append("보고 전에 원본이나 다른 도구와 대조해야 함")
    limits = row_limits(details.get("blockers"))
    if limits:
        more = f" 외 {len(limits) - 3}건" if len(limits) > 3 else ""
        bits.append(f"남은 한계 {', '.join(f'`{item}`' for item in limits[:3])}{more}")
    if not bits:
        return ""
    return "주의: " + "; ".join(bits)

"""Timeline report text and the timeline.json writer."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..filetime import LOCAL_TIMEZONE_LABELS
from .times import _is_wall_clock
from .timezones import time_basis_header


def build_timeline_report(payload: Mapping[str, object]) -> str:
    inputs = payload.get("inputs", {})
    summary = payload.get("summary", {})
    events = payload.get("events", [])
    summary = summary if isinstance(summary, Mapping) else {}
    timezone = summary.get("timezone") if isinstance(summary.get("timezone"), Mapping) else {}
    evidence_tz = timezone.get("evidence_timezone") if isinstance(timezone, Mapping) else None

    lines = [
        "# rapidtriage timeline report",
        "",
        f"- Generated at: `{payload.get('generated_at', '')}`",
        f"- Events: {summary.get('event_count', 0)}",
        f"- Earliest event: `{summary.get('earliest_event_at')}`",
        f"- Latest event: `{summary.get('latest_event_at')}`",
        *(
            [
                f"- 시간대 미확정 현지 시각 범위: `{timezone.get('local_wall_clock_earliest')}` ~ "
                f"`{timezone.get('local_wall_clock_latest')}` (벽시계 원문, 위 UTC 범위와 비교·정렬하지 않음)"
            ]
            if isinstance(timezone, Mapping) and timezone.get("local_wall_clock_earliest")
            else []
        ),
        "",
        "## 시각 기준 / Time basis",
        "",
        time_basis_header(events if isinstance(events, list) else []),
        (
            f"- 증거 시스템 시간대: `{evidence_tz.get('name')}` ("
            + (f"UTC{evidence_tz.get('utc_offset')}, " if evidence_tz.get("utc_offset") else "")
            + f"bias {evidence_tz.get('bias_minutes')} min, 레지스트리 보고)"
            if isinstance(evidence_tz, Mapping)
            else "- 증거 시스템 시간대: 보고되지 않음 (레지스트리 TimeZoneInformation 없음)"
        ),
        f"- 파일 시각 출처: `{summary.get('file_time_origin', 'unknown')}`",
        "- 취득 사본 시각(호스트 mtime/ctime/atime)은 증거 시각이 아니므로 이벤트로 넣지 않았습니다"
        f" (사본 시각만 있는 파일 후보 {summary.get('acquisition_copy_time_candidates_not_emitted', 0)}건).",
        f"- 범위 밖 시각 제외: {summary.get('out_of_range_excluded_count', 0)}건 (1980-01-01 이전, DOS 0 시각, "
        f"{_valid_range_max_text(summary)} 이후)",
        f"- 해석 불가 시각: {summary.get('unparseable_timestamp_count', 0)}건",
        f"- 중복 제거: {summary.get('duplicate_events_removed', 0)}건, 라벨 변형 병합: {summary.get('label_variants_merged', 0)}건, "
        f"키 단위 병합: {summary.get('key_level_events_collapsed', 0)}건, 탐지-이벤트 병합: {summary.get('eventlog_detections_merged', 0)}건",
        f"- PE 링크/컴파일 시각(빌드 스탬프)은 이벤트 아님: {sum((summary.get('build_stamp_fields_not_emitted') or {}).values())}개 필드",
        "",
        "## Inputs",
        "",
    ]
    unmapped = summary.get("unmapped_artifact_type_counts")
    unmapped = unmapped if isinstance(unmapped, Mapping) else {}
    excluded_types = summary.get("excluded_artifact_type_counts")
    excluded_types = excluded_types if isinstance(excluded_types, Mapping) else {}
    event_rows = [event for event in events if isinstance(event, Mapping)] if isinstance(events, list) else []
    insert_at = lines.index("## Inputs") - 1
    lines[insert_at:insert_at] = [
        f"- 타임라인 미반영 아티팩트 행: 매핑 없음 {sum(int(value or 0) for value in unmapped.values())}건"
        f" (시각 필드는 있으나 이벤트 규칙 없음), 설계상 제외 {sum(int(value or 0) for value in excluded_types.values())}건"
        " (요약·재기록 행 등). 유형별 내역은 아래에 있습니다.",
        f"- 시간대 미확정 이벤트: {sum(1 for event in event_rows if event.get('timezone') in LOCAL_TIMEZONE_LABELS)}건"
        " (오프셋 없는 현지 벽시계 시각을 원문 그대로 저장, KST/UTC 오프셋을 붙이지 않음)",
    ]
    insert_at = lines.index("## Inputs")
    lines[insert_at:insert_at] = [*activity_count_lines(event_rows), ""]
    if unmapped:
        insert_at = lines.index("## Inputs")
        lines[insert_at:insert_at] = [
            "### 타임라인 매핑이 없는 아티팩트 유형 (시각 필드 있음, 이벤트 미생성)",
            "",
            *[f"- `{name}`: {count}" for name, count in sorted(unmapped.items())],
            "",
        ]
    if excluded_types:
        insert_at = lines.index("## Inputs")
        lines[insert_at:insert_at] = [
            "### 타임라인에서 설계상 제외한 아티팩트 유형",
            "",
            *[f"- `{name}`: {count}" for name, count in sorted(excluded_types.items())],
            "",
        ]

    if isinstance(inputs, dict):
        for key in ("files", "docs", "artifacts"):
            rows = inputs.get(key, [])
            lines.append(f"### {key}")
            if isinstance(rows, list) and rows:
                for row in rows:
                    lines.append(f"- `{row}`")
            else:
                lines.append("- none")
            lines.append("")

    lines.extend(["## Event type counts", ""])
    event_type_counts = summary.get("event_type_counts", {})
    if isinstance(event_type_counts, dict) and event_type_counts:
        for name, count in sorted(event_type_counts.items()):
            lines.append(f"- `{name}`: {count}")
    else:
        lines.append("- none")

    lines.extend(["", "## Timeline", ""])
    if isinstance(events, list) and events:
        for event in events:
            if not isinstance(event, dict):
                continue
            caveat = timeline_report_caveat(event)
            suffix = f" — {caveat}" if caveat else ""
            kind = event.get("timestamp_kind")
            labels = event.get("labels")
            if isinstance(labels, list) and len(labels) > 1:
                kind = "/".join(str(label) for label in labels)
            kind_text = f" [{kind}]" if kind else ""
            lines.append(
                f"- `{event.get('timestamp')}`{kind_text} `{event.get('source')}` `{event.get('event_type')}` "
                f"`{event.get('path')}` — {event.get('summary')}{suffix}"
            )
    else:
        lines.append("- none")

    return "\n".join(lines) + "\n"


def activity_count_lines(events: Sequence[Mapping[str, object]]) -> list[str]:
    """Lawyer-facing activity counts that must not be misread: active logons apart from
    recovered (slack/inactive) logon candidates, Recycle Bin entries with/without a body."""
    active: Counter[str] = Counter()
    recovered: Counter[str] = Counter()
    recycle: Counter[str] = Counter()
    for event in events:
        details = event.get("details") if isinstance(event.get("details"), Mapping) else {}
        event_type = str(event.get("event_type") or "")
        if event_type == "eventlog-logon-success":
            active[str(details.get("logon_type") or "?")] += 1
        elif event_type == "eventlog-recovery-candidate" and details.get("event_category") == "logon-success":
            recovered[str(details.get("logon_type") or "?")] += 1
        elif details.get("artifact_type") == "recycle-bin-entry":
            recycle[str(details.get("recycle_body_status") or "unknown")] += 1

    def by_type(counter: Counter[str]) -> str:
        ordered = sorted(counter.items(), key=lambda item: (not item[0].isdigit(), int(item[0]) if item[0].isdigit() else 0, item[0]))
        return ", ".join(f"유형 {name}: {count}건" for name, count in ordered) or "없음"

    lines = ["## 활동 집계 / Activity counts", ""]
    if active or recovered:
        lines.append(
            f"- 로그온 성공(4624): 활성 {sum(active.values())}건 ({by_type(active)})"
            f" / 복원 후보 {sum(recovered.values())}건 ({by_type(recovered)})"
            " — 복원 후보(슬랙·비활성 레코드)는 활성 로그온 합계에 넣지 않습니다."
        )
    if recycle:
        lines.append(
            f"- 휴지통($I) 항목: {sum(recycle.values())}건 — 대응 $R 본문 있음 {recycle['present']}건,"
            f" 대응 본문 없음 {recycle['missing']}건"
            + (f", 확인 불가 {recycle['unknown']}건" if recycle["unknown"] else "")
        )
    if len(lines) == 2:
        lines.append("- 해당 없음")
    return lines


def _valid_range_max_text(summary: Mapping[str, object]) -> str:
    valid = summary.get("valid_range") if isinstance(summary.get("valid_range"), Mapping) else {}
    basis = str(valid.get("max_basis") or "now + 1 day")
    return f"{valid.get('max') or '?'} ({basis})"


def write_timeline_result(payload: Mapping[str, object], output: Path) -> None:
    """Write ``timeline.json``: head keys indented, one compact event per line.

    Same JSON document as ``json.dump`` (readers and the streaming importer
    are unchanged) without the indentation overhead of 300k+ events.
    """
    output.parent.mkdir(parents=True, exist_ok=True)
    head = {key: value for key, value in payload.items() if key != "events"}
    events = payload.get("events") if isinstance(payload.get("events"), list) else []
    head_text = json.dumps(head, ensure_ascii=False, indent=2, default=str)
    encode_event = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"), default=str).encode
    with output.open("w", encoding="utf-8", newline="\n", buffering=4 * 1024 * 1024) as handle:
        handle.write(head_text[:-1].rstrip())
        handle.write(',\n  "events": [')
        for index, event in enumerate(events):
            handle.write("\n    " if index == 0 else ",\n    ")
            handle.write(encode_event(event))
        handle.write("\n  ]\n}\n" if events else "]\n}\n")


def timeline_report_caveat(event: Mapping[str, object]) -> str:
    details = event.get("details")
    if not isinstance(details, Mapping):
        return ""
    bits: list[str] = []
    timezone_label = str(event.get("timezone") or "")
    if timezone_label in LOCAL_TIMEZONE_LABELS:
        undeclared = ", 원문에 시간대 표기 없음: UTC로 간주하지 않음" if details.get("timezone_declared") is False else ""
        bits.append(f"timezone={timezone_label} (시간대 미확정: 오프셋 없는 현지 시각 원문{undeclared})")
    elif _is_wall_clock(event):
        bits.append(f"timezone={timezone_label or '-'} (오프셋 없는 원문 시각: UTC 미확인)")
    elif timezone_label and timezone_label != "UTC":
        bits.append(f"timezone={timezone_label}")
    if details.get("validation_required") is True:
        bits.append("validation required")
    reportability = details.get("reportability")
    if isinstance(reportability, str) and reportability:
        bits.append(f"reportability={reportability}")
    blockers = details.get("blockers")
    if isinstance(blockers, list):
        visible = [str(item) for item in blockers[:3] if item]
        if visible:
            bits.append(f"blockers={', '.join(visible)}")
    if not bits:
        return ""
    return "Caveat: " + "; ".join(bits)

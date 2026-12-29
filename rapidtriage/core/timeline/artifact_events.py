"""Events of an artifact payload."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import closing
from pathlib import Path

from ..artifact_profiles import iter_payload_records, payload_record_count
from ..filetime import LOCAL_TIMEZONE_LABELS, event_timestamp_utc_ticks, is_date_only
from ..provider_progress import stage_tick
from .builder import STAGE_CHECK_EVENTS
from .context import MAX_CONTEXT_VALUE_LENGTH, _short, compact_event_context
from .detail_events import (
    ROW_RECORD_TYPES,
    _record_identity,
    iter_artifact_detail_events,
)
from .field_map import (
    EVENTLOG_TYPES,
    TIMELINE_AGGREGATE_TYPES,
    TIMELINE_BUILD_STAMP_FIELDS,
    TIMELINE_FILE_AGGREGATE_TYPES,
)
from .file_events import ListedMftRecords
from .inventory import MAX_SUMMARY_LENGTH, InventoryKeyTimes
from .stats import TimelineStats
from .times import DATE_ONLY_NOTE, _instant_key, normalize_event_time
from .timezones import detect_evidence_timezone

_RECYCLE_BODY_TEXTS = {
    "present": "대응 $R 본문 있음",
    "missing": "대응 본문 없음($R 없음)",
    "empty": "대응 $R 파일이 비어 있음",
    "zero-filled": "대응 $R 파일의 내용이 전부 0",
    "size-mismatch": "대응 $R 파일의 크기가 $I 기록과 다름",
    "reused": "대응 $R 파일의 저장 자리를 지금 다른 파일이 씀(원래 내용 아님)",
    "partly-reused": "대응 $R 파일의 저장 자리 일부를 지금 다른 파일이 씀(그 부분은 원래 내용 아님)",
    "unconfirmed": "대응 $R 파일을 복구했지만 원래 내용인지 확인하지 못함",
    "incomplete-copy": "대응 $R 파일을 이미지에서 끝까지 꺼내지 못함(사본이 불완전함)",
    "unreadable": "대응 $R 파일을 읽지 못함",
    "unlisted": "휴지통 폴더의 목록을 끝까지 읽지 못해 대응 본문이 있는지 알 수 없음",
    "ambiguous": "이름이 같은 $I나 $R가 여럿이라 어느 파일의 본문인지 알 수 없음",
}

# What names one row under a shared key LastWrite (value, entry path, ...), first present wins.
KEY_ROW_VALUE_FIELDS: tuple[str, ...] = ("application", "value_name", "name", "path", "raw_preview")


# --- artifacts ---------------------------------------------------------------


def extract_artifact_events(
    payload: Mapping[str, object],
    input_path: Path,
    *,
    stats: TimelineStats | None = None,
) -> list[dict[str, object]]:
    return list(iter_artifact_events(payload, input_path, stats=stats))


def iter_artifact_events(
    payload: Mapping[str, object],
    input_path: Path,
    *,
    stats: TimelineStats | None = None,
    mft_records: ListedMftRecords | None = None,
) -> Iterator[dict[str, object]]:
    if payload.get("kind") == "browser" and (
        not (types := _payload_artifact_types(payload)) or (
            "browser-visit" in types and not types.isdisjoint({"browser-history", "browser-search"})
        )
    ):
        # WHY: a history artifact may precede or follow its visits. Only the lookup keys are kept, on disk, not a second
        # in-memory copy of a potentially JSONL-backed browser history.
        with closing(sqlite3.connect("")) as visits:
            visits.execute("CREATE TABLE visit (k BLOB PRIMARY KEY, source TEXT) WITHOUT ROWID")
            for index, row in enumerate(iter_payload_records(payload, payload_path=input_path)):
                if index % STAGE_CHECK_EVENTS == 0 and stage_tick("브라우저 방문 대조 중", index, payload_record_count(payload)):
                    return
                if row.get("artifact_type") != "browser-visit":
                    continue
                details = row.get("details")
                if not isinstance(details, Mapping):
                    continue
                table, row_id = details.get("source_table"), details.get("source_row_id")
                if table not in _VISIT_TABLES.values() or row_id is None or details.get("url_id") is None or not details.get("timestamp"):
                    continue
                key = _visit_key(row.get("path"), table, details["url_id"], details["timestamp"])
                visits.execute(
                    "INSERT INTO visit VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET source=NULL WHERE source != excluded.source",
                    (key, f"{table}:{row_id}"),
                )
            yield from _artifact_events(payload, input_path, stats, mft_records, visits)
    else:
        yield from _artifact_events(payload, input_path, stats, mft_records, None)


_VISIT_TABLES = {"urls": "visits", "moz_places": "moz_historyvisits", "keyword_search_terms": "visits"}


def _visit_key(path: object, table: object, url_id: object, timestamp: object) -> bytes:
    return json.dumps((path, table, url_id, _instant_key(timestamp))).encode("ascii")


def _content_identity(details: Mapping[str, object], record_identity: str, row_index: int) -> str:
    """Identity of a message or download that does not name its database row.

    WHY: record format: a target path, an address or a position in the output repeats among distinct records of one second,
    so it counts together with everything else the record says. Two inputs that hold one record still give one event."""
    for key in _OWN_NUMBER_FIELDS:
        if details.get(key) not in (None, ""):
            return json.dumps((key, details.get("source_table"), details[key], details.get("message_id")), default=str)
    content = hashlib.blake2b(json.dumps(details, sort_keys=True, default=str).encode("ascii"), digest_size=16).hexdigest()
    return f"{record_identity or f'row={row_index}'}|{content}"


_OWN_NUMBER_FIELDS = ("record_id", "rowid", "entry_offset", "cell_offset")


def _artifact_events(
    payload: Mapping[str, object], input_path: Path, stats: TimelineStats | None,
    mft_records: ListedMftRecords | None, visits: sqlite3.Connection | None,
) -> Iterator[dict[str, object]]:
    inventory = InventoryKeyTimes()
    kind = str(payload.get("kind", ""))
    for row_index, artifact_type, artifact, details in _event_rows(payload, input_path, kind, stats):
        artifact_path = str(artifact.get("path", ""))
        provider = str(artifact.get("provider", ""))
        if stats is not None:
            for field_name in TIMELINE_BUILD_STAMP_FIELDS.get(artifact_type, ()):
                if details.get(field_name) not in (None, "", 0):
                    stats.build_stamp_fields[f"{artifact_type}.{field_name}"] += 1
        # ``output`` + ``row_index`` name the run output row; ``input_file`` tells
        # apart two inputs of one kind (the same row index in different exports).
        source_record = {"output": f"artifacts_{kind}" if kind else "", "row_index": row_index, "input_file": str(input_path)}
        for detail_event in iter_artifact_detail_events(artifact_type, details, stats=stats):
            event_type = str(detail_event["event_type"])
            declared_timezone = str(detail_event.get("timezone") or "")
            normalized = normalize_event_time(
                detail_event["timestamp"],
                stats=stats,
                event_type=event_type,
                field_path=f"{artifact_type}.{detail_event['field_path']}",
                timezone=declared_timezone,
            )
            if normalized is None:
                continue
            timestamp, timezone, source_timezone = normalized
            listed = None
            if mft_records is not None and artifact_type == "mft-record":
                listed = mft_records.same_event(artifact_path, details.get("record_number"), timestamp)
                timestamp = listed[1] if listed else timestamp
            if detail_event.get("scope") == "inventory":
                inventory.add(
                    artifact_type=artifact_type,
                    details=details,
                    detail_event=detail_event,
                    timestamp=timestamp,
                    timezone=timezone,
                    kind=kind,
                    provider=provider,
                    source_record=source_record,
                )
                continue
            context = compact_event_context(detail_event["context"], event_path=artifact_path)
            record_identity = "" if artifact_type in ROW_RECORD_TYPES else _record_identity(details)
            fallback = f"row={input_path}:{row_index}"
            identity = detail_event.get("identity") or record_identity or fallback
            table, row_id = details.get("source_table"), details.get("source_row_id")
            is_message = artifact_type.endswith("-message")
            if row_id not in (None, "") and (is_message or artifact_type in {"browser-download", "browser-bookmark"}):
                identity = json.dumps((artifact_type, table, row_id))
            elif is_message or artifact_type == "browser-download":
                identity = _content_identity(details, record_identity, row_index)
            elif artifact_type == "browser-visit" and row_id is not None and table in _VISIT_TABLES.values():
                identity = f"visit={table}:{row_id}"
            elif visits is not None and isinstance(table, str) and table in _VISIT_TABLES:
                url_id = row_id if artifact_type == "browser-history" else None
                if artifact_type == "browser-search" and details.get("timestamp_kind") == "search-url-last-visited":
                    url_id = details.get("url_id")
                if url_id is not None:
                    key = _visit_key(artifact_path, _VISIT_TABLES[table], url_id, timestamp)
                    match = visits.execute("SELECT source FROM visit WHERE k=?", (key,)).fetchone()
                    if match and match[0] is not None:
                        identity = f"visit={match[0]}"
            element_identity = str(detail_event.get("element_identity") or "")
            event_details: dict[str, object] = {
                "kind": kind,
                "provider": provider,
                "artifact_type": artifact_type,
                "field_path": detail_event["field_path"],
                "source_record": source_record,
                **context,
            }
            if element_identity:
                event_details["element"] = _short(element_identity, MAX_CONTEXT_VALUE_LENGTH)
            date_only = is_date_only(detail_event["timestamp"])
            if date_only:
                event_details["time_precision"] = "date"
            if source_timezone:
                event_details["source_timezone"] = source_timezone
            if timezone in LOCAL_TIMEZONE_LABELS and not declared_timezone:
                event_details["timezone_declared"] = False
            elif not date_only and timezone not in LOCAL_TIMEZONE_LABELS:
                # Exact UTC instant as decimal 100 ns ticks (a string: JSON
                # readers that use doubles would round an 18-digit integer).
                ticks = event_timestamp_utc_ticks(timestamp)[0]
                if ticks is not None:
                    event_details["timestamp_utc_ticks"] = str(ticks)
            event: dict[str, object] = {
                "timestamp": timestamp,
                "timestamp_kind": detail_event["timestamp_kind"],
                "timezone": timezone,
                "source": "artifacts",
                "event_type": event_type,
                "path": artifact_path,
                "summary": _short(build_artifact_summary(artifact_type, artifact_path, context, timestamp_kind=detail_event["timestamp_kind"]), MAX_SUMMARY_LENGTH)
                + (DATE_ONLY_NOTE if date_only else ""),
                "details": event_details,
                "record_key": listed[0] if listed else f"{artifact_path}|{identity}|{element_identity}",
                "_scope": detail_event.get("scope") or "row",
            }
            if detail_event.get("scope") == "key":
                value = next((details[name] for name in KEY_ROW_VALUE_FIELDS if details.get(name) not in (None, "")), "")
                event["_key_row"] = {
                    "artifact_type": artifact_type,
                    **source_record,
                    "value": _short(str(value), MAX_CONTEXT_VALUE_LENGTH),
                }
            extra_labels = [label for label in detail_event.get("extra_labels") or () if label != event["timestamp_kind"]]
            if extra_labels:
                event["labels"] = [event["timestamp_kind"], *dict.fromkeys(extra_labels)]
                if stats is not None:
                    stats.label_merges[event_type] += len(event["labels"]) - 1
            yield event
    yield from inventory.events(stats)


def _event_rows(
    payload: Mapping[str, object], input_path: Path, kind: str, stats: TimelineStats | None
) -> Iterator[tuple[int, str, Mapping[str, object], dict[str, object]]]:
    """``(row index, type, row, details)`` of the rows whose times are events: all but the aggregates of other rows."""
    present_types = _payload_artifact_types(payload)
    superseded = {name: types for name, types in TIMELINE_AGGREGATE_TYPES.items() if not present_types.isdisjoint(types)}
    file_aggregates = TIMELINE_FILE_AGGREGATE_TYPES & superseded.keys()
    covered: set[tuple[str, str]] = set()
    # WHY: evidence: a summary waits for a row of its file, which normally follows at once, or for the end of the payload.
    waiting: dict[tuple[str, str], list[tuple[int, str, Mapping[str, object], dict[str, object]]]] = {}
    # JSONL-backed run payloads keep only a preview inline; stream every row
    # (profile-expanded) from ``records_path`` instead. ``row_index`` matches
    # the case DB's ``/artifacts/<row_index>`` locator.
    row_count = payload_record_count(payload)
    for row_index, artifact in enumerate(iter_payload_records(payload, payload_path=input_path)):
        if row_index % STAGE_CHECK_EVENTS == 0 and stage_tick(
            f"타임라인 만드는 중 · {kind or input_path.name} 행", row_index, row_count
        ):
            return
        artifact_type = str(artifact.get("artifact_type", "artifact"))
        details = artifact.get("details")
        if not isinstance(details, dict):
            continue
        if stats is not None:
            if stats.evidence_timezone is None:
                stats.evidence_timezone = detect_evidence_timezone(artifact_type, details)
            stats.observe_row_truncation(kind, artifact_type, details)
        path = str(artifact.get("path", ""))
        for name in file_aggregates:
            if artifact_type in superseded[name] and (name, path) not in covered:
                covered.add((name, path))
                skipped = waiting.pop((name, path), [])
                if stats is not None and skipped:
                    stats.aggregate_types_skipped[name] += len(skipped)
        row = (row_index, artifact_type, artifact, details)
        if artifact_type in file_aggregates and (artifact_type, path) not in covered:
            waiting.setdefault((artifact_type, path), []).append(row)
        elif artifact_type in superseded:
            if stats is not None:
                stats.aggregate_types_skipped[artifact_type] += 1
        else:
            yield row
    for rows in waiting.values():
        yield from rows


def _payload_artifact_types(payload: Mapping[str, object]) -> set[str]:
    summary = payload.get("summary")
    counts = summary.get("artifact_type_counts") if isinstance(summary, Mapping) else None
    if isinstance(counts, Mapping):
        return {str(name) for name, count in counts.items() if count}
    rows = payload.get("artifacts")
    if isinstance(rows, list) and not (payload.get("records_path") or payload.get("records_file")):
        return {str(row.get("artifact_type")) for row in rows if isinstance(row, Mapping)}
    return set()


# --- summaries / report ------------------------------------------------------


def field_label(name: str, value: object) -> str:
    return f"{name}={value}" if value not in (None, "") else ""


def build_artifact_summary(artifact_type: str, artifact_path: str, context: Mapping[str, object], *, timestamp_kind: object = "sent") -> str:
    if artifact_type == "macos-knowledgec-event":
        return " ".join(str(item) for item in ("KnowledgeC", context.get("stream"), context.get("bundle_id")) if item)
    if artifact_type == "macos-unified-log-event":
        return " · ".join(str(item) for item in (
            "macOS 통합 로그", context.get("event_type"), context.get("process"), context.get("message"),
        ) if item)
    if artifact_type in {"email-message", "cloud-mail"}:
        people = " → ".join(str(item) for item in (context.get("from"), context.get("to")) if item)
        copy = " (Windows 검색 색인 사본)" if context.get("recovery_method") == "search-index" else ""
        action = {"sent": "메일 발송", "received": "메일 수신", "delivered": "메일 배달", "mailbox-item-created": "사서함 항목 생성"}.get(str(timestamp_kind), "메일")
        return f"{action}: {' · '.join(item for item in (str(context.get('subject') or '(제목 없음)'), people) if item)}{copy}"
    if artifact_type == "cloud-sync-event" and context.get("operation_label"):
        what = context.get("item_path") or context.get("account") or ""
        return f"{context.get('client_label') or '클라우드 동기화'} {context['operation_label']}: {what}".rstrip(": ")
    if artifact_type == "windows-search-missing-file":
        return f"지금 증거에 없는 파일(Windows 검색 색인 기록): {context.get('item_path') or ''}"
    if artifact_type == "linux-journald-entry":
        return f"journald #{context.get('sequence_number', '')}"
    if artifact_type in EVENTLOG_TYPES:
        label = "EventLog detection" if artifact_type == "eventlog-detection" else "EventLog event"
        if context.get("recovery_candidate"):
            label = f"EventLog recovery candidate ({context.get('record_state')}, not a live record)"
        elif context.get("record_state") == "chunk-activity-unknown":
            label += " (live state unknown: damaged file header)"
        bits = [
            field_label("id", context.get("event_id")),
            str(context.get("event_category") or ""),
            field_label("channel", context.get("channel")),
            field_label("user", context.get("user_name") or context.get("target_user_name") or context.get("subject_user_name")),
            field_label("src", context.get("source_ip")),
            field_label("cmd", context.get("command_line") or context.get("script_block_text")),
        ]
        return f"{label}: {' '.join(bit for bit in bits if bit)}".strip()
    if artifact_type == "recycle-bin-entry":
        name = Path(artifact_path).name or artifact_path
        original = str(context.get("original_path") or "")
        payload = str(context.get("paired_payload_path") or "")
        status = str(context.get("recycle_body_status") or "")
        body = _RECYCLE_BODY_TEXTS.get(status, "")
        if body and payload:
            body = f"{body}: {Path(payload).name or payload}"
        if status == "folder-files":
            body = f"지워진 폴더 안에 있던 파일 {context.get('recovered_folder_file_count')}개를 복구함"
        if body and context.get("recycle_body_note_ko"):
            body = f"{body}. {context['recycle_body_note_ko']}"
        if status != "present" and context.get("original_path_in_evidence") is True:
            there, kind = ("폴더가", "폴더") if context.get("original_path_kind") == "folder" else ("파일이", "파일")
            body = f"{body}. 원래 위치에 {there} 있음(되돌렸거나 다시 만든 {kind})"
        bits = [name, original, f"— {body}" if body else ""]
        return f"Artifact event: {artifact_type} {' '.join(bit for bit in bits if bit)}"
    if artifact_type == "usb-setupapi-device-install-candidate":
        bits = [
            "SetupAPI device install section start:",
            str(context.get("device_id") or Path(artifact_path).name),
            f"원문 현지 시각 {context.get('section_start')}" if context.get("section_start") else "",
            "(시간대 미확정: UTC 오프셋 없음)",
        ]
        return " ".join(bit for bit in bits if bit)
    if artifact_type == "agent-message" and context.get("attribution"):
        # omp records who initiated a turn; role ``user`` alone would read an agent-written prompt as typed.
        return (f"Artifact event: {artifact_type} (role {context.get('role') or '-'}, "
                f"attribution {context['attribution']}) {Path(artifact_path).name}")
    if "ai_service" in context:
        bits = [
            str(context.get("ai_service") or "AI service"),
            str(context.get("query_hint") or context.get("prompt_hint") or context.get("title") or context.get("url") or ""),
        ]
        return f"AI usage: {' '.join(bit for bit in bits if bit)}".strip()
    if "url" in context:
        return f"Artifact event: {artifact_type} {context['url']}"
    if "source_url" in context:
        return f"Artifact event: {artifact_type} {context['source_url']}"
    if context.get("target_path"):
        return f"Artifact event: {artifact_type} {context['target_path']}"
    if context.get("executable_path"):
        return f"Artifact event: {artifact_type} {context['executable_path']}"
    if context.get("key_path"):
        return f"Artifact event: {artifact_type} {context['key_path']}"
    if "timeline_type" in context and str(context.get("timeline_type") or "").startswith("usn-"):
        label = str(context.get("event_label") or context.get("timeline_type") or "USN timeline candidate")
        path = str(context.get("path_candidate") or context.get("file_name") or "")
        return f"{label} {path}".strip()
    if "entry_name" in context:
        return f"Artifact event: {artifact_type} {context['entry_name']}"
    label = Path(artifact_path).name or artifact_path or artifact_type
    return f"Artifact event: {artifact_type} {label}"

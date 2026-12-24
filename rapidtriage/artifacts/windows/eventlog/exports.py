"""Rows of exported XML, JSON and CSV event logs and of legacy EVT files."""

from __future__ import annotations

import csv
import errno
import hashlib
import io
import itertools
import json
import mmap
import os
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.json_safe import escape_lone_surrogates
from ....core.models import ArtifactRecord
from ....core.safe_xml import (
    UnsafeXmlError,
    reject_unsafe_xml_constructs,
    safe_xml_parse,
)
from ..._export_rows import export_text_encoding
from ..._shared import (
    CSV_EXTRA_FIELDS_KEY,
    file_hashes,
    hashed_snapshot,
    local_name,
)
from ..legacy_evt import EvtFormatError, iter_evt_records
from .constants import (
    EVENT_EXPORT_IDENTITY_PROBE_ROWS,
    EVENT_EXPORT_STRONG_HINTS,
    EVENT_EXPORT_XML_ROOT_TAGS,
    EVENT_EXPORT_XML_SNIFF_BYTES,
    EVENT_IDENTITY_KEYS,
    EVENTLOG_EXPORT_FAILED_LOCATIONS_MAX,
    LONE_SURROGATE_ESCAPE_CAUTION_LABEL,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .evtx_regions import open_evtx_binary_view
from .json_export_stream import (
    EVENT_LIST_KEYS,
    NotStreamable,
    find_event_list,
    iter_event_list,
    utf8_error,
)
from .normalize import (
    details_from_mapping,
    nested_event_export,
    normalize_event_details,
)
from .values import (
    channel_hint_from_path,
    event_record,
    guess_parser_name,
    is_detection_row,
    normalize_key,
    resolved_path_text,
)
from .xml_values import (
    attr_from_child,
    child_by_name,
    duplicate_event_data_names,
    event_data_items,
    event_data_values,
    prefixed_xml_values,
    text_from_child,
    user_data_leaf_values,
)

LEGACY_EVT_CHANNELS = {"appevent": "Application", "secevent": "Security", "sysevent": "System"}
EVENT_VIEWER_KO_HEADERS = {
    "수준": "Level",
    "날짜 및 시간": "Date and Time",
    "원본": "Source",
    "이벤트 ID": "Event ID",
    "작업 범주": "Task Category",
}
EVENT_VIEWER_COLUMNS = [normalize_key(name) for name in EVENT_VIEWER_KO_HEADERS.values()]


def mapping_has_event_identity(row: object) -> bool:
    """이 줄이 이벤트 한 건처럼 보이는가.

    ``package.json`` 의 ``name``/``version``/``license`` 같은 키만 있는 줄은 이벤트가
    아니다. ``id`` 와 ``source`` 는 너무 흔해서(npm 패키지에도 있다) 신원으로 치지 않는다 —
    ``details_from_mapping`` 이 값을 읽을 때는 쓰지만, 파일을 이벤트 로그로 인정할 근거로는
    쓰지 않는다.
    """
    if not isinstance(row, Mapping):
        return False
    if nested_event_export(row) is not None:
        return True
    return any(normalize_key(str(key)) in EVENT_IDENTITY_KEYS for key in row)


def collect_legacy_evt(path: Path) -> Iterable[ArtifactRecord]:
    common = {
        "parser": "windows-eventlog-evt-native",
        "parser_version": "evt-v2",
        "source_format": "evt",
        "source_path": resolved_path_text(path),
        "source_hashes": {},
    }
    channel = LEGACY_EVT_CHANNELS.get(path.stem.lower(), "")
    count = 0
    status = "complete-active-record-walk"
    try:
        with open_evtx_binary_view(path) as blob:
            common["source_hashes"] = {"sha256": sha256_of_view(blob)}
            for fields in iter_evt_records(blob):
                yield event_record(path, "eventlog-event", {
                    **common,
                    **fields,
                    "channel": channel,
                    "evt_channel_source": "filename" if channel else "unknown",
                    "source_index": count,
                    "coverage_status": "native-binary-partial",
                    "reportability": "triage",
                })
                count += 1
    except EvtFormatError as exc:
        status = str(exc)
    except OSError as exc:
        status = "unreadable"
        common["error"] = os.strerror(exc.errno or errno.EIO)
    if status != "complete-active-record-walk":
        # WHY: the walk stopped before the end of the log; the records after that offset are missing from the rows.
        common.update(
            {
                "parser_error": True,
                "reason": status,
                "error": common.get("error") or f"{path.name}: {status}; {count} event row(s) read",
                "collection_status": "unreadable-partial",
            }
        )
    try:
        size: int | None = path.stat().st_size
    except OSError:
        size = None
    yield ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="eventlog-file",
        path=resolved_path_text(path),
        supported=False,
        details={
            **common,
            "size": size,
            "coverage_status": "detected",
            "reportability": "inventory-only",
            "native_parse_status": status,
            "native_record_count": count,
        },
    )


def strong_eventlog_location(path: Path, root: Path) -> bool:
    """True when the path itself marks the file as event log material.

    ``Windows/System32/winevt/Logs`` and names carrying an export-tool hint
    (``*evtx*``, ``hayabusa``, ``chainsaw``, ``winlog``) are event log
    locations; an unreadable file there is worth a parser-error row. A file
    picked up only because the word "event" appears in its name is not.
    """
    try:
        lowered = str(path.relative_to(root)).lower()
    except ValueError:
        lowered = str(path).lower()
    return any(hint in lowered for hint in EVENT_EXPORT_STRONG_HINTS)


def exported_event_xml_shape(path: Path) -> tuple[str, str]:
    """Classify an ``.xml`` candidate from its first element alone.

    Returns ``(shape, detail)``: ``"event-log"`` when the first element is
    ``Events``/``Event`` (what ``wevtutil qe /f:xml`` and Event Viewer write,
    also the start tag a truncated export still has), ``"not-event-log"`` when
    it is any other element (application resources such as
    ``CalendarPreviewEvent.xml``), and ``"unreadable"`` when no element can be
    read at all from the first :data:`EVENT_EXPORT_XML_SNIFF_BYTES` bytes
    (binary payload behind an ``.xml`` name, empty or unreadable file).
    ``detail`` names the element or the reason.
    """
    parser = ET.XMLPullParser(("start",))
    read = 0
    try:
        with path.open("rb") as handle:
            while read < EVENT_EXPORT_XML_SNIFF_BYTES:
                block = handle.read(min(65536, EVENT_EXPORT_XML_SNIFF_BYTES - read))
                if not block:
                    break
                read += len(block)
                # The prefix is fed to an expanding parser: the same DTD/entity
                # rejection safe_xml_parse applies must hold here.
                reject_unsafe_xml_constructs(block)
                parser.feed(block)
                for _, element in parser.read_events():
                    tag = local_name(element.tag)
                    shape = "event-log" if tag in EVENT_EXPORT_XML_ROOT_TAGS else "not-event-log"
                    return shape, f"root element <{tag}>"
    except ET.ParseError as exc:
        return "unreadable", f"ParseError: {exc}"
    except (OSError, ValueError) as exc:  # UnsafeXmlError is a ValueError
        return "unreadable", f"{type(exc).__name__}: {exc}"
    return "unreadable", f"no XML element in the first {read} byte(s)"


def collect_xml_events(
    path: Path,
    *,
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None = None,
    stats: dict[str, object] | None = None,
) -> Iterable[ArtifactRecord]:
    """Event rows of an exported XML file; ``stats`` receives the read outcome.

    An ``.xml`` file is only read as an event log when its first element says
    it is one (``stats["xml_shape"]``); anything else is left alone, so a UI
    resource with "event" in its name is never parsed as evidence and its
    reason stays distinguishable from a damaged export (``ParseError``).
    """
    stats = stats if stats is not None else {}
    shape, detail = exported_event_xml_shape(path)
    stats["xml_shape"] = shape
    if shape != "event-log":
        stats["error_type"] = "not-event-log-xml" if shape == "not-event-log" else "unreadable-xml"
        stats["error"] = detail
        return
    try:
        tree = safe_xml_parse(path)
    except (ET.ParseError, UnsafeXmlError, OSError) as exc:
        record_export_read_error(stats, exc)
        return
    root = tree.getroot()
    events = [root] if local_name(root.tag) == "Event" else root.findall(".//{*}Event")
    source_hashes = file_hashes(path)
    for index, event in enumerate(events):
        system = child_by_name(event, "System")
        event_data = child_by_name(event, "EventData")
        user_data = child_by_name(event, "UserData")
        rendering = child_by_name(event, "RenderingInfo")
        data = event_data_values(event_data)
        data_items = event_data_items(event_data)
        # Same-named (or colliding) Data elements cannot all live in the name->value map.
        data_lossy = len(data) != len(data_items)
        if user_data is not None:
            data.update(prefixed_xml_values(user_data, "UserData"))
            # The positional keys keep every element in document order; the
            # semantic names (Address, User, SessionID...) are what the native
            # EVTX decoder emits for the same UserData/EventXML, so both forms
            # of one event classify alike. The first occurrence of a name wins.
            for name, text in user_data_leaf_values(user_data):
                data.setdefault(f"UserData.{name}", text)
                data.setdefault(name, text)
        # The rendered sentence stays apart from the payload: an EventData item
        # that happens to be named "Message" is a data column, not the message.
        rendered_message = text_from_child(rendering, "Message")
        details = normalize_event_details(
            parser="windows-eventlog-xml",
            source_format="xml",
            source_path=path,
            source_index=index,
            source_hashes=source_hashes,
            provider_name=attr_from_child(system, "Provider", "Name"),
            provider_guid=attr_from_child(system, "Provider", "Guid"),
            event_id=text_from_child(system, "EventID"),
            record_id=text_from_child(system, "EventRecordID"),
            channel=text_from_child(system, "Channel"),
            level=text_from_child(system, "Level"),
            computer=text_from_child(system, "Computer"),
            event_created_at=attr_from_child(system, "TimeCreated", "SystemTime"),
            data=data,
            raw_preview=ET.tostring(event, encoding="unicode")[:2000],
            user_sid=attr_from_child(system, "Security", "UserID"),
            process_id=attr_from_child(system, "Execution", "ProcessID"),
            thread_id=attr_from_child(system, "Execution", "ThreadID"),
            task=text_from_child(system, "Task"),
            opcode=text_from_child(system, "Opcode"),
            keywords=text_from_child(system, "Keywords"),
            message_catalog=message_catalog,
            rendered_message=rendered_message,
        )
        if data_lossy:
            # ``data`` keeps the last value per name for single-value pivots; the
            # ordered items keep every element and the duplicated names flag it.
            details["event_data_items"] = data_items
            details["event_data_duplicate_names"] = duplicate_event_data_names(data_items)
        stats["rows_emitted"] = int(stats.get("rows_emitted") or 0) + 1
        yield event_record(path, "eventlog-event", details)


def collect_json_like_events(
    path: Path,
    *,
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None = None,
    stats: dict[str, object] | None = None,
) -> Iterable[ArtifactRecord]:
    """Rows of an exported JSON/JSONL/NDJSON file.

    ``source_index`` is the parsed-row ordinal; JSONL/NDJSON rows also carry
    ``source_line_number`` (1-based physical line). Unparsable lines are
    counted with their line numbers in ``stats``.
    """
    stats = stats if stats is not None else {}
    source_hashes = file_hashes(path)
    rows = iter_json_rows(path, stats)
    # 경로 힌트만으로는 node_modules/@aws-sdk/eventstream-handler-node/package.json 같은
    # 파일이 이벤트 내보내기로 잡힌다(EVENT_EXPORT_HINTS 의 "event" 가 경로 전체에서
    # 걸린다). 실제 사건 수집에서 eventlog-event 195건이 전부 npm package.json 이었다.
    # 앞쪽 몇 줄에 이벤트 신원이 하나도 없으면 이 파일은 이벤트 로그가 아니다.
    head: list[tuple[int | None, object]] = []
    for item in rows:
        head.append(item)
        if len(head) >= EVENT_EXPORT_IDENTITY_PROBE_ROWS:
            break
    if head and not any(mapping_has_event_identity(parsed) for _, parsed in head):
        stats["skipped_without_event_identity"] = True
        stats["skipped_reason"] = "no-event-identity-in-first-rows"
        stats["identity_probe_rows"] = len(head)
        return
    for index, (line_number, parsed) in enumerate(itertools.chain(head, rows)):
        # "\ud800"-style escapes decode to surrogates UTF-8 output cannot hold: keep the escape text.
        row, escaped = escape_lone_surrogates(parsed)
        details = details_from_mapping(
            row,  # type: ignore[arg-type]
            parser=guess_parser_name(row, path),  # type: ignore[arg-type]
            source_format=path.suffix.lower().lstrip("."),
            source_path=path,
            source_index=index,
            source_hashes=source_hashes,
            message_catalog=message_catalog,
        )
        if line_number is not None:
            details["source_line_number"] = line_number
        if escaped:
            details["export_lone_surrogate_escapes"] = escaped
            details["caution_labels"] = [*(details.get("caution_labels") or []), LONE_SURROGATE_ESCAPE_CAUTION_LABEL]
        artifact_type = "eventlog-detection" if is_detection_row(details) else "eventlog-event"
        stats["rows_emitted"] = int(stats.get("rows_emitted") or 0) + 1
        yield event_record(path, artifact_type, details)


def collect_csv_events(
    path: Path,
    *,
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None = None,
    stats: dict[str, object] | None = None,
) -> Iterable[ArtifactRecord]:
    """Rows of an exported CSV file; a read/decode error is recorded in ``stats``."""
    stats = stats if stats is not None else {}
    try:
        with hashed_snapshot(path, algorithms=("sha256",)) as source, source.open() as stream:
            source_hashes = source.hashes
            encoding = export_text_encoding(stream) or "utf-8-sig"
            stream.seek(0)
            handle = io.TextIOWrapper(stream, encoding=encoding, newline="")
            reader = csv.DictReader(handle, restkey=CSV_EXTRA_FIELDS_KEY)
            if reader.fieldnames:
                reader.fieldnames = [EVENT_VIEWER_KO_HEADERS.get(name.strip(), name) for name in reader.fieldnames]
            message_unnamed = [normalize_key(name) for name in reader.fieldnames or ()] == EVENT_VIEWER_COLUMNS
            # JSON 쪽과 같은 이유: 머리글에 이벤트 신원이 하나도 없으면 이벤트 내보내기가 아니다.
            if reader.fieldnames and not mapping_has_event_identity(dict.fromkeys(reader.fieldnames)):
                stats["skipped_without_event_identity"] = True
                stats["skipped_reason"] = "no-event-identity-in-header"
                return
            for index, row in enumerate(reader):
                if message_unnamed and row.get(CSV_EXTRA_FIELDS_KEY):
                    # WHY: Event Viewer's CSV format has the message of each event as one more column that its header does not name.
                    row["Message"] = ",".join(row.pop(CSV_EXTRA_FIELDS_KEY))
                details = details_from_mapping(
                    row,
                    parser=guess_parser_name(row, path),
                    source_format="csv",
                    source_path=path,
                    source_index=index,
                    source_hashes=source_hashes,
                    message_catalog=message_catalog,
                )
                artifact_type = "eventlog-detection" if is_detection_row(details) else "eventlog-event"
                stats["rows_emitted"] = int(stats.get("rows_emitted") or 0) + 1
                yield event_record(path, artifact_type, details)
    except (OSError, UnicodeError, csv.Error) as exc:
        record_export_read_error(stats, exc)


def record_export_read_error(stats: dict[str, object], exc: BaseException) -> None:
    stats["error_type"] = type(exc).__name__
    stats["error"] = str(exc)


def record_export_row_failure(stats: dict[str, object], location: Mapping[str, object]) -> None:
    stats["rows_failed"] = int(stats.get("rows_failed") or 0) + 1
    locations = stats.setdefault("failed_locations", [])
    if isinstance(locations, list) and len(locations) < EVENTLOG_EXPORT_FAILED_LOCATIONS_MAX:
        locations.append(dict(location))


def build_eventlog_export_file_record(path: Path, *, stats: Mapping[str, object]) -> ArtifactRecord:
    """``eventlog-file`` row of an exported XML/JSON/JSONL/CSV file.

    Carries the file's SHA-256 (triage event rows omit per-file hashes and
    link here by ``source_path``) and the read outcome: an unreadable file or
    unparsable rows make it a parser-error row naming the file, the cause and
    the missing row count (unknown when the file could not be read at all).
    """
    resolved = resolved_path_text(path)
    try:
        size: int | None = path.stat().st_size
    except OSError:
        size = None
    emitted = int(stats.get("rows_emitted") or 0)
    failed = int(stats.get("rows_failed") or 0)
    error_type = str(stats.get("error_type") or "")
    error = str(stats.get("error") or "")
    locations = list(stats.get("failed_locations") or [])
    if error_type:
        status = "partial" if emitted else "unreadable"
    else:
        status = "partial" if failed else "complete"
    details: dict[str, object] = {
        "parser": "windows-eventlog-export-inventory",
        "parser_version": PARSER_VERSION,
        "coverage_status": "detected",
        "reportability": "inventory-only",
        "source_path": resolved,
        "source_format": path.suffix.lower().lstrip("."),
        "source_hashes": file_hashes(path),
        "size": size,
        "channel_hint": channel_hint_from_path(path),
        "export_read_status": status,
        "export_row_count": emitted,
        "export_failed_row_count": failed,
        "export_failed_locations": locations,
        "export_failed_locations_truncated": failed > len(locations),
        # A file that failed to read (or stopped mid-way) hides an unknown number of rows.
        "export_missing_row_count": None if error_type else failed,
        "export_missing_row_count_status": "unknown-read-error" if error_type else "exact",
    }
    if stats.get("skipped_without_event_identity"):
        details["export_read_status"] = "not-an-event-log"
        details["export_skipped_reason"] = stats.get("skipped_reason")
    xml_shape = str(stats.get("xml_shape") or "")
    # An .xml that is not an event log at all stays apart from an event log
    # export that is damaged (ParseError): both are reported, for different
    # reasons, and nothing is hidden by the first one.
    not_event_log = bool(xml_shape) and xml_shape != "event-log"
    if xml_shape:
        details["export_xml_shape"] = xml_shape
    if not_event_log:
        details["export_missing_row_count"] = 0
        details["export_missing_row_count_status"] = "not-an-event-log"
    if status != "complete":
        cause = f"{error_type}: {error}" if error_type else f"{failed} unparsable row(s)"
        missing = "an unknown number of" if error_type else str(failed)
        tail = "not read as an event log" if not_event_log else f"{missing} event row(s) not read ({emitted} read)"
        details.update(
            {
                "parser_error": True,
                "error_type": error_type or "unparsable-export-rows",
                "error": f"{path.name}: {cause}; {tail}",
            }
        )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="eventlog-file",
        path=resolved,
        supported=False,
        details=details,
    )


def iter_json_rows(path: Path, stats: dict[str, object]) -> Iterable[tuple[int | None, Mapping[str, object]]]:
    """``(physical line or None, row)`` for each event object of a JSON/JSONL/NDJSON export.

    JSONL/NDJSON lines are numbered from 1 on ``\\n`` boundaries; a line that
    is not a JSON object is recorded in ``stats`` with its line number, a
    whole-file read/decode error as the file's read error.

    Lines and the event list of a file above ``JSON_WHOLE_READ_BYTES`` are
    decoded one at a time; the file is checked first, so a damaged one yields
    no rows, as when it is read whole.
    """
    try:
        encoding = _export_encoding(path)
        if not encoding:
            stats.update(error_type="UnicodeDecodeError", error=utf8_error(path) or "not decodable")
            return
        if path.suffix.lower() in {".jsonl", ".ndjson"}:
            yield from _iter_json_lines(path, encoding, stats)
            return
        for element, (line_number, row) in enumerate(_event_list(path, encoding, stats)):
            if isinstance(row, Mapping):
                yield line_number, row
            else:
                location = {"element": element} if line_number is None else {"line": line_number}
                record_export_row_failure(stats, {**location, "error": "not a JSON object"})
    except (OSError, UnicodeError, json.JSONDecodeError, NotStreamable, RecursionError) as exc:
        record_export_read_error(stats, exc)


JSON_WHOLE_READ_BYTES = 4 * 1024 * 1024


def _export_encoding(path: Path) -> str:
    with path.open("rb") as stream:
        return export_text_encoding(stream)


def _iter_json_lines(
    path: Path, encoding: str, stats: dict[str, object]
) -> Iterable[tuple[int, Mapping[str, object]]]:
    with path.open("r", encoding=encoding) as handle:
        for line_number, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except (json.JSONDecodeError, RecursionError) as exc:
                record_export_row_failure(stats, {"line": line_number, "error": _json_error_text(exc)})
                continue
            if isinstance(row, Mapping):
                yield line_number, row
            else:
                record_export_row_failure(stats, {"line": line_number, "error": "not a JSON object"})


def _event_list(path: Path, encoding: str, stats: dict[str, object]) -> Iterable[tuple[int | None, object]]:
    """``(line or None, event element)`` of a JSON export; small, damaged or listless files are parsed whole."""
    if encoding in {"utf-8", "utf-8-sig"} and path.stat().st_size > JSON_WHOLE_READ_BYTES:
        try:
            return ((None, row) for row in iter_event_list(path, find_event_list(path)))
        except NotStreamable:
            pass
    text = path.read_text(encoding=encoding).removeprefix("\ufeff")
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        if exc.msg != "Extra data" or not text.lstrip().startswith("{"):
            raise
        return _concatenated_json(text, stats)
    if isinstance(payload, Mapping):
        rows = next((payload[key] for key in EVENT_LIST_KEYS if payload.get(key)), None)
        payload = rows if isinstance(rows, (list, Mapping)) else [payload]
    return ((None, row) for row in payload) if isinstance(payload, (list, Mapping)) else ()


def _concatenated_json(text: str, stats: dict[str, object]) -> Iterable[tuple[int, object]]:
    """Objects written one after another (EvtxECmd ``--json`` one per line, Hayabusa pretty-printed); a damaged one
    is skipped up to the next line starting with ``{``."""
    decoder = json.JSONDecoder()
    position = counted = 0
    line = 1
    while (match := _NON_SPACE_RE.search(text, position)) is not None:
        line += text.count("\n", counted, match.start())
        counted = position = match.start()
        try:
            row, position = decoder.raw_decode(text, position)
        except (json.JSONDecodeError, RecursionError) as exc:
            record_export_row_failure(stats, {"line": line, "error": _json_error_text(exc)})
            position = text.find("\n{", position)
            if position < 0:
                return
            continue
        yield line, row


_NON_SPACE_RE = re.compile(r"\S")


def _json_error_text(exc: Exception) -> str:
    return f"JSONDecodeError: {exc.msg}" if isinstance(exc, json.JSONDecodeError) else "RecursionError: nested too deeply"


def sha256_of_view(blob: bytes | mmap.mmap, block: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    for offset in range(0, len(blob), block):
        digest.update(blob[offset : offset + block])
    return digest.hexdigest()

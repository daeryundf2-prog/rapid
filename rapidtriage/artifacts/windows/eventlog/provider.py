"""Windows event log provider: finds the logs and streams their rows."""

from __future__ import annotations

import dataclasses
import io
import json
import tempfile
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import TextIO

from ....core import collection_index
from ....core.json_safe import json_default
from ....core.models import ArtifactRecord
from ....core.native_engines import AUTO, warn_fallback_notice
from ....core.unread_evidence import note_damaged_start, note_zeroed_start
from ..._coverage import (
    cut_source_rows,
    unreadable_path_record,
)
from ..._export_tables import TABLE_SUFFIXES
from ..._shared import open_refusal, read_prefix
from ..._walk import iter_evidence_paths, sorted_evidence_files
from ..evtx_engine import (
    requested_evtx_engine,
    resolve_evtx_engine,
    validate_evtx_engine,
)
from .constants import (
    ETL_SUFFIXES,
    EVENT_EXPORT_HINTS,
    EVENT_EXPORT_SUFFIXES,
    EVENT_LOG_ROOT,
    EVENTLOG_RECORD_DETAIL_FULL,
    EVENTLOG_RECORD_DETAIL_TRIAGE,
    EVENTLOG_RECORD_DETAILS,
    EVENTLOG_SUFFIXES,
    PROVIDER_NAME,
)
from .detections import build_builtin_detection_records
from .exports import (
    build_eventlog_export_file_record,
    collect_csv_events,
    collect_json_like_events,
    collect_legacy_evt,
    collect_xml_events,
    strong_eventlog_location,
)
from .file_rows import (
    build_etl_trace_inventory_record,
    build_eventlog_file_record,
    cut_log_text,
)
from .logon_sessions import (
    build_logon_session_records,
    is_logon_session_event,
    logon_session_input_record,
)
from .message_catalog import (
    discover_event_message_catalogs,
    load_event_message_catalog,
    merge_event_message_catalogs,
)
from .mplog import candidate_mplog_paths, collect_mplog_events
from .native_records import collect_native_evtx_events
from .summary import EventlogSummaryAccumulator
from .triage_projection import (
    count_triage_truncation,
    native_triage_projector,
    redact_record_secrets,
    triage_eventlog_record,
    triage_truncation_fields,
)


def _open_detection_spool(root: Path) -> TextIO:
    """Temporary store of detection rows outside the evidence root; in memory when no such folder exists."""
    scratch = collection_index.snapshot_scratch_directory(root, root)
    if scratch is None:
        return io.StringIO()
    return tempfile.TemporaryFile("w+", encoding="utf-8", errors="backslashreplace", dir=scratch)


class WindowsEventLogProvider:
    name = PROVIDER_NAME
    collector_kind = "eventlog"
    description = "Windows Event Log EVTX inventory and XML/JSON/JSONL/CSV event imports"
    target_platform = "windows"

    def __init__(
        self,
        message_catalog_path: Path | None = None,
        *,
        message_catalog_sha256: str | None = None,
        structure_rows: bool = True,
        record_detail: str = EVENTLOG_RECORD_DETAIL_FULL,
        evtx_engine: str | None = None,
    ):
        if record_detail not in EVENTLOG_RECORD_DETAILS:
            supported = ", ".join(EVENTLOG_RECORD_DETAILS)
            raise ValueError(f"unsupported eventlog record_detail: {record_detail} (supported: {supported})")
        self.message_catalog_sha256 = message_catalog_sha256
        self.message_catalog_path = message_catalog_path
        self.structure_rows = bool(structure_rows)
        self.record_detail = record_detail
        # None: RAPIDTRIAGE_EVTX_ENGINE decides at collect time (default auto).
        self.evtx_engine = validate_evtx_engine(evtx_engine) if evtx_engine is not None else None
        self._message_catalog: dict[str, dict[str, dict[str, object]]] | None = None

    @property
    def options_key(self) -> str:
        """Collect-cache discriminator for non-default output shapes."""
        parts = []
        if self.message_catalog_path:
            parts.append(f"catalog={self.message_catalog_path};sha256={self.message_catalog_sha256 or ''}")
        if not self.structure_rows or self.record_detail != EVENTLOG_RECORD_DETAIL_FULL:
            parts.append(f"structure_rows={int(self.structure_rows)};record_detail={self.record_detail}")
        engine = requested_evtx_engine(self.evtx_engine)
        if engine == AUTO and resolve_evtx_engine(self.evtx_engine).native_module is None:
            engine = "python"  # auto without the Rust module writes the rows of python
        if engine != "python":
            # Same rows, but the eventlog-file row records the decoder engine.
            parts.append(f"evtx_engine={engine}")
        return ";".join(parts)

    def with_options(self, **options: object) -> WindowsEventLogProvider:
        catalog = options.get("message_catalog_path")
        revision = options.get("message_catalog_sha256", self.message_catalog_sha256)
        structure_rows = options.get("structure_rows")
        record_detail = options.get("record_detail")
        evtx_engine = options.get("evtx_engine")
        return WindowsEventLogProvider(
            Path(str(catalog)).expanduser().resolve() if catalog else self.message_catalog_path,
            message_catalog_sha256=str(revision) if revision else None,
            structure_rows=self.structure_rows if structure_rows is None else bool(structure_rows),
            record_detail=self.record_detail if record_detail is None else str(record_detail),
            evtx_engine=self.evtx_engine if evtx_engine is None else str(evtx_engine),
        )

    def supported(self) -> bool:
        return True

    def message_catalog(self) -> dict[str, dict[str, dict[str, object]]]:
        if self._message_catalog is None:
            self._message_catalog = (
                load_event_message_catalog(self.message_catalog_path, expected_sha256=self.message_catalog_sha256)
                if self.message_catalog_path else {}
            )
        return self._message_catalog

    def message_catalog_for_root(self, root: Path) -> dict[str, dict[str, dict[str, object]]]:
        auto_catalog = discover_event_message_catalogs(root)
        explicit_catalog = self.message_catalog()
        return merge_event_message_catalogs(auto_catalog, explicit_catalog)

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        """Yield event rows as they are parsed, then logon sessions, detections, and the summary.

        Rows are streamed (no per-provider row list). Derived rows are built
        from bounded state: each event's built-in detections are computed
        from the full event when it is parsed and spooled to a temporary
        file (they are emitted after all events, as before); logon sessions
        keep only the few fields of logon/logoff events they correlate
        (``logon_session_input_record``); the summary is accumulated
        incrementally (``EventlogSummaryAccumulator``). Output order and
        content are identical to the former list-based collection.
        """
        triage = self.record_detail == EVENTLOG_RECORD_DETAIL_TRIAGE
        truncation_by_file: dict[str, Counter[str]] = defaultdict(Counter)
        logon_inputs: list[ArtifactRecord] = []
        summary = EventlogSummaryAccumulator()
        seen: set[Path] = set()
        message_catalog = self.message_catalog_for_root(root)
        engine = resolve_evtx_engine(self.evtx_engine)
        if engine.notice_ko:
            # Why a requested engine fell back: the console's, never a row's (the audit keeps why).
            warn_fallback_notice(engine.notice_ko)
        triage_projector = native_triage_projector(engine.native_module) if triage else None
        with _open_detection_spool(root) as detection_spool:

            def emit(record: ArtifactRecord) -> ArtifactRecord:
                if record.artifact_type in {"eventlog-event", "eventlog-detection"}:
                    # 4688/4104/Sysmon command lines and script blocks: a BitLocker recovery
                    # password typed on a command line is masked before any row is written.
                    record = redact_record_secrets(record, native=engine.native_module)
                if record.artifact_type == "eventlog-event" and isinstance(record.details, Mapping):
                    for detection in build_builtin_detection_records([record]):
                        detection = redact_record_secrets(detection, native=engine.native_module)
                        if triage:
                            detection = triage_eventlog_record(detection)
                        detection_spool.write(json.dumps(dataclasses.asdict(detection), ensure_ascii=False, default=json_default))
                        detection_spool.write("\n")
                    if is_logon_session_event(record.details):
                        logon_inputs.append(logon_session_input_record(record))
                    if triage:
                        record = triage_eventlog_record(record, projector=triage_projector)
                        count_triage_truncation(truncation_by_file[str(record.path)], record.details)
                elif triage and record.artifact_type == "eventlog-detection":
                    record = triage_eventlog_record(record)
                elif record.artifact_type == "eventlog-file" and isinstance(record.details, dict):
                    record.details.update(triage_truncation_fields(truncation_by_file.get(str(record.path))))
                summary.add(record)
                return record

            for path in candidate_eventlog_paths(root):
                resolved = path.resolve()
                if resolved in seen or not path.is_file():
                    continue
                seen.add(resolved)
                suffix = path.suffix.lower()
                refusal = open_refusal(path)
                if refusal is not None:
                    yield emit(unreadable_path_record(PROVIDER_NAME, path, refusal, subject_ko="이벤트 로그를"))
                    continue
                if suffix in EVENT_EXPORT_SUFFIXES:
                    # Exported XML/JSON/JSONL/CSV: events, then one eventlog-file row with the
                    # file hash (events link to it by source_path) and how completely it was read.
                    export_stats: dict[str, object] = {}
                    collector = (
                        collect_xml_events
                        if suffix == ".xml"
                        else collect_csv_events
                        if suffix == ".csv"
                        else collect_json_like_events
                    )
                    for record in collector(path, message_catalog=message_catalog, stats=export_stats):
                        yield emit(record)
                    shape = export_stats.get("xml_shape")
                    if shape not in (None, "event-log") and not strong_eventlog_location(path, root):
                        # An application resource that merely has "event" in its
                        # name (CalendarPreviewEvent.xml, or a binary payload
                        # behind an .xml name): not an event log, and not a
                        # parser error either. It is dropped without a row.
                        continue
                    if (
                        (export_stats.get("names_other_fields") or suffix in TABLE_SUFFIXES)
                        and not export_stats.get("rows_emitted")
                        and not strong_eventlog_location(path, root)
                    ):
                        continue
                    yield emit(build_eventlog_export_file_record(path, stats=export_stats))
                elif suffix == ".evtx":
                    native_stats: dict[str, int] = {}
                    for record in collect_native_evtx_events(
                        path,
                        message_catalog=message_catalog,
                        structure_rows=self.structure_rows,
                        record_detail=self.record_detail,
                        stats=native_stats,
                        native_decoder=engine.native_module,
                    ):
                        yield emit(record)
                    file_row = emit(
                        build_eventlog_file_record(
                            path,
                            native_record_count=native_stats.get("event_count", 0),
                            native_record_candidate_count=native_stats.get("candidate_count", 0),
                            native_chunk_count=native_stats.get("chunk_count", 0),
                            structure_rows=self.structure_rows,
                            native_stats=native_stats,
                            engine_fields=engine.file_row_fields(native_stats),
                        )
                    )
                    yield file_row
                    if file_row.details["native_records_truncated"]:
                        yield from cut_source_rows(PROVIDER_NAME, path, cut_log_text(path, file_row.details))
                elif suffix == ".evt":
                    if read_prefix(path, 8) == b"\x30\x00\x00\x00LfLe":
                        for record in collect_legacy_evt(path):
                            yield emit(record)
                    else:
                        note_damaged_start(path)
                elif suffix in ETL_SUFFIXES:
                    note_zeroed_start(path)
                    yield emit(build_etl_trace_inventory_record(path))
            for mplog_path in candidate_mplog_paths(root):
                resolved = mplog_path.resolve()
                if resolved in seen or not mplog_path.is_file():
                    continue
                seen.add(resolved)
                for record in collect_mplog_events(mplog_path):
                    yield emit(record)
            for record in build_logon_session_records(root, logon_inputs):
                summary.add(record)
                yield record
            detection_spool.seek(0)
            for line in detection_spool:
                record = ArtifactRecord(**json.loads(line))
                summary.add(record)
                yield record
        built = summary.build(root)
        if built is not None:
            yield built


def candidate_eventlog_paths(root: Path) -> Iterable[Path]:
    logs_root = root.joinpath(*EVENT_LOG_ROOT)
    if logs_root.is_dir():
        yield from sorted(
            (
                path
                for path in iter_evidence_paths(logs_root, "*")
                if path.is_file() and path.suffix.lower() in EVENTLOG_SUFFIXES
            ),
            key=lambda item: str(item).lower(),
        )

    for path in sorted_evidence_files(root):
        if path.suffix.lower() not in EVENTLOG_SUFFIXES:
            continue
        lowered = str(path.relative_to(root)).lower()
        if path.suffix.lower() in ETL_SUFFIXES | {".evt"} or any(hint in lowered for hint in EVENT_EXPORT_HINTS):
            yield path

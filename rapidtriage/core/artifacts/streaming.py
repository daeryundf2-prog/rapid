"""Bounded-memory collection of one provider into hoisted JSONL."""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import time
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path

from ...artifacts import collect_rows
from .. import collection_index
from ..artifact_profiles import PROFILES_PAYLOAD_KEY, StreamingProfileBuilder
from ..artifact_profiles.output_rows import numbered_record
from ..artifact_store import (
    ArtifactIdAllocator,
    adapt_artifact_row,
    artifact_record_contract_summary,
)
from ..collection_scope import current_scope, record_decoder_execution
from ..collector_errors import collector_error_entry, parser_error_reason_summary
from ..eventlog_channels import EVENTLOG_KIND, ChannelCounter
from ..evidence_text import flagged
from ..files import guarded_evidence_root
from ..input_root import InputRoot
from ..mediascan_engine import ScannedImageRecord, image_row_id, register_build
from ..models import ArtifactRecord
from ..provider_progress import ProviderMessageSink, provider_progress_sink
from ..rules import RuleSet, StreamingArtifactAnnotator
from .payload import ARTIFACT_PREVIEW_LIMIT
from .provider_pump import _ProviderPump
from .row_checks import (
    UNREADABLE_PARTIAL_STATUS,
    CoverageNotes,
    _provider_header,
    checked_artifact_row,
    collector_disclosure,
    count_parser_errors,
    observe_parser_error_row,
    observe_skipped_row,
    skipped_row_summary,
)
from .row_kernels import (
    ROW_KERNEL_KINDS,
    _CollectionRowKernels,
    _native_row_kernels,
    _row_dumper,
)

_STREAM_BUFFER_BYTES = 1 << 20
# Run plan cooperative cancel cadence (plan P2 §3.3 a).
CANCEL_CHECK_ROWS = 200
CANCEL_CHECK_SECONDS = 1.0
CANCELLED_PARTIAL_STATUS = "cancelled-partial"
PROVIDER_STOP_GRACE_SECONDS = 3.0


def _remove_temp_files(*paths: Path) -> None:
    for path in paths:
        with contextlib.suppress(OSError):
            path.unlink(missing_ok=True)


def _shallow_row(item: object) -> object:
    if isinstance(item, ArtifactRecord):
        row = {
            "provider": item.provider,
            "artifact_type": item.artifact_type,
            "path": item.path,
            "supported": item.supported,
            "details": item.details,
        }
        return flagged(row, item.path)
    return item.to_dict() if hasattr(item, "to_dict") else item


class _StreamTally:
    """What pass 1 knows about the rows written so far: counts, disclosures and profile templates."""

    def __init__(self, *, kind: str, collector_kind: str, native: object, rule_set: RuleSet | None) -> None:
        self.kind = kind
        self.builder = StreamingProfileBuilder(native=native)
        self.annotator = StreamingArtifactAnnotator(rule_set) if rule_set is not None else None
        self.type_counts: Counter[str] = Counter()
        self.skip_reasons: Counter[str] = Counter()
        self.coverage = CoverageNotes()
        self.channels = ChannelCounter() if collector_kind == EVENTLOG_KIND else None
        self.contract_errors: list[dict[str, object]] = []
        self.valid_count = 0
        self.invalid_count = 0
        self.record_count = 0
        self.media_refs: dict[str, str] = {}

    def observe(
        self, item: object, adapted: object, error: dict[str, object] | None, parser_errors: list[dict[str, object]]
    ) -> bool:
        """Account for one row (annotating it); whether it says its source was read incompletely."""
        unreadable = False
        if error is None:
            self.valid_count += 1
        else:
            self.invalid_count += 1
            if len(self.contract_errors) < 100:
                self.contract_errors.append(error)
        if isinstance(adapted, dict):
            if isinstance(item, ScannedImageRecord) and (row_id := image_row_id(adapted)):
                ref = register_build(item)
                if ref is not None:
                    self.media_refs[row_id] = ref
            if self.annotator is not None:
                self.annotator.annotate(adapted)
            artifact_type = adapted.get("artifact_type")
            if artifact_type:
                self.type_counts[str(artifact_type)] += 1
            observe_skipped_row(adapted, self.skip_reasons)
            self.coverage.observe(adapted)
            unreadable = observe_parser_error_row(adapted, parser_errors, kind=self.kind)
            self.builder.observe(adapted)
        if self.channels is not None:
            self.channels.observe(adapted if isinstance(adapted, dict) else {})
        return unreadable

    def take_back(self, adapted: object) -> None:
        """Uncount an observed row that could not be written, so the counts name written rows only."""
        artifact_type = adapted.get("artifact_type") if isinstance(adapted, dict) else None
        if artifact_type:
            self.type_counts[str(artifact_type)] -= 1
            self.type_counts += Counter()


def _write_hoisted_rows(
    raw_path: Path,
    final_tmp: Path,
    builder: StreamingProfileBuilder,
    dump_row: Callable[[object], str],
    *,
    preview_limit: int,
) -> list[object]:
    """Passes 2 and 3: hoist the raw rows into ``final_tmp`` and return the first ``preview_limit``.

    ``final_tmp`` holds the rows without their type level between the passes, and replaces ``raw_path`` for the third.
    """
    preview: list[object] = []
    builder.finish_types()
    # WHY: 495,840 registry rows of a Windows 7 image are 1.5 GB of JSONL before the type level is taken off and
    # 0.6 GB in the end; writing the smaller rows once costs less than parsing the raw ones a second time.
    with raw_path.open("r", encoding="utf-8", buffering=_STREAM_BUFFER_BYTES) as raw, final_tmp.open(
        "w", encoding="utf-8", errors="backslashreplace", newline="\n", buffering=_STREAM_BUFFER_BYTES
    ) as stripped:
        for line in raw:
            row = json.loads(line)
            if isinstance(row, dict):
                builder.strip_type(row)
                builder.observe_context(row)
                line = dump_row(row) + "\n"
            stripped.write(line)
    builder.finish_contexts()
    final_tmp.replace(raw_path)
    with raw_path.open("r", encoding="utf-8", buffering=_STREAM_BUFFER_BYTES) as raw, final_tmp.open(
        "w", encoding="utf-8", errors="backslashreplace", newline="\n", buffering=_STREAM_BUFFER_BYTES
    ) as final:
        for position, line in enumerate(raw):
            row = json.loads(line)
            if isinstance(row, dict):
                row = builder.strip_context(row)
            if len(preview) < max(0, preview_limit):
                preview.append(row)
            final.write(dump_row(numbered_record(row, position)) + "\n")
    return preview


def stream_artifact_collection(
    collector: object,
    input_root: InputRoot,
    *,
    kind: str,
    options: Mapping[str, object],
    rule_set: RuleSet | None,
    records_path: Path,
    preview_limit: int = ARTIFACT_PREVIEW_LIMIT,
    check_cancel: Callable[[], bool] | None = None,
    on_rows: Callable[[int], None] | None = None,
    on_message: ProviderMessageSink | None = None,
) -> dict[str, object]:
    """Bounded-memory collection: provider generator -> hoisted JSONL.

    ``on_message`` receives the provider's phase messages
    (:func:`~.provider_progress.report_provider_progress`), the only sign of
    life of a provider that walks a large tree without yielding rows.

    Run plan (P2 §3.3 a): ``check_cancel`` is asked every
    ``CANCEL_CHECK_ROWS`` rows or ``CANCEL_CHECK_SECONDS``; when it returns
    true the provider generator is closed and passes 2-3 finish the JSONL
    with the rows written so far (``collection_status: cancelled-partial``,
    ``rows_before_cancel``). A cancel is not a parser error. ``on_rows``
    receives the running row count at the same cadence. With ``check_cancel``
    the provider runs in its own thread (:class:`_ProviderPump`), so a cancel
    also lands while the provider is stuck inside one call: the JSONL is
    finished and closed right away, the provider thread gets a bounded join
    (``PROVIDER_STOP_GRACE_SECONDS``) and one that is still running is
    disclosed as ``provider_stop_timeout``/``provider_thread``. Any failure
    removes the ``.raw.tmp``/``.tmp`` files instead of leaving them behind.

    Pass 1 consumes ``collector.collect`` one row at a time, attaches the
    ArtifactRecordV1 envelope (and rule annotations), feeds the per-type
    template trackers, and writes the un-hoisted row to a temporary JSONL.
    Pass 2 strips the type level and builds per-file contexts and code
    tables; pass 3 strips those and writes ``records_path``. Memory holds
    O(templates + preview) rows, never the provider's full row list. A
    provider that raises is isolated exactly like the in-memory path: the rows
    it gave before are kept (``unreadable-partial``), without any it is
    ``failed-isolated``.
    """
    collector_kind = str(getattr(collector, "collector_kind", kind))
    provider = _provider_header(collector)
    records_path = records_path.expanduser()
    records_path.parent.mkdir(parents=True, exist_ok=True)
    raw_path = records_path.with_name(records_path.name + ".raw.tmp")
    final_tmp = records_path.with_name(records_path.name + ".tmp")
    module = _native_row_kernels(collector, collector_kind)
    native = _CollectionRowKernels(module) if module is not None else None
    dump_row = _row_dumper(native)

    def new_tally() -> _StreamTally:
        return _StreamTally(kind=kind, collector_kind=collector_kind, native=native, rule_set=rule_set)

    tally = new_tally()
    parser_errors: list[dict[str, str]] = []
    collection_status = "completed"
    id_allocator = ArtifactIdAllocator()
    indexed = collection_index.index_for(input_root.root_path) is not None
    cancelled = False
    next_check = time.monotonic() + CANCEL_CHECK_SECONDS
    generator = None
    pump: _ProviderPump | None = None
    unwritten: object = None
    evidence_root = guarded_evidence_root(input_root.root_path)
    try:
        with (
            raw_path.open("w", encoding="utf-8", errors="backslashreplace", newline="\n", buffering=_STREAM_BUFFER_BYTES) as raw,
            # Without a pump the provider generator runs on this thread.
            provider_progress_sink(on_message),
        ):
            source: Iterator[object] | tuple[()]
            if check_cancel is None:
                generator = collect_rows(collector, evidence_root)
                source = generator
            elif check_cancel():
                cancelled = True
                source = ()
            else:
                pump = _ProviderPump(collector, evidence_root, kind=collector_kind, on_message=on_message)
                pump.start()
                source = pump.iterate(check_cancel)
            for index, item in enumerate(source, start=1):
                # Rows are serialized and dropped right away and nothing below
                # mutates nested values, so the provider's details are not copied.
                row = checked_artifact_row(_shallow_row(item), indexed=indexed)
                adapted, error = adapt_artifact_row(
                    row,
                    index=index,
                    kind=collector_kind,
                    provider_name=str(provider["name"] or kind),
                    root=input_root.root_path,
                    include_fields=False,
                    id_allocator=id_allocator,
                )
                if tally.observe(item, adapted, error, parser_errors):
                    collection_status = UNREADABLE_PARTIAL_STATUS
                unwritten = adapted
                raw.write(dump_row(adapted) + "\n")
                unwritten = None
                tally.record_count += 1
                if (check_cancel is not None or on_rows is not None) and (
                    tally.record_count % CANCEL_CHECK_ROWS == 0 or time.monotonic() >= next_check
                ):
                    next_check = time.monotonic() + CANCEL_CHECK_SECONDS
                    if on_rows is not None:
                        on_rows(tally.record_count)
                    if check_cancel is not None and check_cancel():
                        cancelled = True
                        break
            if pump is not None and pump.cancelled:
                cancelled = True
        if cancelled and generator is not None:
            close = getattr(generator, "close", None)
            # Cleanup errors of a cancelled provider are not parser errors.
            with contextlib.suppress(Exception):
                if callable(close):
                    close()
    except Exception as exc:
        cancelled = False
        if pump is not None:
            pump.request_stop()  # e.g. the writer failed: the provider must not keep running
        collection_status = UNREADABLE_PARTIAL_STATUS if tally.record_count else "failed-isolated"
        parser_errors.append(
            collector_error_entry(exc, kind=kind, collector_name=str(getattr(collector, "name", kind)))
        )
        if not tally.record_count:
            tally = new_tally()
            raw_path.write_text("", encoding="utf-8", errors="backslashreplace")
        elif unwritten is not None:
            tally.take_back(unwritten)
        tally.coverage.stopped(parser_errors[-1])
    except BaseException:
        # Not an isolated provider failure (e.g. interpreter shutdown): stop
        # the provider thread and leave no temporary file behind.
        if pump is not None:
            pump.request_stop()
        _remove_temp_files(raw_path, final_tmp)
        raise
    try:
        preview = _write_hoisted_rows(raw_path, final_tmp, tally.builder, dump_row, preview_limit=preview_limit)
        raw_path.unlink()
        final_tmp.replace(records_path)
    except BaseException:
        _remove_temp_files(raw_path, final_tmp)
        raise
    if collector_kind in ROW_KERNEL_KINDS and tally.record_count:
        if native is not None:
            native.record_execution()
        else:
            record_decoder_execution("row-pipeline", "python")
    # The output files are final and closed; now wait (bounded) for the
    # provider thread of a cancelled collection.
    provider_stop: dict[str, object] = {}
    if pump is not None and not pump.stop(PROVIDER_STOP_GRACE_SECONDS):
        provider_stop = {
            "provider_stop_timeout": True,
            "provider_thread": pump.thread.name,
            "provider_stop_grace_seconds": PROVIDER_STOP_GRACE_SECONDS,
        }

    payload: dict[str, object] = {
        "command": "artifacts",
        "kind": collector_kind,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "root": str(input_root.root_path),
        "provider": provider,
        "summary": {
            "artifact_count": tally.record_count,
            "artifact_type_counts": dict(tally.type_counts),
            "parser_error_count": count_parser_errors(parser_errors),
            **parser_error_reason_summary(parser_errors),
            "collection_status": (
                CANCELLED_PARTIAL_STATUS
                if cancelled
                else "skipped"
                if collection_status == "completed" and tally.record_count and sum(tally.skip_reasons.values()) == tally.record_count
                else collection_status
            ),
            **({"rows_before_cancel": tally.record_count} if cancelled else {}),
            **provider_stop,
            **({"row_kernel_fallback_reason": native.fallback_reason} if native and native.fallback_reason else {}),
            **collector_disclosure(collector, tally.coverage),
            **skipped_row_summary(tally.skip_reasons),
            "artifact_record_contract_valid_count": tally.valid_count,
            "artifact_record_contract_invalid_count": tally.invalid_count,
            **(tally.channels.summary() if tally.channels is not None else {}),
        },
        "parser_errors": parser_errors,
        "artifacts": preview,
    }
    if collector_kind == "media-image" and current_scope() is not None:
        payload["media_scan_builds"] = tally.media_refs
    if options:
        payload["collector_options"] = {key: options[key] for key in sorted(options)}
    payload["artifact_record_contract"] = artifact_record_contract_summary(
        record_count=tally.record_count,
        valid_count=tally.valid_count,
        invalid_count=tally.invalid_count,
        errors=tally.contract_errors,
    )
    if tally.annotator is not None:
        tally.annotator.apply(payload)
    payload[PROFILES_PAYLOAD_KEY] = tally.builder.profiles
    payload["artifacts_preview"] = True
    payload["record_count"] = tally.record_count
    payload["records_path"] = str(records_path.resolve())
    payload["records_file"] = records_path.name
    payload["records_format"] = "jsonl"
    return payload

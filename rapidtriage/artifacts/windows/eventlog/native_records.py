"""Walk of an EVTX file and the event row of each native record."""

from __future__ import annotations

import dataclasses
import hashlib
import mmap
import re
import struct
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import NamedTuple

from ....core.models import ArtifactRecord
from ....core.unread_evidence import note_damaged_start
from ..._coverage import unreadable_path_record
from ..._shared import (
    counter_items,
    file_hashes,
    mapping_field,
    read_u64,
    stable_json_sha256_lossy,
)
from ..evtx_engine import NativeEvtxChunkDecoder, count_python_fallback
from .binxml_decoder import (
    EVTX_DECODED_BINXML_STATUS,
    EVTX_DECODED_FIELD_FIDELITY,
    EVTX_NATIVE_DECODER_VERSION,
    EvtxChunkDecoder,
    EvtxDecodeError,
    EvtxElement,
    render_evtx_element_xml,
)
from .binxml_system import decode_evtx_system_section
from .binxml_tokens import parse_native_evtx_binxml
from .citations import (
    native_evtx_recovery_report_citation_manifest,
    native_evtx_report_citation_manifest,
    native_evtx_should_emit_recovery_manifest,
)
from .constants import (
    EVENTLOG_RECORD_DETAIL_FULL,
    EVENTLOG_RECORD_DETAIL_TRIAGE,
    EVENTLOG_TRIAGE_IDENTITY_KEYS,
    EVENTLOG_TRIAGE_PIVOT_KEYS,
    EVTX_CHUNK_SIZE,
    EVTX_FILE_HEADER_SIZE,
    EVTX_FILE_SIGNATURE,
    EVTX_NATIVE_PARSER,
    EVTX_RECORD_HEADER_SIZE,
    EVTX_RECORD_STATE_INACTIVE,
    EVTX_RECORD_STATE_LIVE,
    EVTX_RECORD_STATE_SLACK,
    EVTX_RECORD_STATE_UNCHUNKED,
    EVTX_RECORD_STATE_UNKNOWN,
    EVTX_SEQUENCED_RECORD_STATES,
    LONE_SURROGATE_CAUTION_LABEL,
    MAX_NATIVE_EVTX_STRINGS,
    NATIVE_EVTX_BINXML_STATUS,
    NATIVE_EVTX_CAPABILITIES,
    NATIVE_EVTX_GRAMMAR_PROFILE_VERSION,
    NATIVE_EVTX_PARSE_SCOPE,
    NATIVE_EVTX_READER_STRATEGY,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .evtx_profiles import (
    native_evtx_binxml_grammar_coverage_profile,
    native_evtx_commercial_readiness_profile,
    native_evtx_commercial_uplift_evidence,
    native_evtx_core_accuracy_gates,
    native_evtx_message_rendering_profile,
    native_evtx_native_parse_profile,
    native_evtx_record_provenance,
)
from .evtx_regions import (
    EvtxRecordSlot,
    NativeEvtxRecordCandidate,
    blob_startswith,
    evtx_chunk_record_count,
    iter_evtx_chunk_record_slots,
    iter_evtx_record_candidates,
    iter_native_evtx_regions,
    native_evtx_chunk_context,
    native_evtx_chunk_context_from_header,
    native_evtx_chunk_header,
    native_evtx_chunk_integrity,
    native_evtx_file_header,
    native_evtx_live_record_ids,
    native_evtx_sequence,
    open_evtx_binary_view,
)
from .indicators import (
    first_promoted_value,
    merge_native_evtx_promoted_fields,
    native_evtx_confidence,
    native_evtx_field_fidelity,
    native_evtx_indicators,
    native_evtx_message_preview,
    native_evtx_parameter_candidates,
    native_evtx_promoted_fields,
)
from .normalize import normalize_event_details
from .recovery import (
    native_evtx_record_integrity,
    native_evtx_recovery_context,
    native_evtx_recovery_evidence,
    native_evtx_recovery_validation_profile,
    native_evtx_report_grade_assessment,
    native_evtx_validation_checks,
    native_evtx_validation_matrix,
    native_evtx_validation_reasons,
    native_evtx_validation_required,
)
from .structure_rows import (
    native_evtx_chunk_record,
    native_evtx_record_candidate_record,
)
from .values import (
    channel_hint_from_path,
    event_record,
    evtx_filetime_status,
    extract_utf16le_strings,
    filetime_now_plus_one_day,
    filetime_to_iso,
    filetime_to_iso_100ns,
    list_field,
    normalize_timestamp,
    resolved_path_text,
    unique_texts,
)


def collect_native_evtx_events(
    path: Path,
    *,
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None = None,
    structure_rows: bool = True,
    record_detail: str = EVENTLOG_RECORD_DETAIL_FULL,
    stats: dict[str, int] | None = None,
    native_decoder: object = None,
) -> Iterable[ArtifactRecord]:
    """Yield native EVTX rows, walking the file chunk by chunk (no record cap).

    Every record of every chunk is visited in file order with one 64 KiB
    chunk held in memory at a time. Live records (active chunks, header walk
    up to the free-space offset) are decoded with the chunk BinXML decoder;
    slack hits and records of inactive chunks are decoded too and labelled
    (``evtx_record_state``). A slack/inactive copy of a live record id is a
    duplicate, not an event: it is counted (``slack_duplicate_count``) and
    only emitted as an ``eventlog-record-candidate`` structure row.
    Regions without a chunk header fall back to the legacy record scan.

    ``structure_rows=False`` suppresses the ``eventlog-chunk`` and
    ``eventlog-record-candidate`` structural rows (still counted in
    ``stats``). ``record_detail="triage"`` skips the per-event report/
    citation/readiness blocks that the triage projection drops anyway.

    ``native_decoder`` (the ``rapidcore_native`` module, see
    :mod:`.evtx_engine`) decodes chunks with the Rust port of
    ``EvtxChunkDecoder``; the rows are identical to the Python decoder's.
    """
    counters = stats if stats is not None else {}
    try:
        with open_evtx_binary_view(path) as blob:
            if not blob_startswith(blob, EVTX_FILE_SIGNATURE):
                note_damaged_start(path)
            source_hashes = file_hashes(path)
            file_header = native_evtx_file_header(blob)
            if file_header["signature_valid"]:
                declared_chunks = int(file_header["chunk_count"])
                declared_end = EVTX_FILE_HEADER_SIZE + declared_chunks * EVTX_CHUNK_SIZE
                counters["declared_chunk_count"] = declared_chunks
                counters["declared_end_offset"] = declared_end
                counters["data_end_offset"] = len(blob)
                counters["missing_declared_byte_count"] = max(0, declared_end - len(blob))
                live_ids = native_evtx_live_record_ids(blob, declared_chunks)
            else:
                counters["invalid_file_signature"] = 1
                file_header["validation_status"] = "invalid-file-signature"
                declared_chunks = 0
                # WHY: without the EVTX header every readable chunk may be active; a slack copy of its records is still no second event.
                live_ids = native_evtx_live_record_ids(blob, len(blob) // EVTX_CHUNK_SIZE + 1)
            context = NativeEvtxFileContext(
                path=path,
                blob=blob,
                source_hashes=source_hashes,
                file_header=file_header,
                message_catalog=message_catalog,
                full_detail=record_detail != EVENTLOG_RECORD_DETAIL_TRIAGE,
                structure_rows=structure_rows,
                filetime_upper_bound=filetime_now_plus_one_day(),
                declared_chunks=declared_chunks,
                live_ids=live_ids,
                first_live_id=min(live_ids, default=0),
                last_live_id=max(live_ids, default=0),
                counters=counters,
            )
            walked_active_chunks: set[int] = set()
            for kind, first, second in iter_native_evtx_regions(blob):
                if kind == "gap":
                    if file_header["signature_valid"]:
                        yield from _native_gap_rows(context, first, second)
                    continue
                if first < declared_chunks:
                    walked_active_chunks.add(first)
                yield from _native_chunk_rows(context, first, second, native_decoder)
            # WHY: a damaged EVTX header can declare billions of chunks: count without listing them.
            counters["missing_declared_chunk_count"] = declared_chunks - len(walked_active_chunks)
            counters["first_missing_declared_chunk_index"] = next(
                (index for index in range(min(declared_chunks, len(walked_active_chunks) + 1)) if index not in walked_active_chunks), -1
            )
    except OSError as exc:
        counters["unreadable"] = 1
        yield unreadable_path_record(PROVIDER_NAME, path, exc, subject_ko="이벤트 로그를")


def _native_gap_rows(context: NativeEvtxFileContext, start: int, end: int) -> Iterable[ArtifactRecord]:
    """Rows of a file region without a chunk header (legacy record scan)."""
    for candidate in iter_evtx_record_candidates(context.blob, start=start, end=end):
        source_index = context.next_source_index()
        if candidate.parseable:
            yield build_native_evtx_event_record(
                context,
                source_index=source_index,
                candidate=candidate,
                record_state=EVTX_RECORD_STATE_UNCHUNKED,
                decoded=None,
                decode_error="",
                chunk_header=None,
                chunk_active=False,
            )
            continue
        context.bump("candidate_count")
        if context.structure_rows:
            yield native_evtx_record_candidate_record(
                context.path, source_index, context.source_hashes, context.blob, candidate
            )


def _native_chunk_rows(
    context: NativeEvtxFileContext, chunk_index: int, chunk_offset: int, native_decoder: object
) -> Iterable[ArtifactRecord]:
    """The chunk structure row, then one row per record slot."""
    chunk = bytes(context.blob[chunk_offset : chunk_offset + EVTX_CHUNK_SIZE])
    active = chunk_index < context.declared_chunks if context.file_header["signature_valid"] else None
    context.bump("chunk_count")
    if active is not None:
        context.bump("active_chunk_count" if active else "inactive_chunk_count")
    if active and len(chunk) < EVTX_CHUNK_SIZE:
        context.bump("short_active_chunk_count")
    chunk_header = native_evtx_chunk_header(chunk, chunk_offset)
    if context.structure_rows:
        yield native_evtx_chunk_record(
            context.path,
            context.source_hashes,
            context.file_header,
            chunk_header,
            chunk_index=chunk_index,
            chunk_size=len(chunk),
            declared_chunk_count=context.declared_chunks if active is not None else None,
            integrity=native_evtx_chunk_integrity(chunk, chunk_header),
            active=active,
        )
    decoder = (
        NativeEvtxChunkDecoder(native_decoder, chunk, render_xml=context.full_detail)
        if native_decoder is not None
        else EvtxChunkDecoder(chunk)
    )
    live_records = 0
    undecoded_before = context.counters.get("decode_error_count", 0)
    for slot in iter_evtx_chunk_record_slots(chunk, active=active):
        live_records += slot.state == EVTX_RECORD_STATE_LIVE
        record = _native_slot_row(
            context, slot, chunk=chunk, chunk_offset=chunk_offset, chunk_header=chunk_header, chunk_active=active, decoder=decoder
        )
        if record is not None:
            yield record
    if active:
        context.bump("missing_record_count", max(0, evtx_chunk_record_count(chunk_header) - live_records))
        # WHY: format: the header of a chunk holds the CRC32 of its records; a cut chunk is counted as such above.
        if len(chunk) == EVTX_CHUNK_SIZE and chunk_header["events_checksum"] not in (0, chunk_header["computed_records_crc32"]):
            context.bump("damaged_chunk_count")
            context.bump("damaged_chunk_record_count", live_records)
            context.bump("undecoded_damaged_record_count", context.counters.get("decode_error_count", 0) - undecoded_before)
    context.bump("template_parse_count", decoder.template_parse_count)
    if isinstance(decoder, NativeEvtxChunkDecoder) and decoder.used_python:
        count_python_fallback(context.counters, decoder, chunk_index=chunk_index, chunk_offset=chunk_offset)


def _native_slot_row(
    context: NativeEvtxFileContext,
    slot: EvtxRecordSlot,
    *,
    chunk: bytes,
    chunk_offset: int,
    chunk_header: Mapping[str, object],
    chunk_active: bool | None,
    decoder: EvtxChunkDecoder | NativeEvtxChunkDecoder,
) -> ArtifactRecord | None:
    """The row of one record slot; ``None`` for a structure row that is only counted."""
    source_index = context.next_source_index()
    absolute = chunk_offset + slot.relative_offset
    available_size = len(context.blob) - absolute
    if not slot.parseable:
        context.bump("candidate_count")
        if not context.structure_rows:
            return None
        preview = chunk[slot.relative_offset : slot.relative_offset + 4096]
        candidate = NativeEvtxRecordCandidate(absolute, slot.declared_size, preview, False, slot.reason, available_size)
        return native_evtx_record_candidate_record(
            context.path, source_index, context.source_hashes, context.blob, candidate
        )
    record_blob = chunk[slot.relative_offset : slot.relative_offset + slot.declared_size]
    record_id = read_u64(record_blob, 8)
    if slot.state not in {EVTX_RECORD_STATE_LIVE, EVTX_RECORD_STATE_UNKNOWN}:
        if record_id in context.live_ids or record_id in context.recovered_ids:
            context.bump("slack_duplicate_count")
            if not context.structure_rows:
                return None
            return native_evtx_slack_duplicate_record(
                context,
                source_index=source_index,
                offset=absolute,
                record_blob=record_blob,
                record_state=slot.state,
                duplicate_of_live=record_id in context.live_ids,
            )
        context.recovered_ids.add(record_id)
    decode_error = ""
    try:
        decoded: dict[str, object] | None = decoder.decode_record(slot.relative_offset, slot.declared_size)
    except (EvtxDecodeError, IndexError, struct.error, ValueError, RecursionError, UnicodeError) as exc:
        decoded = None
        decode_error = f"{type(exc).__name__}: {exc}"[:200]
    record = build_native_evtx_event_record(
        context,
        source_index=source_index,
        candidate=NativeEvtxRecordCandidate(
            absolute, slot.declared_size, record_blob, True, slot.reason, available_size
        ),
        record_state=slot.state,
        decoded=decoded,
        decode_error=decode_error,
        chunk_header=chunk_header,
        chunk_active=chunk_active,
        chunk=chunk,
    )
    if slot.state not in {EVTX_RECORD_STATE_LIVE, EVTX_RECORD_STATE_UNKNOWN}:
        position = evtx_record_id_position(record_id, context.first_live_id, context.last_live_id)
        record.details["evtx_record_id_position"] = position
        if position == EVTX_RECORD_ID_STALE_BELOW_FIRST:
            context.bump("stale_below_first_record_count")
    return record


EVTX_RECORD_ID_STALE_BELOW_FIRST = "stale-below-first"
EVTX_RECORD_ID_WITHIN_LIVE = "within-live-range"
EVTX_RECORD_ID_ABOVE_LAST = "above-last-live"


def evtx_record_id_position(record_id: int, first_live_id: int, last_live_id: int) -> str:
    """Where a recovered (slack/inactive) record id sits relative to the live record id range.

    ``stale-below-first``: older than the oldest live record (ring-buffer residue already
    overwritten in the live log), distinguishable from in-range deleted/slack copies.
    """
    if not first_live_id:
        return "no-live-records"
    if not record_id:
        return "unknown"
    if record_id < first_live_id:
        return EVTX_RECORD_ID_STALE_BELOW_FIRST
    if record_id > last_live_id:
        return EVTX_RECORD_ID_ABOVE_LAST
    return EVTX_RECORD_ID_WITHIN_LIVE


@dataclasses.dataclass
class NativeEvtxFileContext:
    path: Path
    blob: bytes | mmap.mmap
    source_hashes: Mapping[str, str]
    file_header: Mapping[str, object]
    message_catalog: Mapping[str, Mapping[str, Mapping[str, object]]] | None
    full_detail: bool
    structure_rows: bool
    filetime_upper_bound: int
    declared_chunks: int
    live_ids: set[int]
    first_live_id: int
    last_live_id: int
    counters: dict[str, int]
    recovered_ids: set[int] = dataclasses.field(default_factory=set)
    source_index: int = 0
    previous_record_id: int | None = None
    legacy_chunk_offset: int = -1
    legacy_chunk_data: bytes = b""
    legacy_template_cache: dict = dataclasses.field(default_factory=dict)

    def bump(self, key: str, amount: int = 1) -> None:
        self.counters[key] = self.counters.get(key, 0) + amount

    def next_source_index(self) -> int:
        index = self.source_index
        self.source_index += 1
        return index


def native_evtx_slack_duplicate_record(
    context: NativeEvtxFileContext,
    *,
    source_index: int,
    offset: int,
    record_blob: bytes,
    record_state: str,
    duplicate_of_live: bool,
) -> ArtifactRecord:
    record_id = read_u64(record_blob, 8)
    filetime = read_u64(record_blob, 16)
    timestamp_status = evtx_filetime_status(filetime, context.filetime_upper_bound)
    details = {
        "parser": "windows-eventlog-evtx-native-candidate",
        "parser_version": PARSER_VERSION,
        "coverage_status": "slack-duplicate-of-live-record" if duplicate_of_live else "slack-duplicate-of-recovered-record",
        "reportability": "inventory-only",
        "evidence_strength": "evtx-slack-copy",
        "source_path": resolved_path_text(context.path),
        "source_format": "evtx",
        "source_index": source_index,
        "record_id": str(record_id or ""),
        "timestamp": "",
        "timestamp_filetime": filetime,
        "timestamp_100ns": filetime_to_iso_100ns(filetime),
        "timestamp_status": timestamp_status,
        "evtx_record_offset": offset,
        "evtx_record_size": len(record_blob),
        "evtx_record_sha256": hashlib.sha256(record_blob).hexdigest(),
        "evtx_record_state": record_state,
        "evtx_recovery_status": "slack-duplicate-of-live-record" if duplicate_of_live else "slack-duplicate-of-recovered-record",
        "evtx_allocation_status": "slack-or-deleted-candidate" if record_state == EVTX_RECORD_STATE_SLACK else "inactive-chunk",
        "duplicate_of_live_record": duplicate_of_live,
        "validation_required": True,
        "note_ko": "같은 레코드 ID의 정상(live) 레코드가 있어 이벤트로 세지 않은 슬랙 사본입니다.",
    }
    return event_record(context.path, "eventlog-record-candidate", details)


_EVENT_DATA_KEY_BAD_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\ufffd\uffff]")


def valid_event_data_key(name: str) -> bool:
    """EventData ``Name`` attribute check: provider names may hold spaces/punctuation
    ("Error Code", "CurrentTime(UTC)"), but never control/replacement characters or
    binary-length garbage decoded from slack."""
    return bool(name) and len(name) <= 128 and name.isprintable() and not _EVENT_DATA_KEY_BAD_CHARS_RE.search(name)


_EMPTY_NAME_DUPLICATE_RE = re.compile(r"^_\d+$")


def sanitize_event_data_keys(event_data: Mapping[str, object]) -> tuple[dict[str, object], list[str], dict[str, str]]:
    """Map invalid EventData key names to ``data_N`` (N = field position).

    Invalid: control/replacement characters, empty, over-long, or a
    de-duplicated empty name (``_2``). Such records come from templates whose
    name offsets do not resolve to NameString headers (e.g. recycled-chunk
    templates of Microsoft-Windows-Servicing event 2 in Setup.evtx); the row
    is labelled ``event_data_key_status: template-undecoded``.

    Returns ``(fields, invalid_keys, renamed)``: ``invalid_keys`` lists the ``data_N`` names that
    replaced invalid keys (``key_invalid``), ``renamed`` maps original -> replacement.
    """
    fields: dict[str, object] = {}
    invalid: list[str] = []
    renamed: dict[str, str] = {}
    for position, (key, value) in enumerate(event_data.items()):
        name = str(key)
        # ``_2``/``_3`` are de-duplicated empty names (``_evtx_unique_key``).
        if not valid_event_data_key(name) or _EMPTY_NAME_DUPLICATE_RE.match(name):
            replacement = f"data_{position}"
            while replacement in event_data or replacement in fields:
                replacement += "_"
            renamed[name] = replacement
            invalid.append(replacement)
            name = replacement
        fields[name] = value
    return fields, invalid, renamed


def native_evtx_decoded_parts(decoded: Mapping[str, object], *, render_xml: bool = True) -> dict[str, object]:
    """Legacy-compatible ``binxml`` / promoted-field blocks from a decoded record."""
    system_fields = dict(decoded.get("system_fields") or {})
    event_data, invalid_keys, renamed = sanitize_event_data_keys(dict(decoded.get("event_data") or {}))
    sequence = [
        {**item, "name": renamed.get(str(item.get("name") or ""), str(item.get("name") or ""))}
        if isinstance(item, Mapping)
        else item
        for item in list(decoded.get("event_data_sequence") or [])
    ]
    source = str(decoded.get("event_data_source") or "")
    value_fields: list[dict[str, object]] = []
    for key, value in system_fields.items():
        value_fields.append(
            {
                "element": key,
                "element_path": f"Event/System/{key}",
                "text": value,
                "confidence": "binxml-template-substitution",
            }
        )
    for item in sequence:
        if item.get("omitted"):
            continue
        value_fields.append(
            {
                "element": str(item.get("name") or ""),
                "element_path": str(item.get("path") or ""),
                "text": str(item.get("value") or ""),
                "value_type": str(item.get("value_type") or ""),
                "confidence": "binxml-template-substitution",
            }
        )
    values_by_name: dict[str, list[str]] = {}
    for item in sequence:
        if item.get("omitted"):
            continue
        values_by_name.setdefault(str(item.get("name") or ""), []).append(str(item.get("value") or ""))
    user_data_fields = {f"UserData.{key}": value for key, value in event_data.items()} if source == "UserData" else {}
    root = decoded.get("root")
    if render_xml and isinstance(root, EvtxElement):
        rendered = render_evtx_element_xml(root)
    elif render_xml and "rendered_xml" in decoded:
        # Native decoder: the same render_evtx_element_xml text, built in Rust.
        rendered = str(decoded["rendered_xml"])
    else:
        # Triage rows drop the XML preview; a compact Name=Value preview is enough.
        rendered = "; ".join(f"{key}={value}" for key, value in event_data.items() if value)[:2000]
    template_ids = [f"chunk-template@0x{int(item):x}" for item in decoded.get("template_offsets") or []]
    substitution_count = int(decoded.get("substitution_count") or 0)
    binxml = {
        "status": EVTX_DECODED_BINXML_STATUS,
        "decoder_version": EVTX_NATIVE_DECODER_VERSION,
        "version": {},
        "token_counts": [],
        "elements": [],
        "value_fields": value_fields[:200],
        "value_field_map": {str(item["element_path"]): [str(item["text"])] for item in value_fields if item.get("text")},
        "decoded_value_type_counts": counter_items(Counter(str(item.get("value_type") or "unknown") for item in sequence)),
        "template_values": [],
        "template_ids": template_ids,
        "template_value_count": substitution_count,
        "template_substitution_count": substitution_count,
        "rendered_preview": rendered,
        "token_count": 0,
        "unsupported_token_count": 0,
        "warnings": [],
    }
    flat_fields: dict[str, str] = {}
    for key, value in system_fields.items():
        flat_fields.setdefault(key, value)
    for key, value in event_data.items():
        flat_fields.setdefault(key, value)
    promoted = {
        "system_fields": system_fields,
        "event_data_fields": event_data,
        "event_data_invalid_keys": invalid_keys,
        "event_data_sequence": sequence[:200],
        "event_data_values_by_name": values_by_name,
        "user_data_fields": user_data_fields,
        "flat_fields": flat_fields,
    }
    return {"binxml": binxml, "promoted": promoted, "rendered": rendered, "event_data_source": source}


def build_native_evtx_event_record(
    context: NativeEvtxFileContext,
    *,
    source_index: int,
    candidate: NativeEvtxRecordCandidate,
    record_state: str,
    decoded: Mapping[str, object] | None,
    decode_error: str,
    chunk_header: Mapping[str, object] | None,
    chunk_active: bool | None,
    chunk: bytes | None = None,
) -> ArtifactRecord:
    path = context.path
    offset = candidate.offset
    record_blob = candidate.record_blob
    record_id = read_u64(record_blob, 8)
    header_filetime = read_u64(record_blob, 16)
    if decoded is not None:
        context.bump("decoded_record_count")
        fields = _decoded_record_fields(context, decoded, header_filetime)
    else:
        context.bump("fallback_record_count")
        if decode_error:
            context.bump("decode_error_count")
        fields = _token_scan_record_fields(context, candidate, chunk)
    binxml = fields.binxml
    binxml_status = str(binxml.get("status") or NATIVE_EVTX_BINXML_STATUS)
    system_fields = fields.promoted["system_fields"]
    native_indicators = fields.native_indicators
    if chunk_header is not None:
        chunk_context = native_evtx_chunk_context_from_header(chunk_header, offset, len(record_blob))
    else:
        chunk_context = native_evtx_chunk_context(context.blob, offset, len(record_blob))
    grammar_profile = (
        native_evtx_binxml_grammar_coverage_profile(binxml, fields.system_decode)
        if context.full_detail or decoded is None
        else {"profile_version": NATIVE_EVTX_GRAMMAR_PROFILE_VERSION, "status": "decoded-grammar-not-profiled-in-triage"}
    )
    integrity = native_evtx_record_integrity(record_blob, offset)
    recovery_context = native_evtx_recovery_context(candidate, integrity, chunk_context, binxml_status)
    if record_state == EVTX_RECORD_STATE_UNKNOWN:
        recovery_context["allocation_status"] = EVTX_RECORD_STATE_UNKNOWN
        recovery_context["validation_required"] = True
        recovery_context["caution_labels"].append("invalid-file-signature")
    if record_state == EVTX_RECORD_STATE_INACTIVE and recovery_context["status"] == "recoverable-record":
        recovery_context["status"] = "slack-or-deleted-record-candidate"
        recovery_context["validation_required"] = True
        recovery_context["caution_labels"].extend(["inactive-chunk-record", "do-not-report-without-validation"])
    recovery_evidence = native_evtx_recovery_evidence(candidate, integrity, chunk_context, recovery_context, binxml_status)
    timestamp_status = evtx_filetime_status(fields.created_filetime, context.filetime_upper_bound)
    sequence = _next_record_sequence(context, record_id, record_state)
    if timestamp_status != "ok":
        context.bump("timestamp_out_of_range_count")
    validation_required = native_evtx_validation_required(binxml_status, recovery_context)
    validation_reasons = native_evtx_validation_reasons(binxml_status, recovery_context)
    if timestamp_status != "ok":
        validation_required = True
        validation_reasons = [*validation_reasons, f"timestamp-{timestamp_status}"]
    # WHY: Display, precision, ordering, and validation must share one timestamp source.
    # Legacy text tokens in binxml_system_fields remain separate evidence.
    timestamp_iso = filetime_to_iso(fields.created_filetime)
    event_created_at = timestamp_iso if timestamp_status == "ok" else ""
    data = _native_row_data(
        fields,
        offset=offset,
        record_state=record_state,
        is_decoded=decoded is not None,
        decode_error=decode_error,
        binxml_status=binxml_status,
        recovery_context=recovery_context,
    )
    details = normalize_event_details(
        parser=EVTX_NATIVE_PARSER,
        source_format="evtx",
        source_path=path,
        source_index=source_index,
        source_hashes=context.source_hashes,
        provider_name=str(native_indicators.get("provider_name") or ""),
        provider_guid=str(system_fields.get("ProviderGuid") or ""),
        event_id=str(system_fields.get("EventID") or ""),
        record_id=str(system_fields.get("EventRecordID") or record_id or ""),
        channel=str(native_indicators.get("channel") or ""),
        level=str(system_fields.get("Level") or ""),
        computer=str(native_indicators.get("computer") or ""),
        event_created_at=event_created_at,
        data=data,
        event_data=fields.promoted["event_data_fields"],
        raw_preview=fields.raw_preview,
        user_sid=str(system_fields.get("UserID") or ""),
        process_id=str(system_fields.get("ProcessID") or ""),
        thread_id=str(system_fields.get("ThreadID") or ""),
        task=str(system_fields.get("Task") or ""),
        opcode=str(system_fields.get("Opcode") or ""),
        keywords=str(system_fields.get("Keywords") or ""),
        message_catalog=context.message_catalog,
    )
    for key, value in data.items():
        details.setdefault(key, value)
    details.update(
        {
            "event_id_qualifiers": str(system_fields.get("EventIDQualifiers") or ""),
            "provider_guid": str(system_fields.get("ProviderGuid") or ""),
            "event_version": str(system_fields.get("Version") or ""),
            "timestamp_filetime": fields.created_filetime,
            "timestamp_100ns": filetime_to_iso_100ns(fields.created_filetime),
            "timestamp_utc_ticks": fields.created_filetime,
            "timestamp_utc_basis": "filetime",
            "timestamp_status": timestamp_status,
            "timestamp_source": fields.timestamp_source,
            "record_header_filetime": header_filetime,
            "evtx_chunk_active": chunk_active,
            "evtx_validation_required": validation_required,
            "evtx_validation_reasons": validation_reasons,
            "evtx_validation_guidance": (
                "Use an EVTX-capable parser export such as EvtxECmd, Hayabusa, Chainsaw, or "
                "Velociraptor when report-grade Event/System/EventData field fidelity is required."
            ),
            "evtx_validation_checks": native_evtx_validation_checks(integrity, chunk_context, recovery_context, binxml),
            "evtx_validation_matrix": native_evtx_validation_matrix(integrity, chunk_context, recovery_context, binxml),
            "evtx_binxml_grammar_coverage_profile": grammar_profile,
            "evtx_binxml_grammar_coverage_profile_hash": stable_json_sha256_lossy(grammar_profile),
            "evtx_system_decode": {key: value for key, value in fields.system_decode.items() if key != "value_fields"},
            "evtx_file_header": dict(context.file_header),
            "evtx_chunk_context": chunk_context,
            "evtx_record_size": len(record_blob),
            "evtx_record_sha256": hashlib.sha256(record_blob).hexdigest(),
            "evtx_record_integrity": integrity,
            "evtx_recovery_context": recovery_context,
            "evtx_recovery_evidence": recovery_evidence,
            "evtx_recovery_validation_profile": native_evtx_recovery_validation_profile(recovery_context, recovery_evidence),
            "evtx_native_capabilities": NATIVE_EVTX_CAPABILITIES,
            "evtx_record_sequence": sequence,
            "validation_required": validation_required,
            "caution_labels": list(recovery_context["caution_labels"]) if validation_required else [],
            "extracted_strings": fields.searchable_strings[:MAX_NATIVE_EVTX_STRINGS],
            "extracted_string_count": len(fields.searchable_strings),
            "native_indicators": native_indicators,
            "parameter_candidates": native_evtx_parameter_candidates(native_indicators, binxml) if decoded is None else [],
        }
    )
    if decoded is None and event_created_at and system_fields.get("TimeCreated"):
        legacy_timestamp = normalize_timestamp(system_fields["TimeCreated"])
        if legacy_timestamp != details["timestamp"]:
            details["evtx_legacy_display_timestamp"] = legacy_timestamp
    if timestamp_status != "ok":
        details["timestamp_raw_iso"] = timestamp_iso
        details["caution_labels"] = [*details["caution_labels"], f"timestamp-{timestamp_status}"]
    lone_surrogates = int(decoded.get("lone_surrogate_references") or 0) if decoded is not None else 0
    if lone_surrogates:
        details["evtx_lone_surrogate_references"] = lone_surrogates
        details["caution_labels"] = [*details["caution_labels"], LONE_SURROGATE_CAUTION_LABEL]
    details["parser_confidence"] = native_evtx_confidence(details)
    details["evtx_report_grade_assessment"] = native_evtx_report_grade_assessment(details)
    context.bump("event_count")
    if context.full_detail:
        _add_full_detail_blocks(details)
    details["commercial_grade_ready"] = details["evtx_report_grade_assessment"]["report_grade_ready"]
    details["commercial_grade_blockers"] = list(details["evtx_report_grade_assessment"]["blockers"])
    return event_record(path, "eventlog-event", details)


class _NativeRecordFields(NamedTuple):
    """What a decoder read from one record, in the shape both decoders share."""

    binxml: Mapping[str, object]
    promoted: Mapping[str, object]
    system_decode: Mapping[str, object]
    searchable_strings: list[str]
    native_indicators: dict[str, object]
    raw_preview: str
    created_filetime: int
    timestamp_source: str
    event_data_source: str


def _decoded_record_fields(
    context: NativeEvtxFileContext, decoded: Mapping[str, object], header_filetime: int
) -> _NativeRecordFields:
    parts = native_evtx_decoded_parts(decoded, render_xml=context.full_detail)
    promoted = parts["promoted"]
    system_fields = promoted["system_fields"]
    event_data = promoted["event_data_fields"]
    searchable_strings = unique_texts([*system_fields.values(), *event_data.values()])
    created_filetime = mapping_field(decoded, "system_raw").get("TimeCreated")
    timestamp_source = "System/TimeCreated"
    if not isinstance(created_filetime, int) or isinstance(created_filetime, bool):
        created_filetime = header_filetime
        timestamp_source = "record-header"
    return _NativeRecordFields(
        binxml=parts["binxml"],
        promoted=promoted,
        system_decode={
            "profile_version": "evtx-system-decode-v2",
            "status": "decoded" if system_fields else "decoded-without-system-fields",
            "system_fields": system_fields,
            "event_data_fields": event_data,
            "substitution_count": int(decoded.get("substitution_count") or 0),
            "warnings": [],
        },
        searchable_strings=searchable_strings,
        native_indicators={
            "provider_name": str(system_fields.get("ProviderName") or ""),
            "channel": str(system_fields.get("Channel") or "") or channel_hint_from_path(context.path),
            "channel_hint_source": "binxml-system" if system_fields.get("Channel") else "filename",
            "computer": str(system_fields.get("Computer") or ""),
            "command_line": first_promoted_value(event_data, "CommandLine", "ProcessCommandLine", "ScriptBlockText"),
            "process_name": first_promoted_value(event_data, "NewProcessName", "ProcessName", "Image"),
            "source_ip": first_promoted_value(event_data, "IpAddress", "SourceAddress", "SourceIp", "SourceNetworkAddress"),
            "string_count": len(searchable_strings),
            "promoted_system_field_count": len(system_fields),
            "promoted_event_data_field_count": len(event_data),
            "field_source": "decoded-binxml",
        },
        raw_preview=str(parts["rendered"])[:2000],
        created_filetime=created_filetime,
        timestamp_source=timestamp_source,
        event_data_source=str(parts["event_data_source"]),
    )


def _token_scan_record_fields(
    context: NativeEvtxFileContext,
    candidate: NativeEvtxRecordCandidate,
    chunk: bytes | None,
) -> _NativeRecordFields:
    """Fields of a record its chunk decoder could not read: BinXML token scan plus recovered strings."""
    payload = candidate.record_blob[EVTX_RECORD_HEADER_SIZE:]
    binxml = parse_native_evtx_binxml(payload)
    chunk_data, relative = _record_chunk(context, candidate.offset, chunk)
    system_decode = (
        decode_evtx_system_section(chunk_data, relative, template_cache=context.legacy_template_cache)
        if chunk_data and relative >= 0
        else {"profile_version": "evtx-system-decode-v1", "status": "not-attempted", "system_fields": {}, "value_fields": []}
    )
    if system_decode["value_fields"]:
        binxml = {**binxml, "value_fields": [*system_decode["value_fields"], *list_field(binxml, "value_fields")]}
    promoted = native_evtx_promoted_fields(binxml)
    binxml_strings = [str(item.get("text") or "") for item in binxml.get("value_fields", []) if item.get("text")]
    searchable_strings = unique_texts([*binxml_strings, *extract_utf16le_strings(payload)])
    native_indicators = merge_native_evtx_promoted_fields(
        native_evtx_indicators(searchable_strings, context.path),
        promoted,
    )
    native_indicators["field_source"] = "legacy-token-scan"
    return _NativeRecordFields(
        binxml=binxml,
        promoted=promoted,
        system_decode=system_decode,
        searchable_strings=searchable_strings,
        native_indicators=native_indicators,
        raw_preview=str(binxml.get("rendered_preview") or "")
        or native_evtx_message_preview(native_indicators, searchable_strings),
        created_filetime=read_u64(candidate.record_blob, 16),
        timestamp_source="record-header",
        event_data_source="",
    )


def _record_chunk(context: NativeEvtxFileContext, offset: int, chunk: bytes | None) -> tuple[bytes, int]:
    """``(chunk bytes, record offset in the chunk)``; a record outside any chunk gets its 64 KiB slot.

    Template offsets are chunk-relative, so moving to another chunk empties the template cache."""
    if offset < EVTX_FILE_HEADER_SIZE:
        return b"", -1
    chunk_offset = EVTX_FILE_HEADER_SIZE + ((offset - EVTX_FILE_HEADER_SIZE) // EVTX_CHUNK_SIZE) * EVTX_CHUNK_SIZE
    if chunk_offset != context.legacy_chunk_offset:
        context.legacy_chunk_data = (
            chunk if chunk is not None else bytes(context.blob[chunk_offset : chunk_offset + EVTX_CHUNK_SIZE])
        )
        context.legacy_chunk_offset = chunk_offset
        context.legacy_template_cache = {}
    return context.legacy_chunk_data, offset - chunk_offset


def _next_record_sequence(context: NativeEvtxFileContext, record_id: int, record_state: str) -> dict[str, object]:
    """Count the record under its state and place it in the live record id sequence."""
    context.bump(f"{record_state}_record_count")
    if record_state not in EVTX_SEQUENCED_RECORD_STATES:
        return {"status": f"not-sequenced-{record_state}", "previous_record_id": "", "gap": 0}
    sequence = native_evtx_sequence(record_id, context.previous_record_id)
    context.previous_record_id = record_id or context.previous_record_id
    return sequence


# WHY: Optional EVTX metadata can be absent. Preserve EventData even when a projection uses the same name.
_RESERVED_ROW_KEYS = frozenset(EVENTLOG_TRIAGE_IDENTITY_KEYS + EVENTLOG_TRIAGE_PIVOT_KEYS)


def _native_row_data(
    fields: _NativeRecordFields,
    *,
    offset: int,
    record_state: str,
    is_decoded: bool,
    decode_error: str,
    binxml_status: str,
    recovery_context: Mapping[str, object],
) -> dict[str, object]:
    """Decoder bookkeeping and decoded fields: the ``data`` of the row, repeated at its top level."""
    native_indicators = fields.native_indicators
    data = {
        "evtx_parse_status": "native-binary-decoded" if is_decoded else "native-binary-partial",
        "evtx_reader_strategy": NATIVE_EVTX_READER_STRATEGY,
        "evtx_native_parse_scope": NATIVE_EVTX_PARSE_SCOPE,
        "evtx_decoder_version": EVTX_NATIVE_DECODER_VERSION if is_decoded else "legacy-token-scan",
        "evtx_decode_error": decode_error,
        "evtx_record_state": record_state,
        "evtx_binxml_status": binxml_status,
        "evtx_field_fidelity": (
            EVTX_DECODED_FIELD_FIDELITY if is_decoded else native_evtx_field_fidelity(binxml_status)
        ),
        "evtx_binxml": fields.binxml,
        **_promoted_field_blocks(fields.promoted),
        "event_data_source": fields.event_data_source,
        "evtx_record_offset": offset,
        "evtx_recovery_status": recovery_context["status"],
        "evtx_allocation_status": recovery_context["allocation_status"],
        "native_message_preview": fields.raw_preview,
        "ProviderName": native_indicators.get("provider_name", ""),
        "Channel": native_indicators.get("channel", ""),
        "Computer": native_indicators.get("computer", ""),
    }
    for key, value in fields.promoted["flat_fields"].items():
        if key not in _RESERVED_ROW_KEYS and not key.startswith(("evtx_", "binxml_")):
            data.setdefault(key, value)
    return data


def _promoted_field_blocks(promoted: Mapping[str, object]) -> dict[str, object]:
    invalid_keys = list(promoted.get("event_data_invalid_keys") or [])
    return {
        "binxml_system_fields": dict(promoted["system_fields"]),
        "binxml_event_data_fields": dict(promoted["event_data_fields"]),
        "event_data_invalid_keys": invalid_keys,
        "event_data_key_invalid": bool(invalid_keys),
        **({"event_data_key_status": "template-undecoded"} if invalid_keys else {}),
        "binxml_event_data_sequence": list(promoted["event_data_sequence"]),
        "binxml_event_data_values_by_name": dict(promoted["event_data_values_by_name"]),
        "binxml_user_data_fields": dict(promoted["user_data_fields"]),
    }


def _add_full_detail_blocks(details: dict[str, object]) -> None:
    """Report, citation and readiness blocks; each reads the blocks added before it."""
    details["evtx_record_provenance"] = native_evtx_record_provenance(details)
    details["evtx_native_parse_profile"] = native_evtx_native_parse_profile(details)
    details["evtx_message_rendering_profile"] = native_evtx_message_rendering_profile(details)
    if native_evtx_should_emit_recovery_manifest(details):
        details["evtx_recovery_report_citation_manifest"] = native_evtx_recovery_report_citation_manifest(details)
        details["evtx_recovery_report_citation_manifest_hash"] = details["evtx_recovery_report_citation_manifest"][
            "manifest_sha256"
        ]
    details["evtx_commercial_readiness_profile"] = native_evtx_commercial_readiness_profile(details)
    details["core_accuracy_gates"] = native_evtx_core_accuracy_gates(details)
    details["commercial_uplift_evidence"] = native_evtx_commercial_uplift_evidence(details)
    details["evtx_report_citation_manifest"] = native_evtx_report_citation_manifest(details)
    details["evtx_report_citation_manifest_hash"] = details["evtx_report_citation_manifest"]["manifest_sha256"]

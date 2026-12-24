from __future__ import annotations

import contextlib
import datetime as dt
import errno
import json
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import IO, Any

from ..artifacts import (
    PARTIAL_ROWS_ATTR,
    artifact_collectors,
    collect_cached,
    get_artifact_collector,
)
from . import collection_index
from .artifact_profiles import (
    PROFILES_PAYLOAD_KEY,
    StreamingProfileBuilder,
    hoist_constant_blocks,
    iter_payload_records,
)
from .artifact_store import (
    ArtifactIdAllocator,
    adapt_artifact_row,
    artifact_record_contract_summary,
    attach_artifact_record_contracts,
)
from .atomic_files import atomic_output, atomic_write
from .collection_scope import (
    CollectionScope,
    current_scope,
    provider_decoders,
    record_decoder_execution,
)
from .collection_scope import scopes as collection_scopes
from .collector_errors import (
    NEXT_ACTIONS_KO,
    classify_row_parser_error,
    collector_error_entry,
    parser_error_reason_summary,
)
from .eventlog_channels import EVENTLOG_KIND, ChannelCounter
from .input_root import InputRoot, resolve_input_root
from .json_safe import escape_lone_surrogates, json_default
from .mediascan_engine import ScannedImageRecord, image_row_id, register_build
from .models import ArtifactRecord
from .provider_progress import ProviderMessageSink, provider_progress_sink
from .rules import RuleSet, StreamingArtifactAnnotator, annotate_artifacts_payload

SUPPORTED_ARTIFACT_KINDS = tuple(sorted(artifact_collectors()))

# Rows kept inline in a JSONL-backed per-kind payload (``artifacts``); the
# full row stream lives in ``records_path`` (run-pipeline-mitigations I13).
ARTIFACT_PREVIEW_LIMIT = 200

# Collector options applied by the artifacts pipeline unless the caller
# overrides them. EVTX chunk/record-candidate structure rows are opt-in
# (``--eventlog-structure-rows``) and decoded events use the compact triage
# projection; ``record_detail="full"`` restores every per-event block.
DEFAULT_COLLECTOR_OPTIONS: dict[str, dict[str, object]] = {
    "eventlog": {"structure_rows": False, "record_detail": "triage"},
    # herdr pane scrollback (``session-history.json``) is exported as metadata and a hash unless the examiner
    # opts in; the payload's ``collector_options`` records the choice.
    "herdr-sessions": {"pane_history_text": False},
    # Orca bot memory (``SOUL.md``, ``MEMORY.md``, ``memory/*.md`` and memory change lines) is exported as counts
    # and a hash unless the examiner opts in; the payload's ``collector_options`` records the choice.
    "orca-bots": {"bot_memory_text": False},
}


class ArtifactCollectionError(ValueError):
    """Raised when the requested artifact collector is invalid."""


def media_hash_audit_files(
    payload: Mapping[str, object], *, payload_path: Path | None = None, reused: bool = False,
) -> list[dict[str, object]]:
    """Account for the digests in every emitted media row, including resumed collections."""
    files = []
    for row in iter_payload_records(payload, payload_path=payload_path, expand=True):
        details = row.get("details") or {}
        hashes = details.get("hashes") or {}
        if not hashes:
            continue
        algorithms = sorted(hashes)
        if details.get("perceptual_hash"):
            algorithms.append("average-hash")
            perceptual = "computed"
        elif row.get("artifact_type") in ("media-video", "media-audio"):
            perceptual = "not-applicable"
        else:
            perceptual = details.get("perceptual_hash_status") or details.get("decode_status", "unavailable")
        decision = (row.get("incremental_reuse") or {}).get("decision", "collected")
        files.append({
            "path": row["path"],
            "algorithms": algorithms,
            "perceptual_hash_status": perceptual,
            "collection": "reused-checkpoint" if reused else decision,
        })
    return files


def resolve_collector_options(kind: str, collector_options: Mapping[str, object] | None) -> dict[str, object]:
    """Pipeline defaults for ``kind`` overlaid with caller-supplied options."""
    options = dict(DEFAULT_COLLECTOR_OPTIONS.get(kind.strip().lower(), {}))
    options.update({key: value for key, value in (collector_options or {}).items() if value is not None})
    return options


@contextlib.contextmanager
def _standalone_scope(evidence_root: Path, records_path: Path | None) -> Iterator[None]:
    """Name the evidence root of a collection no run declared one for."""
    # WHY: working copies of evidence databases go to TEMP; live triage of C:\Users finds TEMP inside the evidence root,
    # and without a named root the copy was written into the evidence.
    scope = CollectionScope(None, legacy=True)
    scope.build_options = {
        "scratch_root": evidence_root, "scratch_parent": records_path.expanduser().parent if records_path is not None else None,
    }
    token = collection_scopes.set((*collection_scopes.get(), scope))
    try:
        yield
    finally:
        collection_scopes.reset(token)
        scope.active = False


def run_artifact_collection(
    root: InputRoot | Path,
    *,
    kind: str,
    input_kind: str | None = None,
    rule_set: RuleSet | None = None,
    collector_options: dict[str, object] | None = None,
    records_path: Path | None = None,
    preview_limit: int = ARTIFACT_PREVIEW_LIMIT,
    use_cache: bool = True,
    check_cancel: Callable[[], bool] | None = None,
    on_rows: Callable[[int], None] | None = None,
    on_message: ProviderMessageSink | None = None,
) -> dict[str, object]:
    """Collect one artifact kind into a per-kind payload.

    ``check_cancel``/``on_rows``/``on_message`` (streaming collections only;
    default ``None`` keeps the CLI ``artifacts`` behaviour) are the run plan's
    cooperative cancel check, row counter and provider phase messages, see
    :func:`stream_artifact_collection`.

    Rows carry an ArtifactRecordV1 *envelope* (``fields`` rebuilt from
    ``details`` on demand). With ``records_path`` the provider is consumed
    as a generator and streamed to that JSONL file with per-type constant
    blocks hoisted into ``artifact_type_profiles`` (``profile_ref``); no
    per-provider row list is held (``stream_artifact_collection``), and the
    payload keeps only the first ``preview_limit`` rows plus
    ``records_path``/``record_count``. Otherwise complete rows stay inline
    (``use_cache`` then shares the per-process collect memo).
    """
    input_root = resolve_input_root(root, kind=input_kind)
    if current_scope() is None:
        with _standalone_scope(input_root.root_path, records_path):
            payload = run_artifact_collection(
                input_root, kind=kind, rule_set=rule_set, collector_options=collector_options, records_path=records_path,
                preview_limit=preview_limit, use_cache=use_cache, check_cancel=check_cancel, on_rows=on_rows, on_message=on_message,
            )
        # WHY: these are references into a run's audit receipt; a standalone collection writes none.
        payload.pop("media_scan_builds", None)
        return payload
    try:
        collector = get_artifact_collector(kind)
    except KeyError as exc:
        raise ArtifactCollectionError(str(exc)) from exc
    options = resolve_collector_options(str(getattr(collector, "collector_kind", kind)), collector_options)
    if options and hasattr(collector, "with_options"):
        collector = collector.with_options(**options)
    if kind == "media-image" and options == {"media_hash_profile": "full"}:
        # WHY: Preserve the legacy artifact output schema; the audit and run reuse
        # binding record the selected digest profile separately.
        options = {}
    if records_path is not None:
        return stream_artifact_collection(
            collector,
            input_root,
            kind=kind,
            options=options,
            rule_set=rule_set,
            records_path=records_path,
            preview_limit=preview_limit,
            check_cancel=check_cancel,
            on_rows=on_rows,
            on_message=on_message,
        )

    parser_errors: list[dict[str, str]] = []
    collection_status = "completed"
    artifacts = []
    media_refs: dict[int, str] = {}

    def append_item(item):
        artifacts.append(item.to_dict())
        if isinstance(item, ScannedImageRecord) and (reference := register_build(item)):
            media_refs[len(artifacts) - 1] = reference

    try:
        items = collect_cached(collector, input_root.root_path) if use_cache else collector.collect(input_root.root_path)
        for item in items:
            append_item(item)
        del items
    except Exception as exc:
        if not artifacts:
            kept = getattr(exc, PARTIAL_ROWS_ATTR, None)
            for item in kept or ():
                append_item(item)
        collection_status = UNREADABLE_PARTIAL_STATUS if isinstance(exc, OSError) and artifacts else "failed-isolated"
        if collection_status == "failed-isolated":
            artifacts = []
            media_refs.clear()
        parser_errors.append(
            collector_error_entry(exc, kind=kind, collector_name=str(getattr(collector, "name", kind)))
        )
    if collection_index.index_for(input_root.root_path) is not None:
        artifacts = [checked_artifact_row(row, indexed=True) for row in artifacts]
    artifact_type_counts = Counter()
    skip_reasons: Counter[str] = Counter()
    collector_kind = str(getattr(collector, "collector_kind", kind))
    channels = ChannelCounter() if collector_kind == EVENTLOG_KIND else None
    for artifact in artifacts:
        artifact_type = artifact.get("artifact_type")
        if artifact_type:
            artifact_type_counts[str(artifact_type)] += 1
        if channels is not None:
            channels.observe(artifact if isinstance(artifact, dict) else {})
        observe_skipped_row(artifact, skip_reasons)
        if observe_parser_error_row(artifact, parser_errors, kind=kind) and collection_status == "completed":
            collection_status = UNREADABLE_PARTIAL_STATUS
    if collection_status == "completed" and artifacts and sum(skip_reasons.values()) == len(artifacts):
        collection_status = "skipped"

    payload = {
        "command": "artifacts",
        "kind": collector_kind,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "root": str(input_root.root_path),
        "provider": {
            "name": str(collector.name),
            "description": str(collector.description),
            "target_platform": str(collector.target_platform),
            "supported": bool(collector.supported()),
        },
        "summary": {
            "artifact_count": len(artifacts),
            "artifact_type_counts": dict(artifact_type_counts),
            "parser_error_count": count_parser_errors(parser_errors),
            **parser_error_reason_summary(parser_errors),
            "collection_status": collection_status,
            **collector_disclosure(collector),
            **skipped_row_summary(skip_reasons),
            **(channels.summary() if channels is not None else {}),
        },
        "parser_errors": parser_errors,
        "artifacts": artifacts,
    }
    if options:
        payload["collector_options"] = {key: options[key] for key in sorted(options)}
    payload = attach_artifact_record_contracts(
        payload,
        kind=collector_kind,
        root=input_root.root_path,
        include_fields=False,
    )
    if collector_kind == "media-image" and current_scope() is not None:
        payload["media_scan_builds"] = {
            row_id: ref for index, ref in media_refs.items()
            if (row_id := image_row_id(payload["artifacts"][index]))
        }
    if rule_set is not None:
        annotate_artifacts_payload(payload, rule_set)
    return finalize_artifact_payload(payload, records_path=records_path, preview_limit=preview_limit)


def observe_skipped_row(row: object, skip_reasons: Counter[str]) -> None:
    """Count rows a provider marked ``skipped`` (missing dependency etc.)."""
    if not isinstance(row, dict):
        return
    details = row.get("details") if isinstance(row.get("details"), dict) else {}
    status = details.get("collection_status") or details.get("status") or row.get("collection_status")
    if status == "skipped":
        skip_reasons[str(details.get("skip_reason") or row.get("skip_reason") or "skipped")] += 1


MAX_ROW_PARSER_ERRORS_LISTED = 200


def observe_parser_error_row(row: object, parser_errors: list[dict[str, object]], *, kind: str) -> bool:
    """Provider rows flagged ``parser_error: true`` (e.g. browser-parse-error)
    count as parser errors. Return whether an unreadable range left the source incomplete."""
    if not isinstance(row, dict):
        return False
    details = row.get("details") if isinstance(row.get("details"), dict) else {}
    if row.get("parser_error") is not True and details.get("parser_error") is not True:
        return False
    reason = classify_row_parser_error(details)
    entry: dict[str, object] = {
        "kind": kind,
        "collector": str(row.get("provider") or kind),
        "error_type": str(details.get("error_type") or row.get("artifact_type") or "parser-error-row"),
        "message": str(details.get("error") or details.get("message") or details.get("reason") or "parser_error row"),
        "path": str(row.get("path") or ""),
        "source": "row",
        "reason": reason,
    }
    if reason in NEXT_ACTIONS_KO:
        entry["next_action"] = NEXT_ACTIONS_KO[reason]
    if len([item for item in parser_errors if item.get("source") == "row"]) < MAX_ROW_PARSER_ERRORS_LISTED:
        parser_errors.append(entry)
    else:
        # Past the listed rows only counts are kept, per reason (the summary and
        # its next actions read them), on the last entry.
        absorbing = parser_errors[-1]
        absorbing["truncated_row_errors"] = int(absorbing.get("truncated_row_errors") or 0) + 1
        by_reason = absorbing.setdefault("truncated_row_error_reasons", {})
        by_reason[reason] = int(by_reason.get(reason) or 0) + 1
    return details.get("collection_status") == UNREADABLE_PARTIAL_STATUS


def count_parser_errors(parser_errors: list[dict[str, object]]) -> int:
    return len(parser_errors) + sum(int(item.get("truncated_row_errors") or 0) for item in parser_errors)


def skipped_row_summary(skip_reasons: Counter[str]) -> dict[str, object]:
    if not skip_reasons:
        return {}
    return {"skipped_row_count": sum(skip_reasons.values()), "skip_reasons": dict(skip_reasons)}


def collector_disclosure(collector: object) -> dict[str, object]:
    """Provider self-disclosure set during ``collect()`` (parser-quality r1).

    ``collection_notes`` (Korean reasons, e.g. why a provider found nothing),
    ``export_roots`` / ``acquisition_roots`` (recognized export signatures)
    and a row-level ``skipped`` status (missing dependency) surface in the
    kind summary so a 0-row provider explains itself.
    """
    disclosure: dict[str, object] = {}
    for key in ("collection_notes", "export_roots", "acquisition_roots"):
        value = getattr(collector, key, None)
        if isinstance(value, (list, tuple)) and value:
            disclosure[key] = [str(item) for item in value]
    return disclosure


def _provider_header(collector: object) -> dict[str, object]:
    return {
        "name": str(collector.name),  # type: ignore[attr-defined]
        "description": str(collector.description),  # type: ignore[attr-defined]
        "target_platform": str(collector.target_platform),  # type: ignore[attr-defined]
        "supported": bool(collector.supported()),  # type: ignore[attr-defined]
    }


_STREAM_BUFFER_BYTES = 1 << 20
# Run plan cooperative cancel cadence (plan P2 §3.3 a).
CANCEL_CHECK_ROWS = 200
CANCEL_CHECK_SECONDS = 1.0
CANCELLED_PARTIAL_STATUS = "cancelled-partial"
#: A path the collector could not read (permission, I/O) ended the collection, but the rows found
#: before it are kept: on a live Windows system another user's profile, ``C:\Windows\Prefetch``
#: and locked hives are routinely unreadable, and dropping the whole collector loses real evidence.
UNREADABLE_PARTIAL_STATUS = "unreadable-partial"
# A cancellable collection runs the provider in its own daemon thread
# ("rapidtriage-provider-<kind>") so a cancel lands even while the provider
# is inside one long call: the writer closes and finishes the JSONL with the
# rows received so far, then waits at most PROVIDER_STOP_GRACE_SECONDS for
# the provider thread. A provider still inside its call after that is
# reported (``provider_stop_timeout``) and left behind; it holds none of the
# run's output files and its later rows are dropped.
PROVIDER_THREAD_PREFIX = "rapidtriage-provider-"
PROVIDER_STOP_GRACE_SECONDS = 3.0
_PUMP_MAX_PENDING = 1024
_PUMP_LOW_WATER = _PUMP_MAX_PENDING // 2
_PUMP_WAIT_SECONDS = 0.25


class _ProviderPump:
    """Run ``collector.collect`` in a daemon thread; hand rows over a bounded deque.

    The consumer (the writer) never blocks on the provider for longer than
    ``_PUMP_WAIT_SECONDS`` without asking ``check_cancel``. The generator is
    advanced and closed only by the provider thread.
    """

    def __init__(
        self, collector: object, root: Path, *, kind: str, on_message: ProviderMessageSink | None = None
    ) -> None:
        self._collector = collector
        self._root = root
        self._on_message = on_message
        self._items: deque[object] = deque()
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._space = threading.Event()
        self._consumer_waiting = False
        self._producer_waiting = False
        self._done = False
        self._error: BaseException | None = None
        self.cancelled = False
        self._collection_scopes = collection_scopes.get()
        self._decoder_counts = provider_decoders.get()
        self.thread = threading.Thread(target=self._produce, name=f"{PROVIDER_THREAD_PREFIX}{kind}", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def _produce(self) -> None:
        collection_scopes.set(self._collection_scopes)
        provider_decoders.set(self._decoder_counts)
        with provider_progress_sink(self._on_message):
            self._produce_rows()

    def _produce_rows(self) -> None:
        generator = None
        try:
            generator = iter(self._collector.collect(self._root))  # type: ignore[attr-defined]
            for item in generator:
                if self._stop.is_set():
                    break  # cancelled while the provider was inside its call: drop the row
                self._items.append(item)
                if self._consumer_waiting:
                    self._ready.set()
                while len(self._items) >= _PUMP_MAX_PENDING and not self._stop.is_set():
                    self._producer_waiting = True
                    self._space.clear()
                    if len(self._items) >= _PUMP_MAX_PENDING and not self._stop.is_set():
                        self._space.wait(_PUMP_WAIT_SECONDS)
                    self._producer_waiting = False
        except BaseException as exc:  # handed to the writer thread (isolated failure)
            self._error = exc
        finally:
            if self._stop.is_set() and generator is not None:
                close = getattr(generator, "close", None)
                # Cleanup errors of a cancelled provider are not parser errors.
                with contextlib.suppress(Exception):
                    if callable(close):
                        close()
            self._done = True
            self._ready.set()

    def iterate(self, check_cancel: Callable[[], bool]) -> Iterator[object]:
        """Provider rows in order; stops early (``cancelled``) when ``check_cancel`` says so."""
        items = self._items
        while True:
            try:
                item = items.popleft()
            except IndexError:
                if self._done:
                    if items:
                        continue
                    if self._error is not None:
                        raise self._error
                    return
                self._consumer_waiting = True
                self._ready.clear()
                if not items and not self._done:
                    self._ready.wait(_PUMP_WAIT_SECONDS)
                self._consumer_waiting = False
                if not items and check_cancel():
                    self.cancelled = True
                    return
                continue
            if self._producer_waiting and len(items) <= _PUMP_LOW_WATER:
                self._space.set()
            yield item

    def request_stop(self) -> None:
        self._stop.set()
        self._space.set()

    def stop(self, grace_seconds: float) -> bool:
        """Ask the provider thread to stop; ``True`` once it has ended within ``grace_seconds``."""
        self.request_stop()
        self.thread.join(max(0.0, grace_seconds))
        return not self.thread.is_alive()


def _remove_temp_files(*paths: Path) -> None:
    for path in paths:
        with contextlib.suppress(OSError):
            path.unlink(missing_ok=True)


def _artifact_source_paths(row: dict, details: Mapping) -> Iterator[object]:
    yield details.get("source_path")
    yield details.get("source_file")
    yield row.get("path")
    if details.get("paired_payload_kind") == "file":
        yield details.get("paired_payload_path")
    for key in ("transcript_sidecars", "preview_sidecars", "codec_metadata_sidecars"):
        sidecars = details.get(key)
        if isinstance(sidecars, (list, tuple)):
            for sidecar in sidecars:
                if isinstance(sidecar, Mapping):
                    yield sidecar.get("path")
    for key in ("ocr_sidecar", "translation_sidecar"):
        sidecar = details.get(key)
        if isinstance(sidecar, Mapping):
            yield sidecar.get("source_path")


def checked_artifact_row(row: object, *, indexed: bool) -> object:
    """Replace derived fields if a provider's source changed before publication."""
    if not indexed or not isinstance(row, dict):
        return row
    details = row.get("details")
    details = details if isinstance(details, Mapping) else {}
    seen: set[str] = set()
    for source in _artifact_source_paths(row, details):
        if not isinstance(source, str) or source in seen or not Path(source).is_absolute():
            continue
        seen.add(source)
        reason = collection_index.collection_error_for(Path(source))
        if reason:
            return {
                "provider": row.get("provider"),
                "artifact_type": "collection-error",
                "path": source,
                "supported": row.get("supported"),
                # ChangedDuringCollectionError carries EIO. Keep that classification
                # when a source change is reported as a row instead of raised.
                "details": {
                    "source_path": source, "parser_error": True, "reason": reason, "errno": errno.EIO,
                    "collection_status": UNREADABLE_PARTIAL_STATUS,
                },
            }
    return row


def _shallow_row(item: object) -> object:
    if isinstance(item, ArtifactRecord):
        return {
            "provider": item.provider,
            "artifact_type": item.artifact_type,
            "path": item.path,
            "supported": item.supported,
            "details": item.details,
        }
    return item.to_dict() if hasattr(item, "to_dict") else item


# WHY: only these collectors have byte-identical JSONL and profiles on both row writers
# (tests/test_artifact_row_kernels.py).
ROW_KERNEL_KINDS = frozenset({"windows-prefetch", "windows-registry", "recent-files", "windows-shellbags"})


def _native_row_kernels(collector: object, collector_kind: str) -> object:
    """Select the row writer independently for the kinds covered by byte-parity tests."""
    if collector_kind in ROW_KERNEL_KINDS:
        from .native_accel import selected_row_kernels

        return selected_row_kernels()
    if collector_kind != EVENTLOG_KIND:
        return None
    from ..artifacts.windows.evtx_engine import native_row_kernels

    return native_row_kernels(getattr(collector, "evtx_engine", None))


class _CollectionRowKernels:
    """Use the reference path for the rest of this collection after a kernel fails."""

    def __init__(self, module: Any) -> None:
        self.module = module
        self.fallback_reason = ""
        self.used_rust = False

    def _call(self, name: str, *args: object) -> Any:
        if self.module is None:
            return None
        try:
            result = getattr(self.module, name)(*args)
        except BaseException as exc:
            # WHY: PyO3 panics bypass Exception yet must not cost artifact rows. Leave
            # process-control exceptions alone.
            if not isinstance(exc, Exception) and type(exc).__name__ != "PanicException":
                raise
            self.fallback_reason = f"{name}: {type(exc).__name__}"
            self.module = None
            return None
        # WHY: None and False are declines, part of the kernel contract: a value outside the exact
        # shapes the kernel reproduces goes to the Python reference, which writes the same bytes.
        if result is not None and result is not False:
            self.used_rust = True
        return result

    def record_execution(self) -> None:
        """Name the writers of this collection's rows in the run audit (``row-pipeline``). Declines
        stay with the selected Rust engine; only a kernel failure hands the rest to Python, with
        its reason (``mixed`` when Rust wrote rows before it)."""
        if self.used_rust or not self.fallback_reason:
            record_decoder_execution("row-pipeline", "rust")
        if self.fallback_reason:
            record_decoder_execution("row-pipeline", "python", self.fallback_reason)

    def dump_json_row(self, row, default):
        return self._call("dump_json_row", row, default)

    def profile_common(self, left, right):
        return self._call("profile_common", left, right)

    def profile_observe_details(self, templates, details, missing):
        if self.module is None:
            return False
        # WHY: Rust replaces/deletes template entries. Keeping the pre-fold state lets the
        # Python retry produce the same profile bytes.
        previous = templates.copy()
        if self._call("profile_observe_details", templates, details, missing):
            return True
        templates.clear()
        templates.update(previous)
        return False

    def profile_strip_level(self, row, level):
        if self.module is None:
            return False
        # WHY: the kernel edits the details mapping in place and replaces the envelope. Keep the
        # details object itself: the context encoder retains a reference, and the retry must
        # write the same row bytes.
        previous = row.copy()
        details = row.get("details")
        previous_details = details.copy() if type(details) is dict else None
        if self._call("profile_strip_level", row, level):
            return True
        if previous_details is not None:
            details.clear()
            details.update(previous_details)
        row.clear()
        row.update(previous)
        return False


def _dump_row(row: object) -> str:
    return json.dumps(row, ensure_ascii=False, separators=(",", ":"), default=json_default)


def _row_dumper(native: object) -> Callable[[object], str]:
    """``_dump_row``; encoded by rapidcore when available, with the same text.

    ``dump_json_row`` returns ``None`` for anything it cannot encode exactly
    (subclasses, non-str keys, lone surrogates, errors); Python encodes those.
    """
    if native is None:
        return _dump_row
    dump_json_row = native.dump_json_row  # type: ignore[attr-defined]

    def dump(row: object) -> str:
        text = dump_json_row(row, json_default)
        return _dump_row(row) if text is None else text

    return dump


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
    removes the ``.raw.tmp`` scratch file and the final temp file instead of
    leaving them behind; ``records_path`` is published through
    :func:`~rapidtriage.core.atomic_files.atomic_output`, so it holds the
    previous rows or the new ones, never a partial file.

    Pass 1 consumes ``collector.collect`` one row at a time, attaches the
    ArtifactRecordV1 envelope (and rule annotations), feeds the per-type
    template trackers, and writes the un-hoisted row to a temporary JSONL.
    Pass 2 strips the type level and builds per-file contexts and code
    tables; pass 3 strips those and writes ``records_path``. Memory holds
    O(templates + preview) rows, never the provider's full row list. A
    provider that raises is isolated exactly like the in-memory path
    (``failed-isolated``, no rows).
    """
    collector_kind = str(getattr(collector, "collector_kind", kind))
    provider = _provider_header(collector)
    records_path = records_path.expanduser()
    records_path.parent.mkdir(parents=True, exist_ok=True)
    # WHY: pass 1 spools un-hoisted rows to this scratch file, read twice and deleted; it is never evidence output.
    raw_path = records_path.with_name(records_path.name + ".raw.tmp")
    module = _native_row_kernels(collector, collector_kind)
    native = _CollectionRowKernels(module) if module is not None else None
    builder = StreamingProfileBuilder(native=native)
    dump_row = _row_dumper(native)
    annotator = StreamingArtifactAnnotator(rule_set) if rule_set is not None else None
    type_counts: Counter[str] = Counter()
    skip_reasons: Counter[str] = Counter()
    channels = ChannelCounter() if collector_kind == EVENTLOG_KIND else None
    contract_errors: list[dict[str, object]] = []
    valid_count = 0
    invalid_count = 0
    record_count = 0
    parser_errors: list[dict[str, str]] = []
    collection_status = "completed"
    id_allocator = ArtifactIdAllocator()
    media_refs: dict[str, str] = {}
    indexed = collection_index.index_for(input_root.root_path) is not None
    cancelled = False
    next_check = time.monotonic() + CANCEL_CHECK_SECONDS
    generator = None
    pump: _ProviderPump | None = None
    try:
        with (
            raw_path.open("w", encoding="utf-8", newline="\n", buffering=_STREAM_BUFFER_BYTES) as raw,
            # Without a pump the provider generator runs on this thread.
            provider_progress_sink(on_message),
        ):
            source: Iterator[object] | tuple[()]
            if check_cancel is None:
                generator = iter(collector.collect(input_root.root_path))  # type: ignore[attr-defined]
                source = generator
            elif check_cancel():
                cancelled = True
                source = ()
            else:
                pump = _ProviderPump(collector, input_root.root_path, kind=collector_kind, on_message=on_message)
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
                if error is None:
                    valid_count += 1
                else:
                    invalid_count += 1
                    if len(contract_errors) < 100:
                        contract_errors.append(error)
                if isinstance(adapted, dict) and annotator is not None:
                    annotator.annotate(adapted)
                line = dump_row(adapted)
                try:
                    # WHY: a lone UTF-16 surrogate in one evidence value (JSON cut inside an emoji, an NTFS name)
                    # cannot be stored as UTF-8; it is written as its \udXXX text and the other rows are kept.
                    if not line.isascii():
                        line.encode("utf-8")
                except UnicodeEncodeError:
                    adapted = escape_lone_surrogates(adapted)[0]
                    line = dump_row(adapted)
                if isinstance(adapted, dict):
                    if isinstance(item, ScannedImageRecord) and (row_id := image_row_id(adapted)):
                        ref = register_build(item)
                        if ref is not None:
                            media_refs[row_id] = ref
                    artifact_type = adapted.get("artifact_type")
                    if artifact_type:
                        type_counts[str(artifact_type)] += 1
                    observe_skipped_row(adapted, skip_reasons)
                    if observe_parser_error_row(adapted, parser_errors, kind=kind):
                        collection_status = UNREADABLE_PARTIAL_STATUS
                    builder.observe(adapted)
                if channels is not None:
                    channels.observe(adapted if isinstance(adapted, dict) else {})
                raw.write(line + "\n")
                record_count += 1
                if (check_cancel is not None or on_rows is not None) and (
                    record_count % CANCEL_CHECK_ROWS == 0 or time.monotonic() >= next_check
                ):
                    next_check = time.monotonic() + CANCEL_CHECK_SECONDS
                    if on_rows is not None:
                        on_rows(record_count)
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
        unreadable_partial = isinstance(exc, OSError) and record_count > 0
        collection_status = UNREADABLE_PARTIAL_STATUS if unreadable_partial else "failed-isolated"
        parser_errors.append(
            collector_error_entry(exc, kind=kind, collector_name=str(getattr(collector, "name", kind)))
        )
        if not unreadable_partial:
            # Same as the in-memory path: an isolated failure keeps no rows.
            record_count = valid_count = invalid_count = 0
            contract_errors = []
            media_refs.clear()
            type_counts = Counter()
            skip_reasons = Counter()
            channels = ChannelCounter() if collector_kind == EVENTLOG_KIND else None
            builder = StreamingProfileBuilder(native=native)
            annotator = StreamingArtifactAnnotator(rule_set) if rule_set is not None else None
            raw_path.write_text("", encoding="utf-8")
    except BaseException:
        # Not an isolated provider failure (e.g. interpreter shutdown): stop
        # the provider thread and leave no temporary file behind.
        if pump is not None:
            pump.request_stop()
        _remove_temp_files(raw_path)
        raise
    preview: list[object] = []
    try:
        builder.finish_types()
        # Pass 2 is read-only (contexts/codes); pass 3 re-applies the type level
        # and writes the final rows -- cheaper than writing an intermediate file.
        with raw_path.open("r", encoding="utf-8", buffering=_STREAM_BUFFER_BYTES) as raw:
            for line in raw:
                row = json.loads(line)
                if isinstance(row, dict):
                    builder.strip_type(row)
                    builder.observe_context(row)
        builder.finish_contexts()
        with (
            atomic_output(records_path) as final_tmp,
            raw_path.open("r", encoding="utf-8", buffering=_STREAM_BUFFER_BYTES) as raw,
            final_tmp.open("w", encoding="utf-8", newline="\n", buffering=_STREAM_BUFFER_BYTES) as final,
        ):
            for line in raw:
                row = json.loads(line)
                if isinstance(row, dict):
                    builder.strip_type(row)
                    row = builder.strip_context(row)
                if len(preview) < max(0, preview_limit):
                    preview.append(row)
                final.write(dump_row(row) + "\n")
        raw_path.unlink()
    except BaseException:
        _remove_temp_files(raw_path)
        raise
    if collector_kind in ROW_KERNEL_KINDS and record_count:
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
            "artifact_count": record_count,
            "artifact_type_counts": dict(type_counts),
            "parser_error_count": count_parser_errors(parser_errors),
            **parser_error_reason_summary(parser_errors),
            "collection_status": (
                CANCELLED_PARTIAL_STATUS
                if cancelled
                else "skipped"
                if collection_status == "completed" and record_count and sum(skip_reasons.values()) == record_count
                else collection_status
            ),
            **({"rows_before_cancel": record_count} if cancelled else {}),
            **provider_stop,
            **({"row_kernel_fallback_reason": native.fallback_reason} if native and native.fallback_reason else {}),
            **collector_disclosure(collector),
            **skipped_row_summary(skip_reasons),
            "artifact_record_contract_valid_count": valid_count,
            "artifact_record_contract_invalid_count": invalid_count,
            **(channels.summary() if channels is not None else {}),
        },
        "parser_errors": parser_errors,
        "artifacts": preview,
    }
    if collector_kind == "media-image" and current_scope() is not None:
        payload["media_scan_builds"] = media_refs
    if options:
        payload["collector_options"] = {key: options[key] for key in sorted(options)}
    payload["artifact_record_contract"] = artifact_record_contract_summary(
        record_count=record_count,
        valid_count=valid_count,
        invalid_count=invalid_count,
        errors=contract_errors,
    )
    if annotator is not None:
        annotator.apply(payload)
    payload[PROFILES_PAYLOAD_KEY] = builder.profiles
    payload["artifacts_preview"] = True
    payload["record_count"] = record_count
    payload["records_path"] = str(records_path.resolve())
    payload["records_file"] = records_path.name
    payload["records_format"] = "jsonl"
    return payload


# Keys a JSONL-backed payload adds on top of the inline payload shape.
RECORDS_STREAM_KEYS = (
    "artifacts_preview",
    "record_count",
    "records_path",
    "records_file",
    "records_format",
)


def finalize_artifact_payload(
    payload: dict[str, object],
    *,
    records_path: Path | None = None,
    preview_limit: int = ARTIFACT_PREVIEW_LIMIT,
) -> dict[str, object]:
    """Stream rows to JSONL with per-type constant blocks hoisted.

    ``payload["artifacts"]`` must hold full (expanded) rows. With
    ``records_path``, rows are hoisted into ``artifact_type_profiles`` and
    streamed to that JSONL, and the payload keeps a ``preview_limit``-row
    ``artifacts`` preview plus ``records_path``/``records_file``/
    ``record_count``; preview rows are stored hoisted like the JSONL (top-
    level ``provider``/``artifact_type``/``path`` are always complete; use
    ``iter_payload_records`` for full ``details``). Without ``records_path`` (inline
    payloads: standalone ``rapidtriage artifacts``, API/timeline in-memory
    collections) rows stay complete and ``artifact_type_profiles`` is empty.
    """
    rows = payload.get("artifacts")
    rows = rows if isinstance(rows, list) else []
    profiles = hoist_constant_blocks(rows)[1] if records_path is not None else {}
    payload["artifacts"] = rows
    payload[PROFILES_PAYLOAD_KEY] = profiles
    for key in RECORDS_STREAM_KEYS:
        payload.pop(key, None)
    if records_path is not None:
        record_count = write_artifact_records_jsonl(rows, records_path)
        payload["artifacts"] = rows[: max(0, preview_limit)]
        payload["artifacts_preview"] = True
        payload["record_count"] = record_count
        payload["records_path"] = str(records_path.expanduser().resolve())
        payload["records_file"] = records_path.name
        payload["records_format"] = "jsonl"
    return payload


def materialize_artifact_payload(
    payload: Mapping[str, object],
    *,
    payload_path: Path | None = None,
) -> dict[str, object]:
    """Inline, profile-expanded copy of a per-kind payload (inverse of finalize).

    Used where whole-row lists are required (evidence-delta merges).
    """
    rows = list(iter_payload_records(payload, payload_path=payload_path, expand=True))
    materialized = {
        key: value
        for key, value in payload.items()
        if key not in RECORDS_STREAM_KEYS and key != PROFILES_PAYLOAD_KEY
    }
    materialized["artifacts"] = rows
    return materialized


def write_artifact_records_jsonl(rows: list[object], records_path: Path) -> int:
    """Stream artifact rows to ``records_path`` (one compact JSON object per line), published atomically."""
    count = 0

    def fill(handle: IO[Any]) -> None:
        nonlocal count
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":"), default=json_default))
            handle.write("\n")
            count += 1

    atomic_write(records_path.expanduser(), fill)
    return count

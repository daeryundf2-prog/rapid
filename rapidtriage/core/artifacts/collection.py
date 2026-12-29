"""Collect one artifact kind with its pipeline options."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Callable, Mapping
from pathlib import Path

from ...artifacts import (
    PARTIAL_ROWS_ATTR,
    artifact_collectors,
    collect_cached,
    collect_rows,
    get_artifact_collector,
)
from .. import collection_index
from ..artifact_store import attach_artifact_record_contracts
from ..collection_scope import current_scope, evidence_of
from ..collector_errors import collector_error_entry, parser_error_reason_summary
from ..eventlog_channels import EVENTLOG_KIND, ChannelCounter
from ..files import guarded_evidence_root
from ..input_root import InputRoot, resolve_input_root
from ..mediascan_engine import ScannedImageRecord, image_row_id, register_build
from ..provider_progress import ProviderMessageSink
from ..rules import RuleSet, annotate_artifacts_payload
from .payload import ARTIFACT_PREVIEW_LIMIT, finalize_artifact_payload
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
from .streaming import stream_artifact_collection

SUPPORTED_ARTIFACT_KINDS = tuple(sorted(artifact_collectors()))

# Collector options applied by the artifacts pipeline unless the caller
# overrides them. EVTX chunk/record-candidate structure rows are opt-in
# (``--eventlog-structure-rows``) and decoded events use the compact triage
# projection; ``record_detail="full"`` restores every per-event block.
DEFAULT_COLLECTOR_OPTIONS: dict[str, dict[str, object]] = {
    "linux-system": {"macos_system": False},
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


def resolve_collector_options(kind: str, collector_options: Mapping[str, object] | None) -> dict[str, object]:
    """Pipeline defaults for ``kind`` overlaid with caller-supplied options."""
    options = dict(DEFAULT_COLLECTOR_OPTIONS.get(kind.strip().lower(), {}))
    options.update({key: value for key, value in (collector_options or {}).items() if value is not None})
    return options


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
        with collection_index.scratch_outside(input_root.root_path, records_path.parent), evidence_of(input_root.kind):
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
        root = guarded_evidence_root(input_root.root_path)
        with collection_index.scratch_outside(input_root.root_path), evidence_of(input_root.kind):
            items = collect_cached(collector, root) if use_cache else collect_rows(collector, root)
            for item in items:
                append_item(item)
            del items
    except Exception as exc:
        if not artifacts:
            kept = getattr(exc, PARTIAL_ROWS_ATTR, None)
            for item in kept or ():
                append_item(item)
        collection_status = UNREADABLE_PARTIAL_STATUS if artifacts else "failed-isolated"
        parser_errors.append(
            collector_error_entry(exc, kind=kind, collector_name=str(getattr(collector, "name", kind)))
        )
    stopped = parser_errors[:]
    if collection_index.index_for(input_root.root_path) is not None:
        artifacts = [checked_artifact_row(row, indexed=True) for row in artifacts]
    artifact_type_counts = Counter()
    skip_reasons: Counter[str] = Counter()
    coverage = CoverageNotes()
    for error in stopped:
        coverage.stopped(error)
    collector_kind = str(getattr(collector, "collector_kind", kind))
    channels = ChannelCounter() if collector_kind == EVENTLOG_KIND else None
    for artifact in artifacts:
        artifact_type = artifact.get("artifact_type")
        if artifact_type:
            artifact_type_counts[str(artifact_type)] += 1
        if channels is not None:
            channels.observe(artifact if isinstance(artifact, dict) else {})
        observe_skipped_row(artifact, skip_reasons)
        coverage.observe(artifact)
        if observe_parser_error_row(artifact, parser_errors, kind=kind) and collection_status == "completed":
            collection_status = UNREADABLE_PARTIAL_STATUS
    if collection_status == "completed" and artifacts and sum(skip_reasons.values()) == len(artifacts):
        collection_status = "skipped"

    payload = {
        "command": "artifacts",
        "kind": collector_kind,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "root": str(input_root.root_path),
        "provider": _provider_header(collector),
        "summary": {
            "artifact_count": len(artifacts),
            "artifact_type_counts": dict(artifact_type_counts),
            "parser_error_count": count_parser_errors(parser_errors),
            **parser_error_reason_summary(parser_errors),
            "collection_status": collection_status,
            **collector_disclosure(collector, coverage),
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

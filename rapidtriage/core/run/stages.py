"""The run's stages, in order, after the input root is prepared."""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from ...artifacts import all_providers, clear_collect_cache
from ...artifacts.media import MEDIA_HASH_ALGORITHMS_BY_PROFILE
from .. import collection_index
from ..approved_inputs import FileIdentity
from ..archive_image import ArchiveImageExtractionResult
from ..artifacts import media_hash_audit_files
from ..audit import describe_file, write_audit_record
from ..carving import CarvingError, run_bounded_carving
from ..derived.stage import run_derived_stage
from ..disk_image import DiskImageExtractionResult
from ..docs import (
    build_manifest,
    build_manifest_summary,
    provider_progress_key,
    run_docs_search,
    write_result,
)
from ..e01 import E01ExtractionResult
from ..extract import (
    DEFAULT_EXTRACT_MANIFEST_NAME,
    build_disabled_extract_payload,
    run_extract,
)
from ..files import (
    DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES,
    MOBILE_INNER_DIR_NAME,
    MOBILE_INNER_INDEX_NAME,
    run_files_scan,
)
from ..hash_cache import invalidate_hash_cache_paths
from ..incremental import (
    EVIDENCE_DELTA_MANIFEST_NAME,
    EVIDENCE_DELTA_SCOPE_DIR_NAME,
    EvidenceDeltaContext,
    build_evidence_delta,
    build_evidence_delta_manifest,
    materialize_delta_scope,
    merge_delta_files_payload,
    qualify_legacy_delta_report,
)
from ..indicators import build_indicator_summary
from ..input_root import InputRoot, derive_child_input_root
from ..mediascan_engine import execution_outcome as mediascan_execution_outcome
from ..mediascan_engine import receipt_builds
from ..rules import RuleSet
from ..timeline import build_timeline_report, run_timeline, write_timeline_result
from ..triage_rules.stage import run_triage_stage
from ..virtual_disk import VirtualDiskExtractionResult
from .artifact_collection import (
    artifact_payload_cancelled,
    artifact_payload_count,
    collect_artifact_stages,
)
from .checkpoints import record_run_checkpoint, write_run_checkpoints
from .columnar_sidecar import (
    COLUMNAR_ARTIFACTS_SIDECAR_NAME,
    build_columnar_artifacts_sidecar,
)
from .constants import PARALLEL_PARSER_SCHEDULER_GAP_ID
from .feed_archive import FEED_CHANGED_NOTE, verified_feed_outputs
from .incremental_indexing import (
    build_incremental_reuse_plan,
    build_run_evidence_identity,
    build_run_input_fingerprint,
    compare_replay_input_fingerprint,
    fingerprint_reuse_blockers,
    incremental_fingerprints_equivalent,
    incremental_indexing_core_accuracy_gates,
    load_or_build_json,
    load_reusable_json,
    refresh_incremental_fingerprint_manifest,
)
from .markdown import build_markdown_report
from .memory import memory_cap_source
from .parser_isolation import build_parser_crash_isolation_ledger
from .persist import (
    CASE_DB_FILE_NAME,
    DOCS_TEXT_SPOOL_NAME,
    DocumentTextSpool,
    build_run_case_db,
    skipped_case_db_record,
)
from .plan import PLAN_FILE_NAME, REASON_OPTION_OFF
from .planned_out import (
    mark_inputs_partial,
    partial_provider_kinds,
    planned_out_artifact_payload,
    planned_out_docs_payload,
    planned_out_files_payload,
    planned_out_indicators_payload,
    planned_out_step,
    planned_out_timeline_payload,
)
from .preview_sandbox import build_preview_sandbox_run_policy_manifest
from .profiles import RUN_PROFILES, RunModeError, RunProfile, resolve_scan_root
from .progress import RUN_PROGRESS_FILE_NAME, RunProgress
from .receipt import (
    AUDIT_OUTPUT_SNAPSHOT_NOTE,
    audited_run_outputs,
    native_engine_executions,
    plan_audit_notes,
    plan_control_requests,
    run_tool_build_identity,
    short_read_audit_notes,
)
from .scheduler import artifact_scheduler_workers, parallel_parser_scheduler_assessment
from .source import build_run_source_record
from .sqlite_fts import build_sqlite_fts_run_optimization_manifest
from .stage_reuse import (
    artifact_records_path,
    output_decoder_history,
    run_stage_reuse_bindings,
)
from .summary import build_run_summary
from .timeline_reference import timeline_reference_time

# Run-pipeline indicator cap: ``None`` = uncapped (the CLI ``indicators
# --limit N`` caps explicitly). Disclosed in the indicators summary.
RUN_MAX_INDICATORS: int | None = None


def _run_triage_stages(
    input_root: InputRoot,
    image_result: E01ExtractionResult
    | DiskImageExtractionResult
    | ArchiveImageExtractionResult
    | VirtualDiskExtractionResult
    | None,
    *,
    profile: RunProfile,
    normalized_mode: str,
    output_dir: Path,
    progress: RunProgress,
    record_memory_cap: Callable[[str], None],
    memory_cap_stage_checks: list[dict[str, object]],
    effective_memory_cap: int,
    dry_run: bool,
    read_only: bool,
    max_extract_size_bytes: int,
    max_file_count: int,
    memory_cap_bytes: int,
    overwrite: bool,
    resume: bool,
    live_fingerprint_listing: bool,
    extract_enabled: bool,
    known_good_hash_feeds: Sequence[str | Path],
    known_good_feed_records: Sequence[Mapping[str, object]],
    feed_identities: Mapping[Path, FileIdentity],
    feed_skipped_links: Sequence[str],
    approved_inputs: Mapping[str, FileIdentity] | None,
    hide_known_good: bool,
    known_good_max_hash_bytes: int,
    rule_set: RuleSet | None,
    columnar_store: bool,
    carve: bool,
    collector_options: Mapping[str, Mapping[str, object]] | None = None,
    case_db: bool = True,
    stage_reuse_blocked: bool = False,
    live_output: bool = False,
    skip_groups: Sequence[str] = (),
    skip_tasks: Sequence[str] = (),
    e01_partition_start_sector: int | None = None,
    source_image: Mapping[str, object] | None = None,
    replay_of: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Run every stage after the input root is prepared (see run_triage_mode)."""

    def finish_stage(stage: str, details: Mapping[str, object] | None = None) -> None:
        record_memory_cap(stage)
        progress.complete_stage(stage, details)

    def stage_planned_out(task_id: str) -> tuple[str, str] | None:
        """``(status, reason)`` when the plan skipped/cancelled ``task_id`` (cancel_all, skip, finish)."""
        if progress.task_should_run(task_id):
            return None
        task = progress.task_record(task_id) or {}
        return str(task.get("status") or "skipped"), str(task.get("reason") or "")

    planned_out_steps: list[dict[str, object]] = []

    progress.register_providers(
        [*profile.artifacts_kinds, *(provider_progress_key(provider) for provider in all_providers())]
    )
    progress.begin_stage("fingerprint")
    run_started_at = dt.datetime.now(dt.timezone.utc)
    scan_root = resolve_scan_root(input_root.root_path, profile)
    scan_input_root = derive_child_input_root(input_root, scan_root)
    run_scan_limit = max(0, max_file_count)

    manifest_path = output_dir / "rapidtriage-manifest.json"
    docs_path = output_dir / "rapidtriage-docs.json"
    docs_index_path = output_dir / "rapidtriage-docs-index.json"
    files_path = output_dir / "rapidtriage-files.json"
    artifacts_dir = output_dir / "artifacts"
    docs_extract_dir = output_dir / "docs-extract"
    files_extract_dir = output_dir / "files-extract"
    docs_extract_manifest = docs_extract_dir / DEFAULT_EXTRACT_MANIFEST_NAME
    files_extract_manifest = files_extract_dir / DEFAULT_EXTRACT_MANIFEST_NAME
    timeline_path = output_dir / "rapidtriage-timeline.json"
    timeline_report_path = output_dir / "rapidtriage-timeline-report.md"
    indicators_path = output_dir / "rapidtriage-indicators.json"
    summary_path = output_dir / "rapidtriage-run-summary.json"
    report_path = output_dir / "rapidtriage-run-report.md"
    e01_metadata_path = output_dir / "rapidtriage-e01.json"
    disk_image_metadata_path = output_dir / "rapidtriage-disk-image.json"
    archive_image_metadata_path = output_dir / "rapidtriage-archive-image.json"
    virtual_disk_metadata_path = output_dir / "rapidtriage-virtual-disk.json"
    fingerprint_path = output_dir / "rapidtriage-run-fingerprint.json"
    checkpoint_path = output_dir / "rapidtriage-run-checkpoints.json"
    scheduler_path = output_dir / "rapidtriage-parser-scheduler.json"
    parser_crash_ledger_path = output_dir / "rapidtriage-parser-crash-isolation.json"
    memory_cap_ledger_path = output_dir / "rapidtriage-memory-cap-enforcement.json"
    preview_sandbox_policy_path = output_dir / "rapidtriage-preview-sandbox-policy.json"
    sqlite_fts_optimization_path = output_dir / "rapidtriage-sqlite-fts-optimization.json"

    if isinstance(image_result, E01ExtractionResult):
        write_result(image_result.to_dict(), e01_metadata_path)
    if isinstance(image_result, DiskImageExtractionResult):
        write_result(image_result.to_dict(), disk_image_metadata_path)
    if isinstance(image_result, ArchiveImageExtractionResult):
        write_result(image_result.to_dict(), archive_image_metadata_path)
    if isinstance(image_result, VirtualDiskExtractionResult):
        write_result(image_result.to_dict(), virtual_disk_metadata_path)

    # WHY: the default resume fingerprint hashes evidence bytes (bounded per file) so that a later
    # invocation can verify the same content. The fingerprint is
    # also bound to the evidence identity (input path, kind, scan root).
    # It covers the input root, not the profile's narrower scan scope: the
    # artifact providers read the whole input (event logs, registry hives...),
    # so a file they read must be part of the proof, or a revised log outside
    # the scan scope would leave the previous run's rows in a resumed run.
    progress.task_set_message(
        "fingerprint",
        "입력 지문 계산 중 (파일 메타데이터)" if live_fingerprint_listing else "입력 지문 계산 중 (파일 내용 해시, 파일당 16 MB 상한)",
    )
    evidence_identity = build_run_evidence_identity(
        input_root.source_path,
        input_kind=input_root.kind,
        scan_root=scan_root,
    )
    fingerprint_root = input_root.root_path
    current_fingerprint = build_run_input_fingerprint(
        fingerprint_root, evidence_identity=evidence_identity, live_listing=live_fingerprint_listing
    )
    replay_comparison = None
    if replay_of:
        replay_comparison = compare_replay_input_fingerprint(replay_of, current_fingerprint)
        replay_of = {**replay_of, "input_comparison": replay_comparison}
    finish_stage("fingerprint")
    previous_fingerprint = (
        load_reusable_json(
            fingerprint_path,
            expected_command="run-fingerprint",
            required_keys=("fingerprint",),
        )
        if fingerprint_path.is_file()
        else None
    )
    identity_blockers = (
        fingerprint_reuse_blockers(previous_fingerprint, current_fingerprint)
        if previous_fingerprint is not None else ["previous fingerprint is missing or unreadable"]
    )
    fingerprint_changed = previous_fingerprint is None or not incremental_fingerprints_equivalent(
        previous_fingerprint,
        current_fingerprint,
    )
    resume_disabled_reason = ""
    effective_resume = resume and not live_fingerprint_listing
    if resume and live_fingerprint_listing:
        resume_disabled_reason = "metadata-only fingerprint cannot prove evidence content"
    if effective_resume and stage_reuse_blocked and not fingerprint_changed:
        resume_disabled_reason = (
            "previous run plan did not end complete (partial/cancelled/failed/interrupted); "
            "stage outputs are rebuilt, completed provider outputs are reused"
        )
    if resume and fingerprint_changed:
        effective_resume = False
        resume_disabled_reason = (
            f"evidence identity not proven ({'; '.join(identity_blockers)}); rebuilding stage outputs"
            if identity_blockers
            else "input fingerprint changed; rebuilding stage outputs"
        )
        current_fingerprint["core_accuracy_gates"] = incremental_indexing_core_accuracy_gates(
            scanned_files=int(current_fingerprint.get("summary", {}).get("scanned_file_count", 0))
            if isinstance(current_fingerprint.get("summary"), Mapping)
            else 0,
            max_files=int(current_fingerprint.get("summary", {}).get("max_files", 0))
            if isinstance(current_fingerprint.get("summary"), Mapping)
            else 0,
            truncated=bool(current_fingerprint.get("summary", {}).get("truncated", False))
            if isinstance(current_fingerprint.get("summary"), Mapping)
            else False,
            fingerprint=str(current_fingerprint.get("fingerprint") or ""),
            reuse_disabled=True,
            content_hashed_files=int(current_fingerprint.get("summary", {}).get("content_hashed_file_count", 0))
            if isinstance(current_fingerprint.get("summary"), Mapping)
            else 0,
        )
    if previous_fingerprint:
        current_fingerprint["incremental_reuse_plan"] = build_incremental_reuse_plan(
            previous_fingerprint,
            current_fingerprint,
            resume_requested=resume,
            resume_effective=effective_resume,
            resume_disabled_reason=resume_disabled_reason,
        )
        refresh_incremental_fingerprint_manifest(
            current_fingerprint,
            reuse_disabled=bool(resume_disabled_reason),
        )
    write_result(current_fingerprint, fingerprint_path)

    # R-7c: when --resume is requested but the input fingerprint changed,
    # compute a per-file delta so unchanged evidence paths can keep their
    # prior files/artifact stage rows instead of being recollected.
    evidence_delta: dict[str, object] | None = None
    evidence_delta_context: EvidenceDeltaContext | None = None
    if resume and not live_fingerprint_listing and fingerprint_changed and previous_fingerprint:
        evidence_delta = build_evidence_delta(previous_fingerprint, current_fingerprint)
        # WHY: The in-process digest cache keys on size/mtime/inode/device, which an in-place rewrite can
        # keep; the content fingerprint proved these paths changed, so any source-tree recollection
        # (media with sidecars, unusable deltas) must read their current bytes. relative_path folds "\\"
        # into "/", so the cache key of a POSIX name containing a backslash needs relative_path_exact.
        delta_paths = {str(path) for key in ("added", "changed") for path in evidence_delta.get(key) or []}
        invalidate_hash_cache_paths(
            fingerprint_root / str(record.get("relative_path_exact") or record["relative_path"])
            for record in current_fingerprint.get("files") or []
            if isinstance(record, Mapping) and record.get("relative_path") in delta_paths
        )
        if evidence_delta.get("usable"):
            blockers = [str(item) for item in evidence_delta.get("blockers") or []]
            scope_manifest = materialize_delta_scope(
                fingerprint_root,
                output_dir / EVIDENCE_DELTA_SCOPE_DIR_NAME,
                evidence_delta.get("scope_paths") or [],
            )
            files_delta_enabled = (
                not known_good_hash_feeds
                and not hide_known_good
                and known_good_max_hash_bytes == DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES
            )
            if not files_delta_enabled:
                blockers.append(
                    "known-good feeds change candidate classification; files stage delta disabled"
                )
            # WHY: The file cap applies to the whole evidence tree. A change can displace an unchanged
            # row or admit a previously omitted file that has no saved row to reuse.
            if run_scan_limit and any(
                len(fingerprint["files"]) > run_scan_limit
                for fingerprint in (previous_fingerprint, current_fingerprint)
            ):
                files_delta_enabled = False
                blockers.append("file collection cap may affect candidate selection; files stage delta disabled")
            if scan_root != fingerprint_root:
                files_delta_enabled = False
                blockers.append(
                    "scan scope narrower than the fingerprinted input root; files stage delta disabled"
                )
            evidence_delta_context = EvidenceDeltaContext(
                scope_root=Path(str(scope_manifest["scope_root"])),
                source_root=fingerprint_root,
                scope_file_count=int(scope_manifest.get("file_count") or 0),
                added=frozenset(str(path) for path in (evidence_delta.get("added") or [])),
                removed=frozenset(str(path) for path in (evidence_delta.get("removed") or [])),
                changed=frozenset(str(path) for path in (evidence_delta.get("changed") or [])),
                unchanged=frozenset(str(path) for path in (evidence_delta.get("unchanged_paths") or [])),
                files_delta_enabled=files_delta_enabled,
                # Fingerprint and providers share the input root.
                artifacts_delta_enabled=True,
                blockers=tuple(blockers),
                scope_manifest=scope_manifest,
            )
            if blockers:
                evidence_delta["blockers"] = blockers

    reused_outputs: set[str] = set()
    reused_decoder_history: dict[str, object] = {}
    delta_applied_outputs: set[str] = set()
    checkpoint_records: list[dict[str, object]] = []
    # Per-stage cache keys: a stage output is reused only with the same
    # evidence identity, the same content-hashed input fingerprint and the
    # same output-affecting options (e.g. --max-file-count).
    stage_bindings = run_stage_reuse_bindings(
        evidence_identity=evidence_identity,
        input_fingerprint=str(current_fingerprint.get("fingerprint") or ""),
        mode=normalized_mode,
        input_kind=input_root.kind,
        artifact_kinds=profile.artifacts_kinds,
        max_file_count=run_scan_limit,
        rule_set=rule_set,
        collector_options=collector_options,
        known_good={
            "feeds": [record["path"] for record in known_good_feed_records],
            # Content, not just path: revising a feed in place changes which
            # files are hidden/skipped, so files and files-extract must rebuild.
            "feed_sha256": [record["sha256"] for record in known_good_feed_records],
            "hide": hide_known_good,
            "max_hash_bytes": known_good_max_hash_bytes,
        },
        extract={
            "enabled": extract_enabled,
            "dry_run": dry_run,
            "read_only": read_only,
            "max_extract_size_bytes": max_extract_size_bytes,
            "overwrite": overwrite,
        },
    )

    # Artifact providers run first, in parallel on the scheduler's worker
    # pool, and each provider's output file is written the moment it
    # completes (collect_artifact_stages). The manifest stage afterwards only
    # assembles cached collections plus providers outside the profile.
    progress.begin_stage("artifacts")
    artifact_outputs: dict[str, Path] = {}
    artifact_payloads: dict[str, dict[str, object]] = {}
    artifact_results, artifact_scheduler_manifest = collect_artifact_stages(
        input_root,
        profile.artifacts_kinds,
        artifacts_dir=artifacts_dir,
        resume=effective_resume,
        rule_set=rule_set,
        delta=(
            evidence_delta_context
            if evidence_delta_context is not None and evidence_delta_context.artifacts_delta_enabled
            else None
        ),
        progress=progress,
        memory_check=record_memory_cap,
        collector_options=collector_options,
        reuse_bindings=stage_bindings,
    )
    write_result(artifact_scheduler_manifest, scheduler_path)
    for kind in RUN_PROFILES[normalized_mode].artifacts_kinds:
        if kind not in artifact_results:
            planned = stage_planned_out(kind) or ("skipped", "")
            artifact_path = artifacts_dir / f"rapidtriage-artifacts-{kind}.json"
            if planned == ("skipped", REASON_OPTION_OFF):
                # WHY: plan and receipt record the disabled option, but there is no collection checkpoint.
                payload = planned_out_artifact_payload(input_root, kind, artifact_records_path(artifact_path))
                write_result(payload, artifact_path)
                artifact_outputs[kind] = artifact_path
                artifact_payloads[kind] = payload
                continue
            record_run_checkpoint(
                checkpoint_records,
                f"artifacts-{kind}",
                artifact_path,
                reused=False,
                plan_status=planned[0],
                plan_reason=planned[1],
            )
            continue
        artifact_payload, artifact_path, reused, delta_merged = artifact_results[kind]
        if reused:
            reused_outputs.add(f"artifacts-{kind}")
            reused_decoder_history[f"artifacts-{kind}"] = output_decoder_history(artifact_payload)
        if delta_merged:
            delta_applied_outputs.add(f"artifacts-{kind}")
            if artifact_payload.get("reused_decoder_history"):
                reused_decoder_history[f"artifacts-{kind}"] = artifact_payload["reused_decoder_history"]
        partial = artifact_payload_cancelled(artifact_payload)
        record_run_checkpoint(
            checkpoint_records,
            f"artifacts-{kind}",
            artifact_path,
            reused=reused,
            delta_merged=delta_merged,
            plan_status=("partial" if artifact_payload_count(artifact_payload) else "cancelled") if partial else None,
            plan_reason=str((progress.task_record(kind) or {}).get("reason") or "") if partial else None,
        )
        artifact_outputs[kind] = artifact_path
        artifact_payloads[kind] = artifact_payload
    parser_crash_ledger = build_parser_crash_isolation_ledger(
        artifact_payloads=artifact_payloads,
        scheduler_manifest=artifact_scheduler_manifest,
    )
    write_result(parser_crash_ledger, parser_crash_ledger_path)
    finish_stage("artifacts")

    # Stage outputs (manifest .. indicators) are reused only after a run whose
    # plan finished without cancels/skips (they are built from all providers).
    stage_resume = effective_resume and not stage_reuse_blocked
    progress.begin_stage("manifest")
    manifest_payload, reused = load_or_build_json(
        manifest_path,
        resume=stage_resume,
        required_keys=("providers",),
        reuse_binding=stage_bindings["manifest"],
        producer=lambda: build_manifest(
            input_root,
            profile.keywords,
            progress=progress,
            artifact_payloads=artifact_payloads,
            artifact_outputs=artifact_outputs,
            records_dir=artifacts_dir,
        ),
    )
    # Every provider row is now a summary pointing at its per-kind JSONL;
    # nothing later in the run needs memoized provider collections.
    clear_collect_cache()
    if reused:
        reused_outputs.add("manifest")
        progress.mark_unfinished_reused()
    else:
        # Built after a cancelled/skipped provider: never reused by a later --resume.
        mark_inputs_partial(manifest_payload, partial_provider_kinds(progress.plan_snapshot()))
    write_result(manifest_payload, manifest_path)
    record_run_checkpoint(checkpoint_records, "manifest", manifest_path, reused=reused)
    finish_stage("manifest")
    # docs.json carries only per-provider counts; the full artifact rows live
    # in manifest.json and artifacts/rapidtriage-artifacts-<kind>.json.
    manifest_summary = build_manifest_summary(manifest_payload)

    progress.begin_stage("docs")
    # The docs stage spools each document's extracted text for the persist
    # step's case DB (documents are not extracted twice); a stale spool from
    # an interrupted run is dropped first.
    docs_text_spool_path = output_dir / DOCS_TEXT_SPOOL_NAME
    docs_text_spool_path.unlink(missing_ok=True)

    def report_docs(documents: int, message: str) -> None:
        progress.task_progress("docs", rows=documents, message=message)

    def produce_docs_payload() -> dict[str, object]:
        if not case_db:
            return run_docs_search(
                scan_input_root,
                profile.keywords,
                limit=run_scan_limit,
                rule_set=rule_set,
                index_output=docs_index_path,
                manifest=manifest_payload,
                on_progress=report_docs,
            )
        with DocumentTextSpool(docs_text_spool_path) as spool:
            return run_docs_search(
                scan_input_root,
                profile.keywords,
                limit=run_scan_limit,
                rule_set=rule_set,
                index_output=docs_index_path,
                manifest=manifest_payload,
                text_sink=spool.write,
                on_progress=report_docs,
            )

    docs_planned = stage_planned_out("docs")
    if docs_planned is not None:
        docs_payload = planned_out_docs_payload(
            scan_input_root,
            profile.keywords,
            index_output=docs_index_path,
            manifest=manifest_payload,
            status=docs_planned[0],
            reason=docs_planned[1],
        )
        reused = False
    else:
        docs_payload, reused = load_or_build_json(
            docs_path,
            resume=stage_resume and docs_index_path.is_file(),
            expected_command="docs",
            required_keys=("summary", "results"),
            reuse_binding=stage_bindings["docs"],
            producer=produce_docs_payload,
        )
    if reused:
        reused_outputs.update({"docs", "docs-index"})
    record_run_checkpoint(
        checkpoint_records,
        "docs",
        docs_path,
        reused=reused,
        plan_status=docs_planned[0] if docs_planned else None,
        plan_reason=docs_planned[1] if docs_planned else None,
    )
    docs_payload["manifest"] = manifest_summary
    docs_payload["scan_scope_root"] = str(scan_input_root.root_path)
    finish_stage("docs")

    progress.begin_stage("files")

    files_planned = stage_planned_out("files")
    files_scan_resume = (
        stage_resume
        and not known_good_hash_feeds
        and not hide_known_good
        and known_good_max_hash_bytes == DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES
    )
    files_payload: dict[str, object] | None = None
    files_profile_reused = False
    if files_planned is not None:
        files_payload = planned_out_files_payload(scan_input_root, status=files_planned[0], reason=files_planned[1])
    elif evidence_delta_context is not None and evidence_delta_context.files_delta_enabled:
        previous_files_payload = load_reusable_json(
            files_path,
            expected_command="files",
            required_keys=("summary", "candidates"),
            reuse_binding=stage_bindings["files"],
            same_input=False,
        )
        if previous_files_payload is not None:
            delta_files_payload = (
                run_files_scan(
                    derive_child_input_root(input_root, evidence_delta_context.scope_root),
                    duplicate_report_root=evidence_delta_context.source_root,
                    categories=profile.file_scan_categories,
                    path_contains=profile.file_scan_path_contains or None,
                    limit=run_scan_limit,
                    rule_set=rule_set,
                )
                if evidence_delta_context.scope_file_count
                else None
            )
            files_payload = merge_delta_files_payload(
                previous_files_payload,
                delta_files_payload,
                delta=evidence_delta_context,
                current_fingerprint=stage_bindings["files"]["input_fingerprint"],
            )
            files_payload["stage_reuse"] = dict(stage_bindings["files"])
            files_profile_reused = delta_files_payload is None
            delta_applied_outputs.add("files")
    if files_payload is None:
        files_payload, reused = load_or_build_json(
            files_path,
            resume=files_scan_resume,
            expected_command="files",
            required_keys=("summary", "candidates"),
            reuse_binding=stage_bindings["files"],
            producer=lambda: run_files_scan(
                scan_input_root,
                categories=profile.file_scan_categories,
                path_contains=profile.file_scan_path_contains or None,
                limit=run_scan_limit,
                rule_set=rule_set,
                known_good_hash_feeds=known_good_hash_feeds,
                known_good_feed_records=known_good_feed_records,
                hide_known_good=hide_known_good,
                known_good_max_hash_bytes=known_good_max_hash_bytes,
                inventory_all_files=profile.inventory_all_files,
            ),
        )
    else:
        reused = False
    if reused:
        qualify_legacy_delta_report(files_payload, stage_bindings["files"]["input_fingerprint"])
        reused_outputs.add("files")
        files_profile_reused = True
    record_run_checkpoint(
        checkpoint_records,
        "files",
        files_path,
        reused=reused,
        delta_merged="files" in delta_applied_outputs,
        plan_status=files_planned[0] if files_planned else None,
        plan_reason=files_planned[1] if files_planned else None,
    )
    files_payload["scan_scope_root"] = str(scan_input_root.root_path)
    finish_stage("files")

    carve_payload: dict[str, object] | None = None
    carve_output_path = output_dir / "carving" / "rapidtriage-carve.json"
    carve_planned = stage_planned_out("carve") if carve else None
    if carve and carve_planned is not None:
        planned_out_steps.append(planned_out_step("carve", status=carve_planned[0], reason=carve_planned[1]))
    if carve and carve_planned is None:
        progress.begin_stage("carve")
        # Opt-in bounded carving over the same scan root. The carve stage
        # keeps its own checkpoint so --resume continues mid-scan rather
        # than re-running completed sources.
        try:
            carve_payload = run_bounded_carving(
                scan_input_root,
                carve_output_path.parent,
                resume=resume,
            )
        except CarvingError as exc:
            raise RunModeError(f"carve stage failed: {exc}") from exc
        partial = carve_payload["status"] == "partial"
        reason = "카빙 중 입출력 오류" if partial else None
        record_run_checkpoint(
            checkpoint_records, "carve", carve_output_path, reused=False,
            plan_status="partial" if partial else None, plan_reason=reason,
        )
        finish_stage("carve", {
            "status": "partial" if partial else "completed",
            "artifact_count": carve_payload["summary"]["candidate_count"],
            "output": {"path": str(carve_output_path.relative_to(output_dir))},
            "reason": reason,
        })

    write_result(docs_payload, docs_path)
    write_result(files_payload, files_path)

    progress.begin_stage("extract")
    extract_planned = (
        stage_planned_out("docs-extract") and stage_planned_out("files-extract") if extract_enabled else None
    )
    if extract_enabled and extract_planned is None:
        docs_extract_payload, reused = load_or_build_json(
            docs_extract_manifest,
            resume=stage_resume,
            expected_command="extract",
            required_keys=("summary", "entries", "skipped"),
            reuse_binding=stage_bindings["docs-extract"],
            producer=lambda: run_extract(
                docs_path,
                docs_extract_dir,
                kinds=profile.docs_extract_kinds,
                dry_run=dry_run,
                read_only=read_only,
                max_extract_size_bytes=max_extract_size_bytes,
                max_file_count=max_file_count,
                overwrite=overwrite,
                payload=docs_payload,
            ),
        )
        if reused:
            reused_outputs.add("docs-extract")
        record_run_checkpoint(checkpoint_records, "docs-extract", docs_extract_manifest, reused=reused)
        files_extract_payload, reused = load_or_build_json(
            files_extract_manifest,
            resume=stage_resume,
            expected_command="extract",
            required_keys=("summary", "entries", "skipped"),
            reuse_binding=stage_bindings["files-extract"],
            producer=lambda: run_extract(
                files_path,
                files_extract_dir,
                categories=profile.file_extract_categories,
                dry_run=dry_run,
                read_only=read_only,
                max_extract_size_bytes=max_extract_size_bytes,
                max_file_count=max_file_count,
                overwrite=overwrite,
                payload=files_payload,
            ),
        )
        if reused:
            reused_outputs.add("files-extract")
        record_run_checkpoint(checkpoint_records, "files-extract", files_extract_manifest, reused=reused)
        write_result(docs_extract_payload, docs_extract_manifest)
        write_result(files_extract_payload, files_extract_manifest)
    else:
        # Extraction is opt-in: write manifest-shaped placeholders so output
        # paths stay present and downstream summary/report consumers see the
        # same keys with zero counts — only the copy+hash work is skipped.
        docs_extract_payload = build_disabled_extract_payload(
            docs_path,
            docs_extract_dir,
            source_command="docs",
        )
        files_extract_payload = build_disabled_extract_payload(
            files_path,
            files_extract_dir,
            source_command="files",
        )
        write_result(docs_extract_payload, docs_extract_manifest)
        write_result(files_extract_payload, files_extract_manifest)
    finish_stage("extract")

    progress.begin_stage("timeline")
    timeline_reference = timeline_reference_time(current_fingerprint, run_started_at, files_payload)

    timeline_planned = stage_planned_out("timeline")
    # Stage outputs built from incomplete provider inputs say so (P2 U-P2-6).
    partial_kinds = partial_provider_kinds(progress.plan_snapshot())
    timeline_payload, reused = (planned_out_timeline_payload(
        input_root, status=timeline_planned[0], reason=timeline_planned[1]
    ), False) if timeline_planned is not None else load_or_build_json(
        timeline_path,
        resume=stage_resume,
        expected_command="timeline",
        required_keys=("summary", "events"),
        reuse_binding=stage_bindings["timeline"],
        producer=lambda: run_timeline(
            root=input_root.root_path,
            input_kind=input_root.kind,
            files_inputs=[files_path],
            docs_inputs=[docs_path],
            artifacts_inputs=list(artifact_outputs.values()),
            rule_set=rule_set,
            reference_time=timeline_reference[0],
            reference_basis=timeline_reference[1],
            input_payloads={
                str(files_path.expanduser().resolve()): files_payload,
                str(docs_path.expanduser().resolve()): docs_payload,
                **{
                    str(path.expanduser().resolve()): artifact_payloads[kind]
                    for kind, path in artifact_outputs.items()
                },
            },
        ),
    )
    if reused:
        reused_outputs.add("timeline")
    if timeline_planned is None:
        mark_inputs_partial(timeline_payload, partial_kinds)
    record_run_checkpoint(
        checkpoint_records,
        "timeline",
        timeline_path,
        reused=reused,
        plan_status=timeline_planned[0] if timeline_planned else None,
        plan_reason=timeline_planned[1] if timeline_planned else None,
    )
    write_timeline_result(timeline_payload, timeline_path)
    timeline_report_path.write_text(build_timeline_report(timeline_payload), encoding="utf-8")
    finish_stage("timeline")

    progress.begin_stage("indicators")

    provisional_outputs = {
        "manifest": manifest_path,
        "docs": docs_path,
        "docs_index": docs_index_path,
        "files": files_path,
        "docs_extract_manifest": docs_extract_manifest,
        "files_extract_manifest": files_extract_manifest,
        "timeline": timeline_path,
        "timeline_report": timeline_report_path,
        **{f"artifacts_{kind}": path for kind, path in artifact_outputs.items()},
    }
    indicators_planned = stage_planned_out("indicators")
    indicators_payload, reused = (planned_out_indicators_payload(
        status=indicators_planned[0], reason=indicators_planned[1]
    ), False) if indicators_planned is not None else load_or_build_json(
        indicators_path,
        resume=stage_resume,
        expected_command="indicators",
        required_keys=("summary", "indicators"),
        reuse_binding=stage_bindings["indicators"],
        producer=lambda: build_indicator_summary(
            {"outputs": {key: str(path) for key, path in provisional_outputs.items()}},
            rule_set=rule_set,
            # Uncapped in a run (parser-quality r2): the CLI ``indicators
            # --limit`` caps explicitly; the cap policy is disclosed.
            max_indicators=RUN_MAX_INDICATORS,
            output_payloads={
                "docs": docs_payload,
                "files": files_payload,
                "timeline": timeline_payload,
                **{f"artifacts_{kind}": payload for kind, payload in artifact_payloads.items()},
            },
        ),
    )
    if reused:
        reused_outputs.add("indicators")
    if indicators_planned is None:
        mark_inputs_partial(indicators_payload, partial_kinds)
    record_run_checkpoint(
        checkpoint_records,
        "indicators",
        indicators_path,
        reused=reused,
        plan_status=indicators_planned[0] if indicators_planned else None,
        plan_reason=indicators_planned[1] if indicators_planned else None,
    )
    write_result(indicators_payload, indicators_path)
    finish_stage("indicators")

    # persist: build the run-local case DB (SQLite FTS5) that unified search
    # queries instead of rescanning every output. A failure leaves the run
    # completed and searchable through the bounded scan backend.
    progress.begin_stage("persist")
    persist_planned = stage_planned_out("persist") if case_db else None
    if case_db and persist_planned is not None:
        docs_text_spool_path.unlink(missing_ok=True)
        case_db_record = skipped_case_db_record(f"run plan: {persist_planned[0]} ({persist_planned[1]})")
        case_db_record["plan_status"] = persist_planned[0]
        case_db_record["plan_reason"] = persist_planned[1]
    elif case_db:
        case_db_record = build_run_case_db(
            output_dir,
            {**provisional_outputs, "indicators": indicators_path},
            root=str(input_root.root_path),
            run_id=progress.run_id,
            input_fingerprint=str(current_fingerprint["fingerprint"]),
            same_evidence=not fingerprint_changed,
            docs_reused="docs" in reused_outputs,
            source={"type": input_root.kind, "analysis_root": str(input_root.root_path)},
            docs_text_spool=docs_text_spool_path,
            on_progress=lambda rows, message: progress.task_progress("persist", rows=rows, message=message),
        )
    else:
        docs_text_spool_path.unlink(missing_ok=True)
        case_db_record = skipped_case_db_record("disabled by --no-case-db")
    if case_db_record.get("status") == "completed":
        if partial_kinds:
            case_db_record["inputs_partial"] = True
            case_db_record["partial_kinds"] = list(partial_kinds)
        reused = bool(case_db_record.get("reused"))
        if reused:
            reused_outputs.add("persist")
        record_run_checkpoint(checkpoint_records, "persist", output_dir / CASE_DB_FILE_NAME, reused=reused)
    elif persist_planned is not None:
        record_run_checkpoint(
            checkpoint_records,
            "persist",
            output_dir / CASE_DB_FILE_NAME,
            reused=False,
            plan_status=persist_planned[0],
            plan_reason=persist_planned[1],
        )
    finish_stage(
        "persist",
        {
            key: case_db_record[key]
            for key in ("started_at", "status", "search_backend", "counts", "elapsed_seconds", "error", "reason")
            if key in case_db_record
        },
    )
    # triage-flags (plan viewer-families §3.1): rule engine over the run's own outputs into
    # a new analyses/run-triage-flags-<time>/ generation under the output dir; a failure is isolated to the step row.
    progress.begin_stage("triage-flags")
    triage_planned = stage_planned_out("triage-flags")
    triage_step = planned_out_step(
        "triage-flags", status=triage_planned[0], reason=triage_planned[1]
    ) if triage_planned is not None else run_triage_stage(
        output_dir,
        artifact_outputs=artifact_outputs,
        artifact_payloads=artifact_payloads,
        files_path=files_path,
        files_payload=files_payload,
    )
    finish_stage(
        "triage-flags",
        {key: triage_step[key] for key in ("status", "flagged_rows", "flag_count", "elapsed_seconds") if key in triage_step},
    )
    # derived (통합 보기, plan axiom-adoption §3.2): semantic-tagged column values of every output into
    # a new analyses/run-derived-<time>/ generation; a failure is isolated to the step row.
    progress.begin_stage("derived")
    derived_planned = stage_planned_out("derived")
    derived_step = planned_out_step(
        "derived", status=derived_planned[0], reason=derived_planned[1]
    ) if derived_planned is not None else run_derived_stage(
        output_dir,
        artifact_outputs=artifact_outputs,
        artifact_payloads=artifact_payloads,
        files_path=files_path,
        files_payload=files_payload,
    )
    finish_stage(
        "derived",
        {key: derived_step[key] for key in ("status", "table_rows", "elapsed_seconds") if key in derived_step},
    )
    progress.begin_stage("report")
    write_run_checkpoints(
        checkpoint_path,
        output_dir=output_dir,
        input_fingerprint=current_fingerprint,
        resume_requested=resume,
        resume_effective=effective_resume,
        resume_disabled_reason=resume_disabled_reason,
        checkpoints=checkpoint_records,
    )
    evidence_delta_manifest: dict[str, object] | None = None
    if evidence_delta is not None:
        evidence_delta_manifest = build_evidence_delta_manifest(
            delta=evidence_delta,
            context=evidence_delta_context,
            output_dir=output_dir,
            files_stage=files_payload,
            artifact_stages=artifact_payloads,
            resume_requested=resume,
        )

    outputs = {
        "fingerprint": fingerprint_path,
        "checkpoints": checkpoint_path,
        "parser_scheduler": scheduler_path,
        "parser_crash_isolation": parser_crash_ledger_path,
        "memory_cap_enforcement": memory_cap_ledger_path,
        "preview_sandbox_policy": preview_sandbox_policy_path,
        "sqlite_fts_optimization": sqlite_fts_optimization_path,
        "manifest": manifest_path,
        "docs": docs_path,
        "docs_index": docs_index_path,
        "files": files_path,
        "docs_extract_manifest": docs_extract_manifest,
        "files_extract_manifest": files_extract_manifest,
        "timeline": timeline_path,
        "timeline_report": timeline_report_path,
        "indicators": indicators_path,
        **{f"artifacts_{kind}": path for kind, path in artifact_outputs.items()},
        "summary": summary_path,
        "report": report_path,
        "plan": output_dir / PLAN_FILE_NAME,
    }
    if case_db_record.get("status") == "completed":
        outputs["case_db"] = output_dir / CASE_DB_FILE_NAME
    elif case_db_record.get("status") == "failed" and (output_dir / CASE_DB_FILE_NAME).is_file():
        outputs["previous_case_db"] = output_dir / CASE_DB_FILE_NAME
    if evidence_delta_manifest is not None:
        outputs["evidence_delta"] = output_dir / EVIDENCE_DELTA_MANIFEST_NAME
    if carve_payload is not None:
        outputs["carve"] = carve_output_path
    mobile_inner_index = output_dir / MOBILE_INNER_DIR_NAME / MOBILE_INNER_INDEX_NAME
    if mobile_inner_index.is_file():
        # R6 S2: index of the adb inner-database copies (label_ko "해제 사본, 증거 아님").
        outputs["mobile_inner_copies"] = mobile_inner_index
    if isinstance(image_result, E01ExtractionResult):
        outputs = {"e01": e01_metadata_path, **outputs}
    if isinstance(image_result, DiskImageExtractionResult):
        outputs = {"disk_image": disk_image_metadata_path, **outputs}
    if isinstance(image_result, ArchiveImageExtractionResult):
        outputs = {"archive_image": archive_image_metadata_path, **outputs}
    if isinstance(image_result, VirtualDiskExtractionResult):
        outputs = {"virtual_disk": virtual_disk_metadata_path, **outputs}
    preview_sandbox_policy = build_preview_sandbox_run_policy_manifest(outputs=outputs)
    write_result(preview_sandbox_policy, preview_sandbox_policy_path)
    sqlite_fts_optimization = build_sqlite_fts_run_optimization_manifest(outputs=outputs)
    write_result(sqlite_fts_optimization, sqlite_fts_optimization_path)
    columnar_artifacts_sidecar: dict[str, object] | None = None
    if columnar_store:
        columnar_artifacts_sidecar = build_columnar_artifacts_sidecar(outputs=outputs, output_dir=output_dir)
        write_result(columnar_artifacts_sidecar, output_dir / COLUMNAR_ARTIFACTS_SIDECAR_NAME)
        if columnar_artifacts_sidecar.get("parquet_path"):
            outputs["columnar_artifacts"] = Path(str(columnar_artifacts_sidecar["parquet_path"]))
        if columnar_artifacts_sidecar.get("jsonl_path"):
            outputs["columnar_artifacts_jsonl"] = Path(str(columnar_artifacts_sidecar["jsonl_path"]))
    final_plan = progress.finalize_plan()
    summary_payload = build_run_summary(
        root=input_root.root_path,
        output_dir=output_dir,
        profile=profile,
        manifest_payload=manifest_payload,
        docs_payload=docs_payload,
        files_payload=files_payload,
        docs_extract_payload=docs_extract_payload,
        files_extract_payload=files_extract_payload,
        artifact_payloads=artifact_payloads,
        timeline_payload=timeline_payload,
        indicators_payload=indicators_payload,
        outputs=outputs,
        safety={
            "dry_run": dry_run,
            "read_only": read_only,
            "max_extract_size_bytes": max_extract_size_bytes,
            "max_file_count": max_file_count,
            "memory_cap_bytes": effective_memory_cap,
            "memory_cap_source": memory_cap_source(memory_cap_bytes),
            "media_hash_profile": collector_options["media-image"]["media_hash_profile"],
            "overwrite": overwrite,
            "resume": resume,
            "extract": extract_enabled,
            "resume_effective": effective_resume,
            "resume_disabled_reason": resume_disabled_reason,
            "known_good_hash_feeds": [str(path) for path in known_good_hash_feeds],
            "hide_known_good": hide_known_good,
            "known_good_max_hash_bytes": known_good_max_hash_bytes,
            "skip_groups": list(skip_groups),
            "skip_tasks": list(skip_tasks),
            "memory_residue": final_plan["options"]["memory_residue"],
            "reused_outputs": sorted(reused_outputs),
            "delta_applied_outputs": sorted(delta_applied_outputs),
            "evidence_delta": evidence_delta_manifest or {},
            "input_fingerprint": current_fingerprint,
            "artifact_scheduler": {
                "strategy": "parallel-threaded-deterministic-output",
                "max_workers": artifact_scheduler_workers(profile.artifacts_kinds),
                "scheduled_count": len(profile.artifacts_kinds),
                "commercial_gap_ids": [PARALLEL_PARSER_SCHEDULER_GAP_ID],
                "manifest": artifact_scheduler_manifest,
                "assessment": parallel_parser_scheduler_assessment(
                    profile.artifacts_kinds,
                    scheduler_manifest=artifact_scheduler_manifest,
                ),
            },
            "parser_crash_isolation_ledger": parser_crash_ledger,
            "memory_cap_stage_checks": memory_cap_stage_checks,
            "preview_sandbox_policy": preview_sandbox_policy,
            "sqlite_fts_optimization": sqlite_fts_optimization,
        },
        rule_set=rule_set,
        source=build_run_source_record(input_root, image_result=image_result, outputs=outputs),
        extra_steps=[*planned_out_steps, triage_step, derived_step],
        plan=final_plan,
    )
    if changes := collection_index.collection_errors():
        summary_payload["collection_errors"] = changes
    audit_output = output_dir / "rapidtriage-run-audit.json"
    if replay_comparison:
        summary_payload["replay_input_comparison"] = replay_comparison
    summary_payload["audit"] = str(audit_output)
    summary_payload["search_backend"] = str(case_db_record["search_backend"])
    summary_payload["case_db"] = dict(case_db_record)
    if carve_payload is not None:
        summary_payload["carving"] = {
            "enabled": True,
            "status": carve_payload["status"],
            "output": str(carve_output_path),
            "skipped": carve_payload["skipped"],
            "summary": carve_payload.get("summary", {}),
            "limitation": (
                "Signature carving over the scan root is a bounded triage aid; "
                "candidates are not validated against unallocated space."
            ),
        }
    memory_cap_manifest = summary_payload.get("processing", {}).get("memory_cap_enforcement", {}).get(
        "memory_cap_enforcement_manifest",
        {},
    )
    if isinstance(memory_cap_manifest, Mapping):
        write_result(dict(memory_cap_manifest), memory_cap_ledger_path)
    report_path.write_text(
        build_markdown_report(
            summary_payload,
            docs_payload=docs_payload,
            files_payload=files_payload,
            docs_extract_payload=docs_extract_payload,
            files_extract_payload=files_extract_payload,
            artifact_payloads=artifact_payloads,
            timeline_payload=timeline_payload,
            indicators_payload=indicators_payload,
        ),
        encoding="utf-8",
    )
    write_result(summary_payload, summary_path)
    run_stage_output_files: list[tuple[str, Path]] = [
        *([("e01-metadata", e01_metadata_path)] if isinstance(image_result, E01ExtractionResult) else []),
        *(
            [("disk-image-metadata", disk_image_metadata_path)]
            if isinstance(image_result, DiskImageExtractionResult)
            else []
        ),
        *(
            [("archive-image-metadata", archive_image_metadata_path)]
            if isinstance(image_result, ArchiveImageExtractionResult)
            else []
        ),
        *(
            [("virtual-disk-metadata", virtual_disk_metadata_path)]
            if isinstance(image_result, VirtualDiskExtractionResult)
            else []
        ),
        ("manifest", manifest_path),
        ("docs", docs_path),
        ("docs-index", docs_index_path),
        ("files", files_path),
        ("parser-scheduler", scheduler_path),
        ("parser-crash-isolation", parser_crash_ledger_path),
        ("memory-cap-enforcement", memory_cap_ledger_path),
        ("preview-sandbox-policy", preview_sandbox_policy_path),
        ("sqlite-fts-optimization", sqlite_fts_optimization_path),
        ("docs-extract-manifest", docs_extract_manifest),
        ("files-extract-manifest", files_extract_manifest),
        ("timeline-json", timeline_path),
        ("timeline-report", timeline_report_path),
        ("indicators", indicators_path),
        *[(f"artifacts-{kind}", path) for kind, path in artifact_outputs.items()],
        # Row files carry the records the JSON summaries point to; their
        # final bytes must be re-verifiable from the audit alone.
        *[
            (f"artifacts-{kind}-jsonl", artifact_records_path(path))
            for kind, path in artifact_outputs.items()
        ],
        *([("evidence-delta", output_dir / EVIDENCE_DELTA_MANIFEST_NAME)] if evidence_delta_manifest else []),
        *([("carve", carve_output_path)] if carve_payload is not None else []),
        ("run-summary", summary_path),
        ("run-report", report_path),
        ("run-plan", output_dir / PLAN_FILE_NAME),
        *[
            (f"docs-extract:{entry['relative_path']}", Path(entry["extracted_path"]).resolve())
            for entry in docs_extract_payload.get("entries", [])
        ],
        *[
            (f"files-extract:{entry['relative_path']}", Path(entry["extracted_path"]).resolve())
            for entry in files_extract_payload.get("entries", [])
        ],
    ]
    listed_outputs: list[tuple[str, Path]] = [
        ("run-fingerprint", fingerprint_path),
        ("run-checkpoints", checkpoint_path),
        *([("case-db", output_dir / CASE_DB_FILE_NAME)] if "case_db" in outputs else []),
        *(
            [("columnar-artifacts-sidecar", output_dir / COLUMNAR_ARTIFACTS_SIDECAR_NAME)]
            if columnar_artifacts_sidecar is not None
            else []
        ),
        *([("columnar-artifacts-parquet", outputs["columnar_artifacts"])] if "columnar_artifacts" in outputs else []),
        *(
            [("columnar-artifacts-jsonl", outputs["columnar_artifacts_jsonl"])]
            if "columnar_artifacts_jsonl" in outputs
            else []
        ),
    ]
    approved_image_identity = (approved_inputs or {}).get(str(image_result.source_path)) if image_result else None
    rule_record = rule_set.source_record if rule_set else None
    media_profile = collector_options["media-image"]["media_hash_profile"]
    audit_payload = write_audit_record(
        audit_output,
        command="run",
        media_hash_files=media_hash_audit_files(
            artifact_payloads.get("media-image", {}),
            payload_path=artifact_outputs.get("media-image"),
            reused="artifacts-media-image" in reused_outputs,
        ),
        options={
            "mode": normalized_mode,
            "media_hash_profile": media_profile,
            "image_video_hash_algorithms": list(MEDIA_HASH_ALGORITHMS_BY_PROFILE[media_profile]),
            "output_dir": str(output_dir),
            "input_kind": input_root.kind,
            "scan_scope_root": str(scan_input_root.root_path),
            "rules": rule_set.path if rule_set else None,
            "dry_run": dry_run,
            "read_only": read_only,
            "max_extract_size_bytes": max_extract_size_bytes,
            "max_file_count": max_file_count,
            "memory_cap_bytes": effective_memory_cap,
            "memory_cap_bytes_requested": memory_cap_bytes,
            "e01_partition_start_sector": e01_partition_start_sector,
            "overwrite": overwrite,
            "resume": resume,
            "resume_effective": effective_resume,
            "resume_disabled_reason": resume_disabled_reason,
            "fingerprint_listing": current_fingerprint["listing"],
            "extract": extract_enabled,
            "known_good_hash_feeds": [str(path) for path in known_good_hash_feeds],
            # Path, SHA-256, size and the archived copy of each feed revision used.
            "known_good_hash_feed_files": known_good_feed_records,
            "known_good_feed_snapshot_version": 1,
            # Links inside feed folders whose names are not feeds: neither followed nor read.
            "known_good_feed_skipped_links": list(feed_skipped_links),
            "hide_known_good": hide_known_good,
            "known_good_max_hash_bytes": known_good_max_hash_bytes,
            "columnar_store": columnar_store,
            "case_db": case_db,
            "carve": carve,
            "collector_options": {str(kind): dict(value) for kind, value in (collector_options or {}).items()},
            "reused_decoder_history": reused_decoder_history,
            "reused_outputs": sorted(reused_outputs),
            "skip_groups": list(skip_groups),
            "skip_tasks": list(skip_tasks),
            "memory_residue": final_plan["options"]["memory_residue"],
            "plan_control": plan_control_requests(final_plan),
            "plan_outcome": (final_plan or {}).get("outcome"),
            "image_source": str(image_result.source_path) if image_result else None,
            "source_image": dict(source_image) if source_image else None,
            "replay_of": dict(replay_of) if replay_of else None,
            "image_extracted_root": str(image_result.extract_dir) if image_result else None,
            "image_extraction_command": str(image_result.to_dict().get("command")) if image_result else None,
            # native_e01_extract_engine* when the Rust E01 extraction engine ran or a requested one fell back.
            **{
                key: value
                for key, value in (getattr(image_result, "recovered_root_manifest", None) or {}).items()
                if key.startswith("native_e01_extract_engine")
            },
            "tool_build": run_tool_build_identity(
                ((collector_options or {}).get("eventlog") or {}).get("evtx_engine"),
                executed={
                    **native_engine_executions(
                        getattr(image_result, "recovered_root_manifest", None),
                        files_payload=files_payload,
                        files_profile_reused=files_profile_reused,
                    ),
                    **mediascan_execution_outcome(),
                },
                media_scan_builds=receipt_builds(artifact_payloads.get("media-image", {}).get("media_scan_builds", {})),
                live_output=live_output,
            ),
        },
        input_root=input_root,
        notes=[
            *plan_audit_notes(final_plan),
            *short_read_audit_notes(artifact_payloads),
            AUDIT_OUTPUT_SNAPSHOT_NOTE,
        ],
        input_records=[
            *([describe_file(image_result.source_path, label="image-source", expected=approved_image_identity)]
              if image_result and approved_image_identity else []),
            *[{k: record[k] for k in ("label", "path", "sha256", "size", "modified_at")}
              for record in known_good_feed_records if record["archived_copy"]],
            *([rule_record] if rule_record else []),
        ],
        input_files=[
            *([("image-source", image_result.source_path)] if image_result and not approved_image_identity else []),
            *([("rules", Path(str(rule_set.path)))] if rule_set and rule_set.path and not rule_record else []),
        ],
        verify_outputs=lambda: verified_feed_outputs(known_good_feed_records, feed_identities),
        output_files=audited_run_outputs(
            output_dir,
            [*listed_outputs, *run_stage_output_files],
            live_files=(
                audit_output, output_dir / RUN_PROGRESS_FILE_NAME,
                *(Path(str(row["archived_copy"])) for row in known_good_feed_records),
            ),
        ),
    )
    # The receipt names what the run classified with (the archived feed bytes) and, in
    # its notes, any feed original that changed meanwhile; such a run is not reported
    # as completed against a feed revision that no longer exists.
    feed_changes = [note for note in audit_payload["provenance"]["notes"] if note.startswith(FEED_CHANGED_NOTE)]
    if feed_changes:
        raise OSError("; ".join(feed_changes))
    return summary_payload

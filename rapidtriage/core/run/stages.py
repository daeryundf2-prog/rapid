"""The run's stages, in order, after the input root is prepared."""

from __future__ import annotations

import datetime as dt
import itertools
import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple

from ...artifacts import all_providers, clear_collect_cache
from ..audit import compute_sha256
from ..carving import CarvingError, run_bounded_carving
from ..derived.stage import run_derived_stage
from ..docs import (
    build_manifest,
    build_manifest_summary,
    provider_progress_key,
    run_docs_search,
    write_result,
)
from ..extract import build_disabled_extract_payload, run_extract
from ..files import run_files_scan
from ..incremental import merge_delta_files_payload, qualify_legacy_delta_report
from ..indicators import build_indicator_summary
from ..input_root import InputRoot, derive_child_input_root
from ..json_stream import RowSpool, StoredArray
from ..link_safe_walk import count_entries
from ..report_grade import as_mapping
from ..timeline import (
    EventSpool,
    run_timeline,
    write_timeline_report,
    write_timeline_result,
)
from ..triage_rules.stage import run_triage_stage
from .artifact_collection import (
    artifact_payload_cancelled,
    artifact_payload_count,
    collect_artifact_stages,
)
from .incremental_indexing import load_or_build_json, load_reusable_json
from .input_preparation import ImageExtraction, image_metadata_output
from .input_proof import InputProof, prove_run_input
from .merged_files import (
    exclusions_recoverable,
    refresh_duplicate_groups,
    refresh_exclusions,
)
from .parser_isolation import build_parser_crash_isolation_ledger
from .persist import DocumentTextSpool, build_run_case_db, skipped_case_db_record
from .plan import REASON_OPTION_OFF
from .planned_out import (
    cancelled_stage_names,
    mark_inputs_partial,
    mark_stage_cancelled,
    partial_provider_kinds,
    planned_out_artifact_payload,
    planned_out_docs_payload,
    planned_out_files_payload,
    planned_out_indicators_payload,
    planned_out_step,
    planned_out_timeline_payload,
)
from .profiles import RUN_PROFILES, RunModeError, resolve_scan_root
from .report_stage import StageResults, run_report_stage
from .stage_reuse import (
    artifact_records_path,
    output_decoder_history,
    run_stage_reuse_bindings,
)
from .stage_state import RunOptions, StageState
from .timeline_reference import timeline_reference_time

# Run-pipeline indicator cap: ``None`` = uncapped (the CLI ``indicators
# --limit N`` caps explicitly). Disclosed in the indicators summary.
RUN_MAX_INDICATORS: int | None = None


class CollectedArtifacts(NamedTuple):
    """What the artifacts stage leaves for the later stages, by provider kind."""

    outputs: dict[str, Path]
    payloads: dict[str, dict[str, object]]
    scheduler_manifest: dict[str, object]
    parser_crash_ledger: dict[str, object]


class StageReuse(NamedTuple):
    """Whether stage outputs may be reused, and the cache key of each stage."""

    resume: bool
    bindings: Mapping[str, Mapping[str, str]]


def _run_triage_stages(
    input_root: InputRoot,
    image_result: ImageExtraction | None,
    *,
    options: RunOptions,
    state: StageState,
    memory_cap_stage_checks: list[dict[str, object]],
    stage_reuse_blocked: bool = False,
    live_output: bool = False,
    replay_of: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Run every stage after the input root is prepared (see run_triage_mode)."""
    progress, paths = state.progress, state.paths
    progress.register_providers(
        [*options.profile.artifacts_kinds, *(provider_progress_key(provider) for provider in all_providers())]
    )
    progress.begin_stage("fingerprint")
    run_started_at = dt.datetime.now(dt.timezone.utc)
    scan_root = resolve_scan_root(input_root.root_path, options.profile)
    scan_input_root = derive_child_input_root(input_root, scan_root)
    if image_result is not None:
        write_result(image_result.to_dict(), image_metadata_output(image_result, paths.output_dir).path)
    proof = prove_run_input(
        input_root,
        scan_root=scan_root,
        options=options,
        state=state,
        stage_reuse_blocked=stage_reuse_blocked,
        replay_of=replay_of,
    )
    # Per-stage cache keys: a stage output is reused only with the same
    # evidence identity, the same content-hashed input fingerprint and the
    # same output-affecting options (e.g. --max-file-count).
    bindings = _stage_bindings(input_root, options, proof)

    artifacts = _run_artifacts_stage(input_root, options, state, proof, bindings)
    # Stage outputs (manifest .. indicators) are reused only after a run whose
    # plan finished without cancels/skips (they are built from all providers).
    reuse = StageReuse(proof.resume and not stage_reuse_blocked, bindings)
    manifest_payload = _run_manifest_stage(input_root, options, state, artifacts, reuse)
    docs_payload = _run_docs_stage(scan_input_root, options, state, manifest_payload, reuse)
    with RowSpool(paths.inventory_spool) as inventory_spool:
        files_payload, files_profile_reused = _run_files_stage(
            input_root, scan_input_root, options, state, proof, reuse, inventory_spool
        )
        carve_payload, carve_step = _run_carve_stage(scan_input_root, options, state) if options.carve else (None, None)

        write_result(docs_payload, paths.docs)
        write_result(files_payload, paths.files)
        # WHY: a file row takes about 4,000 bytes of memory; the later stages read the rows from the output instead.
        for member in ("candidates", "inventory"):
            if member in files_payload:
                files_payload[member] = StoredArray(paths.files, member, len(files_payload[member]))

    docs_extract_payload, files_extract_payload = _run_extract_stage(options, state, docs_payload, files_payload, reuse)
    timeline_payload, partial_kinds = _run_timeline_stage(
        input_root, options, state, artifacts, docs_payload, files_payload, reuse,
        input_fingerprint=proof.fingerprint, run_started_at=run_started_at,
    )
    stage_outputs = {
        "manifest": paths.manifest,
        "docs": paths.docs,
        "files": paths.files,
        "docs_extract_manifest": paths.docs_extract_manifest,
        "files_extract_manifest": paths.files_extract_manifest,
        "timeline": paths.timeline,
        "timeline_report": paths.timeline_report,
        **{f"artifacts_{kind}": path for kind, path in artifacts.outputs.items()},
    }
    indicators_payload = _run_indicators_stage(
        options, state, stage_outputs, partial_kinds, reuse,
        output_payloads={
            "docs": docs_payload,
            "files": files_payload,
            "timeline": timeline_payload,
            **{f"artifacts_{kind}": payload for kind, payload in artifacts.payloads.items()},
        },
    )
    case_db_record = _run_persist_stage(
        input_root, options, state, proof, stage_outputs, partial_kinds,
        expected_rows={
            "files": _listed_file_count(files_payload),
            "docs": len(docs_payload["candidates"]),
            "artifacts": sum(map(artifact_payload_count, artifacts.payloads.values())),
            "indicators": len(indicators_payload["indicators"]) + len(indicators_payload["ioc_scanner_hits"]),
            "timeline": _event_count(timeline_payload),
        },
    )
    # triage-flags (plan viewer-families §3.1): rule engine over the run's own outputs into
    # a new analyses/run-triage-flags-<time>/ generation under the output dir; a failure is isolated to the step row.
    triage_step = _run_analysis_stage(
        "triage-flags", run_triage_stage, state, artifacts, files_payload,
        details=("status", "flagged_rows", "flag_count", "elapsed_seconds"),
    )
    # derived (통합 보기, plan axiom-adoption §3.2): semantic-tagged column values of every output into
    # a new analyses/run-derived-<time>/ generation; a failure is isolated to the step row.
    derived_step = _run_analysis_stage(
        "derived", run_derived_stage, state, artifacts, files_payload,
        details=("status", "table_rows", "elapsed_seconds"),
    )
    return run_report_stage(
        input_root,
        scan_input_root,
        image_result,
        options=options,
        state=state,
        proof=proof,
        results=StageResults(
            manifest=manifest_payload,
            docs=docs_payload,
            files=files_payload,
            files_profile_reused=files_profile_reused,
            carve=carve_payload,
            docs_extract=docs_extract_payload,
            files_extract=files_extract_payload,
            artifact_outputs=artifacts.outputs,
            artifacts=artifacts.payloads,
            artifact_scheduler=artifacts.scheduler_manifest,
            parser_crash_ledger=artifacts.parser_crash_ledger,
            timeline=timeline_payload,
            indicators=indicators_payload,
            case_db_record=case_db_record,
            extra_steps=[*([carve_step] if carve_step is not None else []), triage_step, derived_step],
        ),
        memory_cap_stage_checks=memory_cap_stage_checks,
        live_output=live_output,
    )


def _stage_bindings(
    input_root: InputRoot, options: RunOptions, proof: InputProof
) -> Mapping[str, Mapping[str, str]]:
    return run_stage_reuse_bindings(
        evidence_identity=proof.evidence_identity,
        input_fingerprint=str(proof.fingerprint.get("fingerprint") or ""),
        mode=options.mode,
        input_kind=input_root.kind,
        artifact_kinds=options.profile.artifacts_kinds,
        max_file_count=options.scan_limit,
        rule_set=options.rule_set,
        collector_options=options.collector_options,
        known_good={
            "feeds": [record["path"] for record in options.known_good_feed_records],
            # Content, not just path: revising a feed in place changes which
            # files are hidden/skipped, so files and files-extract must rebuild.
            "feed_sha256": [record["sha256"] for record in options.known_good_feed_records],
            "hide": options.hide_known_good,
            "max_hash_bytes": options.known_good_max_hash_bytes,
        },
        extract={
            "enabled": options.extract_enabled,
            "dry_run": options.dry_run,
            "read_only": options.read_only,
            "max_extract_size_bytes": options.max_extract_size_bytes,
            "overwrite": options.overwrite,
        },
    )


def _run_artifacts_stage(
    input_root: InputRoot,
    options: RunOptions,
    state: StageState,
    proof: InputProof,
    bindings: Mapping[str, Mapping[str, str]],
) -> CollectedArtifacts:
    """Collect every provider of the profile and record one checkpoint per kind."""
    progress, paths = state.progress, state.paths
    # Artifact providers run first, in parallel on the scheduler's worker
    # pool, and each provider's output file is written the moment it
    # completes (collect_artifact_stages). The manifest stage afterwards only
    # assembles cached collections plus providers outside the profile.
    progress.begin_stage("artifacts")
    outputs: dict[str, Path] = {}
    payloads: dict[str, dict[str, object]] = {}
    results, scheduler_manifest = collect_artifact_stages(
        input_root,
        options.profile.artifacts_kinds,
        artifacts_dir=paths.artifacts_dir,
        resume=proof.resume,
        rule_set=options.rule_set,
        delta=(
            proof.delta_context
            if proof.delta_context is not None and proof.delta_context.artifacts_delta_enabled
            else None
        ),
        progress=progress,
        memory_check=state.record_memory_cap,
        collector_options=options.collector_options,
        reuse_bindings=bindings,
        # WHY: the fingerprint lists the first 5,000 evidence files; a cut list means more than that.
        evidence_entries=(
            count_entries(input_root.root_path)
            if as_mapping(proof.fingerprint.get("summary")).get("truncated") else 0
        ),
        memory_cap_bytes=options.effective_memory_cap,
    )
    write_result(scheduler_manifest, paths.scheduler)
    for kind in RUN_PROFILES[options.mode].artifacts_kinds:
        stage = f"artifacts-{kind}"
        if kind not in results:
            planned = state.planned_out(kind) or ("skipped", "")
            path = paths.artifact(kind)
            if planned == ("skipped", REASON_OPTION_OFF):
                # WHY: plan and receipt record the disabled option, but there is no collection checkpoint.
                payload = planned_out_artifact_payload(input_root, kind, artifact_records_path(path))
                write_result(payload, path)
                outputs[kind] = path
                payloads[kind] = payload
                continue
            state.checkpoint(stage, path, reused=False, planned=planned)
            continue
        payload, path, reused, delta_merged = results[kind]
        if reused:
            state.reused_outputs.add(stage)
            state.reused_decoder_history[stage] = output_decoder_history(payload)
        if delta_merged:
            state.delta_applied_outputs.add(stage)
            if payload.get("reused_decoder_history"):
                state.reused_decoder_history[stage] = payload["reused_decoder_history"]
        state.checkpoint(
            stage,
            path,
            reused=reused,
            delta_merged=delta_merged,
            planned=(
                "partial" if artifact_payload_count(payload) else "cancelled",
                str((progress.task_record(kind) or {}).get("reason") or ""),
            ) if artifact_payload_cancelled(payload) else None,
        )
        outputs[kind] = path
        payloads[kind] = payload
    parser_crash_ledger = build_parser_crash_isolation_ledger(
        artifact_payloads=payloads,
        scheduler_manifest=scheduler_manifest,
    )
    write_result(parser_crash_ledger, paths.parser_crash_ledger)
    state.finish("artifacts")
    return CollectedArtifacts(outputs, payloads, scheduler_manifest, parser_crash_ledger)


def _run_manifest_stage(
    input_root: InputRoot, options: RunOptions, state: StageState, artifacts: CollectedArtifacts, reuse: StageReuse
) -> dict[str, object]:
    progress, paths = state.progress, state.paths
    progress.begin_stage("manifest")
    payload, reused = load_or_build_json(
        paths.manifest,
        resume=reuse.resume and not partial_provider_kinds(progress.plan_snapshot()),
        required_keys=("providers",),
        reuse_binding=reuse.bindings["manifest"],
        producer=lambda: build_manifest(
            input_root,
            options.profile.keywords,
            progress=progress,
            artifact_payloads=artifacts.payloads,
            artifact_outputs=artifacts.outputs,
            records_dir=paths.artifacts_dir,
        ),
    )
    # Every provider row is now a summary pointing at its per-kind JSONL;
    # nothing later in the run needs memoized provider collections.
    clear_collect_cache()
    if reused:
        state.reused_outputs.add("manifest")
        progress.mark_unfinished_reused()
    else:
        # Built after a cancelled/skipped provider: never reused by a later --resume.
        mark_inputs_partial(payload, partial_provider_kinds(progress.plan_snapshot()))
    write_result(payload, paths.manifest)
    state.checkpoint("manifest", paths.manifest, reused=reused)
    state.finish("manifest")
    return payload


def _run_docs_stage(
    scan_input_root: InputRoot,
    options: RunOptions,
    state: StageState,
    manifest_payload: Mapping[str, object],
    reuse: StageReuse,
) -> dict[str, object]:
    """Search the documents below the scan root and spool their text for the persist stage."""
    progress, paths = state.progress, state.paths
    # docs.json carries only per-provider counts; the full artifact rows live
    # in manifest.json and artifacts/rapidtriage-artifacts-<kind>.json.
    manifest_summary = build_manifest_summary(manifest_payload)
    progress.begin_stage("docs")
    # The docs stage spools each document's extracted text for the persist
    # step's case DB (documents are not extracted twice); a stale spool from
    # an interrupted run is dropped first.
    paths.docs_text_spool.unlink(missing_ok=True)

    def report_docs(documents: int, message: str) -> None:
        progress.task_progress("docs", rows=documents, message=message)

    def search(**sink: Callable[..., None]) -> dict[str, object]:
        return run_docs_search(
            scan_input_root,
            options.profile.keywords,
            limit=options.scan_limit,
            rule_set=options.rule_set,
            manifest=manifest_payload,
            on_progress=report_docs,
            **sink,
        )

    def produce() -> dict[str, object]:
        if not options.case_db:
            return search()
        with DocumentTextSpool(paths.docs_text_spool) as spool:
            return search(text_sink=spool.write)

    planned = state.planned_out("docs")
    if planned is not None:
        payload = planned_out_docs_payload(
            scan_input_root,
            options.profile.keywords,
            manifest=manifest_payload,
            status=planned[0],
            reason=planned[1],
        )
        reused = False
    else:
        payload, reused = load_or_build_json(
            paths.docs,
            resume=reuse.resume,
            expected_command="docs",
            required_keys=("summary", "results"),
            reuse_binding=reuse.bindings["docs"],
            producer=lambda: state.run_cancellable("docs", produce, _read_document_count),
        )
        planned = _plan_status(payload)
    if reused:
        state.reused_outputs.add("docs")
    else:
        # WHY: runs up to 2026-12-25 could write this word index; one left in the folder would pass as evidence of the documents read now.
        (paths.output_dir / "rapidtriage-docs-index.json").unlink(missing_ok=True)
    state.checkpoint("docs", paths.docs, reused=reused, planned=planned)
    payload["manifest"] = manifest_summary
    payload["scan_scope_root"] = str(scan_input_root.root_path)
    state.finish_cancellable("docs", payload, _read_document_count(payload))
    return payload


def _plan_status(payload: Mapping[str, object]) -> tuple[str, str] | None:
    """``(status, reason)`` of a stage output the run plan emptied or cut short."""
    status = payload.get("plan_status")
    return (str(status), str(payload.get("plan_reason") or "")) if status else None


def _read_document_count(payload: Mapping[str, object]) -> int:
    summary = payload["summary"]
    return int(summary["candidate_count"]) - int(summary.get("unread_document_count") or 0)


def _listed_file_count(payload: Mapping[str, object]) -> int:
    return len(payload["candidates"]) + len(payload.get("inventory") or ())


def _event_count(payload: Mapping[str, object]) -> int:
    return len(payload["events"])


def _run_files_stage(
    input_root: InputRoot,
    scan_input_root: InputRoot,
    options: RunOptions,
    state: StageState,
    proof: InputProof,
    reuse: StageReuse,
    inventory_spool: RowSpool,
) -> tuple[dict[str, object], bool]:
    """The files payload, and whether its duplicate-text profile comes from an earlier run."""
    paths, profile = state.paths, options.profile
    binding = reuse.bindings["files"]
    state.progress.begin_stage("files")

    planned = state.planned_out("files")
    payload: dict[str, object] | None = None
    reused = profile_reused = False
    if planned is not None:
        payload = planned_out_files_payload(scan_input_root, status=planned[0], reason=planned[1])
    elif proof.delta_context is not None and proof.delta_context.files_delta_enabled:
        payload, profile_reused = _merge_files_delta(input_root, options, state, proof, binding)
    if payload is None:
        payload, reused = load_or_build_json(
            paths.files,
            resume=reuse.resume and options.known_good_unset,
            expected_command="files",
            required_keys=("summary", "candidates"),
            reuse_binding=binding,
            producer=lambda: state.run_cancellable(
                "files",
                lambda: run_files_scan(
                    scan_input_root,
                    categories=profile.file_scan_categories,
                    path_contains=profile.file_scan_path_contains or None,
                    keep_deleted_files=profile.file_scan_keeps_deleted,
                    limit=options.scan_limit,
                    rule_set=options.rule_set,
                    known_good_hash_feeds=options.known_good_hash_feeds,
                    known_good_feed_records=options.known_good_feed_records,
                    hide_known_good=options.hide_known_good,
                    known_good_max_hash_bytes=options.known_good_max_hash_bytes,
                    inventory_all_files=profile.inventory_all_files,
                    inventory_spool=inventory_spool,
                ),
                _listed_file_count,
            ),
        )
    planned = _plan_status(payload)
    if reused:
        qualify_legacy_delta_report(payload, binding["input_fingerprint"])
        state.reused_outputs.add("files")
        profile_reused = True
    state.checkpoint(
        "files",
        paths.files,
        reused=reused,
        delta_merged="files" in state.delta_applied_outputs,
        planned=planned,
    )
    payload["scan_scope_root"] = str(scan_input_root.root_path)
    state.finish_cancellable("files", payload, _listed_file_count(payload))
    return payload, profile_reused


def _merge_files_delta(
    input_root: InputRoot, options: RunOptions, state: StageState, proof: InputProof, binding: Mapping[str, str]
) -> tuple[dict[str, object] | None, bool]:
    """The previous files payload with the changed paths rescanned (``None`` when it cannot be reused)."""
    context = proof.delta_context
    assert context is not None
    previous = load_reusable_json(
        state.paths.files,
        expected_command="files",
        required_keys=("summary", "candidates"),
        reuse_binding=context.previous_binding(binding),
    )
    if previous is None or (options.profile.inventory_all_files and not isinstance(previous.get("inventory"), list)):
        return None, False
    if not exclusions_recoverable(previous):
        return None, False
    rescanned = (
        state.run_cancellable(
            "files",
            lambda: run_files_scan(
                derive_child_input_root(input_root, context.scope_root),
                report_root=context.source_root,
                inventory_all_files=options.profile.inventory_all_files,
                categories=options.profile.file_scan_categories,
                path_contains=options.profile.file_scan_path_contains or None,
                keep_deleted_files=options.profile.file_scan_keeps_deleted,
                limit=options.scan_limit,
                rule_set=options.rule_set,
            ),
            _listed_file_count,
        )
        if context.scope_file_count
        else None
    )
    if rescanned is not None and not exclusions_recoverable(rescanned):
        return None, False
    payload = merge_delta_files_payload(
        previous,
        rescanned,
        delta=context,
        current_fingerprint=binding["input_fingerprint"],
    )
    if not payload.get("plan_status"):
        if not refresh_duplicate_groups(payload, context.source_root):
            return None, False
        refresh_exclusions(payload, previous)
    payload["stage_reuse"] = dict(binding)
    if payload.get("plan_status"):
        mark_stage_cancelled(payload, str(payload.get("plan_reason") or ""), kept_rows=_listed_file_count(payload))
    state.delta_applied_outputs.add("files")
    return payload, rescanned is None


def _run_carve_stage(
    scan_input_root: InputRoot, options: RunOptions, state: StageState
) -> tuple[dict[str, object] | None, dict[str, object] | None]:
    """``(carve payload, step row)``; the step row only when the plan left carving out."""
    paths = state.paths
    planned = state.planned_out("carve")
    if planned is not None:
        return None, planned_out_step("carve", status=planned[0], reason=planned[1])
    state.progress.begin_stage("carve")
    # Opt-in bounded carving over the same scan root. The carve stage
    # keeps its own checkpoint so --resume continues mid-scan rather
    # than re-running completed sources.
    try:
        payload = run_bounded_carving(
            scan_input_root,
            paths.carve.parent,
            resume=options.resume,
        )
    except CarvingError as exc:
        raise RunModeError(f"carve stage failed: {exc}") from exc
    partial = payload["status"] == "partial"
    reason = "카빙 중 입출력 오류" if partial else None
    state.checkpoint("carve", paths.carve, reused=False, planned=("partial", reason) if partial else None)
    state.finish("carve", {
        "status": "partial" if partial else "completed",
        "artifact_count": payload["summary"]["candidate_count"],
        "output": {"path": str(paths.carve.relative_to(paths.output_dir))},
        "reason": reason,
    })
    return payload, None


def _copies_match(cached: Mapping[str, object], directory: Path, count: int) -> bool:
    summary = as_mapping(cached.get("summary"))
    entries = cached.get("entries")
    if summary.get("input_count") != count or not isinstance(entries, list) or len(entries) != summary.get("extracted_count"):
        return False
    try:
        root = directory.resolve()
        for entry in entries:
            if not isinstance(entry, Mapping) or not isinstance(entry.get("extracted_path"), str):
                return False
            path = Path(entry["extracted_path"]).resolve()
            if not path.is_relative_to(root) or not path.is_file() or path.stat().st_size != entry.get("size"):
                return False
            if compute_sha256(path) != entry.get("sha256"):
                return False
    except (OSError, RuntimeError, ValueError):
        return False
    return True


def _run_extract_stage(
    options: RunOptions,
    state: StageState,
    docs_payload: dict[str, object],
    files_payload: dict[str, object],
    reuse: StageReuse,
) -> tuple[dict[str, object], dict[str, object]]:
    """Copy the selected documents and files out (opt-in); the two extract manifests.

    Each of ``docs-extract`` and ``files-extract`` runs unless the plan left it out. A manifest that is written
    again (not reused) first moves the copies an earlier run left beside its folder, so the new manifest lists
    every copy in the folder with its digest. Without extraction, an earlier folder that cannot be moved stays as it
    is, with its manifest, and the placeholder says so.
    """
    paths = state.paths
    state.progress.begin_stage("extract")
    kept_earlier: set[Path] = set()

    def extract(
        stage: str,
        source: Path,
        payload: dict[str, object],
        directory: Path,
        manifest: Path,
        source_command: str,
        **selection: Sequence[str],
    ) -> dict[str, object]:
        if not options.extract_enabled or state.planned_out(stage) is not None:
            # Extraction is opt-in: write manifest-shaped placeholders so output
            # paths stay present and downstream summary/report consumers see the
            # same keys with zero counts — only the copy+hash work is skipped.
            placeholder = build_disabled_extract_payload(source, directory, source_command=source_command)
            try:
                _set_aside_earlier_copies(directory, manifest)
            except RunModeError as exc:
                kept_earlier.add(manifest)
                placeholder["warnings"] = [
                    f"이전 실행이 추출한 사본 폴더를 옮기지 못해({exc.__cause__}) 그 폴더와 목록을 그대로 두었습니다. "
                    f"그 목록은 이전 실행의 것입니다: {directory}"
                ]
            return placeholder

        def produce() -> dict[str, object]:
            _set_aside_earlier_copies(directory, manifest)
            return run_extract(
                source,
                directory,
                dry_run=options.dry_run,
                read_only=options.read_only,
                max_extract_size_bytes=options.max_extract_size_bytes,
                max_file_count=options.max_file_count,
                overwrite=options.overwrite,
                reserved_outputs=(manifest,),
                payload=payload,
                **selection,
            )

        complete = not cancelled_stage_names({source_command: payload})
        count = len(payload["candidates" if source_command == "files" else "results"])
        extracted, reused = load_or_build_json(
            manifest,
            resume=reuse.resume and complete,
            valid=lambda cached: _copies_match(cached, directory, count),
            expected_command="extract",
            required_keys=("summary", "entries", "skipped"),
            reuse_binding=reuse.bindings[stage] if complete else None,
            # WHY: a second copy over existing files is skipped, which would lose the recorded digests of the evidence
            # copies; the run summary names the build that selected them.
            same_producer=False,
            producer=produce,
        )
        if reused:
            state.reused_outputs.add(stage)
        state.checkpoint(stage, manifest, reused=reused)
        return extracted

    docs_extract = extract(
        "docs-extract", paths.docs, docs_payload, paths.docs_extract_dir, paths.docs_extract_manifest, "docs",
        kinds=options.profile.docs_extract_kinds,
    )
    # WHY: the digests of the evidence copies are on disk before the next step can fail.
    if paths.docs_extract_manifest not in kept_earlier:
        write_result(docs_extract, paths.docs_extract_manifest)
    files_extract = extract(
        "files-extract", paths.files, files_payload, paths.files_extract_dir, paths.files_extract_manifest, "files",
        categories=options.profile.file_extract_categories,
    )
    if paths.files_extract_manifest not in kept_earlier:
        write_result(files_extract, paths.files_extract_manifest)
    state.finish("extract")
    return docs_extract, files_extract


def _set_aside_earlier_copies(directory: Path, manifest: Path) -> None:
    """Move ``directory`` to ``<name>-previous-<n>`` when it holds anything besides ``manifest``.

    The moved manifest is rewritten to name the moved copies (``output_dir``, each ``extracted_path``) and records
    ``moved_from``/``moved_to``: the original paths hold the new run's copies.
    """
    if not directory.is_dir() or all(child == manifest for child in directory.iterdir()):
        return
    aside = next(
        path
        for number in itertools.count(1)
        if not (path := directory.with_name(f"{directory.name}-previous-{number}")).exists()
    )
    # WHY: written before the folder moves, so that a full disk leaves the evidence copies and their manifest together.
    rewritten = directory / f".{manifest.name}.moved"
    try:
        payload = _moved_manifest(directory, manifest, aside)
        if payload is not None:
            write_result(payload, rewritten)
        directory.rename(aside)
    except OSError as exc:
        rewritten.unlink(missing_ok=True)
        raise RunModeError(
            f"이전 실행이 추출한 사본 폴더를 옮기지 못해 추출하지 않았습니다({exc}). "
            f"폴더를 사용 중인 프로그램을 닫거나 다른 출력 폴더를 지정하세요: {directory}"
        ) from exc
    if payload is not None:
        (aside / rewritten.name).replace(aside / manifest.name)


def _moved_manifest(directory: Path, manifest: Path, aside: Path) -> dict[str, object] | None:
    """The manifest of ``directory`` as it reads after the move to ``aside``; ``None`` without a readable one."""
    try:
        payload = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    for entry in payload.get("entries") or ():
        if isinstance(entry, dict) and isinstance(entry.get("relative_path"), str):
            entry["extracted_path"] = str(aside / entry["relative_path"])
    payload.update(output_dir=str(aside), moved_from=str(directory), moved_to=str(aside))
    return payload


def _run_timeline_stage(
    input_root: InputRoot,
    options: RunOptions,
    state: StageState,
    artifacts: CollectedArtifacts,
    docs_payload: dict[str, object],
    files_payload: dict[str, object],
    reuse: StageReuse,
    *,
    input_fingerprint: Mapping[str, object],
    run_started_at: dt.datetime,
) -> tuple[dict[str, object], list[str]]:
    """The timeline payload, and the providers and stages whose rows are incomplete for the later stages."""
    paths = state.paths
    state.progress.begin_stage("timeline")
    reference_time, reference_basis = timeline_reference_time(
        input_fingerprint, run_started_at, files_payload, input_kind=input_root.kind
    )

    planned = state.planned_out("timeline")
    # WHY: this output is evidence built from the provider rows and the docs/files rows; it names every incomplete one.
    partial_kinds = [
        *partial_provider_kinds(state.progress.plan_snapshot()),
        *cancelled_stage_names({"docs": docs_payload, "files": files_payload}),
    ]
    with EventSpool(paths.timeline_spool) as spool:
        if planned is not None:
            payload, reused = planned_out_timeline_payload(input_root, status=planned[0], reason=planned[1]), False
        else:
            payload, reused = load_or_build_json(
                paths.timeline,
                resume=reuse.resume and not partial_kinds,
                expected_command="timeline",
                required_keys=("summary", "events"),
                reuse_binding=reuse.bindings["timeline"],
                producer=lambda: state.run_cancellable(
                    "timeline",
                    lambda: run_timeline(
                        root=input_root.root_path,
                        input_kind=input_root.kind,
                        files_inputs=[paths.files],
                        docs_inputs=[paths.docs],
                        artifacts_inputs=list(artifacts.outputs.values()),
                        rule_set=options.rule_set,
                        reference_time=reference_time,
                        reference_basis=reference_basis,
                        input_payloads={
                            str(paths.files.expanduser().resolve()): files_payload,
                            str(paths.docs.expanduser().resolve()): docs_payload,
                            **{
                                str(path.expanduser().resolve()): artifacts.payloads[kind]
                                for kind, path in artifacts.outputs.items()
                            },
                        },
                        spool=spool,
                    ),
                    _event_count,
                ),
            )
            if reused:
                state.reused_outputs.add("timeline")
            mark_inputs_partial(payload, partial_kinds)
            planned = _plan_status(payload)
        partial_kinds = [*partial_kinds, *cancelled_stage_names({"timeline": payload})]
        state.checkpoint("timeline", paths.timeline, reused=reused, planned=planned)
        write_timeline_result(payload, paths.timeline)
        payload["events"] = StoredArray(paths.timeline, "events", _event_count(payload))
    write_timeline_report(payload, paths.timeline_report)
    state.finish_cancellable("timeline", payload, _event_count(payload))
    return payload, partial_kinds


def _run_indicators_stage(
    options: RunOptions,
    state: StageState,
    stage_outputs: Mapping[str, Path],
    partial_kinds: Sequence[str],
    reuse: StageReuse,
    *,
    output_payloads: Mapping[str, dict[str, object]],
) -> dict[str, object]:
    paths = state.paths
    state.progress.begin_stage("indicators")

    planned = state.planned_out("indicators")
    if planned is not None:
        payload, reused = planned_out_indicators_payload(status=planned[0], reason=planned[1]), False
    else:
        with state.reporting("indicators"):
            payload, reused = load_or_build_json(
                paths.indicators,
                resume=reuse.resume and not partial_kinds,
                expected_command="indicators",
                required_keys=("summary", "indicators"),
                reuse_binding=reuse.bindings["indicators"],
                producer=lambda: build_indicator_summary(
                    {"outputs": {key: str(path) for key, path in stage_outputs.items()}},
                    rule_set=options.rule_set,
                    # Uncapped in a run (parser-quality r2): the CLI ``indicators
                    # --limit`` caps explicitly; the cap policy is disclosed.
                    max_indicators=RUN_MAX_INDICATORS,
                    output_payloads=output_payloads,
                ),
            )
        if reused:
            state.reused_outputs.add("indicators")
        mark_inputs_partial(payload, partial_kinds)
    state.checkpoint("indicators", paths.indicators, reused=reused, planned=planned)
    write_result(payload, paths.indicators)
    state.finish("indicators")
    return payload


def _run_persist_stage(
    input_root: InputRoot,
    options: RunOptions,
    state: StageState,
    proof: InputProof,
    stage_outputs: Mapping[str, Path],
    partial_kinds: Sequence[str],
    *,
    expected_rows: Mapping[str, int],
) -> dict[str, object]:
    """Build the run-local case DB; its record, also when it was skipped or failed."""
    progress, paths = state.progress, state.paths
    # persist: build the run-local case DB (SQLite FTS5) that unified search
    # queries instead of rescanning every output. A failure leaves the run
    # completed and searchable through the bounded scan backend.
    progress.begin_stage("persist")
    planned = state.planned_out("persist") if options.case_db else None
    if planned is not None:
        paths.docs_text_spool.unlink(missing_ok=True)
        record = skipped_case_db_record(f"run plan: {planned[0]} ({planned[1]})")
        record["plan_status"] = planned[0]
        record["plan_reason"] = planned[1]
    elif options.case_db:
        record = build_run_case_db(
            paths.output_dir,
            {**stage_outputs, "indicators": paths.indicators},
            root=str(input_root.root_path),
            run_id=progress.run_id,
            input_fingerprint=str(proof.fingerprint["fingerprint"]),
            same_evidence=not proof.changed,
            docs_reused="docs" in state.reused_outputs,
            source={"type": input_root.kind, "analysis_root": str(input_root.root_path)},
            docs_text_spool=paths.docs_text_spool,
            on_progress=lambda rows, message: progress.task_progress("persist", rows=rows, message=message),
            expected_rows=expected_rows,
        )
    else:
        paths.docs_text_spool.unlink(missing_ok=True)
        record = skipped_case_db_record("disabled by --no-case-db")
    if record.get("status") == "completed":
        if partial_kinds:
            record["inputs_partial"] = True
            record["partial_kinds"] = list(partial_kinds)
        reused = bool(record.get("reused"))
        if reused:
            state.reused_outputs.add("persist")
        state.checkpoint("persist", paths.case_db, reused=reused)
    elif planned is not None:
        state.checkpoint("persist", paths.case_db, reused=False, planned=planned)
    state.finish(
        "persist",
        {
            key: record[key]
            for key in ("started_at", "status", "search_backend", "counts", "elapsed_seconds", "error", "reason")
            if key in record
        },
    )
    return record


def _run_analysis_stage(
    stage: str,
    analyse: Callable[..., dict[str, object]],
    state: StageState,
    artifacts: CollectedArtifacts,
    files_payload: Mapping[str, object],
    *,
    details: Sequence[str],
) -> dict[str, object]:
    """Step row of an analysis over the run's outputs; ``details`` names its fields the progress entry keeps."""
    state.progress.begin_stage(stage)
    planned = state.planned_out(stage)
    if planned is not None:
        step = planned_out_step(stage, status=planned[0], reason=planned[1])
    else:
        with state.reporting(stage):
            step = analyse(
                state.paths.output_dir,
                artifact_outputs=artifacts.outputs,
                artifact_payloads=artifacts.payloads,
                files_path=state.paths.files,
                files_payload=files_payload,
            )
    record = {key: step[key] for key in details if key in step}
    if step.get("status") == "failed_isolated":
        record["error"] = " ".join(str(message) for message in step.get("warning_messages") or [])
    state.finish(stage, record)
    return step

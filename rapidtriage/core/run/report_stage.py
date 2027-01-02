"""The report stage: run summary, Markdown report, sidecar manifests and the run audit."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from ...artifacts.media import MEDIA_HASH_ALGORITHMS_BY_PROFILE
from .. import collection_index
from ..artifacts import media_hash_audit_files
from ..audit import describe_file, write_audit_record
from ..case_db.output_contents import output_contents, outputs_id
from ..docs import write_result
from ..evidence_state import FILES_METHOD, EvidenceState, evidence_content
from ..evidence_text import PLAIN_ERRORS
from ..files import MOBILE_INNER_DIR_NAME, MOBILE_INNER_INDEX_NAME
from ..files.recorded_times import FILE_TIME_PARSER_VERSION
from ..input_root import InputRoot
from ..mediascan_engine import execution_outcome as mediascan_execution_outcome
from ..mediascan_engine import receipt_builds
from ..merged_results import end_reading_again
from .checkpoints import write_run_checkpoints
from .columnar_sidecar import (
    COLUMNAR_ARTIFACTS_SIDECAR_NAME,
    build_columnar_artifacts_sidecar,
)
from .constants import PARALLEL_PARSER_SCHEDULER_GAP_ID
from .feed_archive import FEED_CHANGED_NOTE, verified_feed_outputs
from .input_preparation import ImageExtraction, image_metadata_output
from .input_proof import InputProof
from .memory import memory_cap_source
from .persist import run_before_resume
from .plan import REASON_UNREAD
from .preview_sandbox import build_preview_sandbox_run_policy_manifest
from .progress import RUN_PROGRESS_FILE_NAME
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
from .source import build_run_source_record, unread_evidence_note
from .sqlite_fts import build_sqlite_fts_run_optimization_manifest
from .stage_reuse import artifact_records_path
from .stage_state import RunOptions, RunPaths, StageState
from .summary import build_run_summary


@dataclass(frozen=True)
class StageResults:
    """The payloads the earlier stages produced."""

    manifest: Mapping[str, object]
    docs: dict[str, object]
    files: dict[str, object]
    carve: Mapping[str, object] | None
    docs_extract: dict[str, object]
    files_extract: dict[str, object]
    artifact_outputs: Mapping[str, Path]
    artifacts: Mapping[str, dict[str, object]]
    artifact_scheduler: Mapping[str, object]
    parser_crash_ledger: Mapping[str, object]
    timeline: dict[str, object]
    indicators: dict[str, object]
    case_db_record: Mapping[str, object]
    evidence_state: EvidenceState
    extra_steps: Sequence[Mapping[str, object]]


def run_report_stage(
    input_root: InputRoot,
    scan_input_root: InputRoot,
    image_result: ImageExtraction | None,
    *,
    options: RunOptions,
    state: StageState,
    proof: InputProof,
    results: StageResults,
    memory_cap_stage_checks: list[dict[str, object]],
    live_output: bool,
) -> dict[str, object]:
    """Write the summary, report and audit of the finished stages and return the summary payload."""
    paths = state.paths
    state.progress.begin_stage("report")
    write_run_checkpoints(
        paths.checkpoints,
        output_dir=paths.output_dir,
        input_fingerprint=proof.fingerprint,
        resume_requested=options.resume,
        resume_effective=proof.resume,
        resume_disabled_reason=proof.resume_disabled_reason,
        checkpoints=state.checkpoints,
    )
    outputs = _run_outputs(paths, image_result, results)
    preview_sandbox_policy = build_preview_sandbox_run_policy_manifest(outputs=outputs)
    write_result(preview_sandbox_policy, paths.preview_sandbox_policy)
    sqlite_fts_optimization = build_sqlite_fts_run_optimization_manifest(outputs=outputs)
    write_result(sqlite_fts_optimization, paths.sqlite_fts_optimization)
    if options.columnar_store:
        columnar_sidecar = build_columnar_artifacts_sidecar(outputs=outputs, output_dir=paths.output_dir)
        write_result(columnar_sidecar, paths.output_dir / COLUMNAR_ARTIFACTS_SIDECAR_NAME)
        if columnar_sidecar.get("parquet_path"):
            outputs["columnar_artifacts"] = Path(str(columnar_sidecar["parquet_path"]))
        if columnar_sidecar.get("jsonl_path"):
            outputs["columnar_artifacts_jsonl"] = Path(str(columnar_sidecar["jsonl_path"]))
    if unread_evidence_note(image_result):
        state.progress.task_lost_results("image-extract", REASON_UNREAD)
    final_plan = state.progress.finalize_plan()
    summary_payload = build_run_summary(
        root=input_root.root_path,
        output_dir=paths.output_dir,
        profile=options.profile,
        manifest_payload=results.manifest,
        docs_payload=results.docs,
        files_payload=results.files,
        docs_extract_payload=results.docs_extract,
        files_extract_payload=results.files_extract,
        artifact_payloads=results.artifacts,
        timeline_payload=results.timeline,
        indicators_payload=results.indicators,
        outputs=outputs,
        safety={
            **_safety_settings(options, state, proof, results, final_plan),
            "input_fingerprint": proof.fingerprint,
            "artifact_scheduler": {
                "strategy": "parallel-threaded-deterministic-output",
                "max_workers": artifact_scheduler_workers(options.profile.artifacts_kinds),
                "scheduled_count": len(options.profile.artifacts_kinds),
                "commercial_gap_ids": [PARALLEL_PARSER_SCHEDULER_GAP_ID],
                "manifest": results.artifact_scheduler,
                "assessment": parallel_parser_scheduler_assessment(
                    options.profile.artifacts_kinds,
                    scheduler_manifest=results.artifact_scheduler,
                ),
            },
            "parser_crash_isolation_ledger": results.parser_crash_ledger,
            "memory_cap_stage_checks": memory_cap_stage_checks,
            "preview_sandbox_policy": preview_sandbox_policy,
            "sqlite_fts_optimization": sqlite_fts_optimization,
        },
        rule_set=options.rule_set,
        source={**build_run_source_record(input_root, image_result=image_result, outputs=outputs), "file_times": FILE_TIME_PARSER_VERSION},
        extra_steps=results.extra_steps,
        plan=final_plan,
        case_db_record=results.case_db_record,
        unread_partitions=options.unread_partitions,
    )
    if changes := collection_index.collection_errors():
        summary_payload["collection_errors"] = changes
    if proof.restart_notice:
        summary_payload["disclosures"]["resume_restarted"] = proof.restart_notice
    if proof.replay_comparison:
        summary_payload["replay_input_comparison"] = proof.replay_comparison
    summary_payload["evidence_state"] = {
        **FILES_METHOD,
        **results.evidence_state.record(), "files": options.evidence_state.digest if results.evidence_state.digest else "", "outputs_id": outputs_id(output_contents(outputs)),
        # WHY: evidence: nothing wrote to the evidence during the run, so the hashes made at its start hold for all it read.
        "content": evidence_content(proof.fingerprint, summary_payload["source"]) if results.evidence_state.digest else "",
    }
    summary_payload["audit"] = str(paths.audit)
    summary_payload["search_backend"] = str(results.case_db_record["search_backend"])
    summary_payload["case_db"] = dict(results.case_db_record)
    if options.resume and results.case_db_record.get("status") != "completed":
        # WHY: the case DB still holds the review marks of the evidence under the run's earlier case and folder. This summary
        # replaces the one that names them, and the next resume finds them by it.
        before = run_before_resume(paths.output_dir)
        summary_payload["case_db"].update(before.pop("case_db", {}))
        summary_payload.update(before)
    if results.carve is not None:
        if other_builds := results.carve["resume"].get("other_builds"):
            summary_payload["disclosures"]["reused_from_other_builds"]["carve"] = other_builds
        summary_payload["carving"] = {
            "enabled": True,
            "status": results.carve["status"],
            "output": str(paths.carve),
            "skipped": results.carve["skipped"],
            "search_coverage": results.carve["search_coverage"],
            "partly_searched": results.carve["partly_searched"],
            "skipped_links": results.carve["skipped_links"],
            **{key: value for key in ("restarted", "read_again") if (value := results.carve["resume"].get(key))},
            "summary": results.carve.get("summary", {}),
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
        write_result(dict(memory_cap_manifest), paths.memory_cap_ledger)
    # WHY: function-local, because the report reads the plan of this package to word what the artifact steps left out.
    from ..run_report import build_run_report

    paths.report.write_text(
        build_run_report(
            summary_payload,
            docs_payload=results.docs,
            docs_extract_payload=results.docs_extract,
            files_extract_payload=results.files_extract,
            timeline_payload=results.timeline,
            indicators_payload=results.indicators,
        ),
        encoding="utf-8",
        errors=PLAIN_ERRORS,
    )
    write_result(summary_payload, paths.summary)
    end_reading_again(paths.output_dir)
    _write_run_audit(
        input_root, scan_input_root, image_result,
        options=options, state=state, proof=proof, results=results, outputs=outputs,
        final_plan=final_plan, live_output=live_output,
    )
    return summary_payload


def _run_outputs(paths: RunPaths, image_result: ImageExtraction | None, results: StageResults) -> dict[str, Path]:
    """The run's named output files, as the summary lists them."""
    outputs = {
        "fingerprint": paths.fingerprint,
        "checkpoints": paths.checkpoints,
        "parser_scheduler": paths.scheduler,
        "parser_crash_isolation": paths.parser_crash_ledger,
        "memory_cap_enforcement": paths.memory_cap_ledger,
        "preview_sandbox_policy": paths.preview_sandbox_policy,
        "sqlite_fts_optimization": paths.sqlite_fts_optimization,
        "manifest": paths.manifest,
        "docs": paths.docs,
        "files": paths.files,
        "docs_extract_manifest": paths.docs_extract_manifest,
        "files_extract_manifest": paths.files_extract_manifest,
        "timeline": paths.timeline,
        "timeline_report": paths.timeline_report,
        "indicators": paths.indicators,
        **{f"artifacts_{kind}": path for kind, path in results.artifact_outputs.items()},
        "summary": paths.summary,
        "report": paths.report,
        "plan": paths.plan,
    }
    case_db_status = results.case_db_record.get("status")
    if case_db_status == "completed":
        outputs["case_db"] = paths.case_db
    elif results.case_db_record.get("previous_database_kept") and paths.case_db.is_file():
        outputs["previous_case_db"] = paths.case_db
    if results.carve is not None:
        outputs["carve"] = paths.carve
    mobile_inner_index = paths.output_dir / MOBILE_INNER_DIR_NAME / MOBILE_INNER_INDEX_NAME
    if mobile_inner_index.is_file():
        # R6 S2: index of the adb inner-database copies (label_ko "해제 사본, 증거 아님").
        outputs["mobile_inner_copies"] = mobile_inner_index
    if image_result is not None:
        image_metadata = image_metadata_output(image_result, paths.output_dir)
        outputs = {image_metadata.name: image_metadata.path, **outputs}
    return outputs


def _safety_settings(
    options: RunOptions,
    state: StageState,
    proof: InputProof,
    results: StageResults,
    final_plan: Mapping[str, object] | None,
) -> dict[str, object]:
    """The settings part of the summary's ``safety`` block."""
    return {
        "dry_run": options.dry_run,
        "read_only": options.read_only,
        "max_extract_size_bytes": options.max_extract_size_bytes,
        "max_file_count": options.max_file_count,
        "memory_cap_bytes": options.effective_memory_cap,
        "memory_cap_source": memory_cap_source(options.memory_cap_bytes),
        "media_hash_profile": options.collector_options["media-image"]["media_hash_profile"],
        "overwrite": options.overwrite,
        "resume": options.resume,
        "extract": options.extract_enabled,
        "read_image_on_demand": options.read_image_on_demand,
        "resume_effective": proof.resume,
        "resume_disabled_reason": proof.resume_disabled_reason,
        "known_good_hash_feeds": [str(path) for path in options.known_good_hash_feeds],
        "hide_known_good": options.hide_known_good,
        "known_good_max_hash_bytes": options.known_good_max_hash_bytes,
        "skip_groups": list(options.skip_groups),
        "skip_tasks": list(options.skip_tasks),
        **({} if options.keywords is None else {"keywords": list(options.keywords)}),
        "memory_residue": final_plan["options"]["memory_residue"],
        "reused_outputs": sorted(state.reused_outputs),
    }


def _write_run_audit(
    input_root: InputRoot,
    scan_input_root: InputRoot,
    image_result: ImageExtraction | None,
    *,
    options: RunOptions,
    state: StageState,
    proof: InputProof,
    results: StageResults,
    outputs: Mapping[str, Path],
    final_plan: Mapping[str, object] | None,
    live_output: bool,
) -> None:
    """Record the inputs, options and every output's hash; fail when a known-good feed changed meanwhile."""
    paths, rule_set = state.paths, options.rule_set
    listed_outputs = _labelled_outputs(
        paths, image_result, results, outputs,
        columnar_store=options.columnar_store,
    )
    approved_image_identity = (options.approved_inputs or {}).get(str(image_result.source_path)) if image_result else None
    rule_record = rule_set.source_record if rule_set else None
    audit_payload = write_audit_record(
        paths.audit,
        command="run",
        media_hash_files=media_hash_audit_files(
            results.artifacts.get("media-image", {}),
            payload_path=results.artifact_outputs.get("media-image"),
            reused="artifacts-media-image" in state.reused_outputs,
        ),
        options=_audit_options(
            input_root, scan_input_root, image_result,
            options=options, state=state, proof=proof, results=results, final_plan=final_plan, live_output=live_output,
        ),
        input_root=input_root,
        notes=[
            *plan_audit_notes(final_plan),
            *short_read_audit_notes(results.artifacts),
            AUDIT_OUTPUT_SNAPSHOT_NOTE,
        ],
        input_records=[
            *([describe_file(image_result.source_path, label="image-source", expected=approved_image_identity)]
              if image_result and approved_image_identity else []),
            *[{k: record[k] for k in ("label", "path", "sha256", "size", "modified_at")}
              for record in options.known_good_feed_records if record["archived_copy"]],
            *([rule_record] if rule_record else []),
        ],
        input_files=[
            *([("image-source", image_result.source_path)] if image_result and not approved_image_identity else []),
            *([("rules", Path(str(rule_set.path)))] if rule_set and rule_set.path and not rule_record else []),
        ],
        verify_outputs=lambda: verified_feed_outputs(options.known_good_feed_records, options.feed_identities),
        output_files=audited_run_outputs(
            paths.output_dir,
            listed_outputs,
            live_files=(
                paths.audit, paths.output_dir / RUN_PROGRESS_FILE_NAME,
                *(Path(str(row["archived_copy"])) for row in options.known_good_feed_records),
            ),
        ),
    )
    # The receipt names what the run classified with (the archived feed bytes) and, in
    # its notes, any feed original that changed meanwhile; such a run is not reported
    # as completed against a feed revision that no longer exists.
    feed_changes = [note for note in audit_payload["provenance"]["notes"] if note.startswith(FEED_CHANGED_NOTE)]
    if feed_changes:
        raise OSError("; ".join(feed_changes))


def _labelled_outputs(
    paths: RunPaths,
    image_result: ImageExtraction | None,
    results: StageResults,
    outputs: Mapping[str, Path],
    *,
    columnar_store: bool,
) -> list[tuple[str, Path]]:
    """Every output a stage wrote with its audit label; the audit adds the rest of the folder itself."""
    labelled: list[tuple[str, Path]] = [
        ("run-fingerprint", paths.fingerprint),
        ("run-checkpoints", paths.checkpoints),
    ]
    if "case_db" in outputs:
        labelled.append(("case-db", paths.case_db))
    if columnar_store:
        labelled.append(("columnar-artifacts-sidecar", paths.output_dir / COLUMNAR_ARTIFACTS_SIDECAR_NAME))
    if "columnar_artifacts" in outputs:
        labelled.append(("columnar-artifacts-parquet", outputs["columnar_artifacts"]))
    if "columnar_artifacts_jsonl" in outputs:
        labelled.append(("columnar-artifacts-jsonl", outputs["columnar_artifacts_jsonl"]))
    if image_result is not None:
        image_metadata = image_metadata_output(image_result, paths.output_dir)
        labelled.append((image_metadata.label, image_metadata.path))
    return [
        *labelled,
        ("manifest", paths.manifest),
        ("docs", paths.docs),
        ("files", paths.files),
        ("parser-scheduler", paths.scheduler),
        ("parser-crash-isolation", paths.parser_crash_ledger),
        ("memory-cap-enforcement", paths.memory_cap_ledger),
        ("preview-sandbox-policy", paths.preview_sandbox_policy),
        ("sqlite-fts-optimization", paths.sqlite_fts_optimization),
        ("docs-extract-manifest", paths.docs_extract_manifest),
        ("files-extract-manifest", paths.files_extract_manifest),
        ("timeline-json", paths.timeline),
        ("timeline-report", paths.timeline_report),
        ("indicators", paths.indicators),
        *[(f"artifacts-{kind}", path) for kind, path in results.artifact_outputs.items()],
        # Row files carry the records the JSON summaries point to; their
        # final bytes must be re-verifiable from the audit alone.
        *[
            (f"artifacts-{kind}-jsonl", artifact_records_path(path))
            for kind, path in results.artifact_outputs.items()
        ],
        *([("carve", paths.carve)] if results.carve is not None else []),
        ("run-summary", paths.summary),
        ("run-report", paths.report),
        ("run-plan", paths.plan),
        *[
            (f"docs-extract:{entry['relative_path']}", Path(entry["extracted_path"]).resolve())
            for entry in results.docs_extract.get("entries", [])
        ],
        *[
            (f"files-extract:{entry['relative_path']}", Path(entry["extracted_path"]).resolve())
            for entry in results.files_extract.get("entries", [])
        ],
    ]


def _audit_options(
    input_root: InputRoot,
    scan_input_root: InputRoot,
    image_result: ImageExtraction | None,
    *,
    options: RunOptions,
    state: StageState,
    proof: InputProof,
    results: StageResults,
    final_plan: Mapping[str, object] | None,
    live_output: bool,
) -> dict[str, object]:
    """The audit's ``options`` block: what was asked, what ran and which builds produced the rows."""
    media_profile = options.collector_options["media-image"]["media_hash_profile"]
    recovered_root_manifest = getattr(image_result, "recovered_root_manifest", None)
    return {
        "mode": options.mode,
        "media_hash_profile": media_profile,
        "image_video_hash_algorithms": list(MEDIA_HASH_ALGORITHMS_BY_PROFILE[media_profile]),
        "output_dir": str(state.paths.output_dir),
        "input_kind": input_root.kind,
        "scan_scope_root": str(scan_input_root.root_path),
        "rules": options.rule_set.path if options.rule_set else None,
        "dry_run": options.dry_run,
        "read_only": options.read_only,
        "max_extract_size_bytes": options.max_extract_size_bytes,
        "max_file_count": options.max_file_count,
        "memory_cap_bytes": options.effective_memory_cap,
        "memory_cap_bytes_requested": options.memory_cap_bytes,
        "e01_partition_start_sector": options.e01_partition_start_sector,
        "read_image_on_demand": options.read_image_on_demand,
        "overwrite": options.overwrite,
        "resume": options.resume,
        "resume_effective": proof.resume,
        "resume_disabled_reason": proof.resume_disabled_reason,
        "fingerprint_listing": proof.fingerprint["listing"],
        "extract": options.extract_enabled,
        "known_good_hash_feeds": [str(path) for path in options.known_good_hash_feeds],
        # Path, SHA-256, size and the archived copy of each feed revision used.
        "known_good_hash_feed_files": options.known_good_feed_records,
        "known_good_feed_snapshot_version": 1,
        # Links inside feed folders whose names are not feeds: neither followed nor read.
        "known_good_feed_skipped_links": list(options.feed_skipped_links),
        "hide_known_good": options.hide_known_good,
        "known_good_max_hash_bytes": options.known_good_max_hash_bytes,
        "columnar_store": options.columnar_store,
        "case_db": options.case_db,
        "carve": options.carve,
        "collector_options": {str(kind): dict(value) for kind, value in options.collector_options.items()},
        "reused_decoder_history": state.reused_decoder_history,
        "reused_outputs": sorted(state.reused_outputs),
        "skip_groups": list(options.skip_groups),
        "skip_tasks": list(options.skip_tasks),
        **({} if options.keywords is None else {"keywords": list(options.keywords)}),
        "memory_residue": final_plan["options"]["memory_residue"],
        "plan_control": plan_control_requests(final_plan),
        "plan_outcome": (final_plan or {}).get("outcome"),
        "image_source": str(image_result.source_path) if image_result else None,
        "source_image": dict(options.source_image) if options.source_image else None,
        "replay_of": dict(proof.replay_of) if proof.replay_of else None,
        "image_extracted_root": str(image_result.extract_dir) if image_result else None,
        "image_extraction_command": str(image_result.to_dict().get("command")) if image_result else None,
        # native_e01_extract_engine* when the Rust E01 extraction engine ran or a requested one fell back.
        **{
            key: value
            for key, value in (recovered_root_manifest or {}).items()
            if key.startswith("native_e01_extract_engine")
        },
        "tool_build": run_tool_build_identity(
            (options.collector_options.get("eventlog") or {}).get("evtx_engine"),
            executed={
                **native_engine_executions(
                    recovered_root_manifest,
                    files_payload=results.files,
                    files_profile_reused="files" in state.reused_outputs,
                ),
                **mediascan_execution_outcome(),
            },
            media_scan_builds=receipt_builds(results.artifacts.get("media-image", {}).get("media_scan_builds", {})),
            live_output=live_output,
        ),
    }

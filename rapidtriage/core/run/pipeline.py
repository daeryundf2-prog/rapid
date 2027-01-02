"""The run entry point: checks options, plans the run, prepares the input and runs the stages."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

from ...artifacts import clear_collect_cache
from ...artifacts.media import MEDIA_HASH_PROFILES
from .. import collection_index, on_demand_open, telemetry
from ..access_times import keep_access_times
from ..approved_inputs import FileIdentity
from ..e01_lazy import (
    finish_run_reading,
    processed_below,
    reading_images_on_demand,
    remember_evidence,
)
from ..evidence_state import LIVE, OUTPUT_INSIDE, EvidenceState, evidence_state
from ..files import (
    DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES,
    MOBILE_INNER_DIR_NAME,
    disable_evidence_path_cache,
    enable_evidence_path_cache,
    inner_dir_pruned_below,
    path_is_within,
    register_run_output_dir,
    register_tool_output_dir,
    unregister_run_output_dir,
    unregister_tool_output_dir,
)
from ..input_root import InputRoot
from ..local_paths import one_spelling
from ..merged_results import start_reading_again
from ..native_engines import collection_index_enabled
from ..provider_progress import stage_control
from ..rules import RuleSet
from ..run_resources import collect_run_resources
from ..unread_partitions import unread_partitions
from ..wsl import warn_wsl_drive_paths
from .constants import IMPLEMENTED_RUN_MODES, SUPPORTED_RUN_MODES
from .feed_archive import archive_known_good_feeds
from .input_preparation import (
    image_extract_reporter,
    prepare_run_input_root,
    refuse_unreadable_file,
    set_unproven_copy_aside,
)
from .later_run import mark_earlier_report
from .memory import enforce_memory_cap, memory_cap_source, resolve_memory_cap_bytes
from .output_check import BLOCK, check_run_output
from .output_claim import OutputFolderBusy, claimed_output_dir
from .own_keywords import own_keywords
from .plan import (
    MEMORY_RESIDUE_TASK,
    REASON_FOLDER_INPUT,
    REASON_UNREAD_PARTITION,
    RunControlWatcher,
    build_run_plan,
    find_task,
    iter_tasks,
    lacks_evidence_only,
    recorded_plan_outcome,
    utc_now,
)
from .profiles import (
    RUN_PROFILES,
    OutputFolderRefused,
    RunModeError,
    RunProfile,
)
from .progress import RunProgress, read_run_progress
from .source import extraction_left_out, image_is_whole
from .stage_reuse import known_good_feed_sha256
from .stage_state import RunOptions, RunPaths, StageState
from .stages import _run_triage_stages

KNOWN_GOOD_FEED_ARCHIVE_DIR_NAME = "rapidtriage-known-good-feeds"


def run_triage_mode(
    root: InputRoot | Path,
    *,
    mode: str,
    output_dir: Path,
    input_kind: str | None = None,
    dry_run: bool = False,
    read_only: bool = False,
    max_extract_size_bytes: int = 0,
    max_file_count: int = 0,
    memory_cap_bytes: int = 0,
    e01_partition_start_sector: int | None = None,
    overwrite: bool = False,
    resume: bool = False,
    live_fingerprint_listing: bool = False,
    extract_enabled: bool = False,
    known_good_hash_feeds: Sequence[str | Path] = (),
    approved_inputs: Mapping[str, FileIdentity] | None = None,
    hide_known_good: bool = False,
    known_good_max_hash_bytes: int = DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES,
    rule_set: RuleSet | None = None,
    columnar_store: bool = False,
    carve: bool = False,
    collector_options: Mapping[str, Mapping[str, object]] | None = None,
    media_hash_profile: str | None = None,
    case_db: bool = True,
    skip_groups: Sequence[str] = (),
    skip_tasks: Sequence[str] = (),
    keywords: Sequence[str] | None = None,
    memory_residue: bool | None = None,
    actor: str = "cli",
    control_since: str | None = None,
    source_image: Mapping[str, object] | None = None,
    replay_of: Mapping[str, object] | None = None,
    run_id: str | None = None,
    on_output_claimed: Callable[[Path], None] | None = None,
    allow_output_in_evidence: bool = False,
    read_image_on_demand: bool = False,
) -> dict[str, object]:
    """Run every triage stage for ``root`` into ``output_dir``.

    ``case_db`` (default on) makes the ``persist`` stage build the run-local
    search index ``<output_dir>/rapidtriage-case.db``.

    Run plan (plan P2): the run is planned as groups -> tasks
    (``core/run/plan/``); ``skip_groups``/``skip_tasks`` are left out
    before the run starts (``actor`` = ``web``/``cli`` is recorded). While
    the run goes, ``rapidtriage-run-control.json`` requests (cancel/skip a
    task or group, ``cancel_all``, ``finish``) are applied: a cancelled
    provider keeps the rows written so far (``partial``), ``cancel_all``
    still writes the summary/report/audit, and the run's summary carries
    the final plan (``plan.outcome``). The progress status ends
    ``cancelled`` after ``cancel_all``.

    ``keywords`` are looked for in the documents instead of the words of the mode.

    ``control_since`` (ISO time; the web job's submit time) marks which
    control requests in the output directory belong to this run: requests
    written at or after it are applied even when they were written before
    the run process started watching (default: when this call started).

    ``source_image`` (``{path, sha256, size}``) names the evidence image a
    selected folder was extracted from; ``replay_of`` the audit a
    ``--replay-audit`` run reproduces. Both go into the run audit, so a
    colleague's replay links back to the original image and run.

    ``run_id`` (the web job id) keys this run's local telemetry events; a CLI
    run uses the id the web store gives the imported output folder.

    An ``output_dir`` that cannot be written, or that lies inside the evidence folder, is
    refused before anything is written; ``allow_output_in_evidence`` permits the latter for a
    run that is not ``read_only``. A folder that holds the results of another evidence source, or
    that another run is writing into, is refused as well (``output_claim``).
    """
    keep_access_times()
    control_since = control_since or utc_now()
    normalized_mode = mode.lower()
    if normalized_mode not in SUPPORTED_RUN_MODES:
        supported = ", ".join(SUPPORTED_RUN_MODES)
        raise RunModeError(f"unsupported run mode: {mode} (supported: {supported})")
    if normalized_mode not in IMPLEMENTED_RUN_MODES:
        available = ", ".join(sorted(IMPLEMENTED_RUN_MODES))
        raise RunModeError(f"run mode '{normalized_mode}' is not implemented yet (currently available: {available})")

    collector_options = _with_verified_message_catalog(collector_options)

    profile = RUN_PROFILES[normalized_mode]
    keywords = own_keywords(normalized_mode, keywords)
    if keywords is not None:
        profile = replace(profile, keywords=keywords)
    media_options = dict((collector_options or {}).get("media-image", {}))
    if media_hash_profile is None:
        media_hash_profile = str(media_options.get("media_hash_profile", profile.media_hash_profile))
    if media_hash_profile not in MEDIA_HASH_PROFILES:
        raise RunModeError(f"unsupported media hash profile: {media_hash_profile}")
    media_options["media_hash_profile"] = media_hash_profile
    collector_options = {**(collector_options or {}), "media-image": media_options}
    if not extract_enabled:
        # Extraction is opt-in (--extract). RUN_PROFILES still documents the
        # extraction kinds/categories each mode uses when it is enabled; with
        # it off, the effective profile is empty so no docs-extract/ or
        # files-extract/ copy+hash work runs and the summary reports the
        # effective (empty) extraction scope.
        profile = replace(profile, docs_extract_kinds=(), file_extract_categories=())
    plan = build_run_plan(
        mode=normalized_mode,
        carve=carve,
        extract=extract_enabled,
        case_db=case_db,
        skip_groups=skip_groups,
        skip_tasks=skip_tasks,
        memory_residue=memory_residue,
        actor=actor,
    )
    if (find_task(plan, MEMORY_RESIDUE_TASK) or {}).get("status") == "skipped":
        # WHY: both checkpoint keys and the manifest fallback must honor the planned evidence providers.
        # The disabled memory provider cannot be entered through the catch-all registry pass.
        profile = replace(
            profile, artifacts_kinds=tuple(kind for kind in profile.artifacts_kinds if kind != MEMORY_RESIDUE_TASK)
        )
    output_dir = one_spelling(output_dir.expanduser())
    source_path = Path(root.source_path if isinstance(root, InputRoot) else root).expanduser().resolve()
    warn_wsl_drive_paths(source_path, output_dir, mode=normalized_mode, read_only=read_only, dry_run=dry_run)
    if not carve:
        refuse_unreadable_file(Path(root.root_path) if isinstance(root, InputRoot) else source_path)
    output_check = check_run_output(
        source_path, output_dir, allow_in_evidence=allow_output_in_evidence, read_only=read_only, measure_space=False,
        fingerprint_root=root.root_path if isinstance(root, InputRoot) else None,
    )
    if output_check.level == BLOCK:
        raise OutputFolderRefused(output_check.message)
    remember_evidence(source_path)
    if source_path.is_dir() and (tree := processed_below(source_path)) is not None:
        raise OutputFolderRefused(
            f"증거 폴더 안에서 다른 처리 작업이 결과를 만들고 있어 처리하지 않았습니다: {tree}. 처리하는 동안 증거가 바뀌기 때문입니다. "
            "그 작업이 끝난 뒤 다시 하세요."
        )
    output_dir.mkdir(parents=True, exist_ok=True)
    with _claimed_output_dir(output_dir):
        # A resumed run reuses stage outputs (manifest/docs/files/timeline/...)
        # only when the previous run's plan finished ``complete``: after a
        # partial/cancelled/failed run, or one that died before it ended (outcome
        # still ``None``: interrupted, e.g. a resume that was itself rebuilding),
        # the stage outputs on disk may be placeholders or built from partial
        # provider inputs. Every reused stage payload is also checked for
        # ``plan_status``/``inputs_partial`` (load_reusable_json), so a chain of
        # resumes never carries a placeholder forward. Provider outputs are judged
        # one by one.
        previous_progress = read_run_progress(output_dir) if resume else None
        previous_plan = previous_progress.get("plan") if isinstance(previous_progress, Mapping) else None
        # WHY: a damaged evidence file leaves its own step partial, not the lists of files and documents; what was built
        # from that step carries ``inputs_partial``.
        stage_reuse_blocked = (
            isinstance(previous_plan, Mapping)
            and recorded_plan_outcome(previous_plan) != "complete"
            and not lacks_evidence_only(previous_plan)
        )
        if isinstance(previous_plan, Mapping):
            # The new progress file replaces the old one: keep the earlier run's
            # cancel/skip requests and how it ended as evidence in this plan.
            plan["resumed_from"] = _resumed_plan_evidence(previous_progress, previous_plan)
        # The collect cache lets the manifest stage and the artifacts stage share
        # one provider collection per run; clearing here guarantees a long-lived
        # server process never reuses stale results for a changed root.
        clear_collect_cache()
        effective_memory_cap = resolve_memory_cap_bytes(memory_cap_bytes)
        memory_cap_stage_checks: list[dict[str, object]] = []
        progress = RunProgress(
            output_dir,
            run_id=run_id or uuid.uuid5(uuid.NAMESPACE_URL, str(output_dir / "rapidtriage-run-summary.json")).hex[:12],
        )
        # The watcher notes the control requests of earlier runs in this output
        # directory before the progress file announces this run, so a request
        # written after that is never mistaken for an old one.
        control_watcher = RunControlWatcher(output_dir, progress.apply_control, since=control_since, run_id=progress.run_id)
        if on_output_claimed is not None:
            on_output_claimed(output_dir)
        progress.start(stage="prepare")
        progress.set_plan(plan)
        telemetry.record(
            "run_started",
            {
                "profile": normalized_mode,
                "input_kind": input_kind or "auto",
                "resume": resume,
                "memory_cap_source": memory_cap_source(memory_cap_bytes),
                "provider_count": sum(1 for task in iter_tasks(plan) if task.get("type") == "provider"),
                "actor": actor,
            },
            run_id=progress.run_id,
        )
        # WHY: event:run.resources' schema (approved-p0.json, H-B1) wants this once per run, from the
        # run's own input and output paths -- no need to wait for input-root resolution, both are
        # already this call's own arguments.
        telemetry.record(
            "run_resources",
            collect_run_resources(Path(root.root_path) if isinstance(root, InputRoot) else Path(root), output_dir),
            run_id=progress.run_id,
        )
        control_watcher.start()
        progress.control_watcher = control_watcher

        def record_memory_cap(stage: str, worker_rss_bytes: int = 0) -> None:
            memory_cap_stage_checks.append(
                enforce_memory_cap(
                    stage, effective_memory_cap, sequence=len(memory_cap_stage_checks) + 1, worker_rss_bytes=worker_rss_bytes
                )
            )

        try:
            mark_earlier_report(RunPaths(output_dir).report)
            record_memory_cap("prepare")
            feed_identities: dict[Path, FileIdentity] = {}
            feed_skipped_links: list[str] = []
            known_good_feed_records = archive_known_good_feeds(
                known_good_hash_feeds, output_dir / KNOWN_GOOD_FEED_ARCHIVE_DIR_NAME,
                approved_inputs=approved_inputs, observed=feed_identities, skipped_links=feed_skipped_links,
            )
            extract_reporter = image_extract_reporter(progress)
            if source_path.is_dir():
                # WHY: evidence: earlier versions left hard links to evidence files in the folder; removing one moves the change time.
                start_reading_again(output_dir)
            evidence_before = _evidence_before(source_path, output_dir, progress, live=live_fingerprint_listing)
            if not evidence_before.digest and not (resume and RunPaths(output_dir).fingerprint.is_file()):
                set_unproven_copy_aside(output_dir)
            try:
                with reading_images_on_demand(read_image_on_demand, replacing=overwrite and not resume):
                    input_root, image_result = prepare_run_input_root(
                        root,
                        input_kind=input_kind,
                        run_id=progress.run_id,
                        output_dir=output_dir,
                        e01_partition_start_sector=e01_partition_start_sector,
                        on_extract_progress=extract_reporter,
                        approved_inputs=approved_inputs,
                        source_state=evidence_before.digest,
                    )
            finally:
                # The last throttled-away update: the task ends on the recovered tree's real counts.
                extract_reporter.flush()
            progress.set_run_root(str(input_root.root_path))
            if image_result is None:
                progress.task_finished("image-extract", status="skipped", reason=REASON_FOLDER_INPUT)
            left_partitions = unread_partitions(image_result, e01_partition_start_sector, whole=image_is_whole(image_result))
            # WHY: evidence: an examiner who names the partition knows that the image has others.
            unasked = REASON_UNREAD_PARTITION if left_partitions["rows"] and not left_partitions["examiner_chose"] else None
            if image_result is not None and (left_out := extraction_left_out(image_result) or unasked):
                progress.task_finished("image-extract", status="partial", reason=left_out)
            progress.complete_stage("prepare")
            with _evidence_scope(input_root, profile, output_dir, progress) as live_output:
                summary_payload = _run_triage_stages(
                    input_root,
                    image_result,
                    options=RunOptions(
                        profile=profile,
                        mode=normalized_mode,
                        dry_run=dry_run,
                        read_only=read_only,
                        max_extract_size_bytes=max_extract_size_bytes,
                        max_file_count=max_file_count,
                        memory_cap_bytes=memory_cap_bytes,
                        effective_memory_cap=effective_memory_cap,
                        overwrite=overwrite,
                        resume=resume,
                        live_fingerprint_listing=live_fingerprint_listing,
                        extract_enabled=extract_enabled,
                        known_good_hash_feeds=known_good_hash_feeds,
                        known_good_feed_records=known_good_feed_records,
                        feed_identities=feed_identities,
                        feed_skipped_links=feed_skipped_links,
                        approved_inputs=approved_inputs,
                        hide_known_good=hide_known_good,
                        known_good_max_hash_bytes=known_good_max_hash_bytes,
                        rule_set=rule_set,
                        columnar_store=columnar_store,
                        carve=carve,
                        collector_options=collector_options,
                        case_db=case_db,
                        skip_groups=plan["options"]["skip_groups"],
                        skip_tasks=plan["options"]["skip_tasks"],
                        keywords=keywords,
                        e01_partition_start_sector=e01_partition_start_sector,
                        source_image=source_image,
                        read_image_on_demand=read_image_on_demand,
                        evidence_state=evidence_before,
                        image_partition=getattr(image_result, "partition_start_sector", None),
                        unread_partitions=left_partitions,
                    ),
                    state=StageState(progress, record_memory_cap, RunPaths(output_dir)),
                    memory_cap_stage_checks=memory_cap_stage_checks,
                    stage_reuse_blocked=stage_reuse_blocked,
                    live_output=live_output,
                    replay_of=replay_of,
                )
        except BaseException as exc:
            control_watcher.stop()
            progress.fail(exc)
            raise
        finally:
            finish_run_reading(output_dir)
        control_watcher.stop()
        # The status follows plan.outcome (a cancel_all after the report stage started is rejected).
        progress.finish()
        return summary_payload


def _evidence_before(source: Path, output_dir: Path, progress: RunProgress, *, live: bool) -> EvidenceState:
    if live:
        return EvidenceState("", LIVE)
    if source.is_dir() and path_is_within(output_dir, source) and not inner_dir_pruned_below(source, output_dir):
        return EvidenceState("", OUTPUT_INSIDE)
    with stage_control(progress.cancel_checker("fingerprint"), progress.message_reporter("fingerprint")):
        return evidence_state(source)


@contextmanager
def _claimed_output_dir(output_dir: Path) -> Iterator[None]:
    try:
        with claimed_output_dir(output_dir):
            yield
    except OutputFolderBusy as exc:
        raise OutputFolderRefused(str(exc)) from exc


def _with_verified_message_catalog(
    collector_options: Mapping[str, Mapping[str, object]] | None,
) -> Mapping[str, Mapping[str, object]] | None:
    """The collector options with the eventlog message catalog's resolved path and SHA-256, when one is set."""
    eventlog_options = (collector_options or {}).get("eventlog") or {}
    if not eventlog_options.get("message_catalog_path"):
        return collector_options
    catalog_path = Path(str(eventlog_options["message_catalog_path"])).expanduser().resolve()
    revision = known_good_feed_sha256(catalog_path)
    if not revision or eventlog_options.get("message_catalog_sha256", revision) != revision:
        raise RunModeError(f"message_catalog_path: cannot verify the message catalog at {catalog_path}")
    return {
        **collector_options,
        "eventlog": {**eventlog_options, "message_catalog_path": str(catalog_path), "message_catalog_sha256": revision},
    }


def _resumed_plan_evidence(
    previous_progress: Mapping[str, object], previous_plan: Mapping[str, object]
) -> dict[str, object]:
    """How the run being resumed ended, and its cancel/skip requests."""
    previous_control = previous_plan.get("control") if isinstance(previous_plan.get("control"), Mapping) else {}
    return {
        "outcome": previous_plan.get("outcome")
        or ("interrupted" if previous_progress.get("status") == "running" else None),
        "status": previous_progress.get("status"),
        "started_at": previous_plan.get("started_at"),
        "updated_at": previous_plan.get("updated_at"),
        "control_requests": list(previous_control.get("requests") or []),
        "partial_or_cancelled_tasks": [
            {"id": task.get("id"), "status": task.get("status"), "reason": task.get("reason"), "requested_by": task.get("requested_by")}
            for group in previous_plan.get("groups") or []
            if isinstance(group, Mapping)
            for task in group.get("tasks") or []
            if isinstance(task, Mapping) and task.get("status") in {"partial", "cancelled", "running"}
        ],
    }


@contextmanager
def _evidence_scope(
    input_root: InputRoot, profile: RunProfile, output_dir: Path, progress: RunProgress
) -> Iterator[bool]:
    """Share one evidence walk between the stages; yields whether the output lies in the walked evidence."""
    # Every provider walks the same evidence tree; the run-scoped path
    # cache makes each tree walk happen once per run (see core/files.py).
    # R6 S2: this run's own adb copy folder is the only ``mobile-inner`` pruned from walks.
    own_inner_dir = output_dir / MOBILE_INNER_DIR_NAME
    register_tool_output_dir(own_inner_dir)
    register_run_output_dir(output_dir)
    # A writable run can intentionally include its own changing output as evidence.
    # Retain the original lazy provider snapshot and live files/docs reads in this layout.
    live_output = (
        path_is_within(output_dir, input_root.root_path)
        and not inner_dir_pruned_below(input_root.root_path, output_dir)
    )
    # WHY: provenance: without the index every collector opens its files, and opening one of an on-demand E01 tree reads all of it.
    use_index = not live_output and (collection_index_enabled() or on_demand_open.serves(input_root.root_path))
    cache_enabled = False
    try:
        with collection_index.private_scratch(input_root.root_path, output_dir.parent, output_dir) as private:
            try:
                if not use_index:
                    # WHY: without an index the scope still names the evidence root, so private snapshot
                    # copies never land in a TEMP folder inside it (live triage of C:\Users).
                    enable_evidence_path_cache(
                        scratch_root=input_root.root_path, scratch_parent=output_dir.parent, private_scratch=private
                    )
                else:
                    enable_evidence_path_cache(
                        input_root.root_path, scan_root=input_root.root_path,
                        # Fingerprint, media and duplicate digests belong to their tasks,
                        # where progress and cooperative cancellation are available.
                        prefetch_hashes=False,
                        files_enabled=progress.task_should_run("files"),
                        scratch_parent=output_dir.parent,
                        private_scratch=private,
                        signature_scan=progress.task_should_run("windows-filesystem"),
                    )
                cache_enabled = True
                yield live_output
            finally:
                if cache_enabled:
                    disable_evidence_path_cache(input_root.root_path if use_index else None)
    finally:
        unregister_tool_output_dir(own_inner_dir)
        unregister_run_output_dir(output_dir)

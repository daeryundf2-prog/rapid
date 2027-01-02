"""Extraction of an E01/Ex01 image into a triageable folder."""

from __future__ import annotations

import os
import shutil
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

from ..e01_lazy import ensure_lazy_tree, plan_path_for
from ..e01_native import (
    NATIVE_MOUNT_STRATEGY,
    ExtractProgress,
    native_e01_available,
    native_e01_status,
    ntfs_engine_choice,
    ntfs_engine_label,
    open_ewf_segments,
)
from ..e01_native.media import starts_as_ewf, with_parts_problem
from ..extraction_failures import StreamRunner
from ..failures import (
    DISK_FULL,
    NOT_AN_IMAGE,
    explain_failure,
    image_error,
    incomplete_image_error,
    missing_tools_error,
)
from ..image_parts import WHOLE_SET_NEEDED, ewf_image_parts
from .checkpoint import (
    BUILT_IN_READER,
    EARLIER_OUTPUT_PENDING,
    TOOL_UNKNOWN,
    build_e01_resume_status,
    build_tsk_recover_recovery_scope,
    e01_checkpoint_resume_ready,
    e01_extract_dir_layout,
    e01_on_demand_resume_problem,
    load_e01_stage_checkpoint,
    resolve_e01_extract_dir,
    write_e01_stage_checkpoint,
)
from .context import ExtractionContext
from .contract import (
    E01_REQUIRED_TOOLS,
    E01_STAGE_CHECKPOINT_NAME,
    RESUME_REFUSED,
    CommandRunner,
    E01ExtractionError,
    ToolResolver,
    mapping_or_empty,
)
from .external_extraction import (
    DIRECT_EWF_STRATEGY,
    EWFMOUNT_STRATEGY,
    extract_e01_external,
    probe_direct_ewf,
)
from .fat_times import complete_fat_times
from .gap_stage import (
    GAP_STAGE_NAME,
    gap_notes,
    gap_stage_done,
    recorded_recovery_stderr,
    run_extraction_gap_stage,
)
from .native_extraction import _extract_e01_native_fallback, native_start_sector
from .result import E01ExtractionResult
from .segments import (
    build_e01_segment_set_profile,
    describe_source_integrity,
    discover_e01_segments,
    e01_source_signature,
    is_e01_path,
)
from .stage_folder import (
    OtherPartitionError,
    claim_extraction_folder,
    earlier_output,
    holds_extracted_files,
    prepared_the_chosen_way,
    refuse_former_default,
    refuse_other_partition,
    stage_listing,
)
from .tools import collect_tool_preflight, default_runner, missing_e01_tools
from .workflow_records import table_sector_size

E01_ENGINE_ENV_VAR = "RAPIDTRIAGE_E01_ENGINE"
E01_ENGINE_CHOICES = ("auto", "native", "external")
_NATIVE_INSTALL_HINT = (
    "Install the `native-e01` extra (pyewf) and a Rapid build that carries the Rust engine (rapid_extract_native)"
)


def resolve_e01_engine(engine: str | None = None) -> str:
    """Resolve the E01 decoding engine: explicit argument > env > ``auto``.

    ``auto`` prefers the in-process pyewf + rapid-extract path and falls back
    to ewfmount/Sleuth Kit when the native path is unavailable or fails.
    ``native`` forces the in-process path; ``external`` forces ewfmount/TSK.
    """
    raw = (engine or os.environ.get(E01_ENGINE_ENV_VAR) or "auto").strip().lower()
    if raw not in E01_ENGINE_CHOICES:
        raise E01ExtractionError(
            f"unsupported E01 engine {raw!r}; expected one of {', '.join(E01_ENGINE_CHOICES)}"
        )
    return raw


def extract_e01_to_directory(
    e01_path: Path,
    stage_dir: Path,
    *,
    partition_start_sector: int | None = None,
    engine: str | None = None,
    runner: CommandRunner = default_runner,
    tool_resolver: ToolResolver = shutil.which,
    stream_runner: StreamRunner | None = None,
    on_progress: ExtractProgress | None = None,
    source_state: str = "",
) -> E01ExtractionResult:
    source_path = e01_path.expanduser().resolve()
    if not source_path.is_file():
        raise E01ExtractionError(f"E01 image not found: {source_path}")
    if not is_e01_path(source_path):
        raise E01ExtractionError(f"unsupported E01 image extension: {source_path.name}")

    stage = stage_dir.expanduser().resolve()
    mount_dir = stage / "_ewfmount"
    checkpoint_path = stage / E01_STAGE_CHECKPOINT_NAME
    checkpoint = load_e01_stage_checkpoint(checkpoint_path)
    extract_dir = resolve_e01_extract_dir(stage, checkpoint)
    source_signature = e01_source_signature(source_path, source_state)

    def prepare_again() -> E01ExtractionResult:
        return extract_e01_to_directory(
            e01_path, stage_dir, partition_start_sector=partition_start_sector, engine=engine, runner=runner,
            tool_resolver=tool_resolver, stream_runner=stream_runner, on_progress=on_progress, source_state=source_state,
        )

    anew = prepared_the_chosen_way(stage, extract_dir, checkpoint, source_signature, partition_start_sector, prepare_again)
    if anew is not None:
        return anew
    on_demand = plan_path_for(extract_dir).is_file()
    if on_demand:
        # WHY: evidence: an unfinished run read this image on demand. Copying three million files out instead, without a word, took the
        # resumed run past the memory of the PC; so it goes on in the same way or says why it cannot.
        problem = e01_on_demand_resume_problem(
            checkpoint, source_signature=source_signature, requested_start_sector=partition_start_sector, extract_dir=extract_dir
        )
        if problem:
            raise E01ExtractionError(f"{RESUME_REFUSED}: {problem}. 앞 처리의 자료는 지우지 않았습니다.")
    earlier_request = checkpoint.get("requested_start_sector")
    earlier_selection = dict(checkpoint.get("partition_selection") or {}).get("selected_start_sector")
    set_aside = () if on_demand else claim_extraction_folder(
        stage, extract_dir, checkpoint, source_signature,
        other_partition=partition_start_sector not in (earlier_request, earlier_selection),
    )
    if set_aside:
        result = prepare_again()
        return replace(result, warnings=(*set_aside, *result.warnings))
    stage.mkdir(parents=True, exist_ok=True)
    mount_dir.mkdir(parents=True, exist_ok=True)
    extract_dir.mkdir(parents=True, exist_ok=True)
    segment_set_profile = build_e01_segment_set_profile(source_path)

    missing = missing_e01_tools(tool_resolver)
    context = ExtractionContext(
        source_path=source_path,
        stage=stage,
        mount_dir=mount_dir,
        extract_dir=extract_dir,
        checkpoint_path=checkpoint_path,
        source_signature=source_signature,
        segment_set_profile=segment_set_profile,
        image_parts=ewf_image_parts(discover_e01_segments(source_path)),
        requested_start_sector=partition_start_sector,
        tool_preflight=collect_tool_preflight(E01_REQUIRED_TOOLS, runner=runner, tool_resolver=tool_resolver),
        missing_tools=missing,
        command_history=[],
    )
    if on_demand or e01_checkpoint_resume_ready(
        checkpoint,
        source_signature=source_signature,
        requested_start_sector=partition_start_sector,
        extract_dir=extract_dir,
    ):
        refuse_former_default(
            extract_dir, checkpoint, partition_start_sector,
            mapping_or_empty(checkpoint, "partition_selection").get("selected_start_sector"),
        )
        return _resume_completed_extraction(
            context, checkpoint, runner=runner, stream_runner=stream_runner, tool_resolver=tool_resolver
        )
    resolved_engine = resolve_e01_engine(engine)
    native_enabled = native_e01_available()
    if holds_extracted_files(stage, extract_dir):
        context = replace(context, earlier_start_sector=_earlier_start_sector(checkpoint, source_path))
    if context.earlier_start_sector is not None and native_enabled and resolved_engine != "external":
        native_choice = _native_start_sector(source_path, partition_start_sector)
        if native_choice is not None:
            refuse_other_partition(extract_dir, context.earlier_start_sector, native_choice)

    # WHY: evidence copies of the built-in readers, or of an unknown tool, are moved aside before Sleuth Kit writes into the
    # same folder, after its partition check; the checkpoints written until then name the tool, so a retry still finds them.
    earlier = earlier_output(stage, extract_dir, checkpoint)
    # WHY: the built-in readers write beside the evidence copies of an earlier Sleuth Kit run, and no record tells them apart.
    attempted = (
        BUILT_IN_READER if earlier == BUILT_IN_READER or not holds_extracted_files(stage, extract_dir) else TOOL_UNKNOWN
    )
    if resolved_engine == "native":
        if not native_enabled:
            missing_modules = "; ".join(native_e01_status()["problems"])
            error = E01ExtractionError(
                f"native E01 engine requested but modules are unavailable: {missing_modules}. "
                f"{_NATIVE_INSTALL_HINT}, select engine=external, "
                f"or unset {E01_ENGINE_ENV_VAR}."
            )
            raise missing_tools_error(error, ["native-e01"])
        return _extract_e01_native_fallback(
            replace(context, earlier_output=attempted), engine_note="requested", on_progress=on_progress
        )

    native_failure: E01ExtractionError | None = None
    if resolved_engine == "auto" and native_enabled:
        before = stage_listing(stage, extract_dir, checkpoint_name=E01_STAGE_CHECKPOINT_NAME)
        try:
            return _extract_e01_native_fallback(
                replace(context, earlier_output=attempted), engine_note="preferred", on_progress=on_progress
            )
        except E01ExtractionError as exc:
            # WHY: the files of the evidence do not fit on a full drive with another tool either.
            if explain_failure(exc)["code"] == DISK_FULL:
                raise
            native_failure = exc
            if stage_listing(stage, extract_dir, checkpoint_name=E01_STAGE_CHECKPOINT_NAME) != before:
                earlier = attempted
            elif checkpoint:
                write_e01_stage_checkpoint(checkpoint_path, checkpoint)
            if context.earlier_start_sector is None and holds_extracted_files(stage, extract_dir):
                context = replace(context, earlier_start_sector=_native_start_sector(source_path, partition_start_sector))
            context.command_history.append(
                {
                    "stage": "native-filesystem-recovery",
                    "purpose": "native-filesystem-recovery",
                    "command": [ntfs_engine_label(ntfs_engine_choice()[0]), str(source_path)],
                    "status": "failed",
                    "error": str(exc),
                    "fallback": "external-tools",
                }
            )

    if fault := context.image_parts.fault:
        # WHY: Sleuth Kit and ewfmount give zeros for the missing part of the evidence, or the bytes behind it, without an error.
        reason = str(native_failure) if native_failure else f"{fault} {WHOLE_SET_NEEDED}"
        error = E01ExtractionError(f"{reason} 조각이 빠졌거나 온전하지 않은 E01 이미지는 내장 판독기로만 읽습니다.")
        raise incomplete_image_error(error, fault) from native_failure
    context = replace(context, earlier_output=earlier)
    partition_probe = volume_probe = None
    if missing:
        if missing == ["ewfmount"]:
            partition_probe, volume_probe = probe_direct_ewf(
                source_path, runner, tool_resolver, context.command_history
            )
        if partition_probe is None and volume_probe is None:
            raise _record_missing_tools(context, native_failure)

    try:
        return extract_e01_external(
            context,
            partition_probe=partition_probe,
            volume_probe=volume_probe,
            runner=runner,
            tool_resolver=tool_resolver,
            stream_runner=stream_runner,
        )
    except OtherPartitionError:
        if checkpoint:
            write_e01_stage_checkpoint(
                checkpoint_path, {**checkpoint, EARLIER_OUTPUT_PENDING: earlier} if earlier else checkpoint
            )
        raise
    except E01ExtractionError as exc:
        if native_failure is None:
            if said := context.image_parts.problem or context.image_parts.doubt:
                raise E01ExtractionError(with_parts_problem(exc, said)) from exc
            raise
        # WHY: the built-in reader opened the image and knows why it stopped; the external tools' last error alone
        # ("ewfmount has no FUSE layer") names a wrong cause for the missing evidence.
        raise E01ExtractionError(f"{native_failure}. External tools also failed: {exc}") from native_failure


def _native_start_sector(source_path: Path, requested: int | None) -> int | None:
    return native_start_sector(lambda: open_ewf_segments(ewf_image_parts(discover_e01_segments(source_path)).readable), requested)


def _earlier_start_sector(checkpoint: Mapping[str, object], source_path: Path) -> int | None:
    """Start sector of the partition an earlier run of this image extracted, also when that run did not finish."""
    selected = mapping_or_empty(checkpoint, "partition_selection").get("selected_start_sector")
    if selected is None:
        selected = checkpoint.get("earlier_start_sector")
    if selected is None and checkpoint.get("mount_strategy") == NATIVE_MOUNT_STRATEGY:
        requested = checkpoint.get("requested_start_sector")
        selected = _native_start_sector(source_path, None if requested is None else int(str(requested)))
    return None if selected is None else int(str(selected))


def _resume_completed_extraction(
    context: ExtractionContext,
    checkpoint: dict[str, object],
    *,
    runner: CommandRunner,
    stream_runner: StreamRunner | None,
    tool_resolver: ToolResolver,
) -> E01ExtractionResult:
    """Reuse the recovered tree of a completed checkpoint, adding only a missing coverage-gap stage."""
    # WHY: a resumed run reads the planned tree's files again, so the image-backed evidence provider must be serving.
    ensure_lazy_tree(context.extract_dir, reviewing=False)
    partition_selection = dict(checkpoint.get("partition_selection") or {})
    selected_start_sector = int(partition_selection.get("selected_start_sector") or 0)
    warnings = [
        "E01 extraction resumed from a completed filesystem recovery checkpoint; verify checkpoint provenance before report use."
    ]
    raw_image = Path(str(checkpoint.get("raw_image_path") or context.mount_dir / "ewf1"))
    if not gap_stage_done(checkpoint) and checkpoint.get("mount_strategy") == DIRECT_EWF_STRATEGY and raw_image.is_file():
        # Pre-P14 checkpoint: recover coverage gaps without re-running tsk_recover.
        checkpoint = {**checkpoint, "extract_dir_layout": e01_extract_dir_layout(context.extract_dir)}
        warnings.extend(
            run_extraction_gap_stage(
                stage=context.stage,
                extract_dir=context.extract_dir,
                image_paths=(raw_image,),
                start_sector=selected_start_sector,
                sector_size=table_sector_size(checkpoint.get("partition_table") or ()),
                runner=runner,
                stream_runner=stream_runner,
                tool_resolver=tool_resolver,
                tsk_stderr=recorded_recovery_stderr(checkpoint),
                checkpoint_payload=checkpoint,
                checkpoint_path=context.checkpoint_path,
                command_history=list(checkpoint.get("command_history") or ()),
                parts_problem=context.image_parts.problem,
                parts_doubt=context.image_parts.doubt,
            )
        )
    else:
        complete_fat_times(context.stage, context.source_path, checkpoint, selected_start_sector)
        gap_row = mapping_or_empty(mapping_or_empty(checkpoint, "stages"), GAP_STAGE_NAME)
        if gap_stage_done(checkpoint):
            warnings.extend(dict(checkpoint.get("recovered_root_manifest") or {}).get("extraction_notes_ko") or ())
        else:
            warnings.extend(gap_notes(gap_row or {"status": "skipped", "reason": "이전 버전으로 추출한 결과"}))
    return E01ExtractionResult(
        source_path=context.source_path,
        stage_dir=context.stage,
        mount_dir=context.mount_dir,
        raw_image_path=raw_image,
        extract_dir=context.extract_dir,
        partition_start_sector=selected_start_sector,
        source_integrity=describe_source_integrity(context.source_path),
        tool_preflight=tuple(context.tool_preflight),
        partition_table=tuple(checkpoint.get("partition_table") or ()),
        partition_selection=partition_selection,
        command_history=tuple(checkpoint.get("command_history") or ()),
        recovered_root_manifest=dict(checkpoint.get("recovered_root_manifest") or {}),
        segment_set_profile=dict(checkpoint.get("segment_set_profile") or context.segment_set_profile),
        mount_strategy=str(checkpoint.get("mount_strategy") or EWFMOUNT_STRATEGY),
        warnings=tuple(warnings),
        resume_status=build_e01_resume_status(context.checkpoint_path, checkpoint, resumed=True),
        recovery_scope=dict(mapping_or_empty(checkpoint, "recovery_scope")) or build_tsk_recover_recovery_scope(),
    )


def _record_missing_tools(context: ExtractionContext, native_failure: E01ExtractionError | None) -> E01ExtractionError:
    """Write the blocked checkpoint and return the error that explains it."""
    stages: dict[str, object] = {
        "dependency-preflight": {
            "status": "blocked",
            "missing_tools": context.missing_tools,
        }
    }
    payload = context.checkpoint_payload(stages=stages)
    if not context.earlier_output and holds_extracted_files(context.stage, context.extract_dir):
        # WHY: the evidence copies in the folder are Sleuth Kit's, and this record replaces the one that says so.
        payload["tool_inputs"] = {"recovery_tool": "tsk_recover"}
    native_problems = "; ".join(native_e01_status()["problems"])
    native_context = (
        f" In-process decoding is not available either: {native_problems}. {_NATIVE_INSTALL_HINT}." if native_problems else ""
    )
    if said := context.image_parts.problem or context.image_parts.doubt:
        native_context += f" {said}"
    if native_failure is not None:
        payload["mount_strategy"] = NATIVE_MOUNT_STRATEGY
        stages["native-filesystem-recovery"] = {
            "status": "failed",
            "error": str(native_failure),
        }
        native_context = f" Native engine also failed: {native_failure}."
    write_e01_stage_checkpoint(context.checkpoint_path, payload)
    error = E01ExtractionError(
        f"E01 direct input requires external tools: {', '.join(context.missing_tools)}. "
        "Install libewf/Sleuth Kit, use a Sleuth Kit build with EWF support, "
        "run `rapidtriage evidence IMAGE.E01 --json` for preflight, "
        "or mount/export the image read-only with a trusted forensic tool and scan that folder."
        + native_context
    )
    if native_failure is None:
        return missing_tools_error(error, context.missing_tools)
    error.__cause__ = native_failure
    try:
        return error if starts_as_ewf(context.source_path) else image_error(error, NOT_AN_IMAGE)
    except OSError as exc:
        error.__cause__ = exc
        return error

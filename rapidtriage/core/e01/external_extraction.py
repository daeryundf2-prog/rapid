"""Recovery of an E01/Ex01 image through ewfmount and Sleuth Kit."""

from __future__ import annotations

import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..e01_native import media
from ..e01_native.vss_volume import blkcat_volume, image_volume, write_vss_volume_copy
from ..ewf_chunks import acquisition_error_facts
from ..extraction_failures import (
    StreamRunner,
    default_stream_runner,
    gap_recovery_enabled,
    gap_recovery_workers,
    record_tsk_recover_stderr,
    run_extraction_gap_recovery,
    text_runner_stream_adapter,
)
from ..process_bounds import run_bounded_command
from .checkpoint import (
    build_e01_resume_status,
    build_tsk_recover_recovery_scope,
    e01_extract_dir_layout,
    set_checkpoint_stage,
    write_e01_stage_checkpoint,
)
from .context import ExtractionContext
from .contract import (
    TSK_RECOVER_SCOPE_FLAGS,
    CommandRunner,
    E01ExtractionError,
    ToolResolver,
)
from .damage_warnings import UNCHECKED_CHUNKS_WARNING, acquisition_error_warnings
from .fat_times import record_fat_times
from .partitions import (
    build_partition_selection_metadata,
    fsstat_filesystem_description,
    mark_selected_partition,
    mmls_first_filesystem,
    parse_mmls_partitions,
    select_mmls_filesystem,
)
from .recovered_root import (
    build_recovered_root_manifest,
    recovered_inventory_fingerprint,
)
from .result import E01ExtractionResult
from .segments import describe_source_integrity, discover_e01_segments
from .tools import (
    command_record,
    default_runner,
    e01_preflight_summary,
    sleuthkit_direct_e01_probe,
    sleuthkit_direct_fs_probe,
    tsk_recover_timeout_seconds,
    unmount_e01_mount,
)
from .workflow_records import sector_offset_arguments, table_sector_size

EWFMOUNT_STRATEGY = "ewfmount-fuse"
DIRECT_EWF_STRATEGY = "sleuthkit-direct-ewf"
EwfProbe = subprocess.CompletedProcess[str] | None


def probe_direct_ewf(
    source_path: Path,
    runner: CommandRunner,
    tool_resolver: ToolResolver,
    command_history: list[dict[str, object]],
) -> tuple[EwfProbe, EwfProbe]:
    partition = sleuthkit_direct_e01_probe(source_path, runner=runner, tool_resolver=tool_resolver)
    if partition is not None:
        command_history.append(command_record("partition-enumeration", ["mmls", str(source_path)], partition))
        return partition, None
    volume = sleuthkit_direct_fs_probe(source_path, runner=runner, tool_resolver=tool_resolver)
    if volume is not None:
        command_history.append(
            command_record("whole-volume-filesystem-detection", ["fsstat", "-o", "0", str(source_path)], volume)
        )
    return None, volume


def _resolve_stream_runner(runner: CommandRunner, stream_runner: StreamRunner | None) -> tuple[StreamRunner, int]:
    if stream_runner is not None:
        return stream_runner, 1
    if runner is default_runner:
        return default_stream_runner, gap_recovery_workers()
    return text_runner_stream_adapter(runner), 1


def run_e01_extraction_gap_stage(
    *,
    stage: Path,
    extract_dir: Path,
    raw_image: Path | Sequence[Path],
    start_sector: int,
    sector_size: int,
    runner: CommandRunner,
    stream_runner: StreamRunner | None,
    tool_resolver: ToolResolver,
    tsk_stderr: str | None,
    checkpoint_payload: dict[str, object],
    checkpoint_path: Path,
    command_history: list[dict[str, object]],
) -> list[str]:
    """P14/P15/P17: persist tsk_recover stderr, then recover coverage gaps.

    Never fails the extraction: errors become a ``failed`` stage row plus a warning.
    """
    warnings: list[str] = []
    gap_row: dict[str, object]
    missing = [tool for tool in ("fls", "icat") if tool_resolver(tool) is None]
    if not gap_recovery_enabled() or missing:
        if tsk_stderr is not None:
            record_tsk_recover_stderr(stage, extract_dir, tsk_stderr)
        if missing and gap_recovery_enabled():
            gap_row = {"status": "skipped", "reason": "missing tools", "missing_tools": missing}
            warnings.append(
                "Sleuth Kit fls/icat not found; long-path, zero-byte, and ADS coverage gaps of tsk_recover were not recovered."
            )
        else:
            gap_row = {"status": "skipped", "reason": "disabled by RAPIDTRIAGE_E01_GAP_RECOVERY"}
    else:
        effective_runner, workers = _resolve_stream_runner(runner, stream_runner)
        try:
            summary = run_extraction_gap_recovery(
                stage=stage,
                extract_dir=extract_dir,
                image=raw_image,
                offset_sector=start_sector,
                sector_size=sector_size,
                stream_runner=effective_runner,
                tsk_stderr=tsk_stderr,
                workers=workers,
            )
        except Exception as exc:
            gap_row = {"status": "failed", "error": f"{type(exc).__name__}: {exc}"}
            warnings.append(f"Extraction coverage-gap recovery failed: {type(exc).__name__}: {exc}")
        else:
            for row in summary.get("commands") or ():
                if isinstance(row, Mapping):
                    command_history.append({"stage": "extraction-gap-recovery", **dict(row)})
            gap_row = {key: value for key, value in summary.items() if key != "commands"}
            warnings.extend(str(item) for item in summary.get("warnings") or ())
            first_part = raw_image if isinstance(raw_image, Path) else raw_image[0]
            warnings.extend(record_fat_times(stage, first_part, start_sector * sector_size))
            long_path = summary.get("long_path") if isinstance(summary.get("long_path"), Mapping) else {}
            if long_path and int(long_path.get("recovered_count") or 0):
                warnings.append(
                    f"{long_path.get('recovered_count')} files beyond Windows MAX_PATH were recovered with icat into "
                    f"{stage / 'long'}; the files index shows their original paths."
                )
    deleted_files = gap_row.get("deleted_files")
    if isinstance(deleted_files, Mapping) and deleted_files["separated_path_count"]:
        # WHY: a resume compares the tree with this manifest's digests, and separating the versions rewrote files.
        recovered_manifest = build_recovered_root_manifest(extract_dir)
        checkpoint_payload["recovered_root_manifest"] = recovered_manifest
        checkpoint_payload["recovered_inventory_fingerprint"] = recovered_inventory_fingerprint(recovered_manifest)
    set_checkpoint_stage(checkpoint_payload, "extraction-gap-recovery", gap_row)
    checkpoint_payload["command_history"] = command_history
    write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
    return warnings


def extract_e01_external(
    context: ExtractionContext,
    *,
    partition_probe: EwfProbe,
    volume_probe: EwfProbe,
    runner: CommandRunner,
    tool_resolver: ToolResolver,
    stream_runner: StreamRunner | None,
) -> E01ExtractionResult:
    """Recover files with tsk_recover from the ewfmount raw view, or from the segment set itself.

    ``partition_probe`` / ``volume_probe`` are the results of :func:`probe_direct_ewf` when this
    Sleuth Kit already read the image without ewfmount.
    """
    source_path, extract_dir = context.source_path, context.extract_dir
    checkpoint_path, command_history = context.checkpoint_path, context.command_history
    direct_ewf_read = partition_probe is not None or volume_probe is not None
    mount_strategy = DIRECT_EWF_STRATEGY if direct_ewf_read else EWFMOUNT_STRATEGY
    recovery_scope = build_tsk_recover_recovery_scope()
    checkpoint_payload = context.checkpoint_payload(
        recovery_scope=recovery_scope,
        mount_strategy=mount_strategy,
        tool_inputs={
            "mount_tool": "sleuthkit-libewf" if direct_ewf_read else "ewfmount",
            "partition_tool": "mmls",
            "recovery_tool": "tsk_recover",
            "recovery_scope": recovery_scope,
            "requested_start_sector": context.requested_start_sector,
        },
        extract_dir=str(extract_dir),
        extract_dir_layout=e01_extract_dir_layout(extract_dir),
        stages={
            "dependency-preflight": {
                "status": "completed",
                "missing_tools": list(context.missing_tools),
                "mount_strategy": mount_strategy,
                "preflight_summary": e01_preflight_summary(context.tool_preflight, missing_tools=[]),
            }
        },
    )
    write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)

    try:
        if not direct_ewf_read:
            partition_probe, volume_probe = _mount_ewf(context, checkpoint_payload, runner, tool_resolver)
            if partition_probe is not None or volume_probe is not None:
                direct_ewf_read = True
                mount_strategy = DIRECT_EWF_STRATEGY
                checkpoint_payload["mount_strategy"] = mount_strategy
                checkpoint_payload["tool_inputs"]["mount_tool"] = "sleuthkit-libewf"
                checkpoint_payload["stages"]["dependency-preflight"]["mount_strategy"] = mount_strategy
        raw_image = source_path if direct_ewf_read else context.mount_dir / "ewf1"

        if direct_ewf_read:
            checkpoint_payload["stages"].setdefault("mount-ewf", {
                "status": "skipped",
                "reason": "Sleuth Kit read the E01/Ex01 segment set directly",
            })
        if volume_probe is not None:
            partition_table = _whole_volume_partition_table(context, checkpoint_payload, volume_probe)
            recommended_sector = start_sector = 0
        else:
            partition_table, recommended_sector, start_sector = _enumerate_partitions(
                context, checkpoint_payload, raw_image, partition_probe, runner
            )
        partition_selection = build_partition_selection_metadata(
            partition_table,
            selected_start_sector=start_sector,
            recommended_start_sector=recommended_sector,
            requested_start_sector=context.requested_start_sector,
        )
        marked = mark_selected_partition(
            partition_table,
            start_sector,
            recommended_start_sector=recommended_sector,
        )
        checkpoint_payload["partition_table"] = marked
        checkpoint_payload["partition_selection"] = partition_selection
        write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)

        recover_result = _run_tsk_recover(
            context, checkpoint_payload, raw_image, start_sector, partition_table, runner
        )
        container_damage = {"chunk_check": "not-checked", **acquisition_error_facts(discover_e01_segments(source_path))}
        recovered_manifest = {**build_recovered_root_manifest(extract_dir), "container_damage": container_damage}
        checkpoint_payload["completed"] = True
        checkpoint_payload["resume_ready"] = True
        checkpoint_payload["raw_image_path"] = str(raw_image)
        checkpoint_payload["recovered_root_manifest"] = recovered_manifest
        checkpoint_payload["recovered_inventory_fingerprint"] = recovered_inventory_fingerprint(recovered_manifest)
        write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
        gap_warnings = run_e01_extraction_gap_stage(
            stage=context.stage,
            extract_dir=extract_dir,
            raw_image=raw_image,
            start_sector=start_sector,
            sector_size=table_sector_size(partition_table),
            runner=runner,
            stream_runner=stream_runner,
            tool_resolver=tool_resolver,
            tsk_stderr=str(recover_result.stderr or ""),
            checkpoint_payload=checkpoint_payload,
            checkpoint_path=checkpoint_path,
            command_history=command_history,
        )
        sector_size = table_sector_size(partition_table)
        if media.pyewf is None and media.is_ewf_file(raw_image) and tool_resolver("blkcat") is not None:
            blkcat = ["blkcat", *sector_offset_arguments(start_sector, sector_size), str(raw_image)]
            effective_runner, _workers = _resolve_stream_runner(runner, stream_runner)
            write_vss_volume_copy(extract_dir, lambda: blkcat_volume(blkcat, effective_runner))
        else:
            write_vss_volume_copy(extract_dir, lambda: image_volume(raw_image, start_sector * sector_size))
        warnings: list[str] = []
        if direct_ewf_read:
            warnings.append(
                "ewfmount was unavailable; the installed Sleuth Kit read the E01/Ex01 segment set directly. "
                "Verify the build's EWF support and preserve command history for provenance."
            )
        if partition_selection and not partition_selection.get("selected_supported_filesystem_hint"):
            warnings.append(
                "Selected partition has no recognized filesystem description in mmls output "
                "(possible mojibake or unsupported layout); recovery proceeded via Sleuth Kit "
                "on the largest data partition — verify the filesystem before relying on results."
            )
        warnings.append(
            "E01/Ex01 direct extraction is an orchestrated libewf/Sleuth Kit workflow; validate results against case requirements."
        )
        warnings.extend((UNCHECKED_CHUNKS_WARNING, *acquisition_error_warnings(container_damage)))
        warnings.extend(gap_warnings)
        return E01ExtractionResult(
            source_path=source_path,
            stage_dir=context.stage,
            mount_dir=context.mount_dir,
            raw_image_path=raw_image,
            extract_dir=extract_dir,
            partition_start_sector=start_sector,
            source_integrity=describe_source_integrity(source_path),
            tool_preflight=tuple(context.tool_preflight),
            partition_table=tuple(marked),
            partition_selection=partition_selection,
            command_history=tuple(command_history),
            warnings=tuple(warnings),
            resume_status=build_e01_resume_status(checkpoint_path, checkpoint_payload, resumed=False),
            recovered_root_manifest=dict(checkpoint_payload["recovered_root_manifest"]),
            segment_set_profile=context.segment_set_profile,
            recovery_scope=recovery_scope,
            mount_strategy=mount_strategy,
        )
    finally:
        if partition_probe is None and volume_probe is None:
            unmount_e01_mount(context.mount_dir, runner=runner, tool_resolver=tool_resolver)


def _mount_ewf(
    context: ExtractionContext,
    checkpoint_payload: dict[str, object],
    runner: CommandRunner,
    tool_resolver: ToolResolver,
) -> tuple[EwfProbe, EwfProbe]:
    """Mount with ewfmount; when it has no FUSE layer, the probes of a direct Sleuth Kit read."""
    command = ["ewfmount", str(context.source_path), str(context.mount_dir)]
    result = runner(command)
    context.command_history.append(command_record("mount-ewf", command, result))
    checkpoint_payload["command_history"] = context.command_history
    set_checkpoint_stage(
        checkpoint_payload, "mount-ewf", {"status": "completed" if result.returncode == 0 else "failed"}
    )
    write_e01_stage_checkpoint(context.checkpoint_path, checkpoint_payload)
    if result.returncode == 0:
        return None, None
    detail = (result.stderr or "").strip()
    if "no sub system to mount ewf format" in detail.lower():
        partition_probe, volume_probe = probe_direct_ewf(
            context.source_path, runner, tool_resolver, context.command_history
        )
        if partition_probe is not None or volume_probe is not None:
            return partition_probe, volume_probe
    raise E01ExtractionError(f"ewfmount failed: {detail}")


def _whole_volume_partition_table(
    context: ExtractionContext,
    checkpoint_payload: dict[str, object],
    volume_probe: subprocess.CompletedProcess[str],
) -> list[dict[str, object]]:
    """The one row standing for a bare filesystem image, which can only be recovered at sector 0."""
    description = fsstat_filesystem_description(volume_probe.stdout or "")
    checkpoint_payload["command_history"] = context.command_history
    set_checkpoint_stage(
        checkpoint_payload,
        "partition-enumeration",
        {
            "status": "skipped",
            "reason": "no partition table; fsstat -o 0 detected a whole-volume filesystem",
        },
    )
    write_e01_stage_checkpoint(context.checkpoint_path, checkpoint_payload)
    # Whole-volume filesystem: no partition table was enumerated, so
    # the recovery offset is the sector the fsstat probe validated.
    if context.requested_start_sector not in (None, 0):
        raise E01ExtractionError(
            f"requested partition start sector {context.requested_start_sector} but the image has no "
            "partition table; whole-volume filesystem recovery is only available at sector 0"
        )
    return [
        {
            "slot": 0,
            "partition_number": 0,
            "start_sector": 0,
            "sector_count": 0,
            "sector_size_bytes": 512,
            "byte_offset": 0,
            "size_bytes": 0,
            "description": description or "whole-volume filesystem",
            "filesystem_guess": description.lower(),
            "boot_flag": False,
            "supported_filesystem_hint": True,
            "recommended_for_recovery": True,
            "selected_for_recovery": True,
            "manual_override_allowed": True,
            "whole_volume_filesystem": True,
        }
    ]


def _enumerate_partitions(
    context: ExtractionContext,
    checkpoint_payload: dict[str, object],
    raw_image: Path,
    partition_probe: EwfProbe,
    runner: CommandRunner,
) -> tuple[list[dict[str, object]], int | None, int]:
    """``(partition table, recommended start sector, selected start sector)`` from mmls."""
    mmls_result = partition_probe
    if mmls_result is None:
        if not raw_image.exists():
            raise E01ExtractionError(f"ewfmount did not expose expected raw image: {raw_image}")
        command = ["mmls", str(raw_image)]
        mmls_result = runner(command)
        context.command_history.append(command_record("partition-enumeration", command, mmls_result))
    checkpoint_payload["command_history"] = context.command_history
    set_checkpoint_stage(
        checkpoint_payload, "partition-enumeration", {"status": "completed" if mmls_result.returncode == 0 else "failed"}
    )
    write_e01_stage_checkpoint(context.checkpoint_path, checkpoint_payload)
    if mmls_result.returncode != 0:
        raise E01ExtractionError(f"mmls failed: {(mmls_result.stderr or '').strip()}")
    partition_table = parse_mmls_partitions(mmls_result.stdout)
    recommended_sector = mmls_first_filesystem(mmls_result.stdout)
    start_sector = select_mmls_filesystem(
        mmls_result.stdout,
        preferred_start_sector=context.requested_start_sector,
    )
    if start_sector is None:
        raise E01ExtractionError("mmls could not find a FAT/exFAT/NTFS/basic-data filesystem partition")
    return partition_table, recommended_sector, start_sector


def _run_tsk_recover(
    context: ExtractionContext,
    checkpoint_payload: dict[str, object],
    raw_image: Path,
    start_sector: int,
    partition_table: list[dict[str, object]],
    runner: CommandRunner,
) -> subprocess.CompletedProcess[str]:
    recover_command = [
        "tsk_recover",
        *TSK_RECOVER_SCOPE_FLAGS,
        *sector_offset_arguments(start_sector, table_sector_size(partition_table)),
        str(raw_image),
        str(context.extract_dir),
    ]
    selected_partition = next(
        (p for p in partition_table if p.get("start_sector") == start_sector),
        {},
    )
    selected_partition_bytes = int(
        selected_partition.get("size_bytes")
        or int(selected_partition.get("sector_count") or 0)
        * int(selected_partition.get("sector_size_bytes") or 512)
        # Whole-volume recovery has no partition row — the compressed
        # segment total is a lower bound on the bytes to walk.
        or context.segment_set_profile.get("total_size_bytes")
        or 0
    )
    recover_timeout = tsk_recover_timeout_seconds(selected_partition_bytes)
    checkpoint_payload["tool_inputs"].update(
        tsk_recover_argv=recover_command, tsk_recover_timeout_seconds=recover_timeout
    )
    if runner is default_runner:
        recover_result = run_bounded_command(
            recover_command, timeout_seconds=recover_timeout, encoding="utf-8"
        )
    else:
        recover_result = runner(recover_command)
    context.command_history.append(command_record("read-only-filesystem-recovery", recover_command, recover_result))
    set_checkpoint_stage(
        checkpoint_payload,
        "read-only-filesystem-recovery",
        {"status": "completed" if recover_result.returncode == 0 else "failed"},
    )
    if recover_result.returncode != 0:
        write_e01_stage_checkpoint(context.checkpoint_path, checkpoint_payload)
        raise E01ExtractionError(f"tsk_recover failed: {(recover_result.stderr or '').strip()}")
    return recover_result

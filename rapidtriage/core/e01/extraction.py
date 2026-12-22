"""Extraction of an E01/Ex01 image into a triageable folder."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path

from ..e01_lazy import ensure_lazy_tree
from ..e01_native import ExtractProgress, native_e01_available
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
    e01_checkpoint_resume_ready,
    e01_extract_dir_layout,
    load_e01_stage_checkpoint,
    resolve_e01_extract_dir,
    write_e01_stage_checkpoint,
)
from .contract import (
    E01_REQUIRED_TOOLS,
    E01_STAGE_CHECKPOINT_NAME,
    E01_STAGE_CHECKPOINT_VERSION,
    TSK_RECOVER_SCOPE_FLAGS,
    CommandRunner,
    E01ExtractionError,
    ToolResolver,
)
from .native_extraction import _extract_e01_native_fallback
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
from .segments import (
    build_e01_segment_set_profile,
    describe_source_integrity,
    e01_source_signature,
    is_e01_path,
)
from .tools import (
    collect_tool_preflight,
    command_record,
    default_runner,
    e01_preflight_summary,
    missing_e01_tools,
    sleuthkit_direct_e01_probe,
    sleuthkit_direct_fs_probe,
    tsk_recover_timeout_seconds,
    unmount_e01_mount,
)

E01_ENGINE_ENV_VAR = "RAPIDTRIAGE_E01_ENGINE"
E01_ENGINE_CHOICES = ("auto", "native", "external")


def resolve_e01_engine(engine: str | None = None) -> str:
    """Resolve the E01 decoding engine: explicit argument > env > ``auto``.

    ``auto`` prefers the in-process pyewf + dissect.ntfs path and falls back
    to ewfmount/Sleuth Kit when the native path is unavailable or fails.
    ``native`` forces the in-process path; ``external`` forces ewfmount/TSK.
    """
    raw = (engine or os.environ.get(E01_ENGINE_ENV_VAR) or "auto").strip().lower()
    if raw not in E01_ENGINE_CHOICES:
        raise E01ExtractionError(
            f"unsupported E01 engine {raw!r}; expected one of {', '.join(E01_ENGINE_CHOICES)}"
        )
    return raw


def _probe_direct_ewf(
    source_path: Path,
    runner: CommandRunner,
    tool_resolver: ToolResolver,
    command_history: list[dict[str, object]],
) -> tuple[subprocess.CompletedProcess[str] | None, subprocess.CompletedProcess[str] | None]:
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
    raw_image: Path,
    start_sector: int,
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
    stages = dict(checkpoint_payload.get("stages") or {})
    warnings: list[str] = []
    missing = [tool for tool in ("fls", "icat") if tool_resolver(tool) is None]
    if not gap_recovery_enabled() or missing:
        if tsk_stderr is not None:
            record_tsk_recover_stderr(stage, extract_dir, tsk_stderr)
        if missing and gap_recovery_enabled():
            stages["extraction-gap-recovery"] = {"status": "skipped", "reason": "missing tools", "missing_tools": missing}
            warnings.append(
                "Sleuth Kit fls/icat not found; long-path, zero-byte, and ADS coverage gaps of tsk_recover were not recovered."
            )
        else:
            stages["extraction-gap-recovery"] = {"status": "skipped", "reason": "disabled by RAPIDTRIAGE_E01_GAP_RECOVERY"}
    else:
        effective_runner, workers = _resolve_stream_runner(runner, stream_runner)
        try:
            summary = run_extraction_gap_recovery(
                stage=stage,
                extract_dir=extract_dir,
                image=raw_image,
                offset_sector=start_sector,
                stream_runner=effective_runner,
                tsk_stderr=tsk_stderr,
                workers=workers,
            )
        except Exception as exc:
            stages["extraction-gap-recovery"] = {"status": "failed", "error": f"{type(exc).__name__}: {exc}"}
            warnings.append(f"Extraction coverage-gap recovery failed: {type(exc).__name__}: {exc}")
        else:
            for row in summary.get("commands") or ():
                if isinstance(row, Mapping):
                    command_history.append({"stage": "extraction-gap-recovery", **dict(row)})
            stages["extraction-gap-recovery"] = {key: value for key, value in summary.items() if key != "commands"}
            warnings.extend(str(item) for item in summary.get("warnings") or ())
            long_path = summary.get("long_path") if isinstance(summary.get("long_path"), Mapping) else {}
            if long_path and int(long_path.get("recovered_count") or 0):
                warnings.append(
                    f"{long_path.get('recovered_count')} files beyond Windows MAX_PATH were recovered with icat into "
                    f"{stage / 'long'}; the files index shows their original paths."
                )
    checkpoint_payload["stages"] = stages
    checkpoint_payload["command_history"] = command_history
    write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
    return warnings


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
) -> E01ExtractionResult:
    source_path = e01_path.expanduser().resolve()
    if not source_path.is_file():
        raise E01ExtractionError(f"E01 image not found: {source_path}")
    if not is_e01_path(source_path):
        raise E01ExtractionError(f"unsupported E01 image extension: {source_path.name}")

    stage = stage_dir.expanduser().resolve()
    mount_dir = stage / "_ewfmount"
    raw_image = mount_dir / "ewf1"
    checkpoint_path = stage / E01_STAGE_CHECKPOINT_NAME
    checkpoint = load_e01_stage_checkpoint(checkpoint_path)
    extract_dir = resolve_e01_extract_dir(stage, checkpoint)
    stage.mkdir(parents=True, exist_ok=True)
    mount_dir.mkdir(parents=True, exist_ok=True)
    extract_dir.mkdir(parents=True, exist_ok=True)
    source_signature = e01_source_signature(source_path)
    segment_set_profile = build_e01_segment_set_profile(source_path)

    missing = missing_e01_tools(tool_resolver)
    tool_preflight = collect_tool_preflight(E01_REQUIRED_TOOLS, runner=runner, tool_resolver=tool_resolver)
    if e01_checkpoint_resume_ready(
        checkpoint,
        source_signature=source_signature,
        requested_start_sector=partition_start_sector,
        extract_dir=extract_dir,
    ):
        # WHY: a resumed run reads the planned tree's files again, so the image-backed evidence provider must be serving.
        ensure_lazy_tree(extract_dir)
        partition_selection = dict(checkpoint.get("partition_selection") or {})
        partition_table = list(checkpoint.get("partition_table") or [])
        selected_start_sector = int(partition_selection.get("selected_start_sector") or 0)
        resume_warnings = [
            "E01 extraction resumed from a completed filesystem recovery checkpoint; verify checkpoint provenance before report use."
        ]
        gap_stage = dict(checkpoint.get("stages") or {}).get("extraction-gap-recovery")
        resumed_raw_image = Path(str(checkpoint.get("raw_image_path") or raw_image))
        gap_stage_done = isinstance(gap_stage, Mapping) and gap_stage.get("status") in {"completed", "skipped"}
        if not gap_stage_done and checkpoint.get("mount_strategy") == "sleuthkit-direct-ewf" and resumed_raw_image.is_file():
            # Pre-P14 checkpoint: recover coverage gaps without re-running tsk_recover.
            resume_history = [dict(row) for row in checkpoint.get("command_history") or [] if isinstance(row, Mapping)]
            recover_row = next(
                (row for row in resume_history if row.get("purpose") == "read-only-filesystem-recovery"),
                None,
            )
            resume_payload = dict(checkpoint)
            resume_payload["extract_dir_layout"] = e01_extract_dir_layout(extract_dir)
            resume_warnings.extend(
                run_e01_extraction_gap_stage(
                    stage=stage,
                    extract_dir=extract_dir,
                    raw_image=resumed_raw_image,
                    start_sector=selected_start_sector,
                    runner=runner,
                    stream_runner=stream_runner,
                    tool_resolver=tool_resolver,
                    # Older checkpoints only kept the 2000-char stderr preview.
                    tsk_stderr=str(recover_row.get("stderr_preview") or "") if recover_row else None,
                    checkpoint_payload=resume_payload,
                    checkpoint_path=checkpoint_path,
                    command_history=resume_history,
                )
            )
            checkpoint = resume_payload
        return E01ExtractionResult(
            source_path=source_path,
            stage_dir=stage,
            mount_dir=mount_dir,
            raw_image_path=resumed_raw_image,
            extract_dir=extract_dir,
            partition_start_sector=selected_start_sector,
            source_integrity=describe_source_integrity(source_path),
            tool_preflight=tuple(tool_preflight),
            partition_table=tuple(partition_table),
            partition_selection=partition_selection,
            command_history=tuple(checkpoint.get("command_history") or ()),
            recovered_root_manifest=dict(checkpoint.get("recovered_root_manifest") or {}),
            segment_set_profile=dict(checkpoint.get("segment_set_profile") or segment_set_profile),
            mount_strategy=str(checkpoint.get("mount_strategy") or "ewfmount-fuse"),
            warnings=tuple(resume_warnings),
            resume_status=build_e01_resume_status(checkpoint_path, checkpoint, resumed=True),
            recovery_scope=build_tsk_recover_recovery_scope(),
        )
    command_history: list[dict[str, object]] = []
    direct_ewf_probe: subprocess.CompletedProcess[str] | None = None
    direct_fs_probe: subprocess.CompletedProcess[str] | None = None
    resolved_engine = resolve_e01_engine(engine)
    native_enabled = native_e01_available()

    if resolved_engine == "native":
        if not native_enabled:
            from ..e01_native import native_e01_status

            missing_modules = "; ".join(native_e01_status()["problems"])
            raise E01ExtractionError(
                f"native E01 engine requested but modules are unavailable: {missing_modules}. "
                "Install the `native-e01` extra (pyewf + dissect.ntfs), select engine=external, "
                f"or unset {E01_ENGINE_ENV_VAR}."
            )
        return _extract_e01_native_fallback(
            source_path=source_path,
            stage=stage,
            mount_dir=mount_dir,
            extract_dir=extract_dir,
            checkpoint_path=checkpoint_path,
            source_signature=source_signature,
            segment_set_profile=segment_set_profile,
            partition_start_sector=partition_start_sector,
            tool_preflight=tool_preflight,
            missing_tools=list(missing),
            command_history=command_history,
            engine_note="requested",
            on_progress=on_progress,
        )

    native_failure: E01ExtractionError | None = None
    if resolved_engine == "auto" and native_enabled:
        try:
            return _extract_e01_native_fallback(
                source_path=source_path,
                stage=stage,
                mount_dir=mount_dir,
                extract_dir=extract_dir,
                checkpoint_path=checkpoint_path,
                source_signature=source_signature,
                segment_set_profile=segment_set_profile,
                partition_start_sector=partition_start_sector,
                tool_preflight=tool_preflight,
                missing_tools=list(missing),
                command_history=command_history,
                engine_note="preferred",
                on_progress=on_progress,
            )
        except E01ExtractionError as exc:
            native_failure = exc
            command_history.append(
                {
                    "stage": "native-filesystem-recovery",
                    "purpose": "native-filesystem-recovery",
                    "command": ["pyewf+dissect.ntfs", str(source_path)],
                    "status": "failed",
                    "error": str(exc),
                    "fallback": "external-tools",
                }
            )

    if missing:
        blocked = True
        if missing == ["ewfmount"]:
            direct_ewf_probe, direct_fs_probe = _probe_direct_ewf(source_path, runner, tool_resolver, command_history)
            blocked = direct_ewf_probe is None and direct_fs_probe is None
        if blocked and resolved_engine == "auto" and native_enabled and native_failure is None:
            return _extract_e01_native_fallback(
                source_path=source_path,
                stage=stage,
                mount_dir=mount_dir,
                extract_dir=extract_dir,
                checkpoint_path=checkpoint_path,
                source_signature=source_signature,
                segment_set_profile=segment_set_profile,
                partition_start_sector=partition_start_sector,
                tool_preflight=tool_preflight,
                missing_tools=missing,
                command_history=command_history,
                on_progress=on_progress,
            )
        if blocked:
            blocked_payload: dict[str, object] = {
                "profile_version": E01_STAGE_CHECKPOINT_VERSION,
                "source_signature": source_signature,
                "requested_start_sector": partition_start_sector,
                "segment_set_profile": segment_set_profile,
                "completed": False,
                "resume_ready": False,
                "stages": {
                    "dependency-preflight": {
                        "status": "blocked",
                        "missing_tools": missing,
                    }
                },
            }
            if native_failure is not None:
                from ..e01_native import NATIVE_MOUNT_STRATEGY

                blocked_payload["mount_strategy"] = NATIVE_MOUNT_STRATEGY
                blocked_payload["stages"] = {
                    **dict(blocked_payload["stages"]),
                    "native-filesystem-recovery": {
                        "status": "failed",
                        "error": str(native_failure),
                    },
                }
            write_e01_stage_checkpoint(checkpoint_path, blocked_payload)
            joined = ", ".join(missing)
            native_context = f" Native engine also failed: {native_failure}." if native_failure else ""
            raise E01ExtractionError(
                f"E01 direct input requires external tools: {joined}. "
                "Install libewf/Sleuth Kit, use a Sleuth Kit build with EWF support, "
                "run `rapidtriage evidence IMAGE.E01 --json` for preflight, "
                "or mount/export the image read-only with a trusted forensic tool and scan that folder."
                + native_context
            )

    direct_ewf_read = direct_ewf_probe is not None or direct_fs_probe is not None
    mount_strategy = "sleuthkit-direct-ewf" if direct_ewf_read else "ewfmount-fuse"
    if direct_ewf_read:
        raw_image = source_path
    partition_table: list[dict[str, object]] = []
    recovery_scope = build_tsk_recover_recovery_scope()
    checkpoint_payload: dict[str, object] = {
        "profile_version": E01_STAGE_CHECKPOINT_VERSION,
        "source_signature": source_signature,
        "requested_start_sector": partition_start_sector,
        "segment_set_profile": segment_set_profile,
        "recovery_scope": recovery_scope,
        "mount_strategy": mount_strategy,
        "tool_inputs": {
            "mount_tool": "sleuthkit-libewf" if direct_ewf_read else "ewfmount",
            "partition_tool": "mmls",
            "recovery_tool": "tsk_recover",
            "recovery_scope": recovery_scope,
            "requested_start_sector": partition_start_sector,
        },
        "completed": False,
        "resume_ready": False,
        "extract_dir": str(extract_dir),
        "extract_dir_layout": e01_extract_dir_layout(extract_dir),
        "stages": {
            "dependency-preflight": {
                "status": "completed",
                "missing_tools": list(missing),
                "mount_strategy": mount_strategy,
                "preflight_summary": e01_preflight_summary(tool_preflight, missing_tools=[]),
            }
        },
    }
    write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)

    try:
        if not direct_ewf_read:
            mount_result = runner(["ewfmount", str(source_path), str(mount_dir)])
            command_history.append(command_record("mount-ewf", ["ewfmount", str(source_path), str(mount_dir)], mount_result))
            checkpoint_payload["command_history"] = command_history
            checkpoint_payload["stages"] = {
                **dict(checkpoint_payload.get("stages") or {}),
                "mount-ewf": {"status": "completed" if mount_result.returncode == 0 else "failed"},
            }
            write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
            if mount_result.returncode != 0:
                detail = (mount_result.stderr or "").strip()
                if "no sub system to mount ewf format" in detail.lower():
                    direct_ewf_probe, direct_fs_probe = _probe_direct_ewf(
                        source_path, runner, tool_resolver, command_history
                    )
                if direct_ewf_probe is None and direct_fs_probe is None:
                    raise E01ExtractionError(f"ewfmount failed: {detail}")
                direct_ewf_read = True
                raw_image = source_path
                mount_strategy = "sleuthkit-direct-ewf"
                checkpoint_payload["mount_strategy"] = mount_strategy
                checkpoint_payload["tool_inputs"]["mount_tool"] = "sleuthkit-libewf"
                checkpoint_payload["stages"]["dependency-preflight"]["mount_strategy"] = mount_strategy

        if direct_ewf_read:
            checkpoint_payload["stages"].setdefault("mount-ewf", {
                "status": "skipped",
                "reason": "Sleuth Kit read the E01/Ex01 segment set directly",
            })
        if direct_fs_probe is not None and direct_ewf_probe is None:
            mmls_result = None
            partition_table = [
                {
                    "slot": 0,
                    "partition_number": 0,
                    "start_sector": 0,
                    "sector_count": 0,
                    "sector_size_bytes": 512,
                    "byte_offset": 0,
                    "size_bytes": 0,
                    "description": fsstat_filesystem_description(direct_fs_probe.stdout or "")
                    or "whole-volume filesystem",
                    "filesystem_guess": fsstat_filesystem_description(direct_fs_probe.stdout or "").lower(),
                    "boot_flag": False,
                    "supported_filesystem_hint": True,
                    "recommended_for_recovery": True,
                    "selected_for_recovery": True,
                    "manual_override_allowed": True,
                    "whole_volume_filesystem": True,
                }
            ]
            checkpoint_payload["command_history"] = command_history
            checkpoint_payload["stages"] = {
                **dict(checkpoint_payload.get("stages") or {}),
                "partition-enumeration": {
                    "status": "skipped",
                    "reason": "no partition table; fsstat -o 0 detected a whole-volume filesystem",
                },
            }
            write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
        elif direct_ewf_probe is not None:
            mmls_result = direct_ewf_probe
            checkpoint_payload["command_history"] = command_history
            checkpoint_payload["stages"] = {
                **dict(checkpoint_payload.get("stages") or {}),
                "partition-enumeration": {"status": "completed"},
            }
            write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
        else:
            if not raw_image.exists():
                raise E01ExtractionError(f"ewfmount did not expose expected raw image: {raw_image}")

            mmls_result = runner(["mmls", str(raw_image)])
            command_history.append(command_record("partition-enumeration", ["mmls", str(raw_image)], mmls_result))
        checkpoint_payload["command_history"] = command_history
        if mmls_result is not None:
            checkpoint_payload["stages"] = {
                **dict(checkpoint_payload.get("stages") or {}),
                "partition-enumeration": {"status": "completed" if mmls_result.returncode == 0 else "failed"},
            }
            write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
            if mmls_result.returncode != 0:
                raise E01ExtractionError(f"mmls failed: {(mmls_result.stderr or '').strip()}")
            partition_table = parse_mmls_partitions(mmls_result.stdout)
            recommended_sector = mmls_first_filesystem(mmls_result.stdout)
            start_sector = select_mmls_filesystem(
                mmls_result.stdout,
                preferred_start_sector=partition_start_sector,
            )
            if start_sector is None:
                raise E01ExtractionError("mmls could not find a FAT/exFAT/NTFS/basic-data filesystem partition")
        else:
            # Whole-volume filesystem: no partition table was enumerated, so
            # the recovery offset is the sector the fsstat probe validated.
            if partition_start_sector is not None and partition_start_sector != 0:
                raise E01ExtractionError(
                    f"requested partition start sector {partition_start_sector} but the image has no "
                    "partition table; whole-volume filesystem recovery is only available at sector 0"
                )
            recommended_sector = 0
            start_sector = 0
        partition_selection = build_partition_selection_metadata(
            partition_table,
            selected_start_sector=start_sector,
            recommended_start_sector=recommended_sector,
            requested_start_sector=partition_start_sector,
        )
        checkpoint_payload["partition_table"] = mark_selected_partition(
            partition_table,
            start_sector,
            recommended_start_sector=recommended_sector,
        )
        checkpoint_payload["partition_selection"] = partition_selection
        write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)

        recover_command = [
            "tsk_recover",
            *TSK_RECOVER_SCOPE_FLAGS,
            "-o",
            str(start_sector),
            str(raw_image),
            str(extract_dir),
        ]
        tool_inputs = checkpoint_payload["tool_inputs"]
        selected_partition = next(
            (p for p in partition_table if int(p.get("start_sector") or -1) == start_sector),
            {},
        )
        selected_partition_bytes = int(
            selected_partition.get("size_bytes")
            or int(selected_partition.get("sector_count") or 0)
            * int(selected_partition.get("sector_size_bytes") or 512)
            # Whole-volume recovery has no partition row — the compressed
            # segment total is a lower bound on the bytes to walk.
            or (segment_set_profile or {}).get("total_size_bytes")
            or 0
        )
        recover_timeout = tsk_recover_timeout_seconds(selected_partition_bytes)
        if isinstance(tool_inputs, dict):
            tool_inputs["tsk_recover_argv"] = recover_command
            tool_inputs["tsk_recover_timeout_seconds"] = recover_timeout
        if runner is default_runner:
            recover_result = run_bounded_command(
                recover_command, timeout_seconds=recover_timeout, encoding="utf-8"
            )
        else:
            recover_result = runner(recover_command)
        command_history.append(command_record("read-only-filesystem-recovery", recover_command, recover_result))
        checkpoint_payload["command_history"] = command_history
        checkpoint_payload["stages"] = {
            **dict(checkpoint_payload.get("stages") or {}),
            "read-only-filesystem-recovery": {"status": "completed" if recover_result.returncode == 0 else "failed"},
        }
        if recover_result.returncode != 0:
            write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
            raise E01ExtractionError(f"tsk_recover failed: {(recover_result.stderr or '').strip()}")
        recovered_manifest = build_recovered_root_manifest(extract_dir)
        checkpoint_payload["completed"] = True
        checkpoint_payload["resume_ready"] = True
        checkpoint_payload["extract_dir"] = str(extract_dir)
        checkpoint_payload["raw_image_path"] = str(raw_image)
        checkpoint_payload["recovered_root_manifest"] = recovered_manifest
        checkpoint_payload["recovered_inventory_fingerprint"] = recovered_inventory_fingerprint(recovered_manifest)
        write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
        gap_warnings = run_e01_extraction_gap_stage(
            stage=stage,
            extract_dir=extract_dir,
            raw_image=raw_image,
            start_sector=start_sector,
            runner=runner,
            stream_runner=stream_runner,
            tool_resolver=tool_resolver,
            tsk_stderr=str(recover_result.stderr or ""),
            checkpoint_payload=checkpoint_payload,
            checkpoint_path=checkpoint_path,
            command_history=command_history,
        )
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
        warnings.extend(gap_warnings)
        return E01ExtractionResult(
            source_path=source_path,
            stage_dir=stage,
            mount_dir=mount_dir,
            raw_image_path=raw_image,
            extract_dir=extract_dir,
            partition_start_sector=start_sector,
            source_integrity=describe_source_integrity(source_path),
            tool_preflight=tuple(tool_preflight),
            partition_table=tuple(
                mark_selected_partition(
                    partition_table,
                    start_sector,
                    recommended_start_sector=recommended_sector,
                )
            ),
            partition_selection=partition_selection,
            command_history=tuple(command_history),
            warnings=tuple(warnings),
            resume_status=build_e01_resume_status(checkpoint_path, checkpoint_payload, resumed=False),
            recovered_root_manifest=recovered_manifest,
            segment_set_profile=segment_set_profile,
            recovery_scope=recovery_scope,
            mount_strategy=mount_strategy,
        )
    finally:
        if direct_ewf_probe is None and direct_fs_probe is None:
            unmount_e01_mount(mount_dir, runner=runner, tool_resolver=tool_resolver)

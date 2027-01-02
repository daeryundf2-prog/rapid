"""RAW/split image recovery, its result, and its checkpoint."""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, field, replace
from pathlib import Path

from ..e01 import (
    TSK_RECOVER_SCOPE_FLAGS,
    E01ExtractionError,
    build_image_stage_control_contract,
    build_recovered_root_manifest,
    build_tsk_recover_recovery_scope,
    collect_tool_preflight,
    command_record,
    default_runner,
    describe_source_integrity,
    image_commercial_uplift_evidence,
    image_core_accuracy_gates,
    image_report_grade_assessment,
    image_validation_matrix,
    mark_selected_partition,
    mmls_first_filesystem,
    mmls_sector_size_bytes,
    parse_mmls_partitions,
    recovered_inventory_fingerprint,
    run_sized_command,
    select_mmls_filesystem,
    sleuthkit_direct_fs_probe,
    tsk_recover_tool_inputs_match,
)
from ..e01.checkpoint import (
    BUILT_IN_READER,
    EARLIER_OUTPUT_PENDING,
    NATIVE_PARTITION_TOOL,
    TOOL_UNKNOWN,
    e01_on_demand_resume_problem,
    load_e01_stage_checkpoint,
    write_e01_stage_checkpoint,
)
from ..e01.contract import RESUME_REFUSED, CommandRunner, ToolResolver, mapping_or_empty
from ..e01.fat_times import complete_fat_times
from ..e01.gap_stage import (
    gap_stage_done,
    recorded_recovery_stderr,
    run_extraction_gap_stage,
)
from ..e01.native_extraction import native_start_sector
from ..e01.partitions import selected_partition_bytes
from ..e01.stage_folder import (
    claim_extraction_folder,
    earlier_output,
    holds_extracted_files,
    prepared_the_chosen_way,
    refuse_former_default,
    refuse_other_partition,
    set_aside_earlier_output,
    stage_listing,
)
from ..e01.workflow_records import sector_offset_arguments, table_sector_size
from ..e01_lazy import plan_path_for
from ..e01_native import (
    ExtractProgress,
    RawMediaHandle,
    partition_at,
    partition_gap_facts,
)
from ..e01_native.partitions import (
    ENCRYPTED_GUESSES,
    RECOGNIZED_KEY,
    encryption_note,
    identify_reported_partitions,
)
from ..e01_native.vss_volume import image_volume, write_vss_volume_copy
from ..extraction_failures import StreamRunner
from ..extraction_failures.stage_files import RAW_IMAGE_STAGE_STATUS_NAME
from ..failures import (
    ENCRYPTED_VOLUME,
    image_error,
    incomplete_image_error,
    missing_tools_error,
)
from ..image_parts import is_numbered, raw_image_parts
from ..vsc import build_vsc_image_workflow_handoff
from .contract import (
    RAW_IMAGE_NATIVE_CAPABILITIES,
    RAW_IMAGE_REPORT_GRADE_BLOCKERS,
    RAW_IMAGE_REQUIRED_TOOLS,
    RAW_IMAGE_STAGE_CHECKPOINT_VERSION,
    DiskImageExtractionError,
)
from .native_extraction import (
    damaged_start,
    encrypted_start,
    is_disc_image_path,
    is_readable_disc,
    native_raw_filesystems,
    raw_image_problem,
    raw_image_refusal,
    recover_raw_image,
)
from .split_set import (
    build_split_set_profile,
    discover_split_image_parts,
    is_raw_image_path,
    missing_raw_image_tools,
)
from .workflow import (
    build_raw_split_integrated_workflow_manifest,
    build_raw_split_report_grade_validation_plan,
)


@dataclass(frozen=True)
class DiskImageExtractionResult:
    source_path: Path
    stage_dir: Path
    extract_dir: Path
    image_paths: tuple[Path, ...]
    partition_start_sector: int | None
    recovery_mode: str
    source_integrity: tuple[dict[str, object], ...] = ()
    tool_preflight: tuple[dict[str, object], ...] = ()
    partition_table: tuple[dict[str, object], ...] = ()
    split_part_warnings: tuple[str, ...] = ()
    split_set_profile: dict[str, object] = field(default_factory=dict)
    recovered_root_manifest: dict[str, object] = field(default_factory=dict)
    command_history: tuple[dict[str, object], ...] = ()
    warnings: tuple[str, ...] = ()
    recovery_scope: dict[str, object] = field(default_factory=dict)
    commercial_grade_ready: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "command": "disk-image-extract",
            "source_path": str(self.source_path),
            "stage_dir": str(self.stage_dir),
            "extract_dir": str(self.extract_dir),
            "image_paths": [str(path) for path in self.image_paths],
            "partition_start_sector": self.partition_start_sector,
            "recovery_mode": self.recovery_mode,
            "tools": list(RAW_IMAGE_REQUIRED_TOOLS),
            "source_integrity": list(self.source_integrity),
            "tool_preflight": list(self.tool_preflight),
            "partition_table": list(self.partition_table),
            "partition_gap_report": partition_gap_facts(self.image_paths[0], self.partition_table) if self.image_paths else {},
            "split_part_warnings": list(self.split_part_warnings),
            "split_set_profile": self.split_set_profile,
            "raw_split_workflow_manifest": build_raw_split_integrated_workflow_manifest(
                source_path=self.source_path,
                image_paths=self.image_paths,
                source_integrity=self.source_integrity,
                tool_preflight=self.tool_preflight,
                partition_table=self.partition_table,
                split_part_warnings=self.split_part_warnings,
                split_set_profile=self.split_set_profile,
                recovered_root_manifest=self.recovered_root_manifest,
                command_history=self.command_history,
                recovery_mode=self.recovery_mode,
                partition_start_sector=self.partition_start_sector,
                run_outputs=None,
                status_context="extraction-result",
            ),
            "report_grade_validation_plan": build_raw_split_report_grade_validation_plan(
                self.source_path,
                image_paths=self.image_paths,
                output_dir=self.stage_dir / "validation",
                expected_partition_start_sector=self.partition_start_sector,
                source_integrity=self.source_integrity,
                split_set_profile=self.split_set_profile,
                tool_preflight=self.tool_preflight,
                partition_table=self.partition_table,
                command_history=self.command_history,
                recovered_root_manifest=self.recovered_root_manifest,
                recovery_mode=self.recovery_mode,
            ),
            "vsc_workflow_handoff": build_vsc_image_workflow_handoff(
                current_root=self.extract_dir,
                source_kind="raw-split-image",
                source_path=self.source_path,
                stage_dir=self.stage_dir,
            ),
            "stage_control_contract": build_image_stage_control_contract(
                source_kind="raw-split-image",
                stage_dir=self.stage_dir,
                checkpoint_path=None,
                resume_status=None,
                stages=[
                    {"id": "dependency-preflight", "status": "completed" if self.tool_preflight else "not-recorded"},
                    {"id": "partition-selection", "status": "completed" if self.partition_start_sector is not None else self.recovery_mode},
                    {"id": "filesystem-extraction", "status": "completed"},
                ],
                checkpoint_supported=False,
                resume_supported=False,
            ),
            "recovered_root_manifest": self.recovered_root_manifest,
            "command_history": list(self.command_history),
            "warnings": list(self.warnings),
            "recovery_scope": self.recovery_scope,
            "commercial_grade_ready": self.commercial_grade_ready,
            "commercial_gap_ids": ["#23"],
            "validation_matrix": image_validation_matrix(
                gap_id="#23",
                source_integrity=bool(self.source_integrity),
                tool_preflight=bool(self.tool_preflight),
                partition_table=bool(self.partition_table) or self.recovery_mode == "whole-image",
                command_history=bool(self.command_history),
                native_complete=False,
            ),
            "core_accuracy_gates": image_core_accuracy_gates(
                23,
                {
                    "source_path": str(self.source_path),
                    "source_integrity": list(self.source_integrity),
                    "tool_preflight": list(self.tool_preflight),
                    "partition_table": list(self.partition_table),
                    "partition_start_sector": self.partition_start_sector,
                    "split_part_warnings": list(self.split_part_warnings),
                    "split_set_profile": self.split_set_profile,
                    "recovered_root_manifest": self.recovered_root_manifest,
                    "command_history": list(self.command_history),
                    "warnings": list(self.warnings),
                    "recovery_mode": self.recovery_mode,
                    "native_capabilities": dict(RAW_IMAGE_NATIVE_CAPABILITIES),
                    "limitations": RAW_IMAGE_REPORT_GRADE_BLOCKERS,
                },
            ),
            "image_report_grade_assessment": image_report_grade_assessment("#23", RAW_IMAGE_REPORT_GRADE_BLOCKERS),
            "commercial_uplift_evidence": image_commercial_uplift_evidence(
                23,
                {
                    "source_path": str(self.source_path),
                    "source_integrity": list(self.source_integrity),
                    "tool_preflight": list(self.tool_preflight),
                    "partition_table": list(self.partition_table),
                    "partition_start_sector": self.partition_start_sector,
                    "split_part_count": len(self.image_paths),
                    "split_part_warnings": list(self.split_part_warnings),
                    "split_set_profile": self.split_set_profile,
                    "recovered_root_manifest": self.recovered_root_manifest,
                    "command_history": list(self.command_history),
                    "warnings": list(self.warnings),
                    "limitations": RAW_IMAGE_REPORT_GRADE_BLOCKERS,
                },
            ),
            "native_capabilities": dict(RAW_IMAGE_NATIVE_CAPABILITIES),
            "commercial_grade_blockers": [
                "Split-image discovery and Sleuth Kit recovery need larger known-answer validation across damaged/gapped sets.",
                "Filesystem recovery is delegated to installed Sleuth Kit behavior and must be validated per filesystem/version.",
                "Full partition-table, volume-shadow, encrypted-volume, and deleted-file testimony are not native report-grade yet.",
            ],
            "safety": {
                "read_only_source": True,
                "writes_to_stage_dir_only": True,
                "fallback": "Mount/recover the image read-only with a trusted forensic suite, preserve logs, then scan that folder.",
            },
        }


def raw_image_source_signature(image_paths: Sequence[Path], source_state: str = "") -> dict[str, object]:
    """Path, size and time of the image files, and the state of the evidence (:mod:`..evidence_state`) when a run names it."""
    parts: list[dict[str, object]] = [
        {
            "path": str(path), "size": path.stat().st_size, "mtime_ns": path.stat().st_mtime_ns,
            **({"evidence_state": source_state} if source_state else {}),
        }
        for path in image_paths
    ]
    checked = raw_image_parts(image_paths)
    if checked.problem or checked.doubt:
        # WHY: versions without this mark joined what was left of an incomplete set of evidence parts; their copies are not reused.
        parts[0]["incomplete_set"] = True
    numbers = [int(path.suffix[1:]) for path in image_paths if is_numbered(path)]
    if len(set(numbers)) < len(numbers):
        # WHY: versions without this mark joined evidence parts of one number; their copies are not reused.
        parts[0]["repeated_number"] = True
    return {
        "profile_version": "raw-image-source-signature-v2",
        "parts": parts,
        "part_count": len(image_paths),
    }


def claim_raw_extraction_folder(
    stage: Path, signed_paths: Sequence[Path], *, partition_start_sector: int | None = None, former_path: Path | None = None, source_state: str = "",
) -> list[str]:
    """:func:`claim_extraction_folder` for the image that ``signed_paths`` identify."""
    checkpoint = load_e01_stage_checkpoint(stage / RAW_IMAGE_STAGE_STATUS_NAME)
    recorded = checkpoint.get("partition_start_sector")
    try:
        return claim_extraction_folder(
            stage,
            stage / "filesystem",
            checkpoint,
            raw_image_source_signature(signed_paths, source_state),
            other_partition=partition_start_sector is not None and partition_start_sector != (recorded or 0),
            former_path=former_path,
        )
    except E01ExtractionError as exc:
        raise DiskImageExtractionError(str(exc)) from exc


def raw_image_checkpoint_resume_ready(
    checkpoint: Mapping[str, object],
    *,
    source_signature: Mapping[str, object],
    extract_dir: Path,
) -> bool:
    if checkpoint.get("profile_version") != RAW_IMAGE_STAGE_CHECKPOINT_VERSION:
        return False
    if not checkpoint.get("completed") or not checkpoint.get("resume_ready"):
        return False
    if checkpoint.get("source_signature") != dict(source_signature):
        return False
    tool_inputs = checkpoint.get("tool_inputs")
    if not isinstance(tool_inputs, Mapping) or not tsk_recover_tool_inputs_match(tool_inputs):
        return False
    expected_fingerprint = checkpoint.get("recovered_inventory_fingerprint")
    if not isinstance(expected_fingerprint, Mapping):
        return False
    if not extract_dir.is_dir():
        return False
    if not any(extract_dir.iterdir()):
        return False
    current_fingerprint = recovered_inventory_fingerprint(build_recovered_root_manifest(extract_dir))
    return current_fingerprint.get("fingerprint_sha256") == expected_fingerprint.get("fingerprint_sha256")


def _command_failure_detail(result: subprocess.CompletedProcess[str]) -> str:
    return (result.stderr or "").strip() or (result.stdout or "").strip()


def _recovery_warnings(partition_table: Sequence[Mapping[str, object]], start_sector: int | None) -> tuple[str, ...]:
    unrecognized = any(
        row.get("start_sector") == start_sector and not row.get("supported_filesystem_hint") for row in partition_table
    )
    return (
        *(
            [
                "Requested partition has no recognized filesystem description in mmls output "
                "(possible mojibake or unsupported layout); recovery was delegated to Sleuth Kit as an analyst override."
            ]
            if unrecognized
            else []
        ),
        "Raw/split direct extraction is an orchestrated Sleuth Kit workflow; validate recovered paths and timestamps before reporting.",
    )


def _select_recovery_sector(
    image_paths: Sequence[Path],
    mmls_result: subprocess.CompletedProcess[str],
    partition_table: Sequence[Mapping[str, object]],
    requested_sector: int | None,
    *,
    runner: CommandRunner,
    tool_resolver: ToolResolver,
    command_history: list[dict[str, object]],
) -> int | None:
    """Start sector to recover from; ``None`` recovers the whole image without an offset."""
    if requested_sector is None:
        return mmls_first_filesystem(mmls_result.stdout) if mmls_result.returncode == 0 else None
    if requested_sector == 0 and not partition_table:
        volume_probe = sleuthkit_direct_fs_probe(
            image_paths[0], additional_parts=image_paths[1:], runner=runner, tool_resolver=tool_resolver
        )
        if volume_probe is not None:
            command_history.append(command_record(
                "whole-volume-filesystem-detection", ["fsstat", "-o", "0", *map(str, image_paths)], volume_probe
            ))
            return 0
    if mmls_result.returncode != 0:
        detail = _command_failure_detail(mmls_result)
        raise DiskImageExtractionError(f"mmls failed for raw/split image: {detail}")
    try:
        return select_mmls_filesystem(mmls_result.stdout, preferred_start_sector=requested_sector)
    except E01ExtractionError as exc:
        raise DiskImageExtractionError(str(exc)) from exc


def extract_raw_image_to_directory(
    image_path: Path,
    stage_dir: Path,
    *,
    runner: CommandRunner = default_runner,
    stream_runner: StreamRunner | None = None,
    tool_resolver: ToolResolver = shutil.which,
    partition_start_sector: int | None = None,
    on_progress: ExtractProgress | None = None,
    signed_paths: Sequence[Path] | None = None,
    source_state: str = "",
    media_note: str = "",
) -> DiskImageExtractionResult:
    """Recover one partition with Sleuth Kit, or with the built-in readers where it is not installed or
    the image is a UDF or ISO 9660 disc.

    ``signed_paths`` are the files whose state identifies the image: its own parts, unless it was converted from others.
    ``media_note`` says what of those others was missing.
    """
    source_path = image_path.expanduser().resolve()
    if not source_path.is_file():
        raise DiskImageExtractionError(f"raw disk image not found: {source_path}")
    if not (is_raw_image_path(source_path) or is_disc_image_path(source_path)):
        raise DiskImageExtractionError(f"unsupported raw disk image extension: {source_path.name}")

    missing = missing_raw_image_tools(tool_resolver)
    tool_preflight = collect_tool_preflight(RAW_IMAGE_REQUIRED_TOOLS, runner=runner, tool_resolver=tool_resolver)
    image_parts = raw_image_parts(discover_split_image_parts(source_path))
    image_paths, readable = image_parts.found, image_parts.readable
    if refusal := raw_image_refusal(image_parts):
        raise incomplete_image_error(DiskImageExtractionError(refusal), image_parts.problem)
    parts_problem = " ".join(filter(None, (media_note, raw_image_problem(image_parts))))
    if missing and not native_raw_filesystems(readable):
        if encrypted := encrypted_start(image_paths, partition_start_sector):
            raise image_error(DiskImageExtractionError(encrypted), ENCRYPTED_VOLUME)
        if parts_problem:
            error = DiskImageExtractionError(f"{parts_problem} 읽을 수 있는 앞부분에는 내장 판독기로 읽을 수 있는 파티션이 없습니다.")
            raise incomplete_image_error(error, parts_problem)
        joined = ", ".join(missing)
        error = DiskImageExtractionError(
            f"Raw/split image direct input requires external tools: {joined}. "
            "The built-in readers handle NTFS, FAT12/16/32 and exFAT partitions and UDF and ISO 9660 discs, and this image has none they can read. "
            "Install Sleuth Kit, run `rapidtriage evidence IMAGE.001 --json` for preflight, "
            "or mount/recover the image read-only with a trusted forensic tool and scan that folder."
        )
        if damaged := damaged_start(image_paths, partition_start_sector):
            raise error from damaged
        raise missing_tools_error(error, missing)

    split_set_profile = build_split_set_profile(image_paths, selected_path=source_path)
    split_part_warnings = tuple(split_set_profile["warnings"])
    stage = stage_dir.expanduser().resolve()
    signed = tuple(signed_paths or image_paths)

    def prepare_again() -> DiskImageExtractionResult:
        return extract_raw_image_to_directory(
            image_path, stage_dir, runner=runner, stream_runner=stream_runner, tool_resolver=tool_resolver,
            partition_start_sector=partition_start_sector, on_progress=on_progress, signed_paths=signed_paths,
            source_state=source_state, media_note=media_note,
        )

    try:
        anew = prepared_the_chosen_way(
            stage, stage / "filesystem", load_e01_stage_checkpoint(stage / RAW_IMAGE_STAGE_STATUS_NAME),
            raw_image_source_signature(signed, source_state), partition_start_sector, prepare_again,
        )
    except E01ExtractionError as exc:
        raise DiskImageExtractionError(str(exc)) from exc
    if anew is not None:
        return anew
    on_demand = plan_path_for(stage / "filesystem").is_file()
    if on_demand:
        # WHY: evidence: as for an E01 image, a run that read this image on demand goes on in the same way or says why it cannot.
        problem = e01_on_demand_resume_problem(
            load_e01_stage_checkpoint(stage / RAW_IMAGE_STAGE_STATUS_NAME),
            source_signature=raw_image_source_signature(signed, source_state),
            requested_start_sector=partition_start_sector,
            extract_dir=stage / "filesystem",
            profile_version=RAW_IMAGE_STAGE_CHECKPOINT_VERSION,
        )
        if problem:
            raise DiskImageExtractionError(f"{RESUME_REFUSED}: {problem}. 앞 처리의 자료는 지우지 않았습니다.")
    set_aside = () if on_demand else claim_raw_extraction_folder(
        stage, signed, partition_start_sector=partition_start_sector, source_state=source_state
    )
    if set_aside:
        result = prepare_again()
        return replace(result, warnings=(*set_aside, *result.warnings))
    extract_dir = stage / "filesystem"
    stage.mkdir(parents=True, exist_ok=True)
    extract_dir.mkdir(parents=True, exist_ok=True)

    checkpoint_path = stage / RAW_IMAGE_STAGE_STATUS_NAME
    source_signature = raw_image_source_signature(signed, source_state)
    checkpoint = load_e01_stage_checkpoint(checkpoint_path)
    earlier_sector = int(str(checkpoint.get("partition_start_sector") or 0)) if holds_extracted_files(stage, extract_dir) else None
    resume_ready = on_demand or raw_image_checkpoint_resume_ready(
        checkpoint,
        source_signature=source_signature,
        extract_dir=extract_dir,
    )

    def check_partitions(table: list[dict[str, object]], notes: list[str]) -> None:
        if not table:
            return
        try:
            with closing(RawMediaHandle(*readable)) as handle:
                identify_reported_partitions(handle, table)
        except OSError as exc:
            notes.append(f"파티션의 파일 시스템을 다시 확인하지 못했습니다. mmls의 추정값입니다 ({exc}).")

    def resume() -> DiskImageExtractionResult:
        resume_warnings = [
            "Raw/split extraction resumed from a completed recovery checkpoint; verify checkpoint provenance before report use."
        ]
        if on_demand:
            resume_warnings.extend(dict(checkpoint.get("recovered_root_manifest") or {}).get("extraction_notes_ko") or ())
        elif gap_stage_done(checkpoint):
            complete_fat_times(stage, image_paths[0], checkpoint, checkpoint.get("partition_start_sector"))
            resume_warnings.extend(dict(checkpoint.get("recovered_root_manifest") or {}).get("extraction_notes_ko") or ())
        else:
            resume_warnings.extend(
                run_extraction_gap_stage(
                    stage=stage,
                    extract_dir=extract_dir,
                    image_paths=readable,
                    parts_problem=parts_problem,
                    parts_doubt=image_parts.doubt,
                    start_sector=checkpoint.get("partition_start_sector"),
                    sector_size=table_sector_size(checkpoint.get("partition_table") or ()),
                    runner=runner,
                    stream_runner=stream_runner,
                    tool_resolver=tool_resolver,
                    tsk_stderr=recorded_recovery_stderr(checkpoint),
                    checkpoint_payload=checkpoint,
                    checkpoint_path=checkpoint_path,
                    command_history=list(checkpoint.get("command_history") or ()),
                )
            )
        # Earlier mmls checkpoints guessed from names. Correct the report without rewriting that checkpoint.
        table = [dict(row) for row in checkpoint.get("partition_table") or ()]
        if mapping_or_empty(checkpoint, "tool_inputs").get("recovery_tool") == "tsk_recover" and any(
            RECOGNIZED_KEY not in row for row in table
        ):
            check_partitions(table, resume_warnings)
        return DiskImageExtractionResult(
            source_path=source_path,
            stage_dir=stage,
            extract_dir=extract_dir,
            image_paths=image_paths,
            partition_start_sector=checkpoint.get("partition_start_sector"),
            recovery_mode=str(checkpoint.get("recovery_mode") or "partition-offset"),
            source_integrity=tuple(describe_source_integrity(path) for path in image_paths),
            tool_preflight=tuple(tool_preflight),
            partition_table=tuple(table),
            split_part_warnings=split_part_warnings,
            split_set_profile=split_set_profile,
            recovered_root_manifest=dict(checkpoint.get("recovered_root_manifest") or {}),
            command_history=tuple(checkpoint.get("command_history") or ()),
            warnings=tuple(resume_warnings),
            recovery_scope=dict(mapping_or_empty(checkpoint, "recovery_scope")) or build_tsk_recover_recovery_scope(),
        )

    def start(start_sector: int | None, tool_inputs: Mapping[str, object], earlier: str = "") -> None:
        """Refuse files of another partition; else name the image and partition before the first file is written.

        ``tool_inputs`` names the tool about to write, ``earlier`` the one whose files have to leave the folder first.
        """
        try:
            refuse_other_partition(extract_dir, earlier_sector, start_sector)
        except E01ExtractionError as exc:
            raise DiskImageExtractionError(str(exc)) from exc
        write_e01_stage_checkpoint(
            checkpoint_path,
            {
                "profile_version": RAW_IMAGE_STAGE_CHECKPOINT_VERSION,
                "source_signature": source_signature,
                "requested_start_sector": partition_start_sector,
                "partition_start_sector": start_sector,
                "completed": False,
                "tool_inputs": tool_inputs,
                **({EARLIER_OUTPUT_PENDING: earlier} if earlier else {}),
            },
        )

    earlier = earlier_output(stage, extract_dir, checkpoint)
    sleuth_kit_inputs = {"recovery_tool": "tsk_recover"}

    # WHY: a record of a partition the examiner named does not say which evidence partition a request without one means.
    same_request = partition_start_sector is not None or checkpoint.get("requested_start_sector", 0) is None
    if on_demand:
        return resume()
    if resume_ready and same_request:
        try:
            refuse_former_default(extract_dir, checkpoint, partition_start_sector, checkpoint.get("partition_start_sector"))
        except E01ExtractionError as exc:
            raise DiskImageExtractionError(str(exc)) from exc
        return resume()

    if missing or is_readable_disc(readable):
        attempted = BUILT_IN_READER if earlier == BUILT_IN_READER or not holds_extracted_files(stage, extract_dir) else TOOL_UNKNOWN
        before = stage_listing(stage, extract_dir, checkpoint_name=RAW_IMAGE_STAGE_STATUS_NAME)
        start(
            native_start_sector(lambda: RawMediaHandle(*readable), partition_start_sector),
            {"partition_tool": NATIVE_PARTITION_TOOL},
            attempted,
        )
        try:
            native = recover_raw_image(
                source_path,
                readable,
                stage,
                extract_dir,
                parts_problem=parts_problem,
                parts_doubt=image_parts.doubt,
                partition_start_sector=partition_start_sector,
                on_progress=on_progress,
                converted=signed_paths is not None,
            )
        except BaseException:
            if checkpoint and stage_listing(stage, extract_dir, checkpoint_name=RAW_IMAGE_STAGE_STATUS_NAME) == before:
                # WHY: a built-in attempt that wrote no evidence copy leaves the earlier stage record (a Sleuth Kit
                # result stays resumable and is not later taken for built-in output).
                write_e01_stage_checkpoint(checkpoint_path, checkpoint)
            raise
        recovery_mode = "whole-image" if native.whole_image else "partition-offset"
        write_e01_stage_checkpoint(
            checkpoint_path,
            {
                "profile_version": RAW_IMAGE_STAGE_CHECKPOINT_VERSION,
                "source_signature": source_signature,
                "requested_start_sector": partition_start_sector,
                "partition_start_sector": native.start_sector,
                "recovery_mode": recovery_mode,
                "recovery_scope": native.recovery_scope,
                "tool_inputs": {
                    "partition_tool": NATIVE_PARTITION_TOOL,
                    "recovery_tool": native.recovery_scope["tool"],
                    "recovery_scope": native.recovery_scope,
                },
                "partition_table": native.partition_table,
                "recovered_root_manifest": native.recovered_manifest,
                "recovered_inventory_fingerprint": recovered_inventory_fingerprint(native.recovered_manifest),
                "command_history": [native.history],
                # WHY: evidence copies of an earlier Sleuth Kit run stay in the folder, so its tool stays unknown.
                **({EARLIER_OUTPUT_PENDING: attempted} if attempted == TOOL_UNKNOWN else {}),
                "completed": True,
                "resume_ready": True,
            },
        )
        return DiskImageExtractionResult(
            source_path=source_path,
            stage_dir=stage,
            extract_dir=extract_dir,
            image_paths=image_paths,
            partition_start_sector=native.start_sector,
            recovery_mode=recovery_mode,
            source_integrity=tuple(describe_source_integrity(path) for path in image_paths),
            tool_preflight=tuple(tool_preflight),
            partition_table=tuple(native.partition_table),
            split_part_warnings=split_part_warnings,
            split_set_profile=split_set_profile,
            recovered_root_manifest=native.recovered_manifest,
            command_history=(native.history,),
            warnings=native.warnings,
            recovery_scope=native.recovery_scope,
        )

    image_arguments = [str(path) for path in readable]
    mmls_command = ["mmls", *image_arguments]
    mmls_result = runner(mmls_command)
    command_history = [command_record("partition-enumeration", mmls_command, mmls_result)]
    partition_table = parse_mmls_partitions(mmls_result.stdout) if mmls_result.returncode == 0 else []
    start_sector = _select_recovery_sector(
        readable,
        mmls_result,
        partition_table,
        partition_start_sector,
        runner=runner,
        tool_resolver=tool_resolver,
        command_history=command_history,
    )
    if resume_ready and earlier_sector == (start_sector or 0):
        return resume()
    # WHY: evidence copies of the built-in readers, or of an unknown tool, are moved aside before Sleuth Kit writes into the
    # same folder, after the partition check; the checkpoint names the tool until they are gone, so a retry still finds them.
    start(start_sector, sleuth_kit_inputs, earlier)
    set_aside_notes: list[str] = []
    if earlier:
        try:
            set_aside_notes = set_aside_earlier_output(stage, extract_dir, earlier)
        except E01ExtractionError as exc:
            raise DiskImageExtractionError(str(exc)) from exc
        start(start_sector, sleuth_kit_inputs)

    recovery_scope = build_tsk_recover_recovery_scope()
    recovery_mode = "whole-image" if start_sector is None else "partition-offset"
    sector_size = mmls_sector_size_bytes(mmls_result.stdout or "")
    command = [
        "tsk_recover",
        *TSK_RECOVER_SCOPE_FLAGS,
        *sector_offset_arguments(start_sector, sector_size),
        *image_arguments,
        str(extract_dir),
    ]
    image_bytes = sum(path.stat().st_size for path in readable)
    recover_result = run_sized_command(
        command, selected_partition_bytes(partition_table, start_sector) or image_bytes, runner=runner
    )
    command_history.append(command_record("read-only-filesystem-recovery", command, recover_result))
    check_partitions(partition_table, set_aside_notes)
    if recover_result.returncode != 0:
        detail = _command_failure_detail(recover_result)
        if start_sector is None and mmls_result.returncode != 0:
            mmls_detail = _command_failure_detail(mmls_result)
            detail = f"{detail}; mmls failed before whole-image fallback: {mmls_detail}".strip("; ")
        failure = f"tsk_recover failed for raw/split image: {detail}"
        selected = partition_at(partition_table, start_sector or 0) or {}
        if name := ENCRYPTED_GUESSES.get(str(selected.get("filesystem_guess"))):
            raise image_error(DiskImageExtractionError(encryption_note(start_sector, name)), ENCRYPTED_VOLUME)
        if not partition_table and (encrypted := encrypted_start(image_paths, start_sector)):
            raise image_error(DiskImageExtractionError(encrypted), ENCRYPTED_VOLUME)
        if parts_problem:
            error = DiskImageExtractionError(f"{parts_problem} 이 상태로는 파일 목록을 읽지 못했습니다({failure}).")
            raise incomplete_image_error(error, parts_problem)
        raise DiskImageExtractionError(failure) from damaged_start(image_paths, start_sector)
    volume_offset = (start_sector or 0) * sector_size
    write_vss_volume_copy(extract_dir, lambda: image_volume(image_paths[0], volume_offset))
    recovered_manifest = build_recovered_root_manifest(extract_dir)
    selected_partition_table = mark_selected_partition(partition_table, start_sector)

    checkpoint_payload: dict[str, object] = {
        "profile_version": RAW_IMAGE_STAGE_CHECKPOINT_VERSION,
        "source_signature": source_signature,
        "requested_start_sector": partition_start_sector,
        "partition_start_sector": start_sector,
        "recovery_mode": recovery_mode,
        "recovery_scope": recovery_scope,
        "tool_inputs": {
            "partition_tool": "mmls",
            "recovery_tool": "tsk_recover",
            "recovery_scope": recovery_scope,
            "mmls_argv": mmls_command,
            "tsk_recover_argv": command,
        },
        "partition_table": selected_partition_table,
        "recovered_root_manifest": recovered_manifest,
        "recovered_inventory_fingerprint": recovered_inventory_fingerprint(recovered_manifest),
        "command_history": command_history,
        "completed": True,
        "resume_ready": True,
    }
    write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
    gap_warnings = run_extraction_gap_stage(
        stage=stage,
        extract_dir=extract_dir,
        image_paths=readable,
        parts_problem=parts_problem,
        parts_doubt=image_parts.doubt,
        start_sector=start_sector,
        sector_size=sector_size,
        runner=runner,
        stream_runner=stream_runner,
        tool_resolver=tool_resolver,
        tsk_stderr=str(recover_result.stderr or ""),
        checkpoint_payload=checkpoint_payload,
        checkpoint_path=checkpoint_path,
        command_history=command_history,
    )

    return DiskImageExtractionResult(
        source_path=source_path,
        stage_dir=stage,
        extract_dir=extract_dir,
        image_paths=image_paths,
        partition_start_sector=start_sector,
        recovery_mode=recovery_mode,
        source_integrity=tuple(describe_source_integrity(path) for path in image_paths),
        tool_preflight=tuple(tool_preflight),
        partition_table=tuple(selected_partition_table),
        split_part_warnings=split_part_warnings,
        split_set_profile=split_set_profile,
        recovered_root_manifest=dict(checkpoint_payload["recovered_root_manifest"]),
        command_history=tuple(command_history),
        warnings=(*set_aside_notes, *_recovery_warnings(partition_table, start_sector), *gap_warnings),
        recovery_scope=recovery_scope,
    )

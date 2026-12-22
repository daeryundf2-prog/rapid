"""In-process extraction with pyewf and dissect.ntfs."""

from __future__ import annotations

from pathlib import Path

from ..e01_native import ExtractProgress
from .checkpoint import (
    build_e01_resume_status,
    build_tsk_recover_recovery_scope,
    write_e01_stage_checkpoint,
)
from .contract import E01_STAGE_CHECKPOINT_VERSION, E01ExtractionError
from .partitions import (
    _enrich_native_partitions,
    build_partition_selection_metadata,
    mark_selected_partition,
    select_native_recommended_sector,
)
from .recovered_root import (
    build_recovered_root_manifest,
    recovered_inventory_fingerprint,
)
from .result import E01ExtractionResult
from .segments import describe_source_integrity, discover_e01_segments


def _extract_e01_native_fallback(
    *,
    source_path: Path,
    stage: Path,
    mount_dir: Path,
    extract_dir: Path,
    checkpoint_path: Path,
    source_signature: dict[str, object],
    segment_set_profile: dict[str, object],
    partition_start_sector: int | None,
    tool_preflight: tuple[dict[str, object], ...],
    missing_tools: list[str],
    command_history: list[dict[str, object]],
    engine_note: str = "fallback",
    on_progress: ExtractProgress | None = None,
) -> E01ExtractionResult:
    """Recover files with pyewf + dissect.ntfs (in-process, no external tools)."""
    from ..e01_extract_engine import (
        E01_CATALOG_FILE_NAME,
        E01_PYTHON_EXTRACT_ENGINE_LABEL,
        SELECTIVE_EXTRACT_SKIP_EXTENSIONS,
        e01_selective_enabled,
        extract_engine_metadata,
        run_e01_catalog,
    )
    from ..e01_native import (
        MAX_NATIVE_EXTRACT_FILES,
        NATIVE_EXTRACT_FILES_CEILING,
        NATIVE_MAX_EXTRACT_FILES_ENV,
        NATIVE_MIN_FREE_GB_ENV,
        NATIVE_MOUNT_STRATEGY,
        extract_e01_native,
    )

    recovery_scope = build_tsk_recover_recovery_scope()
    recovery_scope = {
        **recovery_scope,
        "tool": "pyewf+dissect.ntfs",
        "note": (
            "Native Python decode path: pyewf reads the EWF segment set and "
            "dissect.ntfs walks the selected NTFS partition (allocated tree "
            "walk plus a best-effort deleted-record MFT sweep under "
            "_deleted_mft/). Engineering-grade path; not a trusted-tool "
            "substitute."
        ),
    }
    checkpoint_payload: dict[str, object] = {
        "profile_version": E01_STAGE_CHECKPOINT_VERSION,
        "source_signature": source_signature,
        "requested_start_sector": partition_start_sector,
        "segment_set_profile": segment_set_profile,
        "recovery_scope": recovery_scope,
        "mount_strategy": NATIVE_MOUNT_STRATEGY,
        "tool_inputs": {
            "mount_tool": "pyewf",
            "partition_tool": "native-mbr-gpt",
            "recovery_tool": "dissect.ntfs",
            "recovery_scope": recovery_scope,
            "requested_start_sector": partition_start_sector,
            "engine_note": engine_note,
        },
        "completed": False,
        "resume_ready": False,
        "stages": {
            "dependency-preflight": {
                "status": "completed",
                "missing_tools": list(missing_tools),
                "mount_strategy": NATIVE_MOUNT_STRATEGY,
            },
            "mount-ewf": {
                "status": "completed",
                "engine": "pyewf",
            },
        },
        "command_history": command_history,
    }
    write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)

    try:
        segments = discover_e01_segments(source_path)
        result = extract_e01_native(
            source_path,
            segments,
            extract_dir,
            partition_start_sector=partition_start_sector,
            system_dir=stage / "_system",
            on_progress=on_progress,
        )
    except Exception as exc:
        checkpoint_payload["stages"] = {
            **dict(checkpoint_payload.get("stages") or {}),
            "native-filesystem-recovery": {"status": "failed", "error": str(exc)},
        }
        write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
        raise E01ExtractionError(f"native E01 extraction failed: {exc}") from exc

    partition_table = _enrich_native_partitions(list(result.get("partition_table") or []))
    selected_start_sector = int(result.get("selected_start_sector") or 0)
    recommended_sector = select_native_recommended_sector(partition_table)
    partition_selection = build_partition_selection_metadata(
        partition_table,
        selected_start_sector=selected_start_sector,
        recommended_start_sector=recommended_sector,
        requested_start_sector=partition_start_sector,
    )
    marked = mark_selected_partition(
        partition_table,
        selected_start_sector,
        recommended_start_sector=recommended_sector,
    )
    stats = dict(result.get("stats") or {})
    # Present only when the Rust engine ran or a requested/attempted one fell back (e01_native).
    extract_engine = dict(result.get("extract_engine") or {})
    engine_label = "pyewf+rapid-extract(rust)" if extract_engine.get("active") == "rust" else E01_PYTHON_EXTRACT_ENGINE_LABEL
    # WHY: the catalog JSONL pass runs over the same segments/partition extraction used, written
    # next to `extract_dir` (never inside it, so collectors never walk it); run_e01_catalog's own
    # flag check keeps it off by default, and a failure here is recorded, never failing the run.
    selected_partition = dict(result.get("selected_partition") or {})
    materialization = dict(result.get("materialization") or {})
    catalog_status = (
        dict(materialization["catalog"])
        if materialization.get("mode") == "lazy"
        else run_e01_catalog(
            segments=segments,
            byte_offset=int(selected_partition.get("byte_offset") or 0),
            size=int(selected_partition.get("size_bytes") or 0),
            out_path=extract_dir.parent / E01_CATALOG_FILE_NAME,
        )
    )
    # WHY: provenance for whether this run kept SELECTIVE_EXTRACT_SKIP_EXTENSIONS catalog-only
    # (the Rust engine's own skipped_files/skipped_bytes land in native_extraction_stats below);
    # "active" is false on the Python fallback engine, which has no skip path (e01_native.py).
    selective_status = {
        "requested": e01_selective_enabled(),
        "active": e01_selective_enabled() and extract_engine.get("active") == "rust",
        "skip_extensions": sorted(SELECTIVE_EXTRACT_SKIP_EXTENSIONS),
    }
    if selective_status["active"]:
        # WHY: collection_index reads a catalog-only file's full bytes back from this same
        # image/partition on demand, since no real path for it exists under extract_dir.
        from ..collection_index import register_e01_image_source

        register_e01_image_source(
            extract_dir.parent, segments=segments,
            partition_offset=int(selected_partition.get("byte_offset") or 0),
            partition_size=int(selected_partition.get("size_bytes") or 0),
        )
    recovered_manifest = build_recovered_root_manifest(extract_dir)
    recovered_manifest = {
        **recovered_manifest,
        "native_extraction_stats": stats,
        "engine": engine_label,
        **({"extract_engine": extract_engine} if extract_engine else {}),
        # native_e01_extract_engine* (engine used, requested, version, fallback reason, notice).
        **extract_engine_metadata(extract_engine),
        "system_artifacts": dict(result.get("system_artifacts") or {}),
        # Records whose output name another record already took: tagged name (or none), source
        # path and MFT segment/sequence of each (first 1,000; stats count all).
        "native_output_name_collisions": list(result.get("output_name_collisions") or []),
        # WHY: e01_catalog records the catalog JSONL pass's stats (files/bytes/errors/seconds) when
        # written, else {"written": False, "reason": ...}, for the recovered-root manifest's provenance.
        "e01_catalog": catalog_status,
        "e01_selective": selective_status,
    }
    command_history.append(
        {
            "stage": "native-filesystem-recovery",
            "engine": engine_label,
            "files": stats.get("files"),
            "deleted_files": stats.get("deleted_files"),
            "errors": stats.get("errors"),
            "truncated": stats.get("truncated"),
            "name_collision_renames": stats.get("name_collision_renames"),
            "name_collisions_unresolved": stats.get("name_collisions_unresolved"),
        }
    )
    checkpoint_payload.update(
        {
            "command_history": command_history,
            "partition_table": marked,
            "partition_selection": partition_selection,
            "completed": True,
            "resume_ready": True,
            "extract_dir": str(extract_dir),
            "raw_image_path": str(source_path),
            "recovered_root_manifest": recovered_manifest,
            "recovered_inventory_fingerprint": recovered_inventory_fingerprint(recovered_manifest),
            "stages": {
                **dict(checkpoint_payload.get("stages") or {}),
                "partition-enumeration": {"status": "completed", "engine": "native-mbr-gpt"},
                "native-filesystem-recovery": {"status": "completed"},
            },
        }
    )
    write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
    if engine_note == "preferred":
        lead_warning = (
            "pyewf + dissect.ntfs decoded the E01/Ex01 segment set in-process "
            "(native engine preferred in auto mode). Validate recovered content "
            "against case requirements; this is an engineering-grade path, not "
            "a trusted-tool substitute."
        )
    elif engine_note == "requested":
        lead_warning = (
            "pyewf + dissect.ntfs decoded the E01/Ex01 segment set in-process "
            "because the native engine was explicitly requested. Validate "
            "recovered content against case requirements; this is an "
            "engineering-grade path, not a trusted-tool substitute."
        )
    else:
        lead_warning = (
            "ewfmount/Sleuth Kit were unavailable; pyewf + dissect.ntfs decoded "
            "the E01/Ex01 segment set natively. Validate recovered content "
            "against case requirements; this is an engineering-grade path, not "
            "a trusted-tool substitute."
        )
    warnings = [
        lead_warning,
        "Native recovery walks the allocated NTFS tree and performs a "
        "best-effort deleted-record sweep; ADS streams, reparse targets, and "
        "encrypted volumes are not expanded.",
    ]
    if extract_engine.get("notice_ko"):
        warnings.append(str(extract_engine["notice_ko"]))
    if stats.get("truncated"):
        # The active cap, applied separately to the allocated tree and to the deleted-record
        # sweep: RAPIDTRIAGE_NATIVE_MAX_EXTRACT_FILES when set, else sized from the $MFT.
        file_limit = int(stats.get("file_limit") or 0)
        if stats.get("file_limit_from_env"):
            origin = f"set by {NATIVE_MAX_EXTRACT_FILES_ENV}"
            remedy = f"raise or unset {NATIVE_MAX_EXTRACT_FILES_ENV}"
        else:
            origin = (
                f"default, sized from {int(stats.get('mft_record_count') or 0):,} $MFT records "
                f"(floor {MAX_NATIVE_EXTRACT_FILES:,}, ceiling {NATIVE_EXTRACT_FILES_CEILING:,})"
            )
            remedy = f"set {NATIVE_MAX_EXTRACT_FILES_ENV} above the cap"
        warnings.append(
            f"Native extraction hit the {file_limit:,}-file safety cap ({origin}; "
            f"{stats.get('truncated'):,} further entries skipped; the cap applies to allocated "
            "files and to deleted records separately; Windows forensic sources (hives, event "
            "logs, Prefetch, ...) are recovered first and never capped). Re-run with a narrower "
            f"partition selection or {remedy} if complete coverage is required."
        )
    if stats.get("disk_space_skips"):
        min_free_gib = int(stats.get("min_free_bytes") or 0) / (1 << 30)
        warnings.append(
            f"Native extraction stopped writing when the output drive reached its {min_free_gib:.0f} GB "
            f"free-space reserve ({stats.get('disk_space_skips'):,} entries not recovered). Free space "
            f"or choose another output drive, or lower {NATIVE_MIN_FREE_GB_ENV}, and re-run."
        )
    if stats.get("name_collision_renames"):
        warnings.append(
            f"{stats.get('name_collision_renames'):,} recovered files or folders would have reached a "
            "file or folder another record of the image was written to (names equal after the "
            "180-character cut or character replacement, or folded together by the output drive). "
            "Each was written as <name>~mft<record> instead; native_output_name_collisions lists the "
            "source path and MFT record of each renamed entry (the first 1,000)."
        )
    if stats.get("name_collisions_unresolved"):
        warnings.append(
            f"{stats.get('name_collisions_unresolved'):,} recovered files were not written because no "
            "free output name was left for them or their folder; they are listed as unresolved in "
            "native_output_name_collisions and counted as errors."
        )
    if stats.get("time_restore_skips"):
        warnings.append(
            f"{stats.get('time_restore_skips'):,} recovered files keep their extraction time as file "
            "time: their MFT record has no $STANDARD_INFORMATION or $FILE_NAME time from 1970 on, or "
            "the output drive refused it. Parser fields read from those copies' file times "
            "(source_file_mtime, ...) are not evidence times."
        )
    return E01ExtractionResult(
        source_path=source_path,
        stage_dir=stage,
        mount_dir=mount_dir,
        raw_image_path=source_path,
        extract_dir=extract_dir,
        partition_start_sector=selected_start_sector,
        source_integrity=describe_source_integrity(source_path),
        tool_preflight=tuple(tool_preflight),
        partition_table=tuple(marked),
        partition_selection=partition_selection,
        command_history=tuple(command_history),
        warnings=tuple(warnings),
        resume_status=build_e01_resume_status(checkpoint_path, checkpoint_payload, resumed=False),
        recovered_root_manifest=recovered_manifest,
        segment_set_profile=segment_set_profile,
        recovery_scope=recovery_scope,
        mount_strategy=NATIVE_MOUNT_STRATEGY,
    )

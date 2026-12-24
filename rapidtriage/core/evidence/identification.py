"""Adapter registry and evidence identification."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

from ..e01 import build_image_stress_known_answer_profile
from .ewf import EwfAdapter
from .forensic_containers import ForensicContainerAdapter
from .other_sources import (
    FolderAdapter,
    MemoryDumpAdapter,
    MobilePackageAdapter,
    UnsupportedAdapter,
)
from .raw_and_iso import IsoAdapter, RawImageAdapter
from .recovery_unlock import build_recovery_unlock_profile, snapshot_scan_warnings
from .result import EvidenceAdapter, EvidenceAdapterResult
from .virtual_disks import VirtualDiskAdapter

ADAPTERS: tuple[EvidenceAdapter, ...] = (
    FolderAdapter(),
    EwfAdapter(),
    ForensicContainerAdapter(),
    RawImageAdapter(),
    IsoAdapter(),
    VirtualDiskAdapter(),
    MobilePackageAdapter(),
    MemoryDumpAdapter(),
)


def identify_evidence(source: Path) -> EvidenceAdapterResult:
    resolved = source.expanduser().resolve()
    if resolved.is_dir():
        return with_recovery_unlock_profile(add_source_name_warnings(FolderAdapter().identify(resolved)))
    suffix = resolved.suffix.lower()
    for adapter in ADAPTERS:
        if suffix in adapter.supported_suffixes:
            return with_recovery_unlock_profile(add_source_name_warnings(adapter.identify(resolved)))
    return with_recovery_unlock_profile(add_source_name_warnings(UnsupportedAdapter().identify(resolved)))


def with_recovery_unlock_profile(result: EvidenceAdapterResult) -> EvidenceAdapterResult:
    recovery_profile = result.recovery_unlock_profile or build_recovery_unlock_profile(
        Path(result.source_path),
        source_kind=result.detected_format,
        support_level=result.support_level,
    )
    enriched = replace(
        result,
        recovery_unlock_profile=recovery_profile,
        warnings=[*result.warnings, *snapshot_scan_warnings(recovery_profile), *fde_scan_warnings(recovery_profile)],
    )
    if enriched.image_stress_workflow_profile is not None:
        return enriched
    stress_profile = build_evidence_image_stress_profile(enriched)
    if stress_profile is None:
        return enriched
    return replace(enriched, image_stress_workflow_profile=stress_profile)


def build_evidence_image_stress_profile(result: EvidenceAdapterResult) -> dict[str, object] | None:
    gap_id = (result.commercial_gap_ids or [""])[0]
    number_by_gap = {"#22": 22, "#23": 23, "#24": 24, "#25": 25}
    number = number_by_gap.get(gap_id)
    if number is None:
        return None
    workflow_plan = (
        result.e01_validation_plan
        or result.raw_split_validation_plan
        or result.virtual_disk_validation_plan
        or result.forensic_container_validation_plan
        or result.ingest_workflow
        or result.forensic_container_workflow_manifest
        or {}
    )
    return build_image_stress_known_answer_profile(
        number,
        source_path=Path(result.source_path),
        detected_format=result.detected_format,
        source_integrity=result.source_integrity,
        tool_preflight=result.tool_preflight or [],
        workflow_plan=workflow_plan,
        report_grade_assessment=result.report_grade_assessment or {},
        recovery_unlock_profile=result.recovery_unlock_profile or {},
    )


def add_source_name_warnings(result: EvidenceAdapterResult) -> EvidenceAdapterResult:
    warnings = [*result.warnings, *source_name_warnings(Path(result.source_path))]
    deduped = list(dict.fromkeys(warnings))
    if deduped == result.warnings:
        return result
    return replace(result, warnings=deduped)


def source_name_warnings(source: Path) -> list[str]:
    warnings: list[str] = []
    try:
        resolved = source.expanduser().resolve()
    except OSError:
        resolved = source.expanduser().absolute()

    home = Path.home().resolve()
    if resolved == Path(resolved.anchor):
        warnings.append("Source appears to be a filesystem or drive root. Confirm this is the intended exhibit, not the analyst host.")
    if resolved == home:
        warnings.append("Source is the current user's home directory. Confirm this is the intended exhibit root before scanning.")
    if resolved == home.parent:
        warnings.append("Source is the local user-profile parent directory. Confirm this is not the analyst workstation.")

    risky_names = {"users", "home", "desktop", "documents", "downloads"}
    if resolved.name.lower() in risky_names:
        warnings.append(
            "Source display name matches a common host folder. Confirm the selected path belongs to the evidence, not the analysis machine."
        )
    return warnings


def supported_evidence_formats() -> list[dict[str, object]]:
    return [
        {
            "adapter": adapter.name,
            "suffixes": list(adapter.supported_suffixes),
            "support_level": adapter_support_level(adapter),
        }
        for adapter in ADAPTERS
    ]


def adapter_support_level(adapter: EvidenceAdapter) -> str:
    if isinstance(adapter, EwfAdapter):
        return "direct-extract-when-tools-present"
    if isinstance(adapter, RawImageAdapter):
        return "direct-extract-when-tools-present"
    if isinstance(adapter, IsoAdapter):
        return "direct-extract-when-tools-present"
    if isinstance(adapter, VirtualDiskAdapter):
        return "direct-extract-when-tools-present"
    if isinstance(adapter, FolderAdapter):
        return "direct-folder"
    if isinstance(adapter, MemoryDumpAdapter):
        return "import-tool-output"
    return "detected-only"


def fde_scan_warnings(recovery_profile: Mapping[str, object]) -> list[str]:
    workflow = recovery_profile.get("fde_unlock_workflow")
    if not isinstance(workflow, Mapping) or workflow.get("status") == "indicator-found":
        return []
    coverage = workflow.get("scan_coverage")
    if coverage == "container-bytes-only":
        return [
            "Encryption scan read the container file's own bytes, not the volume inside it (컨테이너 바이트만 확인): "
            "whether the volume is encrypted (BitLocker/LUKS) is unknown."
        ]
    if coverage not in {"prefix-only", "prefix-and-partition-starts"}:
        return []
    partition_scan = workflow.get("partition_scan")
    unread = partition_scan.get("unread_partition_offsets") if isinstance(partition_scan, Mapping) else None
    checked = " and the first sector of each partition" if coverage == "prefix-and-partition-starts" else ""
    return [
        f"Encryption scan read only the first {workflow.get('scan_limit_bytes', 0):,} of "
        f"{workflow.get('source_size_bytes', 0):,} bytes{checked} (일부만 확인): "
        "no BitLocker/LUKS indicator was found there; the rest is unknown."
        + (f" {len(unread)} partitions start past the end of this file and were not read." if unread else "")
    ]

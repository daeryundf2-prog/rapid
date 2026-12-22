"""Virtual disk evidence adapter."""

from __future__ import annotations

import sys
from pathlib import Path

from ..e01 import (
    collect_tool_preflight,
    describe_source_integrity,
    image_report_grade_assessment,
)
from ..virtual_disk import (
    VIRTUAL_DISK_REQUIRED_TOOLS,
    VIRTUAL_DISK_SUFFIXES,
    build_virtual_disk_chain_profile,
    build_virtual_disk_report_grade_validation_plan,
    missing_virtual_disk_tools,
)
from .result import (
    EvidenceAdapterResult,
    evidence_forensic_review,
    image_review_records,
)

_XVA_BLOCKERS = (
    "xva-direct-extraction-not-implemented",
    "hypervisor-metadata-decoding-not-implemented",
    "vendor-export-validation-required",
)
_VIRTUAL_DISK_BLOCKERS = (
    "snapshot-chain-validation-not-implemented",
    "differencing-disk-resolution-not-implemented",
    "hypervisor-metadata-decoding-not-implemented",
    "large-virtual-disk-known-answer-corpus-required",
)


class VirtualDiskAdapter:
    name = "virtual-disk"
    supported_suffixes = VIRTUAL_DISK_SUFFIXES

    def identify(self, source: Path) -> EvidenceAdapterResult:
        suffix = source.suffix.lower()
        if suffix == ".xva":
            return self._identify_xva(source)
        supported = suffix in self.supported_suffixes
        detected_format = suffix.lstrip(".") or "virtual-disk"
        missing = missing_virtual_disk_tools(suffix)
        ready = supported and not missing
        report_grade = image_report_grade_assessment("#24", _VIRTUAL_DISK_BLOCKERS)
        source_integrity = describe_source_integrity(source) if source.is_file() else None
        chain_profile = build_virtual_disk_chain_profile(source) if source.is_file() and supported else None
        tool_preflight = collect_tool_preflight(VIRTUAL_DISK_REQUIRED_TOOLS) if supported else None
        support_level = "direct-extract" if ready else "tooling-required"
        scan_strategy = "auto-convert-extract-then-scan" if ready else "mount-virtual-disk-first"
        warnings = [] if ready else ["Direct virtual disk extraction is disabled until required tooling is present."]
        native_capabilities = {
            "qemu_img_raw_conversion": True,
            "auto_convert_extract_then_scan": ready,
            "snapshot_chain_validation": False,
            "differencing_disk_resolution": False,
            "xva_direct_extraction": False,
        }
        return EvidenceAdapterResult(
            adapter=self.name,
            source_path=str(source),
            detected_format=detected_format,
            supported=ready,
            can_mount=False,
            can_extract=ready,
            required_tools=list(VIRTUAL_DISK_REQUIRED_TOOLS),
            missing_tools=missing,
            message=(
                "Virtual disk can be converted with qemu-img, recovered with Sleuth Kit, and scanned automatically."
                if ready
                else "Virtual disk detected. Install qemu-img/Sleuth Kit where supported or mount/export it first."
            ),
            support_level=support_level,
            scan_strategy=scan_strategy,
            next_actions=(
                [f"Run rapidtriage run IMAGE{suffix} --mode hacking --output-dir OUTPUT."]
                if ready
                else virtual_disk_next_actions(suffix)
            ),
            warnings=warnings,
            external_validation_required=True,
            source_integrity=source_integrity,
            tool_preflight=tool_preflight,
            commercial_grade_ready=False,
            commercial_gap_ids=["#24"],
            report_grade_assessment=report_grade,
            forensic_review=evidence_forensic_review(
                gap_id="#24",
                artifact_goal="Virtual disk conversion, provenance-preserving raw recovery, snapshot-chain risk disclosure",
                primary_evidence=[
                    f"detected_format={detected_format}",
                    f"ready={ready}",
                    f"missing_tools={','.join(missing)}",
                ],
                report_grade_assessment=report_grade,
                caveats=[
                    "qemu-img conversion and Sleuth Kit recovery must be preserved with tool versions and logs.",
                    "Snapshot/differencing chains, encryption, and hypervisor metadata are not fully validated.",
                ],
            ),
            native_capabilities=native_capabilities,
            limitations=[
                "Virtual disk support depends on qemu-img conversion and Sleuth Kit recovery.",
                "Snapshot chains, differencing disks, encryption, and hypervisor metadata are not fully validated.",
            ],
            fallback_guidance=virtual_disk_next_actions(suffix),
            safety_notes=["RapidTriage reads the source disk and writes a converted raw image only under the selected output directory."],
            virtual_disk_chain_profile=chain_profile,
            virtual_disk_validation_plan=build_virtual_disk_report_grade_validation_plan(
                source,
                source_integrity=source_integrity,
                tool_preflight=tool_preflight or [],
                virtual_disk_chain_profile=chain_profile or {},
            ),
            **image_review_records(
                24,
                {
                    "source_path": str(source),
                    "detected_format": detected_format,
                    "support_level": support_level,
                    "scan_strategy": scan_strategy,
                    "source_integrity": source_integrity,
                    "tool_preflight": tool_preflight or [],
                    "missing_tools": missing,
                    "warnings": warnings,
                    "virtual_disk_chain_profile": chain_profile or {},
                    "native_capabilities": native_capabilities,
                    "limitations": _VIRTUAL_DISK_BLOCKERS,
                    "image_report_grade_assessment": report_grade,
                },
            ),
        )

    def _identify_xva(self, source: Path) -> EvidenceAdapterResult:
        chain_profile = build_virtual_disk_chain_profile(source) if source.is_file() else None
        report_grade = image_report_grade_assessment("#24", _XVA_BLOCKERS)
        source_integrity = describe_source_integrity(source) if source.is_file() else None
        warnings = ["Direct XVA extraction is not implemented; preserve the export/conversion log for reporting."]
        return EvidenceAdapterResult(
            adapter=self.name,
            source_path=str(source),
            detected_format="xva",
            supported=True,
            can_mount=False,
            can_extract=False,
            required_tools=["XVA export/mount tooling"],
            missing_tools=["XVA export/mount tooling"],
            message=(
                "XVA virtual appliance detected. Direct XVA extraction is not implemented yet; "
                "export or mount the VM disk with Xen/XCP-ng tooling, then scan the resulting folder or converted disk."
            ),
            support_level="detected-only",
            scan_strategy="xva-export-or-convert-first",
            next_actions=[
                "Export or mount the XVA contents with XenCenter, XCP-ng Center, xe, or a trusted forensic VM workflow.",
                "If a VHD/VMDK/QCOW disk is produced, run RapidTriage evidence support on that disk.",
                "Scan the mounted/exported filesystem folder with rapidtriage run.",
            ],
            warnings=warnings,
            external_validation_required=True,
            source_integrity=source_integrity,
            commercial_grade_ready=False,
            commercial_gap_ids=["#24"],
            report_grade_assessment=report_grade,
            forensic_review=evidence_forensic_review(
                gap_id="#24",
                artifact_goal="XVA detection and safe vendor export/convert workflow",
                primary_evidence=["detected_format=xva", "ready=False", f"source={source.name}"],
                report_grade_assessment=report_grade,
                caveats=[
                    "Direct XVA extraction is not implemented.",
                    "Preserve Xen/XCP-ng export logs and hashes before scanning derived disks or folders.",
                ],
            ),
            native_capabilities={
                "xva_detection": True,
                "xva_direct_extraction": False,
                "vendor_export_guidance": True,
            },
            limitations=[
                "XVA is detected only; direct virtual-appliance extraction and VDI/VHD chain validation are not implemented.",
            ],
            fallback_guidance=[
                "Export or mount with XenCenter/XCP-ng/xe, preserve the export log and hashes, then scan the produced disk or folder.",
            ],
            safety_notes=["Do not boot or modify the VM; use read-only export/mount workflows where possible."],
            virtual_disk_chain_profile=chain_profile,
            **image_review_records(
                24,
                {
                    "source_path": str(source),
                    "detected_format": "xva",
                    "support_level": "detected-only",
                    "scan_strategy": "xva-export-or-convert-first",
                    "source_integrity": source_integrity,
                    "warnings": warnings,
                    "virtual_disk_chain_profile": chain_profile or {},
                    "native_capabilities": {
                        "xva_detection": True,
                        "xva_direct_extraction": False,
                        "vendor_export_guidance": True,
                        "snapshot_chain_validation": False,
                        "differencing_disk_resolution": False,
                    },
                    "limitations": _XVA_BLOCKERS,
                    "image_report_grade_assessment": report_grade,
                },
            ),
        )


def virtual_disk_next_actions(suffix: str) -> list[str]:
    if sys.platform.startswith("win") and suffix in (".vhd", ".vhdx"):
        return [
            "Mount the VHD/VHDX read-only with Windows Disk Management or PowerShell where policy allows.",
            "Scan the mounted drive letter or exported folder with RapidTriage.",
        ]
    if suffix in (".vmdk", ".vdi", ".qcow", ".qcow2", ".xva"):
        return [
            "Use qemu-img/qemu-nbd, guestmount, or a trusted forensic VM tool to expose the filesystem read-only.",
            "Export or mount the filesystem and scan that folder with RapidTriage.",
        ]
    return [
        "Mount the virtual disk read-only with platform or forensic tooling.",
        "Scan the mounted/exported filesystem folder with RapidTriage.",
    ]

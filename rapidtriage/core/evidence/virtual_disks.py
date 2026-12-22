"""Virtual disk evidence adapter."""

from __future__ import annotations

import sys
from pathlib import Path

from ..e01 import (
    collect_tool_preflight,
    describe_source_integrity,
    image_commercial_uplift_evidence,
    image_core_accuracy_gates,
    image_report_grade_assessment,
    image_workflow_analyst_review_profile,
)
from ..virtual_disk import (
    VIRTUAL_DISK_REQUIRED_TOOLS,
    VIRTUAL_DISK_SUFFIXES,
    build_virtual_disk_chain_profile,
    build_virtual_disk_report_grade_validation_plan,
    missing_virtual_disk_tools,
)
from .result import EvidenceAdapterResult, evidence_forensic_review


class VirtualDiskAdapter:
    name = "virtual-disk"
    supported_suffixes = VIRTUAL_DISK_SUFFIXES

    def identify(self, source: Path) -> EvidenceAdapterResult:
        supported = source.suffix.lower() in self.supported_suffixes
        if source.suffix.lower() == ".xva":
            chain_profile = build_virtual_disk_chain_profile(source) if source.is_file() else None
            report_grade = image_report_grade_assessment(
                "#24",
                [
                    "xva-direct-extraction-not-implemented",
                    "hypervisor-metadata-decoding-not-implemented",
                    "vendor-export-validation-required",
                ],
            )
            return EvidenceAdapterResult(
                adapter=self.name,
                source_path=str(source),
                detected_format="xva",
                supported=supported,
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
                warnings=["Direct XVA extraction is not implemented; preserve the export/conversion log for reporting."],
                external_validation_required=True,
                source_integrity=describe_source_integrity(source) if source.is_file() else None,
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
                core_accuracy_gates=image_core_accuracy_gates(
                    24,
                    {
                        "source_path": str(source),
                        "source_integrity": describe_source_integrity(source) if source.is_file() else None,
                        "detected_format": "xva",
                        "warnings": ["Direct XVA extraction is not implemented; preserve the export/conversion log for reporting."],
                        "virtual_disk_chain_profile": chain_profile or {},
                        "native_capabilities": {
                            "snapshot_chain_validation": False,
                            "differencing_disk_resolution": False,
                            "xva_direct_extraction": False,
                        },
                        "limitations": ["xva-direct-extraction-not-implemented"],
                    },
                ),
                commercial_uplift_evidence=image_commercial_uplift_evidence(
                    24,
                    {
                        "source_path": str(source),
                        "source_integrity": describe_source_integrity(source) if source.is_file() else None,
                        "tool_preflight": [],
                        "partition_table": [],
                        "command_history": [],
                        "warnings": [
                            "Direct XVA extraction is not implemented; preserve the export/conversion log for reporting."
                        ],
                        "virtual_disk_chain_profile": chain_profile or {},
                        "limitations": [
                            "xva-direct-extraction-not-implemented",
                            "hypervisor-metadata-decoding-not-implemented",
                            "vendor-export-validation-required",
                        ],
                        "image_report_grade_assessment": report_grade,
                        "detected_format": "xva",
                    },
                ),
                virtual_disk_chain_profile=chain_profile,
                image_analyst_review_profile=image_workflow_analyst_review_profile(
                    24,
                    {
                        "source_path": str(source),
                        "detected_format": "xva",
                        "support_level": "detected-only",
                        "scan_strategy": "xva-export-or-convert-first",
                        "source_integrity": describe_source_integrity(source) if source.is_file() else None,
                        "virtual_disk_chain_profile": chain_profile or {},
                        "native_capabilities": {
                            "xva_detection": True,
                            "xva_direct_extraction": False,
                            "vendor_export_guidance": True,
                            "snapshot_chain_validation": False,
                            "differencing_disk_resolution": False,
                        },
                        "limitations": [
                            "xva-direct-extraction-not-implemented",
                            "hypervisor-metadata-decoding-not-implemented",
                            "vendor-export-validation-required",
                        ],
                        "image_report_grade_assessment": report_grade,
                    },
                ),
            )
        missing = missing_virtual_disk_tools(source.suffix.lower())
        ready = supported and not missing
        report_grade = image_report_grade_assessment(
            "#24",
            [
                "snapshot-chain-validation-not-implemented",
                "differencing-disk-resolution-not-implemented",
                "hypervisor-metadata-decoding-not-implemented",
                "large-virtual-disk-known-answer-corpus-required",
            ],
        )
        source_integrity = describe_source_integrity(source) if source.is_file() else None
        chain_profile = build_virtual_disk_chain_profile(source) if source.is_file() and supported else None
        tool_preflight = collect_tool_preflight(VIRTUAL_DISK_REQUIRED_TOOLS) if supported else None
        return EvidenceAdapterResult(
            adapter=self.name,
            source_path=str(source),
            detected_format=source.suffix.lower().lstrip(".") or "virtual-disk",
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
            support_level="direct-extract" if ready else "tooling-required",
            scan_strategy="auto-convert-extract-then-scan" if ready else "mount-virtual-disk-first",
            next_actions=(
                [f"Run rapidtriage run IMAGE{source.suffix.lower()} --mode hacking --output-dir OUTPUT."]
                if ready
                else virtual_disk_next_actions(source.suffix.lower())
            ),
            warnings=[] if ready else ["Direct virtual disk extraction is disabled until required tooling is present."],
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
                    f"detected_format={source.suffix.lower().lstrip('.') or 'virtual-disk'}",
                    f"ready={ready}",
                    f"missing_tools={','.join(missing)}",
                ],
                report_grade_assessment=report_grade,
                caveats=[
                    "qemu-img conversion and Sleuth Kit recovery must be preserved with tool versions and logs.",
                    "Snapshot/differencing chains, encryption, and hypervisor metadata are not fully validated.",
                ],
            ),
            native_capabilities={
                "qemu_img_raw_conversion": True,
                "auto_convert_extract_then_scan": ready,
                "snapshot_chain_validation": False,
                "differencing_disk_resolution": False,
                "xva_direct_extraction": False,
            },
            limitations=[
                "Virtual disk support depends on qemu-img conversion and Sleuth Kit recovery.",
                "Snapshot chains, differencing disks, encryption, and hypervisor metadata are not fully validated.",
            ],
            fallback_guidance=virtual_disk_next_actions(source.suffix.lower()),
            safety_notes=["RapidTriage reads the source disk and writes a converted raw image only under the selected output directory."],
            core_accuracy_gates=image_core_accuracy_gates(
                24,
                {
                    "source_path": str(source),
                    "source_integrity": source_integrity,
                    "tool_preflight": tool_preflight or [],
                    "command_history": [],
                    "warnings": [] if ready else ["Direct virtual disk extraction is disabled until required tooling is present."],
                    "virtual_disk_chain_profile": chain_profile or {},
                    "native_capabilities": {
                        "snapshot_chain_validation": False,
                        "differencing_disk_resolution": False,
                        "xva_direct_extraction": False,
                    },
                    "limitations": [
                        "snapshot-chain-validation-not-implemented",
                        "differencing-disk-resolution-not-implemented",
                    ],
                },
            ),
            commercial_uplift_evidence=image_commercial_uplift_evidence(
                24,
                {
                    "source_path": str(source),
                    "source_integrity": source_integrity,
                    "tool_preflight": tool_preflight or [],
                    "partition_table": [],
                    "command_history": [],
                    "warnings": [] if ready else ["Direct virtual disk extraction is disabled until required tooling is present."],
                    "virtual_disk_chain_profile": chain_profile or {},
                    "limitations": [
                        "snapshot-chain-validation-not-implemented",
                        "differencing-disk-resolution-not-implemented",
                        "hypervisor-metadata-decoding-not-implemented",
                        "large-virtual-disk-known-answer-corpus-required",
                    ],
                    "image_report_grade_assessment": report_grade,
                    "detected_format": source.suffix.lower().lstrip(".") or "virtual-disk",
                },
            ),
            virtual_disk_chain_profile=chain_profile,
            virtual_disk_validation_plan=build_virtual_disk_report_grade_validation_plan(
                source,
                source_integrity=source_integrity,
                tool_preflight=tool_preflight or [],
                virtual_disk_chain_profile=chain_profile or {},
            ),
            image_analyst_review_profile=image_workflow_analyst_review_profile(
                24,
                {
                    "source_path": str(source),
                    "detected_format": source.suffix.lower().lstrip(".") or "virtual-disk",
                    "support_level": "direct-extract" if ready else "tooling-required",
                    "scan_strategy": "auto-convert-extract-then-scan" if ready else "mount-virtual-disk-first",
                    "source_integrity": source_integrity,
                    "tool_preflight": tool_preflight or [],
                    "missing_tools": missing,
                    "virtual_disk_chain_profile": chain_profile or {},
                    "native_capabilities": {
                        "qemu_img_raw_conversion": True,
                        "auto_convert_extract_then_scan": ready,
                        "snapshot_chain_validation": False,
                        "differencing_disk_resolution": False,
                        "xva_direct_extraction": False,
                    },
                    "limitations": [
                        "snapshot-chain-validation-not-implemented",
                        "differencing-disk-resolution-not-implemented",
                        "hypervisor-metadata-decoding-not-implemented",
                        "large-virtual-disk-known-answer-corpus-required",
                    ],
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

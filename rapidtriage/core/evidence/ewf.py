"""E01/Ex01 evidence adapter."""

from __future__ import annotations

from pathlib import Path

from ..e01 import (
    E01_REPORT_GRADE_BLOCKERS,
    E01_REQUIRED_TOOLS,
    E01_SUFFIXES,
    build_e01_ingest_workflow_profile,
    build_e01_intake_profile,
    build_e01_report_grade_validation_plan,
    build_e01_segment_set_profile,
    collect_tool_preflight,
    describe_source_integrity,
    e01_failure_guidance,
    e01_preflight_summary,
    image_commercial_uplift_evidence,
    image_core_accuracy_gates,
    image_report_grade_assessment,
    image_workflow_analyst_review_profile,
    missing_e01_tools,
    sleuthkit_direct_e01_probe,
    sleuthkit_direct_fs_probe,
)
from .result import EvidenceAdapterResult, evidence_forensic_review


class EwfAdapter:
    name = "ewf"
    supported_suffixes = E01_SUFFIXES

    def identify(self, source: Path) -> EvidenceAdapterResult:
        from ..e01_native import native_e01_available

        missing = missing_e01_tools()
        supported = source.suffix.lower() in self.supported_suffixes
        direct_ewf_read = False
        if supported and source.is_file() and missing == ["ewfmount"]:
            # EWF-capable Sleuth Kit builds read E01/Ex01 segment sets directly
            # without an ewfmount FUSE layer; probe once so `can_extract`
            # reflects what `run` will actually attempt.
            direct_ewf_read = (
                sleuthkit_direct_e01_probe(source) is not None
                or sleuthkit_direct_fs_probe(source) is not None
            )
        native_decode = supported and source.is_file() and not direct_ewf_read and bool(missing) and native_e01_available()
        ready = supported and (not missing or direct_ewf_read or native_decode)
        report_grade = image_report_grade_assessment("#22", E01_REPORT_GRADE_BLOCKERS)
        source_integrity = describe_source_integrity(source) if source.is_file() else None
        segment_set_profile = build_e01_segment_set_profile(source) if source.is_file() and supported else None
        e01_intake_profile = build_e01_intake_profile(
            source,
            source_integrity=source_integrity,
            segment_set_profile=segment_set_profile,
        )
        tool_preflight = collect_tool_preflight(E01_REQUIRED_TOOLS) if supported else None
        preflight_summary = e01_preflight_summary(tool_preflight or [], missing_tools=missing) if supported else None
        failure_guidance = (
            None
            if ready
            else e01_failure_guidance(
                "E01 direct input requires external tools: " + ", ".join(missing)
                if missing
                else f"unsupported E01 image extension or unreadable path: {source}"
                )
        )
        ingest_workflow = build_e01_ingest_workflow_profile(
            source,
            supported=supported and source.is_file(),
            ready=ready,
            preflight_summary=preflight_summary,
            segment_set_profile=segment_set_profile,
            source_integrity=source_integrity,
            failure_guidance=failure_guidance,
        )
        e01_validation_plan = (
            build_e01_report_grade_validation_plan(
                source,
                source_integrity=source_integrity,
                segment_set_profile=segment_set_profile,
                tool_preflight=tool_preflight or [],
                preflight_summary=preflight_summary or {},
            )
            if source.is_file() and supported
            else None
        )
        return EvidenceAdapterResult(
            adapter=self.name,
            source_path=str(source),
            detected_format="e01" if source.suffix.lower() == ".e01" else "ex01",
            supported=ready,
            can_mount=ready,
            can_extract=ready,
            required_tools=list(E01_REQUIRED_TOOLS),
            missing_tools=missing,
            message=(
                (
                    "E01/Ex01 will be read directly by the installed Sleuth Kit (EWF-capable build); "
                    "ewfmount is not installed."
                )
                if direct_ewf_read
                else (
                    "E01/Ex01 will be decoded natively (pyewf + dissect.ntfs); "
                    "external ewfmount/Sleuth Kit tools are absent. Engineering-grade path."
                )
                if native_decode
                else "E01/Ex01 can be extracted with libewf and Sleuth Kit tools."
                if supported and not missing
                else "E01/Ex01 detected, but required external tools are missing. Install an EWF-capable Sleuth Kit build, use WSL2, or scan a mounted/extracted folder."
            ),
            support_level="direct-extract" if supported and ready else "tooling-required",
            scan_strategy="auto-extract-then-scan" if supported and ready else "mount-or-export-first",
            next_actions=(
                ["Run rapidtriage run IMAGE.E01 --mode hacking --output-dir OUTPUT."]
                if supported and ready
                else [
                    "Install a Sleuth Kit build with EWF support (native Windows builds work) or libewf (ewfmount); WSL2 is another option.",
                    "Alternatively mount/export the E01/Ex01 with a trusted forensic tool and scan the resulting folder.",
                ]
            ),
            warnings=(
                [
                    "ewfmount is absent; extraction relies on this Sleuth Kit build's EWF support. "
                    "Verify TSK provenance before report use."
                ]
                if direct_ewf_read
                else [
                    "ewfmount/Sleuth Kit are absent; the run will decode EWF segments with pyewf and "
                    "recover files with dissect.ntfs. This is an engineering-grade native path — "
                    "validate recovered content against case requirements before report use."
                ]
                if native_decode
                else []
            )
            if ready
            else ["Direct E01/Ex01 extraction is disabled until required tools are present."],
            external_validation_required=True,
            source_integrity=source_integrity,
            tool_preflight=tool_preflight,
            preflight_summary=preflight_summary,
            commercial_grade_ready=False,
            commercial_gap_ids=["#22"],
            report_grade_assessment=report_grade,
            forensic_review=evidence_forensic_review(
                gap_id="#22",
                artifact_goal="E01/Ex01 read-only workflow, source integrity, external tool preflight, extraction and resume context",
                primary_evidence=[
                    f"detected_format={'e01' if source.suffix.lower() == '.e01' else 'ex01'}",
                    f"ready={ready}",
                    f"missing_tools={','.join(missing)}",
                    f"preflight_status={(preflight_summary or {}).get('status', 'not-run')}",
                ],
                report_grade_assessment=report_grade,
                caveats=[
                    "Workflow orchestrates libewf/Sleuth Kit rather than a native E01/Ex01 parser.",
                    "Encrypted, corrupt, and malformed images require independent validation.",
                ],
            ),
            native_capabilities={
                "ewf_libewf_mount_orchestration": True,
                "auto_extract_then_scan": ready,
                "native_e01_ex01_parser": False,
                "python_native_ewf_extraction": bool(native_decode),
                "encrypted_volume_unlock_workflow": False,
            },
            limitations=[
                "Direct E01/Ex01 support orchestrates libewf and Sleuth Kit rather than native commercial-grade parsing.",
                "Deleted/corrupt records, encrypted volumes, and malformed images require independent validation.",
            ],
            fallback_guidance=[
                "Use a write-blocked/read-only forensic mount or vendor export if direct tools are unavailable or fail.",
                "Preserve libewf/Sleuth Kit or vendor export logs with the RapidTriage run outputs.",
                *list((preflight_summary or {}).get("remediation_steps") or []),
            ],
            safety_notes=["RapidTriage never writes to the source image; extraction writes only under the selected output directory."],
            core_accuracy_gates=image_core_accuracy_gates(
                22,
                {
                    "source_path": str(source),
                    "source_integrity": source_integrity,
                    "tool_preflight": tool_preflight or [],
                    "partition_table": [],
                    "partition_start_sector": None,
                    "command_history": [],
                    "warnings": [] if ready else ["Direct E01/Ex01 extraction is disabled until required tools are present."],
                    "segment_set_profile": segment_set_profile or {},
                    "limitations": E01_REPORT_GRADE_BLOCKERS,
                },
            ),
            commercial_uplift_evidence=image_commercial_uplift_evidence(
                22,
                {
                    "source_path": str(source),
                    "source_integrity": source_integrity,
                    "tool_preflight": tool_preflight or [],
                    "partition_table": [],
                    "command_history": [],
                    "warnings": [] if ready else ["Direct E01/Ex01 extraction is disabled until required tools are present."],
                    "segment_set_profile": segment_set_profile or {},
                    "limitations": E01_REPORT_GRADE_BLOCKERS,
                    "image_report_grade_assessment": report_grade,
                    "detected_format": "e01" if source.suffix.lower() == ".e01" else "ex01",
                },
            ),
            failure_guidance=failure_guidance,
            segment_set_profile=segment_set_profile,
            ingest_workflow=ingest_workflow,
            e01_intake_profile=e01_intake_profile,
            e01_validation_plan=e01_validation_plan,
            image_analyst_review_profile=image_workflow_analyst_review_profile(
                22,
                {
                    "source_path": str(source),
                    "detected_format": "e01" if source.suffix.lower() == ".e01" else "ex01",
                    # Same readiness as the adapter result (direct TSK read or the native decoder count).
                    "support_level": "direct-extract" if supported and ready else "tooling-required",
                    "scan_strategy": "auto-extract-then-scan" if supported and ready else "mount-or-export-first",
                    "source_integrity": source_integrity,
                    "tool_preflight": tool_preflight or [],
                    "missing_tools": missing,
                    "workflow_manifest": ingest_workflow or {},
                    "native_capabilities": {
                        "ewf_libewf_mount_orchestration": True,
                        "auto_extract_then_scan": ready,
                        "native_e01_ex01_parser": False,
                        "python_native_ewf_extraction": bool(native_decode),
                        "encrypted_volume_unlock_workflow": False,
                    },
                    "limitations": E01_REPORT_GRADE_BLOCKERS,
                    "image_report_grade_assessment": report_grade,
                },
            ),
        )

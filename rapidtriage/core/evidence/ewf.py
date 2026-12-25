"""E01/Ex01 evidence adapter."""

from __future__ import annotations

from pathlib import Path

from ..e01 import (
    E01_REQUIRED_TOOLS,
    E01_SUFFIXES,
    build_e01_segment_set_profile,
    collect_tool_preflight,
    describe_source_integrity,
    e01_failure_guidance,
    e01_preflight_summary,
    e01_recommended_commands,
    missing_e01_tools,
    sleuthkit_direct_e01_probe,
    sleuthkit_direct_fs_probe,
)
from ..e01.damage_warnings import acquisition_error_warnings
from .result import EvidenceAdapterResult

_EXTRACTION_DISABLED_WARNING = "Direct E01/Ex01 extraction is disabled until required tools are present."


class EwfAdapter:
    name = "ewf"
    supported_suffixes = E01_SUFFIXES

    def identify(self, source: Path) -> EvidenceAdapterResult:
        from ..e01_native import native_e01_available

        missing = missing_e01_tools()
        supported = source.suffix.lower() in self.supported_suffixes
        direct_ewf_read = supported and source.is_file() and missing == ["ewfmount"] and _sleuthkit_reads_ewf(source)
        native_decode = supported and source.is_file() and not direct_ewf_read and bool(missing) and native_e01_available()
        ready = supported and (not missing or direct_ewf_read or native_decode)
        source_integrity = describe_source_integrity(source) if source.is_file() else None
        segment_set_profile = build_e01_segment_set_profile(source) if source.is_file() and supported else None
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
        detected_format = "e01" if source.suffix.lower() == ".e01" else "ex01"
        support_level = "direct-extract" if ready else "tooling-required"
        scan_strategy = "auto-extract-then-scan" if ready else "mount-or-export-first"
        message, warnings = _readiness_message(direct_ewf_read=direct_ewf_read, native_decode=native_decode, ready=ready)
        warnings += acquisition_error_warnings(segment_set_profile or {})
        return EvidenceAdapterResult(
            adapter=self.name,
            source_path=str(source),
            detected_format=detected_format,
            supported=ready,
            can_mount=ready,
            can_extract=ready,
            required_tools=list(E01_REQUIRED_TOOLS),
            missing_tools=missing,
            message=message,
            support_level=support_level,
            scan_strategy=scan_strategy,
            next_actions=(
                ["Run rapidtriage run IMAGE.E01 --mode hacking --output-dir OUTPUT."]
                if ready
                else [
                    "Install a Sleuth Kit build with EWF support (native Windows builds work) or libewf (ewfmount); WSL2 is another option.",
                    "Alternatively mount/export the E01/Ex01 with a trusted forensic tool and scan the resulting folder.",
                ]
            ),
            warnings=warnings,
            source_integrity=source_integrity,
            tool_preflight=tool_preflight,
            preflight_summary=preflight_summary,
            limitations=[
                "Direct E01/Ex01 support orchestrates libewf and Sleuth Kit rather than native commercial-grade parsing.",
                "Deleted/corrupt records, encrypted volumes, and malformed images require independent validation.",
                "The extraction does not show that all deleted files were recovered.",
            ],
            fallback_guidance=[
                "Use a write-blocked/read-only forensic mount or vendor export if direct tools are unavailable or fail.",
                "Preserve libewf/Sleuth Kit or vendor export logs with the RapidTriage run outputs.",
                *list((preflight_summary or {}).get("remediation_steps") or []),
            ],
            safety_notes=["RapidTriage never writes to the source image; extraction writes only under the selected output directory."],
            failure_guidance=failure_guidance,
            segment_set_profile=segment_set_profile,
            recommended_commands=e01_recommended_commands(source),
        )


def _sleuthkit_reads_ewf(source: Path) -> bool:
    # EWF-capable Sleuth Kit builds read E01/Ex01 segment sets directly
    # without an ewfmount FUSE layer; probe once so `can_extract`
    # reflects what `run` will actually attempt.
    return sleuthkit_direct_e01_probe(source) is not None or sleuthkit_direct_fs_probe(source) is not None


def _readiness_message(*, direct_ewf_read: bool, native_decode: bool, ready: bool) -> tuple[str, list[str]]:
    """The adapter message and warnings of the extraction path a run will take."""
    from ..e01_native import native_e01_status, ntfs_engine_choice, ntfs_engine_label

    if direct_ewf_read:
        message = (
            "E01/Ex01 will be read directly by the installed Sleuth Kit (EWF-capable build); "
            "ewfmount is not installed."
        )
        warnings = [
            "ewfmount is absent; extraction relies on this Sleuth Kit build's EWF support. "
            "Verify TSK provenance before report use."
        ]
    elif native_decode:
        engine = ntfs_engine_label(ntfs_engine_choice()[0])
        message = (
            f"E01/Ex01 will be decoded natively ({engine}); "
            "external ewfmount/Sleuth Kit tools are absent. Engineering-grade path."
        )
        warnings = [
            f"ewfmount/Sleuth Kit are absent; the run will decode EWF segments and recover files with {engine}. "
            "This is an engineering-grade native path — "
            "validate recovered content against case requirements before report use."
        ]
    elif ready:
        message = "E01/Ex01 can be extracted with libewf and Sleuth Kit tools."
        warnings = []
    else:
        message = "E01/Ex01 detected, but required external tools are missing. Install an EWF-capable Sleuth Kit build, use WSL2, or scan a mounted/extracted folder."
        warnings = [_EXTRACTION_DISABLED_WARNING]
        problems = "; ".join(native_e01_status()["problems"])
        if problems:
            warnings.append(
                f"In-process E01/Ex01 decoding is not available: {problems}. Install the native-e01 extra (pyewf) and "
                "a Rapid build that carries the Rust engine (rapid_extract_native)."
            )
    return message, warnings

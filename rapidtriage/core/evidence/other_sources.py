"""Folder, mobile package, memory dump, and unsupported-source adapters."""

from __future__ import annotations

import shutil
from pathlib import Path

from ..e01_native.media import later_part_refusal
from .result import EvidenceAdapterResult


class FolderAdapter:
    name = "folder"
    supported_suffixes: tuple[str, ...] = ()

    def identify(self, source: Path) -> EvidenceAdapterResult:
        return EvidenceAdapterResult(
            adapter=self.name,
            source_path=str(source),
            detected_format="folder",
            supported=source.is_dir(),
            can_mount=False,
            can_extract=False,
            required_tools=[],
            missing_tools=[],
            message="Directory evidence can be scanned directly." if source.is_dir() else "Source is not a directory.",
            support_level="direct-folder" if source.is_dir() else "unsupported",
            scan_strategy="scan-folder" if source.is_dir() else "select-folder-or-supported-image",
            next_actions=[
                "Run rapidtriage run on this folder in read-only mode.",
                "Use collect-plan first for large mounted Windows/macOS evidence.",
            ]
            if source.is_dir()
            else ["Select a mounted/exported evidence folder or a recognized evidence image."],
            warnings=[] if source.is_dir() else ["Path is not a directory."],
            external_validation_required=False,
            commercial_grade_ready=False,
            limitations=["Folder scan correctness depends on the analyst-provided mounted/exported evidence root."],
            safety_notes=["RapidTriage treats folder input as read-only and writes outputs outside the source tree."],
        )


class MobilePackageAdapter:
    name = "mobile-package"
    supported_suffixes = (".ab", ".ufd", ".ufdx")

    def identify(self, source: Path) -> EvidenceAdapterResult:
        supported = source.suffix.lower() in self.supported_suffixes
        suffix = source.suffix.lower().lstrip(".")
        return EvidenceAdapterResult(
            adapter=self.name,
            source_path=str(source),
            detected_format=suffix or "mobile-package",
            supported=supported,
            can_mount=False,
            can_extract=False,
            required_tools=[],
            missing_tools=[],
            message=(
                f"{suffix.upper()} mobile extraction package detected. Import/parsing is planned; "
                "for now export files/databases from Cellebrite/XRY/GrayKey/AXIOM and scan that folder."
            ),
            support_level="detected-only",
            scan_strategy="vendor-export-first",
            next_actions=[
                "Export files/databases/reports from the mobile forensic tool.",
                "Scan the exported folder and ingest APKs, documents, media, and browser/app databases where present.",
            ],
            warnings=["Full mobile extraction package import is not implemented yet."],
            external_validation_required=True,
        )


class MemoryDumpAdapter:
    name = "memory-dump"
    supported_suffixes = (".mem", ".dmp", ".vmem", ".vmss", ".vmsn", ".hpak", ".crash")

    def identify(self, source: Path) -> EvidenceAdapterResult:
        supported = source.suffix.lower() in self.supported_suffixes
        suffix = source.suffix.lower().lstrip(".")
        volatility = "vol"
        missing = [] if shutil.which(volatility) else [volatility]
        return EvidenceAdapterResult(
            adapter=self.name,
            source_path=str(source),
            detected_format=suffix or "memory-dump",
            supported=supported,
            can_mount=False,
            can_extract=False,
            required_tools=[volatility],
            missing_tools=missing,
            message=(
                "Memory dump detected. RapidTriage can inventory/hash the file; deep memory analysis should be run "
                "with Volatility/Volatility3 and imported as reports/logs."
            ),
            support_level="import-tool-output",
            scan_strategy="run-volatility-then-import-output",
            next_actions=[
                "Run Volatility/Volatility3 against the memory image.",
                "Export process, cmdline, netscan, malfind, and related outputs as JSON/JSONL.",
                "Run rapidtriage artifacts --kind memory-volatility on the exported output folder.",
            ],
            warnings=["RapidTriage does not directly analyze raw memory dumps yet."],
            external_validation_required=True,
        )


class UnsupportedAdapter:
    name = "unsupported"
    supported_suffixes: tuple[str, ...] = ()

    def identify(self, source: Path) -> EvidenceAdapterResult:
        refusal = later_part_refusal(source) if source.is_file() else ""
        return EvidenceAdapterResult(
            adapter=self.name,
            source_path=str(source),
            detected_format=source.suffix.lower().lstrip(".") or "unknown",
            supported=False,
            can_mount=False,
            can_extract=False,
            required_tools=[],
            missing_tools=[],
            message=refusal or "Evidence format is not supported yet. Mount or extract it first, then scan the resulting folder.",
            support_level="unsupported",
            scan_strategy="manual-export-first",
            next_actions=[
                "Identify the source format with the acquisition tool or case notes.",
                "Mount/export the contents to a folder and run RapidTriage on that folder.",
            ],
            warnings=[refusal or "Unknown evidence format."],
            external_validation_required=True,
        )

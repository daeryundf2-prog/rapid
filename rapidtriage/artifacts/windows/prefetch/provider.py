"""Windows Prefetch artifact provider."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import hashed_source_or_refusal
from ..common import build_forensic_review, isoformat_from_timestamp
from ..superfetch import collect_superfetch_databases
from .constants import (
    MAX_PREFETCH_FILE_BYTES,
    MAX_PREFETCH_REFERENCE_ROWS,
    PARSER_VERSION,
    PREFETCH_COMMERCIAL_BLOCKERS,
    PREFETCH_NATIVE_CAPABILITIES,
    PREFETCH_REPORT_GRADE_BLOCKERS,
    PREFETCH_ROOT,
    PROVIDER_NAME,
)
from .mam import MAM_RUN_BUDGET
from .records import (
    build_prefetch_invalid_content_record,
    build_prefetch_reference_record,
)
from .review import (
    prefetch_commercial_uplift_evidence,
    prefetch_core_accuracy_gates,
    prefetch_report_grade_assessment,
    prefetch_validation_matrix,
    with_prefetch_depth_manifest,
)
from .scca import prefetch_blob_hints
from .values import executable_hint, prefetch_hash_hint, resolved_path_text


class WindowsPrefetchProvider:
    name = PROVIDER_NAME
    collector_kind = "windows-prefetch"
    description = "Windows Prefetch execution artifact inventory"
    target_platform = "windows"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        prefetch_root = root.joinpath(*PREFETCH_ROOT)
        if not prefetch_root.is_dir():
            return
        MAM_RUN_BUDGET.reset()
        # iterdir() raises on an unreadable folder (live C:\Windows\Prefetch without admin rights);
        # glob() would swallow the PermissionError and report a completed run with zero rows.
        entries = [item for item in prefetch_root.iterdir() if item.suffix.lower() == ".pf"]
        for path in sorted(entries, key=lambda item: item.name.lower()):
            if not path.is_file():
                continue
            stat_result = path.stat()
            if stat_result.st_size > MAX_PREFETCH_FILE_BYTES:
                # Real Prefetch files are a few hundred KiB: never load a huge ``.pf`` whole.
                yield build_prefetch_invalid_content_record(path, {"prefetch_size_exceeded": True}, stat_result)
                continue
            source = hashed_source_or_refusal(
                self.name, path, algorithms=("sha256",), retain=MAX_PREFETCH_FILE_BYTES + 1
            )
            if isinstance(source, ArtifactRecord):
                yield source
                continue
            blob, source_hashes = source.read(), source.hashes
            if len(blob) > MAX_PREFETCH_FILE_BYTES:
                header: dict[str, object] = {"binary_format_detected": False, "prefetch_size_exceeded": True}
            else:
                header = prefetch_blob_hints(blob)
            if not header.get("binary_format_detected"):
                yield build_prefetch_invalid_content_record(
                    path, header, stat_result, prefix=blob[:4096], source_hashes=source_hashes
                )
                continue
            all_referenced_paths = list(header.pop("referenced_paths_all", None) or header.get("referenced_paths") or [])
            reference_offsets = list(header.pop("referenced_source_offsets_all", None) or [])
            filename_executable_hint = executable_hint(path.name)
            header_executable_name = str(header.get("header_executable_name") or "")
            validation_checks = header.get("prefetch_validation_checks") or {}
            report_grade = prefetch_report_grade_assessment(validation_checks)
            core_accuracy_gates = prefetch_core_accuracy_gates(
                {
                    "source_path": resolved_path_text(path),
                    "source_hashes": source_hashes,
                    "validation_checks": validation_checks,
                    **header,
                }
            )
            yield ArtifactRecord(
                provider=self.name,
                artifact_type="prefetch-file",
                path=resolved_path_text(path),
                supported=True,
                details=with_prefetch_depth_manifest({
                    "parser": "windows-prefetch-inventory",
                    "parser_version": PARSER_VERSION,
                    "artifact_type": "prefetch-file",
                    "coverage_status": "detected",
                    "reportability": "triage",
                    "parser_confidence": header.get("parser_confidence", "low"),
                    "source_path": resolved_path_text(path),
                    "source_format": "pf",
                    "source_hashes": source_hashes,
                    "executable_hint": header_executable_name or filename_executable_hint,
                    "executable_hint_source": "prefetch_header" if header_executable_name else "filename",
                    "filename_executable_hint": filename_executable_hint,
                    **header,
                    "prefetch_hash": prefetch_hash_hint(path.name),
                    "entry_name": path.name,
                    "size": stat_result.st_size,
                    "reference_row_count": min(len(all_referenced_paths), MAX_PREFETCH_REFERENCE_ROWS),
                    "reference_rows_truncated": len(all_referenced_paths) > MAX_PREFETCH_REFERENCE_ROWS,
                    # Host mtime of the acquired copy is provenance only, never an event.
                    "source_file_mtime": isoformat_from_timestamp(stat_result.st_mtime),
                    "timestamp": header.get("last_run_at", ""),
                    "timestamp_100ns": header.get("last_run_at_100ns", ""),
                    "timestamp_source": "prefetch_last_run_time" if header.get("last_run_at") else "missing_prefetch_run_time",
                    "timestamp_kind": "run",
                    "evidence_strength": "execution-indicator",
                    "validation_required": True,
                    "core_accuracy_gates": core_accuracy_gates,
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": list(PREFETCH_REPORT_GRADE_BLOCKERS),
                    "commercial_readiness_blockers": list(PREFETCH_COMMERCIAL_BLOCKERS),
                    "prefetch_validation_matrix": prefetch_validation_matrix(validation_checks),
                    "prefetch_report_grade_assessment": report_grade,
                    "prefetch_native_capabilities": dict(PREFETCH_NATIVE_CAPABILITIES),
                    "commercial_uplift_evidence": prefetch_commercial_uplift_evidence(
                        {
                            "source_path": resolved_path_text(path),
                            "source_hashes": source_hashes,
                            "artifact_type": "prefetch-file",
                            "prefetch_validation_matrix": prefetch_validation_matrix(validation_checks),
                            "prefetch_report_grade_assessment": report_grade,
                            "size": stat_result.st_size,
                            "referenced_path_count": header.get("referenced_path_count", 0),
                            "prefetch_version": header.get("prefetch_version", 0),
                            "prefetch_section_bounds_profile": header.get("prefetch_section_bounds_profile", {}),
                        }
                    ),
                    "forensic_review": build_forensic_review(
                        gap_id="#16",
                        artifact_goal="Prefetch execution, run count, last-run, volume and file-reference evidence",
                        primary_evidence=[
                            f"executable={header_executable_name or filename_executable_hint}",
                            f"version={header.get('prefetch_version', '')}",
                            f"run_count={header.get('run_count', 0)}",
                            f"last_run_at={header.get('last_run_at', '')}",
                            f"referenced_paths={header.get('referenced_path_count', 0)}",
                        ],
                        validation_required=True,
                        report_grade_assessment=report_grade,
                        blockers=PREFETCH_REPORT_GRADE_BLOCKERS,
                        caveats=[
                            "Execution indicator only; correlate with Amcache, ShimCache, SRUM, BAM, EVTX, MFT and USN.",
                            "File metrics and volume table are decoded natively but not yet diffed against a PECmd known-answer corpus.",
                        ],
                    ),
                    "note": "Prefetch triage parser uses version-specific common-header offsets plus bounded native candidates; validate critical findings with a dedicated parser such as PECmd.",
                }),
            )
            for index, referenced_path in enumerate(all_referenced_paths[:MAX_PREFETCH_REFERENCE_ROWS]):
                yield build_prefetch_reference_record(
                    path,
                    str(referenced_path),
                    index,
                    header,
                    source_hashes,
                    source_offset=reference_offsets[index] if index < len(reference_offsets) else None,
                )
        # SuperFetch/SysMain Ag*.db lives in the same directory and survives a Prefetch wipe; it is
        # collected last so the shared MAM decode budget goes to the ``.pf`` files first.
        yield from collect_superfetch_databases(root)

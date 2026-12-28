"""Print spooler SPL and SHD job files."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.audit import compute_sha256
from ....core.files.recorded_times import file_modified
from ....core.models import ArtifactRecord
from ..._places import EvidencePlaces
from ..._shared import read_prefix, unreadable_source_record
from ..._walk import sorted_evidence_files
from .constants import PROVIDER_NAME
from .strings import (
    evidence_paths,
    evidence_strings,
)
from .values import source_details

SPOOLER_SCAN_LIMIT = 2 * 1024 * 1024
PRINT_DOCUMENT_SUFFIXES = {
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".pdf",
    ".hwp",
    ".hwpx",
    ".txt",
    ".rtf",
    ".csv",
    ".dwg",
}
PRINT_PRINTER_TERMS = ("printer", "laserjet", "officejet", "canon", "epson", "brother", "xerox", "pdf", "xps", "fax")


SPOOL_FOLDERS = ("spool", "printer")


def _in_spool_folder(place: str) -> bool:
    return any(folder in place for folder in SPOOL_FOLDERS)


def collect_print_spooler_artifacts(root: Path, notes: list[str] | None = None) -> Iterable[ArtifactRecord]:
    place = EvidencePlaces(root, SPOOL_FOLDERS, "인쇄 작업으로")
    for path in sorted_evidence_files(root):
        if path.suffix.lower() not in {".spl", ".shd"}:
            continue
        if not _in_spool_folder(place(path)):
            place.leave_out(path, _in_spool_folder)
            continue
        try:
            stat_result = path.stat()
            blob = read_prefix(path, SPOOLER_SCAN_LIMIT)
            strings = evidence_strings(blob, truncated=stat_result.st_size > len(blob))
            path_candidates = evidence_paths(strings)[:20]
            spooler_profile = print_spooler_job_profile(path, strings, path_candidates)
            companion_profile = print_spooler_companion_profile(path)
            yield ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type="print-spooler-job",
                path=str(path.resolve()),
                supported=True,
                details={
                    **source_details(path, "print-spooler-file"),
                    "source_hashes": {"sha256": compute_sha256(path)},
                    "spooler_file_kind": path.suffix.lower().lstrip("."),
                    "job_name_hint": path.stem,
                    "size": stat_result.st_size,
                    **file_modified(path, stat_result).fields("modified_at", "timestamp"),
                    "timestamp_source": "spooler_file_modified_at",
                    "scan_bytes": len(blob),
                    "extracted_string_count": len(strings),
                    "string_samples": strings[:40],
                    "path_candidates": path_candidates,
                    "print_spooler_job_profile": spooler_profile,
                    "print_spooler_companion_profile": companion_profile,
                    "document_name_candidates": spooler_profile["document_name_candidates"],
                    "printer_name_candidates": spooler_profile["printer_name_candidates"],
                    "user_name_candidates": spooler_profile["user_name_candidates"],
                    "coverage_status": "spooler-metadata-pivot-inventory"
                    if spooler_profile["document_name_candidates"] or spooler_profile["printer_name_candidates"]
                    else "spooler-file-string-inventory",
                    "reportability": "triage",
                    "parser_confidence": spooler_profile["parser_confidence"],
                    "risk_flags": print_spooler_risk_flags(spooler_profile, companion_profile),
                    "validation_required": True,
                    "validation_guidance": "SPL/SHD file is inventoried with bounded metadata pivots and timestamps. Validate printed document identity, owner, and printer using spool structures, print EVTX, and source document metadata before report-grade claims.",
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": [
                        "spl-shd-full-binary-structure-decoder-required",
                        "printer-driver-spool-fixture-required",
                        "print-eventlog-correlation-required",
                    ],
                },
            )
        except OSError as exc:
            yield unreadable_source_record(PROVIDER_NAME, path, exc)
    place.tell(notes)


def print_spooler_job_profile(path: Path, strings: Sequence[str], path_candidates: Sequence[str]) -> dict[str, object]:
    document_names = print_document_name_candidates(strings, path_candidates)
    labels = [value for value in strings if Path(value).suffix.lower() not in PRINT_DOCUMENT_SUFFIXES]
    printer_names = print_printer_name_candidates(labels)
    user_names = print_user_name_candidates(labels, path_candidates)
    return {
        "profile_version": "print-spooler-job-profile-v1",
        "spooler_file_kind": path.suffix.lower().lstrip("."),
        "job_id_hint": path.stem,
        "document_name_candidates": document_names,
        "printer_name_candidates": printer_names,
        "user_name_candidates": user_names,
        "source_path_candidates": list(path_candidates)[:20],
        "values_are_candidates": True,
        "parser_confidence": "medium" if document_names or printer_names else ("low" if strings else "none"),
        "validation_required": True,
        "validation_guidance": (
            "Document, user, and printer values are bounded spool-file pivots. Correlate with PrintService EVTX, "
            "$MFT/$UsnJrnl, source document metadata, and printer driver spool structures before testimony."
        ),
    }


def _find_sibling_file_case_insensitive(base: Path, suffix: str) -> Path | None:
    # Spool files use uppercase extensions on real volumes (.SHD/.SPL); match
    # siblings case-insensitively so pair detection works on case-sensitive
    # filesystems too (Linux CI, mounted evidence trees).
    wanted = (base.name + suffix).lower()
    try:
        matches = [entry for entry in base.parent.iterdir() if entry.name.lower() == wanted and entry.is_file()]
        return matches[0] if len(matches) == 1 else None
    except OSError:
        return None


def print_spooler_companion_profile(path: Path) -> dict[str, object]:
    base = path.with_suffix("")
    sibling_exts = (".shd", ".spl")
    siblings = []
    present_exts = set()
    for suffix in sibling_exts:
        sibling = path if path.suffix.lower() == suffix else _find_sibling_file_case_insensitive(base, suffix)
        if sibling is None:
            continue
        try:
            stat_result = sibling.stat()
            digest = compute_sha256(sibling)
        except OSError as exc:
            siblings.append({"path": str(sibling), "kind": suffix.lstrip("."), "read_error": type(exc).__name__})
            continue
        present_exts.add(suffix)
        siblings.append(
            {
                "path": str(sibling.resolve()),
                "kind": suffix.lstrip("."),
                "size": stat_result.st_size,
                **file_modified(sibling, stat_result).fields("modified_at"),
                "sha256": digest,
            }
        )
    if present_exts == {".shd", ".spl"}:
        pair_status = "complete-shd-spl-pair"
    elif present_exts == {".shd"}:
        pair_status = "metadata-only-shd"
    elif present_exts == {".spl"}:
        pair_status = "payload-only-spl"
    else:
        pair_status = "orphan-spool-file"
    return {
        "profile_version": "print-spooler-companion-profile-v1",
        "job_id_hint": path.stem,
        "pair_status": pair_status,
        "present_kinds": sorted(ext.lstrip(".") for ext in present_exts),
        "missing_kinds": [ext.lstrip(".") for ext in sibling_exts if ext not in present_exts],
        "siblings": siblings,
        "validation_hint": "Complete print attribution usually needs both SHD metadata and SPL payload plus PrintService EVTX.",
    }


def print_document_name_candidates(strings: Sequence[str], path_candidates: Sequence[str]) -> list[str]:
    candidates: list[str] = []
    for source in [*path_candidates, *strings]:
        value = source.strip().strip("\x00")
        suffix = Path(value.replace("\\", "/")).suffix.lower()
        if suffix not in PRINT_DOCUMENT_SUFFIXES:
            continue
        name = value.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
        if name and name not in candidates:
            candidates.append(name)
        if len(candidates) >= 12:
            break
    return candidates


def print_printer_name_candidates(strings: Sequence[str]) -> list[str]:
    candidates: list[str] = []
    for value in strings:
        lowered = value.lower()
        if "\\" in value or "/" in value or len(value) > 160:
            continue
        if any(term in lowered for term in PRINT_PRINTER_TERMS):
            cleaned = value.strip()
            if cleaned and cleaned not in candidates:
                candidates.append(cleaned)
        if len(candidates) >= 12:
            break
    return candidates


def print_user_name_candidates(strings: Sequence[str], path_candidates: Sequence[str]) -> list[str]:
    candidates: list[str] = []
    for path_value in path_candidates:
        match = re.search(r"(?i)\\users\\([^\\/:*?\"<>|]+)", path_value)
        if match:
            candidate = match.group(1)
            if candidate and candidate not in candidates:
                candidates.append(candidate)
    for value in strings:
        if len(candidates) >= 12:
            break
        if "\\" in value or "/" in value or " " in value or not (2 <= len(value) <= 64):
            continue
        if not re.fullmatch(r"[A-Za-z0-9._-]+", value):
            continue
        lowered = value.lower()
        if lowered in {"print", "printer", "spool", "document", "owner"}:
            continue
        if value not in candidates:
            candidates.append(value)
    return candidates[:12]


def print_spooler_risk_flags(
    profile: Mapping[str, object],
    companion_profile: Mapping[str, object],
) -> list[str]:
    flags = ["possible-printed-document"]
    if profile.get("document_name_candidates"):
        flags.append("printed-document-name-candidate")
    if profile.get("printer_name_candidates"):
        flags.append("printer-name-candidate")
    if profile.get("user_name_candidates"):
        flags.append("print-owner-candidate")
    flags.append(str(companion_profile["pair_status"]))
    return flags

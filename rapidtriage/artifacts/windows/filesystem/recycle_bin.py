"""Recycle Bin $I metadata paired with its $R payload."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path

from ....core.deleted_storage import storage_reuse
from ....core.e01_native.output_names import DELETED_SWEEP_DIR
from ....core.filetime import filetime_to_iso_7
from ....core.models import ArtifactRecord
from ....core.recovery import CANDIDATE_KIND_DELETED_ENTRY, build_recovery_record
from ..._walk import iter_evidence_paths
from ..evidence_presence import EvidenceTree, Presence
from .constants import PARSER_VERSION, PROVIDER_NAME
from .source_files import file_hashes, read_prefix
from .values import filetime_to_iso

# WHY: emptying the bin deletes this evidence, and image extraction recovers a $I file as "<record>-$IXXXXXX.ext" in one
# folder for the whole volume; six characters keep an ordinary file such as "$Info.txt" out.
SWEPT_INDEX_NAME = re.compile(r"\d+-(\$I[0-9A-Z]{6}(?:\..*)?)", re.IGNORECASE)


def _index_files(root: Path) -> Iterator[tuple[Path, str, str]]:
    """Every ``$I`` file as (path, name in the bin, SID folder); the SID is empty for one recovered after the bin was emptied."""
    for folder in sorted((path for path in iter_evidence_paths(root, "$Recycle.Bin") if path.is_dir()), key=lambda item: str(item).lower()):
        for path in sorted(iter_evidence_paths(folder, "$I*"), key=lambda item: str(item).lower()):
            yield path, path.name, path.parent.name
    for folder in sorted(path for path in iter_evidence_paths(root, DELETED_SWEEP_DIR) if path.is_dir()):
        for path in sorted(iter_evidence_paths(folder, "*-$I*")):
            if swept := SWEPT_INDEX_NAME.fullmatch(path.name):
                yield path, swept[1], ""


def collect_recycle_bin_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    sibling_indexes: dict[Path, dict[str, list[Path]]] = {}
    volumes: dict[Path, EvidenceTree] = {}
    for metadata_path, index_name, sid in _index_files(root):
        if not metadata_path.is_file():
            continue
        parsed = parse_recycle_bin_i_file(metadata_path)
        metadata_status = str(parsed["metadata_status"])
        metadata_complete = metadata_status == "parsed"
        suffix = index_name[2:]
        if metadata_path.parent not in sibling_indexes:
            sibling_indexes[metadata_path.parent] = recycle_bin_sibling_index(metadata_path.parent)
        paired_payload = recycle_bin_payload_for(index_name, sibling_indexes[metadata_path.parent])
        # A recycled folder's $R is a directory: it is the payload (its tree),
        # not a missing file, and it has no file hash of its own.
        payload_kind = "" if paired_payload is None else ("directory" if paired_payload.is_dir() else "file")
        body_status = recycle_body_status(paired_payload, payload_kind, parsed)
        presence = None
        if not sid:
            volume = metadata_path.parent.parent
            if volume not in volumes:
                volumes[volume] = EvidenceTree(volume, system_volume=False)
            presence = volumes[volume].recorded_path(str(parsed["original_path"]))
        stat_result = metadata_path.stat()
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="recycle-bin-entry",
            path=str(metadata_path.resolve()),
            supported=True,
            details={
                "parser": "windows-recycle-bin",
                "parser_version": PARSER_VERSION,
                "coverage_status": recycle_bin_coverage_status(metadata_status, paired_payload is not None),
                "reportability": "triage",
                "source_path": str(metadata_path.resolve()),
                "source_format": "recycle-bin-i-file",
                "source_hashes": file_hashes(metadata_path),
                "source_size": stat_result.st_size,
                "modified_at": dt.datetime.fromtimestamp(stat_result.st_mtime, dt.timezone.utc).isoformat(),
                "recycle_id": suffix,
                "sid_hint": sid,
                "index_file_state": "live" if sid else "deleted",
                **({} if presence is None else {"original_path_in_evidence": presence.state, "presence_note_ko": presence.note_ko}),
                "original_path": parsed["original_path"],
                "deleted_at": parsed["deleted_at"],
                # ``deleted_at`` stops at microseconds; the 7-digit text
                # and the raw ticks keep 100 ns for timelines and sorting.
                "deleted_at_100ns": parsed["deleted_at_100ns"],
                "deleted_at_filetime": parsed["deleted_at_filetime"],
                "deleted_file_size": parsed["deleted_file_size"],
                "format_version": parsed["format_version"],
                "metadata_status": metadata_status,
                "metadata_issue": parsed["metadata_issue"],
                "paired_payload_path": str(paired_payload.resolve()) if paired_payload else "",
                # WHY: $I alone is evidence of the move to the Recycle Bin, never that the content is still recoverable.
                "recycle_body_status": body_status,
                "paired_payload_kind": payload_kind,
                "paired_payload_hashes": file_hashes(paired_payload) if payload_kind == "file" and body_status not in ("empty", "reused") else {},
                **(
                    {"paired_payload_entry_count": recycle_bin_directory_entry_count(paired_payload)}
                    if payload_kind == "directory" and paired_payload is not None
                    else {}
                ),
                "validation_required": True,
                "validation_guidance": "Recycle Bin $I metadata is mapped to the sibling $R payload when present; validate high-value deletion timelines with MFT/USN and shell activity.",
                "recovery": build_recovery_record(
                    CANDIDATE_KIND_DELETED_ENTRY,
                    subtype="recycle-bin-i-file",
                    confidence="high" if metadata_complete else ("low" if metadata_status == "partial" else "unknown"),
                    validation_status="unverified" if metadata_complete else metadata_status_validation(metadata_status),
                    deletion_state=recycle_deletion_state(metadata_complete, presence),
                    source_path=str(metadata_path.resolve()),
                    source_record_id=suffix,
                    limitation=recycle_bin_limitation(metadata_status, parsed["metadata_issue"], payload_kind, body_status)
                    + (PRESENCE_LIMITATIONS[presence.state] if presence is not None else ""),
                ),
                "risk_flags": ["deleted-file-recycle-bin"],
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "recycle-bin-known-answer-fixture-required",
                    "mft-usn-delete-correlation-required",
                ],
            },
        )


PRESENCE_LIMITATIONS = {
    True: " The original path exists in the evidence: the item was restored, or a file of that name was made again.",
    False: "",
    None: " Whether the original path exists in the evidence could not be told, so the item may have been restored.",
}


def recycle_deletion_state(metadata_complete: bool, presence: Presence | None) -> str:
    """``presence`` is that of the original path for a ``$I`` file that is itself deleted: emptying and restoring both delete it."""
    if not metadata_complete:
        return "unknown"
    if presence is None:
        return "recycled"
    return "deleted" if presence.state is False else "unknown"


def recycle_body_status(payload: Path | None, kind: str, index: Mapping[str, object]) -> str:
    """``present``, ``missing``, ``zero-filled``, ``reused`` when other files use its storage now, or ``empty`` / ``size-mismatch`` when ``$R`` is not as long as its ``$I`` says.

    WHY: Windows cuts a large file to nothing before it deletes it, so a recovered ``$R`` often has the name and no content."""
    if payload is None:
        return "missing"
    if kind == "directory":
        return "present"
    size = payload.stat().st_size
    size_known = index["metadata_status"] != "unreadable"
    if not size:
        return "present" if size_known and index["deleted_file_size"] == 0 else "empty"
    if storage_reuse(payload):
        return "reused"
    if size_known and size != index["deleted_file_size"]:
        return "size-mismatch"
    with payload.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            if chunk.count(0) != len(chunk):
                return "present"
    return "zero-filled"


def recycle_bin_sibling_index(directory: Path) -> dict[str, list[Path]]:
    """Entries of one SID directory (or of the deleted-record folder, without their record number) by case-folded name, each list in name order."""
    swept = directory.name == DELETED_SWEEP_DIR
    index: dict[str, list[Path]] = {}
    try:
        entries = sorted(directory.iterdir(), key=lambda item: item.name)
    except OSError:
        return index
    for entry in entries:
        name = entry.name.partition("-")[2] if swept else entry.name
        index.setdefault(name.casefold(), []).append(entry)
    return index


def recycle_bin_payload_for(index_name: str, siblings: Mapping[str, list[Path]]) -> Path | None:
    """Return the ``$R`` file or directory whose name matches the ``$I`` suffix exactly.

    ``$IXXXXXX.ext`` pairs only with ``$RXXXXXX.ext`` in the same SID
    directory. A sibling with a different suffix (e.g. a double extension) is
    a different file and must never be offered as this entry's content. The
    match is taken from the directory listing, so the returned path carries
    the name as stored; a case-only difference (Windows names are
    case-insensitive) still pairs, the identical spelling first. A recycled
    folder's ``$R`` is a directory.
    """
    expected = f"$R{index_name[2:]}"
    candidates = siblings.get(expected.casefold(), [])
    ordered = sorted(candidates, key=lambda item: item.name != expected)
    return next((item for item in ordered if item.is_file() or item.is_dir()), None)


def recycle_bin_directory_entry_count(directory: Path) -> int | None:
    try:
        return sum(1 for _ in directory.iterdir())
    except OSError:
        return None


def recycle_bin_coverage_status(metadata_status: str, paired: bool) -> str:
    if metadata_status == "unreadable":
        return "i-file-unreadable-r-pair-mapped" if paired else "i-file-unreadable"
    if metadata_status == "partial":
        return "i-file-partial-r-pair-mapped" if paired else "i-file-partial"
    return "i-r-pair-mapped" if paired else "i-file-only"


def metadata_status_validation(metadata_status: str) -> str:
    return "partial" if metadata_status == "partial" else "rejected"


def recycle_bin_limitation(metadata_status: str, issue: str, payload_kind: str, body_status: str) -> str:
    if metadata_status != "parsed":
        return (
            f"$I metadata is {metadata_status} ({issue}); recycled state and original path are withheld"
            + (f"; the exact-suffix $R payload is {body_status} and its origin is unconfirmed." if payload_kind else ".")
        )
    if payload_kind == "directory":
        return "$I metadata confirms the folder was recycled; its content is the paired $R directory tree."
    if body_status in ("empty", "size-mismatch"):
        return f"$I metadata confirms the file was recycled; the paired $R file is {body_status} against the size it states, so it is not the content."
    if body_status == "reused":
        return "$I metadata confirms the file was recycled; other files use the storage of the paired $R file now, so its bytes are not, or not all, the content."
    if body_status == "zero-filled":
        return "$I metadata confirms the file was recycled; the paired $R file holds nothing but zeros."
    if payload_kind:
        return "$I metadata confirms the file was recycled; content recovery requires the paired $R payload."
    return "$I metadata found without a paired $R payload; content bytes are not recoverable from this record."


RECYCLE_V1_PATH_BYTES = 520
RECYCLE_V2_MAX_PATH_CHARS = 32767


def parse_recycle_bin_i_file(path: Path) -> dict[str, object]:
    """Parse a ``$I`` file, validating version, minimum size and path length.

    ``metadata_status`` is ``parsed`` only when the whole declared structure
    is present; ``partial`` keeps the fixed header but withholds the path;
    ``unreadable`` keeps nothing.
    """
    blob = read_prefix(path, 28 + RECYCLE_V2_MAX_PATH_CHARS * 2)
    empty: dict[str, object] = {
        "format_version": 0,
        "deleted_file_size": 0,
        "deleted_at": "",
        "deleted_at_100ns": "",
        "deleted_at_filetime": 0,
        "original_path": "",
        "metadata_status": "unreadable",
    }
    if len(blob) < 24:
        return {**empty, "metadata_issue": f"header-truncated-{len(blob)}-of-24-bytes"}
    version = int.from_bytes(blob[0:8], "little", signed=False)
    if version not in (1, 2):
        return {**empty, "metadata_issue": f"unsupported-version-{version}"}
    deleted_filetime = int.from_bytes(blob[16:24], "little", signed=False)
    header: dict[str, object] = {
        "format_version": version,
        "deleted_file_size": int.from_bytes(blob[8:16], "little", signed=False),
        "deleted_at": filetime_to_iso(deleted_filetime),
        "deleted_at_100ns": filetime_to_iso_7(deleted_filetime) or "",
        "deleted_at_filetime": deleted_filetime,
        "original_path": "",
        "metadata_status": "partial",
    }
    if version == 1:
        if len(blob) < 24 + RECYCLE_V1_PATH_BYTES:
            return {**header, "metadata_issue": f"v1-path-truncated-{len(blob) - 24}-of-{RECYCLE_V1_PATH_BYTES}-bytes"}
        raw = blob[24 : 24 + RECYCLE_V1_PATH_BYTES]
    else:
        if len(blob) < 28:
            return {**header, "metadata_issue": "v2-path-length-missing"}
        name_len = int.from_bytes(blob[24:28], "little", signed=False)
        if not 0 < name_len <= RECYCLE_V2_MAX_PATH_CHARS:
            return {**header, "metadata_issue": f"v2-path-length-invalid-{name_len}"}
        if len(blob) < 28 + name_len * 2:
            return {**header, "metadata_issue": f"v2-path-truncated-{len(blob) - 28}-of-{name_len * 2}-bytes"}
        raw = blob[28 : 28 + name_len * 2]
    original_path = raw.decode("utf-16le", errors="replace").split("\x00", 1)[0]
    if not original_path.strip():
        return {**header, "metadata_issue": "original-path-empty"}
    return {**header, "original_path": original_path, "metadata_status": "parsed", "metadata_issue": ""}

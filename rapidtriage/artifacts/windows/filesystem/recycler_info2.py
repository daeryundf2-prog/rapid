"""``INFO2`` (and ``INFO``) index of the Recycle Bin before Windows Vista: one record per deleted file or folder.

Format: a 20-byte header (version, two counters, record length, total size), then records of 280 bytes (ANSI path only) or
800 bytes (ANSI and UTF-16 path). A record holds the path, its number, the drive, the deletion time (FILETIME, UTC) and the
size rounded up to whole clusters. The deleted file is next to the index as ``D<drive><number>.<extension>``. Windows sets
the first byte of the ANSI path to zero when an item is restored or removed from the bin, and leaves the rest of the record.
"""

from __future__ import annotations

import datetime as dt
import re
import struct
from collections.abc import Iterable, Iterator
from pathlib import Path

from ....core.extraction_failures import DELETED_SWEEP_DIR
from ....core.filetime import filetime_to_iso_7
from ....core.models import ArtifactRecord
from ....core.recovery import CANDIDATE_KIND_DELETED_ENTRY, build_recovery_record
from ..._coverage import failed_source_record, isolated_files
from ..._text_encoding import decode_ansi_text
from ..._walk import iter_evidence_paths, sorted_evidence_files
from ..common import PLAUSIBLE_UNIX_SECONDS
from ..evidence_presence import EvidenceTree
from .constants import PARSER_VERSION, PROVIDER_NAME
from .recycle_bin import (
    PRESENCE_LIMITATIONS,
    recycle_bin_directory_entry_count,
    recycle_bin_sibling_index,
    recycle_payload,
)
from .source_files import HashedPrefix, read_hashed_prefix
from .values import filetime_to_iso

SOURCE_FORMAT = "recycler-info2"
RECYCLER_FOLDERS = frozenset({"recycler", "recycled"})
HEADER_BYTES = 20
ANSI_RECORD_BYTES = 280
UNICODE_RECORD_BYTES = 800
ANSI_PATH_BYTES = 260
MAX_INDEX_BYTES = 64 * 1024 * 1024
# WHY: format: the recorded size is rounded up to whole clusters, and the largest cluster of these Windows versions is 64 KiB.
SIZE_ROUNDING = 64 * 1024
NETWORK_DRIVE = 26
FILETIME_UNIX_SECONDS = 11_644_473_600
PLAUSIBLE_PATH = re.compile(r"(?:[A-Za-z@]:\\|\\\\)[^\x00-\x1f]*\Z")
SWEPT_NAME = re.compile(r"\d+-(INFO2?)", re.IGNORECASE)


def index_files(root: Path) -> Iterator[tuple[Path, bool]]:
    """Every index as (path, live); a deleted one was recovered into the deleted-record folder when the bin was emptied."""
    for path in sorted_evidence_files(root):
        if path.name.lower() in ("info", "info2") and not RECYCLER_FOLDERS.isdisjoint(
            part.lower() for part in path.relative_to(root.parent).parts[-3:-1]
        ):
            yield path, True
    for folder in sorted(path for path in iter_evidence_paths(root, DELETED_SWEEP_DIR) if path.is_dir()):
        for path in sorted(iter_evidence_paths(folder, "*-INFO*")):
            if SWEPT_NAME.fullmatch(path.name) and path.is_file():
                yield path, False


def collect_recycler_index_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    indexes = dict(index_files(root))
    yield from isolated_files(PROVIDER_NAME, indexes, lambda path: _file_rows(path, live=indexes[path]), subject_ko="휴지통 색인(INFO2)을")


def _file_rows(path: Path, *, live: bool) -> Iterator[ArtifactRecord]:
    source = read_hashed_prefix(path, MAX_INDEX_BYTES)
    blob = source.data
    size = int.from_bytes(blob[12:16], "little")
    if len(blob) < HEADER_BYTES or size not in (ANSI_RECORD_BYTES, UNICODE_RECORD_BYTES):
        # WHY: format: a file without this header in the deleted-record folder only shares the name.
        if live:
            yield failed_source_record(
                PROVIDER_NAME, path, f"휴지통 색인({path.name})의 머리글을 해석하지 못해 지운 파일의 원래 경로와 삭제 시각이 빠졌습니다."
            )
        return
    yield from _index_rows(path, source, size, live=live)
    if (len(blob) - HEADER_BYTES) % size:
        yield failed_source_record(PROVIDER_NAME, path, f"휴지통 색인({path.name})의 마지막 기록이 잘려 있어 읽지 못했습니다.")


def _index_rows(path: Path, source: HashedPrefix, size: int, *, live: bool) -> Iterator[ArtifactRecord]:
    sid = path.parent.name if live and path.parent.name.upper().startswith("S-1-") else ""
    blob, hashes, refusals = source
    stat_result = path.stat()
    # WHY: format: numbers are unique per user and drive only, so a file in the folder of all deleted records has no certain index.
    siblings = recycle_bin_sibling_index(path.parent) if live else {}
    tree = EvidenceTree(path.parent.parent.parent if sid else path.parent.parent, system_volume=False)
    unreadable = 0
    for offset in range(HEADER_BYTES, len(blob) - size + 1, size):
        data = blob[offset : offset + size]
        if not any(data):
            continue
        record = parse_info2_record(data)
        if record is None:
            unreadable += 1
            continue
        original = str(record["original_path"])
        name = f"D{record['drive_letter'].lower()}{record['record_number']}{Path(original.rpartition(chr(92))[2]).suffix}"
        payload = next(iter(siblings.get(name.casefold(), [])), None)
        kind = "" if payload is None else "directory" if payload.is_dir() else "file"
        in_bin = bool(record["in_bin"])
        body, payload_hashes, refused = (
            recycle_payload(payload, kind, record, size_rounding=SIZE_ROUNDING) if live else ("unknown", {}, [])
        )
        refusals += refused
        presence = tree.recorded_path(original)
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="recycle-bin-entry",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-recycler-info2",
                "parser_version": PARSER_VERSION,
                "coverage_status": "info2-record-payload-mapped" if payload is not None else "info2-record-only",
                "reportability": "triage",
                "source_path": str(path.resolve()),
                "source_format": SOURCE_FORMAT,
                "source_hashes": hashes,
                "source_size": stat_result.st_size,
                "source_offset": offset,
                "modified_at": dt.datetime.fromtimestamp(stat_result.st_mtime, dt.timezone.utc).isoformat(),
                "recycle_id": name,
                "sid_hint": sid,
                "index_file_state": "live" if live else "deleted",
                "record_state": "in-bin" if in_bin else "removed-from-bin",
                "original_path_in_evidence": presence.state,
                **({"presence_note_ko": presence.note_ko} if presence.note_ko else {}),
                **({"original_path_kind": "folder" if presence.is_folder else "file"} if presence.state else {}),
                "original_path": original,
                "original_path_encoding": record["original_path_encoding"],
                **({"original_path_ansi": record["original_path_ansi"]} if record["original_path_ansi"] else {}),
                "deleted_at": filetime_to_iso(record["deleted_at_filetime"]),
                "deleted_at_100ns": filetime_to_iso_7(record["deleted_at_filetime"]) or "",
                "deleted_at_filetime": record["deleted_at_filetime"],
                "deleted_at_timezone": "UTC",
                "deleted_file_size": record["deleted_file_size"],
                "deleted_file_size_basis": "rounded-up-to-clusters",
                "format_version": int.from_bytes(blob[:4], "little"),
                "metadata_status": record["metadata_status"],
                "paired_payload_path": str(payload.resolve()) if payload is not None else "",
                "recycle_body_status": body,
                "paired_payload_kind": kind,
                "paired_payload_hashes": payload_hashes,
                **({"paired_payload_entry_count": recycle_bin_directory_entry_count(payload)} if payload is not None and kind == "directory" else {}),
                "validation_required": True,
                "validation_guidance": "The path, number and time are those of the INFO2 record; check high-value deletions against the MFT.",
                "recovery": build_recovery_record(
                    CANDIDATE_KIND_DELETED_ENTRY,
                    subtype="recycler-info2-record",
                    confidence="high" if live else "medium",
                    validation_status="unverified",
                    deletion_state="recycled" if in_bin and live else "deleted" if in_bin and presence.state is False else "unknown",
                    source_path=str(path.resolve()),
                    source_offset=offset,
                    source_record_id=name,
                    limitation=_limitation(in_bin=in_bin, live=live, body=body) + (PRESENCE_LIMITATIONS[True] if presence.state else ""),
                ),
                "risk_flags": ["deleted-file-recycle-bin"],
                "commercial_grade_ready": False,
                "commercial_grade_blockers": ["mft-delete-correlation-required"],
            },
        )
    yield from refusals
    if unreadable:
        yield failed_source_record(PROVIDER_NAME, path, f"휴지통 색인({path.name})에 경로나 시각으로 볼 수 없는 기록 {unreadable:,}개가 있어 뺐습니다.")


def parse_info2_record(data: bytes) -> dict[str, object] | None:
    """Fields of one record; ``None`` when neither its path nor its time can be one."""
    number, drive, filetime, size = struct.unpack_from("<IIQI", data, ANSI_PATH_BYTES)
    ansi = data[:ANSI_PATH_BYTES]
    in_bin = ansi[0] != 0
    letter = chr(ord("A") + drive) if drive < 26 else "@"
    # WHY: format: only the drive letter is lost when the first byte of the path is set to zero.
    raw = (ansi if in_bin else letter.encode() + ansi[1:]).partition(b"\0")[0] if any(ansi[1:]) else b""
    ansi_path, encoding = decode_ansi_text(raw)
    path = data[ANSI_RECORD_BYTES:].decode("utf-16-le", errors="replace").partition("\0")[0]
    differs = bool(path and raw) and not any(path.encode(name, errors="replace") == raw for name in ("cp949", "cp1252"))
    if path:
        encoding = "utf-16-le"
    else:
        path = ansi_path
    earliest, latest = PLAUSIBLE_UNIX_SECONDS
    time_known = earliest <= filetime / 10_000_000 - FILETIME_UNIX_SECONDS < latest
    if not (PLAUSIBLE_PATH.match(path) if path else time_known and drive <= NETWORK_DRIVE):
        return None
    return {
        "original_path": path,
        "original_path_encoding": encoding,
        # WHY: format: The two copies of the path should be the same; the other one is shown when it is not.
        "original_path_ansi": ansi_path if differs else "",
        "record_number": number,
        "drive_letter": letter,
        "deleted_at_filetime": filetime if time_known else 0,
        "deleted_file_size": size,
        "in_bin": in_bin,
        "metadata_status": "parsed" if path and time_known and drive <= NETWORK_DRIVE else "partial",
    }


def _limitation(*, in_bin: bool, live: bool, body: str) -> str:
    if not live:
        return "The record is from a deleted INFO2 file that was recovered; which recovered file held the content is not known."
    if in_bin:
        return f"The INFO2 record says that the file is in the Recycle Bin; its content there is {body}."
    return "The INFO2 record is marked as removed: the file was restored, or deleted from the Recycle Bin."

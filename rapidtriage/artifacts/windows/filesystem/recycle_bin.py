"""Recycle Bin $I metadata paired with its $R payload."""

from __future__ import annotations

import re
import stat
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from functools import cached_property
from pathlib import Path
from typing import NamedTuple, TypeVar

from ....core import collection_index
from ....core.collector_errors import REASON_CORRUPT
from ....core.content_signatures import SWEPT_RECYCLE_INDEX_NAME
from ....core.deleted_storage import (
    RecycledFile,
    deleted_content,
    deleted_record_of,
    holds_only_deleted_files,
    recycled_files,
)
from ....core.extraction_failures import (
    CONTENT_PARTLY_REUSED,
    CONTENT_REUSED,
    CONTENT_UNKNOWN,
    DELETED_SWEEP_DIR,
    load_incomplete_copy_index,
    normalize_relative_key,
)
from ....core.files.recorded_times import file_modified
from ....core.filetime import filetime_to_iso, filetime_to_iso_7
from ....core.models import ArtifactRecord
from ....core.recovery import CANDIDATE_KIND_DELETED_ENTRY, build_recovery_record
from ..._coverage import (
    cut_source_rows,
    failed_source_record,
    unreadable_path_record,
)
from ..._walk import iter_evidence_paths
from ..evidence_presence import EvidenceTree, Presence
from .constants import PARSER_VERSION, PROVIDER_NAME
from .source_files import file_hashes, read_prefix

# WHY: evidence: Windows names the bin of a removable or second volume "$RECYCLE.BIN", and a glob tells upper from lower case
# on every system but Windows.
RECYCLE_BIN_PATTERN = "$[rR][eE][cC][yY][cC][lL][eE].[bB][iI][nN]"
RECOVERED_FILE_LIMIT = 100
# WHY: evidence: the bytes of these $R files say nothing about the recycled file, so no hash of them is given.
_NOT_THE_CONTENT = frozenset({"empty", "reused", "unreadable", "incomplete-copy"})
HASH_NOTES_KO = {
    "partly-reused": "일부가 다른 파일의 내용으로 바뀐 사본의 해시입니다. 원래 파일의 해시와 다를 수 있습니다.",
    "size-mismatch": "$I에 적힌 크기와 다른 파일의 해시입니다.",
    "unconfirmed": "원래 내용인지 확인하지 못한 사본의 해시입니다.",
}


_MEMBER_STATES_KO = {
    CONTENT_REUSED: "저장 자리를 지금 다른 파일이 쓰는 것(원래 내용 아님)",
    CONTENT_PARTLY_REUSED: "일부를 다른 파일이 쓰는 것",
    CONTENT_UNKNOWN: "원래 내용인지 확인하지 못한 것",
}
_File = TypeVar("_File", Path, RecycledFile)


class _Index(NamedTuple):
    """One ``$I`` file: its name in the bin, the SID of its folder (empty when not known), and the volume folder it belongs to."""

    path: Path
    name: str
    sid: str
    volume: Path
    record: int | None
    """MFT record of a deleted ``$I`` file."""
    conflicting_path: str = ""

    @property
    def deleted(self) -> bool:
        return self.record is not None

    @property
    def in_bin(self) -> bool:
        return self.path.parent.name != DELETED_SWEEP_DIR


def _bin_name(name: str) -> str:
    # WHY: NTFS names match by code unit, so expanding one letter into several can attach another file's contents.
    return "".join(upper if len(upper := char.upper()) == 1 else char for char in name)


class _Siblings(NamedTuple):
    """What could be listed of a folder: its entries by case-folded name, each list in name order."""

    by_name: dict[str, list[Path]]
    complete: bool


class _Payload(NamedTuple):
    """The ``$R`` of a ``$I``; ``candidates`` when several files fit and none can be named; ``members``: recovered files of a recycled folder."""

    path: Path | None = None
    kind: str = ""
    candidates: tuple[Path, ...] = ()
    members: tuple[RecycledFile, ...] = ()


class _DeletedFiles:
    """What the deleted-file folder of one volume still has of its Recycle Bin."""

    def __init__(self, volume: Path) -> None:
        self._siblings, self.listed = recycle_bin_sibling_index(volume / DELETED_SWEEP_DIR)
        self._volume = volume
        self._members: dict[str, dict[tuple[int, tuple[str, ...]], tuple[str, RecycledFile]]] = {}
        self._origins: dict[str, tuple[str, str]] = {}
        for key, file in recycled_files(volume).items():
            sid, name, in_folder = file.bin_entry()
            direct_bin = len(file.parts) >= 3 and file.parts[0].casefold() == "$recycle.bin" and file.parts[2] == name
            outside = file.complete_path and not direct_bin
            # WHY: A partial path can still identify a folder member. Its $I and $R files are no separate deletion evidence.
            self._origins[key] = (sid, "/".join(file.parts) if outside or in_folder else "")
            if in_folder and not outside:
                # WHY: A second in-place copy can have the same NTFS record and original path.
                self._members.setdefault(_bin_name(name), {}).setdefault((file.record, file.parts), (sid, file))

    def origin(self, path: Path) -> tuple[str, str]:
        """SID and any logged source path ruling out a direct entry in this bin."""
        key = normalize_relative_key(f"{DELETED_SWEEP_DIR}/{path.name}")
        return self._origins.get(key, ("", ""))

    def payload_for(self, index: _Index, index_owners: Counter[str]) -> _Payload:
        """The recovered ``$R`` file, or the recovered files of the ``$R`` folder, that belongs to ``index`` and to no other ``$I``.

        WHY: two users, or two deletions of one user, can have used one name; the SID in the evidence tells the users apart."""
        name = _bin_name(f"$R{index.name[2:]}")
        bodies = []
        for path in self._siblings.get(name, []):
            sid, conflict = self.origin(path)
            if not conflict:
                bodies.append((sid, path))
        members = list(self._members.get(name, {}).values())
        exact = bool(index.sid) and any(sid == index.sid for sid, _path in (*bodies, *members))

        def belonging(files: list[tuple[str, _File]]) -> tuple[_File, ...]:
            wanted = (index.sid,) if exact else ("", index.sid)
            return tuple(file for sid, file in files if sid in wanted or not index.sid)

        owners = {sid for sid, _path in (*bodies, *members)}
        mine, inside = belonging(bodies), belonging(members)
        if not mine and not inside:
            return _Payload()
        competing = index_owners.total() > 1 if not exact else index_owners[index.sid] > 1 or bool(index_owners[""])
        if len(mine) > 1 or mine and inside or competing or not index.sid and len(owners) > 1:
            return _Payload(candidates=(*mine, *(self._volume / file.output_path for file in inside)))
        return _Payload(mine[0], _payload_kind(mine[0])) if mine else _Payload(members=inside)


class _Volume:
    """What is known of the volume folder that holds a Recycle Bin."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._incomplete = load_incomplete_copy_index(root)
        self.deleted = _DeletedFiles(root)

    @cached_property
    def tree(self) -> EvidenceTree:
        return EvidenceTree(self.root, system_volume=False)

    def incomplete_copy(self, path: Path) -> Mapping[str, object] | None:
        """The failure row of a file the image extraction could not copy in full."""
        return self._incomplete.get(normalize_relative_key(path.relative_to(self.root).as_posix())) if self._incomplete else None


def _index_files(root: Path) -> Iterator[_Index]:
    """Every ``$I`` file once."""
    also_in_the_bin: set[tuple[Path, int]] = set()
    bin_only = root.name.casefold() == "$recycle.bin"
    folders = (root,) if bin_only else sorted((path for path in iter_evidence_paths(root, RECYCLE_BIN_PATTERN) if path.is_dir()), key=lambda item: str(item).lower())
    for folder in folders:
        for path in sorted(iter_evidence_paths(folder, "$I*"), key=lambda item: str(item).lower()):
            # WHY: Windows keeps an index beside its $R in the folder of the user; in the evidence, one inside a recycled folder is a file
            # of that folder.
            if folder not in (path.parent, path.parent.parent):
                continue
            record = None if bin_only else deleted_record_of(path)
            if record is not None:
                also_in_the_bin.add((folder.parent, record))
            owner = path.parent.name if path.parent != folder else ""
            sid = owner if re.fullmatch(r"S-1-[0-9]+-[0-9]+(?:-[a-zA-Z0-9]+)*", owner, re.IGNORECASE) else ""
            yield _Index(path, path.name, sid, folder.parent, record)
    if bin_only:
        return
    for folder in sorted(path for path in iter_evidence_paths(root, DELETED_SWEEP_DIR) if path.is_dir()):
        for path in sorted(iter_evidence_paths(folder, "*-$I*")):
            swept = SWEPT_RECYCLE_INDEX_NAME.fullmatch(path.name)
            if not swept:
                continue
            record = int(path.name.partition("-")[0])
            if (folder.parent, record) not in also_in_the_bin:
                yield _Index(path, swept[1], "", folder.parent, record)


def collect_recycle_bin_artifacts(root: Path, notes: list[str] | None = None) -> Iterable[ArtifactRecord]:
    sibling_indexes: dict[Path, _Siblings] = {}
    volumes: dict[Path, _Volume] = {}
    unreadable = unlisted = 0
    indexes: list[_Index] = []
    owners: dict[tuple[Path, str], Counter[str]] = {}
    bin_only = root.name.casefold() == "$recycle.bin"
    for index in _index_files(root):
        metadata_path = index.path
        if not metadata_path.is_file():
            continue
        if not bin_only and index.volume not in volumes:
            volumes[index.volume] = _Volume(index.volume)
        volume = volumes.get(index.volume)
        if volume and not index.in_bin:
            sid, conflict = volume.deleted.origin(metadata_path)
            index = index._replace(sid=sid, conflicting_path=conflict)
        indexes.append(index)
        if not index.conflicting_path:
            owners.setdefault((index.volume, _bin_name(index.name)), Counter())[index.sid] += 1

    for index in indexes:
        metadata_path = index.path
        volume = volumes.get(index.volume)
        parsed = parse_recycle_bin_i_file(metadata_path)
        observed_copy = None
        content = deleted_content(metadata_path) if index.deleted else ""
        if index.conflicting_path or content in (CONTENT_REUSED, CONTENT_PARTLY_REUSED):
            # WHY: Decoded fields remain evidence even when the record cannot establish a file path or time.
            observed_copy = parsed
            parsed = {
                "metadata_status": "unreadable",
                "metadata_issue": "index-location-conflict" if index.conflicting_path else f"index-storage-{content}",
                "format_version": None, "deleted_file_size": None, "original_path": "",
                "deleted_at": "", "deleted_at_100ns": "", "deleted_at_filetime": 0,
            }
        metadata_status = str(parsed["metadata_status"])
        metadata_complete = metadata_status == "parsed"
        if metadata_status == "unreadable" and not index.deleted:
            # WHY: without its $I the entry has no deletion time, so the timeline holds no evidence that it exists.
            yield _unread_index_record(metadata_path)
        # A recycled folder's $R is a directory: it is the payload (its tree),
        # not a missing file, and it has no file hash of its own.
        payload = _Payload()
        listed = volume.deleted.listed if volume else True
        if index.in_bin:
            if metadata_path.parent not in sibling_indexes:
                sibling_indexes[metadata_path.parent] = recycle_bin_sibling_index(metadata_path.parent)
            siblings = sibling_indexes[metadata_path.parent]
            listed = listed and siblings.complete
            payload = recycle_bin_payload_for(index.name, siblings.by_name)
        # WHY: Sleuth Kit writes the deleted files of a folder of the evidence to their old place, which makes the folder again.
        if volume and not index.conflicting_path and not payload.candidates and (payload.path is None or payload.kind == "directory" and holds_only_deleted_files(payload.path)):
            payload = volume.deleted.payload_for(index, owners[index.volume, _bin_name(index.name)])
        paired_payload, payload_kind = payload.path, payload.kind
        copy_failure = volume.incomplete_copy(paired_payload) if volume and paired_payload else None
        body_status = (
            "ambiguous" if payload.candidates else "folder-files" if payload.members else recycle_body_status(
                paired_payload, payload_kind, parsed, copy_failure,
                deleted_content(paired_payload) if volume and paired_payload and payload_kind == "file" else "",
            )
        )
        if index.conflicting_path:
            body_status = "unknown"
        elif body_status == "missing" and not listed:
            body_status = "unlisted"
        unreadable += body_status == "unreadable"
        unlisted += body_status == "unlisted"
        presence = None
        if volume and index.deleted and observed_copy is None:
            presence = volume.tree.recorded_path(str(parsed["original_path"]))
        stat_result = metadata_path.stat()
        if metadata_status not in ("parsed", "unreadable") and stat_result.st_size:
            yield from cut_source_rows(
                PROVIDER_NAME, metadata_path, f"휴지통 정보 파일 {metadata_path.name}이 잘렸거나 손상되어 삭제한 항목의 원래 위치나 삭제 시각을 읽지 못했습니다."
            )
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="recycle-bin-entry",
            path=str(metadata_path.resolve()),
            supported=True,
            details={
                "parser": "windows-recycle-bin",
                "parser_version": PARSER_VERSION,
                "coverage_status": recycle_bin_coverage_status(metadata_status, paired_payload is not None or bool(payload.members)),
                "reportability": "triage",
                "source_path": str(metadata_path.resolve()),
                "source_format": "recycle-bin-i-file",
                "source_hashes": file_hashes(metadata_path),
                "source_size": stat_result.st_size,
                **file_modified(metadata_path, stat_result).fields("modified_at"),
                "recycle_id": index.name[2:],
                "sid_hint": index.sid,
                **({"sid_hint_status": "non-numeric-suffix"} if index.sid and not index.sid[2:].replace("-", "").isdigit() else {}),
                "index_file_state": "deleted" if index.deleted else "unknown" if bin_only else "live",
                **({"index_mft_record": index.record, "observed_index_copy": observed_copy} if observed_copy is not None else {}),
                **({"conflicting_index_path": index.conflicting_path} if index.conflicting_path else {}),
                **({} if presence is None else {"original_path_in_evidence": presence.state, "presence_note_ko": presence.note_ko}),
                **({"original_path_kind": "folder" if presence.is_folder else "file"} if presence is not None and presence.state else {}),
                "original_path": parsed["original_path"],
                **({"original_path_raw_hex": parsed["original_path_raw_hex"]} if "original_path_raw_hex" in parsed else {}),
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
                **({"recycle_body_note_ko": note} if volume and (note := _body_note(payload)) else {}),
                **({"paired_payload_candidates": [str(item) for item in payload.candidates]} if payload.candidates else {}),
                **({"recovered_folder_file_count": len(payload.members), "recovered_folder_files": [str(index.volume / file.output_path) for file in payload.members[:RECOVERED_FILE_LIMIT]]} if payload.members else {}),
                "paired_payload_hashes": file_hashes(paired_payload) if payload_kind == "file" and body_status not in _NOT_THE_CONTENT else {},
                **({"paired_payload_hash_note_ko": HASH_NOTES_KO[body_status]} if body_status in HASH_NOTES_KO else {}),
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
                    deletion_state="unknown" if bin_only else recycle_deletion_state(metadata_complete, presence),
                    source_path=str(metadata_path.resolve()),
                    source_record_id=index.name[2:],
                    limitation=recycle_bin_limitation(metadata_status, parsed["metadata_issue"], payload, body_status, copy_failure)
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
    if unreadable and notes is not None:
        notes.append(f"휴지통의 $R 파일 {unreadable:,}개는 읽지 못해 본문이 남아 있는지 확인하지 못했습니다.")
    if unlisted and notes is not None:
        notes.append(f"휴지통 항목 {unlisted:,}개는 폴더의 목록을 끝까지 읽지 못해 대응 $R 파일이 있는지 확인하지 못했습니다.")


def _unread_index_record(path: Path) -> ArtifactRecord:
    try:
        path.open("rb").close()
    except OSError as exc:
        return unreadable_path_record(PROVIDER_NAME, path, exc, subject_ko="휴지통 기록($I)을")
    return failed_source_record(
        PROVIDER_NAME,
        path,
        f"{path.name} 휴지통 기록($I)이 깨져 원래 경로와 지운 시각을 읽지 못했습니다.",
        reason=REASON_CORRUPT,
        collection_status="unreadable-partial",
    )


PRESENCE_LIMITATIONS = {
    True: " The original path exists in the evidence: the item was restored, or another one of that name was made.",
    False: " The original path holds no existing file: the item was deleted from the bin, or restored and then moved, renamed or deleted.",
    None: " Whether the original path exists in the evidence could not be told, so the item may have been restored.",
}


def recycle_deletion_state(metadata_complete: bool, presence: Presence | None) -> str:
    """``presence`` is that of the original path for a ``$I`` file that is itself deleted: emptying and restoring both delete it."""
    if not metadata_complete:
        return "unknown"
    if presence is None:
        return "recycled"
    return "deleted" if presence.state is False else "unknown"


def recycle_body_status(
    payload: Path | None, kind: str, index: Mapping[str, object], copy_failure: Mapping[str, object] | None, content: str
) -> str:
    """What the ``$R`` file holds: ``present``, ``missing``, ``empty``, ``zero-filled``, ``size-mismatch`` (not as long as its
    ``$I`` says), ``reused`` / ``partly-reused`` (other files use its storage, or a part of it, now), ``unconfirmed`` (recovered,
    and nothing says whether other files wrote there), ``incomplete-copy`` (cut by the image extraction) or ``unreadable``.

    WHY: Windows cuts a large file to nothing before it deletes it, so a recovered ``$R`` often has the name and no content."""
    if payload is None:
        return "missing"
    if kind == "directory":
        return "present"
    if content == CONTENT_REUSED:
        return "reused"
    if copy_failure is not None:
        return "incomplete-copy"
    try:
        size = payload.stat().st_size
        size_known = index["deleted_file_size"] is not None
        if not size:
            return "present" if size_known and index["deleted_file_size"] == 0 else "empty"
        if content == CONTENT_PARTLY_REUSED:
            return "partly-reused"
        if size_known and size != index["deleted_file_size"]:
            return "size-mismatch"
        with collection_index.open_content(payload) as handle:
            while chunk := handle.read(1 << 20):
                if chunk.count(0) != len(chunk):
                    return "unconfirmed" if content == CONTENT_UNKNOWN else "present"
    except OSError:
        return "unreadable"
    return "zero-filled"


def _body_note(payload: _Payload) -> str:
    """What the log of deleted files says of the recovered content, in Korean."""
    if payload.members:
        counts = Counter(file.content for file in payload.members)
        parts = [f"{said} {counts[content]:,}개" for content, said in _MEMBER_STATES_KO.items() if counts[content]]
        return f"복구한 파일 {len(payload.members):,}개 중 {', '.join(parts)}" if parts else "복구한 파일의 저장 자리를 쓰는 다른 파일 없음"
    if payload.path and (payload.path.parent.name == DELETED_SWEEP_DIR or deleted_record_of(payload.path) is not None):
        return "$R 파일도 지워졌던 것을 복구함"
    return ""


def recycle_bin_sibling_index(directory: Path) -> _Siblings:
    """Entries of one SID directory, or of the deleted-record folder without their record number."""
    swept = directory.name == DELETED_SWEEP_DIR
    entries: list[Path] = []
    complete = True
    try:
        for entry in directory.iterdir():
            entries.append(entry)
    except FileNotFoundError:
        pass  # WHY: an evidence volume without recovered files has no deleted-record folder
    except OSError:
        complete = False
    index: dict[str, list[Path]] = {}
    for entry in sorted(entries, key=lambda item: item.name):
        name = entry.name.partition("-")[2] if swept else entry.name
        index.setdefault(_bin_name(name), []).append(entry)
    return _Siblings(index, complete)


def recycle_bin_payload_for(index_name: str, siblings: Mapping[str, list[Path]]) -> _Payload:
    """The ``$R`` file or directory whose name matches the ``$I`` suffix exactly.

    ``$IXXXXXX.ext`` pairs only with ``$RXXXXXX.ext`` in the same SID
    directory. A sibling with a different suffix (e.g. a double extension) is
    a different file and must never be offered as this entry's content. The
    match is taken from the directory listing, so the returned path carries
    the name as stored; a case-only difference (Windows names are
    case-insensitive) still pairs, the identical spelling first. A recycled
    folder's ``$R`` is a directory.
    """
    expected = f"$R{index_name[2:]}"
    candidates = siblings.get(_bin_name(expected), [])
    matches = [item for item in candidates if item.name == expected] or candidates
    if len(matches) > 1:
        return _Payload(candidates=tuple(matches))
    if matches and (kind := _payload_kind(matches[0])):
        return _Payload(matches[0], kind)
    return _Payload()


def _payload_kind(path: Path) -> str:
    try:
        mode = path.stat().st_mode
    except OSError:
        # WHY: the listing of the evidence folder names it; that it cannot be read is no reason to call it missing.
        return "file"
    return "directory" if stat.S_ISDIR(mode) else "file" if stat.S_ISREG(mode) else ""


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


_FILE_LIMITATIONS = {
    "missing": "no $R file of this entry was found in the evidence, among the recovered deleted files either.",
    "unlisted": "the folder that would hold the $R file could not be listed in full, so whether there is one is unknown.",
    "present": "content recovery requires the paired $R payload.",
    "ambiguous": "more than one recovered $I or $R file has this name, so none of the $R files is named as its content.",
    "unreadable": "the paired $R file could not be read, so whether it holds the content is unknown.",
    "empty": "the paired $R file is empty, so it holds none of the content.",
    "size-mismatch": "the paired $R file does not have the size the $I file states, so it is not, or not all, the content.",
    "zero-filled": "the paired $R file holds nothing but zeros.",
    "reused": "another file uses the storage of the paired $R file now, so its bytes are not the content.",
    "partly-reused": "other files use a part of the storage of the paired $R file now; that part is not the content.",
    "unconfirmed": "the paired $R file was recovered after its deletion, and whether other files wrote over it is not known.",
}


def recycle_bin_limitation(
    metadata_status: str, issue: str, payload: _Payload, body_status: str, copy_failure: Mapping[str, object] | None
) -> str:
    if metadata_status != "parsed":
        return (
            f"$I metadata is {metadata_status} ({issue}); recycled state and original path are withheld"
            + (f"; the exact-suffix $R payload is {body_status} and its origin is unconfirmed." if payload.kind else ".")
        )
    if payload.kind == "directory":
        return "$I metadata confirms the folder was recycled; its content is the paired $R directory tree."
    if payload.members:
        return (
            f"$I metadata confirms the folder was recycled; {len(payload.members)} deleted files that were in it are recovered "
            "(recovered_folder_files), and the file list says of each whether its content is still its own."
        )
    if copy_failure is not None and body_status == "incomplete-copy":
        listed = copy_failure.get("listing_size")
        whole = f" of {listed} bytes" if isinstance(listed, int) else ""
        return (
            f"$I metadata confirms the file was recycled; the image extraction could not copy its $R file{whole} in full, "
            "so the copy says nothing about what the image holds."
        )
    return f"$I metadata confirms the file was recycled; {_FILE_LIMITATIONS[body_status]}"


RECYCLE_V1_PATH_BYTES = 520
RECYCLE_V2_MAX_PATH_CHARS = 32767


def parse_recycle_bin_i_file(path: Path) -> dict[str, object]:
    """Parse a ``$I`` file, validating version, minimum size and path length.

    ``metadata_status`` is ``parsed`` only when the whole declared structure
    is present; ``partial`` keeps the fixed header but withholds the path;
    ``unreadable`` keeps the size of a supported version when its 8 bytes are there. ``None`` is not known.
    """
    blob = read_prefix(path, 28 + RECYCLE_V2_MAX_PATH_CHARS * 2)
    empty: dict[str, object] = {
        "format_version": None,
        "deleted_file_size": None,
        "deleted_at": "",
        "deleted_at_100ns": "",
        "deleted_at_filetime": 0,
        "original_path": "",
        "metadata_status": "unreadable",
    }
    version = int.from_bytes(blob[0:8], "little", signed=False)
    supported = len(blob) >= 8 and version in (1, 2)
    if len(blob) < 24:
        if supported:
            size = int.from_bytes(blob[8:16], "little", signed=False) if len(blob) >= 16 else None
            empty.update(format_version=version, deleted_file_size=size)
        return {**empty, "metadata_issue": f"header-truncated-{len(blob)}-of-24-bytes"}
    if not supported:
        return {**empty, "metadata_issue": f"unsupported-version-{version}"}
    deleted_filetime = int.from_bytes(blob[16:24], "little", signed=False)
    header: dict[str, object] = {
        "format_version": version,
        "deleted_file_size": int.from_bytes(blob[8:16], "little", signed=False),
        "deleted_at": filetime_to_iso(deleted_filetime) or "",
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
    text = raw.decode("utf-16le", errors="replace")
    original_path, _, tail = text.partition("\x00")
    issue = "" if raw.startswith(original_path.encode("utf-16le")) else "invalid-path-utf16"
    if version == 2 and tail.strip("\x00"):
        issue = "embedded-path-nul"
        original_path = text.rstrip("\x00").replace("\x00", "\ufffd")
    if issue:
        # WHY: evidence: the readable part still names the deleted file; U+FFFD marks what is lost and keeps it from being another name.
        return {**header, "original_path": original_path, "metadata_issue": issue, "original_path_raw_hex": raw.hex()}
    if not original_path.strip():
        return {**header, "metadata_issue": "original-path-empty"}
    if deleted_filetime and not header["deleted_at"]:
        return {**header, "original_path": original_path, "metadata_issue": "invalid-deletion-filetime"}
    return {**header, "original_path": original_path, "metadata_status": "parsed", "metadata_issue": ""}

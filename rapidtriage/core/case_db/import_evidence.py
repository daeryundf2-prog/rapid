"""Whether the evidence that a case DB import read is the evidence a run reads now: as a whole, and file by file.

An import records the fingerprint of the run it read. The case DB also keeps, for every file record, the modification time of
the copy that was read and the SHA-256 that the fingerprint lists. A file with a verdict, a note or a bookmark gets its SHA-256
whatever its size, when the decision is made or when the next run starts, while the file is still the one that was imported.

The evidence as a whole is the same when the fingerprints are equal and no kept digest differs from the file now. Past the number
of files a fingerprint lists, every file must also have the same path, size and time. On other evidence only a digest shows that one
file is the same.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

from ..collection_index import FINGERPRINT_FILE_LIMIT
from ..filetime import unix_ns_to_iso
from ..provider_progress import StageCancelled, stage_tick
from ..run_summary_file import RUN_SUMMARY_NAME, read_run_summary_bytes
from ..stream_digest import update_digests
from ..zip_members import ARCHIVED_SOURCE_SEPARATOR
from .helpers import normalize_path_for_db
from .run_attribution import import_receipt

RUN_FINGERPRINT_NAME = "rapidtriage-run-fingerprint.json"
FILE_PROOF_TABLE = "file_record_proof"
SAME, CHANGED, UNPROVEN, RETIMED, UNREAD = "same", "changed", "unproven", "retimed", "unread"
"""``unproven``: no digest on one side, and nothing differs. ``retimed``: no digest on one side, and the time of the copy differs.
``unread``: the earlier digest is known, and a request limit or a cancel left the file unread; the next run compares it."""
UNPROVEN_TEXT = "같은 파일인지 확인하지 못함"
CARRY_UNPROVEN = False
DECISION_HASH_BYTES = 64 << 20
"""Bytes one request hashes; the next run reads the larger files of the decisions."""
UNREAD_REASON = f"아직 읽지 않음: 한 요청에서 읽는 양({DECISION_HASH_BYTES >> 20} MB)을 넘거나 취소되었습니다. 다음 전체 처리에서 비교합니다"
_ISO_TIME = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)?$")


def carries_unproven() -> bool:
    """Whether a verdict on a file that nothing tells from the earlier one, but no digest shows to be it, is carried over and marked.

    Otherwise it is not carried over. Both ways report it."""
    return CARRY_UNPROVEN


class _ListedFile(NamedTuple):
    size: int | None
    modified: int | None
    sha256: str | None


class RunEvidence(NamedTuple):
    """The evidence of one run. ``whole``: an equal ``digest`` covers every file. ``scanned``: the file list of the run holds every file."""

    digest: str
    whole: bool = True
    generated_at: str = ""
    files: Mapping[str, _ListedFile] = {}
    scanned: bool = False


class EvidenceFiles:
    """The SHA-256 of evidence files where they are now; each file is read once in a run or request.

    ``read`` hashes, so it is called before the write lock on the case is taken; ``known`` only answers with what was read.
    ``limit``: the bytes one request may read. ``unread`` names the files left out by it or by a cancel, ``paths`` those that were read."""

    def __init__(self, locate: Callable[[str], str] = str, allowed: Callable[[str], bool] | None = None, *, limit: int | None = None) -> None:
        self._locate = locate
        self._allowed = allowed
        self._limit = limit
        self._digests: dict[tuple[object, ...], str] = {}
        self._done = 0
        self.unread: dict[str, str] = {}
        self.paths: dict[str, str] = {}

    def known(self, path: str, size: int | None = None, copied: int | None = None) -> str | None:
        """The digest of a file already read that has this size and modification time, where they are given."""
        file = self._state(path, size, copied)
        return self._digests.get(file) if file is not None else None

    def read(self, path: str, size: int | None = None, copied: int | None = None) -> str | None:
        """:meth:`known`, after reading the file if that was not done yet."""
        file = self._state(path, size, copied)
        if file is None or file in self._digests:
            return self._digests.get(file) if file is not None else None
        length = int(file[3])  # type: ignore[call-overload]
        if self._limit is not None and length > self._limit:
            self.unread[normalize_path_for_db(path)] = path
            return None
        digest = hashlib.sha256()
        try:
            with open(str(file[0]), "rb") as handle:
                update_digests(handle, digest, before_update=self._tick)
        except StageCancelled:
            self.unread[normalize_path_for_db(path)] = path
            return None
        except OSError:
            return None
        self._done += length
        if self._limit is not None:
            self._limit -= length
        # WHY: evidence: a file that is written to while it is read has no digest of one state.
        if self._state(path, size, copied) != file:
            return None
        self._digests[file] = digest.hexdigest()
        self.paths[normalize_path_for_db(path)] = path
        self.unread.pop(normalize_path_for_db(path), None)
        return self._digests[file]

    def forget(self, folder: Path) -> None:
        """Drop what was read below ``folder``: the run extracts an image there again."""
        self._digests = {file: digest for file, digest in self._digests.items() if not Path(str(file[0])).is_relative_to(folder)}

    def _tick(self) -> None:
        if stage_tick("판정한 파일의 해시 계산 중 · MB", self._done >> 20):
            raise StageCancelled

    def _state(self, path: str, size: int | None, copied: int | None) -> tuple[object, ...] | None:
        try:
            if self._allowed is not None and not self._allowed(path):
                return None
            here = Path(self._locate(path))
            info = os.stat(here)
        except (OSError, ValueError):
            return None
        if (size is not None and info.st_size != size) or (copied is not None and copy_time(unix_ns_to_iso(info.st_mtime_ns)) != copied):
            return None
        return str(here), info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def run_evidence(fingerprint: object) -> RunEvidence | None:
    """The evidence a run fingerprint (``rapidtriage-run-fingerprint.json``) describes."""
    if not isinstance(fingerprint, Mapping) or not fingerprint.get("fingerprint"):
        return None
    root, listed = Path(str(fingerprint.get("root") or "")), fingerprint.get("files")
    files = {}
    for row in listed if isinstance(listed, list) else ():
        if isinstance(row, Mapping) and row.get("relative_path"):
            relative = str(row.get("relative_path_exact") or row["relative_path"])
            path = root if len(listed) == 1 and root.name == relative else root / relative  # type: ignore[arg-type]
            size, modified = row.get("size_bytes"), row.get("mtime_ns")
            files[normalize_path_for_db(str(path))] = _ListedFile(
                size if isinstance(size, int) else None, modified // 100 if isinstance(modified, int) else None, str(row.get("sha256") or "") or None
            )
    identity, summary, policy = (value if isinstance(value := fingerprint.get(name), Mapping) else {} for name in ("evidence_identity", "summary", "content_hash_policy"))
    hashed = bool(identity) and policy.get("hash_contents", True) is not False
    # WHY: evidence: the copy of an image follows from the image files its identity names, so a complete listing stands for the digests.
    whole = hashed and (not summary.get("truncated") or summary.get("image_copy_listing_complete") is True)
    scanned = hashed and normalize_path_for_db(str(identity.get("scan_root") or "")) == normalize_path_for_db(str(root))
    return RunEvidence(str(fingerprint["fingerprint"]), whole, str(fingerprint.get("generated_at") or ""), files, scanned)


def evidence_before_run(output_dir: Path) -> tuple[RunEvidence, ...]:
    """What the folder says of the last run that started in it and of the last one that finished, before a new run writes there."""
    found = []
    for name in (RUN_FINGERPRINT_NAME, RUN_SUMMARY_NAME):
        try:
            payload = json.loads(read_run_summary_bytes(output_dir / name))
        except (OSError, ValueError):
            continue
        if name == RUN_SUMMARY_NAME:
            safety = payload.get("safety") if isinstance(payload, dict) else None
            payload = safety.get("input_fingerprint") if isinstance(safety, dict) else None
        if (evidence := run_evidence(payload)) is not None:
            found.append(evidence)
    return tuple(found)


def finished_run_evidence(before: tuple[RunEvidence, ...]) -> RunEvidence | None:
    """The evidence of the outputs in the folder; ``None`` when the last run did not finish, so they can come from two states of it."""
    return before[0] if len(before) == 2 and before[0].digest == before[1].digest else None


class ImportEvidence:
    """The evidence of the imports of a case, compared with that of the present run."""

    def __init__(
        self, connection: sqlite3.Connection, case_id: str, present: RunEvidence | None, before: tuple[RunEvidence, ...] = (),
        files: EvidenceFiles | None = None,
    ) -> None:
        self.connection = connection
        self.present = present
        self.last_run = finished_run_evidence(before)
        self.files = files or EvidenceFiles()
        self._case_id = case_id
        self._before = before
        self._same_lists: dict[tuple[int, int], bool] = {}
        self._undisputed: dict[int, bool] = {}

    def read(self, source_id: int) -> tuple[str, RunEvidence | None]:
        """The digest an import recorded, or that of the run it was made by, and what is known of that run's files."""
        found = import_receipt(self.connection, self._case_id, source_id)
        params = found[0] if found is not None else {}
        if digest := str(params.get("input_fingerprint") or ""):
            return digest, next((each for each in self._before if each.digest == digest), None)
        # WHY: provenance: older versions recorded no fingerprint, and a stopped import has no record at all. The last fingerprint written
        # before the import is that of its run; an import the console made can have read what an unfinished run left, so it needs a finished one.
        known = (self.last_run,) if params.get("api_run_id") and self.last_run else () if params.get("api_run_id") else self._before
        added = _time(self.connection.execute("SELECT added_at FROM evidence_source WHERE id = ?", (source_id,)).fetchone()[0])
        earlier = [each for each in known if (moment := _time(each.generated_at)) is not None and added is not None and moment <= added]
        run = max(earlier, key=lambda each: _time(each.generated_at), default=None)  # type: ignore[arg-type, return-value]
        return (run.digest, run) if run is not None else ("", None)

    def same(self, source_id: int | None, current: int | None = None) -> bool:
        """Whether an import read the evidence of the present run, whose own import is ``current`` once its rows are written."""
        if self.present is None or source_id is None or self.read(source_id)[0] != self.present.digest:
            return False
        if not self.present.whole and not (self.present.scanned and current is not None and (source_id == current or self._same_list(source_id, current))):
            return False
        if source_id not in self._undisputed:
            self._undisputed[source_id] = self._no_digest_differs(source_id)
        return self._undisputed[source_id]

    def _no_digest_differs(self, source_id: int) -> bool:
        """Whether no file with a kept digest has another one now.

        WHY: evidence: a fingerprint has no digest of a large file, so another content of its size and time leaves it equal."""
        for key in self.files.paths:
            listed = self.present.files.get(key) if self.present is not None else None
            if listed is not None and listed.sha256:
                continue
            record = self.connection.execute(
                "SELECT id FROM file_record WHERE case_id = ? AND evidence_source_id = ? AND normalized_path = ? AND is_deleted = 0", (self._case_id, source_id, key)
            ).fetchone()
            file = _imported_file(self.connection, int(record[0])) if record is not None else None
            earlier = file_digest(self.connection, int(record[0])) if record is not None else None
            now = self.files.known(file.path, file.size, file.copied) if file is not None else None
            if None not in (earlier, now) and earlier != now:
                return False
        return True

    def same_imports(self, old: int, new: int) -> bool:
        """Whether two imports of the case read the same evidence, as far as they recorded it."""
        if old == new:
            return True
        digests = [self.read(each)[0] for each in (old, new)]
        if not digests[0] or digests[0] != digests[1]:
            return False
        files = self.connection.execute("SELECT COUNT(*) FROM file_record WHERE evidence_source_id = ?", (new,)).fetchone()[0]
        return files <= FINGERPRINT_FILE_LIMIT or self._same_list(old, new)

    def _same_list(self, old: int, new: int) -> bool:
        if (old, new) not in self._same_lists:
            self._same_lists[old, new] = _same_file_lists(self.connection, old, new)
        return self._same_lists[old, new]

    def keep_proofs(self, source_id: int) -> None:
        """Record what the folder still says of the files an import read; the run replaces it."""
        run = self.read(source_id)[1] or (self.present if self.same(source_id) else None)
        if run is not None:
            keep_file_proofs(self.connection, source_id, run)

    def compare(self, old: int, new: int) -> str:
        """:func:`compare_files`; a new file that no fingerprint lists is read when the digest of the earlier one is known."""
        state = compare_files(self.connection, old, new)
        if state in (UNPROVEN, RETIMED) and any(map(_digests(self.connection, old).get, ("sha256", "archive_sha256"))):
            if self.present_digest(new) is not None:
                return compare_files(self.connection, old, new)
            if not self._was_read(new):
                return UNREAD
        return state

    def present_digest(self, file_id: int) -> str | None:
        """The SHA-256 of the evidence file of a new record: recorded, or read before the import."""
        if (digest := file_digest(self.connection, file_id)) is not None:
            return digest
        file = _imported_file(self.connection, file_id)
        digest = self.files.known(file.path, file.size, file.copied) if file is not None else None
        if file is not None and digest is not None:
            _keep_read_digest(self.connection, file, digest)
        return digest

    def _was_read(self, file_id: int) -> bool:
        row = self.connection.execute("SELECT normalized_path FROM file_record WHERE id = ?", (file_id,)).fetchone()
        return str(row[0]).partition(ARCHIVED_SOURCE_SEPARATOR)[0] not in self.files.unread

    def bookmarked_file(self, file_id: int, recorded: object) -> str:
        """How a file compares with the digest a bookmark records; ``unproven`` without a digest of the file."""
        if (digest := self.present_digest(file_id)) is not None:
            return SAME if digest == recorded else CHANGED
        return UNPROVEN if self._was_read(file_id) else UNREAD

    def hand_on_digest(self, old: int, new: int) -> None:
        """Keep the digest of an earlier file with its record in an import of the same evidence, so that the next run compares that file with it.

        WHY: evidence: a request does not read a file over its limit, whose content the fingerprint does not show either."""
        if file_digest(self.connection, new) is None and (digest := file_digest(self.connection, old)) is not None:
            file = _imported_file(self.connection, new)
            if file is not None and file.member is None:
                _keep_read_digest(self.connection, file, digest)

    def of_last_run(self, source_id: int) -> bool:
        """Whether an import read the evidence of the last finished run; a run in between can have read other content of equal size and time."""
        return self.last_run is not None and self.read(source_id)[0] == self.last_run.digest

    def since_last_run(self, path_key: str, file_id: int) -> str:
        """:func:`compare_files` for a file as the last finished run read it."""
        if self.last_run is None:
            return UNPROVEN
        if self.present is not None and self.present.whole and self.last_run.digest == self.present.digest:
            return SAME
        listed = self.last_run.files.get(path_key)
        if listed is None:
            return UNPROVEN
        return _compare({"size": listed.size, "sha256": listed.sha256, "copied": listed.modified}, _facts(self.connection, file_id))


def _time(value: object) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)


def copy_time(value: object) -> int | None:
    """A recorded modification time in units of 100 ns since 1970."""
    found = _ISO_TIME.match(str(value or ""))
    if found is None:
        return None
    zone = (found[3] or "+00:00").replace("Z", "+00:00")
    return round(datetime.fromisoformat(found[1] + zone).timestamp()) * 10_000_000 + int((found[2] or "0").ljust(7, "0")[:7])


def row_copy_time(row: Mapping[str, object]) -> int | None:
    """The modification time of the copy that a file row of a run output was read from; a deleted file has none on the disk."""
    if row.get("is_deleted") is True or ARCHIVED_SOURCE_SEPARATOR in str(row.get("path") or ""):
        return None
    return copy_time(row.get("source_file_mtime") or row.get("modified_at"))


def keep_copy_times(connection: sqlite3.Connection, rows: Iterable[tuple[int, int]]) -> None:
    """Keep ``(file record, modification time of its copy)``."""
    _create(connection)
    connection.executemany(
        f"INSERT INTO {FILE_PROOF_TABLE} (file_record_id, copy_modified) VALUES (?, ?) ON CONFLICT (file_record_id) "
        "DO UPDATE SET copy_modified = COALESCE(copy_modified, excluded.copy_modified)", rows,
    )


def keep_file_proofs(connection: sqlite3.Connection, source_id: int, evidence: RunEvidence) -> None:
    """Keep the modification time and SHA-256 that ``evidence`` lists for the file records of an import.

    WHY: evidence: a fingerprint lists the files on the disk. A deleted file with the path of one of them is another file, and a
    member of an archive has only the digest of its archive."""
    _create(connection)
    kept = []
    for row in connection.execute("SELECT id, normalized_path FROM file_record WHERE evidence_source_id = ? AND is_deleted = 0", (source_id,)):
        container, separator, _member = str(row[1]).partition(ARCHIVED_SOURCE_SEPARATOR)
        if (listed := evidence.files.get(container)) is not None:
            kept.append((row[0], None, None, listed.sha256) if separator else (row[0], listed.modified, listed.sha256, None))
    connection.executemany(
        f"INSERT INTO {FILE_PROOF_TABLE} (file_record_id, copy_modified, sha256, archive_sha256) VALUES (?, ?, ?, ?) "
        "ON CONFLICT (file_record_id) DO UPDATE SET copy_modified = COALESCE(copy_modified, excluded.copy_modified), "
        "sha256 = COALESCE(sha256, excluded.sha256), archive_sha256 = COALESCE(archive_sha256, excluded.archive_sha256)", kept,
    )


class _ImportedFile(NamedTuple):
    """The file on the disk that a record was read from: the record of that file, and that of the archive member asked for, if it is one."""

    record: int
    member: int | None
    path: str
    size: int
    copied: int


def _imported_file(connection: sqlite3.Connection, file_id: int) -> _ImportedFile | None:
    row = connection.execute("SELECT path, normalized_path, evidence_source_id, is_deleted, case_id FROM file_record WHERE id = ?", (file_id,)).fetchone()
    if row is None or row[3]:
        return None
    container, separator, _member = str(row[0]).partition(ARCHIVED_SOURCE_SEPARATOR)
    holder = file_id
    if separator:
        found = connection.execute(
            "SELECT id FROM file_record WHERE case_id = ? AND evidence_source_id = ? AND normalized_path = ? AND is_deleted = 0",
            (row[4], row[2], str(row[1]).partition(ARCHIVED_SOURCE_SEPARATOR)[0]),
        ).fetchall()
        if len(found) != 1:
            return None
        holder = int(found[0][0])
    facts = _facts(connection, holder)
    if facts.get("copied") is None or facts.get("size") is None:
        return None
    return _ImportedFile(holder, file_id if separator else None, container, int(facts["size"]), int(facts["copied"]))  # type: ignore[call-overload]


def read_imported_files(connection: sqlite3.Connection, file_ids: Iterable[int], files: EvidenceFiles) -> None:
    """Keep the SHA-256 of the evidence files of these records that have none yet, while each is the file that was imported.

    WHY: evidence: reading a large file takes minutes; the digests are stored after the last file, so the case stays open to other writers."""
    wanted = [file for file_id in file_ids if file_digest(connection, file_id) is None and (file := _imported_file(connection, file_id)) is not None]
    connection.commit()
    read = [(file, digest) for file in wanted if (digest := files.read(file.path, file.size, file.copied)) is not None]
    if read:
        _create(connection)
        for file, digest in read:
            _keep_read_digest(connection, file, digest)


def _keep_read_digest(connection: sqlite3.Connection, file: _ImportedFile, digest: str) -> None:
    connection.executemany(
        f"INSERT INTO {FILE_PROOF_TABLE} (file_record_id, sha256, archive_sha256) VALUES (?, ?, ?) ON CONFLICT (file_record_id) "
        "DO UPDATE SET sha256 = COALESCE(sha256, excluded.sha256), archive_sha256 = COALESCE(archive_sha256, excluded.archive_sha256)",
        [(file.record, digest, None), *([(file.member, None, digest)] if file.member is not None else [])],
    )


def read_files_to_compare(
    connection: sqlite3.Connection, present: RunEvidence | None, files: EvidenceFiles, decided: Iterable[int], bookmarked: Iterable[str],
) -> None:
    """Read the files of decisions whose earlier digest is kept and that the present fingerprint has none of, before the import takes the write lock."""
    kept = [
        (file.path, file.size) for file_id in decided
        if (file := _imported_file(connection, file_id)) is not None and any(name in _digests(connection, file_id) for name in ("sha256", "archive_sha256"))
    ]
    for path, size in dict.fromkeys([*kept, *((path, None) for path in bookmarked)]):
        listed = present.files.get(normalize_path_for_db(path)) if present is not None else None
        if listed is None or not listed.sha256:
            files.read(path, size)


def _create(connection: sqlite3.Connection) -> None:
    connection.execute(
        f"CREATE TABLE IF NOT EXISTS {FILE_PROOF_TABLE} (file_record_id INTEGER PRIMARY KEY, copy_modified INTEGER, sha256 TEXT, archive_sha256 TEXT)"
    )


def keep_known_digests(connection: sqlite3.Connection, case_id: str, source_id: int, digests: Mapping[str, str]) -> None:
    """Keep ``{normalized path: SHA-256}`` for the files on the disk that an import read."""
    connection.executemany(
        f"INSERT INTO {FILE_PROOF_TABLE} (file_record_id, sha256) SELECT id, ? FROM file_record WHERE case_id = ? AND evidence_source_id = ? AND normalized_path = ? "
        "AND is_deleted = 0 ON CONFLICT (file_record_id) DO UPDATE SET sha256 = COALESCE(sha256, excluded.sha256)",
        [(digest, case_id, source_id, key) for key, digest in digests.items()],
    )


def has_file_proofs(connection: sqlite3.Connection) -> bool:
    return connection.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (FILE_PROOF_TABLE,)).fetchone() is not None


def _same_file_lists(connection: sqlite3.Connection, old: int, new: int) -> bool:
    """Whether two imports hold the same files on the disk, each with an equal path, size and time and no other digest."""
    if not has_file_proofs(connection):
        return False

    def on_disk(row: str) -> str:
        return f"{row}.is_deleted = 0 AND instr({row}.normalized_path, '{ARCHIVED_SOURCE_SEPARATOR}') = 0"

    counts = [connection.execute(f"SELECT COUNT(*) FROM file_record r WHERE evidence_source_id = ? AND {on_disk('r')}", (each,)).fetchone()[0] for each in (old, new)]
    if counts[0] != counts[1]:
        return False
    other = connection.execute(
        # WHY: evidence: both lists can hold 600,000 files; the fixed order looks each path up in the index of (case_id, normalized_path).
        f"SELECT COUNT(*) FROM file_record a CROSS JOIN file_record b LEFT JOIN {FILE_PROOF_TABLE} pa ON pa.file_record_id = a.id "
        f"LEFT JOIN {FILE_PROOF_TABLE} pb ON pb.file_record_id = b.id WHERE a.evidence_source_id = ? AND b.case_id = a.case_id "
        f"AND b.normalized_path = a.normalized_path AND b.evidence_source_id = ? AND {on_disk('a')} AND {on_disk('b')} "
        "AND a.size_bytes = b.size_bytes AND pa.copy_modified = pb.copy_modified AND lower(COALESCE(a.hash_sha256, pa.sha256, b.hash_sha256, pb.sha256, '')) "
        "= lower(COALESCE(b.hash_sha256, pb.sha256, a.hash_sha256, pa.sha256, ''))", (old, new),
    ).fetchone()[0]
    return bool(other == counts[0])


def compare_files(connection: sqlite3.Connection, old: int, new: int) -> str:
    """How the content of two file records with one path compares: one of :data:`SAME`, :data:`CHANGED`, :data:`UNPROVEN`, :data:`RETIMED`."""
    return _compare(_facts(connection, old), _facts(connection, new))


def file_digest(connection: sqlite3.Connection, file_id: int) -> str | None:
    """The SHA-256 of an evidence file, where the import or its run recorded one."""
    digest = _facts(connection, file_id)["sha256"]
    return str(digest).lower() if digest else None


def _digests(connection: sqlite3.Connection, file_id: int) -> dict[str, object]:
    return {name: value for name, value in _facts(connection, file_id).items() if value and name in ("sha256", "sha1", "md5", "archive_sha256")}


def _facts(connection: sqlite3.Connection, file_id: int) -> dict[str, object]:
    row = connection.execute("SELECT size_bytes, hash_sha256, hash_sha1, hash_md5, modified_at FROM file_record WHERE id = ?", (file_id,)).fetchone()
    facts = dict(zip(("size", "sha256", "sha1", "md5", "modified"), row))
    if has_file_proofs(connection):
        kept = connection.execute(f"SELECT copy_modified, sha256, archive_sha256 FROM {FILE_PROOF_TABLE} WHERE file_record_id = ?", (file_id,)).fetchone()
        if kept is not None:
            facts.update(copied=kept[0], sha256=facts["sha256"] or kept[1], archive_sha256=kept[2])
    return facts


def _compare(old: Mapping[str, object], new: Mapping[str, object]) -> str:
    for name in ("sha256", "sha1", "md5"):
        if old.get(name) and new.get(name):
            return SAME if str(old[name]).lower() == str(new[name]).lower() else CHANGED
    # WHY: evidence: every member of an unchanged archive is unchanged; another archive says nothing about one member.
    if old.get("archive_sha256") and old["archive_sha256"] == new.get("archive_sha256"):
        return SAME
    sizes = old.get("size"), new.get("size")
    if None not in sizes and sizes[0] != sizes[1]:
        return CHANGED
    if old.get("modified") and new.get("modified") and old["modified"] != new["modified"]:
        return CHANGED
    if None not in (old.get("copied"), new.get("copied")) and old["copied"] != new["copied"]:
        return RETIMED
    return UNPROVEN

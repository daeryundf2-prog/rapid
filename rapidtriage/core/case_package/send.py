"""Write a case with its runs into one file."""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import sqlite3
import threading
import uuid
import zipfile
import zlib
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import closing, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, NamedTuple

from ... import __version__
from ..e01_extract_engine import E01_CATALOG_FILE_NAME
from ..e01_lazy import PLAN_FILE_NAME, trees_unreadable
from ..evidence_text import json_text
from ..files import MOBILE_INNER_DIR_NAME
from ..link_safe_walk import info_is_link
from ..run.output_claim import RUN_LOCK_NAME
from ..run_summary_file import (
    RECEIVED_FILES_NAME,
    RECEIVED_NAME,
    RUN_SUMMARY_NAME,
    read_run_summary_bytes,
    recorded_path_here,
)
from ..sqlite_files import copy_database
from .contents import (
    CASE_NAME,
    CHUNK,
    FORMAT,
    KIND,
    MANIFEST_NAME,
    MAX_CASE_BYTES,
    MAX_LEFT_OUT,
    SUFFIX,
    NamesInUse,
    PackageError,
    Progress,
    beside_database,
    left_out,
    long_path,
    most_manifest_bytes,
    name_problem,
    named_as_database,
    only_for_one_pc,
    os_problem,
    program_database,
    remove_folder,
    stop_if,
)
from .copies import is_evidence_copy, is_export_of_rows, unknown_place
from .databases import database_problem, is_database
from .emptied import empty_database, empty_results
from .images import image_notes, stale_hash

_PACKED_ALREADY = frozenset(
    [".7z", ".aac", ".avi", ".cab", ".docx", ".e01", ".ex01", ".gif", ".gz", ".heic", ".hwpx", ".jar", ".jpeg", ".jpg", ".m4a", ".mkv", ".mov", ".mp3", ".mp4", ".odp", ".ods", ".odt", ".ogg", ".png", ".pptx", ".rar", ".webm", ".webp", ".xlsx", ".xz", ".zip"]
)
# WHY: evidence: only names that the program gives its own unfinished files; the evidence may hold others that end like them.
_TEMPORARY = re.compile(
    r"\.?rapidtriage[-.].*\.(?:tmp|part|lock)|\..+\.[0-9a-f]{32}\.(?:tmp|part)|\.[0-9a-f]{12}\.part"
    r"|rapidtriage-(?:.+\.tmp\.sqlite3|search\.db\.building)(?:-wal|-shm|-journal)?", re.DOTALL
)
_EMPTYING = "결과에서 작은 그림 빼기"
FAT32_LIMIT = 4 * 1024**3 - 1
_ZERO = "0" * 64
_OPENED_AHEAD, _OPENERS = 64, 8
# WHY: evidence: a file that is read from an image on demand takes its size on the drive of the results while it is open.
_BYTES_AHEAD = 512 * 1024**2


class Member(NamedTuple):
    name: str
    source: Path
    size: int
    mtime_ns: int


class RunToSend(NamedTuple):
    run_id: str
    folder: Path
    evidence: str
    earlier: tuple[Mapping[str, object], ...] = ()
    """The runs that this one went on from in the same folder: ``run_id``, ``status``, ``started_at`` and ``completed_at``."""


class ImageToSend(NamedTuple):
    evidence: str
    parts: tuple[Path, ...]
    recorded: Mapping[str, Mapping[str, object]]
    """``recorded_parts`` of the run that processed it."""


@dataclass
class ExportPlan:
    case: Mapping[str, object]
    runs: Sequence[RunToSend]
    images: Sequence[ImageToSend]
    extracted: bool
    members: list[Member] = field(default_factory=list)
    databases: list[Member] = field(default_factory=list)
    left_out: list[dict[str, str]] = field(default_factory=list)
    extracted_bytes: int = 0
    extracted_count: int = 0

    @property
    def size(self) -> int:
        return sum(member.size for member in (*self.members, *self.databases))


def _files(folder: Path, below: str, stayed: list[dict[str, str]]) -> Iterator[tuple[str, os.DirEntry[str]]]:
    waiting = [(long_path(folder), below)]
    while waiting:
        path, name = waiting.pop()
        try:
            with os.scandir(path) as found:
                entries = sorted(found, key=lambda item: item.name)
        except OSError as exc:
            raise _unreadable(name, exc) from exc
        for entry in entries:
            inside = f"{name}/{entry.name}"
            if info_is_link(entry.stat(follow_symlinks=False)):
                stayed.append(left_out(inside, "링크는 담지 않음"))
            elif entry.is_dir(follow_symlinks=False):
                waiting.append((entry.path, inside))
            elif entry.is_file(follow_symlinks=False):
                yield inside, entry
            else:
                stayed.append(left_out(inside, "파일이 아님"))


def _unreadable(name: str, exc: OSError) -> PackageError:
    return PackageError(
        f"읽을 수 없는 파일이 있습니다({os_problem(exc)}): {left_out(name, '')['name']}. 다른 프로그램이나 백신이 막고 있는지 확인하세요. "
        "증거에서 꺼낸 파일이면 그 항목을 빼고 내보낼 수 있습니다"
    )


def extracted_folder(run: Path) -> str:
    """The folder of the files that the run took out of the image, relative to the run; empty when it took out none."""
    summary = json.loads(read_run_summary_bytes(run / RUN_SUMMARY_NAME))
    source = summary.get("source") if isinstance(summary, dict) else None
    recorded = str(source.get("analysis_root") or "") if isinstance(source, Mapping) else ""
    summary = {**summary, "recorded_output_dir": summary.get("recorded_output_dir") or summary.get("output_dir"), "output_dir": str(run)}
    here = recorded_path_here(summary, recorded)
    try:
        inside = Path(here).relative_to(run).as_posix()
    except ValueError:
        return ""
    return "" if inside == "." else inside


def plan_export(case: Mapping[str, object], runs: Sequence[RunToSend], images: Sequence[ImageToSend], *, extracted: bool) -> ExportPlan:
    """The files that go into the package, found without reading them."""
    plan = ExportPlan(case, runs, images, extracted)
    names = NamesInUse()

    def add(into: list[Member], name: str, source: str | Path, found: os.stat_result) -> None:
        problem = name_problem(name) or names.take(name)
        if problem:
            # WHY: evidence: the receiving PC could not write such a file, so it is told here and not lost there without a word.
            plan.left_out.append(left_out(name, problem))
            return
        into.append(Member(name, Path(source), found.st_size, found.st_mtime_ns))

    for number, run in enumerate(runs, start=1):
        try:
            taken_out = extracted_folder(run.folder)
        except OSError as exc:
            raise _unreadable(f"runs/{number}/{RUN_SUMMARY_NAME}", exc) from exc
        except ValueError as exc:
            raise PackageError(f"처리 작업 {run.run_id}의 요약 파일이 손상되어 담을 수 없습니다") from exc
        if extracted and taken_out and (problem := trees_unreadable(run.folder)):
            # WHY: evidence: the files of such a run are in its image alone; without it the other PC would get a case whose files are missing.
            raise PackageError(f"증거에서 꺼낸 파일을 담을 수 없습니다. {problem} 그 항목을 빼고 내보낼 수도 있습니다")
        unknown: set[str] = set()
        for name, entry in _files(run.folder, f"runs/{number}", plan.left_out):
            inside = name.split("/", 2)[2]
            found = entry.stat(follow_symlinks=False)
            size = found.st_size
            in_image = bool(taken_out) and (inside + "/").startswith(taken_out + "/")
            if in_image or is_evidence_copy(inside):
                plan.extracted_bytes += size
                plan.extracted_count += 1
                if not extracted:
                    if not in_image and (place := unknown_place(inside)):
                        unknown.add(f"runs/{number}/{place}")
                    continue
            if in_image:
                add(plan.members, name, entry.path, found)
                continue
            if not extracted and is_export_of_rows(inside):
                plan.left_out.append(left_out(name, "내보낸 목록에 작은 그림이나 첨부의 내용이 있을 수 있어 담지 않음. 받는 PC에서 다시 내보낼 수 있음"))
                continue
            # WHY: evidence: the list that the plan was made from holds the first 4 KB of every file, also when the files are to stay here.
            if only_for_one_pc(inside) or entry.name == E01_CATALOG_FILE_NAME and os.path.exists(os.path.join(os.path.dirname(entry.path), PLAN_FILE_NAME)):
                if "/" in inside or not inside.startswith((RUN_LOCK_NAME, RECEIVED_NAME, RECEIVED_FILES_NAME)):
                    plan.left_out.append(left_out(name, "원본 이미지를 바로 읽는 기록이라 이 PC에서만 씀"))
                continue
            if _TEMPORARY.fullmatch(entry.name):
                if size:
                    plan.left_out.append(left_out(name, "쓰다 만 임시 파일"))
                continue
            if inside.startswith(MOBILE_INNER_DIR_NAME + "/"):
                add(plan.members, name, entry.path, found)
                continue
            if own := beside_database(inside):
                # WHY: evidence: what it holds is in the copy of its database; without the database no one can read it.
                if size and not os.path.exists(entry.path[: len(entry.path) - len(inside) + len(own)]):
                    plan.left_out.append(left_out(name, "데이터베이스 없이 남은 변경 기록"))
                continue
            # WHY: evidence: the backup of a database has other bytes than the file, so a copy of evidence goes along as it is.
            try:
                own_database = program_database(inside) and (named_as_database(inside) or is_database(Path(entry.path)))
            except OSError as exc:
                raise _unreadable(name, exc) from exc
            add(plan.databases if size and own_database else plan.members, name, entry.path, found)
        plan.left_out += [left_out(name, "증거의 사본일 수 있어 담지 않음") for name in sorted(unknown)]
    for number, image in enumerate(images, start=1):
        for part in image.parts:
            add(plan.members, f"images/{number}/{part.name}", part, part.stat())
    return plan


class _Package:
    """A ZIP whose first entry is written last, in the space kept for it.

    WHY: evidence: the manifest stands first, so that a receiver knows the hashes before any other byte is unpacked, and the files are
    still read only once: its length does not depend on the hashes."""

    def __init__(self, path: Path, manifest: bytes) -> None:
        self._stream = path.open("w+b")
        self._zip = zipfile.ZipFile(self._stream, "w", allowZip64=True)
        self._first = zipfile.ZipInfo(MANIFEST_NAME)
        self._size = len(manifest)
        self._zip.writestr(self._first, manifest)

    def add(self, name: str, pieces: Iterable[bytes], *, packed: bool) -> Iterator[bytes]:
        """Write one entry; each piece of it is given to the caller."""
        info = zipfile.ZipInfo(name)
        info.compress_type = zipfile.ZIP_STORED if packed else zipfile.ZIP_DEFLATED
        info._compresslevel = 1  # type: ignore[attr-defined]
        with self._zip.open(info, "w", force_zip64=True) as target:
            for piece in pieces:
                target.write(piece)
                yield piece

    def finish(self, manifest: bytes) -> None:
        assert len(manifest) == self._size
        self._first.CRC = zlib.crc32(manifest)
        self._stream.seek(self._first.header_offset + 14)
        self._stream.write(self._first.CRC.to_bytes(4, "little"))
        self._stream.seek(self._first.header_offset + 30 + len(MANIFEST_NAME))
        self._stream.write(manifest)
        self._stream.seek(self._zip.start_dir)
        self._zip.close()
        self._stream.flush()
        os.fsync(self._stream.fileno())
        self._stream.close()

    def abandon(self) -> None:
        self._zip.fp = None
        with suppress(OSError, ValueError):
            self._stream.close()


def _open(source: Path) -> tuple[BinaryIO, os.stat_result, bytes]:
    stream = source.open("rb")
    try:
        initial = os.fstat(stream.fileno())
        # Ask for one byte past a small file's end so its first read also checks EOF.
        return stream, initial, stream.read(min(CHUNK, initial.st_size + 1))
    except BaseException:
        stream.close()
        raise


def _read_ahead(members: Sequence[Member]) -> Iterator[tuple[Member, Iterator[bytes]]]:
    """The members in their order, each with its pieces.

    WHY: evidence: an image with 80,000 small files took 26 minutes to pack, and two thirds of it went into opening files for the first
    time, 13 ms each while a virus scanner looks at them. Eight at a time take 2 ms each."""

    def pieces(member: Member, stream: BinaryIO, initial: os.stat_result, first: bytes) -> Iterator[bytes]:
        piece, size = first, 0
        try:
            while piece:
                size += len(piece)
                yield piece
                if size >= initial.st_size:
                    break
                piece = stream.read(CHUNK)
            final = os.fstat(stream.fileno())
        except OSError as exc:
            raise _unreadable(member.name, exc) from exc
        if not (
            initial.st_size == size == final.st_size == member.size
            and member.mtime_ns == initial.st_mtime_ns == final.st_mtime_ns
            and initial.st_ctime_ns == final.st_ctime_ns
        ):
            raise PackageError(f"담는 동안 파일이 바뀌었습니다: {member.name}. 처리나 분석이 끝난 뒤 다시 하세요")

    waiting: deque[tuple[Member, Future[tuple[BinaryIO, os.stat_result, bytes]]]] = deque()
    left = deque(members)
    with ThreadPoolExecutor(_OPENERS, thread_name_prefix="rapidtriage-case-file-read") as openers:
        try:
            while True:
                ahead = sum(member.size for member, _opened in waiting)
                while left and len(waiting) < _OPENED_AHEAD and (not waiting or ahead + left[0].size <= _BYTES_AHEAD):
                    member = left.popleft()
                    ahead += member.size
                    waiting.append((member, openers.submit(_open, member.source)))
                if not waiting:
                    return
                member, opened = waiting.popleft()
                try:
                    stream, initial, first = opened.result()
                except OSError as exc:
                    raise _unreadable(member.name, exc) from exc
                with stream:
                    yield member, pieces(member, stream, initial, first)
        finally:
            for _member, opened in waiting:
                if not opened.cancel() and opened.exception() is None:
                    opened.result()[0].close()


def write_package(
    plan: ExportPlan, destination: Path, *, actor: str, created_at: str, progress: Progress, cancelled: threading.Event, work: Path | None = None,
    complete: Callable[[str, int], None] = lambda _sha256, _size: None,
) -> dict[str, object]:
    """Write ``destination``; until it is complete it is in the new folder ``work`` beside it, and nothing of it stays after a failure.

    ``complete`` hears the SHA-256 and the size before the file gets its name."""
    if destination.suffix != SUFFIX or destination.exists():
        raise PackageError(f"이미 있는 파일이거나 이름이 {SUFFIX}로 끝나지 않습니다: {destination.name}")
    work = work or destination.with_name(f".rapidcase-{uuid.uuid4().hex[:12]}")
    work.mkdir()
    package: _Package | None = None
    try:
        members = list(plan.members)
        # Private copies have their own write times. Only the manifest uses the original times.
        original_times: dict[str, int] = {}
        pictures = attachments = 0
        # WHY: each byte is counted once for every time that it is read: to take the pictures out, to copy, to pack and to hash.
        copied, again = sum(member.size for member in plan.databases), 0 if plan.extracted else 1
        texts = again * sum(member.size for member in members if member.name.endswith((".json", ".jsonl")) and member.name.startswith("runs/"))
        total, done = texts + (1 + again) * copied + plan.size + plan.size // 3, 0

        def advance(size: int) -> None:
            nonlocal done
            stop_if(cancelled)
            done += size
            progress(_EMPTYING, done, total)

        for number, run in enumerate(plan.runs, start=1) if not plan.extracted else ():
            advance(0)
            place, folder = f"runs/{number}/", work / f"emptied-{number}"
            folder.mkdir()
            results = {member.name.removeprefix(place): member for member in members if member.name.startswith(place)}
            try:
                made = empty_results(run.folder, results, folder, advance)
            except (OSError, ValueError) as exc:
                raise PackageError(f"결과에서 작은 그림을 뺄 수 없습니다({os_problem(exc)}): 처리 작업 {run.run_id}") from exc
            pictures, attachments = pictures + made.pictures, attachments + made.attachments
            members = [member for member in members if member.name.removeprefix(place) not in made.files or not member.name.startswith(place)]
            for name, copy in made.files.items():
                if original := results.get(name):
                    current = original.source.stat()
                    if (current.st_size, current.st_mtime_ns) != (original.size, original.mtime_ns):
                        raise PackageError(f"작은 그림을 빼는 동안 파일이 바뀌었습니다: {original.name}. 처리가 끝난 뒤 다시 하세요")
                    original_times[original.name] = original.mtime_ns
                found = copy.stat()
                members.append(Member(place + name, copy, found.st_size, found.st_mtime_ns))
        done = texts
        for number, (name, source, size, mtime_ns) in enumerate(plan.databases):
            stop_if(cancelled)
            progress("데이터베이스 복사", done, total)
            copy = work / f"{number}.db"
            try:
                copy_database(source, copy)
                if not plan.extracted:
                    done += size
                    empty_database(copy, functools.partial(_part_done, progress, done, size, total), cancelled)
                problem = database_problem(copy, cancelled)
            except OSError as exc:
                raise _unreadable(name, exc) from exc
            except (sqlite3.Error, zlib.error, ValueError):
                stop_if(cancelled)
                problem = "데이터베이스를 읽을 수 없음"
            if problem:
                # WHY: evidence: the other PC refuses such a database, and there the examiner can do nothing about it.
                raise PackageError(f"다른 PC에서 받을 수 없는 데이터베이스가 있습니다({problem}): {name.split('/', 2)[2]}")
            original_times[name] = mtime_ns
            found = copy.stat()
            members.append(Member(name, copy, found.st_size, found.st_mtime_ns))
            done += size
        # WHY: EWF: the files of an image keep their order, in which they are one stream of bytes with one digest.
        images = [member for member in members if member.name.startswith("images/")]
        members = sorted(member for member in members if not member.name.startswith("images/")) + images
        case = json_text(plan.case, sort_keys=True).encode("utf-8")
        if len(case) > MAX_CASE_BYTES:
            raise PackageError(f"메모와 감사 기록이 {MAX_CASE_BYTES // 1024**2} MB를 넘어 사건 파일에 담을 수 없습니다")
        entries: list[dict[str, object]] = [{"path": CASE_NAME, "size": len(case), "sha256": hashlib.sha256(case).hexdigest()}]
        entries += [
            {"path": member.name, "size": member.size, "sha256": _ZERO, "mtime_ns": original_times.get(member.name, member.mtime_ns)}
            for member in members
        ]
        packed = {member.name for member in members}
        head = {
            "kind": KIND, "format": FORMAT, "version": __version__, "created_at": created_at, "actor": actor, "extracted_files": plan.extracted,
            "copies_left_out": {"files": 0 if plan.extracted else plan.extracted_count, "size": 0 if plan.extracted else plan.extracted_bytes, "pictures": pictures, "attachments": attachments},
            "case_number": str(plan.case["case"]["case_number"]),  # type: ignore[index]
            "evidence": len(plan.case["evidence"]),  # type: ignore[arg-type]
            "runs": [{"folder": f"runs/{number}", "run_id": run.run_id, "evidence": run.evidence, "earlier": list(run.earlier)} for number, run in enumerate(plan.runs, start=1)],
            "images": [
                {"evidence": image.evidence, "path": place, "parts": [part.name for part in image.parts if f"images/{number}/{part.name}" in packed]}
                for number, image in enumerate(plan.images, start=1)
                if (place := f"images/{number}/{image.parts[0].name}") in packed
            ],
            "left_out": plan.left_out[:MAX_LEFT_OUT], "left_out_count": len(plan.left_out),
        }  # fmt: skip

        def manifest() -> bytes:
            return json_text({**head, "files": entries}).encode("utf-8")

        if len(manifest()) > most_manifest_bytes([MANIFEST_NAME, *(str(entry["path"]) for entry in entries)]):
            raise PackageError("사건 파일의 목록이 너무 커서 만들 수 없습니다")
        temporary = work / "case.part"
        package = _Package(temporary, manifest())
        for _piece in package.add(CASE_NAME, [case], packed=False):
            pass
        # Count the work already done, then use actual sizes after removing pictures and copying WAL pages.
        packed_bytes = sum(member.size for member in members)
        hash_work = packed_bytes // 3
        total = done + packed_bytes + hash_work
        digests: dict[str, tuple[int, str]] = {}
        streams = {f"images/{number}": hashlib.sha256() for number in range(1, len(plan.images) + 1)}
        with closing(_read_ahead(members)) as ahead:
            for entry, (member, pieces) in zip(entries[1:], ahead, strict=True):
                digest = hashlib.sha256()
                stream_of_image = streams.get(member.name.rpartition("/")[0])
                stop_if(cancelled)
                for piece in package.add(member.name, pieces, packed=member.source.suffix.lower() in _PACKED_ALREADY):
                    stop_if(cancelled)
                    digest.update(piece)
                    if stream_of_image is not None:
                        stream_of_image.update(piece)
                    done += len(piece)
                    progress("파일 담기", done, total)
                entry["sha256"] = digest.hexdigest()
                digests[member.name] = member.size, digest.hexdigest()
        package.finish(manifest())
        whole, size = hashlib.sha256(), 0
        with temporary.open("rb") as stream:
            length = temporary.stat().st_size
            while piece := stream.read(CHUNK):
                stop_if(cancelled)
                whole.update(piece)
                size += len(piece)
                progress("파일 전체의 SHA-256 계산", done + hash_work * size // length, total)
        evidence = {item["citation_id"]: item for item in plan.case["evidence"]}  # type: ignore[attr-defined]
        notes: list[str] = []
        for number, image in enumerate(plan.images, start=1):
            parts = {part.name: digests[f"images/{number}/{part.name}"] for part in image.parts if f"images/{number}/{part.name}" in digests}
            item = evidence[image.evidence]
            notes += image_notes(parts, image.recorded)
            if stale := stale_hash(item, plan.case["audit"], parts, streams[f"images/{number}"].hexdigest(), image.recorded):
                notes.append(f"증거 {item['evidence_number']}: {stale}")
        complete(whole.hexdigest(), size)
        _put_in_place(temporary, destination)
    except BaseException:
        if package is not None:
            package.abandon()
        remove_folder(work)
        raise
    try:
        remove_folder(work)
    except PackageError as exc:
        # WHY: evidence: the case file is complete here; the copies of its databases that stayed are named, not taken for a failure.
        notes.append(str(exc))
    return {"path": str(destination), "size": size, "sha256": whole.hexdigest(), "files": len(entries), "left_out": plan.left_out, "notes": notes,
            "pictures_left_out": pictures, "attachments_left_out": attachments}


def _part_done(progress: Progress, start: int, size: int, total: int, part: float) -> None:
    progress(_EMPTYING, start + int(size * part), total)


def _put_in_place(made: Path, destination: Path) -> None:
    """Give the complete file its name.

    WHY: evidence: a file that appeared under the name meanwhile is never replaced. A rename does that outside Windows and a hard link
    does not, but exFAT, which most USB sticks have, knows no links; there the name is looked at once more."""
    try:
        if os.name != "nt":
            try:
                os.link(made, destination)
                return
            except FileExistsError:
                raise
            except OSError:
                if os.path.lexists(destination):
                    raise FileExistsError from None
        os.rename(made, destination)
    except FileExistsError as exc:
        raise PackageError(f"그사이 같은 이름의 파일이 생겼습니다: {destination.name}. 다른 이름으로 다시 하세요") from exc

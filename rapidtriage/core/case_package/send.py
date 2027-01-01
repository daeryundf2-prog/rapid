"""Write a case with its runs into one file."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import threading
import uuid
import zipfile
import zlib
from collections import deque
from collections.abc import Iterable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import closing, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, NamedTuple

from ... import __version__
from ..e01_lazy import PLAN_FILE_NAME, STATS_FILE_NAME
from ..files import MOBILE_INNER_DIR_NAME
from ..run.output_claim import RUN_LOCK_NAME
from ..run_summary_file import (
    RECEIVED_NAME,
    RUN_SUMMARY_NAME,
    read_run_summary_bytes,
    recorded_path_here,
)
from ..sqlite_files import SIDECAR_SUFFIXES, copy_database
from .contents import (
    CASE_NAME,
    CHUNK,
    FORMAT,
    KIND,
    MANIFEST_NAME,
    SUFFIX,
    PackageError,
    Progress,
    name_problem,
    program_database,
    remove_folder,
    stop_if,
)
from .databases import is_database

_PACKED_ALREADY = frozenset(
    [".7z", ".aac", ".avi", ".cab", ".docx", ".e01", ".ex01", ".gif", ".gz", ".heic", ".hwpx", ".jar", ".jpeg", ".jpg", ".m4a", ".mkv", ".mov", ".mp3", ".mp4", ".odp", ".ods", ".odt", ".ogg", ".png", ".pptx", ".rar", ".webm", ".webp", ".xlsx", ".xz", ".zip"]
)
_NOT_SENT = frozenset({RUN_LOCK_NAME, PLAN_FILE_NAME, STATS_FILE_NAME, RECEIVED_NAME})
# WHY: evidence: only names that the program gives its own unfinished files; the evidence may hold others that end like them.
_TEMPORARY = re.compile(r"\.?rapidtriage[-.].*\.(?:tmp|part|lock)|\..+\.[0-9a-f]{32}\.(?:tmp|part)|\.[0-9a-f]{12}\.part", re.DOTALL)
FAT32_LIMIT = 4 * 1024**3 - 1
_ZERO = "0" * 64
_OPENED_AHEAD, _OPENERS = 64, 8


class Member(NamedTuple):
    name: str
    source: Path
    size: int


class RunToSend(NamedTuple):
    run_id: str
    folder: Path
    evidence: str


class ImageToSend(NamedTuple):
    evidence: str
    parts: tuple[Path, ...]
    recorded: Mapping[str, object]
    """What the run recorded of the first part: ``size``, ``sha256``, ``modified_at``."""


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

    @property
    def size(self) -> int:
        return sum(member.size for member in (*self.members, *self.databases))


def _is_link(entry: os.DirEntry[str]) -> bool:
    status = entry.stat(follow_symlinks=False)
    return entry.is_symlink() or bool(getattr(status, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _files(folder: Path, below: str, left_out: list[dict[str, str]]) -> Iterator[tuple[str, os.DirEntry[str]]]:
    waiting = [(str(folder), below)]
    while waiting:
        path, name = waiting.pop()
        with os.scandir(path) as entries:
            for entry in sorted(entries, key=lambda item: item.name):
                inside = f"{name}/{entry.name}"
                if _is_link(entry):
                    left_out.append({"name": inside, "reason": "링크는 담지 않음"})
                elif entry.is_dir(follow_symlinks=False):
                    waiting.append((entry.path, inside))
                elif entry.is_file(follow_symlinks=False):
                    yield inside, entry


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
    seen: set[str] = set()

    def add(into: list[Member], name: str, source: str | Path, size: int) -> None:
        problem = name_problem(name) or ("대소문자만 다른 같은 이름" if name.lower() in seen else "")
        if problem:
            # WHY: evidence: the receiving PC could not write such a file, so it is told here and not lost there without a word.
            plan.left_out.append({"name": name, "reason": problem})
            return
        seen.add(name.lower())
        into.append(Member(name, Path(source), size))

    for number, run in enumerate(runs, start=1):
        taken_out = extracted_folder(run.folder)
        for name, entry in _files(run.folder, f"runs/{number}", plan.left_out):
            inside = name.split("/", 2)[2]
            size = entry.stat(follow_symlinks=False).st_size
            if taken_out and (inside + "/").startswith(taken_out + "/"):
                plan.extracted_bytes += size
                if extracted:
                    add(plan.members, name, entry.path, size)
                continue
            if entry.name in _NOT_SENT or _TEMPORARY.fullmatch(entry.name):
                continue
            if inside.startswith(MOBILE_INNER_DIR_NAME + "/"):
                add(plan.members, name, entry.path, size)
                continue
            own = next((inside.removesuffix(suffix) for suffix in SIDECAR_SUFFIXES if inside.endswith(suffix)), inside)
            if own != inside and program_database(own) and os.path.exists(entry.path[: len(entry.path) - len(inside) + len(own)]):
                continue
            # WHY: evidence: the backup of a database has other bytes than the file, so a copy of evidence goes along as it is.
            add(plan.databases if size and program_database(inside) and is_database(Path(entry.path)) else plan.members, name, entry.path, size)
    for number, image in enumerate(images, start=1):
        for part in image.parts:
            add(plan.members, f"images/{number}/{part.name}", part, part.stat().st_size)
    return plan


def image_note(image: ImageToSend, digest: str) -> str:
    """Whether the image is the one that was processed, as far as the run recorded it."""
    first, recorded = image.parts[0], image.recorded
    if recorded.get("sha256"):
        return "" if str(recorded["sha256"]).lower() == digest else f"{first.name}: 처리할 때와 SHA-256이 다름"
    if recorded.get("size") is not None and int(str(recorded["size"])) != first.stat().st_size:
        return f"{first.name}: 처리할 때와 크기가 다름"
    return f"{first.name}: 처리할 때 파일의 SHA-256을 적지 않아 크기만 견줌"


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
        with suppress(OSError, ValueError):
            self._stream.close()


def _open(source: Path) -> tuple[BinaryIO, bytes]:
    stream = source.open("rb")
    try:
        return stream, stream.read(CHUNK)
    except BaseException:
        stream.close()
        raise


def _read_ahead(members: Sequence[Member]) -> Iterator[tuple[Member, Iterator[bytes]]]:
    """The members in their order, each with its pieces.

    WHY: evidence: an image with 80,000 small files took 26 minutes to pack, and two thirds of it went into opening files for the first
    time, 13 ms each while a virus scanner looks at them. Eight at a time take 2 ms each."""

    def pieces(stream: BinaryIO, first: bytes) -> Iterator[bytes]:
        piece = first
        while piece:
            yield piece
            piece = stream.read(CHUNK)

    waiting: deque[tuple[Member, Future[tuple[BinaryIO, bytes]]]] = deque()
    left = iter(members)
    with ThreadPoolExecutor(_OPENERS, thread_name_prefix="rapidtriage-case-file-read") as openers:
        try:
            while True:
                while len(waiting) < _OPENED_AHEAD and (member := next(left, None)) is not None:
                    waiting.append((member, openers.submit(_open, member.source)))
                if not waiting:
                    return
                member, opened = waiting.popleft()
                stream, first = opened.result()
                with stream:
                    yield member, pieces(stream, first)
        finally:
            for _member, opened in waiting:
                if not opened.cancel() and opened.exception() is None:
                    opened.result()[0].close()


def write_package(plan: ExportPlan, destination: Path, *, actor: str, created_at: str, progress: Progress, cancelled: threading.Event) -> dict[str, object]:
    """Write ``destination``; until it is complete it has another name, and nothing of it stays after a failure."""
    if destination.suffix != SUFFIX or destination.exists():
        raise PackageError(f"이미 있는 파일이거나 이름이 {SUFFIX}로 끝나지 않습니다: {destination.name}")
    work = destination.with_name(f".rapidcase-{uuid.uuid4().hex[:12]}")
    work.mkdir()
    package: _Package | None = None
    try:
        members = list(plan.members)
        copied = sum(member.size for member in plan.databases)
        total, done = copied + plan.size + plan.size // 3, 0
        for number, (name, source, size) in enumerate(plan.databases):
            stop_if(cancelled)
            progress("데이터베이스 복사", done, total)
            copy = work / f"{number}.db"
            copy_database(source, copy)
            members.append(Member(name, copy, copy.stat().st_size))
            done += size
        members.sort(key=lambda member: member.name)
        case = json.dumps(plan.case, ensure_ascii=False, sort_keys=True).encode("utf-8")
        entries = [{"path": CASE_NAME, "size": len(case), "sha256": hashlib.sha256(case).hexdigest()}]
        entries += [{"path": member.name, "size": member.size, "sha256": _ZERO} for member in members]
        head = {
            "kind": KIND, "format": FORMAT, "version": __version__, "created_at": created_at, "actor": actor, "extracted_files": plan.extracted,
            "case_number": str(plan.case["case"]["case_number"]),  # type: ignore[index]
            "evidence": len(plan.case["evidence"]),  # type: ignore[arg-type]
            "runs": [{"folder": f"runs/{number}", "run_id": run.run_id, "evidence": run.evidence} for number, run in enumerate(plan.runs, start=1)],
            "images": [{"evidence": image.evidence, "path": f"images/{number}/{image.parts[0].name}"} for number, image in enumerate(plan.images, start=1)],
            "left_out": plan.left_out,
        }  # fmt: skip

        def manifest() -> bytes:
            return json.dumps({**head, "files": entries}, ensure_ascii=False).encode("utf-8")

        temporary = work / "case.part"
        package = _Package(temporary, manifest())
        for _piece in package.add(CASE_NAME, [case], packed=False):
            pass
        done = copied
        digests: dict[str, str] = {}
        with closing(_read_ahead(members)) as ahead:
            for entry, (member, pieces) in zip(entries[1:], ahead, strict=True):
                digest, size = hashlib.sha256(), 0
                stop_if(cancelled)
                for piece in package.add(member.name, pieces, packed=member.source.suffix.lower() in _PACKED_ALREADY):
                    stop_if(cancelled)
                    digest.update(piece)
                    size += len(piece)
                    done += len(piece)
                    progress("파일 담기", done, total)
                if size != member.size:
                    raise PackageError(f"담는 동안 파일이 바뀌었습니다: {member.name}. 처리나 분석이 끝난 뒤 다시 하세요")
                entry["sha256"] = digests[member.name] = digest.hexdigest()
        package.finish(manifest())
        whole, size = hashlib.sha256(), 0
        with temporary.open("rb") as stream:
            length = temporary.stat().st_size
            while piece := stream.read(CHUNK):
                stop_if(cancelled)
                whole.update(piece)
                size += len(piece)
                progress("파일 전체의 SHA-256 계산", done + plan.size // 3 * size // length, total)
        os.link(temporary, destination) if _links(work) else os.rename(temporary, destination)
        notes = [note for number, image in enumerate(plan.images, start=1) if (note := image_note(image, digests[f"images/{number}/{image.parts[0].name}"]))]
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
    return {"path": str(destination), "size": size, "sha256": whole.hexdigest(), "files": len(entries), "left_out": plan.left_out, "notes": notes}


def _links(folder: Path) -> bool:
    """WHY: evidence: a hard link never replaces a file that appeared under the name meanwhile, as a rename does outside Windows."""
    return os.name != "nt" and hasattr(os, "link")

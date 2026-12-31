"""Take in a case that someone else wrote. Everything in the file is untrusted, also when every hash matches.

WHY: evidence: the hashes find damage on the way; whoever made the file made the hashes too."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import zipfile
import zlib
from collections.abc import Mapping
from pathlib import Path
from typing import BinaryIO

from ..e01_lazy import PLAN_FILE_NAME, STATS_FILE_NAME
from ..run.output_claim import RUN_LOCK_NAME
from ..run_summary_file import RECEIVED_NAME, RUN_SUMMARY_NAME
from ..sqlite_files import SIDECAR_SUFFIXES
from .contents import (
    CASE_NAME,
    CHUNK,
    FORMAT,
    KIND,
    MANIFEST_NAME,
    MAX_CASE_BYTES,
    MAX_MANIFEST_BYTES,
    PackageError,
    Progress,
    long_path,
    name_problem,
    program_database,
    remove_folder,
    stop_if,
)
from .databases import database_problem, is_database

# WHY: format: the plan of an image that is read on demand names files of the PC that made it, and a program is started for it.
_NEVER_TAKEN = frozenset({PLAN_FILE_NAME, STATS_FILE_NAME, RUN_LOCK_NAME, RECEIVED_NAME})
_MOST_RATIO, _RATIO_FROM = 200, 1024**3
_SPARE_BYTES = 1024**3


class Package:
    """An open package whose manifest was checked against the entries of the ZIP; nothing is unpacked yet."""

    def __init__(self, stream: BinaryIO) -> None:
        try:
            self.archive = zipfile.ZipFile(stream)
            infos = self.archive.infolist()
        except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError, OverflowError) as exc:
            raise PackageError("사건 파일이 아니거나 끝까지 옮겨지지 않은 파일입니다") from exc
        if not infos or infos[0].filename != MANIFEST_NAME:
            raise PackageError("Rapid가 만든 사건 파일이 아닙니다")
        manifest = self._json(infos[0], MAX_MANIFEST_BYTES)
        if manifest.get("kind") != KIND or not isinstance(manifest.get("format"), int):
            raise PackageError("Rapid가 만든 사건 파일이 아닙니다")
        if manifest["format"] > FORMAT:
            raise PackageError("더 새로운 Rapid가 만든 사건 파일입니다. 이 PC의 Rapid를 업데이트한 뒤 다시 가져오세요")
        self.manifest = manifest
        self.infos = {info.filename: info for info in infos[1:]}
        self.entries: dict[str, tuple[int, str]] = {}
        listed = manifest.get("files")
        for entry in listed if isinstance(listed, list) else []:
            if not isinstance(entry, dict) or not isinstance(entry.get("path"), str) or not isinstance(entry.get("size"), int) or not isinstance(entry.get("sha256"), str):
                raise PackageError("사건 파일의 목록이 올바르지 않습니다")
            if problem := name_problem(entry["path"]):
                raise PackageError(f"받지 않는 이름이 있습니다({problem})")
            self.entries[entry["path"]] = entry["size"], entry["sha256"].lower()
        self._check(len(infos) - 1, len(listed) if isinstance(listed, list) else 0)
        self.size = sum(size for size, _digest in self.entries.values())

    def _json(self, info: zipfile.ZipInfo, most: int) -> dict[str, object]:
        if info.file_size > most:
            raise PackageError("사건 파일의 목록이 너무 큽니다")
        try:
            with self.archive.open(info) as stream:
                found = json.loads(stream.read(most + 1).decode("utf-8"))
        except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError, RecursionError, EOFError, zlib.error) as exc:
            raise PackageError("사건 파일의 목록을 읽을 수 없습니다. 옮기는 동안 손상되었을 수 있습니다") from exc
        if not isinstance(found, dict):
            raise PackageError("사건 파일의 목록이 올바르지 않습니다")
        return found

    def _check(self, count: int, listed: int) -> None:
        folders = {name.lower().rsplit("/", at)[0] for name in self.entries for at in range(1, name.count("/") + 1)}
        lowered = {name.lower() for name in self.entries}
        if set(self.infos) != set(self.entries) or count != listed or len(self.entries) != listed or len(lowered) != listed or folders & lowered:
            raise PackageError("목록과 들어 있는 파일이 다르거나 같은 이름이 두 번 있습니다")
        packed = 0
        for name, info in self.infos.items():
            if info.flag_bits & 0x1 or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) or info.file_size != self.entries[name][0] or info.is_dir():
                raise PackageError("목록과 들어 있는 파일의 크기나 형식이 다릅니다")
            if info.external_attr >> 16 & 0o170000 not in (0, 0o100000):
                raise PackageError("링크나 장치가 들어 있어 받지 않습니다")
            packed += info.compress_size
        size = sum(size for size, _digest in self.entries.values())
        if size > _RATIO_FROM and size > packed * _MOST_RATIO:
            raise PackageError("풀면 지나치게 커지는 파일이라 받지 않습니다")
        if CASE_NAME not in self.entries:
            raise PackageError("사건 정보가 들어 있지 않습니다")

    def case(self) -> dict[str, object]:
        found = self._json(self.infos[CASE_NAME], MAX_CASE_BYTES)
        if not isinstance(found.get("case"), dict):
            raise PackageError("사건 정보가 올바르지 않습니다")
        return found


def inspect_package(path: Path) -> dict[str, object]:
    """What the package says of itself, for the examiner to look at before anything is unpacked."""
    with path.open("rb") as stream:
        package = Package(stream)
        case = package.case()["case"]
        assert isinstance(case, dict)
        manifest = package.manifest
        runs, images = manifest.get("runs"), manifest.get("images")
        return {
            "case_number": str(case.get("case_number") or "")[:200],
            "name": str(case.get("name") or "")[:200],
            "actor": str(manifest.get("actor") or "")[:200],
            "created_at": str(manifest.get("created_at") or "")[:40],
            "version": str(manifest.get("version") or "")[:40],
            "extracted_files": manifest.get("extracted_files") is True,
            "evidence": evidence if isinstance(evidence := manifest.get("evidence"), int) else 0,
            "runs": len(runs) if isinstance(runs, list) else 0,
            "images": len(images) if isinstance(images, list) else 0,
            "files": len(package.entries),
            "size_bytes": package.size,
        }


def unpack_package(path: Path, folder: Path, *, expected_sha256: str, progress: Progress, cancelled: threading.Event) -> tuple[Package, dict[str, object], str]:
    """Unpack into ``folder``, which is made here; on any difference it is removed again and nothing was taken in."""
    with path.open("rb") as stream:
        length = os.fstat(stream.fileno()).st_size
        package = Package(stream)
        total, done = package.size + length, 0
        if shutil.disk_usage(folder.parent).free < package.size + _SPARE_BYTES:
            raise PackageError(f"저장할 드라이브의 빈 공간이 모자랍니다. {package.size / 1024**3:.1f} GB와 여유 1 GB가 있어야 합니다")
        whole = hashlib.sha256()
        stream.seek(0)
        while piece := stream.read(CHUNK):
            stop_if(cancelled)
            whole.update(piece)
            done += len(piece)
            progress("파일 전체의 SHA-256 계산", done, total)
        digest = whole.hexdigest()
        if expected_sha256 and "".join(expected_sha256.split()).lower() != digest:
            raise PackageError("적어 준 SHA-256과 다릅니다. 파일이 손상되었거나 다른 파일입니다")
        folder.mkdir()
        try:
            for name in sorted(package.entries):
                stop_if(cancelled)
                done = _unpack(package, name, folder, done, total, progress, cancelled)
            case = package.case()
            _check_databases(folder, package, progress, total)
        except BaseException:
            remove_folder(folder)
            raise
        return package, case, digest


def _unpack(package: Package, name: str, folder: Path, done: int, total: int, progress: Progress, cancelled: threading.Event) -> int:
    size, expected = package.entries[name]
    target = folder.joinpath(*name.split("/"))
    digest, read = hashlib.sha256(), 0
    text = long_path(target)
    keep = target.name.lower() not in _NEVER_TAKEN
    if keep:
        os.makedirs(os.path.dirname(text), exist_ok=True)
    try:
        with package.archive.open(package.infos[name]) as source, open(text if keep else os.devnull, "xb" if keep else "wb") as output:
            while piece := source.read(CHUNK):
                stop_if(cancelled)
                read += len(piece)
                if read > size:
                    raise PackageError("목록에 적힌 크기보다 큰 파일이 있어 받지 않습니다")
                digest.update(piece)
                output.write(piece)
                progress("풀고 확인", done + read, total)
    except (zipfile.BadZipFile, EOFError, zlib.error, RuntimeError, NotImplementedError) as exc:
        raise PackageError("파일이 손상되어 풀 수 없습니다. 사건은 추가하지 않았습니다") from exc
    except OSError as exc:
        raise PackageError(f"파일을 쓸 수 없습니다: {exc.strerror or type(exc).__name__}. 사건은 추가하지 않았습니다") from exc
    if read != size or digest.hexdigest() != expected:
        raise PackageError("적힌 해시와 다른 파일이 있습니다. 옮기는 동안 손상되었을 수 있어 사건을 추가하지 않았습니다")
    return done + read


def _check_databases(folder: Path, package: Package, progress: Progress, total: int) -> None:
    """Look at every database that the program would open as its own; a copy of evidence is only ever read as evidence."""
    names = {name.lower() for name in package.entries}
    for name in package.entries:
        parts = name.split("/", 2)
        if parts[0] != "runs" or len(parts) < 3 or not program_database(parts[2]):
            continue
        path = Path(long_path(folder.joinpath(*name.split("/"))))
        if not path.is_file() or not is_database(path):
            continue
        progress("데이터베이스 확인", total, total)
        # WHY: format: SQLite reads such a file into the database when it is opened, also after the database itself was looked at.
        problem = "변경 기록 파일이 따로 들어 있음" if any(name.lower() + suffix in names for suffix in SIDECAR_SUFFIXES) else database_problem(path)
        if problem:
            raise PackageError(f"받을 수 없는 데이터베이스가 있습니다({problem}). 사건은 추가하지 않았습니다")


def received_run_folders(package: Package, folder: Path, digest: str) -> list[tuple[Path, str, str]]:
    """``(folder, run id on the other PC, evidence it belongs to there)`` of each run, whose folder is marked as received."""
    found = []
    runs = package.manifest.get("runs")
    for run in runs if isinstance(runs, list) else []:
        if not isinstance(run, Mapping):
            continue
        place = str(run.get("folder") or "")
        if name_problem(place) or place.count("/") != 1 or not place.startswith("runs/") or f"{place}/{RUN_SUMMARY_NAME}" not in package.entries:
            raise PackageError("처리 작업의 요약 파일이 없어 받을 수 없습니다")
        marker = folder.joinpath(*place.split("/"), RECEIVED_NAME)
        marker.write_text(json.dumps({"case_file_sha256": digest}), encoding="utf-8")
        found.append((folder.joinpath(*place.split("/")), str(run.get("run_id") or ""), str(run.get("evidence") or "")))
    return found

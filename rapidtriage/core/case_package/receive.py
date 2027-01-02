"""Take in a case that someone else wrote. Everything in the file is untrusted, also when every hash matches.

WHY: evidence: the hashes find damage on the way; whoever made the file made the hashes too."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import threading
import zipfile
import zlib
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from typing import BinaryIO, NamedTuple

from ..evidence_text import json_text, plain_text
from ..image_parts import ewf_segment_number, is_numbered
from ..run_summary_file import RECEIVED_FILES_NAME, RECEIVED_NAME, RUN_SUMMARY_NAME
from .contents import (
    CASE_NAME,
    CHUNK,
    FORMAT,
    KIND,
    MANIFEST_NAME,
    MAX_CASE_BYTES,
    MAX_LEFT_OUT,
    NamesInUse,
    PackageError,
    Progress,
    beside_database,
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
from .databases import database_problem, is_database

_SPARE_BYTES = 1024**3
_DAMAGED = "옮기는 동안 손상되었을 수 있습니다"


def _said(value: object, most: int) -> str:
    """A text that the package says of itself, in a form that can be stored and shown."""
    return plain_text(str(value if value is not None else ""))[:most]


def _parts_in_order(parts: list[str]) -> bool:
    """Numbered RAW and EWF parts must be hashed in the order in which the reader opens them."""
    previous = -1
    for name in parts:
        path = Path(name)
        number = int(path.suffix[1:]) if is_numbered(path) else ewf_segment_number(path)
        if number is None or number <= previous:
            return False
        previous = number
    return True


class Package:
    """An open package whose manifest was checked against the entries of the ZIP; nothing is unpacked yet."""

    def __init__(self, stream: BinaryIO) -> None:
        self.length = os.fstat(stream.fileno()).st_size
        self.not_taken: list[str] = []
        """Entries that were checked and not written, by name."""
        try:
            self.archive = zipfile.ZipFile(stream)
            infos = self.archive.infolist()
        except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError, OverflowError) as exc:
            raise PackageError("사건 파일이 아니거나 끝까지 옮겨지지 않은 파일입니다") from exc
        if not infos or infos[0].filename != MANIFEST_NAME:
            raise PackageError("Rapid가 만든 사건 파일이 아닙니다")
        manifest = self._json(infos[0], most_manifest_bytes(info.filename for info in infos))
        version = manifest.get("format")
        if manifest.get("kind") != KIND or not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise PackageError("Rapid가 만든 사건 파일이 아닙니다")
        if version > FORMAT:
            raise PackageError("더 새로운 Rapid가 만든 사건 파일입니다. 이 PC의 Rapid를 업데이트한 뒤 다시 가져오세요")
        self.manifest = manifest
        self.infos = {info.filename: info for info in infos[1:]}
        self.entries: dict[str, tuple[int, str]] = {}
        self.times: dict[str, int] = {}
        names = NamesInUse()
        listed = manifest.pop("files", None)
        for entry in listed if isinstance(listed, list) else []:
            if not isinstance(entry, dict) or not isinstance(entry.get("path"), str) or not isinstance(entry.get("size"), int) or not isinstance(entry.get("sha256"), str):
                raise PackageError("사건 파일의 목록이 올바르지 않습니다")
            if problem := name_problem(entry["path"]) or names.take(entry["path"]):
                raise PackageError(f"받지 않는 이름이 있습니다({problem})")
            self.entries[entry["path"]] = entry["size"], entry["sha256"].lower()
            if isinstance(entry.get("mtime_ns"), int):
                self.times[entry["path"]] = entry["mtime_ns"]
        self._check(len(infos) - 1, len(listed) if isinstance(listed, list) else 0)
        self.size = sum(size for size, _digest in self.entries.values())
        self.image_order = self._image_order()
        self.images = {name.rpartition("/")[0]: hashlib.sha256() for name in self.image_order}
        """The digest of the files of each image, one after the other, while they are unpacked."""

    def _image_order(self) -> dict[str, int]:
        """The files of the images in the order in which they are one stream of bytes."""
        folders: dict[str, set[str]] = {}
        for name in self.entries:
            if name.startswith("images/"):
                folder, _, part = name.rpartition("/")
                folders.setdefault(folder, set()).add(part)
        order: dict[str, int] = {}
        images = self.manifest.get("images", [])
        citations = set()
        error = "원본 이미지의 목록이 들어 있는 파일과 다릅니다"
        if not isinstance(images, list):
            raise PackageError(error)
        for image in images:
            if not isinstance(image, Mapping):
                raise PackageError(error)
            place, citation = image.get("path"), image.get("evidence")
            if not isinstance(place, str) or not isinstance(citation, str):
                raise PackageError(error)
            folder, _, first = place.rpartition("/")
            actual = folders.pop(folder, None)
            if not actual or first not in actual or not citation or citation in citations:
                raise PackageError(error)
            citations.add(citation)
            # Older packages had no parts list and were read in filename order.
            parts = image["parts"] if "parts" in image else sorted(actual)
            if not isinstance(parts, list) or len(parts) != len(actual) or not all(isinstance(part, str) for part in parts):
                raise PackageError(error)
            if set(parts) != actual or ("parts" in image and parts[0] != first):
                raise PackageError(error)
            if "parts" in image and len(parts) > 1 and not _parts_in_order(parts):
                raise PackageError(error)
            for part in parts:
                order[f"{folder}/{part}"] = len(order)
        if folders:
            raise PackageError(error)
        return order

    def _json(self, info: zipfile.ZipInfo, most: int) -> dict[str, object]:
        if info.file_size > most:
            raise PackageError("사건 파일의 목록이 너무 큽니다")
        try:
            with self.archive.open(info) as stream:
                found = json.loads(stream.read(most + 1).decode("utf-8"))
        except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError, RecursionError, EOFError, zlib.error) as exc:
            raise PackageError(f"사건 파일의 목록을 읽을 수 없습니다. {_DAMAGED}") from exc
        if not isinstance(found, dict):
            raise PackageError("사건 파일의 목록이 올바르지 않습니다")
        return found

    def _check(self, count: int, listed: int) -> None:
        if set(self.infos) != set(self.entries) or count != listed or len(self.entries) != listed:
            raise PackageError("목록과 들어 있는 파일이 다르거나 같은 이름이 두 번 있습니다")
        packed = 0
        for name, info in self.infos.items():
            if info.flag_bits & 0x1 or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) or info.file_size != self.entries[name][0] or info.is_dir():
                raise PackageError("목록과 들어 있는 파일의 크기나 형식이 다릅니다")
            if info.external_attr >> 16 & 0o170000 not in (0, 0o100000):
                raise PackageError("링크나 장치가 들어 있어 받지 않습니다")
            packed += info.compress_size
        # WHY: format: entries that share their packed bytes make a small file unpack to any size. An honest file can still grow a
        # thousand times, like the image of an empty disk, so the free space and the size that the examiner sees are the limit there.
        if packed > self.length:
            raise PackageError("같은 자리를 여러 번 푸는 파일이라 받지 않습니다")
        if CASE_NAME not in self.entries:
            raise PackageError("사건 정보가 들어 있지 않습니다")

    def case(self) -> dict[str, object]:
        found = self._json(self.infos[CASE_NAME], MAX_CASE_BYTES)
        if not isinstance(found.get("case"), dict):
            raise PackageError("사건 정보가 올바르지 않습니다")
        evidence = found.get("evidence")
        if not isinstance(evidence, list):
            raise PackageError("사건의 증거 목록이 올바르지 않습니다")
        citations = {item.get("citation_id") for item in evidence if isinstance(item, Mapping) and isinstance(item.get("citation_id"), str)}
        if len(citations) != len(evidence) or "" in citations:
            raise PackageError("증거 목록에 번호가 없거나 겹치는 증거가 있습니다")
        if any(image["evidence"] not in citations for image in self.manifest.get("images", [])):
            raise PackageError("증거 목록에 없는 원본 이미지가 있습니다")
        return found

    def written(self) -> dict[str, str]:
        """Who wrote the package, when and with which version, as it says itself."""
        return {name: _said(self.manifest.get(name), most) for name, most in (("actor", 200), ("created_at", 40), ("version", 40))}


def inspect_package(path: Path) -> dict[str, object]:
    """What the package says of itself, for the examiner to look at before anything is unpacked."""
    with path.open("rb") as stream:
        package = Package(stream)
        rows = package.case()
        case, evidence = rows["case"], rows["evidence"]
        assert isinstance(case, dict) and isinstance(evidence, list)
        manifest = package.manifest
        runs, images, stayed = manifest.get("runs"), manifest.get("images"), manifest.get("left_out")
        left_out = [item for item in stayed if isinstance(item, Mapping)][:MAX_LEFT_OUT] if isinstance(stayed, list) else []
        count = manifest.get("left_out_count")
        copies = copies if isinstance(copies := manifest.get("copies_left_out"), Mapping) else {}
        return {
            "case_number": _said(case.get("case_number"), 200),
            "name": _said(case.get("name"), 200),
            **package.written(),
            "left_out": [{"name": _said(item.get("name"), 1_100), "reason": _said(item.get("reason"), 200)} for item in left_out],
            "left_out_count": max(count if isinstance(count, int) else 0, len(left_out)),
            "file_bytes": package.length,
            "extracted_files": manifest.get("extracted_files") is True,
            "copies_left_out": {name: value if isinstance(value := copies.get(name), int) and value > 0 else 0 for name in ("files", "size", "pictures", "attachments")},
            "evidence": len(evidence),
            "runs": len(runs) if isinstance(runs, list) else 0,
            "images": len(images) if isinstance(images, list) else 0,
            "files": len(package.entries),
            "size_bytes": package.size,
        }


def unpack_package(path: Path, folder: Path, *, expected_sha256: str, progress: Progress, cancelled: threading.Event) -> tuple[Package, dict[str, object], str]:
    """Unpack into ``folder``, which is made here; on any difference it is removed again and nothing was taken in."""
    with path.open("rb") as stream:
        package = Package(stream)
        total, done = package.size + package.length, 0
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
        try:
            folder.mkdir()
        except OSError as exc:
            raise PackageError(f"풀 폴더를 만들 수 없습니다: {os_problem(exc)}") from exc
        try:
            for name in package.entries:
                _check_sidecar(name)
            for name in sorted(package.entries, key=lambda name: (package.image_order.get(name, -1), name)):
                stop_if(cancelled)
                done = _unpack(package, name, folder, done, total, progress, cancelled)
            case = package.case()
            _check_databases(folder, package, progress, total, cancelled)
        except BaseException:
            remove_folder(folder)
            raise
        return package, case, digest


def _unpack(package: Package, name: str, folder: Path, done: int, total: int, progress: Progress, cancelled: threading.Event) -> int:
    size, expected = package.entries[name]
    target = folder.joinpath(*name.split("/"))
    digest, read = hashlib.sha256(), 0
    text = long_path(target)
    parts = name.split("/", 2)
    keep = parts[0] != "runs" or not only_for_one_pc(parts[2])
    image = package.images.get(name.rpartition("/")[0])
    if keep:
        os.makedirs(os.path.dirname(text), exist_ok=True)
    else:
        package.not_taken.append(name)
    try:
        with package.archive.open(package.infos[name]) as source, open(text if keep else os.devnull, "xb" if keep else "wb") as output:
            while piece := source.read(CHUNK):
                stop_if(cancelled)
                read += len(piece)
                if read > size:
                    raise PackageError("목록에 적힌 크기보다 큰 파일이 있어 받지 않습니다")
                digest.update(piece)
                if image is not None:
                    image.update(piece)
                output.write(piece)
                progress("풀고 확인", done + read, total)
        if keep and name in package.times:
            # WHY: evidence: a file taken out of an image carries the time it had in the evidence; the viewer and the listing read it.
            with suppress(OSError, OverflowError, ValueError):
                os.utime(text, ns=(package.times[name],) * 2)
    except (zipfile.BadZipFile, EOFError, zlib.error, RuntimeError, NotImplementedError) as exc:
        raise PackageError("파일이 손상되어 풀 수 없습니다") from exc
    except OSError as exc:
        raise PackageError(f"파일을 쓸 수 없습니다: {os_problem(exc)}") from exc
    if read != size or digest.hexdigest() != expected:
        raise PackageError(f"적힌 해시와 다른 파일이 있습니다. {_DAMAGED}")
    return done + read


def _check_databases(folder: Path, package: Package, progress: Progress, total: int, cancelled: threading.Event) -> None:
    """Look at every database that the program would open as its own; a copy of evidence is only ever read as evidence."""
    for name in package.entries:
        parts = name.split("/", 2)
        if parts[0] != "runs" or len(parts) < 3 or not program_database(parts[2]):
            continue
        path = Path(long_path(folder.joinpath(*name.split("/"))))
        if not path.is_file() or not (named_as_database(parts[2]) or is_database(path)):
            continue
        progress("데이터베이스 확인", total, total)
        if problem := database_problem(path, cancelled):
            raise PackageError(f"받을 수 없는 데이터베이스가 있습니다({problem})")


def _check_sidecar(name: str) -> None:
    """WHY: format: SQLite reads such a file into the database when it is opened, also after the database itself was looked at."""
    parts = name.split("/", 2)
    if parts[0] == "runs" and len(parts) == 3 and beside_database(parts[2]):
        raise PackageError("받을 수 없는 데이터베이스가 있습니다(변경 기록 파일이 따로 들어 있음)")


class ReceivedRun(NamedTuple):
    folder: Path
    run_id: str
    """Its id on the other PC."""
    evidence: str
    """The citation of its evidence on the other PC."""
    earlier: list[dict[str, str]]
    """The runs that it went on from in the same folder there."""


def received_runs(package: Package, folder: Path, digest: str) -> list[ReceivedRun]:
    """Each run of the unpacked package, whose folder is marked as received."""
    found = []
    seen: set[str] = set()

    def take_id(item: object) -> str:
        # Both the snapshot lookup and the audit need the original ID, without truncation.
        value = item.get("run_id") if isinstance(item, Mapping) else None
        if not isinstance(value, str) or not value.strip() or _said(value, 64) != value or value in seen:
            raise PackageError("처리 작업 번호가 올바르지 않거나 겹칩니다")
        seen.add(value)
        return value

    runs = package.manifest.get("runs")
    for run in runs if isinstance(runs, list) else []:
        run_id = take_id(run)
        place = str(run.get("folder") or "") if isinstance(run, Mapping) else ""
        if not re.fullmatch(r"runs/[1-9][0-9]{0,8}", place) or f"{place}/{RUN_SUMMARY_NAME}" not in package.entries:
            raise PackageError("처리 작업의 요약 파일이 없어 받을 수 없습니다")
        here = folder.joinpath(*place.split("/"))
        (here / RECEIVED_NAME).write_text(json.dumps({"case_file_sha256": digest}), encoding="utf-8")
        own = {name.removeprefix(place + "/"): entry[1] for name, entry in package.entries.items() if name.startswith(place + "/") and name not in package.not_taken}
        (here / RECEIVED_FILES_NAME).write_text(json_text({"files": own}), encoding="utf-8")
        listed = run.get("earlier", [])
        if not isinstance(listed, list):
            raise PackageError("이전 처리 작업의 목록이 올바르지 않습니다")
        earlier = []
        for item in listed:
            earlier.append({"run_id": take_id(item), **{key: _said(item.get(key), 64) for key in ("status", "started_at", "completed_at")}})
        found.append(ReceivedRun(here, run_id, str(run.get("evidence") or ""), earlier))
    unnamed = {"/".join(name.split("/", 2)[:2]) for name in package.entries if name.startswith("runs/")} - {
        f"runs/{run.folder.name}" for run in found
    }  # fmt: skip
    if unnamed or len({run.folder for run in found}) != len(found):
        raise PackageError("처리 작업의 목록이 들어 있는 폴더와 다릅니다")
    return found


class ReceivedImage(NamedTuple):
    evidence: str
    path: Path
    parts: dict[str, tuple[int, str]]
    """Size and SHA-256 of each file of the image, by its name."""
    whole: str
    """SHA-256 of these files, one after the other."""


def received_images(package: Package, folder: Path) -> list[ReceivedImage]:
    """The images of the unpacked package. WHY: evidence: only a file that was unpacked just now is named as the place of the evidence."""
    found = []
    grouped: dict[str, dict[str, tuple[int, str]]] = {}
    for name in package.image_order:
        beside, _, part = name.rpartition("/")
        grouped.setdefault(beside, {})[part] = package.entries[name]
    for image in package.manifest.get("images", []):
        place = image["path"]
        beside = place.rpartition("/")[0]
        found.append(ReceivedImage(image["evidence"], folder.joinpath(*place.split("/")), grouped[beside], package.images[beside].hexdigest()))
    return found

"""One output folder holds the results of one evidence source, written by one run at a time.

A run rewrites the output files of its folder but adds its import to the folder's case DB. A second
evidence source in the same folder would therefore mix the rows and verdicts of both, and an earlier
run of the folder would show the files of the later one.
"""

from __future__ import annotations

import hashlib
import logging
import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from ..audit import lock_unsupported, try_lock_file
from ..collection_index import FINGERPRINT_HASH_LIMIT, open_content
from ..json_stream import open_json, read_member
from ..run_summary_file import RUN_SUMMARY_NAME
from ..stream_digest import update_digests

LOGGER = logging.getLogger(__name__)

RUN_LOCK_NAME = ".rapidtriage-run.lock"
# WHY: the records of the evidence a folder was made from, the one with the short way to it first.
_FINGERPRINT_NAME = "rapidtriage-run-fingerprint.json"
_EVIDENCE_RECORDS = ((RUN_SUMMARY_NAME, "source"), (_FINGERPRINT_NAME, "evidence_identity"))
# WHY: folders Windows makes on every volume; finding them again does not tell one evidence stick from another.
_SYSTEM_FOLDERS = ("system volume information/", "$recycle.bin/")
# WHY: FAT keeps file times to 2 seconds, exFAT to 10 ms, NTFS to 100 ns.
_COARSEST_FILE_TIME_NS = 2_000_000_000
# WHY: the check of an output folder answers within 20 s (``CHECK_TIMEOUT_SECONDS``); a slow evidence stick reads 10 MB a second.
_HASHED_BYTES_MAX = 256 * 1024**2
_HASHING_SECONDS_MAX = 10.0


class OutputFolderBusy(RuntimeError):
    """Exclusive use of the output folder could not be established."""


def holds_run_results(output_dir: Path) -> bool:
    """Whether a run wrote into ``output_dir``, finished or not.

    A run that failed or was killed left no summary; it writes the fingerprint before its first result."""
    return any((output_dir / name).is_file() for name in (RUN_SUMMARY_NAME, _FINGERPRINT_NAME))


def used_output_problem(output_dir: Path) -> str | None:
    """Why a new run may not write to ``output_dir`` unasked: the results and verdicts of an earlier run are there."""
    if not holds_run_results(output_dir):
        return None
    return f"이미 처리 결과가 있는 폴더입니다: {output_dir}. 그대로 쓰면 그 결과와 판정이 지워집니다. 다른 폴더를 지정하세요."


def recorded_evidence_path(output_dir: Path) -> str | None:
    """The evidence path of the results in ``output_dir``; ``None`` when no record names it."""
    for name, member in _EVIDENCE_RECORDS:
        path = output_dir / name
        if not path.is_file():
            continue
        try:
            record = read_member(path, member)
        except (OSError, ValueError, KeyError) as exc:
            LOGGER.warning("evidence record %s of an output folder could not be read: %s", path, exc)
            continue
        recorded = record.get("source_path") if isinstance(record, dict) else None
        if recorded:
            return str(recorded)
    return None


def holds_results_of(source: Path, output_dir: Path) -> bool:
    """Whether a run of ``source`` wrote into ``output_dir``; results that name no evidence count as its own."""
    if not holds_run_results(output_dir):
        return False
    recorded = recorded_evidence_path(output_dir)
    return recorded is None or same_path(recorded, str(source))


def same_path(left: str | Path, right: str | Path) -> bool:
    if os.path.normcase(left) == os.path.normcase(right):
        return True
    try:
        return os.path.samefile(left, right)
    except (OSError, ValueError):
        return False


def volume_serial(folder: Path) -> str | None:
    """The serial number of the Windows volume ``folder`` lies on; ``None`` elsewhere (a device number changes with each mount)."""
    if os.name != "nt":
        return None
    try:
        # WHY: Python 3.12 reports the 64-bit NTFS serial number, 3.11 its low 32 bits.
        return f"{os.stat(folder).st_dev & 0xFFFFFFFF:08X}"
    except OSError:
        return None


def file_edges_sha256(path: Path, size: int) -> str | None:
    """A mismatch at either end rules out the file, a match cannot authorize stage reuse."""
    length = min(4096, size)
    try:
        with open_content(path) as stream:
            start = stream.read(length)
            stream.seek(size - length)
            end = stream.read(length)
    except OSError:
        return None
    return hashlib.sha256(start + end).hexdigest() if len(start) == len(end) == length else None


def _exchanged_evidence(source: Path, output_dir: Path, notes: list[str]) -> bool:
    """Whether other evidence now lies at the path the results in ``output_dir`` were made from (another stick at ``E:\\``).

    Compared with what the earlier run recorded: the volume serial number differs and so does a recorded file. Without a
    serial number, a mounted volume that holds none of the recorded files is another one; a folder with new files is the
    same evidence, changed. ``notes`` receives a sentence when the files could not all be compared."""
    record = output_dir / _FINGERPRINT_NAME
    if not record.is_file() or not source.is_dir():
        return False
    with open_json(record) as root:
        members = {key: node.materialize() for key, node in root.members() if key in ("files", "volume_serial", "root", "summary")}
    if not same_path(str(members.get("root") or ""), str(source)):
        raise ValueError("이전 파일 목록의 원본 폴더가 일치하지 않습니다.")
    rows, summary = members.get("files"), members.get("summary", {})
    if not isinstance(rows, list) or not isinstance(summary, dict) or summary.get("scanned_file_count", len(rows)) != len(rows):
        raise ValueError("이전 파일 목록의 개수를 확인할 수 없습니다.")
    files = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("relative_path"), str) or not row["relative_path"]:
            raise ValueError("이전 파일 목록의 경로를 확인할 수 없습니다.")
        if not row["relative_path"].lower().startswith(_SYSTEM_FOLDERS):
            files.append(row)
    serial, recorded_serial = volume_serial(source), members.get("volume_serial") or None
    if serial and serial == recorded_serial:
        return False
    compare_content = serial is not None or recorded_serial is not None
    missing_serial = None in (serial, recorded_serial)
    if not compare_content and (not files or not os.path.ismount(source)):
        return False
    other_times: list[tuple[int, Path, str]] = []
    same_times: list[tuple[int, Path, str]] = []
    legacy_matches = 0
    for row in files:
        path = source / str(row.get("relative_path_exact") or row["relative_path"])
        try:
            found = os.stat(path)
        except (OSError, ValueError):
            found = None
        if not compare_content:
            if found is not None:
                return False
            continue
        if found is None or found.st_size != row.get("size_bytes"):
            return True
        if not isinstance(row.get("mtime_ns"), int):
            raise ValueError("이전 파일 목록의 수정 시각을 확인할 수 없습니다.")
        difference = abs(found.st_mtime_ns - row["mtime_ns"])
        if row.get("sha256"):
            group = other_times if difference else same_times
            group.append((found.st_size, path, str(row["sha256"])))
        elif missing_serial and found.st_size > FINGERPRINT_HASH_LIMIT and row.get("hash_status") in (None, "size-excluded"):
            # WHY: Earlier fingerprints recorded only size and timestamp above the hash limit.
            if difference or ("edges_sha256" in row and file_edges_sha256(path, found.st_size) != row["edges_sha256"]):
                return True
            legacy_matches += 1
        elif difference > _COARSEST_FILE_TIME_NS:
            return True
    if not compare_content:
        return True
    not_compared = _files_not_compared(other_times, same_times)
    if not_compared is None:
        return True
    without_hash = len(files) - len(other_times) - len(same_times) - legacy_matches
    if not_compared or without_hash or not files or summary.get("truncated") or summary.get("unopened_folder_count"):
        reason = (
            f"기록한 파일 {len(files):,}개 중 {not_compared + without_hash:,}개는 내용을 비교하지 못했습니다."
            if not_compared or without_hash else "앞서 기록한 파일 목록이 비었거나 일부만 있습니다."
        )
        volume = "볼륨 번호를 확인할 수 없습니다." if missing_serial else "볼륨 번호가 이전 처리 때와 다릅니다."
        notes.append(f"{volume} {reason} 결과가 섞이지 않게 새 출력 폴더를 지정하세요.")
        LOGGER.warning("evidence %s: %s", source, notes[-1])
    return False


def _files_not_compared(*groups: list[tuple[int, Path, str]]) -> int | None:
    """Return None on a mismatch. Check changed timestamps first, sharing one limit across groups."""
    left, started = _HASHED_BYTES_MAX, time.monotonic()
    skipped = 0
    for files in groups:
        ordered = sorted(files)
        for index in reversed(range(len(ordered))):
            if ordered[index][0] <= left:
                ordered.insert(0, ordered.pop(index))
                break
        for number, (size, path, digest) in enumerate(ordered):
            if size > left or time.monotonic() - started > _HASHING_SECONDS_MAX:
                skipped += len(ordered) - number
                break
            left -= size
            if _sha256(path) != digest:
                return None
    return skipped


def _sha256(path: Path) -> str | None:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            update_digests(stream, digest)
    except OSError:
        return None
    return digest.hexdigest()


def other_evidence_problem(source: Path, output_dir: Path, notes: list[str], *, fingerprint_root: Path | None = None) -> str | None:
    """Why ``source`` may not be processed into ``output_dir``: the folder holds another evidence source.

    ``notes`` receives what the comparison left open when it found no other evidence."""
    recorded = recorded_evidence_path(output_dir)
    if recorded is None:
        if not (output_dir / _FINGERPRINT_NAME).is_file():
            summary = output_dir / RUN_SUMMARY_NAME
            if not summary.is_file():
                return None
            with open_json(summary) as root:
                if next(root.members(), None) is None:
                    return None
        return "이전 처리 결과의 원본 경로를 확인할 수 없습니다. 새 출력 폴더를 지정하세요."
    if same_path(recorded, str(source)):
        # WHY: A derived root names its parent evidence but records file paths relative to the child.
        if not _exchanged_evidence(fingerprint_root or source, output_dir, notes):
            return None
        return (
            f"출력 폴더의 처리 결과는 같은 경로({source})에 있던 다른 증거의 것입니다: {output_dir}. "
            "볼륨이나 그때 기록한 파일이 지금 증거와 다릅니다. 두 증거의 결과와 판정이 섞이므로 실행하지 않습니다. "
            "연결한 증거가 맞는지 확인하고, 다른 증거이면 새 출력 폴더를 지정하세요."
        )
    return (
        f"출력 폴더에 다른 증거의 처리 결과가 있습니다: {output_dir} (있는 결과의 증거: {recorded}, 지금 증거: {source}). "
        "두 증거의 결과와 판정이 섞이므로 실행하지 않습니다. 증거마다 다른 출력 폴더를 지정하세요. "
        "같은 증거를 다른 경로로 연결했어도 새 출력 폴더에 처리하세요."
    )


def _lock(path: Path) -> int | None:
    """A lock on the file now at ``path``; ``None`` when another run holds it.

    A run that ends removes the file, so a lock taken on the removed one is dropped and taken again."""
    while True:
        descriptor = try_lock_file(path)
        if descriptor is None:
            return None
        try:
            if os.path.samestat(os.fstat(descriptor), os.stat(path)):
                return descriptor
        except FileNotFoundError:
            pass
        except BaseException:
            os.close(descriptor)
            raise
        os.close(descriptor)


@contextmanager
def claimed_output_dir(output_dir: Path) -> Iterator[None]:
    """Hold ``output_dir`` for one run, or raise :class:`OutputFolderBusy`. A killed run releases it."""
    path = output_dir / RUN_LOCK_NAME
    try:
        descriptor = _lock(path)
    except OSError as exc:
        if lock_unsupported(exc):
            raise OutputFolderBusy(
                f"출력 폴더의 파일 잠금 미지원으로 처리를 시작하지 않았습니다: {output_dir}. "
                "파일 잠금을 지원하는 로컬 드라이브의 폴더를 지정하세요."
            ) from exc
        raise OutputFolderBusy(
            f"출력 폴더를 잠글 수 없어 처리를 시작하지 않았습니다: {output_dir} ({exc.strerror or exc}). "
            "쓰기 권한을 확인한 뒤 다시 시도하거나 다른 출력 폴더를 지정하세요."
        ) from exc
    if descriptor is None:
        raise OutputFolderBusy(
            f"다른 처리 작업이 이 출력 폴더에 쓰고 있습니다: {output_dir}. 끝난 뒤 다시 시작하거나 다른 출력 폴더를 지정하세요."
        )
    try:
        yield
    finally:
        if os.name != "nt":
            path.unlink(missing_ok=True)
        os.close(descriptor)
        if os.name == "nt":
            try:
                path.unlink(missing_ok=True)
            except OSError:
                LOGGER.debug("run lock %s stays: another run opened it", path)

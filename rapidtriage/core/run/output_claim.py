"""One output folder holds the results of one evidence source, written by one run at a time.

A run rewrites the output files of its folder but adds its import to the folder's case DB. A second
evidence source in the same folder would therefore mix the rows and verdicts of both, and an earlier
run of the folder would show the files of the later one.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from ..audit import try_lock_file
from ..json_stream import read_member
from ..run_summary_file import RUN_SUMMARY_NAME

LOGGER = logging.getLogger(__name__)

RUN_LOCK_NAME = ".rapidtriage-run.lock"
# WHY: the records of the evidence a folder was made from, the one with the short way to it first.
_EVIDENCE_RECORDS = ((RUN_SUMMARY_NAME, "source"), ("rapidtriage-run-fingerprint.json", "evidence_identity"))


class OutputFolderBusy(RuntimeError):
    """Another run is writing into the output folder."""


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


def _same_path(left: str, right: str) -> bool:
    if os.path.normcase(left) == os.path.normcase(right):
        return True
    try:
        return os.path.samefile(left, right)
    except (OSError, ValueError):
        return False


def other_evidence_problem(source: Path, output_dir: Path) -> str | None:
    """Why ``source`` may not be processed into ``output_dir``: the folder holds another evidence source."""
    recorded = recorded_evidence_path(output_dir)
    if recorded is None or _same_path(recorded, str(source)):
        return None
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
        os.close(descriptor)


@contextmanager
def claimed_output_dir(output_dir: Path) -> Iterator[None]:
    """Hold ``output_dir`` for one run, or raise :class:`OutputFolderBusy`. A killed run releases it."""
    path = output_dir / RUN_LOCK_NAME
    try:
        descriptor = _lock(path)
    except OSError as exc:
        LOGGER.warning("output folder %s could not be locked, another run in it is not detected: %s", output_dir, exc)
        yield
        return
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

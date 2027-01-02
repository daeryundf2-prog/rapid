"""Optional native decoders and read-only views of EWF and raw media."""

from __future__ import annotations

import bisect
import codecs
import contextlib
import importlib.metadata
import io
import itertools
import os
import stat
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, BinaryIO

from ..e01_extract_engine import (
    E01_EXTRACT_BUILD_HINT,
    E01_EXTRACT_ENGINE_ENV,
    E01_EXTRACT_NATIVE_MODULE,
    E01_PYTHON_EXTRACT_ENGINE_LABEL,
    E01_RUST_EXTRACT_ENGINE_LABEL,
    load_extract_extension,
)
from ..ewf_chunks import ChunkDamageLog
from ..image_parts import (
    ImageParts,
    ewf_image_parts,
    ewf_segment_number,
    is_numbered,
    raw_image_parts,
)
from ..native_engines import AUTO, PYTHON, RUST, module_version, requested_engine
from ..ntfs_volume import ntfs_name

try:  # optional native decoders
    import pyewf  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - environment dependent
    pyewf = None

try:
    from dissect.ntfs import NTFS  # type: ignore[import-not-found]
    from dissect.ntfs.c_ntfs import c_ntfs  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - environment dependent
    NTFS = None
else:
    # WHY: strict decoding of one FILE_NAME with an unpaired surrogate lost the evidence of its whole folder;
    # this codec (encoding) gives the name the spelling of the Rust engine.
    codecs.register(
        lambda name: codecs.CodecInfo(codecs.utf_16_le_encode, lambda raw, *_: (ntfs_name(bytes(raw)), len(raw)), name=name)
        if name == "rapidtriage_ntfs_name"
        else None
    )
    c_ntfs.wchar.__encoding_map__ = dict.fromkeys("@=<>!", "rapidtriage_ntfs_name")

NATIVE_NTFS_MIN_VERSION = (3, 10)
REFERENCE_ENGINE_INSTALL_KO = (
    '참조 엔진(dissect.ntfs, AGPL-3.0)을 쓰려면 `pip install "rapidtriage[native-e01-reference]"`로 따로 설치하십시오.'
)


def _version_tuple(text: str | None) -> tuple[int, ...] | None:
    parts: list[int] = []
    for piece in (text or "").split("."):
        digits = "".join(itertools.takewhile(str.isdigit, piece))
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts) or None


def _distribution_version(name: str) -> str | None:
    """Installed version, or None for vendored/frozen builds without dist metadata."""
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def reference_engine_problem() -> str:
    """Why the optional dissect.ntfs (AGPL-3.0) reference engine cannot walk NTFS; empty when it can."""
    if NTFS is None:
        return "dissect.ntfs is not importable"
    version = _distribution_version("dissect.ntfs")
    parsed = _version_tuple(version)
    if parsed is not None and parsed < NATIVE_NTFS_MIN_VERSION:
        minimum = ".".join(map(str, NATIVE_NTFS_MIN_VERSION))
        return f"dissect.ntfs {version} is older than the required {minimum}"
    return ""


def ntfs_engine_choice() -> tuple[str | None, str]:
    """``(engine, problem)``: ``rust`` or ``python`` (dissect.ntfs), whichever this environment and
    ``RAPIDTRIAGE_E01_EXTRACT_ENGINE`` select to walk NTFS, or None and why neither can."""
    requested = requested_engine(os.environ.get(E01_EXTRACT_ENGINE_ENV))
    module, rust_problem = load_extract_extension()
    if module is not None and requested in (AUTO, RUST):
        return RUST, ""
    reference_problem = reference_engine_problem()
    if not reference_problem:
        return PYTHON, ""
    if requested in (AUTO, RUST):
        return None, f"no NTFS engine: {E01_EXTRACT_NATIVE_MODULE} is unavailable ({rust_problem}) and {reference_problem}"
    return None, f"{E01_EXTRACT_ENGINE_ENV}={requested} selects the reference engine, but {reference_problem}"


def ntfs_engine_label(engine: str | None) -> str:
    return E01_RUST_EXTRACT_ENGINE_LABEL if engine == RUST else E01_PYTHON_EXTRACT_ENGINE_LABEL


def require_ntfs_engine() -> None:
    """Raise ``NativeImageError`` (Korean: cause and what to install) when no engine can walk NTFS."""
    engine, problem = ntfs_engine_choice()
    if engine is None:
        raise NativeImageError(
            f"NTFS를 읽을 엔진이 없어 E01에서 파일을 추출할 수 없습니다(원인: {problem}). "
            f"{E01_EXTRACT_ENGINE_ENV}를 설정했다면 해제하고, Rust 엔진이 든 Rapid wheel을 설치하거나 "
            f"`{E01_EXTRACT_BUILD_HINT}`로 빌드하십시오. {REFERENCE_ENGINE_INSTALL_KO}"
        )


def native_e01_status() -> dict[str, Any]:
    """Import + smoke check of in-process E01 decoding, with the installed versions.

    ``engine`` is the NTFS engine a run uses (``rust``, or ``python`` for dissect.ntfs).
    ``problems`` is empty only when pyewf imports and constructs a handle (exercises the
    libewf binding) and one NTFS engine is usable; doctor, the evidence adapter and ``run``
    gate on it.
    """
    problems: list[str] = []
    extension, _problem = load_extract_extension()
    versions: dict[str, str | None] = {
        "pyewf": None,
        "rapid-extract": module_version(extension) if extension is not None else None,
        "dissect.ntfs": _distribution_version("dissect.ntfs") if NTFS is not None else None,
    }
    if pyewf is None:
        problems.append("pyewf is not importable")
    else:
        try:
            versions["pyewf"] = str(pyewf.get_version())
            pyewf.handle()
        except Exception as exc:
            problems.append(f"pyewf is importable but unusable ({type(exc).__name__}: {exc})")
    engine, engine_problem = ntfs_engine_choice()
    if engine_problem:
        problems.append(engine_problem)
    return {"available": not problems, "engine": engine, "versions": versions, "problems": problems}


def native_e01_available() -> bool:
    return bool(native_e01_status()["available"])


class EwfSectorReader(io.RawIOBase):
    """Seekable read-only file-like view over a pyewf handle.

    ``base`` is the byte offset where the exposed region starts (used to
    present a partition as a zero-based stream).
    """

    def __init__(self, handle: Any, base: int = 0, size: int | None = None):
        self._handle = handle
        self._base = base
        self._size = size if size is not None else int(handle.get_media_size()) - base
        self._pos = 0

    def seekable(self) -> bool:
        return True

    def readable(self) -> bool:
        return True

    @property
    def damage(self) -> ChunkDamageLog | None:
        """The media's log of damaged chunks; None for a raw image."""
        return getattr(self._handle, "damage", None)

    def writable(self) -> bool:
        return False

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            new = offset
        elif whence == io.SEEK_CUR:
            new = self._pos + offset
        else:
            new = self._size + offset
        if new < 0:
            raise ValueError("negative seek position")
        self._pos = new
        return self._pos

    def tell(self) -> int:
        return self._pos

    def readinto(self, buf) -> int:
        if self._pos >= self._size:
            return 0
        want = min(len(buf), self._size - self._pos)
        self._handle.seek(self._base + self._pos)
        data = self._handle.read(want)
        n = len(data)
        buf[:n] = data
        self._pos += n
        return n


class EwfMediaHandle:
    """An open pyewf handle that notes in ``damage`` the chunks libewf replaced with zeros, and in ``failures`` what it could not read."""

    parts_problem = ""
    parts_doubt = ""

    def __init__(self, handle: Any, segments: Sequence[Path]) -> None:
        self._handle = handle
        self.damage = ChunkDamageLog(
            segments,
            chunk_size=int(handle.get_chunk_size()),
            media_size=int(handle.get_media_size()),
            sector_size=ewf_sector_size(handle),
        )
        self.failures = ReadFailures(self._read_at, int(handle.get_media_size()), smallest=int(handle.get_chunk_size()))

    def _read_at(self, position: int, length: int) -> bytes:
        self._handle.seek(position)
        return self._handle.read(length)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._handle, name)

    def read(self, size: int) -> bytes:
        position = self._handle.tell()
        try:
            data = self._handle.read(size)
        except OSError as exc:
            self.failures.note(position, size, exc)
            raise
        self.damage.note(position, data)
        return data

    def close(self) -> None:
        self.damage.close()
        self._handle.close()


def open_ewf_segments(segments: Sequence[Path]) -> Any:
    if pyewf is None:
        raise RuntimeError("pyewf is not importable")
    handle = pyewf.handle()
    handle.open([str(s) for s in segments])
    return EwfMediaHandle(handle, segments)


_NARROWING_READS = 64


class ReadFailures:
    """Which parts of an image could not be read, and whether any part of it still can.

    WHY: evidence: a bad spot on the drive of the image costs the files there; a drive that is gone costs all of them, and the
    readers pass over a file they cannot read."""

    def __init__(self, read_at: Callable[[int, int], object], size: int, *, smallest: int) -> None:
        self._read_at, self._size, self._smallest = read_at, size, smallest
        self.ranges: list[tuple[int, int]] = []
        """Offset and length of each."""
        self.at_most = False
        """Whether ``ranges`` also hold readable bytes, because the bad ones among them were too many to tell apart."""
        self.gone: OSError | None = None
        """Why no part of the image can be read any more."""
        self._bad: set[int] = set()

    def explain(self, offset: int, length: int) -> bool:
        """Whether a failed read touches a block that is already known to be bad."""
        first, last = offset // self._smallest, (offset + length - 1) // self._smallest
        return any(block in self._bad for block in range(first, last + 1))

    def note(self, offset: int, length: int, reason: OSError) -> None:
        if self.gone is not None or self.explain(offset, length):
            return
        if not any(self._reads(place, 512) for place in (0, self._size // 2, max(0, self._size - 512))):
            self.gone = reason
            return
        pending, tries = [(offset, length)], 0
        while pending:
            start, size = pending.pop()
            tries += 1
            if size <= self._smallest:
                self._bad.add(start // self._smallest)
            elif tries <= _NARROWING_READS:
                # WHY: evidence: a read of megabytes that fails for one block would blame every file in it.
                half = max(size // 2 // self._smallest, 1) * self._smallest
                pending += [part for part in ((start, half), (start + half, size - half)) if part[1] and not self._reads(*part)]
                continue
            else:
                self.at_most = True
            self.ranges.append((start, size))

    def _reads(self, offset: int, length: int) -> bool:
        try:
            return bool(self._read_at(offset, length))
        except OSError:
            return False


class RawMediaHandle:
    """pyewf-handle-shaped view of a raw/dd image (stdlib), its split parts read as one stream.

    ``bytes_per_sector`` is 512 unless the image is a 4Kn GPT disk (``EFI PART`` at byte 4096
    and not at byte 512), where it is 4096."""

    bytes_per_sector = 512
    parts_problem = ""
    parts_doubt = ""

    def __init__(self, *parts: Path):
        self._files: list[BinaryIO] = []
        self._ends: list[int] = []
        self._position = 0
        self._parts = parts
        self._reopened: set[int] = set()
        try:
            for part in parts:
                self._files.append(self._open(part))
                self._ends.append(self.get_media_size() + os.fstat(self._files[-1].fileno()).st_size)
            self.failures = ReadFailures(self._read_at, self.get_media_size(), smallest=512)
            head = self.read(4096 + 8)
        except BaseException:
            self.close()
            raise
        self._position = 0
        if head[512:520] != GPT_SIGNATURE and head[4096:4104] == GPT_SIGNATURE:
            self.bytes_per_sector = 4096

    @staticmethod
    def _open(part: Path, buffering: int = -1) -> BinaryIO:
        return Path(part).open("rb", buffering=buffering)

    def get_media_size(self) -> int:
        return self._ends[-1] if self._ends else 0

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._position, io.SEEK_END: self.get_media_size()}[whence]
        self._position = max(0, base + offset)
        return self._position

    def read(self, size: int = -1) -> bytes:
        left = self.get_media_size() - self._position
        if size >= 0:
            left = min(left, size)
        pieces = []
        while left > 0:
            index = bisect.bisect_right(self._ends, self._position)
            file, start = self._files[index], self._ends[index - 1] if index else 0
            wanted = min(left, self._ends[index] - self._position)
            try:
                file.seek(self._position - start)
                piece = file.read(wanted)
            except OSError as exc:
                piece = self._read_again(index, self._position - start, wanted, exc)
            if not piece:
                break
            pieces.append(piece)
            self._position += len(piece)
            left -= len(piece)
        return pieces[0] if len(pieces) == 1 else b"".join(pieces)

    def _read_again(self, index: int, offset: int, length: int, failed: OSError) -> bytes:
        """The part from a newly opened file. WHY: Windows never lets a file be read again that was open while its drive was away."""
        if self.failures.gone is not None or (index in self._reopened and self.failures.explain(self._position, length)):
            raise failed
        try:
            # WHY: evidence: a buffer reads the sectors beside those that are asked for, and one bad sector would cost its neighbours.
            opened = self._open(self._parts[index], buffering=0)
            self._files[index].close()
            self._files[index] = opened
            self._reopened.add(index)
            opened.seek(offset)
            return opened.read(length)
        except OSError as exc:
            self.failures.note(self._position, length, exc)
            raise

    def _read_at(self, position: int, length: int) -> bytes:
        """Bytes of one part, without moving the handle; the other parts of a split image are opened anew."""
        index = bisect.bisect_right(self._ends, position)
        place = position - (self._ends[index - 1] if index else 0)
        if index in self._reopened:
            self._files[index].seek(place)
            return self._files[index].read(length)
        with self._open(self._parts[index], buffering=0) as file:
            file.seek(place)
            return file.read(length)

    def close(self) -> None:
        for file in self._files:
            file.close()


class NativeImageError(RuntimeError):
    """A native image read that cannot go on; ``str(exc)`` is the Korean reason shown to the examiner."""


class DamagedImageError(NativeImageError):
    """The place of the image that names the files is damaged or was never read."""


EWF_SIGNATURE = b"EVF\x09\x0d\x0a\xff\x00"
EWF2_SIGNATURE = b"EVF2\r\n\x81\x00"
GPT_SIGNATURE = b"EFI PART"


def is_ewf_file(path: Path) -> bool:
    try:
        return starts_as_ewf(path)
    except OSError:
        return False


def starts_as_ewf(path: Path) -> bool:
    """:func:`is_ewf_file`, but a file that cannot be read raises instead of being called something else."""
    with Path(path).open("rb") as handle:
        return handle.read(8) in (EWF_SIGNATURE, EWF2_SIGNATURE)


def require_present(handle: object) -> None:
    """Raise when the image can no longer be read at all.

    WHY: evidence: the readers pass over a file they cannot read, so a drive that went away would leave a small result that looks whole."""
    failures = getattr(handle, "failures", None)
    gone = failures.gone if failures is not None else None
    if gone is not None:
        raise NativeImageError(f"이미지를 더 읽을 수 없어 처리를 멈췄습니다({gone}). 이미지가 있는 드라이브의 연결을 확인하고 다시 처리하세요.") from gone


def with_parts_problem(exc: Exception, problem: str) -> str:
    """The message of a read that failed, with the missing files of the image, which can be its cause."""
    text = str(exc)
    return text if not problem or problem in text else f"{problem} 이 상태로는 파일 목록을 읽지 못했습니다({text})."


def failure_cause(exc: Exception, problem: str) -> Exception:
    """The cause to raise from. WHY: behind a missing part an empty place is no damage of the evidence, so it is not called that."""
    return NativeImageError(str(exc)) if problem and isinstance(exc, DamagedImageError) else exc


def image_parts(image: Path) -> ImageParts:
    """The files of an E01/Ex01 or raw image, and which of them can be read."""
    from ..disk_image import discover_split_image_parts
    from ..e01 import discover_e01_segments

    return ewf_image_parts(discover_e01_segments(image)) if is_ewf_file(image) else raw_image_parts(discover_split_image_parts(image))


def check_image_outputs(image: Path, outputs: Sequence[Path]) -> None:
    """Check all destinations before the first write, including paths removed on a failed extraction."""
    parts = None
    for path in outputs:
        try:
            target = path.lstat()
        except FileNotFoundError:
            continue
        if parts is None:
            parts = image_parts(image).found
        if not stat.S_ISREG(target.st_mode) or target.st_nlink > 1 or any(path.samefile(part) for part in parts):
            raise NativeImageError(f"출력 파일이 원본과 겹치거나 링크입니다. 다른 출력 위치를 선택하세요: {path}")


def later_part_refusal(path: Path) -> str:
    """Why ``path`` is no input of its own when it is a later file of a split image, in Korean; ``""`` for any other file."""
    if is_ewf_file(path):
        number = ewf_segment_number(path) or 1
        named = number <= 99
    else:
        number = int(path.suffix[1:]) if is_numbered(path) else 1
        named = path.suffix.startswith(".0")
    if number < 2:
        return ""
    parts = image_parts(path)
    # WHY: a number alone does not make a file a part: report.2024 or an E01 image named disk.img is evidence of its own.
    if not named and len(parts.found) == 1:
        return ""
    if not parts.readable:
        return parts.problem
    return f"{path.name}은 나뉜 이미지의 뒤 조각입니다. 첫 조각 {parts.found[0].name}을 고르세요."


@contextlib.contextmanager
def open_image_media(image: Path):
    """Yield ``(handle, media_kind)`` for an E01/Ex01 segment set (pyewf) or a raw image, split or not (stdlib).

    ``handle.parts_problem`` names the files of the image that could not be read; empty for a set that can be whole.
    ``handle.parts_doubt`` is a note on such a set.
    Raises ``NativeImageError`` (Korean) when an EWF image needs pyewf and it is missing, or no file can be read."""
    try:
        parts = image_parts(Path(image))
    except OSError as exc:
        raise NativeImageError(f"이미지를 열 수 없습니다: {exc}") from exc
    if not parts.readable:
        raise NativeImageError(parts.problem)
    if is_ewf_file(image):
        if pyewf is None:
            raise NativeImageError(
                "E01 이미지를 직접 읽으려면 pyewf(libewf-python)가 필요합니다. pyewf를 설치하거나 Sleuth Kit을 설치하세요"
            )
        try:
            handle = open_ewf_segments(parts.readable)
        except Exception as exc:  # pyewf raises IOError/OSError subclasses with C messages
            raise NativeImageError(f"E01 이미지를 열 수 없습니다: {exc}") from exc
        kind = "ewf"
    else:
        try:
            handle = RawMediaHandle(*parts.readable)
        except OSError as exc:
            raise NativeImageError(f"이미지를 열 수 없습니다: {exc}") from exc
        kind = "raw"
    handle.parts_problem, handle.parts_doubt = parts.problem, parts.doubt
    try:
        yield handle, kind
    except NativeImageError as exc:
        raise NativeImageError(with_parts_problem(exc, parts.problem)) from exc
    finally:
        with contextlib.suppress(Exception):
            handle.close()


def ewf_sector_size(handle: Any) -> int:
    size = int(getattr(handle, "bytes_per_sector", 0) or 0)
    return size if size > 0 else 512

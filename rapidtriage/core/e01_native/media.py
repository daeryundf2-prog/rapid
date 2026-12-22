"""Optional native decoders and read-only views of EWF and raw media."""

from __future__ import annotations

import contextlib
import importlib.metadata
import io
import itertools
import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any, BinaryIO

try:  # optional native decoders
    import pyewf  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - environment dependent
    pyewf = None

try:
    from dissect.ntfs import NTFS  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - environment dependent
    NTFS = None


# pyproject `native-e01` extra: dissect.ntfs>=3.10.
NATIVE_NTFS_MIN_VERSION = (3, 10)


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


def native_e01_status() -> dict[str, Any]:
    """Import + smoke check of the native-e01 extra, with the versions in use.

    ``problems`` is empty only when both modules import, a pyewf handle can be
    constructed (exercises the libewf binding) and dissect.ntfs is not older
    than the declared minimum; doctor, the evidence adapter and ``run`` gate on it.
    """
    problems: list[str] = []
    versions: dict[str, str | None] = {"pyewf": None, "dissect.ntfs": None}
    if pyewf is None:
        problems.append("pyewf is not importable")
    else:
        try:
            versions["pyewf"] = str(pyewf.get_version())
            pyewf.handle()
        except Exception as exc:
            problems.append(f"pyewf is importable but unusable ({type(exc).__name__}: {exc})")
    if NTFS is None:
        problems.append("dissect.ntfs is not importable")
    else:
        versions["dissect.ntfs"] = _distribution_version("dissect.ntfs")
        parsed = _version_tuple(versions["dissect.ntfs"])
        if parsed is not None and parsed < NATIVE_NTFS_MIN_VERSION:
            minimum = ".".join(map(str, NATIVE_NTFS_MIN_VERSION))
            problems.append(f"dissect.ntfs {versions['dissect.ntfs']} is older than the required {minimum}")
    return {"available": not problems, "versions": versions, "problems": problems}


def native_e01_available() -> bool:
    return bool(native_e01_status()["available"])


class EwfSectorReader(io.RawIOBase):
    """Seekable read-only file-like view over a pyewf handle.

    ``base`` is the byte offset where the exposed region starts (used to
    present a partition as a zero-based stream for dissect.ntfs).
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


def open_ewf_segments(segments: list[Path]) -> Any:
    if pyewf is None:
        raise RuntimeError("pyewf is not importable")
    handle = pyewf.handle()
    handle.open([str(s) for s in segments])
    return handle


class RawMediaHandle:
    """pyewf-handle-shaped view of a raw/dd image file (stdlib), for ``native_partition_table``; the
    files of ``more_parts`` (a split image) follow ``path``.

    ``bytes_per_sector`` is 512 unless the image is a 4Kn GPT disk (``EFI PART`` at byte 4096
    and not at byte 512), where it is 4096."""

    bytes_per_sector = 512

    def __init__(self, path: Path, more_parts: Sequence[Path] = ()):
        self._files: list[tuple[BinaryIO, int]] = []  # with the media offset where each file ends
        self._size = 0
        self._position = 0
        try:
            for part in (path, *more_parts):
                handle = Path(part).open("rb")
                self._size += os.fstat(handle.fileno()).st_size
                self._files.append((handle, self._size))
        except OSError:
            self.close()
            raise
        head = self.read(4096 + 8)
        self.seek(0)
        if head[512:520] != GPT_SIGNATURE and head[4096:4104] == GPT_SIGNATURE:
            self.bytes_per_sector = 4096

    def get_media_size(self) -> int:
        return self._size

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._position, io.SEEK_END: self._size}[whence]
        self._position = max(0, base + offset)
        return self._position

    def read(self, size: int = -1) -> bytes:
        end = self._size if size < 0 else min(self._size, self._position + size)
        pieces: list[bytes] = []
        start = 0
        for handle, stop in self._files:
            if start <= self._position < min(stop, end):
                handle.seek(self._position - start)
                piece = handle.read(min(stop, end) - self._position)
                pieces.append(piece)
                self._position += len(piece)
                if self._position < min(stop, end):
                    break  # the file became shorter
            start = stop
        return pieces[0] if len(pieces) == 1 else b"".join(pieces)

    def close(self) -> None:
        for handle, _end in self._files:
            handle.close()


class NativeImageError(RuntimeError):
    """A native image read that cannot go on; ``str(exc)`` is the Korean reason shown to the examiner."""


EWF_SIGNATURE = b"EVF\x09\x0d\x0a\xff\x00"
EWF2_SIGNATURE = b"EVF2\r\n\x81\x00"
GPT_SIGNATURE = b"EFI PART"


def is_ewf_file(path: Path) -> bool:
    try:
        with Path(path).open("rb") as handle:
            return handle.read(8) in (EWF_SIGNATURE, EWF2_SIGNATURE)
    except OSError:
        return False


def _contiguous_raw_parts(image: Path) -> list[Path]:
    """The files of a raw image in media order; offsets after a missing split part are unknown, so it ends there."""
    from ..disk_image import discover_split_image_parts

    parts = discover_split_image_parts(image)
    if len(parts) < 2:
        return [image]
    first = int(parts[0].suffix[1:])
    return [part for index, part in enumerate(parts) if int(part.suffix[1:]) == first + index]


@contextlib.contextmanager
def open_image_media(image: Path):
    """Yield ``(handle, media_kind)`` for an E01/Ex01 segment set (pyewf) or a raw image, split or not (stdlib).

    Raises ``NativeImageError`` (Korean) when an EWF image needs pyewf and it is missing."""
    from ..e01 import discover_e01_segments

    if is_ewf_file(image):
        if pyewf is None:
            raise NativeImageError(
                "E01 이미지를 직접 읽으려면 pyewf(libewf-python)가 필요합니다. pyewf를 설치하거나 Sleuth Kit을 설치하세요"
            )
        try:
            handle = open_ewf_segments(discover_e01_segments(Path(image)))
        except Exception as exc:  # pyewf raises IOError/OSError subclasses with C messages
            raise NativeImageError(f"E01 이미지를 열 수 없습니다: {exc}") from exc
        kind = "ewf"
    else:
        try:
            first, *others = _contiguous_raw_parts(Path(image))
            handle = RawMediaHandle(first, others)
        except OSError as exc:
            raise NativeImageError(f"이미지를 열 수 없습니다: {exc}") from exc
        kind = "raw"
    try:
        yield handle, kind
    finally:
        with contextlib.suppress(Exception):
            handle.close()


def ewf_sector_size(handle: Any) -> int:
    size = int(getattr(handle, "bytes_per_sector", 0) or 0)
    return size if size > 0 else 512

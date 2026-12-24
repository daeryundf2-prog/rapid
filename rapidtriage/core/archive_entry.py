"""Read-only access to one member of a ZIP the run already knows (``archive.zip::entry``).

Entry bytes are streamed from the original archive through :mod:`zipfile`; nothing is extracted
to disk and the archive is only ever opened for reading. The guards run before a byte is served:
the entry name must match a member exactly, directories, encrypted members and nested archive
paths are refused, and the declared size and compression ratio are capped (zip-bomb guard).
"""

from __future__ import annotations

import contextlib
import hashlib
import lzma
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from . import collection_index
from .image_io import PILLOW_HEADER_ONLY_FORMATS, webp_size_from_prefix
from .textnorm import normalize_nfc
from .zip_members import (
    AMBIGUOUS_ENTRY_MESSAGE,
    ARCHIVED_SOURCE_SEPARATOR,
    SourceReadError,
    entry_names,
    find_zip_entry,
)
from .zip_names import (
    ZIP_DIRECTORY_ERRORS,
    ZIP_DOS_TIMEZONE,
    zip_datetime_iso,
    zip_entry_name,
)

# WHY: the ZIP methods zipfile can decompress; Windows Explorer writes Deflate64 (method 9) for members over 2 GB.
READABLE_ZIP_METHODS = frozenset(
    {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA, getattr(zipfile, "ZIP_ZSTANDARD", 8)}
)
# Largest member served as bytes (the console renders PDFs up to the same size inline).
ARCHIVE_ENTRY_MAX_BYTES = 256 * 1024 * 1024
# Uncompressed/compressed ratio above which a member is treated as a zip bomb ...
ARCHIVE_ENTRY_MAX_RATIO = 100
# ... once it is large enough to matter: small members compress well without being a threat.
ARCHIVE_ENTRY_RATIO_FLOOR_BYTES = 1024 * 1024
ARCHIVE_LIST_MAX_ENTRIES = 1000
ARCHIVE_METADATA_MAX_BYTES = 32 * 1024 * 1024
NESTED_ARCHIVE_SUFFIXES = frozenset({".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".egg", ".alz", ".jar"})
# What the examiner scans a member list for. Name-based, never a content sniff: the archive is
# not extracted. "archive" comes from NESTED_ARCHIVE_SUFFIXES above, "folder" from the entry.
ENTRY_KIND_SUFFIXES: dict[str, frozenset[str]] = {
    "image": frozenset(
        {".jpg", ".jpeg", ".jpe", ".png", ".gif", ".bmp", ".webp", ".tif", ".tiff", ".heic", ".heif"}
    ),
    "video": frozenset({".mp4", ".m4v", ".mov", ".avi", ".mkv", ".webm", ".wmv", ".mpg", ".mpeg", ".3gp"}),
    "audio": frozenset({".mp3", ".wav", ".m4a", ".aac", ".flac", ".ogg", ".wma"}),
    "document": frozenset(
        {
            ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
            ".hwp", ".hwpx", ".odt", ".ods", ".odp", ".rtf", ".txt", ".csv", ".md",
        }
    ),
    "email": frozenset({".eml", ".msg", ".pst", ".ost", ".mbox", ".emlx"}),
    "executable": frozenset({".exe", ".dll", ".sys", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr"}),
    "database": frozenset({".db", ".sqlite", ".sqlite3", ".edb", ".mdb", ".accdb", ".realm"}),
}
_ENTRY_KIND_BY_SUFFIX = {
    suffix: kind for kind, suffixes in reversed(ENTRY_KIND_SUFFIXES.items()) for suffix in suffixes
}


MISSING_ENTRY_MESSAGE = "압축 파일 안에 해당 항목이 없습니다"
DIRECTORY_ENTRY_MESSAGE = "압축 파일 안의 폴더입니다. 폴더 안의 파일을 선택하세요"
ENCRYPTED_ENTRY_MESSAGE = "암호화된 ZIP 항목은 열 수 없습니다(암호 해제는 지원하지 않습니다)"
NESTED_ENTRY_MESSAGE = "압축 파일 안의 압축 파일은 한 단계까지만 엽니다. 안쪽 압축 파일의 항목은 열 수 없습니다"
UNSAFE_NAME_MESSAGE = "상위 경로(..)나 절대 경로가 들어 있는 항목 이름이라 열지 않습니다"
INVALID_ARCHIVE_MESSAGE = "ZIP 형식으로 읽을 수 없는 파일입니다"
DAMAGED_ENTRY_MESSAGE = "압축 항목의 데이터가 손상되어 읽을 수 없습니다"


class ArchiveEntryError(ValueError):
    """An entry request the server refuses; ``status`` is the HTTP status it answers with."""

    def __init__(self, message: str, *, status: int) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True, slots=True)
class ArchiveEntry:
    """One regular, unencrypted member of ``archive_path`` that passed every guard."""

    archive_path: Path
    entry_name: str
    size: int
    compressed_size: int
    modified_at: str

    @property
    def entry_path(self) -> Path:
        return Path(self.entry_name)

    @property
    def name(self) -> str:
        return PurePosixPath(self.entry_name).name

    @property
    def suffix(self) -> str:
        return PurePosixPath(self.entry_name).suffix

    def __str__(self) -> str:
        return f"{self.archive_path}{ARCHIVED_SOURCE_SEPARATOR}{self.entry_name}"


SourceFile = Path | ArchiveEntry


def is_unsafe_entry_name(name: str) -> bool:
    path = PurePosixPath(name.replace("\\", "/"))
    return path.is_absolute() or ".." in path.parts or ":" in (path.parts[0] if path.parts else "")


def compression_ratio(info: zipfile.ZipInfo) -> float:
    return info.file_size / max(info.compress_size, 1)


def refusal_reason(info: zipfile.ZipInfo) -> str | None:
    """Why ``info`` is not served as bytes, or ``None`` when it may be."""
    if info.is_dir():
        return DIRECTORY_ENTRY_MESSAGE
    if info.flag_bits & 0x1:
        return ENCRYPTED_ENTRY_MESSAGE
    if is_unsafe_entry_name(info.filename):
        return UNSAFE_NAME_MESSAGE
    if info.compress_type not in READABLE_ZIP_METHODS:
        return f"지원하지 않는 압축 방식(method {info.compress_type})이라 내용을 열 수 없습니다"
    if info.file_size > ARCHIVE_ENTRY_MAX_BYTES:
        return f"항목 크기({info.file_size:,}바이트)가 미리보기 한도({ARCHIVE_ENTRY_MAX_BYTES // (1024 * 1024)} MB)를 넘습니다"
    if info.file_size > ARCHIVE_ENTRY_RATIO_FLOOR_BYTES and compression_ratio(info) > ARCHIVE_ENTRY_MAX_RATIO:
        return (
            f"압축률이 비정상적으로 높아({compression_ratio(info):,.0f}:1, 한도 {ARCHIVE_ENTRY_MAX_RATIO}:1) "
            "압축 폭탄일 수 있어 열지 않습니다"
        )
    return None


class _ZipMetadataReader:
    """Bound aggregate reads during ZipFile's central-directory load, not member I/O."""

    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream
        self.remaining: int | None = ARCHIVE_METADATA_MAX_BYTES

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._stream.seek(offset, whence)

    def tell(self) -> int:
        return self._stream.tell()

    def seekable(self) -> bool:
        return self._stream.seekable()

    def read(self, size: int = -1) -> bytes:
        remaining = self.remaining
        if remaining is None:
            return self._stream.read(size)
        # WHY: on some ZIP forms the stdlib reads the tail with no explicit size.
        if size > remaining:
            raise self._too_large()
        data = self._stream.read(remaining + 1 if size < 0 else size)
        if len(data) > remaining:
            raise self._too_large()
        self.remaining = remaining - len(data)
        return data

    @staticmethod
    def _too_large() -> ArchiveEntryError:
        return ArchiveEntryError("ZIP 목록 메타데이터가 미리보기 읽기 한도를 초과합니다", status=422)


@contextlib.contextmanager
def open_zip_archive(archive_path: Path) -> Iterator[zipfile.ZipFile]:
    """``archive_path`` opened for reading, with its member list bounded."""
    try:
        with collection_index.open_content(archive_path) as handle:
            source = _ZipMetadataReader(handle)
            with zipfile.ZipFile(source, "r") as archive:
                source.remaining = None
                yield archive
    except ZIP_DIRECTORY_ERRORS as exc:
        raise ArchiveEntryError(INVALID_ARCHIVE_MESSAGE, status=422) from exc


def resolve_archive_entry(archive_path: Path, entry_name: str) -> ArchiveEntry:
    """The member named exactly ``entry_name`` (no case folding, no path joining), guarded."""
    if ARCHIVED_SOURCE_SEPARATOR in entry_name:
        raise ArchiveEntryError(NESTED_ENTRY_MESSAGE, status=422)
    if is_unsafe_entry_name(entry_name):
        raise ArchiveEntryError(UNSAFE_NAME_MESSAGE, status=400)
    with open_zip_archive(archive_path) as archive:
        try:
            _, info = find_zip_entry(archive, entry_name, exact_only=True)
        except KeyError as exc:
            raise ArchiveEntryError(MISSING_ENTRY_MESSAGE, status=404) from exc
        except SourceReadError as exc:
            raise ArchiveEntryError(str(exc), status=422) from exc
    reason = refusal_reason(info)
    if reason is not None:
        raise ArchiveEntryError(reason, status=422)
    return ArchiveEntry(
        archive_path=archive_path,
        entry_name=info.filename,
        size=info.file_size,
        compressed_size=info.compress_size,
        modified_at=zip_datetime_iso(info),
    )


def source_size(source: SourceFile) -> int:
    return source.size if isinstance(source, ArchiveEntry) else source.stat().st_size


@contextlib.contextmanager
def open_source(source: SourceFile) -> Iterator[BinaryIO]:
    """``source``'s bytes for reading: a file as is, an entry decompressed as it is read.

    :mod:`zipfile` stops an entry at its declared size, so a forged header cannot stream more
    than the size the guards approved.
    """
    if isinstance(source, ArchiveEntry):
        with open_zip_archive(source.archive_path) as archive:
            try:
                with archive.open(source.entry_name, "r") as handle:
                    yield handle
            except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, EOFError, NotImplementedError) as exc:
                raise ArchiveEntryError(DAMAGED_ENTRY_MESSAGE, status=422) from exc
    else:
        with source.open("rb") as handle:
            yield handle


def hash_source(source: SourceFile, *, chunk_size: int = 1024 * 1024) -> dict[str, str]:
    hashers = {name: hashlib.new(name) for name in ("md5", "sha1", "sha256")}
    with open_source(source) as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            for hasher in hashers.values():
                hasher.update(chunk)
    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


def entry_image_size(entry: ArchiveEntry) -> dict[str, int]:
    """The member's pixel size from its image header; empty when Pillow is absent or cannot read it."""
    try:
        from PIL import Image, UnidentifiedImageError
    except ModuleNotFoundError:
        return {}
    with open_source(entry) as handle:
        try:
            webp_size = webp_size_from_prefix(handle.read(30))
            if webp_size:
                return {"width": webp_size[0], "height": webp_size[1]}
            with Image.open(handle, formats=PILLOW_HEADER_ONLY_FORMATS) as image:
                return {"width": image.width, "height": image.height}
        except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError):
            return {}


def entry_kind(name: str, *, is_directory: bool) -> str:
    """Rough kind of a member by its name: what the examiner scans the list for.

    The archive is never extracted, so this reads the name only — it says what to look at first,
    not what the bytes are.
    """
    if is_directory:
        return "folder"
    leaf = name.rsplit("/", 1)[-1]
    if leaf in {"", "."}:
        # WHY: PurePosixPath normalises trailing separators and "/." in ZIP member names; keep that edge case.
        leaf = PurePosixPath(name).name
    stem, _, tail = leaf.rpartition(".")
    suffix = f".{tail.lower()}" if stem and tail else ""
    if suffix in NESTED_ARCHIVE_SUFFIXES:
        return "archive"
    return _ENTRY_KIND_BY_SUFFIX.get(suffix, "other")


def list_archive_entries(
    archive_path: Path,
    *,
    offset: int,
    limit: int,
    name_contains: str = "",
    kind: str = "",
) -> dict[str, object]:
    """A page of the archive's members as the console lists them (central directory only).

    ``name`` is the decoded member name, and ``path`` addresses the member by it, as document and mail
    rows do. ``name_contains`` (case-insensitive) and ``kind`` filter the **whole** central directory before
    the page is cut, so a name in a 10,000-member archive is found without paging through it.
    ``kind_counts`` always counts the whole archive, filter or not: that is the "안에 뭐가 있나".
    """
    limit = max(1, min(limit, ARCHIVE_LIST_MAX_ENTRIES))
    with open_zip_archive(archive_path) as archive:
        infos = archive.infolist()
    kind_counts: dict[str, int] = {}
    # WHY: a ZIP made on macOS stores decomposed (NFD) Hangul names; the console sends composed text.
    needle = normalize_nfc(name_contains.strip()).lower()
    wanted = kind.strip().lower()
    matched = 0
    encrypted_count = 0
    entries = []
    # WHY: zipfile owns the ZIP directory list. Keep only the requested page and counters here,
    # not a second collection proportional to the number of archive members.
    for info in infos:
        name, name_encoding = zip_entry_name(info)
        own = entry_kind(name, is_directory=info.is_dir())
        kind_counts[own] = kind_counts.get(own, 0) + 1
        encrypted_count += bool(info.flag_bits & 0x1)
        if (wanted and own != wanted) or (needle and needle not in normalize_nfc(name).lower()):
            continue
        index = matched
        matched += 1
        if not offset <= index < offset + limit:
            continue
        reason = refusal_reason(info)
        entries.append(
            {
                "name": name,
                "name_encoding": name_encoding,
                "path": f"{archive_path}{ARCHIVED_SOURCE_SEPARATOR}{name}",
                "is_directory": info.is_dir(),
                "kind": own,
                "size": info.file_size,
                "compressed_size": info.compress_size,
                "modified_at": zip_datetime_iso(info),
                "modified_at_timezone": ZIP_DOS_TIMEZONE,
                "encrypted": bool(info.flag_bits & 0x1),
                "nested_archive": own == "archive",
                "openable": reason is None,
                "refusal_reason": reason or "",
            }
        )
    # WHY: a ZIP name may repeat on another page. Count only this page's names to bound memory.
    counts = {entry["name"]: 0 for entry in entries if entry["openable"]}
    if counts:
        for info in infos:
            for name in entry_names(info):
                if name in counts:
                    counts[name] += 1
        for entry in entries:
            if counts.get(entry["name"], 0) > 1:
                entry.update(openable=False, refusal_reason=AMBIGUOUS_ENTRY_MESSAGE)
    return {
        "path": str(archive_path),
        "container_type": "zip",
        # `total` is what the list pages through (the filter's result); `archive_total` is the
        # archive itself, so "3개 / 전체 12,044개" can be said.
        "total": matched,
        "archive_total": len(infos),
        "kind_counts": kind_counts,
        "encrypted_count": encrypted_count,
        "name_contains": name_contains,
        "kind": kind,
        "offset": offset,
        "limit": limit,
        "returned": len(entries),
        "has_next": offset + len(entries) < matched,
        "entries": entries,
        "limits": {
            "max_entry_bytes": ARCHIVE_ENTRY_MAX_BYTES,
            "max_compression_ratio": ARCHIVE_ENTRY_MAX_RATIO,
            "ratio_floor_bytes": ARCHIVE_ENTRY_RATIO_FLOOR_BYTES,
            "writes_extracted_files": False,
        },
    }

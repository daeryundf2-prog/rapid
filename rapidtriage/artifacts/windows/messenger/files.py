"""File-system reads for the messenger stores: roots, walks, heads, gzip bodies and versions."""

from __future__ import annotations

import os
import re
import zlib
from collections.abc import Iterable, Iterator
from pathlib import Path

from ..common import isoformat_from_timestamp
from .apps import AppSpec

GZIP_MAGIC = b"\x1f\x8b\x08"
SQLITE_HEADER = b"SQLite format 3\x00"
_APP_VERSION_RE = re.compile(r"^app-(\d+(?:\.\d+){1,3})$", re.IGNORECASE)


def _snapshot_size(path: Path) -> int:
    """Bytes a SQLite snapshot copies: the database plus its journal / WAL / shared-memory sidecars."""
    total = 0
    for candidate in (path, *(path.with_name(path.name + suffix) for suffix in ("-wal", "-journal", "-shm"))):
        try:
            total += candidate.stat().st_size
        except OSError:
            continue
    return total


def _inflate_gzip(view: memoryview, cap: int) -> tuple[bytes, int, bool]:
    """``(body, input bytes consumed, truncated)`` of a gzip stream; concatenated members are read up to ``cap``."""
    out = bytearray()
    offset = 0
    truncated = False
    while True:
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        chunk = view[offset:]
        try:
            piece = inflater.decompress(chunk, cap - len(out))
        except zlib.error:
            if out:
                break  # bytes after a complete member are not gzip: the body ended
            raise
        out += piece
        if not inflater.eof:
            truncated = True  # over the cap, or the stream ends early
            offset += len(chunk) - len(inflater.unconsumed_tail)
            break
        offset += len(chunk) - len(inflater.unused_data)
        if not inflater.unused_data.startswith(GZIP_MAGIC):
            break
        if len(out) >= cap:
            truncated = True
            break
    return bytes(out), offset, truncated


def _existing_roots(user_home: Path, spec: AppSpec) -> list[Path]:
    roots: list[Path] = []
    for parts in spec.roots:
        if any("*" in part for part in parts):
            # Store package folders carry a publisher hash (``FacebookInc.Messenger_<hash>``): glob them.
            try:
                roots.extend(sorted((item for item in user_home.glob("/".join(parts)) if item.is_dir()), key=lambda item: str(item).lower()))
            except OSError:
                pass
            continue
        candidate = user_home.joinpath(*parts)
        try:
            if candidate.is_dir():
                roots.append(candidate)
        except OSError:
            continue
    return roots


def _key_file_presence(root: Path, names: Iterable[str]) -> list[dict[str, object]]:
    """Name, size and mtime of key/config files; the files are never opened (R5 policy: no key reading)."""
    listed: list[dict[str, object]] = []
    for name in names:
        try:
            stat_result = (root / name).stat()
        except OSError:
            listed.append({"name": name, "present": False})
            continue
        listed.append(
            {
                "name": name,
                "present": True,
                "bytes": stat_result.st_size,
                "modified": isoformat_from_timestamp(stat_result.st_mtime),
                "content_read": False,
            }
        )
    return listed


def _glob_dirs(root: Path, pattern: str) -> list[Path]:
    try:
        return sorted((item for item in root.glob(pattern) if item.is_dir()), key=lambda item: str(item).lower())
    except OSError:
        return []


def _glob_files(root: Path, pattern: str, limit: int) -> list[Path]:
    try:
        return sorted((item for item in root.glob(pattern) if item.is_file()), key=lambda item: str(item).lower())[:limit]
    except OSError:
        return []


def _walk_files(root: Path, limit: int) -> Iterator[Path]:
    count = 0
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        # WHY: paths made from ``root`` keep the link rule of the evidence walks, which os.walk does not have.
        base = root / os.path.relpath(directory, root)
        dirnames[:] = sorted((name for name in dirnames if (base / name).is_dir()), key=str.lower)
        for name in sorted(filenames, key=str.lower):
            yield base / name
            count += 1
            if count >= limit:
                return


def _inventory_counts(root: Path, limit: int) -> dict[str, object]:
    count, total, latest = 0, 0, 0.0
    for path in _walk_files(root, limit):
        count += 1
        try:
            stat_result = path.stat()
        except OSError:
            continue
        total += stat_result.st_size
        latest = max(latest, stat_result.st_mtime)
    return {
        "file_count": count,
        "total_bytes": total,
        "truncated": count >= limit,
        "last_modified": isoformat_from_timestamp(latest) if latest else "",
    }


def _app_versions(user_home: Path, spec: AppSpec) -> list[str]:
    versions: list[str] = []
    for parts in spec.version_dirs:
        directory = user_home.joinpath(*parts)
        try:
            children = list(directory.iterdir()) if directory.is_dir() else []
        except OSError:
            children = []
        for child in children:
            match = _APP_VERSION_RE.match(child.name)
            if match and child.is_dir():
                versions.append(match.group(1))
    return sorted(set(versions), key=lambda value: tuple(int(part) for part in value.split(".")), reverse=True)


_SIGNATURES = (
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF8", "gif"),
    (b"%PDF", "pdf"),
    (b"PK\x03\x04", "zip-or-office"),
    (b"\xd0\xcf\x11\xe0", "ole-office"),
    (b"RIFF", "riff"),
    (b"\x1aE\xdf\xa3", "webm-mkv"),
    (b"OggS", "ogg"),
    (b"ID3", "mp3"),
    (b"7z\xbc\xaf", "7z"),
    (b"Rar!", "rar"),
    (b"MZ", "pe-executable"),
)


def _signature(head: bytes) -> str:
    for magic, name in _SIGNATURES:
        if head.startswith(magic):
            return name
    if len(head) >= 12 and head[4:8] == b"ftyp":
        return "mp4-or-heic"
    return "unknown"

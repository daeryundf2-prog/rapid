""".reg export text decoding and key parsing."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import (
    hashed_source_or_refusal,
    parse_hex_bytes,
    unreadable_source_record,
)
from .constants import MAX_EXPORT_BYTES, MAX_EXPORT_VALUE_CHARS
from .rows import DepthStats
from .sources import ExportKeySource
from .values import text

EXPORT_ROOTS: tuple[tuple[str, str, str], ...] = (
    ("hkey_local_machine\\software\\", "SOFTWARE", "HKLM\\SOFTWARE"),
    ("hklm\\software\\", "SOFTWARE", "HKLM\\SOFTWARE"),
    ("hkey_local_machine\\system\\", "SYSTEM", "HKLM\\SYSTEM"),
    ("hklm\\system\\", "SYSTEM", "HKLM\\SYSTEM"),
    ("hkey_current_user\\", "NTUSER", "HKCU"),
    ("hkcu\\", "NTUSER", "HKCU"),
)


def split_export_key(key: str) -> tuple[str, str, str, str] | None:
    """``(hive kind, mount, user SID, root-relative path)`` of an exported key; ``None`` = not decoded here."""
    lowered = key.casefold()
    for prefix, kind, mount in EXPORT_ROOTS:
        if lowered.startswith(prefix):
            return kind, mount, "", key[len(prefix) :]
    for prefix in ("hkey_users\\", "hku\\"):
        if lowered.startswith(prefix):
            rest = key[len(prefix) :]
            sid, _, relative = rest.partition("\\")
            if not sid or sid.casefold().endswith("_classes"):
                return None
            return "NTUSER", f"HKU\\{sid}", sid if sid.upper().startswith("S-1-") else "", relative
    return None


def unescape_reg_string(text: str) -> str:
    """Text of a quoted ``.reg`` name or string: ``\\\\`` is one backslash and ``\\"`` one quote."""
    return re.sub(r'\\([\\"])', r"\1", text)


def decode_export_value(raw: str, *, ansi: bool = False) -> object:
    """A ``.reg`` value literal as the hive reader would decode it (str, int, list, bytes).

    ``ansi``: string octets of a ``REGEDIT4`` file, which are in the ANSI code page instead of UTF-16LE.
    """
    value = raw.strip()
    if value.startswith('"'):
        return unescape_reg_string(value[1:-1] if value.endswith('"') and len(value) >= 2 else value[1:])
    lowered = value.casefold()
    if lowered.startswith("dword:"):
        try:
            return int(value[6:].strip(), 16)
        except ValueError:
            return value
    if lowered.startswith("hex"):
        type_text, _, body = value.partition(":")
        data = parse_hex_bytes(body)
        if not data and body.strip(" ,\\"):
            # WHY: dropping a damaged octet ("1ff") would shift every later byte; the literal is shown instead.
            return value
        value_type = type_text[4:-1] if type_text.casefold().startswith("hex(") else ""
        if ansi and value_type in {"1", "2", "7"}:
            data = data.decode("cp949", errors="replace").encode("utf-16-le")
        if value_type in {"1", "2"}:
            return text(data)
        if value_type == "7":
            even = data[: len(data) - (len(data) % 2)]
            return [item for item in even.decode("utf-16-le", errors="replace").split("\x00") if item]
        if value_type.casefold() == "b" and len(data) >= 8:
            return int.from_bytes(data[:8], "little")
        if value_type == "4" and len(data) >= 4:
            return int.from_bytes(data[:4], "little")
        if value_type == "5" and len(data) >= 4:
            return int.from_bytes(data[:4], "big")
        return data
    return value


def is_cut_string(literal: str) -> bool:
    """A quoted ``.reg`` string without its closing quote: the text goes on in lines that are not read."""
    value = literal.strip()
    body = value[1:].removesuffix('"')
    return value.startswith('"') and (len(value) < 2 or not value.endswith('"') or (len(body) - len(body.rstrip("\\"))) % 2 == 1)


def iter_logical_lines(lines: Sequence[str]) -> Iterable[tuple[int, str | None]]:
    """``(line number, text)`` of a ``.reg`` text with ``\\`` continuation lines joined into their value.

    Parts are collected in a list and joined once (no quadratic re-concatenation). A value whose text
    exceeds :data:`MAX_EXPORT_VALUE_CHARS` is dropped: its text is ``None``. A key or value line ends a
    value cut off in the middle, so a damaged value never takes the next key with it.
    """
    parts: list[str] = []
    parts_chars = 0
    number = 0
    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if parts:
            if not stripped:
                continue  # blank line inside a continued value (CR CR LF line ends)
            if stripped.startswith(("[", '"', "@")):
                yield number - 1, "".join(parts) if parts_chars <= MAX_EXPORT_VALUE_CHARS else None
                parts, parts_chars = [], 0
            else:
                continued = stripped.endswith("\\")
                piece = stripped[:-1] if continued else stripped
                parts_chars += len(piece)
                if parts_chars <= MAX_EXPORT_VALUE_CHARS:
                    parts.append(piece)
                if not continued:
                    yield number, "".join(parts) if parts_chars <= MAX_EXPORT_VALUE_CHARS else None
                    parts, parts_chars = [], 0
                continue
        if stripped.endswith("\\") and "=" in stripped and not stripped.startswith("["):
            parts, parts_chars = [stripped[:-1]], len(stripped) - 1
            continue
        yield number, stripped
    if parts:
        yield number, "".join(parts) if parts_chars <= MAX_EXPORT_VALUE_CHARS else None


def is_ansi_export(lines: Sequence[str]) -> bool:
    """A ``REGEDIT4`` file, whose string octets are in the ANSI code page."""
    return next((line.strip() for line in lines if line.strip()), "") == "REGEDIT4"


def iter_export_keys(
    lines: Sequence[str], stats: DepthStats | None = None
) -> Iterable[tuple[str, dict[str, object], int]]:
    """``(key, decoded values, line number)`` of a ``.reg`` text.

    A value dropped by :func:`iter_logical_lines` is disclosed in ``stats.oversized_values``.
    """
    current = ""
    current_line = 0
    values: dict[str, object] = {}
    ansi = is_ansi_export(lines)
    for number, stripped in iter_logical_lines(lines):
        if stripped is None:
            if stats is not None:
                stats.oversized_values.append(f"{current}:{number}"[:300])
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            if current:
                yield current, values, current_line
            current, current_line, values = stripped[1:-1], number, {}
            if current.startswith("-"):
                current = ""  # deletion entry: no values to decode
            continue
        if not current or "=" not in stripped:
            continue
        if stripped.startswith("@="):
            name, literal = "", stripped[2:]
        elif stripped.startswith('"'):
            match = re.match(r'^"((?:[^"\\]|\\.)*)"=(.*)$', stripped)
            if not match:
                continue
            name, literal = unescape_reg_string(match.group(1)), match.group(2)
        else:
            continue
        if literal.strip() == "-":
            continue
        if stats is not None and is_cut_string(literal):
            stats.cut_values.append(f"{current}:{name}:{number}"[:300])
        values[name] = decode_export_value(literal, ansi=ansi)
    if current:
        yield current, values, current_line


def export_sources(lines: Sequence[str], stats: DepthStats | None = None) -> list[ExportKeySource]:
    sources: dict[tuple[str, str], ExportKeySource] = {}
    for key, values, line in iter_export_keys(lines, stats):
        split = split_export_key(key)
        if split is None:
            continue
        kind, mount, sid, relative = split
        source = sources.get((kind, mount))
        if source is None:
            source = sources[(kind, mount)] = ExportKeySource(kind, mount, sid)
        source.add(relative, values, line)
    return list(sources.values())


def looks_like_utf16(data: bytes) -> str:
    """``"utf-16-le"``/``"utf-16-be"`` when a BOM-less buffer has the NUL pattern of UTF-16 text
    (most odd or even bytes of the first 4 KiB are NUL), else ``""``."""
    sample = data[:4096]
    pairs = len(sample) // 2
    if pairs < 2:
        return ""
    odd_nuls = sum(1 for index in range(1, pairs * 2, 2) if sample[index] == 0)
    even_nuls = sum(1 for index in range(0, pairs * 2, 2) if sample[index] == 0)
    if odd_nuls >= pairs * 0.6 and even_nuls <= pairs * 0.1:
        return "utf-16-le"
    if even_nuls >= pairs * 0.6 and odd_nuls <= pairs * 0.1:
        return "utf-16-be"
    return ""


def decode_export_bytes(data: bytes) -> str:
    """``.reg`` text: UTF-16 only with a BOM or the UTF-16 NUL pattern, then UTF-8, then CP949
    (``REGEDIT4`` ANSI exports of Korean systems). A CP949 file of even length is never read as
    UTF-16 (any even-length buffer decodes as UTF-16 without error)."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    utf16 = looks_like_utf16(data)
    if utf16:
        return data.decode(utf16, errors="replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp949", errors="replace")


def read_export_lines(path: Path) -> list[str]:
    try:
        if path.stat().st_size > MAX_EXPORT_BYTES:
            return []
        data = path.read_bytes()
    except OSError:
        return []
    return decode_export_bytes(data).splitlines()


def read_export_snapshot(path: Path, provider: str) -> tuple[list[str], dict[str, str]] | ArtifactRecord:
    """Decoded lines and the sha256 of one read of a ``.reg`` export (empty when too large), or the
    refusal row ``provider`` emits instead when the file is unreadable or changes during collection.
    """
    try:
        if path.stat().st_size > MAX_EXPORT_BYTES:
            return [], {}
    except OSError as exc:
        return unreadable_source_record(provider, path, exc)
    source = hashed_source_or_refusal(provider, path, algorithms=("sha256",), retain=MAX_EXPORT_BYTES + 1)
    if isinstance(source, ArtifactRecord):
        return source
    data = source.read()
    if len(data) > MAX_EXPORT_BYTES:
        return [], {}
    return decode_export_bytes(data).splitlines(), source.hashes

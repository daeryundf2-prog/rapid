"""Printable string extraction and path, URL and IP pivots from binary evidence."""

from __future__ import annotations

import re

WINDOWS_PATH_RE = re.compile(r"(?i)(?:[a-z]:\\|\\\\|\\device\\)[^\x00\r\n\t\"'<>|]{4,260}")
URL_RE = re.compile(r"(?i)https?://[^\s\x00\"'<>]{4,300}")
IP_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")


def extract_ascii_strings(blob: bytes, *, min_chars: int = 5) -> list[str]:
    """Printable ASCII runs of at least ``min_chars`` bytes.

    The Rust engine (``rapid-memscan``) runs this when it is built; the Python walk below is the
    fallback and stays the contract both must meet (``tests/test_rust_string_extraction.py``).
    """
    if min_chars < 1:
        raise ValueError("min_chars must be positive")
    native = _string_extraction_native()
    if native is not None:
        return native.extract_ascii_strings(blob, min_chars)
    return _extract_ascii_strings_python(blob, min_chars=min_chars)


def _extract_ascii_strings_python(blob: bytes, *, min_chars: int = 5) -> list[str]:
    strings: list[str] = []
    current = bytearray()
    for byte in blob:
        if 32 <= byte <= 126:
            current.append(byte)
            continue
        if len(current) >= min_chars:
            strings.append(current.decode("ascii", errors="ignore"))
        current.clear()
    if len(current) >= min_chars:
        strings.append(current.decode("ascii", errors="ignore"))
    return strings


def extract_utf16_strings(blob: bytes, *, min_chars: int = 4) -> list[str]:
    """Printable UTF-16LE runs at both byte alignments.

    The interpreter version costs ~4.7 s per 4 MiB — WMI repositories (8 MiB), spooler files and
    hiberfil/pagefile residue all go through it — so the Rust engine runs it when it is built.
    """
    if min_chars < 1:
        raise ValueError("min_chars must be positive")
    native = _string_extraction_native()
    if native is not None:
        return native.extract_utf16_strings(blob, min_chars)
    return _extract_utf16_strings_python(blob, min_chars=min_chars)


def _extract_utf16_strings_python(blob: bytes, *, min_chars: int = 4) -> list[str]:
    strings: list[str] = []
    for start in (0, 1):
        current = bytearray()
        for index in range(start, len(blob) - 1, 2):
            value = int.from_bytes(blob[index : index + 2], "little", signed=False)
            if 32 <= value <= 126:
                current.extend(blob[index : index + 2])
                continue
            if len(current) >= min_chars * 2:
                strings.append(current.decode("utf-16le", errors="ignore").strip())
            current.clear()
        if len(current) >= min_chars * 2:
            strings.append(current.decode("utf-16le", errors="ignore").strip())
    return strings


def _string_extraction_native() -> object | None:
    """The Rust engine, or None when it is not built, is stale, or was turned off.

    The same ``RAPIDTRIAGE_MEMSCAN_ENGINE`` switch and staleness checks as the residue scan: a
    build of another contract never loads, and ``=python`` forces the fallback.
    """
    import os

    from ....core import memscan
    from ....core.native_engines import requested_engine

    if requested_engine(os.environ.get(memscan.MEMSCAN_ENGINE_ENV)) == "python":
        return None
    module, _problem = memscan.load_memscan_extension()
    if module is None or not hasattr(module, "extract_utf16_strings"):
        return None
    return module


def unique_strings(values: list[str]) -> list[str]:
    unique: list[str] = []
    seen: set[str] = set()
    for value in values:
        cleaned = " ".join(value.split()).strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        unique.append(cleaned)
        if len(unique) >= 500:
            break
    return unique


def evidence_strings(blob: bytes, *, truncated: bool) -> list[str]:
    """Keep spelling and separators. Do not finalize a run at an artificial byte boundary."""
    strings = []
    for match in re.finditer(rb"[ -~]{5,}", blob):
        if not truncated or match.end() != len(blob):
            strings.append(match.group().decode("ascii"))
    for start in (0, 1):
        text = blob[start:].decode("utf-16le", "replace")
        for match in re.finditer(r"[^\x00-\x1f\x7f\ufffd]{4,}", text):
            if truncated and match.end() == len(text):
                continue
            value = match.group()
            # Misaligned single-byte text can also decode as a run of ideographs.
            if any(" " <= c <= "~" for c in value):
                strings.append(value)
    return list(dict.fromkeys(strings))


def evidence_paths(strings: list[str]) -> list[str]:
    """A closing parenthesis may belong to a file name."""
    return list(dict.fromkeys(m.group() for text in strings for m in WINDOWS_PATH_RE.finditer(text)))

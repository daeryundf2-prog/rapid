"""Identify file content from its leading bytes."""

from __future__ import annotations

import math
import os
import re
from collections.abc import Sequence

from ....core.content_signatures import ARCHIVE_MAGIC_RULES, WINDOWS_PE_KIND
from ....core.native_engines import PYTHON as PYTHON_ENGINE
from ....core.native_engines import requested_engine
from ....core.ntfs_native import ENGINE_ENV as NTFS_ENGINE_ENV
from ....core.ntfs_native import load_native_ntfs_parser

SIGNATURE_SCAN_LIMIT = 4096
FILE_SIGNATURES: tuple[dict[str, object], ...] = (
    {"kind": WINDOWS_PE_KIND, "signature": b"MZ", "expected_extensions": {".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx"}},
    {"kind": "pdf", "signature": b"%PDF", "expected_extensions": {".pdf"}},
    {"kind": "png", "signature": b"\x89PNG\r\n\x1a\n", "expected_extensions": {".png"}},
    {"kind": "jpeg", "signature": b"\xff\xd8\xff", "expected_extensions": {".jpg", ".jpeg", ".jpe"}},
    {"kind": "gif", "signature": (b"GIF87a", b"GIF89a"), "expected_extensions": {".gif"}},
    {"kind": "zip-ooxml", "signature": b"PK\x03\x04", "expected_extensions": {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".odt", ".ods", ".odp"}},
    {"kind": "ole-cfb", "signature": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "expected_extensions": {".doc", ".xls", ".ppt", ".msg", ".oft", ".msi"}},
    {"kind": "rar", "signature": (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00"), "expected_extensions": {".rar"}},
    {"kind": "7zip", "signature": b"7z\xbc\xaf\x27\x1c", "expected_extensions": {".7z"}},
    {"kind": "sqlite", "signature": b"SQLite format 3\x00", "expected_extensions": {".sqlite", ".sqlite3", ".db"}},
)


CONTENT_MAGIC_RULES: tuple[tuple[str, int, tuple[bytes, ...]], ...] = (
    ("windows-prefetch-scca", 4, (b"SCCA",)),
    ("windows-prefetch-mam", 0, (b"MAM\x04", b"MAM\x84")),
    ("windows-shell-link", 0, (b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46",)),
    ("jpeg", 0, (b"\xff\xd8\xff",)),
    ("png", 0, (b"\x89PNG\r\n\x1a\n",)),
    ("gif", 0, (b"GIF87a", b"GIF89a")),
    ("pdf", 0, (b"%PDF",)),
    (WINDOWS_PE_KIND, 0, (b"MZ",)),
    ("ole-cfb", 0, (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",)),
    ("hwp-v3", 0, (b"HWP Document File",)),
    *ARCHIVE_MAGIC_RULES,
    ("sqlite", 0, (b"SQLite format 3\x00",)),
    ("windows-registry-hive", 0, (b"regf",)),
    ("windows-evtx", 0, (b"ElfFile\x00",)),
    ("windows-minidump", 0, (b"MDMP",)),
    ("webp", 8, (b"WEBP",)),
)


_KINDS_WITH_LETTERS = frozenset({WINDOWS_PE_KIND, "windows-registry-hive", "windows-minidump"})
# WHY: File format: the header of a PDF is a line of its own; "%PDF-" alone also stands in scripts and documents about PDF.
PDF_HEADER_LINE = re.compile(rb"%PDF-[12]\.\d[ \t]*[\r\n]")


def is_text_with_a_binary_magic(sample: bytes) -> bool:
    # WHY: File format: a program, a registry hive and a minidump have headers with binary fields, so a text that begins
    # with these letters is none of them.
    return any(sample.startswith(magic) and len(sample) > len(magic) for magic in (b"MZ", b"regf", b"MDMP")) and looks_like_text(sample)


def sniff_content_kind(blob: bytes) -> dict[str, object]:
    """Name the content kind of a file prefix (magic first, then heuristics).

    Shared by the signature scan, Prefetch (``prefetch-invalid-content``) and
    Recent LNK (``recent-shortcut-invalid-content``) so all three report the
    same kind names.
    """
    sample = blob[:SIGNATURE_SCAN_LIMIT]
    length = len(sample)
    if not length:
        return {"kind": "empty", "basis": "heuristic", "signature_hex": "", "entropy": 0.0, "zero_ratio": 0.0}
    zero_ratio = round(sample.count(0) / length, 4)
    text = is_text_with_a_binary_magic(sample)
    for kind, offset, magics in CONTENT_MAGIC_RULES:
        for magic in magics:
            if sample[offset : offset + len(magic)] == magic and not (text and kind in _KINDS_WITH_LETTERS):
                return {
                    "kind": kind,
                    "basis": "magic",
                    "signature_hex": magic.hex(),
                    "entropy": byte_entropy(sample),
                    "zero_ratio": zero_ratio,
                }
    if PDF_HEADER_LINE.search(sample, 0, 1024 + 16):
        # PDF readers accept the header anywhere in the first 1 KiB.
        return {"kind": "pdf", "basis": "magic", "signature_hex": b"%PDF-".hex(), "entropy": byte_entropy(sample), "zero_ratio": zero_ratio}
    entropy = byte_entropy(sample)
    if zero_ratio == 1.0:
        kind = "zero-filled"
    elif zero_ratio >= 0.9:
        kind = "mostly-zero"
    elif looks_like_text(sample):
        kind = "text"
    elif entropy >= 7.2:
        kind = "high-entropy-binary"
    else:
        kind = "binary-unknown"
    return {"kind": kind, "basis": "heuristic", "signature_hex": "", "entropy": entropy, "zero_ratio": zero_ratio}


def byte_entropy(sample: bytes) -> float:
    """Shannon entropy of the sample's byte histogram, rounded to 3 decimals.

    The signature scan calls this for every evidence file, and counting 4 KiB in the interpreter
    was ~0.3-0.43 ms of it, so the Rust engine (``rapid-ntfs``) fills the histogram when it is
    built. **Only** the histogram: the bits are summed here either way, because CPython's ``sum``
    compensates float error from 3.12 on and adds naively on 3.10/3.11 — a Rust-side sum would
    land ~1e-14 away from one of them. Integer counts are exact on every interpreter, so both
    engines round the same number. ``_byte_entropy_python`` is the contract both must meet
    (``tests/test_rust_blob_stats.py``).
    """
    if not sample:
        return 0.0
    native = _blob_stats_native()
    if native is None:
        return _byte_entropy_python(sample)
    return _entropy_of_histogram(native.byte_histogram(sample), len(sample))


def _byte_entropy_python(sample: bytes) -> float:
    if not sample:
        return 0.0
    counts = [0] * 256
    for value in sample:
        counts[value] += 1
    return _entropy_of_histogram(counts, len(sample))


def _entropy_of_histogram(counts: Sequence[int], total: int) -> float:
    """Bits per byte from 256 byte counts; the one place the floats are summed."""
    entropy = -sum((count / total) * math.log2(count / total) for count in counts if count)
    return round(entropy, 3)


def looks_like_text(sample: bytes) -> bool:
    """Whether the prefix reads as text (BOM, UTF-16LE shape, or printable ratio).

    Counting printable bytes in the interpreter was ~0.38 ms per 4 KiB of text, so the Rust engine
    runs it when it is built. An empty sample stays with Python, which raises ``ZeroDivisionError``
    as it always has.
    """
    if sample:
        native = _blob_stats_native()
        if native is not None:
            return native.looks_like_text(sample)
    return _looks_like_text_python(sample)


def _looks_like_text_python(sample: bytes) -> bool:
    if sample.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        return True
    high_bytes = sample[1::2]
    if len(sample) >= 8 and high_bytes.count(0) >= len(high_bytes) * 0.9 and sample[0::2].count(0) < len(high_bytes) * 0.1:
        # UTF-16LE text: the high bytes of ASCII code units are zero.
        return True
    if sample.count(0):
        return False
    printable = sum(1 for value in sample if value in (9, 10, 13) or 32 <= value < 127 or value >= 0x80)
    return printable / len(sample) >= 0.97


def _blob_stats_native() -> object | None:
    """The rapid-ntfs build, or None when it is missing, stale, or turned off.

    Same switch and same staleness checks as the native $MFT/$UsnJrnl parsers:
    ``RAPIDTRIAGE_NTFS_ENGINE=python`` forces the interpreter, and a build of another crate
    version or source digest never loads. ``hasattr`` keeps a build from before 0.1.1 out even if
    the version check were ever relaxed.
    """
    if requested_engine(os.environ.get(NTFS_ENGINE_ENV)) == PYTHON_ENGINE:
        return None
    module, _problem = load_native_ntfs_parser()
    if module is None or not hasattr(module, "byte_histogram"):
        return None
    return module


def detect_file_signature(blob: bytes) -> dict[str, object] | None:
    if is_text_with_a_binary_magic(blob):
        return None
    for entry in FILE_SIGNATURES:
        signatures = entry["signature"]
        signature_list = signatures if isinstance(signatures, tuple) else (signatures,)
        for signature in signature_list:
            if blob.startswith(signature):
                return {
                    "kind": entry["kind"],
                    "signature_hex": signature.hex(),
                    "expected_extensions": entry["expected_extensions"],
                }
    return None

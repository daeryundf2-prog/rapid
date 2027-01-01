"""Carving signatures, header validators, and candidate statuses."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from .. import carving_formats as formats

# Bytes probed at a candidate offset for structural header validation.
HEADER_PROBE_BYTES = 512
# Walker-based signatures first walk this prefix of their carve window; the full window
# (up to max_carve_bytes) is read only when the prefix walk does not reject the candidate.
PREWALK_BYTES = 64 * 1024

STATUS_FOOTER_VALIDATED = "footer-validated"
STATUS_LENGTH_FIELD = "length-field"
STATUS_LENGTH_FIELD_TRUNCATED = "length-field-truncated"
STATUS_BOUNDED_NO_FOOTER = "bounded-no-footer"
STATUS_BOUNDED_HEADER = "bounded-header-candidate"
STATUS_REJECTED = "false-positive-rejected"
# Boundary found by a text heuristic (eml: first NUL byte / next message separator).
STATUS_TEXT_BOUNDARY = formats.STATUS_TEXT_BOUNDARY


class CarvingError(RuntimeError):
    """Raised when bounded carving cannot be completed safely."""


class CarvingSourceChanged(CarvingError):
    """The evidence is not the one the checkpoint describes; nothing is wrong with the checkpoint or the output folder."""

    def __init__(self, message: str, differences: dict[str, object] | None = None) -> None:
        super().__init__(message)
        self.differences = differences or {}


# Validators receive the first HEADER_PROBE_BYTES bytes at the candidate
# offset and return a rejection reason, or None when the structure is
# consistent enough to keep the candidate. Rejected candidates are still
# emitted as ``false-positive-rejected`` rows so the FP decision is
# auditable instead of silent.
def _validate_jpeg(probe: bytes) -> str | None:
    # FF D8 FF <marker>; marker must be a legal JPEG segment marker.
    if len(probe) < 4:
        return "truncated-jpeg-header"
    marker = probe[3]
    if marker in {0x00, 0x01, 0xD8, 0xD9} or 0xE0 <= marker <= 0xEF or 0xC0 <= marker <= 0xFE:
        return None
    return f"invalid-jpeg-marker:0x{marker:02x}"


def _validate_png(probe: bytes) -> str | None:
    # First chunk must be a 13-byte IHDR.
    if len(probe) < 16:
        return "truncated-png-header"
    if probe[8:16] != b"\x00\x00\x00\x0dIHDR":
        return "missing-png-ihdr-chunk"
    return None


def _validate_pdf(probe: bytes) -> str | None:
    if len(probe) < 8:
        return "truncated-pdf-header"
    tail = probe[5:8]
    if not (tail[0:1].isdigit() and tail[1:2] == b"." and tail[2:3].isdigit()):
        return "invalid-pdf-version-marker"
    return None


def _validate_zip(probe: bytes) -> str | None:
    if len(probe) < 10:
        return "truncated-zip-header"
    method = int.from_bytes(probe[8:10], "little")
    # Registered ZIP methods are small integers; arbitrary data matching
    # 'PK\x03\x04' rarely produces a plausible one.
    if method > 99:
        return f"implausible-zip-method:{method}"
    return None


def _sqlite_page_size(probe: bytes) -> int | None:
    if len(probe) < 32:
        return None
    raw = int.from_bytes(probe[16:18], "big")
    size = 65536 if raw == 1 else raw
    if size < 512 or size > 65536 or size & (size - 1):
        return None
    return size


def _validate_sqlite(probe: bytes) -> str | None:
    if len(probe) < 32:
        return "truncated-sqlite-header"
    if _sqlite_page_size(probe) is None:
        return "invalid-sqlite-page-size"
    # File-format write/read versions are 1 (legacy) or 2 (WAL).
    if probe[18] not in (1, 2) or probe[19] not in (1, 2):
        return "invalid-sqlite-format-version"
    # Byte 20 (reserved space) and 21-23 (payload fractions) have fixed ranges.
    if probe[21] != 64 or probe[22] != 32 or probe[23] != 32:
        return "invalid-sqlite-payload-fractions"
    return None


def _sqlite_size_hint(probe: bytes) -> int | None:
    page_size = _sqlite_page_size(probe)
    if page_size is None:
        return None
    page_count = int.from_bytes(probe[28:32], "big")
    # WHY: SQLite file format 1.3.7: the size is valid only when it is non-zero and the change counter (24)
    # equals the version-valid-for number (92); a writer older than 3.7.0 leaves it stale or zero.
    if page_count < 1 or probe[24:28] != probe[92:96]:
        return None
    declared = page_size * page_count
    # The in-header size is only trustworthy when it does not exceed a
    # plausible bound; keep it as a hint, callers still clamp to caps.
    if declared > 64 * 1024 * 1024 * 1024:
        return None
    return declared


def _validate_gif(probe: bytes) -> str | None:
    if len(probe) < 6:
        return "truncated-gif-header"
    if probe[4:6] not in (b"7a", b"9a"):
        return "invalid-gif-version"
    return None


def _validate_7z(probe: bytes) -> str | None:
    if len(probe) < 8:
        return "truncated-7z-header"
    if probe[6] != 0:
        return "invalid-7z-major-version"
    return None


def _validate_rar(probe: bytes) -> str | None:
    if len(probe) < 8:
        return "truncated-rar-header"
    # WHY: the RAR 4 marker is 7 bytes (52 61 72 21 1A 07 00) and the CRC of the archive header follows it;
    # the RAR 5 marker is 8 bytes and ends in 01 00.
    if probe[6] != 0 and probe[6:8] != b"\x01\x00":
        return "invalid-rar-version"
    return None


@dataclass(frozen=True)
class CarvingSignature:
    kind: str
    extension: str
    start: bytes | re.Pattern[bytes]
    end: bytes | None
    include_end: bool = True
    validator: Callable[[bytes], str | None] | None = None
    size_hint: Callable[[bytes], int | None] | None = None
    # R3 (plan r3-os-depth §3.3). ``anchor``: the pattern sits this many bytes after
    # the file start (``ftyp`` at +4). ``probe_bytes``: header bytes the validator
    # sees. ``max_bytes``: the format's own length bound (``max_carve_bytes`` still
    # caps it). ``walker``: carve window -> ``(length, status, boundary method)`` or
    # a rejection reason. ``group``: an accepted candidate claims ``[offset, end)``
    # so later matches of the same group inside it (ZIP members of a docx, MP3
    # frames after an ID3 tag, the ``Received:`` lines of one message) are not
    # separate candidates; ``claims_range=False`` (generic zip) is suppressed by a
    # claim but never claims. ``fallback`` signatures lose ties at the same offset
    # (a docx is not reported as a zip as well).
    anchor: int = 0
    probe_bytes: int = HEADER_PROBE_BYTES
    max_bytes: int | None = None
    walker: Callable[[bytes], tuple[int, str, str] | str] | None = None
    group: str | None = None
    claims_range: bool = True
    fallback: bool = False
    # WHY: bytes in lower case, one of which begins every match of a pattern ``start``: they are searched, the pattern only confirms.
    literals: tuple[bytes, ...] = ()
    rejected_span: Callable[[bytes], int] | None = None
    """Bytes of the probe that a candidate dropped without a row covers for its group (see ``formats.rejected_eml_span``)."""
    minimum_walk_bytes: int = 0


GIB = formats.GIB
MIB = formats.MIB
ZIP_CONTAINER_PROBE_BYTES = 256 * 1024

SIGNATURES: tuple[CarvingSignature, ...] = (
    CarvingSignature("jpeg", ".jpg", b"\xff\xd8\xff", None, validator=_validate_jpeg, walker=formats.walk_jpeg),
    CarvingSignature("png", ".png", b"\x89PNG\r\n\x1a\n", None, validator=_validate_png, walker=formats.walk_png),
    CarvingSignature("pdf", ".pdf", b"%PDF-", None, validator=_validate_pdf, walker=formats.walk_pdf),
    CarvingSignature(
        "zip", ".zip", b"PK\x03\x04", None, validator=_validate_zip, group="zip", claims_range=False, fallback=True
    ),
    CarvingSignature(
        "sqlite",
        ".sqlite",
        b"SQLite format 3\x00",
        None,
        validator=_validate_sqlite,
        size_hint=_sqlite_size_hint,
    ),
    CarvingSignature("gif", ".gif", b"GIF8", None, validator=_validate_gif, walker=formats.walk_gif),
    CarvingSignature("7z", ".7z", b"7z\xbc\xaf\x27\x1c", None, validator=_validate_7z),
    CarvingSignature("rar", ".rar", b"Rar!\x1a\x07", None, validator=_validate_rar),
    # R3: audio/video, Office/HWP, e-mail, executables, event logs (validators: carving_formats).
    CarvingSignature(
        "wav", ".wav", b"RIFF", None, validator=formats.wav_header, walker=formats.walk_wav,
        probe_bytes=12, minimum_walk_bytes=1024, max_bytes=4 * GIB + 8,
    ),
    CarvingSignature(
        "mp3", ".mp3", b"ID3", None, validator=formats.validate_mp3_id3, walker=formats.walk_mp3_id3,
        max_bytes=512 * MIB, group="mp3",
    ),
    *(
        CarvingSignature(
            "mp3", ".mp3", sync, None, validator=formats.validate_mp3_sync, walker=formats.walk_mp3_sync,
            probe_bytes=4, max_bytes=512 * MIB, group="mp3",
        )
        for sync in (b"\xff\xfb", b"\xff\xfa", b"\xff\xf3", b"\xff\xf2")
    ),
    CarvingSignature(
        "m4a", ".m4a", b"ftyp", None, anchor=4, validator=formats.validate_m4a, walker=formats.walk_bmff,
        max_bytes=4 * GIB, group="bmff",
    ),
    CarvingSignature(
        "mp4", ".mp4", b"ftyp", None, anchor=4, validator=formats.validate_mp4, walker=formats.walk_bmff,
        max_bytes=16 * GIB, group="bmff",
    ),
    *(
        CarvingSignature(
            kind, f".{kind}", b"PK\x03\x04", None, validator=formats.zip_container_validator(kind),
            walker=formats.walk_zip_container(kind), probe_bytes=ZIP_CONTAINER_PROBE_BYTES, max_bytes=2 * GIB,
            group="zip",
        )
        for kind in ("docx", "xlsx", "pptx", "hwpx")
    ),
    CarvingSignature(
        "hwp", ".hwp", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", None, validator=formats.validate_cfb,
        walker=formats.walk_hwp, max_bytes=2 * GIB,
    ),
    CarvingSignature(
        "eml", ".eml", formats.EML_START, None, validator=formats.validate_eml_start, walker=formats.walk_eml,
        probe_bytes=formats.EML_HEADER_MAX, max_bytes=64 * MIB, group="eml", literals=formats.EML_START_LITERALS,
        rejected_span=formats.rejected_eml_span,
    ),
    CarvingSignature(
        "pe", ".exe", b"MZ", None, validator=formats.validate_pe, walker=formats.walk_pe,
        probe_bytes=formats.PE_PROBE_BYTES, max_bytes=2 * GIB,
    ),
    CarvingSignature(
        "evtx", ".evtx", b"ElfFile\x00", None, validator=formats.validate_evtx, walker=formats.walk_evtx,
        probe_bytes=formats.EVTX_HEADER_BLOCK, max_bytes=4 * GIB,
    ),
)

# WHY: format: several patterns may share a kind (mp3: ID3 + four frame syncs).
SIGNATURE_KINDS: tuple[str, ...] = tuple(dict.fromkeys(signature.kind for signature in SIGNATURES))

# Where a carved candidate of each signature kind belongs in the evidence tree (plan
# r3-os-depth §3.3 "복구됨(카빙)" family nodes): (artifact kind, artifact_type, Korean family).
CARVED_FAMILIES: dict[str, tuple[str, str, str]] = {
    "jpeg": ("media-image", "media-image", "이미지"),
    "png": ("media-image", "media-image", "이미지"),
    "gif": ("media-image", "media-image", "이미지"),
    "wav": ("media-image", "media-audio", "오디오"),
    "mp3": ("media-image", "media-audio", "오디오"),
    "m4a": ("media-image", "media-audio", "오디오"),
    "mp4": ("media-image", "media-video", "동영상"),
    "pdf": ("generic-documents", "document", "문서"),
    "docx": ("generic-documents", "document", "문서"),
    "xlsx": ("generic-documents", "document", "문서"),
    "pptx": ("generic-documents", "document", "문서"),
    "hwp": ("generic-documents", "document", "문서"),
    "hwpx": ("generic-documents", "document", "문서"),
    "zip": ("generic-documents", "archive-file-inventory", "압축"),
    "7z": ("generic-documents", "archive-file-inventory", "압축"),
    "rar": ("generic-documents", "archive-file-inventory", "압축"),
    "sqlite": ("windows-filesystem", "database-file", "데이터베이스"),
    "eml": ("email", "email-message", "이메일"),
    "pe": ("windows-execution", "executable-file", "실행 파일"),
    "evtx": ("eventlog", "eventlog-file", "이벤트 로그"),
}


def normalize_extensions(extensions: Sequence[str] | None) -> set[str]:
    if not extensions:
        return set()
    return {item.lower() if item.startswith(".") else f".{item.lower()}" for item in extensions}


def _select_signatures(kinds: Sequence[str] | None) -> list[CarvingSignature]:
    if not kinds:
        return list(SIGNATURES)
    wanted = {str(kind).strip().lower() for kind in kinds if str(kind or "").strip()}
    unknown = wanted - set(SIGNATURE_KINDS)
    if unknown:
        raise CarvingError(
            f"unknown signature kinds: {', '.join(sorted(unknown))} "
            f"(supported: {', '.join(SIGNATURE_KINDS)})"
        )
    return [signature for signature in SIGNATURES if signature.kind in wanted]

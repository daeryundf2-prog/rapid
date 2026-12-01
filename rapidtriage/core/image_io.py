"""Unicode-safe OpenCV image reads.

``cv2.imread`` takes a narrow (ANSI) path on Windows and silently returns
``None`` for paths outside the active code page (e.g. Korean file names), so
those images were skipped. Non-ASCII paths are read as bytes and decoded with
``cv2.imdecode``; ASCII paths keep using ``cv2.imread`` unchanged.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

# Pillow plugins evidence images may be opened with (``Image.open(path, formats=...)``): the
# formats Rapid decodes (media DECODABLE_IMAGE_FORMATS; the JPEG opener also yields MPO files).
# A renamed XBM/TGA/PCX/JPEG2000/WMF/EPS file never reaches a plugin Rapid does not need.
PILLOW_HEADER_ONLY_FORMATS = ("JPEG", "PNG", "GIF", "BMP", "TIFF")
PILLOW_OPEN_FORMATS = (*PILLOW_HEADER_ONLY_FORMATS, "WEBP")


def webp_header_size(path: str | Path) -> tuple[int, int] | None:
    """(width, height) of a WebP from its RIFF header (``VP8 ``/``VP8L``/``VP8X``), without Pillow.

    Pillow's WebP plugin builds its decoder when a file is opened, which can commit the whole
    W×H×4 canvas before any size check (a 3 KB lossless 9000×9000 file held ~650 MB), so the size
    of a WebP is read here and Pillow never opens one above the decode ceiling. None when the file
    is not a WebP or its first chunk is not one of the three.
    """
    try:
        with open(path, "rb") as handle:
            return webp_size_from_prefix(handle.read(30))
    except OSError:
        return None


def webp_size_from_prefix(head: bytes) -> tuple[int, int] | None:
    """Read the canvas dimensions from the first 30 bytes of a WebP file or archive member."""
    if len(head) < 30 or head[:4] != b"RIFF" or head[8:12] != b"WEBP":
        return None
    chunk, data = head[12:16], head[20:30]
    if chunk == b"VP8X":  # flags(1) reserved(3) canvas width-1 (24 bits) height-1 (24 bits)
        return 1 + int.from_bytes(data[4:7], "little"), 1 + int.from_bytes(data[7:10], "little")
    if chunk == b"VP8L" and data[0] == 0x2F:  # signature, then 14-bit width-1 and height-1
        bits = int.from_bytes(data[1:5], "little")
        return (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
    if chunk == b"VP8 " and data[3:6] == b"\x9d\x01\x2a":  # frame tag(3) start code(3) w(2) h(2)
        return int.from_bytes(data[6:8], "little") & 0x3FFF, int.from_bytes(data[8:10], "little") & 0x3FFF
    return None


def imread_unicode_safe(cv2_module: Any, path: str | Path, flags: int | None = None) -> Any:
    """``cv2.imread(path, flags)`` that also works for non-ASCII paths."""
    text = str(path)
    args = () if flags is None else (flags,)
    if text.isascii() or not hasattr(cv2_module, "imdecode"):
        return cv2_module.imread(text, *args)
    try:
        import numpy as np

        buffer = np.fromfile(text, dtype=np.uint8)
    except (ImportError, OSError, ValueError):
        return None
    if buffer.size == 0:
        return None
    decode_flags = flags if flags is not None else getattr(cv2_module, "IMREAD_COLOR", 1)
    try:
        return cv2_module.imdecode(buffer, decode_flags)
    except Exception:
        return None

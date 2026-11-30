"""Unicode-safe OpenCV image reads.

``cv2.imread`` takes a narrow (ANSI) path on Windows and silently returns
``None`` for paths outside the active code page (e.g. Korean file names), so
those images were skipped. Non-ASCII paths are read as bytes and decoded with
``cv2.imdecode``; ASCII paths keep using ``cv2.imread`` unchanged.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


def imread_unicode_safe(cv2_module: Any, path: str | Path, flags: int | None = None) -> Any:
    """``cv2.imread(path, flags)`` that also works for non-ASCII paths."""
    text = str(path)
    args = () if flags is None else (flags,)
    if text.isascii() or not hasattr(cv2_module, "imdecode"):
        return cv2_module.imread(text, *args)
    buffer = read_image_buffer(text)
    if buffer is None:
        return None
    decode_flags = flags if flags is not None else getattr(cv2_module, "IMREAD_COLOR", 1)
    try:
        return cv2_module.imdecode(buffer, decode_flags)
    except Exception:
        return None


def read_image_buffer(text: str) -> Any:
    """파일 전체를 cv2.imdecode 가 받는 버퍼로. 못 읽으면 None.

    numpy 가 있으면 ``np.fromfile`` 을 쓴다. 없으면 바이트를 그대로 읽어 돌려준다 —
    OpenCV 의 ``imdecode`` 는 버퍼 프로토콜을 따르는 값을 받으므로 ``bytearray`` 로도
    디코딩된다. numpy 가 없다는 이유로 **한글 이름 사진을 통째로 건너뛰지 않는다.**
    """
    try:
        import numpy as np
    except ImportError:
        try:
            data = Path(text).read_bytes()
        except OSError:
            return None
        return bytearray(data) if data else None
    try:
        buffer = np.fromfile(text, dtype=np.uint8)
    except (OSError, ValueError):
        return None
    return buffer if buffer.size else None

"""A picture that lies inside another evidence file, as in a Windows thumbnail cache, read by its place there."""

from __future__ import annotations

import hashlib
import io

from fastapi import HTTPException
from fastapi.responses import Response

from ...core.archive_entry import SourceFile, open_source
from ...core.image_thumbnail import (
    ThumbnailError,
    ThumbnailTooLargeError,
    jpeg_thumbnail,
)
from .thumbnail import etag_matches

MAX_BYTES = 32 * 1024 * 1024
MEDIA_TYPES = ((b"\x89PNG\r\n\x1a\n", "image/png"), (b"\xff\xd8\xff", "image/jpeg"), (b"BM", "image/bmp"), (b"GIF8", "image/gif"))


def embedded_picture_response(
    source: SourceFile, *, offset: int, length: int, sha256: str, size: int | None, if_none_match: str | None
) -> Response:
    """The picture as a JPEG of at most ``size`` px, or its own bytes without ``size``."""
    try:
        with open_source(source) as handle:
            handle.seek(offset)
            data = handle.read(length)
    except OSError as exc:
        raise HTTPException(status_code=404, detail="그림이 든 파일을 읽지 못했습니다") from exc
    # WHY: evidence: only the bytes that were recorded are shown, not whatever a changed file holds at that place now.
    if hashlib.sha256(data).hexdigest() != sha256.lower():
        raise HTTPException(status_code=409, detail="처리할 때 읽은 그림과 지금 파일의 내용이 다릅니다")
    headers = {"Cache-Control": "private, no-cache", "ETag": f'"{sha256.lower()}-{size or 0}"', "X-Content-Type-Options": "nosniff"}
    if etag_matches(if_none_match, headers["ETag"]):
        return Response(status_code=304, headers=headers)
    media_type = next((media for magic, media in MEDIA_TYPES if data.startswith(magic)), None)
    if media_type is None:
        raise HTTPException(status_code=415, detail="그림 형식이 아닙니다")
    if size is None:
        return Response(content=data, media_type=media_type, headers=headers)
    try:
        return Response(content=jpeg_thumbnail(io.BytesIO(data), size), media_type="image/jpeg", headers=headers)
    except ImportError as exc:
        raise HTTPException(status_code=503, detail="썸네일 꺼짐(Pillow 없음)") from exc
    except ThumbnailTooLargeError as exc:
        raise HTTPException(status_code=413, detail="그림이 너무 큽니다") from exc
    except ThumbnailError as exc:
        raise HTTPException(status_code=415, detail="그림으로 읽지 못했습니다") from exc

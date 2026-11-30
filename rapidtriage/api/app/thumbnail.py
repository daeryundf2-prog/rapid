"""Cached JPEG thumbnails for evidence images (console thumbnail view, plan §9 X6/X16).

The thumbnail is a derived preview only: it is written under the run's output
directory (``<output_dir>/thumbs``), never next to the evidence, and the
original stays the reference for any reportable finding.
"""

from __future__ import annotations

import hashlib
import io
import os
import tempfile
import warnings
from collections.abc import Callable
from pathlib import Path

from fastapi import HTTPException

from ...core.archive_entry import ArchiveEntry, SourceFile, open_source, source_size

THUMBNAIL_DEFAULT_SIZE = 160
THUMBNAIL_MAX_SIZE = 512
THUMBNAIL_MAX_SOURCE_BYTES = 64 * 1024 * 1024
# Decoded-pixel ceiling (decompression-bomb guard); tighter than Pillow's default.
THUMBNAIL_MAX_PIXELS = 64_000_000
THUMBNAIL_JPEG_QUALITY = 82
THUMBNAIL_CACHE_DIRNAME = "thumbs"
# A video's poster frame is taken this far in: the first frames are often black or a title card.
VIDEO_POSTER_AT_SECONDS = 3.0
# Videos are read frame by frame, so the size cap of a still image does not apply to them.
VIDEO_POSTER_MAX_SOURCE_BYTES = 8 * 1024 * 1024 * 1024


def thumbnail_cache_path(output_dir: Path, source_path: Path, size: int) -> Path:
    digest = hashlib.sha256(str(source_path).encode("utf-8", errors="replace")).hexdigest()
    return output_dir / THUMBNAIL_CACHE_DIRNAME / f"{digest}-{size}.jpg"


def _cache_is_fresh(cache_path: Path, source_path: Path) -> bool:
    try:
        return cache_path.is_file() and cache_path.stat().st_mtime >= source_path.stat().st_mtime
    except OSError:
        return False


def render_thumbnail_jpeg(source_path: SourceFile, size: int) -> bytes:
    """Decode ``source_path`` (a file, or a ZIP member read into memory) with Pillow and return a JPEG no larger than ``size`` px on either side."""
    try:
        from PIL import Image, ImageOps, UnidentifiedImageError
    except ModuleNotFoundError as exc:  # Pillow is optional for the server
        raise HTTPException(status_code=503, detail="thumbnail support requires Pillow") from exc

    try:
        source_bytes = source_size(source_path)
    except OSError as exc:
        raise HTTPException(status_code=404, detail="source file is not readable") from exc
    if source_bytes > THUMBNAIL_MAX_SOURCE_BYTES:
        raise HTTPException(status_code=413, detail="source image is too large for a thumbnail")

    if isinstance(source_path, ArchiveEntry):
        with open_source(source_path) as handle:
            image_input: Path | io.BytesIO = io.BytesIO(handle.read())
    else:
        image_input = source_path
    limit = THUMBNAIL_MAX_PIXELS
    if Image.MAX_IMAGE_PIXELS:
        limit = min(limit, int(Image.MAX_IMAGE_PIXELS))
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(image_input) as image:
                width, height = image.size
                if width * height > limit:
                    raise HTTPException(status_code=413, detail="source image has too many pixels for a thumbnail")
                if image.format == "JPEG":
                    image.draft("RGB", (size, size))
                image.load()
                frame = ImageOps.exif_transpose(image) or image
                frame.thumbnail((size, size))
                if frame.mode in ("RGBA", "LA", "P"):
                    rgba = frame.convert("RGBA")
                    canvas = Image.new("RGB", rgba.size, (255, 255, 255))
                    canvas.paste(rgba, mask=rgba.getchannel("A"))
                    frame = canvas
                elif frame.mode != "RGB":
                    frame = frame.convert("RGB")
                out = io.BytesIO()
                frame.save(out, format="JPEG", quality=THUMBNAIL_JPEG_QUALITY, optimize=True)
                return out.getvalue()
    except HTTPException:
        raise
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise HTTPException(status_code=413, detail="source image has too many pixels for a thumbnail") from exc
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError) as exc:
        raise HTTPException(status_code=415, detail="source file could not be decoded as an image") from exc


def render_video_poster_jpeg(source_path: SourceFile, size: int) -> bytes:
    """One frame of a video as a JPEG no larger than ``size`` px, so the gallery can show it.

    The frame is read with OpenCV (the optional ``dashcam`` extra); without it the route says so
    instead of pretending the video has no preview. Only a real file is read: a video inside a ZIP
    would have to be unpacked to a temporary file first, which the viewer does not do.
    """
    if isinstance(source_path, ArchiveEntry):
        raise HTTPException(status_code=415, detail="a video inside an archive has no poster frame")
    try:
        import cv2
    except ModuleNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail="video poster frames require OpenCV (pip install 'rapidtriage[dashcam]')",
        ) from exc
    try:
        from PIL import Image
    except ModuleNotFoundError as exc:
        raise HTTPException(status_code=503, detail="thumbnail support requires Pillow") from exc

    try:
        if source_size(source_path) > VIDEO_POSTER_MAX_SOURCE_BYTES:
            raise HTTPException(status_code=413, detail="source video is too large for a poster frame")
    except OSError as exc:
        raise HTTPException(status_code=404, detail="source file is not readable") from exc

    capture = cv2.VideoCapture(str(source_path))
    try:
        if not capture.isOpened():
            raise HTTPException(status_code=415, detail="source file could not be decoded as a video")
        # Seek a few seconds in, then fall back to the very first frame (a shorter clip, a container
        # whose seek fails): a black opening frame is worth less than no poster at all.
        capture.set(cv2.CAP_PROP_POS_MSEC, VIDEO_POSTER_AT_SECONDS * 1000)
        ok, frame = capture.read()
        if not ok or frame is None:
            capture.set(cv2.CAP_PROP_POS_FRAMES, 0)
            ok, frame = capture.read()
        if not ok or frame is None:
            raise HTTPException(status_code=415, detail="source video has no readable frame")
    finally:
        capture.release()

    # OpenCV hands back BGR; it converts, so this module needs no numpy of its own.
    rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
    height, width = rgb.shape[:2]
    image = Image.frombytes("RGB", (width, height), rgb.tobytes())
    image.thumbnail((size, size))
    out = io.BytesIO()
    image.save(out, format="JPEG", quality=THUMBNAIL_JPEG_QUALITY, optimize=True)
    return out.getvalue()


def cached_thumbnail(
    source_path: Path,
    size: int,
    output_dir: Path | None,
    render: Callable[[SourceFile, int], bytes] = render_thumbnail_jpeg,
) -> tuple[Path | None, bytes | None]:
    """Return ``(cache_path, None)`` for a cached thumbnail, or ``(None, jpeg)`` when no cache dir is usable."""
    if output_dir is not None and output_dir.is_dir():
        cache_path = thumbnail_cache_path(output_dir, source_path, size)
        if _cache_is_fresh(cache_path, source_path):
            return cache_path, None
        data = render(source_path, size)
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            fd, temp_name = tempfile.mkstemp(dir=cache_path.parent, suffix=".tmp")
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.replace(temp_name, cache_path)
            return cache_path, None
        except OSError:
            return None, data
    return None, render(source_path, size)

"""Cached JPEG thumbnails for evidence images (console thumbnail view, plan §9 X6/X16).

The thumbnail is a derived preview only: it is written under the run's output
directory (``<output_dir>/thumbs``), never next to the evidence, and the
original stays the reference for any reportable finding.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import tempfile
import threading
import time
import warnings
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from ...artifacts.media import pillow_8bit_gray
from ...core.archive_entry import ArchiveEntry, SourceFile, open_source, source_size
from ...core.image_io import (
    IMAGE_MAX_PIXELS,
    IMAGE_MAX_SOURCE_BYTES,
    PILLOW_HEADER_ONLY_FORMATS,
    webp_size_from_prefix,
)

THUMBNAIL_DEFAULT_SIZE = 160
THUMBNAIL_MAX_SIZE = 512
THUMBNAIL_MAX_SOURCE_BYTES = IMAGE_MAX_SOURCE_BYTES
# Decoded-pixel ceiling (decompression-bomb guard); tighter than Pillow's default.
THUMBNAIL_MAX_PIXELS = IMAGE_MAX_PIXELS
THUMBNAIL_JPEG_QUALITY = 82
THUMBNAIL_CACHE_DIRNAME = "thumbs"
# A video's poster frame is taken this far in: the first frames are often black or a title card.
VIDEO_POSTER_AT_SECONDS = 3.0
# Videos are read frame by frame, so the size cap of a still image does not apply to them.
VIDEO_POSTER_MAX_SOURCE_BYTES = 8 * 1024 * 1024 * 1024
# Decoded-frame ceiling for a poster: 8K UHD, the largest a phone or camera records.
VIDEO_POSTER_MAX_PIXELS = 7680 * 4320
# Open and read budget for one poster frame (handed to OpenCV's FFmpeg backend, then checked).
VIDEO_POSTER_TIMEOUT_SECONDS = 10.0
# Poster frames decoded at once; each holds a full-size frame while it is shrunk.
VIDEO_POSTER_CONCURRENCY = 2
# How long a poster waits for a decode slot before the route answers "busy".
VIDEO_POSTER_QUEUE_SECONDS = 30.0
_poster_slots = threading.BoundedSemaphore(VIDEO_POSTER_CONCURRENCY)


def source_identity(source_path: SourceFile) -> str:
    """The stat identity of the bytes a thumbnail is derived from; raises ``OSError`` when unreadable.

    Device, inode, size, ``mtime_ns`` and ``ctime_ns`` together: a replaced file gets a new inode and
    an in-place rewrite a new ``ctime``, neither of which ``utime`` can set back. A ZIP member adds
    its own name, sizes and stored time to the archive's identity.
    """
    if isinstance(source_path, ArchiveEntry):
        stat_result = source_path.archive_path.stat()
        member = f"|{source_path.entry_name}|{source_path.size}|{source_path.compressed_size}|{source_path.modified_at}"
    else:
        stat_result = source_path.stat()
        member = ""
    return (
        f"{stat_result.st_dev}:{stat_result.st_ino}:{stat_result.st_size}:"
        f"{stat_result.st_mtime_ns}:{stat_result.st_ctime_ns}{member}"
    )


def thumbnail_etag(source_path: SourceFile, identity: str, size: int) -> str:
    """Strong HTTP validator for one thumbnail of one source identity."""
    material = f"{source_path}\0{identity}\0{size}".encode("utf-8", errors="replace")
    return f'"{hashlib.sha256(material).hexdigest()[:32]}"'


def thumbnail_cache_path(output_dir: Path, source_path: Path, size: int, identity: str) -> Path:
    digest = hashlib.sha256(str(source_path).encode("utf-8", errors="replace")).hexdigest()
    identity_digest = hashlib.sha256(identity.encode("utf-8", errors="replace")).hexdigest()[:16]
    return output_dir / THUMBNAIL_CACHE_DIRNAME / f"{digest}-{identity_digest}-{size}.jpg"


def render_thumbnail_jpeg(source_path: SourceFile, size: int) -> bytes:
    """Decode a file or ZIP member with Pillow and return a JPEG no larger than ``size`` px per side."""
    try:
        from PIL import Image, ImageOps, UnidentifiedImageError
    except ImportError as exc:  # Pillow ships in the [web] extra; an older web-only install lacks it
        raise HTTPException(
            status_code=503,
            detail="썸네일 꺼짐(Pillow 없음): 서버에 pip install 'rapidtriage[web]'로 Pillow를 설치하세요.",
        ) from exc

    try:
        source_bytes = source_size(source_path)
    except OSError as exc:
        raise HTTPException(status_code=404, detail="source file is not readable") from exc
    if source_bytes > THUMBNAIL_MAX_SOURCE_BYTES:
        raise HTTPException(status_code=413, detail="source image is too large for a thumbnail")

    limit = THUMBNAIL_MAX_PIXELS
    if Image.MAX_IMAGE_PIXELS:
        limit = min(limit, int(Image.MAX_IMAGE_PIXELS))
    try:
        with open_source(source_path) as handle, warnings.catch_warnings():
            # Pillow's WebP opener allocates the canvas. Admit that plugin only after reading
            # the dimensions from the same stream that Pillow will rewind and decode.
            webp_size = webp_size_from_prefix(handle.read(30))
            if webp_size and webp_size[0] * webp_size[1] > limit:
                raise HTTPException(status_code=413, detail="source image has too many pixels for a thumbnail")
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(handle, formats=("WEBP",) if webp_size else PILLOW_HEADER_ONLY_FORMATS) as image:
                width, height = image.size
                if width * height > limit:
                    raise HTTPException(status_code=413, detail="source image has too many pixels for a thumbnail")
                if image.format in ("JPEG", "MPO"):
                    with _loaded_jpeg(Image, image, handle, size) as loaded:
                        frame = ImageOps.exif_transpose(loaded)
                else:
                    frame = ImageOps.exif_transpose(pillow_8bit_gray(image))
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


@contextlib.contextmanager
def _loaded_jpeg(image_module: Any, image: Any, handle: Any, size: int) -> Iterator[Any]:
    """``image`` with its pixels read at a reduced scale.

    WHY: a deleted photo is often recovered without its end. With an end marker put behind it the decoder
    gives the part that is there and leaves the rest grey, as every browser shows it."""
    image.draft("RGB", (size, size))
    try:
        image.load()
    except OSError:
        handle.seek(0)
        with image_module.open(io.BytesIO(handle.read() + b"\xff\xd9"), formats=("JPEG",)) as closed:
            closed.draft("RGB", (size, size))
            closed.load()
            yield closed
    else:
        yield image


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

    # One decoded frame is full size (8K: ~100 MB of BGR, plus the decoder's own buffers), so only a
    # few are decoded at once; a gallery asks for six tiles in parallel and more tabs may be open.
    if not _poster_slots.acquire(timeout=VIDEO_POSTER_QUEUE_SECONDS):
        raise HTTPException(status_code=503, detail="video poster frames are busy; try again shortly")
    try:
        frame = _read_poster_frame(cv2, source_path, size)
    finally:
        _poster_slots.release()

    # OpenCV hands back BGR; it converts, so this module needs no numpy of its own. The frame is
    # already tile-sized here, so the swap, the bytes and Pillow each copy kilobytes, not the frame.
    rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
    height, width = rgb.shape[:2]
    image = Image.frombytes("RGB", (width, height), rgb.tobytes())
    out = io.BytesIO()
    image.save(out, format="JPEG", quality=THUMBNAIL_JPEG_QUALITY, optimize=True)
    return out.getvalue()


def _read_poster_frame(cv2: Any, source_path: Path, size: int) -> Any:
    """The poster frame of ``source_path`` already shrunk to fit ``size`` px (BGR, as OpenCV reads it)."""
    timeout_ms = int(VIDEO_POSTER_TIMEOUT_SECONDS * 1000)
    # FFmpeg interrupts an open or a read that takes longer than the budget (a damaged or hostile
    # file that stalls the demuxer), so one poster cannot hold a worker indefinitely. One decoder
    # thread: frame threading keeps a full-size frame per thread (8K, ten cores: 772 → 424 MB peak).
    capture = cv2.VideoCapture(
        str(source_path),
        cv2.CAP_FFMPEG,
        [
            cv2.CAP_PROP_OPEN_TIMEOUT_MSEC,
            timeout_ms,
            cv2.CAP_PROP_READ_TIMEOUT_MSEC,
            timeout_ms,
            cv2.CAP_PROP_N_THREADS,
            1,
        ],
    )
    deadline = time.monotonic() + VIDEO_POSTER_TIMEOUT_SECONDS
    try:
        if not capture.isOpened():
            raise HTTPException(status_code=415, detail="source file could not be decoded as a video")
        # Refused before a frame is decoded: the container states the frame size.
        width = int(capture.get(cv2.CAP_PROP_FRAME_WIDTH) or 0)
        height = int(capture.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0)
        if width * height > VIDEO_POSTER_MAX_PIXELS:
            raise HTTPException(status_code=413, detail="source video frame has too many pixels for a poster frame")
        # Seek a few seconds in, then fall back to the very first frame (a shorter clip, a container
        # whose seek fails): a black opening frame is worth less than no poster at all.
        capture.set(cv2.CAP_PROP_POS_MSEC, VIDEO_POSTER_AT_SECONDS * 1000)
        ok, frame = capture.read()
        if not ok or frame is None:
            if time.monotonic() > deadline:
                raise HTTPException(status_code=504, detail="reading the poster frame timed out")
            capture.set(cv2.CAP_PROP_POS_FRAMES, 0)
            ok, frame = capture.read()
        if not ok or frame is None:
            if time.monotonic() > deadline:
                raise HTTPException(status_code=504, detail="reading the poster frame timed out")
            raise HTTPException(status_code=415, detail="source video has no readable frame")
    finally:
        capture.release()
    height, width = frame.shape[:2]
    if width * height > VIDEO_POSTER_MAX_PIXELS:  # a container that did not state its frame size
        raise HTTPException(status_code=413, detail="source video frame has too many pixels for a poster frame")
    scale = size / max(width, height)
    if scale < 1:
        # INTER_AREA averages the pixels a tile pixel covers (no aliasing); the full frame is
        # dropped as soon as this returns.
        frame = cv2.resize(
            frame,
            (max(1, round(width * scale)), max(1, round(height * scale))),
            interpolation=cv2.INTER_AREA,
        )
    return frame


def cached_thumbnail(
    source_path: Path,
    size: int,
    output_dir: Path | None,
    render: Callable[[SourceFile, int], bytes] = render_thumbnail_jpeg,
    *,
    identity: str,
) -> tuple[Path | None, bytes | None]:
    """Return ``(cache_path, None)`` for a cached thumbnail, or ``(None, jpeg)`` when no cache dir is usable.

    ``identity`` is :func:`source_identity` taken before the source is read, so a file changed during
    the render is cached under its old identity, which no later stat of the new file matches.
    """
    if output_dir is not None and output_dir.is_dir():
        cache_path = thumbnail_cache_path(output_dir, source_path, size, identity)
        if cache_path.is_file():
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

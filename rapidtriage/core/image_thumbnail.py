"""A small JPEG of an evidence image, decoded with Pillow under the size limits of :mod:`.image_io`."""

from __future__ import annotations

import contextlib
import io
import warnings
from collections.abc import Iterator
from pathlib import Path
from typing import Any, BinaryIO

from .image_io import (
    IMAGE_MAX_PIXELS,
    IMAGE_MAX_SOURCE_BYTES,
    PILLOW_HEADER_ONLY_FORMATS,
    pillow_8bit_gray,
    webp_size_from_prefix,
)

JPEG_QUALITY = 82


class ThumbnailError(ValueError):
    """The bytes are no image Pillow decodes."""


class ThumbnailTooLargeError(ThumbnailError):
    """The image has more pixels than may be decoded."""


def jpeg_thumbnail(handle: BinaryIO, size: int, *, max_pixels: int = IMAGE_MAX_PIXELS) -> bytes:
    """The image in ``handle`` as an RGB JPEG no larger than ``size`` px per side (``ImportError`` without Pillow)."""
    from PIL import Image, ImageOps, UnidentifiedImageError

    limit = min(max_pixels, int(Image.MAX_IMAGE_PIXELS)) if Image.MAX_IMAGE_PIXELS else max_pixels
    try:
        with warnings.catch_warnings():
            # WHY: Pillow's WebP opener allocates the canvas, so the format's own header is read first and
            # that plugin is admitted only for a canvas under the pixel limit.
            webp_size = webp_size_from_prefix(handle.read(30))
            if webp_size and webp_size[0] * webp_size[1] > limit:
                raise ThumbnailTooLargeError("too many pixels")
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(handle, formats=("WEBP",) if webp_size else PILLOW_HEADER_ONLY_FORMATS) as image:
                width, height = image.size
                if width * height > limit:
                    raise ThumbnailTooLargeError("too many pixels")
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
                frame.save(out, format="JPEG", quality=JPEG_QUALITY, optimize=True)
                return out.getvalue()
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise ThumbnailTooLargeError("too many pixels") from exc
    except ThumbnailError:
        raise
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError) as exc:
        raise ThumbnailError(str(exc)) from exc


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


def report_picture(path: Path, size: int) -> bytes | None:
    """The thumbnail a report prints beside an image file; ``None`` when it cannot be decoded here."""
    try:
        if path.stat().st_size > IMAGE_MAX_SOURCE_BYTES:
            return None
        with path.open("rb") as handle:
            return jpeg_thumbnail(handle, size)
    except (OSError, ThumbnailError, ImportError):
        return None

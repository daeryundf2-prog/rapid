"""Bounded pixel decoding with OpenCV or Pillow, and the hashes, colours and previews made from the pixels."""

from __future__ import annotations

import base64
import hashlib
import io
import sys
from collections.abc import Mapping
from pathlib import Path

from ...core.image_io import (
    IMAGE_MAX_PIXELS,
    IMAGE_MAX_SOURCE_BYTES,
    PILLOW_HEADER_ONLY_FORMATS,
    PILLOW_OPEN_FORMATS,
    imread_unicode_safe,
    webp_size_from_prefix,
)
from ...core.no_content import EMPTY_FILE_STATUS
from .constants import (
    DECODABLE_IMAGE_FORMATS,
    DECODER_UNAVAILABLE_REASON,
    PIXEL_INTEGRITY_NOT_CHECKED,
    THUMBNAIL_MAX_BYTES,
    THUMBNAIL_MAX_DIMENSION,
)
from .structure import sniff_image_format

try:
    import cv2  # type: ignore[import-not-found]
except ModuleNotFoundError:
    cv2 = None  # type: ignore[assignment]

try:
    from PIL import Image
except ImportError:
    Image = None  # type: ignore[assignment]


def pillow_image():
    """``PIL.Image``, or None while Pillow is not installed.

    Retried on every call while missing: a server started before ``pip install
    'rapidtriage[web]'`` otherwise kept decoding nothing (source-preview
    ``decoded=false``) while ``source-thumbnail``, which imports Pillow per
    request, already answered 200.
    """
    global Image
    if Image is None:
        try:
            from PIL import Image as image_module
        except ImportError:
            return None
        Image = image_module
    return Image


def open_evidence_image(image_module, path):
    """``Image.open`` limited to the formats Rapid decodes (a renamed XBM/TGA/EPS is refused)."""
    return image_module.open(path, formats=PILLOW_OPEN_FORMATS)


def decode_pixel_limit(image_module) -> int:
    """IMAGE_MAX_PIXELS (image_io, shared with the thumbnail endpoint), or Pillow's own
    MAX_IMAGE_PIXELS when lower: a 160 KB palette PNG of 15000×11000 otherwise costs ~1.5 GB
    per decode."""
    limit = IMAGE_MAX_PIXELS
    if image_module.MAX_IMAGE_PIXELS:
        limit = min(limit, int(image_module.MAX_IMAGE_PIXELS))
    return limit


def header_pixel_size(source: Path | bytes) -> tuple[int, int] | None:
    """Dimensions from the file or embedded image header without decoding pixels.

    WebP needs a native header read because Pillow's WebP opener allocates the canvas.
    The other supported formats use their header-only plugin factories.
    """
    try:
        with io.BytesIO(source) if isinstance(source, bytes) else open(source, "rb") as handle:
            prefix = handle.read(30)
            if prefix[:4] == b"RIFF" and prefix[8:12] == b"WEBP":
                return webp_size_from_prefix(prefix)
            image_module = pillow_image()
            if image_module is None or not hasattr(image_module, "OPEN"):
                return None
            filename = str(source) if isinstance(source, Path) else ""
            for format_id in PILLOW_HEADER_ONLY_FORMATS:
                if format_id not in image_module.OPEN:
                    image_module.init()
                factory, accept = image_module.OPEN.get(format_id, (None, None))
                accepted = accept(prefix) if accept else factory is not None
                if factory is None or not accepted or isinstance(accepted, str):
                    continue
                handle.seek(0)
                try:
                    image = factory(handle, filename)
                except Exception:  # not this format after all
                    continue
                return int(image.width), int(image.height)
    except OSError:
        return None
    return None


def pixels_over_ceiling(path: Path, image_module) -> bool:
    """Header says more pixels than decode_pixel_limit: Pillow must not open (or decode) the file."""
    size = header_pixel_size(path)
    return size is not None and size[0] * size[1] > decode_pixel_limit(image_module)


def pixel_limit_reason(size: tuple[int, int] | None) -> str:
    """Why the pixels are not decoded (over decode_pixel_limit); "" within it or when the size is unknown."""
    image_module = pillow_image()
    if size is None:
        return ""
    width, height = size
    limit = decode_pixel_limit(image_module) if image_module is not None else IMAGE_MAX_PIXELS
    if width * height <= limit:
        return ""
    return (
        f"픽셀 수 {width}×{height}가 상한 {limit:,}을 넘어 디코딩하지 않았습니다(메모리 보호). "
        f"{PIXEL_INTEGRITY_NOT_CHECKED}"
    )


def opencv_decode_refusal(path: Path) -> str:
    """Why OpenCV must not decode ``path`` (Korean); "" when it may. ``OSError`` when it cannot be read.

    ``cv2.imread`` picks its decoder from the content bytes, not the extension, and also reads
    Radiance HDR, PFM, PNM and Sun raster, whose size header_pixel_size cannot read (a 5 MB RLE
    HDR named ``.jpg`` decodes to 81M float pixels). Only a DECODABLE_IMAGE_FORMATS file whose
    header size is known and within decode_pixel_limit is decoded (fail closed).
    """
    with open(path, "rb") as handle:
        content_format = sniff_image_format(handle.read(32))
    if content_format not in DECODABLE_IMAGE_FORMATS:
        return (
            f"이미지 형식({content_format or '알 수 없음'})이 디코딩 대상 형식(JPEG·PNG·GIF·BMP·TIFF·WebP)이 아니어서 "
            "디코딩하지 않았습니다(메모리 보호)."
        )
    size = header_pixel_size(path)
    if size is None:
        hint = " Pillow가 없어 크기를 확인할 수 없습니다(pip install 'rapidtriage[web]')." if pillow_image() is None else ""
        return f"이미지 헤더에서 픽셀 크기를 읽지 못해 디코딩하지 않았습니다(메모리 보호).{hint}"
    return pixel_limit_reason(size)


# Pillow modes of 16-bit grayscale. Pillow clips their samples (0-65535) when it converts them to
# 8-bit modes, so they are scaled first (/257, as color_signature scales 16-bit OpenCV arrays).
PILLOW_16_BIT_GRAY_MODES = frozenset({"I;16", "I;16L", "I;16B", "I;16N"})


def pillow_8bit_gray(image):
    """``image`` with 16-bit grayscale samples scaled to 8-bit ``L``; other modes unchanged."""
    if image.mode == "I;16N":
        # Older Pillow clips native-endian samples even on conversion to I.
        mode = "I;16L" if sys.byteorder == "little" else "I;16B"
        image = Image.frombytes(mode, image.size, image.tobytes())
    # Pillow before 10.3 decodes 16-bit grayscale PNGs as I. Other formats can use I
    # for genuine 32-bit samples, so the PNG source determines the scale in this case.
    if image.mode in PILLOW_16_BIT_GRAY_MODES or (image.mode == "I" and image.format == "PNG"):
        return image.convert("I").point(lambda value: value * (1 / 257) + 0.5).convert("L")
    return image


class PillowEncodedBytes:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def tobytes(self) -> bytes:
        return self._data


class PillowMatrix:
    def __init__(self, image) -> None:
        self.image = image

    @property
    def shape(self) -> tuple[int, ...]:
        width, height = self.image.size
        channels = len(self.image.getbands())
        if channels == 1:
            return (height, width)
        return (height, width, channels)

    def tolist(self) -> list[object]:
        width, height = self.image.size
        flattened = getattr(self.image, "get_flattened_data", None)
        pixels = list(flattened() if flattened is not None else self.image.getdata())
        rows: list[object] = []
        for y in range(height):
            start = y * width
            rows.append(list(pixels[start : start + width]))
        return rows

    def grayscale(self) -> PillowMatrix:
        return PillowMatrix(self.image.convert("L"))

    def resized(self, size: tuple[int, int]) -> PillowMatrix:
        # WHY: a digest of the same evidence image must not depend on the installed decoder. BOX averages the covered
        # pixels like OpenCV's INTER_AREA; Pillow would first multiply whole RGBA pixels with their alpha, OpenCV does not.
        bands = [band.resize(size, Image.BOX) for band in self.image.split()]
        return PillowMatrix(Image.merge(self.image.mode, bands))

    def png_bytes(self) -> bytes:
        buffer = io.BytesIO()
        self.image.save(buffer, format="PNG")
        return buffer.getvalue()


class PillowCv2Compat:
    IMREAD_UNCHANGED = -1
    COLOR_BGR2GRAY = 6
    INTER_AREA = 3

    def imread(self, path: str, flags: int = -1):
        image_module = pillow_image()
        if image_module is None:
            return None
        # 머리말이 한도를 넘으면 Pillow 에 열게 하지 않는다(경로가 있을 때만 잴 수 있다).
        if pixels_over_ceiling(Path(path), image_module):
            return None
        return self.open_matrix(path)

    def imdecode_bytes(self, blob: bytes):
        """Pixels from in-memory bytes (``cv2.imdecode`` equivalent for the Pillow fallback)."""
        return self.open_matrix(io.BytesIO(blob))

    def open_matrix(self, source):
        image_module = pillow_image()
        if image_module is None:
            return None
        try:
            with open_evidence_image(image_module, source) as handle:
                image = pillow_8bit_gray(handle)
                if image.mode not in {"L", "RGB", "RGBA"}:
                    image = image.convert("RGBA" if "A" in image.getbands() else "RGB")
                return PillowMatrix(image.copy())
        except OSError:
            return None

    def cvtColor(self, image, code: int):
        if isinstance(image, PillowMatrix) and code == self.COLOR_BGR2GRAY:
            return image.grayscale()
        return image

    def resize(self, image, size: tuple[int, int], interpolation: int = 3):
        _ = interpolation
        if isinstance(image, PillowMatrix):
            return image.resized(size)
        return image

    def imencode(self, extension: str, image) -> tuple[bool, PillowEncodedBytes]:
        if extension.lower() != ".png" or not isinstance(image, PillowMatrix):
            return False, PillowEncodedBytes(b"")
        try:
            return True, PillowEncodedBytes(image.png_bytes())
        except OSError:
            return False, PillowEncodedBytes(b"")


if cv2 is None:
    cv2 = PillowCv2Compat()  # type: ignore[assignment]


def image_header_profile(path: Path, *, source_size: int, capped: bool, load_pixels: bool) -> dict[str, object]:
    """Dimensions (and, with ``load_pixels``, a full decode) of an image within the memory guard.

    Every profile checks the header's pixel count before Pillow opens the file (a small file can
    hold a huge canvas; Pillow's WebP opener commits it on open) and opens only the formats Rapid
    decodes. ``capped`` (the evidence media hash profile) adds the source byte cap and reports
    either limit as ``skipped-too-large``; uncapped (full) keeps ``pixel-limit`` /
    ``pillow-unavailable``.
    """
    profile: dict[str, object] = {
        "decoded": False, "width": None, "height": None, "parse_status": "skipped-dimensions-unverified",
    }
    if capped and source_size > IMAGE_MAX_SOURCE_BYTES:
        profile.update(parse_status="skipped-too-large", reason=f"Source exceeds the {IMAGE_MAX_SOURCE_BYTES} byte limit")
        if size := header_pixel_size(path):
            profile.update(width=size[0], height=size[1])
        return profile
    image_module = pillow_image()
    header_size = header_pixel_size(path)
    pixel_limit = decode_pixel_limit(image_module) if image_module is not None else IMAGE_MAX_PIXELS
    over_limit = "skipped-too-large" if capped else "pixel-limit"
    if header_size is not None:
        width, height = header_size
        profile.update(width=width, height=height)
        if width * height > pixel_limit:
            profile.update(parse_status=over_limit, reason=f"Image header exceeds the {pixel_limit} pixel limit")
            return profile
    if image_module is None:
        if header_size is not None and not load_pixels and image_decoder_available():
            profile["parse_status"] = "header-read"
            return profile
        if not capped:
            profile["parse_status"] = "pillow-unavailable"
        profile.setdefault("reason", "Cannot verify image dimensions because Pillow is not installed")
        return profile
    try:
        with open_evidence_image(image_module, path) as image:
            profile.update(width=int(image.width), height=int(image.height), mode=image.mode)
            if image.width * image.height > pixel_limit:
                profile.update(parse_status=over_limit, reason=f"Image header exceeds the {pixel_limit} pixel limit")
            elif load_pixels:
                image.load()
                profile.update(decoded=True, parse_status="decoded")
            else:
                profile["parse_status"] = "header-read"
    except (image_module.DecompressionBombError, image_module.DecompressionBombWarning):
        profile.update(parse_status=over_limit, reason="Image exceeds the header reader's pixel limit")
    except Exception as exc:  # WHY: An unreadable sidecar does not invalidate the primary video evidence.
        profile.update(parse_status="decode-failed", error=str(exc)[:120])
    return profile


def preview_image_profile(path: Path, *, capped: bool = True) -> dict[str, object]:
    return image_header_profile(path, source_size=path.stat().st_size, capped=capped, load_pixels=True)


def image_decoder_available() -> bool:
    """OpenCV, or Pillow behind the PillowCv2Compat shim (the web-only install)."""
    return not isinstance(cv2, PillowCv2Compat) or pillow_image() is not None


def decode_image(path: Path, content_format: str) -> tuple[object | None, str, str]:
    """Decode pixels by content (not extension); OpenCV first, then Pillow."""
    if content_format not in DECODABLE_IMAGE_FORMATS or not image_decoder_available():
        return None, "", ""
    error = ""
    try:
        image = imread_unicode_safe(cv2, path, cv2.IMREAD_UNCHANGED)
    except Exception as exc:  # decoder errors are recorded, never fatal
        image = None
        error = f"{type(exc).__name__}: {exc}"[:200]
    if image is not None:
        return image, "pillow" if isinstance(cv2, PillowCv2Compat) else "opencv", ""
    if not isinstance(cv2, PillowCv2Compat) and pillow_image() is not None:
        fallback, pillow_error = pillow_decode_as_bgr(path)
        if fallback is not None:
            return fallback, "pillow", ""
        error = error or pillow_error
    return None, "", error or "decoder returned no image"


def decode_image_bytes(blob: bytes, content_format: str) -> tuple[object | None, str, str]:
    """Decode pixels from bytes already in memory; nothing is written to disk.

    Mirrors :func:`decode_image` for payloads carved out of a container (e.g. a
    thumbcache cache entry), where no standalone image file exists on disk.
    """
    if content_format not in DECODABLE_IMAGE_FORMATS:
        return None, "", ""
    if isinstance(cv2, PillowCv2Compat):
        image = cv2.imdecode_bytes(blob)
        if image is not None:
            return image, "pillow", ""
        return None, "", "pillow decoder returned no image"
    error = ""
    try:
        import numpy as np

        image = cv2.imdecode(np.frombuffer(blob, dtype=np.uint8), cv2.IMREAD_UNCHANGED)
    except Exception as exc:  # decoder errors are recorded, never fatal
        image = None
        error = f"{type(exc).__name__}: {exc}"[:200]
    if image is not None:
        return image, "opencv", ""
    if Image is not None:
        pillow_image, pillow_error = pillow_decode_as_bgr(io.BytesIO(blob))
        if pillow_image is not None:
            return pillow_image, "pillow", ""
        error = error or pillow_error
    return None, "", error or "decoder returned no image"


def pillow_decode_as_bgr(source: Path | io.BytesIO) -> tuple[object | None, str]:
    try:
        import numpy as np
    except ImportError:
        return None, "numpy unavailable for Pillow fallback"
    try:
        with open_evidence_image(pillow_image(), source) as handle:
            handle.load()
            image = pillow_8bit_gray(handle)
            bands = image.getbands()
            if "A" in bands:
                mode = "RGBA"
            elif image.mode in {"1", "L"}:
                mode = "L"
            else:
                mode = "RGB"
            array = np.asarray(image.convert(mode))
    except Exception as exc:  # Pillow raises many decoder-specific errors
        return None, f"{type(exc).__name__}: {exc}"[:200]
    if array.ndim == 3 and array.shape[2] == 3:
        array = np.ascontiguousarray(array[:, :, ::-1])
    elif array.ndim == 3 and array.shape[2] == 4:
        array = np.ascontiguousarray(array[:, :, [2, 1, 0, 3]])
    return array, ""


def undecoded_reason(
    content_format: str, structure: Mapping[str, object], error: str, pixel_limit: str = ""
) -> tuple[str, str]:
    if not content_format:
        status = str(structure.get("structure_status") or "")
        if status == EMPTY_FILE_STATUS:
            return EMPTY_FILE_STATUS, "빈 파일(0바이트)입니다."
        if status == "empty-or-unreadable":
            return "empty-or-unreadable", "파일을 읽을 수 없습니다."
        if status == "zero-filled":
            return "empty-or-unreadable", "파일 앞부분이 모두 0입니다(내용을 꺼내지 못한 사본일 수 있음)."
        return "content-not-image", "이미지 확장자이지만 파일 내용이 알려진 이미지 시그니처와 일치하지 않습니다."
    if content_format not in DECODABLE_IMAGE_FORMATS:
        return (
            "decoder-unsupported-format",
            f"{content_format.upper()} 컨테이너는 정상 인식했으나 내장 디코더가 이 형식을 지원하지 않아 픽셀(pHash·썸네일)을 만들지 않았습니다.",
        )
    if pixel_limit:
        return "decoder-pixel-limit", pixel_limit + structure_problem_note(structure)
    if not image_decoder_available():
        return "decoder-unavailable", DECODER_UNAVAILABLE_REASON + structure_problem_note(structure)
    detail = f" ({error})" if error else ""
    return "decode-failed", f"{content_format.upper()} 시그니처는 맞지만 디코더가 픽셀을 복원하지 못했습니다(손상·절단 가능성){detail}."


def structure_problem(structure: Mapping[str, object]) -> str:
    """The container structure scan's finding when it is not a clean parse ("eoi-missing" …), else ""."""
    status = str(structure.get("structure_status") or "")
    return "" if status in {"", "parsed", "not-scanned"} else status


def structure_problem_note(structure: Mapping[str, object]) -> str:
    problem = structure_problem(structure)
    return f" 컨테이너 구조 검사: {problem}(절단·손상 가능성)." if problem else ""


def average_hash(image) -> str:
    grayscale = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY) if len(image.shape) == 3 else image
    resized = cv2.resize(grayscale, (8, 8), interpolation=cv2.INTER_AREA)
    values = matrix_values(resized)
    mean_value = sum(values) / max(len(values), 1)
    bits = "".join("1" if value >= mean_value else "0" for value in values)
    return f"{int(bits, 2):016x}"


COLOR_SIGNATURE_METHOD = "rgb-mean-2x2"


def safe_color_signature(image) -> str:
    try:
        return color_signature(image)
    except Exception:  # a derived hint: never fails the image record
        return ""


def color_signature(image) -> str:
    """Mean R, G, B of each 2×2 quadrant (row-major) as 24 hex digits; "" for non-integer pixels.

    Decoder-independent: OpenCV/Pillow-fallback arrays are BGR(A), PillowMatrix is RGB(A);
    16-bit samples are scaled to 8 bits.
    """
    dtype = getattr(image, "dtype", None)
    scale = 1
    if dtype is not None:
        if dtype.kind not in "ui" or dtype.itemsize > 2:
            return ""
        scale = 257 if dtype.itemsize == 2 else 1
    rgb_order = isinstance(image, PillowMatrix)
    rows = cv2.resize(image, (8, 8), interpolation=cv2.INTER_AREA).tolist()
    sums = [[0, 0, 0] for _ in range(4)]
    counts = [0, 0, 0, 0]
    for y, row in enumerate(rows[:8]):
        for x, pixel in enumerate(ensure_sequence(row)[:8]):
            channels = [int(value) for value in ensure_sequence(pixel)]
            if len(channels) < 3:
                red = green = blue = channels[0]
            elif rgb_order:
                red, green, blue = channels[0], channels[1], channels[2]
            else:
                blue, green, red = channels[0], channels[1], channels[2]
            cell = (y // 4) * 2 + (x // 4)
            for index, value in enumerate((red, green, blue)):
                sums[cell][index] += value
            counts[cell] += 1
    if not all(counts):
        return ""
    return "".join(
        f"{min(255, round(total / count / scale)):02x}" for cell, count in zip(sums, counts) for total in cell
    )


def matrix_values(image) -> list[int]:
    try:
        matrix = image.tolist()
    except Exception:
        matrix = [[image[y][x] for x in range(8)] for y in range(8)]
    return [normalized_pixel_value(value) for row in matrix for value in ensure_sequence(row)]


def ensure_sequence(value) -> list[object]:
    return list(value) if isinstance(value, (list, tuple)) else [value]


def normalized_pixel_value(value) -> int:
    if isinstance(value, (list, tuple)):
        channel_values = [normalized_pixel_value(channel) for channel in value]
        return int(sum(channel_values) / max(len(channel_values), 1))
    return int(value)


def safe_thumbnail_preview(image) -> dict[str, object]:
    try:
        return build_thumbnail_preview(image)
    except Exception as exc:
        return {
            "strategy": "bounded-inline-png",
            "available": False,
            "reason": "opencv-thumbnail-failed",
            "error": str(exc),
        }


def build_thumbnail_preview(image) -> dict[str, object]:
    height, width = image.shape[:2]
    scale = min(1.0, THUMBNAIL_MAX_DIMENSION / max(width, height))
    thumbnail_width = max(1, int(round(width * scale)))
    thumbnail_height = max(1, int(round(height * scale)))
    if scale < 1.0:
        thumbnail = cv2.resize(image, (thumbnail_width, thumbnail_height), interpolation=cv2.INTER_AREA)
    else:
        thumbnail = image
    success, encoded = cv2.imencode(".png", thumbnail)
    if not success:
        return {
            "strategy": "bounded-inline-png",
            "available": False,
            "reason": "opencv-imencode-failed",
        }
    data = encoded.tobytes()
    preview: dict[str, object] = {
        "strategy": "bounded-inline-png",
        "available": True,
        "format": "png",
        "width": int(thumbnail_width),
        "height": int(thumbnail_height),
        "byte_size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    if len(data) <= THUMBNAIL_MAX_BYTES:
        preview["data_uri"] = "data:image/png;base64," + base64.b64encode(data).decode("ascii")
    else:
        preview["available"] = False
        preview["reason"] = "thumbnail-exceeds-inline-limit"
    return preview

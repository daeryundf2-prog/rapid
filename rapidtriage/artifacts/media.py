from __future__ import annotations

import base64
import contextlib
import datetime as dt
import hashlib
import io
import json
import math
import mmap
import os
import re
import struct
import sys
import threading
import time
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import cache
from itertools import islice
from pathlib import Path
from types import ModuleType

from ._shared import changed_source_record, file_signature, unreadable_source_record
from ._walk import sorted_evidence_files

try:
    import cv2  # type: ignore[import-not-found]
except ModuleNotFoundError:
    cv2 = None  # type: ignore[assignment]

try:
    from PIL import Image
except ImportError:
    Image = None  # type: ignore[assignment]

from ..core import mediascan_engine
from ..core.collection_index import (
    ChangedDuringCollectionError,
    native_file_handle,
    read_current_head,
)
from ..core.doc_text import detect_and_decode_text
from ..core.forensic_accuracy import build_accuracy_gate
from ..core.hash_cache import (
    HASH_ALGORITHMS,
    PrefetchedHashes,
    compute_hashes_cached,
    prefetch_hashes,
)
from ..core.image_io import (
    IMAGE_MAX_PIXELS,
    IMAGE_MAX_SOURCE_BYTES,
    PILLOW_HEADER_ONLY_FORMATS,
    PILLOW_OPEN_FORMATS,
    imread_unicode_safe,
    webp_size_from_prefix,
)
from ..core.models import ArtifactRecord
from ..core.native_engines import warn_auto_fallback
from ..core.source_paths import is_folder_sidecar, refused_sidecar_links
from ..core.submission import compute_hashes

SIDECAR_TEXT_MAX_BYTES = 16 * 1024 * 1024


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


PARSER_VERSION = "media-image-v6"  # v6: derived color_signature (rgb-mean-2x2)
# WHY: media checkpoints must refresh WebP evidence decoded without Pillow.
DERIVED_SEMANTICS_VERSION = "media-derived-v3"
IMAGE_EXTENSIONS = {
    ".jpg",
    ".jpeg",
    ".jpe",
    ".jfif",
    ".png",
    ".bmp",
    ".gif",
    ".tif",
    ".tiff",
    ".webp",
    ".heic",
    ".heif",
    ".avif",
}
# R5 L1: Photoshop documents (header / XMP / embedded thumbnail; pixels are not decoded). Kept out of
# IMAGE_EXTENSIONS, which the OCR queue also reads: there is no pixel decoder for them.
PSD_EXTENSIONS = {".psd", ".psb"}
# Extension -> expected content format (compared against the magic-based
# ``sniff_image_format`` result to flag renamed files).
EXTENSION_FORMATS = {
    ".jpg": "jpeg",
    ".jpeg": "jpeg",
    ".jpe": "jpeg",
    ".jfif": "jpeg",
    ".png": "png",
    ".bmp": "bmp",
    ".gif": "gif",
    ".tif": "tiff",
    ".tiff": "tiff",
    ".webp": "webp",
    ".heic": "heic",
    ".heif": "heif",
    ".avif": "avif",
    ".psd": "psd",
    ".psb": "psd",
}
FORMAT_FAMILIES = {"heic": "heif", "heif": "heif"}
# Formats the bundled decoders (OpenCV, Pillow fallback) can turn into pixels.
DECODABLE_IMAGE_FORMATS = {"jpeg", "png", "bmp", "gif", "tiff", "webp"}
PIXEL_INTEGRITY_NOT_CHECKED = "픽셀 무결성(손상 여부)은 검사하지 않았습니다."
# Images read where neither OpenCV nor Pillow is installed (web-only install before Pillow was in
# the [web] extra): metadata only — and pixel integrity unknown, not "undamaged".
DECODER_UNAVAILABLE_REASON = (
    "썸네일 꺼짐(Pillow 없음): 이미지 디코더가 설치되지 않아 픽셀(크기·pHash·썸네일)을 읽지 않았습니다. "
    f"{PIXEL_INTEGRITY_NOT_CHECKED} 설치: pip install 'rapidtriage[web]'"
)
METADATA_ONLY_DECODE_STATUSES = frozenset({"decoder-unsupported-format", "decoder-unavailable", "decoder-pixel-limit"})
# Statuses that never looked at the pixels: a damaged container (structure scan) keeps them unreadable.
PIXELS_NOT_READ_STATUSES = frozenset({"decoder-unavailable", "decoder-pixel-limit"})
HEIC_BRANDS = {"heic", "heix", "hevc", "hevx", "heim", "heis"}
HEIF_GENERIC_BRANDS = {"mif1", "msf1", "mif2"}
AVIF_BRANDS = {"avif", "avis"}
MP4_EPOCH = dt.datetime(1904, 1, 1, tzinfo=dt.timezone.utc)
MP4_MOOV_MAX_BYTES = 64 * 1024 * 1024
MP4_TOP_LEVEL_BOX_LIMIT = 100_000
MP4_BOX_INVENTORY_LIMIT = 40
EXIF_MAX_IFD_ENTRIES = 1024
EXIF_MAX_VALUE_BYTES = 1024 * 1024
HEIF_EXIF_SCAN_BYTES = 8 * 1024 * 1024
TIFF_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}
VIDEO_EXTENSIONS = {".mp4", ".mov", ".avi", ".mkv", ".wmv", ".m4v", ".webm", ".3gp"}
AUDIO_EXTENSIONS = {".wav", ".mp3", ".m4a", ".aac", ".flac", ".ogg", ".wma", ".amr"}
THUMBNAIL_MAX_DIMENSION = 128
THUMBNAIL_MAX_BYTES = 64 * 1024
OCR_SIDECAR_MAX_CHARS = 20_000
TRANSLATION_SIDECAR_MAX_CHARS = 20_000
CODEC_METADATA_SIDECAR_MAX_BYTES = 2 * 1024 * 1024
MEDIA_SUSPICION_PREFIX_BYTES = 2 * 1024 * 1024
MEDIA_SUSPICION_TAIL_BYTES = 512 * 1024
HANGUL_RE = re.compile(r"[\uac00-\ud7a3\u1100-\u11ff\u3130-\u318f]")
EMBEDDED_PAYLOAD_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "zip-local-file-header"),
    (b"Rar!\x1a\x07", "rar-archive-header"),
    (b"7z\xbc\xaf\x27\x1c", "7zip-archive-header"),
    (b"SQLite format 3\x00", "sqlite-database-header"),
    (b"%PDF-", "pdf-header"),
    (b"MZ", "portable-executable-header"),
)
MEDIA_AUTHENTICITY_TEXT_HINTS: tuple[tuple[bytes, str, str], ...] = (
    (b"stable diffusion", "stable-diffusion-metadata", "ai-generation"),
    (b"comfyui", "comfyui-workflow-metadata", "ai-generation"),
    (b"midjourney", "midjourney-metadata", "ai-generation"),
    (b"dall-e", "dall-e-metadata", "ai-generation"),
    (b"generated by ai", "generic-ai-generation-metadata", "ai-generation"),
    (b"civitai", "civitai-metadata", "ai-generation"),
    (b"photoshop", "photoshop-editing-metadata", "editing-tool"),
    (b"lightroom", "lightroom-editing-metadata", "editing-tool"),
    (b"gimp", "gimp-editing-metadata", "editing-tool"),
)
MEDIA_NATIVE_CAPABILITIES = {
    "image_gallery_review_metadata": True,
    "perceptual_hash_similarity_bucket": True,
    "bounded_thumbnail_preview": True,
    "exif_gps_location_profile": True,
    "exif_gps_map_pivot": True,
    "steganography_suspicion_scan": True,
    "media_authenticity_metadata_scan": True,
    "ocr_sidecar_import": True,
    "korean_language_hinting": True,
    "translation_sidecar_import": True,
    "deepfake_detection": False,
    "ml_visual_similarity_clustering": False,
    "native_ocr_execution": False,
    "machine_translation_execution": False,
    "video_audio_inventory": True,
    "transcript_sidecar_import": True,
    "codec_metadata_sidecar_import": True,
    "safe_media_playback": False,
    "waveform_generation": False,
}
MEDIA_REPORT_GRADE_BLOCKERS = [
    "image-similarity-is-perceptual-hash-bucket-not-ml-validated-clustering",
    "ocr-and-translation-sidecars-are-post-acquisition-review-material",
    "native-ocr-and-translation-engine-execution-not-bundled",
    "deepfake-and-sensitive-media-classification-not-implemented",
]
KOREAN_OCR_TRANSLATION_REPORT_GRADE_VALIDATION_PLAN_VERSION = "korean-ocr-translation-report-grade-validation-plan-v1"
KOREAN_OCR_TRANSLATION_REPORT_GRADE_VALIDATION_BLOCKERS = [
    "built-in-korean-ocr-engine-execution-required",
    "machine-translation-worker-required",
    "ocr-engine-version-and-language-pack-log-required",
    "confidence-calibration-corpus-required",
    "certified-translation-or-reviewer-signoff-required",
    "korean-ocr-translation-trusted-review-diff-required",
]
MEDIA_TRUSTED_DIFF_BLOCKERS = {
    56: "image-gallery-trusted-manifest-diff-required",
    58: "ocr-sidecar-trusted-engine-log-diff-required",
    59: "korean-ocr-translation-trusted-review-diff-required",
}
MEDIA_TRUSTED_DIFF_CHECKS = {
    56: "trusted image gallery manifest diff pass",
    58: "trusted OCR engine/sidecar diff pass",
    59: "trusted Korean OCR/translation review diff pass",
}
MEDIA_TRUSTED_TOOLS = {
    "image-gallery-ground-truth",
    "perceptual-hash-manifest",
    "exiftool-json",
    "exiftool-csv",
    "ocr-engine-log",
    "ocr-sidecar-ground-truth",
    "korean-ocr-review",
    "certified-translation-review",
}


def stable_payload_sha256(value: object) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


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
        return PillowMatrix(self.image.resize(size))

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


EVIDENCE_MEDIA_HASH_ALGORITHMS = ("md5", "sha256")
MEDIA_HASH_ALGORITHMS_BY_PROFILE = {"evidence": EVIDENCE_MEDIA_HASH_ALGORITHMS, "full": HASH_ALGORITHMS}
MEDIA_HASH_PROFILES = tuple(MEDIA_HASH_ALGORITHMS_BY_PROFILE)
MEDIA_HASH_WORKERS = 4
AV_EXTENSIONS = VIDEO_EXTENSIONS | AUDIO_EXTENSIONS
MEDIA_EXTENSIONS = IMAGE_EXTENSIONS | PSD_EXTENSIONS | AV_EXTENSIONS


def media_hash_algorithms(path: Path, profile: str) -> tuple[str, ...]:
    if path.suffix.lower() in AUDIO_EXTENSIONS:
        return HASH_ALGORITHMS
    return MEDIA_HASH_ALGORITHMS_BY_PROFILE[profile]


class _MediaHashQueue:
    def __init__(self, pool: ThreadPoolExecutor, profile: str) -> None:
        if profile not in MEDIA_HASH_PROFILES:
            raise ValueError(f"Unknown media hash profile: {profile}")
        self.pool = pool
        self.profile = profile
        # WHY: Windows Path equality folds case even where differently cased evidence files coexist.
        self.jobs: dict[str, PrefetchedHashes | None] = {}

    def hashes(self, path: Path, *, sidecar: bool = False) -> dict[str, str]:
        algorithms = HASH_ALGORITHMS if sidecar else media_hash_algorithms(path, self.profile)
        return compute_hashes_cached(path, algorithms=algorithms, prefetched=self.jobs.get(str(path)))

    def ordered(self, paths: Iterable[Path], posters: set[Path]) -> Iterator[tuple[Path, dict[str, str]]]:
        for path in self.ordered_paths(paths, {str(poster) for poster in posters}):
            yield path, self.hashes(path)

    def ordered_paths(self, paths: Iterable[Path], posters: set[str]) -> Iterator[Path]:
        sources = iter(paths)
        while batch := list(islice(sources, MEDIA_HASH_WORKERS * 8)):
            for path in batch:
                algorithms = HASH_ALGORITHMS if str(path) in posters else media_hash_algorithms(path, self.profile)
                self.jobs[str(path)] = prefetch_hashes(path, self.pool, algorithms)
            yield from batch
            self.jobs.clear()


@contextlib.contextmanager
def _media_hash_queue(profile: str) -> Iterator[_MediaHashQueue]:
    pool = ThreadPoolExecutor(max_workers=MEDIA_HASH_WORKERS)
    try:
        yield _MediaHashQueue(pool, profile)
    finally:
        # WHY: On early close, queued evidence reads would compute digests no caller will consume.
        pool.shutdown(cancel_futures=True)


def iter_media_hashes(
    paths: Iterable[Path], *, media_hash_profile: str = "evidence"
) -> Iterator[tuple[Path, dict[str, str]]]:
    """Read each source once for its digests, yielding in caller order."""
    with _media_hash_queue(media_hash_profile) as queue:
        yield from queue.ordered(paths, set())


class MediaImageProvider:
    collector_kind = "media-image"
    name = "media-image-artifacts"
    description = "Image inventory with dimensions, hashes, perceptual hash, OCR queue hints, and similarity buckets"
    target_platform = "any"

    def __init__(self, media_hash_profile: str = "evidence") -> None:
        if media_hash_profile not in MEDIA_HASH_PROFILES:
            raise ValueError(f"Unknown media hash profile: {media_hash_profile}")
        self.media_hash_profile = media_hash_profile
        self.options_key = f"media-hash-profile={media_hash_profile}"

    def with_options(self, *, media_hash_profile: str) -> MediaImageProvider:
        return MediaImageProvider(media_hash_profile)

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        clear_sibling_stems_cache()  # folder listings never outlive one collection run
        paths = [path for path in sorted_evidence_files(root.absolute()) if path.suffix.lower() in MEDIA_EXTENSIONS]
        if self.media_hash_profile != "full":
            paths.sort(key=lambda path: (str(path).lower(), str(path)))
        # WHY: A poster that also has an image row needs both digest sets from a single read.
        images = {str(path) for path in paths if path.suffix.lower() in IMAGE_EXTENSIONS}
        posters = {
            str(candidate)
            for path in paths if path.suffix.lower() in AV_EXTENSIONS
            for candidate in media_preview_candidates(path) if str(candidate) in images
        }
        with _media_hash_queue(self.media_hash_profile) as queue:
            for path in queue.ordered_paths(paths, posters):
                signature = file_signature(path)
                try:
                    record = self._record(path, queue)
                except ChangedDuringCollectionError:
                    record = changed_source_record(self.name, path)
                except OSError as exc:
                    record = unreadable_source_record(self.name, path, exc)
                else:
                    # WHY: digest, header and pixels come from separate reads of the evidence file; a rewrite in between mixes two versions.
                    if signature != file_signature(path):
                        record = changed_source_record(self.name, path)
                yield record

    def _record(self, path: Path, queue: _MediaHashQueue) -> ArtifactRecord:
        suffix = path.suffix.lower()
        if suffix not in AV_EXTENSIONS:
            return build_image_record(path, hashes=queue.hashes(path), media_hash_profile=self.media_hash_profile)
        return build_media_av_record(
            path,
            media_kind="video" if suffix in VIDEO_EXTENSIONS else "audio",
            # WHY: The listed alias determines digest policy; cache accesses must stay serial.
            source_hashes=lambda _: queue.hashes(path),
            preview_hashes=lambda poster: queue.hashes(poster, sidecar=True),
            media_hash_profile=self.media_hash_profile,
        )


def build_media_av_record(
    path: Path, *, media_kind: str, hashes: dict[str, str] | None = None,
    preview_hashes: Callable[[Path], dict[str, str]] | None = None,
    source_hashes: Callable[[Path], dict[str, str]] = compute_hashes,
    media_hash_profile: str = "full",
) -> ArtifactRecord:
    resolved = path.resolve()
    stat_result = resolved.stat()

    source_sha256 = hashes["sha256"] if hashes is not None else None
    transcript_sidecars = find_transcript_sidecars(resolved, source_sha256=source_sha256, source_hashes=source_hashes)
    transcript_cues = [cue for sidecar in transcript_sidecars for cue in sidecar.get("cue_samples", [])]
    container_profile = media_container_profile(resolved, media_kind=media_kind)
    preview_sidecars = find_media_preview_sidecars(
        resolved, source_sha256=source_sha256, source_hashes=source_hashes,
        preview_hashes=preview_hashes, media_hash_profile=media_hash_profile,
    )
    codec_metadata_sidecars = find_codec_metadata_sidecars(resolved, source_sha256=source_sha256, source_hashes=source_hashes)
    waveform_preview = build_waveform_preview(resolved, container_profile) if media_kind == "audio" else {"status": "not-applicable"}
    details: dict[str, object] = {
        "parser": "media-image",
        "parser_version": PARSER_VERSION,
        "source_path": str(resolved),
        "source_format": resolved.suffix.lower().lstrip("."),
        "source_size": stat_result.st_size,
        "entry_name": resolved.name,
        "media_kind": media_kind,
        "hashes": hashes if hashes is not None else source_hashes(resolved),
        # Host mtime of the acquired copy, not an artifact event (never a timeline time).
        "source_file_mtime": iso_utc_from_epoch(stat_result.st_mtime),
        "parser_confidence": 0.62,
        "parser_confidence_basis": "extension and bounded transcript sidecar inventory",
        "coverage_status": "media-file-inventory",
        "container_profile": container_profile,
        "container_parse_status": container_profile.get("parse_status", "unknown"),
        "reportability": "triage",
        "commercial_grade_ready": False,
        "commercial_gap_ids": ["#57"],
        "media_native_capabilities": dict(MEDIA_NATIVE_CAPABILITIES),
        "transcript_sidecars": transcript_sidecars,
        "transcript_sidecar_count": len(transcript_sidecars),
        "transcript_cue_sample_count": len(transcript_cues),
        "transcript_cue_samples": transcript_cues[:25],
        "preview_sidecars": preview_sidecars,
        "preview_sidecar_count": len(preview_sidecars),
        "codec_metadata_sidecars": codec_metadata_sidecars,
        "codec_metadata_sidecar_count": len(codec_metadata_sidecars),
        **refused_sidecar_details(resolved),
        "codec_metadata_summary": codec_metadata_summary(codec_metadata_sidecars),
        "waveform_preview": waveform_preview,
        "preview_workflow": {
            "safe_playback_status": "not-implemented",
            "waveform_status": waveform_preview.get("status", "not-applicable") if media_kind == "audio" else "not-applicable",
            "thumbnail_status": "sidecar-linked" if preview_sidecars else "not-generated",
            "transcript_cue_review_status": "sidecar-only" if transcript_sidecars else "not-available",
            "codec_metadata_status": "sidecar-linked" if codec_metadata_sidecars else "not-available",
        },
        "validation_required": True,
        "validation_guidance": (
            "Video/audio file is inventoried and transcript/codec metadata sidecars are linked when present. Safe playback, waveform/"
            "thumbnail extraction, codec sandboxing, and transcript cue validation are required before report-grade media claims."
        ),
        "commercial_grade_blockers": [
            "safe-media-playback-sandbox-not-implemented",
            "waveform-thumbnail-generation-not-implemented",
            "transcript-cue-known-answer-validation-required",
            "codec-metadata-sidecar-must-be-provenanced-or-regenerated-by-trusted-tool",
        ],
    }
    details.update(media_container_timestamp_fields(container_profile))
    return ArtifactRecord(
        provider=MediaImageProvider.name,
        artifact_type=f"media-{media_kind}",
        path=str(resolved),
        supported=True,
        details=details,
    )


def media_container_timestamp_fields(container_profile: Mapping[str, object]) -> dict[str, object]:
    """Top-level ``timestamp`` from the container's own clock (mvhd creation)."""
    mvhd = container_profile.get("mvhd_profile")
    if not isinstance(mvhd, Mapping):
        return {}
    fields: dict[str, object] = {}
    creation = str(mvhd.get("creation_time") or "")
    modification = str(mvhd.get("modification_time") or "")
    if creation:
        fields.update(
            {
                "timestamp": creation,
                "timestamp_kind": "mp4-mvhd-creation",
                "timestamp_label": "created",
                "timestamp_timezone": "UTC",
                "timestamp_note": "MP4/MOV mvhd 생성 시각(1904 기준 초, 규격상 UTC). 장치가 현지 시각을 기록했을 수 있어 검증이 필요합니다.",
            }
        )
    if modification:
        fields["container_modified_time"] = modification
    duration = mvhd.get("estimated_duration_seconds")
    if isinstance(duration, (int, float)):
        fields["duration_seconds"] = duration
    return fields


def media_container_profile(path: Path, *, media_kind: str) -> dict[str, object]:
    blob = read_prefix(path, 4096)
    suffix = path.suffix.lower()
    if media_kind == "audio" and blob.startswith(b"RIFF") and blob[8:12] == b"WAVE":
        return wav_container_profile(blob)
    if is_bmff_header(blob):
        return mp4_file_profile(path, media_kind=media_kind)
    return {
        "profile_version": "media-container-profile-v1",
        "media_kind": media_kind,
        "container_hint": suffix.lstrip("."),
        "parse_status": "signature-not-recognized",
        "scan_bytes": len(blob),
    }


def _wav_chunk_offset(blob: bytes, tag: bytes) -> int:
    # WHY: Metadata can contain "data" or "fmt ". RIFF chunks start at even byte offsets.
    offset = 12
    declared = int.from_bytes(blob[4:8], "little")
    # WHY: a recording stopped before finalizing leaves the RIFF size 0; walk the bytes read then.
    end = len(blob) if declared < 4 else min(len(blob), 8 + declared)
    while offset + 8 <= end:
        chunk_id, size = struct.unpack_from("<4sI", blob, offset)
        if chunk_id == tag:
            if tag == b"fmt " and (size < 16 or offset + 24 > end):
                return -1
            return offset
        offset += 8 + size + (size & 1)
    return -1


def wav_container_profile(blob: bytes) -> dict[str, object]:
    profile: dict[str, object] = {
        "profile_version": "media-container-profile-v1",
        "media_kind": "audio",
        "container_hint": "wav",
        "parse_status": "riff-wave-header-parsed",
        "scan_bytes": len(blob),
    }
    fmt_offset = _wav_chunk_offset(blob, b"fmt ")
    data_offset = _wav_chunk_offset(blob, b"data")
    if fmt_offset >= 0:
        audio_format = int.from_bytes(blob[fmt_offset + 8 : fmt_offset + 10], "little", signed=False)
        channels = int.from_bytes(blob[fmt_offset + 10 : fmt_offset + 12], "little", signed=False)
        sample_rate = int.from_bytes(blob[fmt_offset + 12 : fmt_offset + 16], "little", signed=False)
        byte_rate = int.from_bytes(blob[fmt_offset + 16 : fmt_offset + 20], "little", signed=False)
        bits_per_sample = int.from_bytes(blob[fmt_offset + 22 : fmt_offset + 24], "little", signed=False)
        profile.update(
            {
                "audio_format": audio_format,
                "channels": channels,
                "sample_rate": sample_rate,
                "byte_rate": byte_rate,
                "bits_per_sample": bits_per_sample,
            }
        )
    if data_offset >= 0:
        data_size = int.from_bytes(blob[data_offset + 4 : data_offset + 8], "little", signed=False)
        profile["data_size"] = data_size
        byte_rate = profile.get("byte_rate")
        if isinstance(byte_rate, int) and byte_rate > 0:
            profile["estimated_duration_seconds"] = round(data_size / byte_rate, 3)
    return profile


def read_prefix(path: Path, limit: int) -> bytes:
    try:
        return read_current_head(path, limit)
    except OSError:
        return b""


def media_preview_candidates(path: Path) -> Iterator[Path]:
    for suffix in (".jpg", ".jpeg", ".png", ".webp"):
        yield path.with_suffix(path.suffix + suffix)
        yield path.with_suffix(suffix)
        yield path.parent / f"{path.stem}.thumbnail{suffix}"
        yield path.parent / f"{path.stem}.poster{suffix}"


def find_media_preview_sidecars(
    path: Path, *, source_sha256: str | None = None, source_hashes: Callable[[Path], dict[str, str]] = compute_hashes,
    preview_hashes: Callable[[Path], dict[str, str]] | None = None,
    media_hash_profile: str = "full",
) -> list[dict[str, object]]:
    sidecars: list[dict[str, object]] = []
    seen: set[str] = set()
    for candidate in media_preview_candidates(path):
        if str(candidate) in seen or not is_folder_sidecar(candidate, path):
            continue
        seen.add(str(candidate))
        image_profile = preview_image_profile(candidate, capped=media_hash_profile == "evidence")
        sidecars.append(
            {
                "path": str(candidate.resolve()),
                "source_sha256": source_sha256 or source_hashes(path)["sha256"],
                "sidecar_hashes": sidecar_digests(candidate, preview_hashes or compute_hashes),
                "format": candidate.suffix.lower().lstrip("."),
                "size": candidate.stat().st_size,
                "image_profile": image_profile,
                "validation_status": "sidecar-linked-unvalidated",
            }
        )
    return sidecars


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


TRANSCRIPT_SUFFIXES = (".srt", ".vtt", ".txt", ".transcript.txt")
CODEC_METADATA_SUFFIXES = (".ffprobe.json", ".mediainfo.json", ".media.json", ".codec.json")


def av_metadata_candidates(path: Path, suffixes: tuple[str, ...]) -> Iterator[Path]:
    for suffix in suffixes:
        yield path.with_suffix(path.suffix + suffix)
        yield path.with_suffix(suffix)


def media_sidecar_candidates(path: Path) -> Iterator[Path]:
    if path.suffix.lower() in AV_EXTENSIONS:
        yield from media_preview_candidates(path)
        yield from av_metadata_candidates(path, TRANSCRIPT_SUFFIXES)
        yield from av_metadata_candidates(path, CODEC_METADATA_SUFFIXES)
    else:
        yield from ocr_sidecar_candidates(path)
        yield from translation_sidecar_candidates(path)


def find_codec_metadata_sidecars(
    path: Path, *, source_sha256: str | None = None, source_hashes: Callable[[Path], dict[str, str]] = compute_hashes,
) -> list[dict[str, object]]:
    sidecars: list[dict[str, object]] = []
    seen: set[Path] = set()
    for candidate in av_metadata_candidates(path, CODEC_METADATA_SUFFIXES):
        if candidate in seen or not is_folder_sidecar(candidate, path):
            continue
        seen.add(candidate)
        payload, parse_status, error = read_codec_metadata_payload(candidate)
        sidecar: dict[str, object] = {
            "path": str(candidate.resolve()),
            "source_sha256": source_sha256 or source_hashes(path)["sha256"],
            "sidecar_hashes": sidecar_digests(candidate),
            "format": candidate.suffix.lower().lstrip("."),
            "size": candidate.stat().st_size,
            "parse_status": parse_status,
            "validation_status": "sidecar-linked-unvalidated",
            "tool_hint": codec_tool_hint(candidate),
        }
        if error:
            sidecar["error"] = error
        if isinstance(payload, Mapping):
            sidecar["format_profile"] = codec_format_profile(payload)
            sidecar["stream_profiles"] = codec_stream_profiles(payload)
            sidecar["stream_count"] = len(sidecar["stream_profiles"]) if isinstance(sidecar["stream_profiles"], list) else 0
        sidecars.append(sidecar)
    return sidecars


def read_codec_metadata_payload(path: Path) -> tuple[object | None, str, str]:
    try:
        size = path.stat().st_size
    except OSError as exc:
        return None, "stat-failed", str(exc)[:120]
    if size > CODEC_METADATA_SIDECAR_MAX_BYTES:
        return None, "too-large", f"metadata sidecar exceeds {CODEC_METADATA_SIDECAR_MAX_BYTES} bytes"
    try:
        with path.open("rb") as handle:
            payload = json.loads(handle.read().decode("utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError) as exc:
        return None, "parse-failed", str(exc)[:120]
    return payload, "parsed" if isinstance(payload, Mapping) else "unsupported-json-root", ""


def codec_tool_hint(path: Path) -> str:
    name = path.name.lower()
    if "ffprobe" in name:
        return "ffprobe-json"
    if "mediainfo" in name:
        return "mediainfo-json"
    return "generic-codec-json"


def codec_format_profile(payload: Mapping[str, object]) -> dict[str, object]:
    format_row = payload.get("format") if isinstance(payload.get("format"), Mapping) else {}
    duration = parse_float(format_row.get("duration")) if isinstance(format_row, Mapping) else None
    size = parse_int(format_row.get("size")) if isinstance(format_row, Mapping) else None
    bit_rate = parse_int(format_row.get("bit_rate")) if isinstance(format_row, Mapping) else None
    return {
        "filename": str(format_row.get("filename", ""))[:500] if isinstance(format_row, Mapping) else "",
        "format_name": str(format_row.get("format_name", ""))[:120] if isinstance(format_row, Mapping) else "",
        "format_long_name": str(format_row.get("format_long_name", ""))[:180] if isinstance(format_row, Mapping) else "",
        "duration_seconds": duration,
        "size": size,
        "bit_rate": bit_rate,
    }


def codec_stream_profiles(payload: Mapping[str, object], *, limit: int = 20) -> list[dict[str, object]]:
    streams = payload.get("streams")
    if not isinstance(streams, Sequence) or isinstance(streams, (str, bytes, bytearray)):
        return []
    profiles: list[dict[str, object]] = []
    for stream in streams[:limit]:
        if not isinstance(stream, Mapping):
            continue
        profiles.append(
            {
                "index": parse_int(stream.get("index")),
                "codec_type": str(stream.get("codec_type", ""))[:60],
                "codec_name": str(stream.get("codec_name", ""))[:120],
                "codec_long_name": str(stream.get("codec_long_name", ""))[:180],
                "width": parse_int(stream.get("width")),
                "height": parse_int(stream.get("height")),
                "sample_rate": parse_int(stream.get("sample_rate")),
                "channels": parse_int(stream.get("channels")),
                "duration_seconds": parse_float(stream.get("duration")),
                "bit_rate": parse_int(stream.get("bit_rate")),
            }
        )
    return profiles


def codec_metadata_summary(sidecars: Sequence[Mapping[str, object]]) -> dict[str, object]:
    streams: list[Mapping[str, object]] = []
    duration_candidates: list[float] = []
    tool_hints: list[str] = []
    for sidecar in sidecars:
        tool_hint = sidecar.get("tool_hint")
        if isinstance(tool_hint, str) and tool_hint:
            tool_hints.append(tool_hint)
        format_profile = sidecar.get("format_profile") if isinstance(sidecar.get("format_profile"), Mapping) else {}
        duration = format_profile.get("duration_seconds") if isinstance(format_profile, Mapping) else None
        if isinstance(duration, (int, float)):
            duration_candidates.append(float(duration))
        stream_profiles = sidecar.get("stream_profiles")
        if isinstance(stream_profiles, Sequence) and not isinstance(stream_profiles, (str, bytes, bytearray)):
            streams.extend(stream for stream in stream_profiles if isinstance(stream, Mapping))
    video_streams = [stream for stream in streams if stream.get("codec_type") == "video"]
    audio_streams = [stream for stream in streams if stream.get("codec_type") == "audio"]
    return {
        "status": "sidecar-linked" if sidecars else "not-available",
        "sidecar_count": len(sidecars),
        "tool_hints": sorted(set(tool_hints)),
        "duration_seconds": duration_candidates[0] if duration_candidates else None,
        "stream_count": len(streams),
        "video_stream_count": len(video_streams),
        "audio_stream_count": len(audio_streams),
        "primary_video": dict(video_streams[0]) if video_streams else {},
        "primary_audio": dict(audio_streams[0]) if audio_streams else {},
        "validation_status": "sidecar-linked-unvalidated" if sidecars else "not-available",
    }


def parse_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    try:
        return int(value) if isinstance(value, float) else int(str(value).strip())
    # WHY: ffprobe's JSON format can hold Infinity, or a number such as 1e999 that Python reads as infinity.
    except (TypeError, ValueError, OverflowError):
        return None


def parse_float(value: object) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value) if isinstance(value, (int, float)) else float(str(value).strip())
    except (TypeError, ValueError, OverflowError):
        return None
    return round(number, 6) if math.isfinite(number) else None


# ---------------------------------------------------------------------------
# Native (stdlib) container sniffing, JPEG/PNG/WebP/GIF/BMP/HEIF structure,
# TIFF/EXIF IFD walking and ISO-BMFF (MP4/MOV) box parsing. Every offset read
# from the file is bounds-checked against the buffer before it is followed.
# ---------------------------------------------------------------------------


def iso_utc_from_epoch(value: float) -> str:
    try:
        return dt.datetime.fromtimestamp(value, tz=dt.timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return ""


def fourcc_text(raw: bytes) -> str:
    return raw.decode("latin-1")


def parse_ftyp_box(blob: bytes) -> dict[str, object] | None:
    """Parse an ``ftyp`` box at offset 0 honoring its declared size."""
    if len(blob) < 16 or blob[4:8] != b"ftyp":
        return None
    size = int.from_bytes(blob[0:4], "big")
    header = 8
    if size == 1:
        size = int.from_bytes(blob[8:16], "big")
        header = 16
    elif size == 0:
        size = len(blob)
    if size < header + 8:
        return {"status": "truncated-or-invalid", "box_size": size, "major_brand": "", "minor_version": None, "compatible_brands": []}
    end = min(size, len(blob))
    major = fourcc_text(blob[header : header + 4])
    minor = int.from_bytes(blob[header + 4 : header + 8], "big")
    compatible = [fourcc_text(blob[offset : offset + 4]) for offset in range(header + 8, end - 3, 4)]
    return {
        "status": "parsed" if size <= len(blob) else "truncated-in-scan-window",
        "box_size": size,
        "major_brand": major,
        "minor_version": minor,
        "compatible_brands": compatible,
    }


def heif_brand_format(ftyp: Mapping[str, object] | None) -> str:
    if not ftyp:
        return ""
    major = str(ftyp.get("major_brand") or "")
    compatible = [str(item) for item in ftyp.get("compatible_brands") or []]
    if major in AVIF_BRANDS:
        return "avif"
    if major in HEIC_BRANDS:
        return "heic"
    if major in HEIF_GENERIC_BRANDS:
        if any(brand in HEIC_BRANDS for brand in compatible):
            return "heic"
        if any(brand in AVIF_BRANDS for brand in compatible):
            return "avif"
        return "heif"
    if any(brand in HEIC_BRANDS for brand in compatible):
        return "heic"
    if any(brand in AVIF_BRANDS for brand in compatible):
        return "avif"
    return ""


def sniff_image_format(header: bytes) -> str:
    """Content (magic) based image format; ``""`` when not a known image."""
    if header.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if header.startswith(b"RIFF") and header[8:12] == b"WEBP":
        return "webp"
    if header.startswith((b"II*\x00", b"MM\x00*")):
        return "tiff"
    if header.startswith(b"BM") and len(header) >= 26 and header[6:10] == b"\x00\x00\x00\x00":
        return "bmp"
    if header[4:8] == b"ftyp":
        return heif_brand_format(parse_ftyp_box(header))
    if header.startswith(b"8BPS") and header[4:6] in (b"\x00\x01", b"\x00\x02"):
        return "psd"
    return ""


def format_family(name: str) -> str:
    return FORMAT_FAMILIES.get(name, name)


@contextlib.contextmanager
def mapped_file(path: Path) -> Iterator[bytes]:
    """Read-only memory map of ``path`` (``b""`` for empty/unreadable files)."""
    handle = None
    mapped = None
    try:
        try:
            handle = path.open("rb")
            if os.fstat(handle.fileno()).st_size > 0:
                mapped = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
        except (OSError, ValueError):
            mapped = None
        yield mapped if mapped is not None else b""  # type: ignore[misc]
    finally:
        if mapped is not None:
            mapped.close()
        if handle is not None:
            handle.close()


def jpeg_structure(buf: bytes) -> dict[str, object]:
    size = len(buf)
    pos = 2
    exif_range: tuple[int, int] | None = None
    segments: list[str] = []
    end_offset: int | None = None
    status = "eoi-missing"
    while pos + 4 <= size:
        if buf[pos] != 0xFF:
            status = "marker-sync-lost"
            break
        marker = buf[pos + 1]
        if marker == 0xFF:
            pos += 1
            continue
        if marker == 0xD9:
            end_offset = pos + 2
            status = "parsed"
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        length = int.from_bytes(buf[pos + 2 : pos + 4], "big")
        if length < 2 or pos + 2 + length > size:
            status = "segment-truncated"
            break
        if marker == 0xE1 and exif_range is None and buf[pos + 4 : pos + 10] == b"Exif\x00\x00":
            exif_range = (pos + 10, pos + 2 + length)
        if len(segments) < 64:
            segments.append(f"FF{marker:02X}")
        if marker == 0xDA:
            # Entropy-coded data never contains FF D9 (FF is byte-stuffed), so
            # the first FF D9 after the first SOS is the primary image's EOI.
            index = buf.find(b"\xff\xd9", pos + 2 + length)
            if index >= 0:
                end_offset = index + 2
                status = "parsed"
            break
        pos += 2 + length
    return {"status": status, "image_end_offset": end_offset, "exif_range": exif_range, "segments": segments}


def png_structure(buf: bytes) -> dict[str, object]:
    size = len(buf)
    pos = 8
    exif_range: tuple[int, int] | None = None
    end_offset: int | None = None
    status = "iend-missing"
    chunk_count = 0
    while pos + 12 <= size:
        length = int.from_bytes(buf[pos : pos + 4], "big")
        chunk_type = buf[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if chunk_end > size:
            status = "chunk-truncated"
            break
        chunk_count += 1
        if chunk_type == b"eXIf" and exif_range is None:
            exif_range = (pos + 8, pos + 8 + length)
        if chunk_type == b"IEND":
            end_offset = chunk_end
            status = "parsed"
            break
        pos = chunk_end
    return {"status": status, "image_end_offset": end_offset, "exif_range": exif_range, "chunk_count": chunk_count}


def webp_structure(buf: bytes) -> dict[str, object]:
    size = len(buf)
    riff_size = int.from_bytes(buf[4:8], "little") if size >= 8 else 0
    declared_end = riff_size + 8 + (riff_size & 1)
    end = min(size, declared_end)
    pos = 12
    exif_range: tuple[int, int] | None = None
    while pos + 8 <= end:
        chunk_type = buf[pos : pos + 4]
        length = int.from_bytes(buf[pos + 4 : pos + 8], "little")
        data_end = pos + 8 + length
        if data_end > end:
            break
        if chunk_type == b"EXIF" and exif_range is None:
            start = pos + 8
            if buf[start : start + 6] == b"Exif\x00\x00":
                start += 6
            exif_range = (start, data_end)
        pos = data_end + (length & 1)
    status = "parsed" if declared_end <= size else "riff-truncated"
    return {"status": status, "image_end_offset": min(size, declared_end), "exif_range": exif_range}


def gif_structure(buf: bytes) -> dict[str, object]:
    size = len(buf)
    if size < 13:
        return {"status": "header-truncated", "image_end_offset": None, "exif_range": None}
    pos = 13
    flags = buf[10]
    if flags & 0x80:
        pos += 3 * (2 ** ((flags & 0x07) + 1))

    def skip_sub_blocks(offset: int) -> int:
        while offset < size:
            block = buf[offset]
            offset += 1
            if block == 0:
                return offset
            offset += block
        return -1

    frame_count = 0
    while pos < size:
        introducer = buf[pos]
        if introducer == 0x3B:
            return {"status": "parsed", "image_end_offset": pos + 1, "exif_range": None, "frame_count": frame_count}
        if introducer == 0x21 and pos + 2 <= size:
            pos = skip_sub_blocks(pos + 2)
        elif introducer == 0x2C and pos + 10 <= size:
            local_flags = buf[pos + 9]
            pos += 10
            if local_flags & 0x80:
                pos += 3 * (2 ** ((local_flags & 0x07) + 1))
            pos = skip_sub_blocks(pos + 1)
            frame_count += 1
        else:
            return {"status": "block-sync-lost", "image_end_offset": None, "exif_range": None, "frame_count": frame_count}
        if pos < 0:
            break
    return {"status": "trailer-missing", "image_end_offset": None, "exif_range": None, "frame_count": frame_count}


def heif_structure(buf: bytes) -> dict[str, object]:
    size = len(buf)
    boxes = iter_bmff_boxes(buf, 0, size, limit=4096)
    end_offset = None
    status = "parsed"
    if boxes and boxes[-1].get("parse_status") != "bounded":
        status = "box-truncated"
    elif boxes:
        last = boxes[-1]
        end_offset = int(last["offset"]) + int(last["size"])
    exif_range: tuple[int, int] | None = None
    # Exif item payloads start with a 4-byte TIFF-header offset followed by
    # "Exif\0\0" and a TIFF header; locate it by signature inside the meta/mdat.
    limit = min(size, HEIF_EXIF_SCAN_BYTES)
    index = buf.find(b"Exif\x00\x00", 0, limit)
    while index >= 0:
        tiff_start = index + 6
        if buf[tiff_start : tiff_start + 4] in (b"II*\x00", b"MM\x00*"):
            exif_range = (tiff_start, size)
            break
        index = buf.find(b"Exif\x00\x00", index + 1, limit)
    result: dict[str, object] = {
        "status": status,
        "image_end_offset": end_offset,
        "exif_range": exif_range,
        "exif_locator_strategy": "heif-signature-scan",
    }
    result.update(heif_ispe_dimensions(buf, boxes))
    return result


def heif_ispe_dimensions(buf: bytes, boxes: Sequence[Mapping[str, object]]) -> dict[str, object]:
    """Image size from ``meta/iprp/ipco/ispe`` (ImageSpatialExtentsProperty), no decoder needed.

    A HEIC carries one ``ispe`` per item (tiles, thumbnails, the grid/primary image); the
    largest extent is the full image. Returns ``{}`` when no ``ispe`` is present.
    """
    meta = next((box for box in boxes if box.get("type") == "meta" and box.get("parse_status") == "bounded"), None)
    if meta is None:
        return {}
    start = int(meta["payload_offset"]) + 4  # FullBox version/flags
    end = int(meta["offset"]) + int(meta["size"])
    extents: list[tuple[int, int]] = []
    for iprp in iter_bmff_boxes(buf, start, end, limit=256):
        if iprp.get("type") != "iprp" or iprp.get("parse_status") != "bounded":
            continue
        iprp_end = int(iprp["offset"]) + int(iprp["size"])
        for ipco in iter_bmff_boxes(buf, int(iprp["payload_offset"]), iprp_end, limit=256):
            if ipco.get("type") != "ipco" or ipco.get("parse_status") != "bounded":
                continue
            ipco_end = int(ipco["offset"]) + int(ipco["size"])
            for prop in iter_bmff_boxes(buf, int(ipco["payload_offset"]), ipco_end, limit=4096):
                if prop.get("type") != "ispe" or int(prop.get("payload_size") or 0) < 12:
                    continue
                payload = int(prop["payload_offset"]) + 4
                width = int.from_bytes(buf[payload : payload + 4], "big")
                height = int.from_bytes(buf[payload + 4 : payload + 8], "big")
                if width and height:
                    extents.append((width, height))
    if not extents:
        return {}
    width, height = max(extents, key=lambda item: item[0] * item[1])
    return {"ispe_width": width, "ispe_height": height, "ispe_count": len(extents)}


def classify_trailer(buf: bytes, start: int) -> str:
    size = len(buf)
    if start >= size:
        return ""
    if buf[size - 4 : size] == b"SEFT":
        return "samsung-seft"
    head = buf[start : start + 16]
    if head.startswith(b"\xff\xd8\xff"):
        return "appended-jpeg"
    if head.startswith(b"PK\x03\x04"):
        return "zip-local-file-header"
    first = buf[start : min(size, start + 4096)]
    last = buf[max(start, size - 4096) : size]
    if not first.strip(b"\x00") and not last.strip(b"\x00"):
        return "zero-padding"
    return "unknown"


KNOWN_BENIGN_TRAILERS = {"samsung-seft", "appended-jpeg", "zero-padding"}
TRAILER_NOTES = {
    "samsung-seft": "삼성 카메라 SEFT 메타데이터 트레일러(EOI 뒤 부가 데이터)입니다. 이미지 손상이 아닙니다.",
    "appended-jpeg": "EOI 뒤에 JPEG 스트림이 덧붙어 있습니다(MPF 보조 이미지·심도 맵 등). 별도 검토 대상입니다.",
    "zero-padding": "EOI 뒤가 0으로 채워져 있습니다(복구·복사 과정의 패딩 가능성).",
    "zip-local-file-header": "EOI 뒤에 ZIP 헤더가 있습니다. 숨김 데이터 여부를 검토하세요.",
    "unknown": "EOI 뒤에 알 수 없는 데이터가 있습니다. 검토가 필요합니다.",
}


def scan_image_structure(path: Path) -> dict[str, object]:
    """Magic-based format, end-of-image offset, trailer and EXIF block location."""
    result: dict[str, object] = {
        "content_format": "",
        "structure_status": "not-scanned",
        "image_end_offset": None,
        "trailing_data_bytes": 0,
        "trailer_signature": "",
        "exif_locator": "",
        "exif": None,
    }
    with mapped_file(path) as buf:
        size = len(buf)
        result["file_size"] = size
        if not size:
            result["structure_status"] = "empty-or-unreadable"
            return result
        header = bytes(buf[:512])
        content_format = sniff_image_format(header)
        result["content_format"] = content_format
        if header[4:8] == b"ftyp":
            ftyp = parse_ftyp_box(header)
            if ftyp:
                result["ftyp_major_brand"] = ftyp.get("major_brand")
                result["ftyp_compatible_brands"] = ftyp.get("compatible_brands")
        structure: dict[str, object]
        locator = ""
        if content_format == "jpeg":
            structure, locator = jpeg_structure(buf), "jpeg-app1-exif"
        elif content_format == "png":
            structure, locator = png_structure(buf), "png-exif-chunk"
        elif content_format == "webp":
            structure, locator = webp_structure(buf), "webp-exif-chunk"
        elif content_format == "gif":
            structure = gif_structure(buf)
        elif content_format in {"heic", "heif", "avif"}:
            structure, locator = heif_structure(buf), "heif-signature-scan"
        elif content_format == "tiff":
            structure, locator = {"status": "parsed", "image_end_offset": None, "exif_range": (0, size)}, "tiff-header"
        elif content_format == "psd":
            structure, locator = psd_structure(buf), "psd-resource-0x0422"
        elif content_format == "bmp":
            declared = int.from_bytes(header[2:6], "little")
            structure = {
                "status": "parsed" if 26 <= declared <= size else "size-field-mismatch",
                "image_end_offset": declared if 26 <= declared <= size else None,
                "exif_range": None,
            }
        else:
            result["structure_status"] = "content-not-image"
            return result
        result["structure_status"] = structure.get("status")
        for key in ("segments", "chunk_count", "frame_count", "ispe_width", "ispe_height", "ispe_count", "psd"):
            if key in structure:
                result[key] = structure[key]
        end_offset = structure.get("image_end_offset")
        if isinstance(end_offset, int):
            result["image_end_offset"] = end_offset
            trailing = max(0, size - end_offset)
            result["trailing_data_bytes"] = trailing
            if trailing:
                signature = classify_trailer(buf, end_offset)
                result["trailer_signature"] = signature
                result["trailer_note"] = TRAILER_NOTES.get(signature, TRAILER_NOTES["unknown"])
        exif_range = structure.get("exif_range")
        if isinstance(exif_range, tuple):
            result["exif_locator"] = locator
            result["exif"] = parse_tiff_exif(buf, exif_range[0], exif_range[1])
    return result


# --- Photoshop (PSD/PSB) ------------------------------------------------------------------------
# Adobe "Photoshop File Formats Specification": 26-byte header, colour-mode data, image resource
# blocks ("8BIM" + id + Pascal name + size + data, padded to even). Resources read: 0x0424 XMP,
# 0x040C thumbnail (28-byte header + JFIF), 0x0422 EXIF data 1. Pixels are never decoded.
PSD_COLOR_MODES = {0: "Bitmap", 1: "Grayscale", 2: "Indexed", 3: "RGB", 4: "CMYK", 7: "Multichannel", 8: "Duotone", 9: "Lab"}
PSD_RESOURCE_SIGNATURES = (b"8BIM", b"MeSa", b"PHUT", b"AgHg", b"DCSR")
PSD_MAX_RESOURCES = 4096
PSD_MAX_XMP_BYTES = 4 * 1024 * 1024
PSD_MAX_HISTORY = 200
PSD_MAX_ANCESTORS = 50
# XMP text handed to the regex/find walk (a crafted multi-MiB packet must stay linear and bounded).
PSD_MAX_XMP_CHARS = 256 * 1024


def psd_structure(buf: bytes) -> dict[str, object]:
    """Header fields and bounded image-resource scan of a PSD/PSB (``8BPS``)."""
    size = len(buf)
    if size < 26:
        return {"status": "truncated-header", "image_end_offset": None, "exif_range": None, "psd": {"header_valid": False}}
    version, channels, height, width, depth, mode = struct.unpack(">H6xHIIHH", bytes(buf[4:26]))
    psd: dict[str, object] = {
        "header_valid": True,
        "version": version,
        "variant": "psb" if version == 2 else "psd",
        "channels": channels,
        "width": width,
        "height": height,
        "bit_depth": depth,
        "color_mode": PSD_COLOR_MODES.get(mode, f"unknown-{mode}"),
        "color_mode_code": mode,
        "resource_ids": [],
    }
    structure: dict[str, object] = {"status": "parsed", "image_end_offset": None, "exif_range": None, "psd": psd}
    offset = 26
    if offset + 4 > size:
        structure["status"] = "truncated-color-mode"
        return structure
    offset += 4 + int.from_bytes(buf[offset : offset + 4], "big")
    if offset + 4 > size:
        structure["status"] = "truncated-resources"
        return structure
    section_length = int.from_bytes(buf[offset : offset + 4], "big")
    position = offset + 4
    end = min(size, position + section_length)
    if position + section_length > size:
        structure["status"] = "truncated-resources"
    resource_ids: list[int] = []
    while position + 12 <= end and len(resource_ids) < PSD_MAX_RESOURCES:
        if bytes(buf[position : position + 4]) not in PSD_RESOURCE_SIGNATURES:
            structure["status"] = "resource-signature-mismatch"
            break
        resource_id = int.from_bytes(buf[position + 4 : position + 6], "big")
        name_length = buf[position + 6]
        name_total = 1 + name_length + ((1 + name_length) % 2)
        data_size_at = position + 6 + name_total
        if data_size_at + 4 > end:
            structure["status"] = "truncated-resources"
            break
        data_size = int.from_bytes(buf[data_size_at : data_size_at + 4], "big")
        data_start = data_size_at + 4
        data_end = data_start + data_size
        if data_end > end:
            structure["status"] = "truncated-resources"
            break
        resource_ids.append(resource_id)
        if resource_id == 0x0424 and data_size <= PSD_MAX_XMP_BYTES:
            psd["xmp"] = parse_psd_xmp(bytes(buf[data_start:data_end]).decode("utf-8", errors="replace"))
        elif resource_id == 0x040C and data_size > 28:
            psd["thumbnail"] = psd_thumbnail(bytes(buf[data_start : min(data_end, data_start + 28 + THUMBNAIL_MAX_BYTES + 1)]), data_size)
        elif resource_id == 0x0422 and data_size > 8:
            structure["exif_range"] = (data_start, data_end)
        position = data_end + (data_size % 2)
    psd["resource_ids"] = [f"0x{item:04X}" for item in resource_ids[:200]]
    psd["resource_count"] = len(resource_ids)
    return structure


def psd_thumbnail(data: bytes, declared_size: int) -> dict[str, object]:
    """0x040C thumbnail: format 1 = JFIF (kJpegRGB); inline as a data URI when within the preview cap."""
    fmt, width, height = struct.unpack(">III", data[:12])
    jpeg = data[28:]
    preview: dict[str, object] = {
        "strategy": "psd-embedded-thumbnail",
        "format": "jpeg" if fmt == 1 else f"raw-{fmt}",
        "width": width,
        "height": height,
        "byte_size": declared_size - 28,
        "available": False,
    }
    if fmt != 1 or not jpeg.startswith(b"\xff\xd8"):
        preview["reason"] = "not-jfif-thumbnail"
    elif declared_size - 28 > THUMBNAIL_MAX_BYTES:
        preview["reason"] = "thumbnail-exceeds-inline-limit"
    else:
        preview.update(
            {
                "available": True,
                "sha256": hashlib.sha256(jpeg).hexdigest(),
                "data_uri": "data:image/jpeg;base64," + base64.b64encode(jpeg).decode("ascii"),
            }
        )
    return preview


def _xmp_value(text: str, name: str) -> str:
    match = re.search(rf'(?<![A-Za-z0-9_:]){re.escape(name)}\s*=\s*"([^"]{{0,1024}})"', text) or re.search(
        rf"<{re.escape(name)}>([^<]{{0,1024}})</{re.escape(name)}>", text
    )
    return html_unescape(match.group(1)).strip() if match else ""


def html_unescape(value: str) -> str:
    return value.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'").replace("&amp;", "&")


def _xmp_block(text: str, open_tag: str, close_tag: str) -> str | None:
    """Body of the first ``open_tag … close_tag`` block (``str.find`` walk, linear in ``text``)."""
    start = text.find(open_tag)
    if start < 0:
        return None
    start += len(open_tag)
    end = text.find(close_tag, start)
    return text[start:end] if end >= 0 else None


def _xmp_list_items(block: str) -> Iterator[str]:
    """``<rdf:li …/>`` / ``<rdf:li …>…</rdf:li>`` elements of a block, walked with ``str.find``."""
    position = 0
    while True:
        start = block.find("<rdf:li", position)
        if start < 0:
            return
        after = start + len("<rdf:li")
        if after < len(block) and block[after] not in " \t\r\n/>":
            position = after  # ``<rdf:lighter`` etc.
            continue
        tag_end = block.find(">", after)
        if tag_end < 0:
            return
        if block[tag_end - 1] == "/":
            yield block[start : tag_end + 1]
            position = tag_end + 1
            continue
        close = block.find("</rdf:li>", tag_end)
        if close < 0:
            return
        yield block[start : close + len("</rdf:li>")]
        position = close + len("</rdf:li>")


def parse_psd_xmp(text: str) -> dict[str, object]:
    """CreatorTool, create/modify dates, document ids, ``xmpMM:History`` events and ``DocumentAncestors`` (no XML parser).

    Only the first :data:`PSD_MAX_XMP_CHARS` characters are read, and blocks / list items are
    located with ``str.find`` so a crafted packet cannot make the walk quadratic."""
    truncated = len(text) > PSD_MAX_XMP_CHARS
    if truncated:
        text = text[:PSD_MAX_XMP_CHARS]
    xmp: dict[str, object] = {
        "creator_tool": _xmp_value(text, "xmp:CreatorTool"),
        "create_date": _xmp_value(text, "xmp:CreateDate"),
        "modify_date": _xmp_value(text, "xmp:ModifyDate"),
        "metadata_date": _xmp_value(text, "xmp:MetadataDate"),
        "document_id": _xmp_value(text, "xmpMM:DocumentID"),
        "original_document_id": _xmp_value(text, "xmpMM:OriginalDocumentID"),
        "instance_id": _xmp_value(text, "xmpMM:InstanceID"),
        "format": _xmp_value(text, "dc:format"),
        "xmp_truncated": truncated,
    }
    history: list[dict[str, str]] = []
    block = _xmp_block(text, "<xmpMM:History>", "</xmpMM:History>")
    if block:
        for chunk in _xmp_list_items(block):
            event = {
                key: _xmp_value(chunk, f"stEvt:{key}")
                for key in ("action", "when", "softwareAgent", "changed", "instanceID", "parameters")
            }
            history.append({key: value for key, value in event.items() if value})
            if len(history) >= PSD_MAX_HISTORY:
                break
    xmp["history"] = history
    xmp["history_count"] = len(history)
    ancestors: list[str] = []
    block = _xmp_block(text, "<photoshop:DocumentAncestors>", "</photoshop:DocumentAncestors>")
    if block:
        ancestors = [html_unescape(value).strip() for value in re.findall(r"<rdf:li>([^<]{1,512})</rdf:li>", block)]
    xmp["document_ancestor_count"] = len(ancestors)
    xmp["document_ancestors"] = ancestors[:PSD_MAX_ANCESTORS]
    return xmp


def psd_detail_fields(psd: Mapping[str, object]) -> dict[str, object]:
    """Row fields of a PSD: header size/mode, XMP edit trail, embedded thumbnail."""
    fields: dict[str, object] = {"psd_header_valid": bool(psd.get("header_valid"))}
    if not psd.get("header_valid"):
        return fields
    fields.update(
        {
            "width": psd.get("width"),
            "height": psd.get("height"),
            "dimension_source": "psd-header",
            "psd_variant": psd.get("variant"),
            "psd_channels": psd.get("channels"),
            "psd_bit_depth": psd.get("bit_depth"),
            "psd_color_mode": psd.get("color_mode"),
            "psd_resource_count": psd.get("resource_count"),
        }
    )
    xmp = psd.get("xmp")
    if isinstance(xmp, Mapping):
        history = [item for item in xmp.get("history") or [] if isinstance(item, Mapping)]
        agents = sorted({str(item.get("softwareAgent")) for item in history if item.get("softwareAgent")})
        fields.update(
            {
                "xmp_creator_tool": xmp.get("creator_tool", ""),
                "xmp_create_date": xmp.get("create_date", ""),
                "xmp_modify_date": xmp.get("modify_date", ""),
                "xmp_metadata_date": xmp.get("metadata_date", ""),
                "xmp_document_id": xmp.get("document_id", ""),
                "xmp_original_document_id": xmp.get("original_document_id", ""),
                "xmp_history": history,
                "xmp_history_count": len(history),
                "xmp_history_agents": agents,
                "xmp_history_summary": "; ".join(
                    f"{item.get('when', '')} {item.get('action', '')} {item.get('softwareAgent', '')}".strip() for item in history[:5]
                ),
                "xmp_document_ancestor_count": xmp.get("document_ancestor_count", 0),
                "xmp_document_ancestors": xmp.get("document_ancestors", []),
            }
        )
    thumbnail = psd.get("thumbnail")
    if isinstance(thumbnail, Mapping):
        fields["thumbnail_preview"] = dict(thumbnail)
        fields["psd_thumbnail_present"] = True
    return fields


def exif_decode_text(raw: bytes) -> str:
    raw = raw.split(b"\x00", 1)[0]
    for encoding in ("utf-8", "cp949"):
        try:
            return raw.decode(encoding).strip()
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1").strip()


class TiffReader:
    """Bounds-checked TIFF/EXIF IFD reader over ``buf[start:end]``."""

    def __init__(self, buf: bytes, start: int, end: int) -> None:
        self.buf = buf
        self.start = start
        self.length = max(0, min(end, len(buf)) - start)
        self.notes: list[str] = []
        order = bytes(buf[start : start + 2])
        self.endian = "<" if order == b"II" else (">" if order == b"MM" else "")

    def raw(self, offset: int, size: int) -> bytes | None:
        if offset < 0 or size < 0 or offset + size > self.length:
            return None
        return bytes(self.buf[self.start + offset : self.start + offset + size])

    def u16(self, offset: int) -> int | None:
        data = self.raw(offset, 2)
        return struct.unpack(self.endian + "H", data)[0] if data is not None else None

    def u32(self, offset: int) -> int | None:
        data = self.raw(offset, 4)
        return struct.unpack(self.endian + "I", data)[0] if data is not None else None

    def valid_header(self) -> bool:
        return bool(self.endian) and self.u16(2) == 42

    def read_ifd(self, offset: int, label: str) -> dict[int, tuple[int, int, int]]:
        entries: dict[int, tuple[int, int, int]] = {}
        count = self.u16(offset) if offset >= 8 else None
        if count is None:
            self.notes.append(f"{label}-offset-out-of-range")
            return entries
        available = max(0, (self.length - offset - 2) // 12)
        if count > available:
            self.notes.append(f"{label}-entries-truncated")
            count = available
        if count > EXIF_MAX_IFD_ENTRIES:
            self.notes.append(f"{label}-entry-count-capped")
            count = EXIF_MAX_IFD_ENTRIES
        for index in range(count):
            entry = offset + 2 + 12 * index
            data = self.raw(entry, 8)
            if data is None:
                break
            tag, value_type, value_count = struct.unpack(self.endian + "HHI", data)
            entries.setdefault(tag, (value_type, value_count, entry + 8))
        return entries

    def value(self, entry: tuple[int, int, int] | None) -> object | None:
        if entry is None:
            return None
        value_type, count, field = entry
        unit = TIFF_TYPE_SIZES.get(value_type)
        if not unit or count <= 0:
            return None
        total = unit * count
        if total > EXIF_MAX_VALUE_BYTES:
            self.notes.append("value-too-large")
            return None
        offset = field if total <= 4 else self.u32(field)
        data = self.raw(offset, total) if offset is not None else None
        if data is None:
            self.notes.append("value-offset-out-of-range")
            return None
        endian = self.endian
        if value_type == 2:
            return exif_decode_text(data)
        if value_type in (1, 7):
            return data if value_type == 7 else list(data)
        if value_type == 3:
            return list(struct.unpack(f"{endian}{count}H", data))
        if value_type == 4:
            return list(struct.unpack(f"{endian}{count}I", data))
        if value_type == 6:
            return list(struct.unpack(f"{endian}{count}b", data))
        if value_type == 8:
            return list(struct.unpack(f"{endian}{count}h", data))
        if value_type == 9:
            return list(struct.unpack(f"{endian}{count}i", data))
        if value_type in (5, 10):
            fmt = "I" if value_type == 5 else "i"
            values = struct.unpack(f"{endian}{count * 2}{fmt}", data)
            return [(values[index], values[index + 1]) for index in range(0, len(values), 2)]
        if value_type == 11:
            return list(struct.unpack(f"{endian}{count}f", data))
        if value_type == 12:
            return list(struct.unpack(f"{endian}{count}d", data))
        return None


def exif_scalar(value: object) -> object:
    if isinstance(value, list) and len(value) == 1:
        return value[0]
    return value


EXIF_IFD0_TAGS = {0x010F: "make", 0x0110: "model", 0x0131: "software", 0x0132: "datetime", 0x0112: "orientation"}
EXIF_SUB_IFD_TAGS = {
    0x9003: "datetime_original",
    0x9004: "datetime_digitized",
    0x9010: "offset_time",
    0x9011: "offset_time_original",
    0x9012: "offset_time_digitized",
    0x9291: "subsec_time_original",
    0x9292: "subsec_time_digitized",
    0xA433: "lens_make",
    0xA434: "lens_model",
    0xA002: "pixel_x_dimension",
    0xA003: "pixel_y_dimension",
}
EXIF_GPS_TAGS = {
    1: "latitude_ref",
    2: "latitude",
    3: "longitude_ref",
    4: "longitude",
    5: "altitude_ref",
    6: "altitude",
    7: "timestamp",
    16: "img_direction_ref",
    17: "img_direction",
    18: "map_datum",
    29: "datestamp",
}


def parse_tiff_exif(buf: bytes, start: int, end: int) -> dict[str, object]:
    reader = TiffReader(buf, start, end)
    if not reader.valid_header():
        return {"status": "invalid-tiff-header", "notes": ["tiff-header-invalid"]}
    ifd0_offset = reader.u32(4) or 0
    ifd0 = reader.read_ifd(ifd0_offset, "ifd0")
    fields: dict[str, object] = {}
    for tag, name in EXIF_IFD0_TAGS.items():
        value = reader.value(ifd0.get(tag))
        if value is not None:
            fields[name] = exif_scalar(value)
    visited = {ifd0_offset}
    exif_pointer = exif_scalar(reader.value(ifd0.get(0x8769)))
    sub_ifd: dict[int, tuple[int, int, int]] = {}
    if isinstance(exif_pointer, int) and exif_pointer not in visited:
        visited.add(exif_pointer)
        sub_ifd = reader.read_ifd(exif_pointer, "exif-ifd")
    for tag, name in EXIF_SUB_IFD_TAGS.items():
        entry = sub_ifd.get(tag) or (ifd0.get(tag) if tag in (0x9003, 0x9004) else None)
        if entry is not None and tag not in sub_ifd:
            reader.notes.append(f"{name}-found-in-ifd0")
        value = reader.value(entry)
        if value is not None:
            fields[name] = exif_scalar(value)
    gps_pointer = exif_scalar(reader.value(ifd0.get(0x8825)))
    gps: dict[str, object] = {}
    has_gps_ifd = False
    if isinstance(gps_pointer, int) and gps_pointer not in visited:
        visited.add(gps_pointer)
        gps_ifd = reader.read_ifd(gps_pointer, "gps-ifd")
        has_gps_ifd = bool(gps_ifd)
        for tag, name in EXIF_GPS_TAGS.items():
            value = reader.value(gps_ifd.get(tag))
            if value is not None:
                gps[name] = value
    return {
        "status": "parsed",
        "byte_order": "little-endian" if reader.endian == "<" else "big-endian",
        "ifd0_entry_count": len(ifd0),
        "exif_ifd_present": bool(sub_ifd),
        "gps_ifd_present": has_gps_ifd,
        "fields": fields,
        "gps": gps,
        "notes": sorted(set(reader.notes)),
    }


EXIF_DATETIME_RE = re.compile(r"^\s*(\d{4})[:\-](\d{2})[:\-](\d{2})[ T](\d{2}):(\d{2}):(\d{2})")
EXIF_OFFSET_RE = re.compile(r"^[+-]\d{2}:\d{2}$")


def exif_datetime_iso(value: object, *, subsec: object = "", offset: object = "") -> str:
    """EXIF ``YYYY:MM:DD HH:MM:SS`` -> ISO-8601 (naive unless an offset is given)."""
    match = EXIF_DATETIME_RE.match(exif_text(value))
    if not match:
        return ""
    try:
        parsed = dt.datetime(*(int(part) for part in match.groups()))
    except ValueError:
        return ""
    if parsed.year < 1900:
        return ""
    text = parsed.isoformat()
    subsec_text = exif_text(subsec)
    if subsec_text.isdigit():
        text += "." + subsec_text[:6]
    offset_text = exif_text(offset)
    if EXIF_OFFSET_RE.match(offset_text):
        text += offset_text
    return text


def gps_iso_timestamp(datestamp: object, timestamp: object) -> str:
    date_match = re.match(r"^\s*(\d{4})[:\-](\d{2})[:\-](\d{2})", exif_text(datestamp))
    if not date_match or not isinstance(timestamp, Sequence) or isinstance(timestamp, (str, bytes)) or len(timestamp) < 3:
        return ""
    hour = rational_to_float(timestamp[0])
    minute = rational_to_float(timestamp[1])
    second = rational_to_float(timestamp[2])
    if hour is None or minute is None or second is None:
        return ""
    whole = int(second)
    micro = int(round((second - whole) * 1_000_000))
    try:
        parsed = dt.datetime(
            *(int(part) for part in date_match.groups()),
            int(hour),
            int(minute),
            whole,
            min(micro, 999_999),
            tzinfo=dt.timezone.utc,
        )
    except ValueError:
        return ""
    return parsed.isoformat().replace("+00:00", "Z")


def build_native_exif_profile(structure: Mapping[str, object], *, label: str) -> dict[str, object] | None:
    """Profile from the native EXIF block, or None when the file has no EXIF."""
    exif = structure.get("exif")
    if not isinstance(exif, Mapping):
        return None
    profile = base_exif_profile()
    profile["parser"] = "native-tiff-exif"
    profile["exif_locator"] = structure.get("exif_locator")
    if exif.get("status") != "parsed":
        profile.update({"status": "parse-failed", "error": "invalid TIFF header in EXIF block", "parse_notes": exif.get("notes") or []})
        return profile
    fields = exif.get("fields") if isinstance(exif.get("fields"), Mapping) else {}
    gps = exif.get("gps") if isinstance(exif.get("gps"), Mapping) else {}
    datetime_original = exif_text(fields.get("datetime_original"))
    datetime_digitized = exif_text(fields.get("datetime_digitized"))
    datetime_file = exif_text(fields.get("datetime"))
    offset_original = exif_text(fields.get("offset_time_original"))
    has_entries = bool(exif.get("ifd0_entry_count")) or bool(exif.get("exif_ifd_present")) or bool(exif.get("gps_ifd_present"))
    if not has_entries:
        # An APP1/eXIf block with an empty IFD0 carries no metadata.
        profile.update({"status": "no-exif", "exif_block_present": True, "exif_block_empty": True, "field_presence": {}})
        return profile
    profile.update(
        {
            "has_exif": True,
            "exif_block_present": True,
            "byte_order": exif.get("byte_order"),
            "parse_notes": list(exif.get("notes") or []),
            "make": exif_text(fields.get("make")),
            "model": exif_text(fields.get("model")),
            "software": exif_text(fields.get("software")),
            "lens_make": exif_text(fields.get("lens_make")),
            "lens_model": exif_text(fields.get("lens_model")),
            "orientation": fields.get("orientation") if isinstance(fields.get("orientation"), int) else None,
            "offset_time_original": offset_original if EXIF_OFFSET_RE.match(offset_original) else "",
            "image_datetime_original": datetime_original,
            "image_datetime_digitized": datetime_digitized,
            "image_datetime": datetime_file,
            "datetime_original_iso": exif_datetime_iso(
                datetime_original, subsec=fields.get("subsec_time_original"), offset=offset_original
            ),
            "datetime_digitized_iso": exif_datetime_iso(
                datetime_digitized, subsec=fields.get("subsec_time_digitized"), offset=fields.get("offset_time_digitized")
            ),
            "datetime_iso": exif_datetime_iso(datetime_file, offset=fields.get("offset_time")),
        }
    )
    if not exif.get("gps_ifd_present"):
        profile.update(
            {
                "status": "no-gps-ifd",
                "field_presence": {"datetime": bool(datetime_original or datetime_digitized or datetime_file), "gps": False},
            }
        )
        return profile
    apply_gps_fields(profile, gps, label=label)
    return profile


def base_exif_profile() -> dict[str, object]:
    return {
        "profile_version": "exif-gps-profile-v2",
        "status": "not-run",
        "has_exif": False,
        "has_gps": False,
        "candidate_only": True,
        "validation_status": "exif-metadata-unvalidated",
        "not_proof_of": [
            "user physical location",
            "image authenticity",
            "device clock accuracy",
        ],
        "report_blockers": [
            "exiftool-or-native-tool-diff-required",
            "device-clock-and-timezone-correlation-required",
            "image-editing-and-metadata-tampering-review-required",
            "offline-map-viewer-validation-required",
        ],
    }


def apply_gps_fields(profile: dict[str, object], gps: Mapping[str, object], *, label: str) -> None:
    lat_ref = exif_scalar(gps.get("latitude_ref"))
    lon_ref = exif_scalar(gps.get("longitude_ref"))
    latitude = gps_coordinate_to_decimal(gps.get("latitude"), lat_ref, axis="latitude")
    longitude = gps_coordinate_to_decimal(gps.get("longitude"), lon_ref, axis="longitude")
    altitude = gps_altitude_to_meters(exif_scalar(gps.get("altitude")), exif_scalar(gps.get("altitude_ref")))
    direction = rational_to_float(exif_scalar(gps.get("img_direction")))
    gps_time_text = gps_timestamp_to_text(gps.get("timestamp"))
    gps_date_text = exif_text(gps.get("datestamp"))
    gps_datetime_utc = f"{gps_date_text} {gps_time_text}Z" if gps_date_text and gps_time_text else ""
    has_gps = latitude is not None and longitude is not None
    datetime_present = bool(profile.get("image_datetime_original") or profile.get("image_datetime_digitized") or profile.get("image_datetime"))
    profile.update(
        {
            "status": "parsed" if has_gps else "gps-ifd-without-complete-coordinate",
            "has_gps": has_gps,
            "latitude": latitude,
            "longitude": longitude,
            "altitude_meters": altitude,
            "coordinate_ref": {"latitude_ref": exif_text(lat_ref), "longitude_ref": exif_text(lon_ref)},
            "gps_datestamp": gps_date_text,
            "gps_time_of_day": gps_time_text,
            "gps_timestamp": gps_iso_timestamp(gps_date_text, gps.get("timestamp")),
            "gps_datetime_utc_candidate": gps_datetime_utc,
            "gps_img_direction_degrees": round(float(direction), 3) if direction is not None else None,
            "gps_img_direction_ref": exif_text(exif_scalar(gps.get("img_direction_ref"))),
            "gps_map_datum": exif_text(gps.get("map_datum")),
            "field_presence": {
                "gps_ifd": True,
                "latitude": latitude is not None,
                "longitude": longitude is not None,
                "altitude": altitude is not None,
                "gps_datetime": bool(gps_datetime_utc),
                "image_datetime": datetime_present,
                "direction": direction is not None,
            },
            "map_marker": {
                "status": "ready" if has_gps else "not-ready",
                "latitude": latitude,
                "longitude": longitude,
                "label": label,
                "source": "exif-gps",
                "precision_status": "device-reported-unvalidated",
            },
        }
    )


def iter_bmff_boxes(buf: bytes, start: int, end: int, *, limit: int) -> list[dict[str, object]]:
    """Walk sibling ISO-BMFF boxes in ``buf[start:end]`` honoring 64-bit and 0 sizes."""
    boxes: list[dict[str, object]] = []
    offset = start
    end = min(end, len(buf))
    while offset + 8 <= end and len(boxes) < limit:
        size = int.from_bytes(buf[offset : offset + 4], "big")
        box_type = fourcc_text(bytes(buf[offset + 4 : offset + 8]))
        header_size = 8
        if size == 1:
            if offset + 16 > end:
                boxes.append({"offset": offset, "type": box_type, "size": size, "header_size": 16, "parse_status": "truncated-or-invalid"})
                break
            size = int.from_bytes(buf[offset + 8 : offset + 16], "big")
            header_size = 16
        elif size == 0:
            size = end - offset
        if size < header_size or offset + size > end or not all(32 <= ord(ch) <= 126 for ch in box_type):
            boxes.append({"offset": offset, "type": box_type, "size": size, "header_size": header_size, "parse_status": "truncated-or-invalid"})
            break
        boxes.append(
            {
                "offset": offset,
                "type": box_type,
                "size": size,
                "header_size": header_size,
                "payload_offset": offset + header_size,
                "payload_size": size - header_size,
                "parse_status": "bounded",
            }
        )
        offset += size
    return boxes


def mp4_time_iso(seconds: int) -> str:
    if seconds <= 0:
        return ""
    try:
        value = MP4_EPOCH + dt.timedelta(seconds=seconds)
    except OverflowError:
        return ""
    if value > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1):
        return ""
    return value.isoformat().replace("+00:00", "Z")


def parse_mvhd_payload(payload: bytes, *, box_offset: int, box_size: int) -> dict[str, object]:
    if len(payload) < 4:
        return {"status": "truncated-or-invalid", "box_offset": box_offset, "box_size": box_size}
    version = payload[0]
    if version == 0 and len(payload) >= 20:
        creation, modification, timescale, duration = struct.unpack(">IIII", payload[4:20])
    elif version == 1 and len(payload) >= 32:
        creation, modification = struct.unpack(">QQ", payload[4:20])
        timescale = int.from_bytes(payload[20:24], "big")
        duration = int.from_bytes(payload[24:32], "big")
    else:
        return {"status": "unsupported-version", "version": version, "box_offset": box_offset}
    seconds = round(duration / timescale, 6) if timescale else None
    return {
        "status": "parsed" if seconds is not None else "timescale-zero",
        "box_offset": box_offset,
        "box_size": box_size,
        "version": version,
        "creation_time_raw": creation,
        "modification_time_raw": modification,
        "creation_time": mp4_time_iso(creation),
        "modification_time": mp4_time_iso(modification),
        "time_basis": "mp4-1904-epoch-utc-by-spec",
        "timescale": timescale,
        "duration_units": duration,
        "estimated_duration_seconds": seconds,
        "validation_status": "triage-container-metadata",
    }


def mp4_file_profile(path: Path, *, media_kind: str) -> dict[str, object]:
    suffix = path.suffix.lower()
    with mapped_file(path) as buf:
        size = len(buf)
        boxes = iter_bmff_boxes(buf, 0, size, limit=MP4_TOP_LEVEL_BOX_LIMIT)
        ftyp = parse_ftyp_box(bytes(buf[:4096])) or {}
        mvhd: dict[str, object] = {"status": "not-found"}
        moov = next((box for box in boxes if box.get("type") == "moov" and box.get("parse_status") == "bounded"), None)
        if moov is not None:
            moov_start = int(moov["payload_offset"])
            moov_end = moov_start + min(int(moov["payload_size"]), MP4_MOOV_MAX_BYTES)
            children = iter_bmff_boxes(buf, moov_start, moov_end, limit=4096)
            child = next((box for box in children if box.get("type") == "mvhd" and box.get("parse_status") == "bounded"), None)
            if child is not None:
                payload = bytes(buf[int(child["payload_offset"]) : int(child["payload_offset"]) + min(int(child["payload_size"]), 256)])
                mvhd = parse_mvhd_payload(payload, box_offset=int(child["offset"]), box_size=int(child["size"]))
            elif any(box.get("parse_status") != "bounded" for box in children):
                mvhd = {"status": "moov-children-truncated"}
    truncated = bool(boxes) and boxes[-1].get("parse_status") != "bounded"
    return {
        "profile_version": "media-container-profile-v2",
        "media_kind": media_kind,
        "container_hint": "mp4-family" if suffix in {".mp4", ".m4v", ".mov", ".m4a", ".3gp"} else suffix.lstrip("."),
        "parse_status": "ftyp-header-parsed" if ftyp else "bmff-boxes-parsed",
        "major_brand": ftyp.get("major_brand", ""),
        "minor_version": ftyp.get("minor_version"),
        "compatible_brands": list(ftyp.get("compatible_brands") or []),
        "ftyp_box_size": ftyp.get("box_size"),
        "box_inventory": boxes[:MP4_BOX_INVENTORY_LIMIT],
        "box_count": len(boxes),
        "box_inventory_truncated": len(boxes) > MP4_BOX_INVENTORY_LIMIT,
        "box_walk_status": "truncated-or-invalid-box" if truncated else "complete",
        "box_walk_limit_reached": len(boxes) >= MP4_TOP_LEVEL_BOX_LIMIT,
        "mvhd_profile": mvhd,
        "file_size": size,
    }


def is_bmff_header(blob: bytes) -> bool:
    return len(blob) >= 8 and blob[4:8] in {b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot"}



def exif_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip("\x00 ")
    return str(value).strip("\x00 ")


def exif_mapping_get(mapping: Mapping[object, object], *keys: object) -> object | None:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def rational_to_float(value: object) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    numerator = getattr(value, "numerator", None)
    denominator = getattr(value, "denominator", None)
    if isinstance(numerator, (int, float)) and isinstance(denominator, (int, float)) and denominator:
        return float(numerator) / float(denominator)
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)) and len(value) >= 2:
        left = rational_to_float(value[0])
        right = rational_to_float(value[1])
        if left is not None and right not in {None, 0}:
            return left / float(right)
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def gps_coordinate_to_decimal(value: object, ref: object, *, axis: str) -> float | None:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)) or len(value) < 3:
        return None
    degrees = rational_to_float(value[0])
    minutes = rational_to_float(value[1])
    seconds = rational_to_float(value[2])
    if degrees is None or minutes is None or seconds is None:
        return None
    decimal = degrees + (minutes / 60.0) + (seconds / 3600.0)
    ref_text = exif_text(ref).upper()
    if ref_text in {"S", "W"}:
        decimal *= -1
    limit = 90 if axis == "latitude" else 180
    if abs(decimal) > limit:
        return None
    return round(decimal, 7)


def gps_altitude_to_meters(value: object, ref: object) -> float | None:
    altitude = rational_to_float(value)
    if altitude is None:
        return None
    ref_value = rational_to_float(ref)
    if ref_value == 1:
        altitude *= -1
    return round(altitude, 3)


def gps_timestamp_to_text(value: object) -> str:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)) or len(value) < 3:
        return ""
    hour = rational_to_float(value[0])
    minute = rational_to_float(value[1])
    second = rational_to_float(value[2])
    if hour is None or minute is None or second is None:
        return ""
    return f"{int(hour):02d}:{int(minute):02d}:{second:06.3f}".rstrip("0").rstrip(".")


def extract_exif_gps_profile(
    path: Path, structure: Mapping[str, object] | None = None, *, pillow_fallback: bool = True
) -> dict[str, object]:
    """EXIF/GPS profile parsed natively (JPEG APP1, PNG eXIf, WebP EXIF, TIFF, HEIF).

    Pillow is only a fallback for containers the native locator did not find an
    EXIF block in; it never overrides a natively parsed block.
    """
    if structure is None:
        structure = scan_image_structure(path)
    native = build_native_exif_profile(structure, label=path.name)
    if native is not None:
        return native
    if not pillow_fallback:
        profile = base_exif_profile()
        profile.update({"parser": "native-tiff-exif", "status": "no-native-exif-pillow-skipped-size-limit"})
        return profile
    fallback = pillow_exif_gps_profile(path)
    if fallback is not None and fallback.get("has_exif"):
        return fallback
    profile = base_exif_profile()
    profile.update({"parser": "native-tiff-exif", "status": "no-exif", "field_presence": {}})
    return profile


def pillow_exif_gps_profile(path: Path) -> dict[str, object] | None:
    image_module = pillow_image()
    if image_module is None:
        return None
    # Header size first: PNG keeps eXIf after the pixels (getexif() would decode the canvas) and
    # Pillow's WebP opener allocates it — over the ceiling, Pillow does not touch the file.
    if pixels_over_ceiling(path, image_module):
        return None
    try:
        with open_evidence_image(image_module, path) as image:
            exif = image.getexif() if hasattr(image, "getexif") else {}
            if not exif:
                return None
            sub_ifd: Mapping[object, object] = {}
            gps_ifd: Mapping[object, object] = {}
            if hasattr(exif, "get_ifd"):
                for pointer in (0x8769, 0x8825):
                    try:
                        candidate = exif.get_ifd(pointer)
                    except (KeyError, TypeError, ValueError, OSError):
                        candidate = {}
                    if isinstance(candidate, Mapping):
                        if pointer == 0x8769:
                            sub_ifd = candidate
                        else:
                            gps_ifd = candidate
            if not gps_ifd and isinstance(exif_mapping_get(exif, 34853), Mapping):
                gps_ifd = exif_mapping_get(exif, 34853)  # type: ignore[assignment]

            def lookup(tag: int) -> object | None:
                value = exif_mapping_get(sub_ifd, tag)
                return value if value is not None else exif_mapping_get(exif, tag)

            profile = base_exif_profile()
            datetime_original = exif_text(lookup(36867))
            offset_original = exif_text(lookup(0x9011))
            profile.update(
                {
                    "parser": "pillow-fallback",
                    "has_exif": True,
                    "make": exif_text(exif_mapping_get(exif, 0x010F)),
                    "model": exif_text(exif_mapping_get(exif, 0x0110)),
                    "software": exif_text(exif_mapping_get(exif, 0x0131)),
                    "lens_model": exif_text(lookup(0xA434)),
                    "offset_time_original": offset_original if EXIF_OFFSET_RE.match(offset_original) else "",
                    "image_datetime_original": datetime_original,
                    "image_datetime_digitized": exif_text(lookup(36868)),
                    "image_datetime": exif_text(exif_mapping_get(exif, 306)),
                    "datetime_original_iso": exif_datetime_iso(datetime_original, offset=offset_original),
                }
            )
            if not gps_ifd:
                profile.update(
                    {
                        "status": "no-gps-ifd",
                        "field_presence": {
                            "datetime": bool(profile["image_datetime_original"] or profile["image_datetime_digitized"] or profile["image_datetime"]),
                            "gps": False,
                        },
                    }
                )
                return profile
            gps = {name: gps_ifd[tag] for tag, name in EXIF_GPS_TAGS.items() if tag in gps_ifd}
            apply_gps_fields(profile, gps, label=path.name)
            return profile
    except Exception:  # incl. DecompressionBombError: a fallback never stops the media collector
        return None


def exif_gps_map_review_profile(profile: Mapping[str, object], *, source_path: Path) -> dict[str, object]:
    has_gps = bool(profile.get("has_gps"))
    return {
        "profile_version": "exif-gps-map-review-profile-v1",
        "status": "map-marker-ready" if has_gps else "no-gps-marker",
        "viewer": "source-map",
        "source_path": str(source_path),
        "primary_pivots": {
            "latitude": profile.get("latitude"),
            "longitude": profile.get("longitude"),
            "gps_datetime_utc_candidate": profile.get("gps_datetime_utc_candidate"),
            "image_datetime_original": profile.get("image_datetime_original"),
            "altitude_meters": profile.get("altitude_meters"),
        },
        "source_viewer_locator": {
            "viewer": "source-map",
            "path": str(source_path),
            "open_action": "open-map-at-exif-marker" if has_gps else "open-image-details",
            "latitude": profile.get("latitude"),
            "longitude": profile.get("longitude"),
        },
        "timeline_join_hints": [
            "camera-roll-created-modified-times",
            "mobile-location-rows",
            "browser-cloud-photo-upload-rows",
            "filesystem-mft-usn-path-times",
        ],
        "report_citation_requirements": [
            "source-file-sha256",
            "exif-gps-field-presence",
            "timezone-and-clock-correlation",
            "metadata-tampering-review",
        ],
        "not_proof_of": list(profile.get("not_proof_of") or []),
        "blockers": list(profile.get("report_blockers") or []),
    }


def read_prefix_tail(
    path: Path, *, prefix_limit: int, tail_limit: int, raise_on_error: bool = False,
) -> tuple[int, bytes, bytes, int]:
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            prefix = handle.read(min(size, prefix_limit))
            tail_offset = 0
            tail = prefix
            if size > tail_limit:
                tail_offset = max(0, size - tail_limit)
                handle.seek(tail_offset)
                tail = handle.read(tail_limit)
            return size, prefix, tail, tail_offset
    except OSError:
        if raise_on_error:
            raise
        return 0, b"", b"", 0


def entropy_from_counts(counts: Sequence[int]) -> float:
    """Unrounded Shannon entropy, in byte order, using this interpreter's float sum."""
    length = sum(counts)
    if not length:
        return 0.0
    return -sum((n / length) * math.log2(n / length) for n in counts if n)


def shannon_entropy(blob: bytes) -> float:
    counts = Counter(blob)
    return round(entropy_from_counts([counts[byte] for byte in sorted(counts)]), 4)


def _signature_candidate(label: str, offset: int, window: str) -> dict[str, object]:
    return {"signature": label, "absolute_offset": offset, "scan_window": window, "after_image_end": True}


def embedded_payload_signature_candidates(
    *,
    prefix: bytes,
    tail: bytes,
    tail_offset: int,
    image_end_offset: int | None,
    limit: int = 20,
) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    windows: list[tuple[bytes, int, str]] = [(prefix, 0, "prefix")]
    if tail_offset:
        windows.append((tail, tail_offset, "tail"))
    for blob, base_offset, scan_window in windows:
        for signature, label in EMBEDDED_PAYLOAD_SIGNATURES:
            start = 0
            while len(candidates) < limit:
                index = blob.find(signature, start)
                if index < 0:
                    break
                absolute_offset = base_offset + index
                if label == "portable-executable-header" and not looks_like_pe_header(blob, index):
                    start = index + 1
                    continue
                if image_end_offset is None:
                    after_image_end = absolute_offset >= 32
                else:
                    after_image_end = absolute_offset >= image_end_offset
                if after_image_end:
                    candidates.append(_signature_candidate(label, absolute_offset, scan_window))
                start = index + 1
            if len(candidates) >= limit:
                break
    return candidates


def looks_like_pe_header(blob: bytes, index: int) -> bool:
    """``MZ`` alone is two bytes and appears by chance; require the PE pointer."""
    pointer_offset = index + 0x3C
    if pointer_offset + 4 > len(blob):
        return False
    pe_offset = index + int.from_bytes(blob[pointer_offset : pointer_offset + 4], "little")
    return 0 < pe_offset - index < 4096 and blob[pe_offset : pe_offset + 4] == b"PE\x00\x00"


@dataclass
class _MediaScan:
    size: int
    scan_bytes: int
    prefix_entropy: float
    tail_entropy: float
    signatures: list[dict[str, object]]
    hints: list[tuple[int, int, str]]
    read_failed: bool = False


@cache
def _media_scanner(module: ModuleType):
    patterns = [pattern for pattern, _ in EMBEDDED_PAYLOAD_SIGNATURES]
    return module.MediaScanner(patterns, patterns.index(b"MZ"), [hint[0] for hint in MEDIA_AUTHENTICITY_TEXT_HINTS])


def _native_media_scan(path: Path, module: ModuleType, image_end_offset: int | None, stego: bool) -> _MediaScan:
    scanner = _media_scanner(module)
    size = path.stat().st_size
    min_offset = 32 if image_end_offset is None else max(0, image_end_offset)
    # WHY: The snapshot's open/close identity checks must cover every byte the native scan reads.
    # The scan shares the descriptor's byte offset, so nothing may read this stream after it.
    with path.open("rb") as stream:
        size, prefix, tail, signatures, hints = scanner.scan(
            native_file_handle(stream), size, min(size, min_offset),
            MEDIA_SUSPICION_PREFIX_BYTES, MEDIA_SUSPICION_TAIL_BYTES,
        )
    prefix_entropy = round(entropy_from_counts(prefix), 4) if stego else 0.0
    tail_entropy = round(entropy_from_counts(tail), 4) if stego and tail is not None else prefix_entropy
    scan_bytes = sum(prefix) + (sum(tail) if tail is not None else 0)
    candidates = [
        _signature_candidate(EMBEDDED_PAYLOAD_SIGNATURES[i][1], offset, window)
        for i, offset, window in signatures
    ]
    return _MediaScan(size, scan_bytes, prefix_entropy, tail_entropy, candidates, hints)


def _scan_media_windows(
    path: Path, image_end_offset: int | None, *, stego: bool = True, authenticity: bool = True,
    provenance: dict[str, object] | None = None,
) -> _MediaScan:
    module, reason = mediascan_engine.select_module()
    if module is not None:
        try:
            result = _native_media_scan(path, module, image_end_offset, stego)
        except BaseException as exc:
            # WHY: PyO3 reports a Rust panic as a BaseException; the Python retry keeps the evidence row,
            # while interrupts and exits still propagate.
            if not isinstance(exc, Exception) and type(exc).__name__ != "PanicException":
                raise
            if isinstance(exc, OSError):
                # WHY: An evidence file that cannot be stat'ed or read (locked, removed, changed) is not an
                # engine fault, so the run audit's provenance must not send the analyst to rebuild the engine.
                reason = f"read-error: {type(exc).__name__}"
            else:
                reason = f"engine-error: {type(exc).__name__}"
                warn_auto_fallback(mediascan_engine.LABEL, reason)
        else:
            mediascan_engine.record_execution("rust", provenance=provenance, module=module)
            return result

    result = _python_media_scan(path, image_end_offset, stego=stego, authenticity=authenticity)
    mediascan_engine.record_execution("python", reason, provenance=provenance, module=module)
    return result


def _python_media_scan(
    path: Path, image_end_offset: int | None, *, stego: bool, authenticity: bool,
) -> _MediaScan:
    try:
        size, prefix, tail, tail_offset = read_prefix_tail(
            path, prefix_limit=MEDIA_SUSPICION_PREFIX_BYTES, tail_limit=MEDIA_SUSPICION_TAIL_BYTES, raise_on_error=True,
        )
    except OSError:
        return _MediaScan(0, 0, 0.0, 0.0, [], [], read_failed=True)
    prefix_entropy = shannon_entropy(prefix) if stego else 0.0
    tail_entropy = shannon_entropy(tail) if stego and tail_offset else prefix_entropy
    signatures = embedded_payload_signature_candidates(
        prefix=prefix, tail=tail, tail_offset=tail_offset, image_end_offset=image_end_offset,
    ) if stego else []
    hints = []
    if authenticity:
        windows = [(prefix, 0, "prefix")]
        if tail_offset:
            windows.append((tail, tail_offset, "tail"))
        for blob, base, window in windows:
            lower = blob.lower()
            for i, (needle, _, _) in enumerate(MEDIA_AUTHENTICITY_TEXT_HINTS):
                index = lower.find(needle)
                if index >= 0:
                    hints.append((i, base + index, window))
    return _MediaScan(size, len(prefix) + (len(tail) if tail_offset else 0), prefix_entropy, tail_entropy, signatures, hints)


def _image_end_offset(structure: Mapping[str, object]) -> int | None:
    value = structure.get("image_end_offset")
    return value if isinstance(value, int) else None


def image_byte_profiles(
    path: Path, *, width: int | None, height: int | None, structure: Mapping[str, object],
    classification: Mapping[str, object], provenance: dict[str, object] | None = None,
) -> tuple[dict[str, object], dict[str, object]]:
    """Build both review profiles from the same bounded read."""
    scan = _scan_media_windows(path, _image_end_offset(structure), provenance=provenance)
    # WHY: After a failed shared read, the authenticity profile keeps its original independent byte read.
    authenticity_scan = _python_media_scan(path, None, stego=False, authenticity=True) if scan.read_failed else scan
    return _steganography_profile(path, width, height, structure, scan), _authenticity_profile(classification, authenticity_scan)


def steganography_suspicion_profile(
    path: Path,
    *,
    width: int | None,
    height: int | None,
    structure: Mapping[str, object] | None = None,
) -> dict[str, object]:
    if structure is None:
        structure = scan_image_structure(path)
    scan = _scan_media_windows(path, _image_end_offset(structure), authenticity=False)
    return _steganography_profile(path, width, height, structure, scan)


def _steganography_profile(
    path: Path, width: int | None, height: int | None, structure: Mapping[str, object], scan: _MediaScan,
) -> dict[str, object]:
    file_size = scan.size
    if not file_size:
        return {
            "profile_version": "steganography-suspicion-profile-v1",
            "status": "scan-failed-or-empty",
            "suspicion_level": "unknown",
            "validation_status": "not-run",
            "candidate_only": True,
        }
    image_end_offset = _image_end_offset(structure)
    trailing_data_bytes = max(0, file_size - image_end_offset) if image_end_offset is not None else 0
    trailer_signature = str(structure.get("trailer_signature") or "")
    signature_candidates = scan.signatures
    reasons: list[str] = []
    if trailing_data_bytes:
        reasons.append("trailing-data-after-image-end")
    if signature_candidates:
        reasons.append("embedded-signature-after-image-end")
    prefix_entropy, tail_entropy = scan.prefix_entropy, scan.tail_entropy
    if trailing_data_bytes and tail_entropy >= 7.85:
        reasons.append("high-entropy-trailing-window")
    if signature_candidates:
        suspicion_level = "high"
    elif trailing_data_bytes and trailer_signature in KNOWN_BENIGN_TRAILERS:
        suspicion_level = "low"
        reasons.append(f"known-trailer:{trailer_signature}")
    elif trailing_data_bytes:
        suspicion_level = "medium"
    else:
        suspicion_level = "none"
    return {
        "profile_version": "steganography-suspicion-profile-v1",
        "status": "completed",
        "scan_strategy": "bounded-prefix-tail-signature-scan",
        "source_format": str(structure.get("content_format") or path.suffix.lower().lstrip(".")),
        "file_size": file_size,
        "width": width,
        "height": height,
        "scan_bytes": scan.scan_bytes,
        "prefix_entropy": prefix_entropy,
        "tail_entropy": tail_entropy,
        "image_end_offset": image_end_offset,
        "trailing_data_present": trailing_data_bytes > 0,
        "trailing_data_bytes": trailing_data_bytes,
        "trailer_signature": trailer_signature,
        "embedded_signature_candidates": signature_candidates,
        "suspicion_level": suspicion_level,
        "suspicion_reasons": reasons,
        "candidate_only": True,
        "validation_status": "triage-suspicion-not-proof",
        "not_proof_of": [
            "hidden message",
            "malicious intent",
            "steganography tool usage",
        ],
        "report_blockers": [
            "validated-stego-tool-diff-required",
            "manual-review-of-trailing-bytes-required",
            "known-answer-stego-corpus-required",
        ],
    }


def media_authenticity_profile(path: Path, *, classification: Mapping[str, object]) -> dict[str, object]:
    return _authenticity_profile(classification, _scan_media_windows(path, None, stego=False))


def _authenticity_profile(classification: Mapping[str, object], scan: _MediaScan) -> dict[str, object]:
    ai_candidates: list[dict[str, object]] = []
    editing_candidates: list[dict[str, object]] = []
    for index, offset, window in scan.hints:
        _, label, category = MEDIA_AUTHENTICITY_TEXT_HINTS[index]
        row = {"hint": label, "absolute_offset": offset, "scan_window": window, "category": category}
        if category == "ai-generation":
            ai_candidates.append(row)
        else:
            editing_candidates.append(row)
    indicators: list[str] = []
    if ai_candidates:
        indicators.append("ai-generation-metadata-candidate")
    if editing_candidates:
        indicators.append("editing-tool-metadata-candidate")
    suspicion_level = "medium" if ai_candidates else ("low" if editing_candidates else "none")
    return {
        "profile_version": "media-authenticity-profile-v1",
        "status": "completed" if scan.size else "scan-failed-or-empty",
        "scan_strategy": "bounded-metadata-string-hint-scan",
        "classifier_status": "heuristic-metadata-only",
        "deepfake_detection_status": "not-run",
        "manipulation_detection_status": "metadata-hint-only",
        "classification_hint": dict(classification) if classification else {},
        "ai_generation_metadata_candidates": ai_candidates[:20],
        "editing_tool_metadata_candidates": editing_candidates[:20],
        "manipulation_indicators": indicators,
        "suspicion_level": suspicion_level,
        "candidate_only": True,
        "validation_status": "triage-suspicion-not-proof",
        "report_blockers": [
            "validated-media-authenticity-model-required",
            "model-version-and-threshold-not-available",
            "known-answer-deepfake-manipulation-corpus-required",
        ],
    }


def media_review_risk_flags(
    *,
    decoded: bool,
    steganography_profile: Mapping[str, object],
    authenticity_profile: Mapping[str, object],
    exif_gps_profile: Mapping[str, object],
) -> list[str]:
    flags: list[str] = []
    if not decoded:
        flags.append("media-decode-warning")
    if exif_gps_profile.get("has_gps"):
        flags.append("exif-gps-location-candidate")
    if exif_gps_profile.get("gps_datetime_utc_candidate") or exif_gps_profile.get("image_datetime_original"):
        flags.append("exif-datetime-candidate")
    if steganography_profile.get("suspicion_level") in {"medium", "high"}:
        flags.append("steganography-suspicion-candidate")
    if steganography_profile.get("trailing_data_present"):
        flags.append("trailing-data-after-image-end")
    if steganography_profile.get("embedded_signature_candidates"):
        flags.append("embedded-payload-signature-candidate")
    if authenticity_profile.get("ai_generation_metadata_candidates"):
        flags.append("ai-generation-metadata-candidate")
    if authenticity_profile.get("editing_tool_metadata_candidates"):
        flags.append("editing-tool-metadata-candidate")
    return sorted(set(flags))


def build_waveform_preview(path: Path, container_profile: Mapping[str, object], *, bucket_count: int = 32) -> dict[str, object]:
    if container_profile.get("parse_status") != "riff-wave-header-parsed":
        return {"status": "unsupported-container", "bucket_count": 0, "peaks": []}
    if container_profile.get("audio_format") != 1 or container_profile.get("bits_per_sample") != 16:
        return {"status": "unsupported-pcm-format", "bucket_count": 0, "peaks": []}
    blob = read_prefix(path, 256 * 1024)
    data_offset = _wav_chunk_offset(blob, b"data")
    if data_offset < 0:
        return {"status": "data-chunk-not-found", "bucket_count": 0, "peaks": []}
    data_size = int.from_bytes(blob[data_offset + 4 : data_offset + 8], "little", signed=False)
    pcm = blob[data_offset + 8 : min(len(blob), data_offset + 8 + data_size)]
    sample_count = len(pcm) // 2
    if sample_count == 0:
        return {"status": "empty-pcm-sample", "bucket_count": 0, "peaks": []}
    samples = [int.from_bytes(pcm[index : index + 2], "little", signed=True) for index in range(0, len(pcm) - 1, 2)]
    bucket_size = max(1, len(samples) // bucket_count)
    peaks: list[dict[str, object]] = []
    for bucket_index, start in enumerate(range(0, len(samples), bucket_size)):
        if len(peaks) >= bucket_count:
            break
        bucket = samples[start : start + bucket_size]
        if not bucket:
            continue
        peak = max(abs(value) for value in bucket)
        peaks.append(
            {
                "bucket": bucket_index,
                "sample_start": start,
                "sample_end": start + len(bucket) - 1,
                "peak": peak,
                "normalized_peak": round(peak / 32768, 6),
            }
        )
    return {
        "status": "pcm16-peak-preview",
        "bucket_count": len(peaks),
        "sample_count_scanned": len(samples),
        "data_bytes_scanned": len(pcm),
        "peaks": peaks,
        "validation_status": "triage-preview-unvalidated",
    }


def build_image_record(
    path: Path, *, hashes: dict[str, str] | None = None, media_hash_profile: str = "full"
) -> ArtifactRecord:
    resolved = path.resolve()
    stat_result = resolved.stat()
    if media_hash_profile not in MEDIA_HASH_PROFILES:
        raise ValueError(f"Unknown media hash profile: {media_hash_profile}")
    if hashes is None:
        hashes = compute_hashes_cached(resolved, algorithms=media_hash_algorithms(resolved, media_hash_profile))
    details: dict[str, object] = {
        "parser": "media-image",
        "parser_version": PARSER_VERSION,
        "source_path": str(resolved),
        "source_format": resolved.suffix.lower().lstrip("."),
        "source_size": stat_result.st_size,
        "entry_name": resolved.name,
        "hashes": hashes,
        # Host mtime of the acquired copy, not an artifact event (never a timeline time).
        "source_file_mtime": iso_utc_from_epoch(stat_result.st_mtime),
        "parser_confidence": 0.72,
        "parser_confidence_basis": "content signature, native container/EXIF parse, bounded decoder/OCR sidecar validation",
        "commercial_grade_ready": False,
        "commercial_gap_ids": ["#56", "#58", "#59"],
        "media_native_capabilities": dict(MEDIA_NATIVE_CAPABILITIES),
        "media_report_grade_assessment": media_report_grade_assessment(),
    }
    details.update(build_ocr_and_classifier_validation(resolved))
    details["media_trusted_diffs"] = missing_media_trusted_diffs()
    details["korean_ocr_translation_report_grade_validation_plan"] = build_korean_ocr_translation_report_grade_validation_plan(
        context="media-image-details",
        source_path=resolved,
        source_hashes=details["hashes"] if isinstance(details.get("hashes"), Mapping) else {},
        workflow=details.get("korean_ocr_translation_workflow") if isinstance(details.get("korean_ocr_translation_workflow"), Mapping) else {},
        ocr_sidecar=details.get("ocr_sidecar") if isinstance(details.get("ocr_sidecar"), Mapping) else {},
        translation_sidecar=details.get("translation_sidecar") if isinstance(details.get("translation_sidecar"), Mapping) else {},
        trusted_diffs=details["media_trusted_diffs"],
    )
    details["korean_ocr_translation_report_grade_validation_plan_hash"] = details[
        "korean_ocr_translation_report_grade_validation_plan"
    ]["validation_plan_sha256"]
    structure = scan_image_structure(resolved)
    details.update(image_format_fields(resolved, structure))
    if isinstance(structure.get("psd"), Mapping):
        details.update(psd_detail_fields(structure["psd"]))  # type: ignore[arg-type]
    content_format = str(structure.get("content_format") or "")
    header = {}
    if media_hash_profile == "evidence" and (
        content_format in DECODABLE_IMAGE_FORMATS or stat_result.st_size > IMAGE_MAX_SOURCE_BYTES
    ):
        header = image_header_profile(resolved, source_size=stat_result.st_size, capped=True, load_pixels=False)
    header_status = header.get("parse_status")
    if (
        header_status == "skipped-too-large" and not header.get("width")
        and content_format in DECODABLE_IMAGE_FORMATS and pillow_image() is not None
    ):
        # WHY: A recognized format with unreadable header dimensions cannot be classified
        # safely by decoding pixels before the size check.
        header_status = "decode-failed"
        header["error"] = "Image dimensions could not be read from the header"
    # WHY: A small artifact can declare a huge pixel canvas, so every profile checks the
    # header before decoding. The evidence profile already applied the guard above.
    header_size = (
        header_pixel_size(resolved) if header_status is None and content_format in DECODABLE_IMAGE_FORMATS else None
    )
    pixel_limit = pixel_limit_reason(header_size)
    if header_status in (None, "header-read") and not pixel_limit:
        image, decoder, decode_error = decode_image(resolved, content_format)
    else:
        image, decoder, decode_error = None, "", str(header.get("error", ""))
    if header_status in ("skipped-too-large", "skipped-dimensions-unverified"):
        details.update({
            "decoded": False,
            "decode_status": header_status,
            "decode_reason": header.get("reason"),
            "perceptual_hash_status": (
                "skipped: too large" if header_status == "skipped-too-large" else "unavailable: Pillow is not installed"
            ),
            "coverage_status": "container-metadata-only",
        })
        if header.get("width") and header.get("height"):
            details.update(width=header["width"], height=header["height"], dimension_source="image-header")
        elif structure.get("ispe_width") and structure.get("ispe_height"):
            details.update(width=structure["ispe_width"], height=structure["ispe_height"], dimension_source="heif-ispe")
        artifact_type = "media-image"
    elif image is None:
        decode_status, decode_reason = undecoded_reason(content_format, structure, decode_error, pixel_limit)
        details.update(
            {
                "decoded": False,
                "decode_status": decode_status,
                "decode_reason": decode_reason,
                "parser_confidence": 0.35 if decode_status not in METADATA_ONLY_DECODE_STATUSES else 0.6,
                "ocr_candidate": True,
                "note": decode_reason,
            }
        )
        if decode_error:
            details["decode_error"] = decode_error
        if structure.get("ispe_width") and structure.get("ispe_height"):
            # HEIF without a pixel decoder: the container's ispe property still gives the size.
            details["width"] = int(structure["ispe_width"])  # type: ignore[call-overload]
            details["height"] = int(structure["ispe_height"])  # type: ignore[call-overload]
            details["dimension_source"] = "heif-ispe"
        elif pixel_limit and header_size:
            # Over the pixel ceiling: the size still comes from the header (no pixels decoded).
            details["width"], details["height"] = header_size
            details["dimension_source"] = "image-header"
        # Unsupported-but-valid containers (HEIC/AVIF without a plugin), images read where no decoder is
        # installed and images over the pixel ceiling are not "unreadable": they keep the image type and
        # say why pixels are missing — unless the structure scan already found the container damaged.
        damaged = decode_status in PIXELS_NOT_READ_STATUSES and bool(structure_problem(structure))
        metadata_only = decode_status in METADATA_ONLY_DECODE_STATUSES and not damaged
        artifact_type = "media-image" if metadata_only else "media-image-unreadable"
        details["coverage_status"] = (
            "container-metadata-only" if artifact_type == "media-image" else "unreadable-image-content"
        )
    else:
        height, width = image.shape[:2]
        perceptual_hash = average_hash(image)
        details.update(
            {
                "decoded": True,
                "decode_status": "decoded",
                "decoder": decoder,
                "parser_confidence": 0.86,
                "width": int(width),
                "height": int(height),
                "dimension_source": "decoded-pixels",
                "coverage_status": "decoded-image",
                "channel_count": int(image.shape[2]) if len(image.shape) == 3 else 1,
                "perceptual_hash": perceptual_hash,
                "similarity_bucket": perceptual_hash[:8],
                # Derived colour layout: pHash is brightness-only, so a blue and a red copy of one
                # gradient share it; the similar-media endpoint compares this before calling a match.
                "color_signature": safe_color_signature(image),
                "color_signature_method": COLOR_SIGNATURE_METHOD,
                "ocr_candidate": True,
                "gallery_review_mode": image_gallery_review_mode(
                    perceptual_hash=perceptual_hash,
                    similarity_bucket=perceptual_hash[:8],
                    decoded=True,
                ),
                "visual_classification": classify_image(width=int(width), height=int(height), channel_count=int(image.shape[2]) if len(image.shape) == 3 else 1),
                "thumbnail_preview": safe_thumbnail_preview(image),
            }
        )
        artifact_type = "media-image"
    classification = details.get("visual_classification") if isinstance(details.get("visual_classification"), Mapping) else {}
    scan_provenance: dict[str, object] = {}
    steganography_profile, authenticity_profile = image_byte_profiles(
        resolved,
        width=parse_int(details.get("width")),
        height=parse_int(details.get("height")),
        structure=structure,
        classification=classification,
        provenance=scan_provenance,
    )
    exif_gps_profile = extract_exif_gps_profile(resolved, structure, pillow_fallback=header_status in (None, "header-read"))
    details.update(image_exif_top_level_fields(exif_gps_profile))
    details["steganography_suspicion_profile"] = steganography_profile
    details["media_authenticity_profile"] = authenticity_profile
    details["exif_gps_profile"] = exif_gps_profile
    details["exif_map_review_profile"] = exif_gps_map_review_profile(exif_gps_profile, source_path=resolved)
    details["risk_flags"] = media_review_risk_flags(
        decoded=bool(details.get("decoded")),
        steganography_profile=steganography_profile,
        authenticity_profile=authenticity_profile,
        exif_gps_profile=exif_gps_profile,
    )
    details["image_gallery_manifest"] = build_image_gallery_manifest(details=details, source_path=resolved)
    details["image_gallery_manifest_hash"] = details["image_gallery_manifest"]["manifest_hash"]
    details["core_accuracy_gates"] = media_core_accuracy_gates(details=details, source_path=resolved)
    details["commercial_uplift_evidence"] = media_image_commercial_uplift_evidence(details=details, source_path=resolved)
    return mediascan_engine.ScannedImageRecord(
        scan_build=scan_provenance,
        provider=MediaImageProvider.name,
        artifact_type=artifact_type,
        path=str(resolved),
        supported=True,
        details=details,
    )


def image_format_fields(path: Path, structure: Mapping[str, object]) -> dict[str, object]:
    extension_format = EXTENSION_FORMATS.get(path.suffix.lower(), "")
    content_format = str(structure.get("content_format") or "")
    mismatch = bool(content_format and extension_format and format_family(content_format) != format_family(extension_format))
    fields: dict[str, object] = {
        "content_format": content_format or "unknown",
        "extension_format": extension_format,
        "extension_mismatch": mismatch,
        "container_structure_status": structure.get("structure_status"),
        "image_end_offset": structure.get("image_end_offset"),
        "trailing_data_bytes": structure.get("trailing_data_bytes") or 0,
    }
    if mismatch:
        fields["extension_mismatch_note"] = (
            f"확장자는 {extension_format}이지만 파일 내용(시그니처)은 {content_format}입니다. 이름 변경 여부를 검토하세요."
        )
    if structure.get("trailer_signature"):
        fields["trailer_signature"] = structure["trailer_signature"]
        fields["trailer_note"] = structure.get("trailer_note", "")
    for key in ("ftyp_major_brand", "ftyp_compatible_brands"):
        if key in structure:
            fields[key] = structure[key]
    return fields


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
        if status == "empty-or-unreadable":
            return "empty-or-unreadable", "파일이 비어 있거나 읽을 수 없습니다."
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


def image_exif_top_level_fields(profile: Mapping[str, object]) -> dict[str, object]:
    """Top-level review fields; ``timestamp`` is DateTimeOriginal only (never host mtime)."""
    fields: dict[str, object] = {}
    for source_key, target_key in (
        ("make", "exif_make"),
        ("model", "exif_model"),
        ("software", "exif_software"),
        ("lens_model", "exif_lens_model"),
        ("image_datetime_original", "exif_datetime_original"),
        ("image_datetime_digitized", "exif_datetime_digitized"),
        ("gps_timestamp", "gps_timestamp"),
    ):
        value = profile.get(source_key)
        if value:
            fields[target_key] = value
    if profile.get("has_gps"):
        fields["gps_latitude"] = profile.get("latitude")
        fields["gps_longitude"] = profile.get("longitude")
    original_iso = str(profile.get("datetime_original_iso") or "")
    if original_iso:
        offset = str(profile.get("offset_time_original") or "")
        fields.update(
            {
                "timestamp": original_iso,
                "timestamp_kind": "exif-datetime-original",
                "timestamp_label": "created",
                "timestamp_timezone": offset or "exif-local",
                "timestamp_note": (
                    "EXIF DateTimeOriginal(촬영 시각). "
                    + (f"OffsetTimeOriginal {offset} 적용." if offset else "장치 현지 시각이며 시간대 정보가 없습니다.")
                ),
            }
        )
    return fields


def sidecar_digests(path: Path, hasher: Callable[[Path], dict[str, str]] = compute_hashes) -> dict[str, str]:
    """Digests of a sidecar, or ``hash_status``/``hash_error`` when it cannot be read; the media file keeps its row."""
    try:
        return hasher(path)
    except OSError as exc:
        return {"hash_status": "unreadable", "hash_error": f"{type(exc).__name__}: {exc.strerror or exc}"}


def find_transcript_sidecars(
    path: Path, *, source_sha256: str | None = None, source_hashes: Callable[[Path], dict[str, str]] = compute_hashes,
) -> list[dict[str, object]]:
    sidecars: list[dict[str, object]] = []
    seen: set[Path] = set()
    for candidate in av_metadata_candidates(path, TRANSCRIPT_SUFFIXES):
        if candidate in seen or not is_folder_sidecar(candidate, path):
            continue
        seen.add(candidate)
        try:
            text = read_sidecar_text(candidate)
        except OSError:
            text = ""
        sidecars.append(
            {
                "path": str(candidate.resolve()),
                "source_sha256": source_sha256 or source_hashes(path)["sha256"],
                "sidecar_hashes": sidecar_digests(candidate),
                "format": candidate.suffix.lower().lstrip("."),
                "size": candidate.stat().st_size,
                "contains_hangul": contains_hangul(text),
                "preview": text[:500],
                "cue_count": len(parse_transcript_cues(text)),
                "cue_samples": parse_transcript_cues(text)[:10],
                "text_sha256": hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest(),
                "validation_status": "sidecar-linked-unvalidated",
            }
        )
    return sidecars


TRANSCRIPT_TIME_RE = re.compile(
    r"(?P<start>\d{1,2}:\d{2}(?::\d{2})?[\.,]\d{3})\s*-->\s*(?P<end>\d{1,2}:\d{2}(?::\d{2})?[\.,]\d{3})"
)


def parse_transcript_cues(text: str) -> list[dict[str, str]]:
    cues: list[dict[str, str]] = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = TRANSCRIPT_TIME_RE.search(line)
        if not match:
            continue
        cue_lines: list[str] = []
        for candidate in lines[index + 1 : index + 5]:
            if not candidate.strip():
                break
            if TRANSCRIPT_TIME_RE.search(candidate):
                break
            cue_lines.append(candidate.strip())
        cues.append(
            {
                "start": match.group("start").replace(",", "."),
                "end": match.group("end").replace(",", "."),
                "text": " ".join(cue_lines)[:500],
            }
        )
    return cues


def refused_sidecar_details(path: Path) -> dict[str, object]:
    """``{refused_sidecar_links: [names]}`` when a sidecar of ``path`` is a link out of its folder (not read), else ``{}``."""
    names = refused_sidecar_links(media_sidecar_candidates(path), path)
    return {"refused_sidecar_links": names} if names else {}


def build_ocr_and_classifier_validation(path: Path) -> dict[str, object]:
    sidecar = load_ocr_sidecar(path)
    translation_sidecar = load_translation_sidecar(path)
    filename_has_hangul = contains_hangul(path.name)
    language_hints = ["kor", "eng"] if filename_has_hangul or sidecar.get("contains_hangul") else ["eng"]
    translation_required = bool(filename_has_hangul or sidecar.get("contains_hangul"))
    ocr_plan = {
        "engine": "tesseract",
        "status": "sidecar-imported" if sidecar else "queued-not-run",
        "recommended_languages": language_hints,
        "korean_language_pack_required": "kor" in language_hints,
        "validation_status": "review-sidecar-text" if sidecar else "requires-ocr-run",
        "commercial_gap_ids": ["#58", "#59"],
    }
    translation_plan = {
        "status": "sidecar-imported" if translation_sidecar else ("required-not-run" if translation_required else "not-required"),
        "source_language_hint": "ko" if translation_required else "unknown",
        "target_language_hint": str(translation_sidecar.get("target_language") or "en"),
        "validation_status": "review-translation-sidecar" if translation_sidecar else "translation-not-run",
        "commercial_gap_ids": ["#59"],
    }
    classifier_validation = {
        "status": "rule-based-triage",
        "model": "none",
        "deepfake_detection_status": "not-run",
        "validation_status": "not-a-forensic-media-classifier",
    }
    payload: dict[str, object] = {
        "ocr_plan": ocr_plan,
        "translation_plan": translation_plan,
        "classifier_validation": classifier_validation,
        "ocr_queue_assessment": ocr_queue_assessment(sidecar=sidecar),
        "korean_ocr_translation_workflow": korean_ocr_translation_workflow(
            language_hints=language_hints,
            translation_required=translation_required,
            translation_sidecar=translation_sidecar,
        ),
    }
    if sidecar:
        payload["ocr_sidecar"] = sidecar
    if translation_sidecar:
        payload["translation_sidecar"] = translation_sidecar
    payload.update(refused_sidecar_details(path))
    return payload


def image_gallery_review_mode(*, perceptual_hash: str, similarity_bucket: str, decoded: bool) -> dict[str, object]:
    return {
        "commercial_gap_ids": ["#56"],
        "status": "implemented-baseline-validation-required",
        "decoded": decoded,
        "perceptual_hash": perceptual_hash,
        "similarity_bucket": similarity_bucket,
        "supports": [
            "thumbnail-preview",
            "similarity-bucket-filtering",
            "tag-suggestions",
            "report-selection-hints",
            "source-hash-verification",
        ],
        "ready_for_court_report": False,
        "blockers": [
            "full-gallery-virtualized-review-board-not-yet-dedicated",
            "visual-similarity-is-hash-bucketed-not-ml-validated",
            "sensitive-media-and-deepfake-classification-not-implemented",
        ],
    }


def ocr_queue_assessment(*, sidecar: dict[str, object]) -> dict[str, object]:
    return {
        "commercial_gap_ids": ["#58"],
        "status": "sidecar-imported" if sidecar else "queued-not-run",
        "ready_for_court_report": False,
        "blockers": [
            "ocr-engine-execution-is-external-to-this-parser",
            "ocr-quality-and-language-pack-validation-required",
            "sidecar-provenance-must-be-preserved-before-reporting",
        ],
    }


def korean_ocr_translation_workflow(
    *,
    language_hints: list[str],
    translation_required: bool,
    translation_sidecar: dict[str, object],
) -> dict[str, object]:
    return {
        "commercial_gap_ids": ["#59"],
        "language_hints": language_hints,
        "korean_detected_or_expected": "kor" in language_hints,
        "translation_required": translation_required,
        "translation_status": "sidecar-imported" if translation_sidecar else ("required-not-run" if translation_required else "not-required"),
        "ready_for_court_report": False,
        "blockers": [
            "korean-ocr-sidecar-or-engine-output-needs-human-validation",
            "translation-is-review-aid-not-certified-translation",
        ],
    }


def build_korean_ocr_translation_report_grade_validation_plan(
    *,
    context: str,
    source_path: Path,
    source_hashes: Mapping[str, object] | None = None,
    workflow: Mapping[str, object] | None = None,
    ocr_sidecar: Mapping[str, object] | None = None,
    translation_sidecar: Mapping[str, object] | None = None,
    review_manifest: Mapping[str, object] | None = None,
    trusted_diffs: Mapping[str, object] | None = None,
) -> dict[str, object]:
    source_hashes = source_hashes if isinstance(source_hashes, Mapping) else {}
    workflow = workflow if isinstance(workflow, Mapping) else {}
    ocr_sidecar = ocr_sidecar if isinstance(ocr_sidecar, Mapping) else {}
    translation_sidecar = translation_sidecar if isinstance(translation_sidecar, Mapping) else {}
    review_manifest = review_manifest if isinstance(review_manifest, Mapping) else {}
    trusted_diffs = trusted_diffs if isinstance(trusted_diffs, Mapping) else {}

    def slot(
        slot_id: str,
        *,
        ready: bool,
        evidence: str,
        blocker_id: str | None = None,
        operator_action: str = "",
    ) -> dict[str, object]:
        row: dict[str, object] = {
            "slot_id": slot_id,
            "status": "complete" if ready else "external-required",
            "evidence": evidence,
        }
        if blocker_id and not ready:
            row["blocker_id"] = blocker_id
        if operator_action:
            row["operator_action"] = operator_action
        return row

    language_hints = workflow.get("language_hints") if isinstance(workflow.get("language_hints"), list) else []
    ocr_text_hash = str(ocr_sidecar.get("text_sha256") or "")
    ocr_source_hash = str(ocr_sidecar.get("source_sha256") or ocr_sidecar.get("sha256") or "")
    translation_text_hash = str(translation_sidecar.get("text_sha256") or "")
    translation_source_hash = str(translation_sidecar.get("source_sha256") or translation_sidecar.get("sha256") or "")
    quality_metrics = ocr_sidecar.get("quality_metrics") if isinstance(ocr_sidecar.get("quality_metrics"), Mapping) else {}
    metadata = ocr_sidecar.get("metadata") if isinstance(ocr_sidecar.get("metadata"), Mapping) else {}
    trusted_diff_59 = trusted_diffs.get("59") if isinstance(trusted_diffs.get("59"), Mapping) else {}
    validation_slots = [
        slot(
            "korean-ocr-translation-workflow-profile",
            ready=bool(workflow.get("commercial_gap_ids")) or bool(language_hints),
            evidence=f"workflow_gap_ids={workflow.get('commercial_gap_ids', [])} language_hints={language_hints}",
            blocker_id="korean-ocr-translation-workflow-profile-required",
            operator_action="Emit the #59 workflow profile before report review.",
        ),
        slot(
            "korean-language-hint-detection",
            ready=bool(language_hints) or bool(workflow.get("korean_detected_or_expected")),
            evidence=f"language_hints={language_hints} korean_detected_or_expected={workflow.get('korean_detected_or_expected', False)}",
            blocker_id="korean-language-hint-detection-required",
            operator_action="Preserve Korean/English language hints from sidecars or filenames.",
        ),
        slot(
            "ocr-sidecar-text-provenance",
            ready=bool(ocr_text_hash and ocr_source_hash),
            evidence=f"ocr_text_sha256={ocr_text_hash} ocr_source_sha256={ocr_source_hash}",
            blocker_id="ocr-sidecar-text-provenance-required",
            operator_action="Attach OCR sidecar file hash and bounded text hash.",
        ),
        slot(
            "translation-sidecar-text-provenance",
            ready=bool(translation_text_hash and translation_source_hash) or not bool(workflow.get("translation_required")),
            evidence=f"translation_required={workflow.get('translation_required', False)} translation_text_sha256={translation_text_hash} translation_source_sha256={translation_source_hash}",
            blocker_id="translation-sidecar-text-provenance-required",
            operator_action="Attach translation sidecar hash or explicitly record that translation is not required.",
        ),
        slot(
            "ocr-quality-confidence-metadata",
            ready=bool(quality_metrics) or bool(metadata) or ocr_sidecar.get("language_hint"),
            evidence=f"quality_metrics_present={bool(quality_metrics)} metadata_present={bool(metadata)} confidence={ocr_sidecar.get('confidence', '')}",
            blocker_id="ocr-quality-confidence-metadata-required",
            operator_action="Preserve confidence, language, and quality metrics for Korean OCR review.",
        ),
        slot(
            "side-by-side-review-citation",
            ready=bool(review_manifest.get("manifest_hash")) or bool(ocr_sidecar or translation_sidecar),
            evidence=f"review_manifest_hash={review_manifest.get('manifest_hash', '')} sidecars_present={bool(ocr_sidecar or translation_sidecar)}",
            blocker_id="side-by-side-review-citation-required",
            operator_action="Expose a side-by-side source viewer package with row hashes before citing OCR/translation text.",
        ),
        slot(
            "built-in-korean-ocr-engine-execution",
            ready=False,
            evidence="native_korean_ocr_execution=false",
            blocker_id="built-in-korean-ocr-engine-execution-required",
            operator_action="Run a native Korean OCR worker or attach external OCR logs tied to source hashes.",
        ),
        slot(
            "machine-translation-worker",
            ready=False,
            evidence="machine_translation_execution=false",
            blocker_id="machine-translation-worker-required",
            operator_action="Run a translation worker or attach external translation logs tied to OCR text hashes.",
        ),
        slot(
            "ocr-engine-version-and-language-pack-log",
            ready=False,
            evidence="ocr_engine_version_and_language_pack_log=false",
            blocker_id="ocr-engine-version-and-language-pack-log-required",
            operator_action="Capture OCR engine path/version and Korean language-pack versions.",
        ),
        slot(
            "confidence-calibration-corpus",
            ready=False,
            evidence="confidence_calibration_corpus=false",
            blocker_id="confidence-calibration-corpus-required",
            operator_action="Validate OCR language/confidence claims against known-answer Korean OCR fixtures.",
        ),
        slot(
            "certified-translation-or-reviewer-signoff",
            ready=False,
            evidence="certified_translation_or_reviewer_signoff=false",
            blocker_id="certified-translation-or-reviewer-signoff-required",
            operator_action="Attach certified translation evidence or reviewer signoff before report reliance.",
        ),
        slot(
            "trusted-korean-ocr-translation-review-diff",
            ready=trusted_diff_59.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff_59.get('status', 'missing')}",
            blocker_id=MEDIA_TRUSTED_DIFF_BLOCKERS[59],
            operator_action="Compare OCR/translation rows against trusted Korean review manifests.",
        ),
    ]
    blockers = sorted(
        str(slot_row.get("blocker_id"))
        for slot_row in validation_slots
        if slot_row.get("status") != "complete" and slot_row.get("blocker_id")
    )
    ready_slot_count = sum(1 for slot_row in validation_slots if slot_row.get("status") == "complete")
    plan_core: dict[str, object] = {
        "profile_version": KOREAN_OCR_TRANSLATION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 59,
        "gap_id": "#59",
        "batch_id": "commercial-uplift-056-060",
        "selected_track": "korean-ocr-translation-report-validation",
        "context": context,
        "source_path": str(source_path),
        "source_sha256": str(source_hashes.get("sha256") or ""),
        "language_hints": list(language_hints),
        "korean_detected_or_expected": bool(workflow.get("korean_detected_or_expected")),
        "translation_required": bool(workflow.get("translation_required")),
        "ocr_text_sha256": ocr_text_hash,
        "translation_text_sha256": translation_text_hash,
        "review_manifest_hash": str(review_manifest.get("manifest_hash") or ""),
        "trusted_diff_status": str(trusted_diff_59.get("status") or "missing"),
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": len(blockers),
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(KOREAN_OCR_TRANSLATION_REPORT_GRADE_VALIDATION_BLOCKERS),
        "validation_commands": [
            "rapidtriage artifacts <case-root> --kind media-image",
            "GET /api/runs/<run_id>/source-ocr-translation?path=<image-path>&include_text=true",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-051-060-known-answer.json --limit 59 --json",
        ],
        "report_guidance": {
            "allowed_use": "side-by-side-korean-ocr-translation-triage-pivot",
            "forbidden_claim": "native Korean OCR, machine translation, or certified translation completeness",
            "required_disclaimer": (
                "Korean OCR/translation sidecars are review aids until OCR/translation execution logs, engine versions, "
                "confidence calibration, certified translation or reviewer signoff, and trusted Korean review diffs are attached."
            ),
        },
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}


def build_image_gallery_manifest(*, details: Mapping[str, object], source_path: Path) -> dict[str, object]:
    hashes = details.get("hashes") if isinstance(details.get("hashes"), Mapping) else {}
    thumbnail = details.get("thumbnail_preview") if isinstance(details.get("thumbnail_preview"), Mapping) else {}
    classification = details.get("visual_classification") if isinstance(details.get("visual_classification"), Mapping) else {}
    steganography_profile = (
        details.get("steganography_suspicion_profile") if isinstance(details.get("steganography_suspicion_profile"), Mapping) else {}
    )
    authenticity_profile = details.get("media_authenticity_profile") if isinstance(details.get("media_authenticity_profile"), Mapping) else {}
    exif_gps_profile = details.get("exif_gps_profile") if isinstance(details.get("exif_gps_profile"), Mapping) else {}
    exif_map_review_profile = (
        details.get("exif_map_review_profile") if isinstance(details.get("exif_map_review_profile"), Mapping) else {}
    )
    row_core = {
        "source_path": str(source_path),
        "entry_name": str(details.get("entry_name") or source_path.name),
        "source_format": str(details.get("source_format") or source_path.suffix.lower().lstrip(".")),
        "source_size": details.get("source_size"),
        "decoded": bool(details.get("decoded")),
        "width": details.get("width"),
        "height": details.get("height"),
        "channel_count": details.get("channel_count"),
        "sha256": str(hashes.get("sha256") or ""),
        "perceptual_hash": str(details.get("perceptual_hash") or ""),
        "similarity_bucket": str(details.get("similarity_bucket") or ""),
        "thumbnail_sha256": str(thumbnail.get("sha256") or ""),
        "classification_label": str(classification.get("label") or ""),
        "classification_status": str(classification.get("validation_status") or ""),
        "exif_gps_present": bool(exif_gps_profile.get("has_gps")),
        "exif_gps_latitude": exif_gps_profile.get("latitude"),
        "exif_gps_longitude": exif_gps_profile.get("longitude"),
        "exif_gps_datetime_utc_candidate": str(exif_gps_profile.get("gps_datetime_utc_candidate") or ""),
        "steganography_suspicion_level": str(steganography_profile.get("suspicion_level") or ""),
        "steganography_trailing_data_bytes": str(steganography_profile.get("trailing_data_bytes") or ""),
        "media_authenticity_suspicion_level": str(authenticity_profile.get("suspicion_level") or ""),
    }
    manifest_core: dict[str, object] = {
        "manifest_version": "image-gallery-source-manifest-v1",
        "item_number": 56,
        "commercial_gap_ids": ["#56"],
        "path": str(source_path),
        "source_viewer_locator": {
            "viewer": "source-image-gallery",
            "path": str(source_path),
            "similarity_bucket": row_core["similarity_bucket"],
            "open_action": "open-image-gallery-at-anchor",
        },
        "map_source_viewer_locator": exif_map_review_profile.get("source_viewer_locator", {}),
        "image_row": row_core,
        "image_row_hash": stable_payload_sha256(row_core),
        "tag_suggestions": image_tag_suggestions(details),
        "report_selection_hint": "Verify source hash, thumbnail consistency, and context before report inclusion.",
        "blockers": [
            "trusted-image-gallery-manifest-diff-required-before-court-use",
            "persistent-gallery-tags-not-implemented",
            "ml-similarity-and-sensitive-media-classifier-not-validated",
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def image_tag_suggestions(details: Mapping[str, object]) -> list[str]:
    tags = ["image"]
    classification = details.get("visual_classification") if isinstance(details.get("visual_classification"), Mapping) else {}
    label = str(classification.get("label") or "")
    if label:
        tags.append(label)
    if details.get("ocr_sidecar"):
        tags.append("ocr-sidecar")
    if details.get("similarity_bucket"):
        tags.append("similarity-bucketed")
    exif_gps_profile = details.get("exif_gps_profile") if isinstance(details.get("exif_gps_profile"), Mapping) else {}
    if exif_gps_profile.get("has_gps"):
        tags.append("geotagged")
    if not details.get("decoded"):
        tags.append("decode-warning")
    risk_flags = details.get("risk_flags") if isinstance(details.get("risk_flags"), list) else []
    if "steganography-suspicion-candidate" in risk_flags:
        tags.append("steganography-review")
    if "ai-generation-metadata-candidate" in risk_flags:
        tags.append("ai-generation-review")
    if "editing-tool-metadata-candidate" in risk_flags:
        tags.append("editing-metadata-review")
    return tags


def media_report_grade_assessment() -> dict[str, object]:
    return {
        "status": "triage-only-validation-required",
        "commercial_gap_ids": ["#56", "#58", "#59"],
        "ready_for_court_report": False,
        "blockers": list(MEDIA_REPORT_GRADE_BLOCKERS),
        "recommended_validation": [
            "Verify image hashes, thumbnail/source consistency, OCR sidecar provenance, and translation accuracy before report inclusion.",
            "Use validated media/OCR tools for sensitive image classification, full gallery workflows, and certified translation.",
        ],
    }


def media_core_accuracy_gates(*, details: dict[str, object], source_path: Path) -> list[dict[str, object]]:
    evidence_refs = [
        f"source_path:{source_path}",
        f"source_format:{details.get('source_format', '')}",
        f"source_size:{details.get('source_size', '')}",
    ]
    hashes = details.get("hashes") if isinstance(details.get("hashes"), dict) else {}
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")
    trusted_diffs = details.get("media_trusted_diffs") if isinstance(details.get("media_trusted_diffs"), Mapping) else {}
    for number in (56, 58, 59):
        diff = trusted_diffs.get(str(number)) if isinstance(trusted_diffs.get(str(number)), Mapping) else {}
        evidence_refs.append(f"trusted_diff_{number}_status:{diff.get('status', 'missing')}")
    korean_translation_plan = (
        details.get("korean_ocr_translation_report_grade_validation_plan")
        if isinstance(details.get("korean_ocr_translation_report_grade_validation_plan"), Mapping)
        else {}
    )
    if korean_translation_plan.get("validation_plan_sha256"):
        evidence_refs.append(
            f"korean_ocr_translation_report_grade_validation_plan_sha256:{korean_translation_plan.get('validation_plan_sha256')}"
        )
        evidence_refs.append(
            f"korean_ocr_translation_report_grade_ready_slot_count:{korean_translation_plan.get('ready_slot_count', 0)}"
        )
        evidence_refs.append(
            f"korean_ocr_translation_report_grade_blocking_slot_count:{korean_translation_plan.get('blocking_slot_count', 0)}"
        )

    item56: list[str] = []
    if details.get("hashes") and (details.get("width") is not None or details.get("decoded") is not None):
        item56.append("image metadata and source hashes")
    if details.get("thumbnail_preview") or details.get("decoded") is not None:
        item56.append("thumbnail or preview metadata")
    if details.get("similarity_bucket"):
        item56.append("perceptual similarity bucket")
    if details.get("gallery_review_mode"):
        item56.append("tag/report selection hints")
    gallery_manifest = details.get("image_gallery_manifest") if isinstance(details.get("image_gallery_manifest"), Mapping) else {}
    if gallery_manifest.get("manifest_hash"):
        item56.append("image gallery source manifest")
    if gallery_manifest.get("image_row_hash"):
        item56.append("image gallery row hash")
    if details.get("steganography_suspicion_profile"):
        item56.append("steganography suspicion triage profile")
    if details.get("media_authenticity_profile"):
        item56.append("media authenticity metadata profile")
    exif_gps_profile = details.get("exif_gps_profile") if isinstance(details.get("exif_gps_profile"), Mapping) else {}
    if exif_gps_profile.get("has_gps"):
        item56.append("EXIF GPS map pivot")
        evidence_refs.append(f"exif_gps:{exif_gps_profile.get('latitude')},{exif_gps_profile.get('longitude')}")
    if not MEDIA_NATIVE_CAPABILITIES["deepfake_detection"]:
        item56.append("visual-classifier limitation warning")
    if trusted_media_diff_passed(trusted_diffs, 56):
        item56.append(MEDIA_TRUSTED_DIFF_CHECKS[56])

    ocr_sidecar = details.get("ocr_sidecar") if isinstance(details.get("ocr_sidecar"), dict) else {}
    item58: list[str] = []
    if details.get("ocr_plan"):
        item58.append("queue item generation")
    if (ocr_sidecar.get("sha256") or ocr_sidecar.get("source_sha256")) and ocr_sidecar.get("text_sha256"):
        item58.append("sidecar import and hashes")
    if details.get("ocr_queue_assessment"):
        item58.append("retry state handling")
    if ocr_sidecar.get("metadata") is not None:
        item58.append("engine/metadata preservation")
    if not MEDIA_NATIVE_CAPABILITIES["native_ocr_execution"]:
        item58.append("native OCR limitation warning")
    if trusted_media_diff_passed(trusted_diffs, 58):
        item58.append(MEDIA_TRUSTED_DIFF_CHECKS[58])

    translation_sidecar = details.get("translation_sidecar") if isinstance(details.get("translation_sidecar"), dict) else {}
    workflow = details.get("korean_ocr_translation_workflow") if isinstance(details.get("korean_ocr_translation_workflow"), dict) else {}
    item59: list[str] = []
    if workflow.get("language_hints") or details.get("ocr_plan"):
        item59.append("Korean language hinting")
    if ocr_sidecar.get("quality_metrics"):
        item59.append("OCR quality metrics")
    if translation_sidecar:
        item59.append("translation sidecar import")
    if ocr_sidecar.get("metadata") is not None:
        item59.append("confidence/engine metadata")
    if not MEDIA_NATIVE_CAPABILITIES["machine_translation_execution"]:
        item59.append("human translation validation warning")
    if trusted_media_diff_passed(trusted_diffs, 59):
        item59.append(MEDIA_TRUSTED_DIFF_CHECKS[59])
    if korean_translation_plan.get("validation_plan_sha256"):
        item59.append("Korean OCR/translation report-grade validation plan")
    if int(korean_translation_plan.get("ready_slot_count") or 0) >= 6:
        item59.append("Korean OCR/translation ready slots")

    return [
        build_accuracy_gate(56, satisfied_checks=item56, evidence_refs=evidence_refs),
        build_accuracy_gate(58, satisfied_checks=item58, evidence_refs=evidence_refs),
        build_accuracy_gate(59, satisfied_checks=item59, evidence_refs=evidence_refs),
    ]


def media_image_commercial_uplift_evidence(*, details: Mapping[str, object], source_path: Path) -> dict[str, object]:
    gates = details.get("core_accuracy_gates") if isinstance(details.get("core_accuracy_gates"), list) else []
    passed_by_item: dict[str, list[str]] = {}
    for gate in gates:
        if isinstance(gate, Mapping) and gate.get("gap_id") in {"#56", "#58", "#59"}:
            passed_by_item[str(gate["gap_id"])] = list(gate.get("satisfied_checks") or [])
    ocr_sidecar = details.get("ocr_sidecar") if isinstance(details.get("ocr_sidecar"), Mapping) else {}
    translation_sidecar = details.get("translation_sidecar") if isinstance(details.get("translation_sidecar"), Mapping) else {}
    trusted_diffs = details.get("media_trusted_diffs") if isinstance(details.get("media_trusted_diffs"), Mapping) else {}
    gallery_manifest = details.get("image_gallery_manifest") if isinstance(details.get("image_gallery_manifest"), Mapping) else {}
    korean_translation_plan = (
        details.get("korean_ocr_translation_report_grade_validation_plan")
        if isinstance(details.get("korean_ocr_translation_report_grade_validation_plan"), Mapping)
        else {}
    )
    exif_gps_profile = details.get("exif_gps_profile") if isinstance(details.get("exif_gps_profile"), Mapping) else {}
    exif_map_review_profile = (
        details.get("exif_map_review_profile") if isinstance(details.get("exif_map_review_profile"), Mapping) else {}
    )
    return {
        "batch_id": "commercial-uplift-056-060",
        "item_numbers": [56, 58, 59],
        "implementation_track": "image-gallery-ocr-review-gates",
        "source_refs": [
            f"source_path:{source_path}",
            f"source_sha256:{details.get('hashes', {}).get('sha256', '') if isinstance(details.get('hashes'), Mapping) else ''}",
            f"image_gallery_manifest_hash:{gallery_manifest.get('manifest_hash', '')}",
            f"exif_gps:{exif_gps_profile.get('latitude')},{exif_gps_profile.get('longitude')}" if exif_gps_profile.get("has_gps") else "exif_gps:not-present",
            f"ocr_sidecar:{ocr_sidecar.get('source_path', '')}",
            f"translation_sidecar:{translation_sidecar.get('source_path', '')}",
            f"korean_ocr_translation_report_grade_validation_plan_sha256:{korean_translation_plan.get('validation_plan_sha256', '')}",
        ],
        "reportability_decision": media_image_reportability_decision(
            failed_by_item={
                "#56": [
                    "dedicated-gallery-grid",
                    "persistent-tags",
                    "ml-visual-similarity",
                    "deepfake-classifier-validation",
                    *([] if trusted_media_diff_passed(trusted_diffs, 56) else [MEDIA_TRUSTED_DIFF_BLOCKERS[56]]),
                ],
                "#58": [
                    "native-ocr-engine-execution",
                    "engine-retry-logs",
                    "case-db-ocr-job-persistence",
                    *([] if trusted_media_diff_passed(trusted_diffs, 58) else [MEDIA_TRUSTED_DIFF_BLOCKERS[58]]),
                ],
                "#59": [
                    "built-in-korean-ocr-execution",
                    "machine-translation-worker",
                    "confidence-calibration-corpus",
                    *([] if trusted_media_diff_passed(trusted_diffs, 59) else [MEDIA_TRUSTED_DIFF_BLOCKERS[59]]),
                ],
            },
            ocr_sidecar=ocr_sidecar,
            translation_sidecar=translation_sidecar,
        ),
        "passed_validation_check_ids_by_item": passed_by_item,
        "failed_validation_check_ids_by_item": {
            "#56": [
                "dedicated-gallery-grid",
                "persistent-tags",
                "ml-visual-similarity",
                "deepfake-classifier-validation",
                *([] if trusted_media_diff_passed(trusted_diffs, 56) else [MEDIA_TRUSTED_DIFF_BLOCKERS[56]]),
            ],
            "#58": [
                "native-ocr-engine-execution",
                "engine-retry-logs",
                "case-db-ocr-job-persistence",
                *([] if trusted_media_diff_passed(trusted_diffs, 58) else [MEDIA_TRUSTED_DIFF_BLOCKERS[58]]),
            ],
            "#59": [
                "built-in-korean-ocr-execution",
                "machine-translation-worker",
                "confidence-calibration-corpus",
                *([] if trusted_media_diff_passed(trusted_diffs, 59) else [MEDIA_TRUSTED_DIFF_BLOCKERS[59]]),
            ],
        },
        "trusted_diffs": dict(trusted_diffs) if trusted_diffs else missing_media_trusted_diffs(),
        "commercial_blockers": list(MEDIA_REPORT_GRADE_BLOCKERS),
        "large_data_controls": {
            "source_size": int(details.get("source_size") or 0),
            "thumbnail_inline_available": bool(
                isinstance(details.get("thumbnail_preview"), Mapping) and details["thumbnail_preview"].get("available")
            ),
            "perceptual_hash_present": bool(details.get("perceptual_hash")),
            "similarity_bucket_present": bool(details.get("similarity_bucket")),
            "image_gallery_manifest_present": bool(gallery_manifest.get("manifest_hash")),
            "image_gallery_manifest_hash": str(gallery_manifest.get("manifest_hash") or ""),
            "image_gallery_row_hash": str(gallery_manifest.get("image_row_hash") or ""),
            "exif_gps_profile_present": bool(exif_gps_profile.get("has_gps")),
            "exif_map_review_status": str(exif_map_review_profile.get("status") or "no-gps-marker"),
            "ocr_sidecar_imported": bool(ocr_sidecar),
            "translation_sidecar_imported": bool(translation_sidecar),
            "korean_ocr_translation_report_grade_validation_plan_present": bool(
                korean_translation_plan.get("validation_plan_sha256")
            ),
            "korean_ocr_translation_report_grade_validation_plan_hash": str(
                korean_translation_plan.get("validation_plan_sha256") or ""
            ),
            "korean_ocr_translation_report_grade_ready_slot_count": int(korean_translation_plan.get("ready_slot_count") or 0),
            "korean_ocr_translation_report_grade_blocking_slot_count": int(korean_translation_plan.get("blocking_slot_count") or 0),
            "native_ocr_execution": False,
            "machine_translation_execution": False,
        },
        "reporting_status": "triage-only-validation-required",
    }


def media_image_reportability_decision(
    *,
    failed_by_item: Mapping[str, Sequence[str]],
    ocr_sidecar: Mapping[str, object],
    translation_sidecar: Mapping[str, object],
) -> dict[str, object]:
    blockers = {f"{item_id}:{check}" for item_id, checks in failed_by_item.items() for check in checks}
    return {
        "profile_version": "media-image-reportability-decision-v1",
        "commercial_gap_ids": ["#56", "#58", "#59"],
        "decision": "do-not-report-media-image-output-as-gallery-ocr-or-translation-complete",
        "allowed_use": "image-gallery-ocr-sidecar-triage-pivot",
        "blockers": sorted(blockers),
        "ocr_sidecar_imported": bool(ocr_sidecar),
        "translation_sidecar_imported": bool(translation_sidecar),
        "ready_for_court_report": False,
        "required_before_report": [
            "validate gallery virtualization, persistent tags, ML similarity, and sensitive/deepfake classifier behavior",
            "run or validate OCR engine execution logs, retry state, confidence calibration, and Case DB queue persistence",
            "attach certified Korean OCR/translation review evidence before reporting translated text",
        ],
    }


def missing_media_trusted_diffs() -> dict[str, dict[str, object]]:
    return {
        str(number): {
            "status": "missing",
            "blocker_id": blocker,
            "required_tools": sorted(MEDIA_TRUSTED_TOOLS),
        }
        for number, blocker in MEDIA_TRUSTED_DIFF_BLOCKERS.items()
    }


def trusted_media_diff_passed(trusted_diffs: Mapping[str, object], number: int) -> bool:
    diff = trusted_diffs.get(str(number)) if isinstance(trusted_diffs.get(str(number)), Mapping) else {}
    return diff.get("status") == "pass"


def build_media_trusted_diff(
    number: int,
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    blocker = MEDIA_TRUSTED_DIFF_BLOCKERS.get(number, "media-trusted-diff-required")
    rapid_index = index_media_trusted_rows(number, rapid_rows)
    trusted_index = index_media_trusted_rows(number, trusted_rows)
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in sorted(set(rapid_index) & set(trusted_index)):
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append({"row_key": key, "field": field, "rapid_value": rapid_value, "trusted_value": trusted_value})
    recognized = trusted_tool.strip().lower().replace(" ", "") in {item.replace(" ", "").lower() for item in MEDIA_TRUSTED_TOOLS}
    status = "pass" if recognized and rapid_index and trusted_index and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": "media-trusted-diff-v1",
        "gap_id": f"#{number}",
        "status": status,
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(set(rapid_index) & set(trusted_index)) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "mismatches": mismatches[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-media-output-as-report-grade-finding",
            "blockers": [] if status == "pass" else [blocker],
        },
    }


def index_media_trusted_rows(number: int, rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        path = str(row.get("source_path") or row.get("path") or "")
        key = hashlib.sha256(path.encode("utf-8", errors="replace")).hexdigest()[:16] if path else str(row.get("entry_name") or row.get("name") or "")
        if not key:
            continue
        if number == 56:
            hashes = row.get("hashes") if isinstance(row.get("hashes"), Mapping) else {}
            indexed[key] = {
                "sha256": str(hashes.get("sha256") or row.get("source_sha256") or ""),
                "width": str(row.get("width") or ""),
                "height": str(row.get("height") or ""),
                "perceptual_hash": str(row.get("perceptual_hash") or ""),
                "similarity_bucket": str(row.get("similarity_bucket") or ""),
            }
        elif number == 58:
            indexed[key] = {
                "source_sha256": str(row.get("source_sha256") or row.get("sha256") or ""),
                "sidecar_sha256": str(row.get("sidecar_sha256") or row.get("sha256") or ""),
                "text_sha256": str(row.get("text_sha256") or ""),
                "engine": str(row.get("engine") or ""),
            }
        else:
            indexed[key] = {
                "language_hint": str(row.get("language_hint") or row.get("source_language") or ""),
                "text_sha256": str(row.get("text_sha256") or ""),
                "translation_sha256": str(row.get("translation_sha256") or row.get("sha256") or ""),
                "review_status": str(row.get("review_status") or row.get("validation_status") or ""),
            }
    return indexed


_SIBLING_STEMS_LOCK = threading.Lock()
_SIBLING_STEMS_CACHE: OrderedDict[tuple[str, int], Counter[str]] = OrderedDict()
SIBLING_STEMS_CACHE_MAX_DIRECTORIES = 64
# A folder changed this recently may change again within the same mtime tick (HFS+ 1 s,
# FAT 2 s): its listing is used but not cached, or a same-tick addition would stay unseen.
SIBLING_STEMS_RACY_NS = 3_000_000_000


def clear_sibling_stems_cache() -> None:
    """Forget every cached folder listing (each collection / OCR queue run starts clean)."""
    with _SIBLING_STEMS_LOCK:
        _SIBLING_STEMS_CACHE.clear()


def _sibling_stems(directory: Path) -> Counter[str] | None:
    """Casefolded stems of the images in ``directory``, listed once per directory version.

    A collection asks this for every image with a stem sidecar: one ``listdir``
    per folder (keyed by the folder's mtime) keeps a large folder linear. A
    folder whose mtime is within ``SIBLING_STEMS_RACY_NS`` of now is listed
    every time (racy-git rule for coarse mtime file systems).
    """
    try:
        mtime_ns = directory.stat().st_mtime_ns
    except OSError:
        return None
    key = (str(directory), mtime_ns)
    with _SIBLING_STEMS_LOCK:
        cached = _SIBLING_STEMS_CACHE.get(key)
        if cached is not None:
            _SIBLING_STEMS_CACHE.move_to_end(key)
            return cached
    try:
        names = os.listdir(directory)
    except OSError:
        return None
    # Only images compete for a stem sidecar: OCR outputs (.hocr/.tsv/.pdf) and edit
    # sidecars (iOS .AAE) next to the one image never make its text ambiguous.
    stems = Counter(Path(name).stem.casefold() for name in names if Path(name).suffix.lower() in IMAGE_EXTENSIONS)
    if time.time_ns() - mtime_ns < SIBLING_STEMS_RACY_NS:
        return stems
    with _SIBLING_STEMS_LOCK:
        _SIBLING_STEMS_CACHE[key] = stems
        while len(_SIBLING_STEMS_CACHE) > SIBLING_STEMS_CACHE_MAX_DIRECTORIES:
            _SIBLING_STEMS_CACHE.popitem(last=False)
    return stems


def stem_shared_with_sibling(path: Path) -> bool:
    """Whether another image next to ``path`` has the same stem (``sample.png`` and ``sample.jpg``)."""
    stems = _sibling_stems(path.parent)
    if stems is None:
        return True  # unknown neighbours: a stem-only sidecar cannot be attributed
    own = 1 if path.suffix.lower() in IMAGE_EXTENSIONS else 0
    return stems[path.stem.casefold()] > own


def ocr_sidecar_candidates(path: Path) -> Iterator[Path]:
    """Every name :func:`load_ocr_sidecar` may read for ``path`` (no file system access).

    The stem-only names are listed even while another image shares the stem: a resume
    delta treats a change to any of them as a change to this image's row."""
    yield path.with_name(f"{path.name}.ocr.txt")
    yield path.with_name(f"{path.stem}.ocr.txt")
    yield path.with_suffix(".txt")


def read_sidecar_text(path: Path) -> str:
    """A text sidecar decoded by its BOM, UTF-8 or CP949, line ends as ``\\n`` (first 16 MiB)."""
    with path.open("rb") as handle:
        text, _codec = detect_and_decode_text(handle.read(SIDECAR_TEXT_MAX_BYTES), final=False)
    return text.replace("\r\n", "\n").replace("\r", "\n")


def load_ocr_sidecar(path: Path) -> dict[str, object]:
    """OCR text kept next to ``path``.

    ``<name>.ocr.txt`` names this file. A stem-only ``<stem>.ocr.txt`` or
    ``<stem>.txt`` is adopted only while no other image shares the stem, and is
    marked ``match="stem"`` so a stored OCR result for this exact file wins.
    """
    candidates = [(path.with_name(f"{path.name}.ocr.txt"), "file-name")]
    stem_candidates = [(path.with_name(f"{path.stem}.ocr.txt"), "stem"), (path.with_suffix(".txt"), "stem")]
    # The folder is listed only when a stem sidecar exists (most images have none).
    if any(is_folder_sidecar(candidate, path) for candidate, _match in stem_candidates) and not stem_shared_with_sibling(path):
        candidates += stem_candidates
    for candidate, match in candidates:
        if candidate == path or not is_folder_sidecar(candidate, path):
            continue
        try:
            raw = read_sidecar_text(candidate)
            stat = candidate.stat()
        except OSError:
            continue
        text = raw[:OCR_SIDECAR_MAX_CHARS]
        return {
            "source_path": str(candidate.resolve()),
            "source_format": "text",
            "source_size": stat.st_size,
            "source_sha256": compute_hashes(candidate).get("sha256", ""),
            "text": text,
            "text_sha256": hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest(),
            "character_count": len(text),
            "contains_hangul": contains_hangul(text),
            "language_hint": language_hint_for_text(text),
            "quality_metrics": ocr_quality_metrics(text),
            "truncated": len(raw) > OCR_SIDECAR_MAX_CHARS,
            "match": match,
        }
    return {}


def translation_sidecar_candidates(path: Path) -> Iterator[Path]:
    yield path.with_name(f"{path.name}.translation.txt")
    yield path.with_name(f"{path.name}.en.txt")
    yield path.with_name(f"{path.stem}.translation.txt")
    yield path.with_name(f"{path.stem}.en.txt")


def load_translation_sidecar(path: Path) -> dict[str, object]:
    for candidate in translation_sidecar_candidates(path):
        if not is_folder_sidecar(candidate, path):
            continue
        try:
            raw = read_sidecar_text(candidate)
            stat = candidate.stat()
        except OSError:
            continue
        text = raw[:TRANSLATION_SIDECAR_MAX_CHARS]
        return {
            "source_path": str(candidate.resolve()),
            "source_format": "text",
            "source_size": stat.st_size,
            "source_sha256": compute_hashes(candidate).get("sha256", ""),
            "text": text,
            "text_sha256": hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest(),
            "character_count": len(text),
            "source_language": "ko" if contains_hangul(path.name) else "unknown",
            "target_language": "en",
            "quality_metrics": ocr_quality_metrics(text),
            "truncated": len(raw) > TRANSLATION_SIDECAR_MAX_CHARS,
        }
    return {}


def classify_image(*, width: int, height: int, channel_count: int) -> dict[str, object]:
    aspect_ratio = round(width / height, 3) if height else 0
    if width >= 700 and height >= 400 and 1.2 <= aspect_ratio <= 2.4:
        label = "screenshot-candidate"
        confidence = 0.62
    elif channel_count == 1 or aspect_ratio < 0.8:
        label = "document-scan-candidate"
        confidence = 0.55
    else:
        label = "photo-or-image-candidate"
        confidence = 0.45
    return {
        "label": label,
        "confidence": confidence,
        "method": "dimension-channel-rule",
        "validation_status": "triage-hint",
    }


def contains_hangul(value: str) -> bool:
    return bool(HANGUL_RE.search(value))


def language_hint_for_text(value: str) -> str:
    has_hangul = contains_hangul(value)
    has_latin = any("a" <= character.lower() <= "z" for character in value)
    if has_hangul and has_latin:
        return "ko+en"
    if has_hangul:
        return "ko"
    if has_latin:
        return "en"
    return "unknown"


def ocr_quality_metrics(value: str) -> dict[str, object]:
    hangul_count = sum(1 for character in value if contains_hangul(character))
    latin_count = sum(1 for character in value if "a" <= character.lower() <= "z")
    digit_count = sum(1 for character in value if character.isdigit())
    whitespace_count = sum(1 for character in value if character.isspace())
    return {
        "character_count": len(value),
        "non_whitespace_count": sum(1 for character in value if not character.isspace()),
        "hangul_count": hangul_count,
        "latin_count": latin_count,
        "digit_count": digit_count,
        "whitespace_ratio": round(whitespace_count / max(len(value), 1), 3),
        "korean_text_present": hangul_count > 0,
    }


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

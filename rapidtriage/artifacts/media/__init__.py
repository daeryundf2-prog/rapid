"""Image, video and audio files: hashes, dimensions, embedded metadata, sidecars and review hints."""

from __future__ import annotations

from ...core.image_io import IMAGE_MAX_SOURCE_BYTES
from .av_sidecars import media_sidecar_candidates
from .byte_scan import (
    _media_scanner,
    entropy_from_counts,
    image_byte_profiles,
    media_authenticity_profile,
    media_review_risk_flags,
    read_prefix_tail,
    shannon_entropy,
    steganography_suspicion_profile,
)
from .constants import (
    AUDIO_EXTENSIONS,
    AV_EXTENSIONS,
    DECODABLE_IMAGE_FORMATS,
    DERIVED_SEMANTICS_VERSION,
    EMBEDDED_PAYLOAD_SIGNATURES,
    IMAGE_EXTENSIONS,
    MEDIA_AUTHENTICITY_TEXT_HINTS,
    MEDIA_EXTENSIONS,
    MEDIA_HASH_ALGORITHMS_BY_PROFILE,
    MEDIA_HASH_PROFILES,
    MEDIA_SUSPICION_PREFIX_BYTES,
    MEDIA_SUSPICION_TAIL_BYTES,
    PSD_EXTENSIONS,
    VIDEO_EXTENSIONS,
)
from .exif_profile import (
    exif_gps_map_review_profile,
    extract_exif_gps_profile,
    pillow_exif_gps_profile,
)
from .hashing import _media_hash_queue, iter_media_hashes
from .image_review import (
    build_image_gallery_manifest,
    build_korean_ocr_translation_report_grade_validation_plan,
)
from .pixels import (
    Image,
    PillowCv2Compat,
    average_hash,
    color_signature,
    cv2,
    decode_image_bytes,
    header_pixel_size,
    image_decoder_available,
    opencv_decode_refusal,
    pillow_8bit_gray,
    pillow_decode_as_bgr,
    pillow_image,
    pixel_limit_reason,
    preview_image_profile,
    safe_thumbnail_preview,
)
from .provider import MediaImageProvider
from .psd import parse_psd_xmp, psd_structure
from .records import build_image_record, build_media_av_record
from .structure import scan_image_structure, sniff_image_format
from .text_sidecars import (
    clear_sibling_stems_cache,
    contains_hangul,
    language_hint_for_text,
    load_ocr_sidecar,
    ocr_quality_metrics,
    stem_shared_with_sibling,
)

__all__ = [
    "AUDIO_EXTENSIONS",
    "AV_EXTENSIONS",
    "DECODABLE_IMAGE_FORMATS",
    "DERIVED_SEMANTICS_VERSION",
    "EMBEDDED_PAYLOAD_SIGNATURES",
    "IMAGE_EXTENSIONS",
    "IMAGE_MAX_SOURCE_BYTES",
    "MEDIA_AUTHENTICITY_TEXT_HINTS",
    "MEDIA_EXTENSIONS",
    "MEDIA_HASH_ALGORITHMS_BY_PROFILE",
    "MEDIA_HASH_PROFILES",
    "MEDIA_SUSPICION_PREFIX_BYTES",
    "MEDIA_SUSPICION_TAIL_BYTES",
    "PSD_EXTENSIONS",
    "VIDEO_EXTENSIONS",
    "Image",
    "MediaImageProvider",
    "PillowCv2Compat",
    "_media_hash_queue",
    "_media_scanner",
    "average_hash",
    "build_image_gallery_manifest",
    "build_image_record",
    "build_korean_ocr_translation_report_grade_validation_plan",
    "build_media_av_record",
    "clear_sibling_stems_cache",
    "color_signature",
    "contains_hangul",
    "cv2",
    "decode_image_bytes",
    "entropy_from_counts",
    "exif_gps_map_review_profile",
    "extract_exif_gps_profile",
    "header_pixel_size",
    "image_byte_profiles",
    "image_decoder_available",
    "iter_media_hashes",
    "language_hint_for_text",
    "load_ocr_sidecar",
    "media_authenticity_profile",
    "media_review_risk_flags",
    "media_sidecar_candidates",
    "ocr_quality_metrics",
    "opencv_decode_refusal",
    "parse_psd_xmp",
    "pillow_8bit_gray",
    "pillow_decode_as_bgr",
    "pillow_exif_gps_profile",
    "pillow_image",
    "pixel_limit_reason",
    "preview_image_profile",
    "psd_structure",
    "read_prefix_tail",
    "safe_thumbnail_preview",
    "scan_image_structure",
    "shannon_entropy",
    "sniff_image_format",
    "steganography_suspicion_profile",
    "stem_shared_with_sibling",
]

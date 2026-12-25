"""Artifact records of image, video and audio files."""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

from ...core import mediascan_engine
from ...core.deleted_storage import (
    POSSIBLY_REUSED_FLAG,
    POSSIBLY_REUSED_NOTE,
    STORAGE_REUSED_FLAG,
    possibly_reused,
    storage_reuse,
)
from ...core.hash_cache import compute_hashes_cached
from ...core.image_io import IMAGE_MAX_SOURCE_BYTES
from ...core.models import ArtifactRecord
from ...core.submission import compute_hashes
from .._shared import mapping_field, open_zone_labels
from .accuracy import (
    media_core_accuracy_gates,
    media_image_commercial_uplift_evidence,
    media_report_grade_assessment,
    missing_media_trusted_diffs,
)
from .av_container import (
    build_waveform_preview,
    media_container_profile,
    media_container_timestamp_fields,
)
from .av_sidecars import (
    codec_metadata_summary,
    find_codec_metadata_sidecars,
    find_media_preview_sidecars,
    find_transcript_sidecars,
)
from .byte_scan import image_byte_profiles, media_review_risk_flags
from .constants import (
    DECODABLE_IMAGE_FORMATS,
    EXTENSION_FORMATS,
    MEDIA_HASH_PROFILES,
    MEDIA_NATIVE_CAPABILITIES,
    METADATA_ONLY_DECODE_STATUSES,
    PARSER_VERSION,
    PIXELS_NOT_READ_STATUSES,
    PROVIDER_NAME,
)
from .exif_profile import (
    exif_gps_map_review_profile,
    extract_exif_gps_profile,
    image_exif_top_level_fields,
)
from .hashing import media_hash_algorithms
from .image_review import (
    build_image_gallery_manifest,
    build_korean_ocr_translation_report_grade_validation_plan,
    build_ocr_and_classifier_validation,
    classify_image,
    image_gallery_review_mode,
)
from .pixels import (
    COLOR_SIGNATURE_METHOD,
    average_hash,
    decode_image,
    header_pixel_size,
    image_header_profile,
    pillow_image,
    pixel_limit_reason,
    safe_color_signature,
    safe_thumbnail_preview,
    structure_problem,
    undecoded_reason,
)
from .psd import psd_detail_fields
from .structure import format_family, scan_image_structure
from .values import parse_int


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
    details.update(_storage_reuse_fields(path, ()))
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=f"media-{media_kind}",
        path=str(resolved),
        supported=True,
        details=details,
    )


# ---------------------------------------------------------------------------
# Native (stdlib) container sniffing, JPEG/PNG/WebP/GIF/BMP/HEIF structure,
# TIFF/EXIF IFD walking and ISO-BMFF (MP4/MOV) box parsing. Every offset read
# from the file is bounds-checked against the buffer before it is followed.
# ---------------------------------------------------------------------------


def _storage_reuse_fields(path: Path, risk_flags: Iterable[str]) -> dict[str, object]:
    """The warning of a recovered deleted file whose storage other files have, or may have, taken since; empty for every other file.

    WHY: such a copy is often a whole, later picture, whose capture time and place would pass for those of the deleted one."""
    if not storage_reuse(path):
        if not possibly_reused(path):
            return {}
        return {"risk_flags": sorted({*risk_flags, POSSIBLY_REUSED_FLAG}), "deleted_storage_note": POSSIBLY_REUSED_NOTE}
    return {
        "risk_flags": sorted({*risk_flags, STORAGE_REUSED_FLAG}),
        "deleted_storage_note": (
            "복구한 삭제 파일의 저장 자리를 나중에 다른 파일이 썼습니다. 그림이나 소리, 촬영 시각과 위치는 그 다른 파일의 것일 수 있습니다."
        ),
    }


def iso_utc_from_epoch(value: float) -> str:
    try:
        return dt.datetime.fromtimestamp(value, tz=dt.timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return ""


def _capped_header_profile(path: Path, *, source_size: int, content_format: str) -> dict[str, object]:
    """Header fields read under the evidence profile's byte and pixel caps, without decoding pixels."""
    header = image_header_profile(path, source_size=source_size, capped=True, load_pixels=False)
    if (
        header.get("parse_status") == "skipped-too-large" and not header.get("width")
        and content_format in DECODABLE_IMAGE_FORMATS and pillow_image() is not None
    ):
        # WHY: A recognized format with unreadable header dimensions cannot be classified
        # safely by decoding pixels before the size check.
        header["parse_status"] = "decode-failed"
        header["error"] = "Image dimensions could not be read from the header"
    return header


def _skipped_image_fields(header: Mapping[str, object], structure: Mapping[str, object]) -> dict[str, object]:
    fields: dict[str, object] = {
        "decoded": False,
        "decode_status": header["parse_status"],
        "decode_reason": header.get("reason"),
        "perceptual_hash_status": (
            "skipped: too large"
            if header["parse_status"] == "skipped-too-large"
            else "unavailable: Pillow is not installed"
        ),
        "coverage_status": "container-metadata-only",
    }
    if header.get("width") and header.get("height"):
        fields.update(width=header["width"], height=header["height"], dimension_source="image-header")
    elif structure.get("ispe_width") and structure.get("ispe_height"):
        fields.update(width=structure["ispe_width"], height=structure["ispe_height"], dimension_source="heif-ispe")
    return fields


def _undecoded_image_fields(
    content_format: str,
    structure: Mapping[str, object],
    *,
    decode_error: str,
    pixel_limit: str,
    header_size: tuple[int, int] | None,
) -> tuple[str, dict[str, object]]:
    """Artifact type and fields of an image whose pixels were not decoded."""
    decode_status, decode_reason = undecoded_reason(content_format, structure, decode_error, pixel_limit)
    fields: dict[str, object] = {
        "decoded": False,
        "decode_status": decode_status,
        "decode_reason": decode_reason,
        "parser_confidence": 0.35 if decode_status not in METADATA_ONLY_DECODE_STATUSES else 0.6,
        "ocr_candidate": True,
        "note": decode_reason,
    }
    if decode_error:
        fields["decode_error"] = decode_error
    if structure.get("ispe_width") and structure.get("ispe_height"):
        # HEIF without a pixel decoder: the container's ispe property still gives the size.
        fields["width"] = int(structure["ispe_width"])  # type: ignore[call-overload]
        fields["height"] = int(structure["ispe_height"])  # type: ignore[call-overload]
        fields["dimension_source"] = "heif-ispe"
    elif pixel_limit and header_size:
        # Over the pixel ceiling: the size still comes from the header (no pixels decoded).
        fields["width"], fields["height"] = header_size
        fields["dimension_source"] = "image-header"
    # Unsupported-but-valid containers (HEIC/AVIF without a plugin), images read where no decoder is
    # installed and images over the pixel ceiling are not "unreadable": they keep the image type and
    # say why pixels are missing — unless the structure scan already found the container damaged.
    damaged = decode_status in PIXELS_NOT_READ_STATUSES and bool(structure_problem(structure))
    metadata_only = decode_status in METADATA_ONLY_DECODE_STATUSES and not damaged
    fields["coverage_status"] = "container-metadata-only" if metadata_only else "unreadable-image-content"
    return "media-image" if metadata_only else "media-image-unreadable", fields


def _decoded_image_fields(image, decoder: str) -> dict[str, object]:
    height, width = image.shape[:2]
    channel_count = int(image.shape[2]) if len(image.shape) == 3 else 1
    perceptual_hash = average_hash(image)
    return {
        "decoded": True,
        "decode_status": "decoded",
        "decoder": decoder,
        "parser_confidence": 0.86,
        "width": int(width),
        "height": int(height),
        "dimension_source": "decoded-pixels",
        "coverage_status": "decoded-image",
        "channel_count": channel_count,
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
        "visual_classification": classify_image(width=int(width), height=int(height), channel_count=channel_count),
        "thumbnail_preview": safe_thumbnail_preview(image),
    }


def _stored_tiff_size(structure: Mapping[str, object], details: Mapping[str, object]) -> dict[str, object]:
    """Size of a TIFF as stored, as every other format gives it, when the decoder turned the picture upright."""
    fields = mapping_field(mapping_field(structure, "exif"), "fields") if structure.get("content_format") == "tiff" else {}
    width, height = fields.get("image_width"), fields.get("image_length")
    if width == height or (width, height) != (details.get("height"), details.get("width")):
        return {}
    return {"width": width, "height": height, "dimension_source": "tiff-tags"}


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
        workflow=mapping_field(details, "korean_ocr_translation_workflow"),
        ocr_sidecar=mapping_field(details, "ocr_sidecar"),
        translation_sidecar=mapping_field(details, "translation_sidecar"),
        trusted_diffs=details["media_trusted_diffs"],
    )
    details["korean_ocr_translation_report_grade_validation_plan_hash"] = details[
        "korean_ocr_translation_report_grade_validation_plan"
    ]["validation_plan_sha256"]
    structure = scan_image_structure(resolved)
    details.update(image_format_fields(resolved, structure))
    if isinstance(structure.get("psd"), Mapping):
        details.update(psd_detail_fields(structure["psd"]))  # type: ignore[arg-type]
    if isinstance(structure.get("embedded_dates"), Mapping):
        details.update(structure["embedded_dates"])  # type: ignore[arg-type]
    # WHY: format rule (XMP date): the offset is optional, and a date without one is no UTC timestamp.
    details.update(open_zone_labels(details, ("xmp_create_date", "xmp_modify_date", "xmp_metadata_date")))
    content_format = str(structure.get("content_format") or "")
    header: dict[str, object] = {}
    if media_hash_profile == "evidence" and (
        content_format in DECODABLE_IMAGE_FORMATS or stat_result.st_size > IMAGE_MAX_SOURCE_BYTES
    ):
        header = _capped_header_profile(resolved, source_size=stat_result.st_size, content_format=content_format)
    header_status = header.get("parse_status")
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
    artifact_type = "media-image"
    if header_status in ("skipped-too-large", "skipped-dimensions-unverified"):
        details.update(_skipped_image_fields(header, structure))
    elif image is None:
        artifact_type, undecoded = _undecoded_image_fields(
            content_format, structure, decode_error=decode_error, pixel_limit=pixel_limit, header_size=header_size
        )
        details.update(undecoded)
    else:
        details.update(_decoded_image_fields(image, decoder))
        details.update(_stored_tiff_size(structure, details))
    classification = mapping_field(details, "visual_classification")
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
    details.update(_storage_reuse_fields(path, details["risk_flags"]))  # type: ignore[arg-type]
    details["image_gallery_manifest"] = build_image_gallery_manifest(details=details, source_path=resolved)
    details["image_gallery_manifest_hash"] = details["image_gallery_manifest"]["manifest_hash"]
    details["core_accuracy_gates"] = media_core_accuracy_gates(details=details, source_path=resolved)
    details["commercial_uplift_evidence"] = media_image_commercial_uplift_evidence(details=details, source_path=resolved)
    return mediascan_engine.ScannedImageRecord(
        scan_build=scan_provenance,
        provider=PROVIDER_NAME,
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

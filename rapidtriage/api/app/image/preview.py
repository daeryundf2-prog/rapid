"""Image source preview."""

from __future__ import annotations

from pathlib import Path

from ..constants import SOURCE_VIEWER_VERSION


def _image_payload(source_path: Path) -> dict[str, object]:
    """The ``image`` block of a preview, from the image record of the media collector."""
    from ....artifacts.media import build_image_record

    artifact = build_image_record(source_path)
    details = artifact.details
    thumbnail = details.get("thumbnail_preview") if isinstance(details.get("thumbnail_preview"), dict) else {}
    return {
        "decoded": bool(details.get("decoded")),
        # Why there are no pixels (decoder-unavailable = 썸네일 꺼짐(Pillow 없음), not a damaged file).
        "decode_status": str(details.get("decode_status") or ""),
        "decode_reason": str(details.get("decode_reason") or ""),
        "width": details.get("width"),
        "height": details.get("height"),
        "channel_count": details.get("channel_count"),
        "hashes": details.get("hashes") if isinstance(details.get("hashes"), dict) else {},
        "perceptual_hash": str(details.get("perceptual_hash") or ""),
        "similarity_bucket": str(details.get("similarity_bucket") or ""),
        "visual_classification": details.get("visual_classification") if isinstance(details.get("visual_classification"), dict) else {},
        "thumbnail_preview": thumbnail,
        "ocr_plan": details.get("ocr_plan") if isinstance(details.get("ocr_plan"), dict) else {},
        "translation_plan": details.get("translation_plan") if isinstance(details.get("translation_plan"), dict) else {},
        "ocr_sidecar": details.get("ocr_sidecar") if isinstance(details.get("ocr_sidecar"), dict) else {},
        "translation_sidecar": details.get("translation_sidecar") if isinstance(details.get("translation_sidecar"), dict) else {},
        "korean_ocr_translation_profile": {
            "has_ocr_sidecar": bool(details.get("ocr_sidecar")),
            "has_translation_sidecar": bool(details.get("translation_sidecar")),
        },
    }


def build_image_preview(source_path: Path, *, image_url: str) -> dict[str, object]:
    try:
        image_payload = _image_payload(source_path)
    except Exception as exc:
        image_payload = {"decoded": False, "error": str(exc), "hashes": {}}
    return {
        "preview_type": "image",
        "image_url": image_url,
        "message": "Image preview and gallery review metadata are available.",
        "viewer_metadata": {
            "source_format": source_path.suffix.lower().lstrip(".") or "image",
            "strategy": "image-gallery-preview",
            "preview_status": "available" if image_payload.get("decoded") else "metadata-only",
            "parser": "rapidtriage.source-viewer.image-gallery",
            "parser_version": SOURCE_VIEWER_VERSION,
        },
        "image": image_payload,
    }

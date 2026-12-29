"""OCR text, metadata and translation sidecars of an image."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from ...artifacts.media import (
    contains_hangul,
    language_hint_for_text,
    ocr_quality_metrics,
    stem_shared_with_sibling,
)
from ..submission import compute_hashes

OCR_SIDECAR_CANDIDATE_SUFFIXES = (
    ".ocr.txt",
    ".txt",
    ".srt",
    ".vtt",
)
OCR_METADATA_SUFFIXES = (
    ".ocr.json",
    ".ocr.meta.json",
)
TRANSLATION_SIDECAR_SUFFIXES = (
    ".translation.txt",
    ".en.txt",
)
OCR_SIDECAR_MAX_CHARS = 20_000
TRANSLATION_SIDECAR_MAX_CHARS = 20_000


def load_ocr_sidecar_with_metadata(path: Path) -> dict[str, object]:
    for candidate in ocr_sidecar_candidates(path):
        if not candidate.is_file():
            continue
        try:
            raw = candidate.read_text(encoding="utf-8", errors="replace")
            stat = candidate.stat()
        except OSError:
            continue
        text = raw[:OCR_SIDECAR_MAX_CHARS]
        metadata = load_ocr_metadata(path, candidate)
        return {
            "path": str(candidate.resolve()),
            "name": candidate.name,
            "size": stat.st_size,
            "sha256": compute_hashes(candidate).get("sha256", ""),
            "text": text,
            "text_sha256": hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest(),
            "language_hint": language_hint_for_text(text),
            "contains_hangul": contains_hangul(text),
            "metadata": metadata,
            "truncated": len(raw) > OCR_SIDECAR_MAX_CHARS,
        }
    return {}


def load_translation_sidecar(path: Path) -> dict[str, object]:
    candidates = [
        path.with_name(f"{path.name}.translation.txt"),
        path.with_name(f"{path.name}.en.txt"),
    ]
    stem_candidates = [
        path.with_name(f"{path.stem}.translation.txt"),
        path.with_name(f"{path.stem}.en.txt"),
    ]
    stem_candidates.extend(path.with_suffix(suffix) for suffix in TRANSLATION_SIDECAR_SUFFIXES)
    # WHY: a stem-only translation beside two same-stem images is unattributable evidence (OCR rule).
    if any(candidate.is_file() for candidate in stem_candidates) and not stem_shared_with_sibling(path):
        candidates.extend(stem_candidates)
    seen: set[Path] = set()
    for candidate in candidates:
        if candidate in seen or not candidate.is_file():
            continue
        seen.add(candidate)
        try:
            raw = candidate.read_text(encoding="utf-8", errors="replace")
            stat = candidate.stat()
        except OSError:
            continue
        text = raw[:TRANSLATION_SIDECAR_MAX_CHARS]
        return {
            "path": str(candidate.resolve()),
            "name": candidate.name,
            "size": stat.st_size,
            "sha256": compute_hashes(candidate).get("sha256", ""),
            "text": text,
            "text_sha256": hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest(),
            "source_language": "ko" if contains_hangul(path.name) else "unknown",
            "target_language": "en",
            "quality_metrics": ocr_quality_metrics(text),
            "truncated": len(raw) > TRANSLATION_SIDECAR_MAX_CHARS,
        }
    return {}


def ocr_sidecar_candidates(path: Path) -> list[Path]:
    """OCR sidecars of ``path``: ``<name>.ocr.txt``, then the stem-only ones.

    A stem-only sidecar (``<stem>.ocr.txt``, ``<stem>.txt``/``.srt``/``.vtt``) is
    offered only while no other image shares the stem (``sample.png`` and
    ``sample.jpg``): it could belong to either. The folder is listed only when
    such a file exists (media.stem_shared_with_sibling).
    """
    stem_candidates: list[Path] = [path.with_name(f"{path.stem}.ocr.txt")]
    stem_candidates.extend(path.with_suffix(suffix) for suffix in OCR_SIDECAR_CANDIDATE_SUFFIXES)
    candidates = [path.with_name(f"{path.name}.ocr.txt")]
    if any(candidate.is_file() for candidate in stem_candidates) and not stem_shared_with_sibling(path):
        candidates.extend(stem_candidates)
    seen: set[Path] = set()
    unique: list[Path] = []
    for candidate in candidates:
        if candidate not in seen:
            seen.add(candidate)
            unique.append(candidate)
    return unique


def load_ocr_metadata(path: Path, sidecar: Path) -> dict[str, object]:
    candidates = [
        sidecar.with_suffix(sidecar.suffix + ".json"),
        *(path.with_name(path.name + suffix) for suffix in OCR_METADATA_SUFFIXES),
    ]
    shared = [path.with_suffix(suffix) for suffix in OCR_METADATA_SUFFIXES]
    if any(candidate.is_file() for candidate in shared) and not stem_shared_with_sibling(path):
        candidates.extend(shared)
    for candidate in candidates:
        if not candidate.is_file():
            continue
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict):
            return {
                "path": str(candidate.resolve()),
                "language": str(payload.get("language") or payload.get("language_hint") or ""),
                "confidence": optional_float(payload.get("confidence")),
                "engine": str(payload.get("engine") or ""),
                "engine_version": str(payload.get("engine_version") or payload.get("version") or ""),
            }
    return {}


def optional_float(value: object) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None

"""OCR text, metadata and translation sidecars of an image."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from ...artifacts.media import (
    contains_hangul,
    language_hint_for_text,
    stem_shared_with_sibling,
)
from ...artifacts.media.text_sidecars import (
    load_translation_sidecar as media_translation,
)
from ...artifacts.media.text_sidecars import read_sidecar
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
OCR_SIDECAR_MAX_CHARS = 20_000


def load_ocr_sidecar_with_metadata(path: Path, *, warnings: list[str] | None = None) -> dict[str, object]:
    for candidate in ocr_sidecar_candidates(path):
        if not candidate.is_file():
            continue
        read = read_sidecar(candidate, OCR_SIDECAR_MAX_CHARS, warnings)
        if read is None:
            continue
        text, size, truncated = read
        metadata = load_ocr_metadata(path, candidate)
        return {
            "path": str(candidate.resolve()),
            "name": candidate.name,
            "size": size,
            "sha256": compute_hashes(candidate).get("sha256", ""),
            "text": text,
            "text_sha256": hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest(),
            "language_hint": language_hint_for_text(text),
            "contains_hangul": contains_hangul(text),
            "metadata": metadata,
            "truncated": truncated,
        }
    return {}


def load_translation_sidecar(path: Path, *, source_language: str = "unknown", warnings: list[str] | None = None) -> dict[str, object]:
    record = media_translation(path, source_language=source_language, warnings=warnings)
    if not record:
        return {}
    for key in ("path", "size", "sha256"):
        record[key] = record.pop("source_" + key)
    record["name"] = Path(str(record["path"])).name
    return record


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
            payload = json.loads(candidate.read_bytes())
        except (OSError, ValueError, RecursionError):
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

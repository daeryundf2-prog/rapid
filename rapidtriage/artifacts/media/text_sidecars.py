"""OCR and translation sidecars that belong to one image."""

from __future__ import annotations

import hashlib
import os
import threading
import time
from collections import Counter, OrderedDict
from collections.abc import Iterator
from pathlib import Path

from ...core.doc_text.decoding import detect_and_decode_text
from ...core.source_paths import is_folder_sidecar
from ...core.submission import compute_hashes
from .constants import (
    HANGUL_RE,
    IMAGE_EXTENSIONS,
    OCR_SIDECAR_MAX_CHARS,
    SIDECAR_TEXT_MAX_BYTES,
    TRANSLATION_SIDECAR_MAX_CHARS,
)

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


def read_sidecar_text(path: Path) -> str:
    """A text sidecar decoded by its BOM, UTF-8 or CP949, line ends as ``\\n`` (first 16 MiB)."""
    with path.open("rb") as handle:
        text, _codec = detect_and_decode_text(handle.read(SIDECAR_TEXT_MAX_BYTES), final=False)
    return text.replace("\r\n", "\n").replace("\r", "\n")

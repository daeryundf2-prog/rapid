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
from ...core.submission import compute_hashes
from .constants import (
    AUDIO_EXTENSIONS,
    HANGUL_RE,
    IMAGE_EXTENSIONS,
    OCR_SIDECAR_MAX_CHARS,
    TRANSLATION_SIDECAR_MAX_CHARS,
    VIDEO_EXTENSIONS,
)

_SIBLING_STEMS_LOCK = threading.Lock()
_SIBLING_STEMS_CACHE: OrderedDict[tuple[str, int, str], Counter[str]] = OrderedDict()
# WHY: a stem-only sidecar is ambiguous evidence only between files of one kind: clip.mp4 and clip.mov
# both claim clip.srt, while clip.wav beside clip.mp4 (or a clip's own clip.jpg poster) is no rival.
_RIVAL_EXTENSIONS = {"image": IMAGE_EXTENSIONS, "video": VIDEO_EXTENSIONS, "audio": AUDIO_EXTENSIONS}
SIBLING_STEMS_CACHE_MAX_DIRECTORIES = 64
# A folder changed this recently may change again within the same mtime tick (HFS+ 1 s,
# FAT 2 s): its listing is used but not cached, or a same-tick addition would stay unseen.
SIBLING_STEMS_RACY_NS = 3_000_000_000


def clear_sibling_stems_cache() -> None:
    """Forget every cached folder listing (each collection / OCR queue run starts clean)."""
    with _SIBLING_STEMS_LOCK:
        _SIBLING_STEMS_CACHE.clear()


def _rival_kind(path: Path) -> str:
    suffix = path.suffix.lower()
    return "video" if suffix in VIDEO_EXTENSIONS else "audio" if suffix in AUDIO_EXTENSIONS else "image"


def _sibling_stems(directory: Path, kind: str = "image") -> Counter[str] | None:
    """Casefolded stems of the files of ``kind`` (image, video, audio) in ``directory``, listed once per directory version.

    A collection asks this for every image with a stem sidecar: one ``listdir``
    per folder (keyed by the folder's mtime) keeps a large folder linear. A
    folder whose mtime is within ``SIBLING_STEMS_RACY_NS`` of now is listed
    every time (racy-git rule for coarse mtime file systems).
    """
    try:
        mtime_ns = directory.stat().st_mtime_ns
    except OSError:
        return None
    key = (str(directory), mtime_ns, kind)
    with _SIBLING_STEMS_LOCK:
        cached = _SIBLING_STEMS_CACHE.get(key)
        if cached is not None:
            _SIBLING_STEMS_CACHE.move_to_end(key)
            return cached
    try:
        names = os.listdir(directory)
    except OSError:
        return None
    # WHY: only files of one kind compete for a stem sidecar: OCR outputs (.hocr/.tsv/.pdf) and edit
    # sidecars (iOS .AAE) next to the one image never make its text ambiguous.
    extensions = _RIVAL_EXTENSIONS[kind]
    stems = Counter(Path(name).stem.casefold() for name in names if Path(name).suffix.lower() in extensions)
    if time.time_ns() - mtime_ns < SIBLING_STEMS_RACY_NS:
        return stems
    with _SIBLING_STEMS_LOCK:
        _SIBLING_STEMS_CACHE[key] = stems
        while len(_SIBLING_STEMS_CACHE) > SIBLING_STEMS_CACHE_MAX_DIRECTORIES:
            _SIBLING_STEMS_CACHE.popitem(last=False)
    return stems


def stem_shared_with_sibling(path: Path) -> bool:
    """Whether another file of ``path``'s kind next to it has the same stem (``sample.png`` and
    ``sample.jpg``; ``clip.mp4`` and ``clip.mov``)."""
    kind = _rival_kind(path)
    stems = _sibling_stems(path.parent, kind)
    if stems is None:
        return True  # unknown neighbours: a stem-only sidecar cannot be attributed
    own = 1 if path.suffix.lower() in _RIVAL_EXTENSIONS[kind] else 0
    return stems[path.stem.casefold()] > own


def ocr_sidecar_candidates(path: Path) -> Iterator[Path]:
    """Every name :func:`load_ocr_sidecar` may read for ``path`` (no file system access).

    The stem-only names are listed even while another image shares the stem: a resume
    delta treats a change to any of them as a change to this image's row."""
    yield path.with_name(f"{path.name}.ocr.txt")
    yield path.with_name(f"{path.stem}.ocr.txt")
    yield path.with_suffix(".txt")


def read_sidecar(candidate: Path, limit: int, warnings: list[str] | None) -> tuple[str, int, bool] | None:
    try:
        data = candidate.read_bytes()
    except OSError as exc:
        if warnings is not None:
            warnings.append(f"{candidate.name}: {type(exc).__name__}")
        return None
    raw, codec = detect_and_decode_text(data)
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    if not raw.strip():
        if warnings is not None:
            warnings.append(f"{candidate.name}: 빈 텍스트")
        return None
    if "\ufffd" in raw and warnings is not None:
        warnings.append(f"{candidate.name}: {codec} 판독 중 대체 문자 발견")
    if not raw[:limit].strip():
        raw = raw.lstrip()
    return raw[:limit], len(data), len(raw) > limit


def load_ocr_sidecar(path: Path, *, warnings: list[str] | None = None) -> dict[str, object]:
    """OCR text kept next to ``path``.

    ``<name>.ocr.txt`` names this file. A stem-only ``<stem>.ocr.txt`` or
    ``<stem>.txt`` is adopted only while no other image shares the stem, and is
    marked ``match="stem"`` so a stored OCR result for this exact file wins.
    """
    candidates = [(path.with_name(f"{path.name}.ocr.txt"), "file-name")]
    stem_candidates = [(path.with_name(f"{path.stem}.ocr.txt"), "stem"), (path.with_suffix(".txt"), "stem")]
    # The folder is listed only when a stem sidecar exists (most images have none).
    if any(candidate.is_file() for candidate, _match in stem_candidates) and not stem_shared_with_sibling(path):
        candidates += stem_candidates
    for candidate, match in candidates:
        if candidate == path or not candidate.is_file():
            continue
        read = read_sidecar(candidate, OCR_SIDECAR_MAX_CHARS, warnings)
        if read is None:
            continue
        text, size, truncated = read
        return {
            "source_path": str(candidate.resolve()),
            "source_format": "text",
            "source_size": size,
            "source_sha256": compute_hashes(candidate).get("sha256", ""),
            "text": text,
            "text_sha256": hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest(),
            "character_count": len(text),
            "contains_hangul": contains_hangul(text),
            "language_hint": language_hint_for_text(text),
            "quality_metrics": ocr_quality_metrics(text),
            "truncated": truncated,
            "match": match,
        }
    return {}


def translation_sidecar_candidates(path: Path) -> Iterator[Path]:
    """Every name :func:`load_translation_sidecar` may read for ``path`` (no file system access)."""
    yield path.with_name(f"{path.name}.translation.txt")
    yield path.with_name(f"{path.name}.en.txt")
    yield path.with_name(f"{path.stem}.translation.txt")
    yield path.with_name(f"{path.stem}.en.txt")


def load_translation_sidecar(path: Path, *, source_language: str = "unknown", warnings: list[str] | None = None) -> dict[str, object]:
    """Translation text kept next to ``path``; a stem-only sidecar only while no other image shares the stem."""
    candidates = [path.with_name(f"{path.name}.translation.txt"), path.with_name(f"{path.name}.en.txt")]
    stem_candidates = [path.with_name(f"{path.stem}.translation.txt"), path.with_name(f"{path.stem}.en.txt")]
    # WHY: IMG_0001.JPG beside IMG_0001.HEIC leaves IMG_0001.en.txt unattributable evidence, as for OCR text.
    if any(candidate.is_file() for candidate in stem_candidates) and not stem_shared_with_sibling(path):
        candidates += stem_candidates
    for candidate in candidates:
        if not candidate.is_file():
            continue
        read = read_sidecar(candidate, TRANSLATION_SIDECAR_MAX_CHARS, warnings)
        if read is None:
            continue
        text, size, truncated = read
        return {
            "source_path": str(candidate.resolve()),
            "source_format": "text",
            "source_size": size,
            "source_sha256": compute_hashes(candidate).get("sha256", ""),
            "text": text,
            "text_sha256": hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest(),
            "character_count": len(text),
            "source_language": source_language,
            "target_language": "en" if candidate.name.endswith(".en.txt") else "unknown",
            "quality_metrics": ocr_quality_metrics(text),
            "truncated": truncated,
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

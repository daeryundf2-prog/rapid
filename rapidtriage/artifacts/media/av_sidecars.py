"""Preview, codec-metadata and transcript sidecars of audio and video files."""

from __future__ import annotations

import hashlib
import io
import os
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path

from ...core.evidence_json import evidence_json
from ...core.hash_cache import hash_stream, store_hashes
from ...core.submission import compute_hashes
from .._shared import JSON_READ_ERRORS, mapping_field
from .constants import AV_EXTENSIONS, CODEC_METADATA_SIDECAR_MAX_BYTES
from .pixels import preview_image_profile
from .text_sidecars import (
    contains_hangul,
    ocr_sidecar_candidates,
    stem_shared_with_sibling,
    translation_sidecar_candidates,
)
from .values import parse_float, parse_int


def media_preview_candidates(path: Path) -> Iterator[Path]:
    for suffix in (".jpg", ".jpeg", ".png", ".webp"):
        yield path.with_suffix(path.suffix + suffix)
        yield path.with_suffix(suffix)
        yield path.parent / f"{path.stem}.thumbnail{suffix}"
        yield path.parent / f"{path.stem}.poster{suffix}"


def _adoptable_sidecars(path: Path, candidates: Iterator[Path]) -> Iterator[Path]:
    """Existing sidecar files of ``path``, each once.

    A name that starts with ``path.name`` belongs to this file. A stem-only name
    (``clip.srt``, ``clip.jpg``) is adopted only while no other video (for audio: audio)
    file shares the stem (``clip.mp4`` and ``clip.mov``): it could belong to either.
    """
    shared: bool | None = None
    seen: set[Path] = set()
    for candidate in candidates:
        if candidate in seen or not candidate.is_file():
            continue
        seen.add(candidate)
        # WHY: clip.srt beside clip.mp4 and clip.mov cannot be paired with one source digest.
        if not candidate.name.startswith(path.name):
            if shared is None:
                shared = stem_shared_with_sibling(path)
            if shared:
                continue
        yield candidate


def find_media_preview_sidecars(
    path: Path, *, source_sha256: str | None = None, source_hashes: Callable[[Path], dict[str, str]] = compute_hashes,
    preview_hashes: Callable[[Path], dict[str, str]] | None = None,
    media_hash_profile: str = "full",
) -> list[dict[str, object]]:
    sidecars: list[dict[str, object]] = []
    for candidate in _adoptable_sidecars(path, media_preview_candidates(path)):
        image_profile = preview_image_profile(candidate, capped=media_hash_profile == "evidence")
        sidecars.append(
            {
                "path": str(candidate.resolve()),
                "source_sha256": source_sha256 or source_hashes(path)["sha256"],
                "sidecar_hashes": (preview_hashes or compute_hashes)(candidate),
                "format": candidate.suffix.lower().lstrip("."),
                "size": candidate.stat().st_size,
                "image_profile": image_profile,
                "validation_status": "sidecar-linked-unvalidated",
            }
        )
    return sidecars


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
    for candidate in _adoptable_sidecars(path, av_metadata_candidates(path, CODEC_METADATA_SUFFIXES)):
        payload, parse_status, error = read_codec_metadata_payload(candidate)
        sidecar: dict[str, object] = {
            "path": str(candidate.resolve()),
            "source_sha256": source_sha256 or source_hashes(path)["sha256"],
            "sidecar_hashes": compute_hashes(candidate),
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
            payload = evidence_json(handle.read().decode("utf-8", errors="replace"))
    except (OSError, *JSON_READ_ERRORS) as exc:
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
    format_row = mapping_field(payload, "format")
    return {
        "filename": str(format_row.get("filename", ""))[:500],
        "format_name": str(format_row.get("format_name", ""))[:120],
        "format_long_name": str(format_row.get("format_long_name", ""))[:180],
        "duration_seconds": parse_float(format_row.get("duration")),
        "size": parse_int(format_row.get("size")),
        "bit_rate": parse_int(format_row.get("bit_rate")),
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
        duration = mapping_field(sidecar, "format_profile").get("duration_seconds")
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


def find_transcript_sidecars(
    path: Path, *, source_sha256: str | None = None, source_hashes: Callable[[Path], dict[str, str]] = compute_hashes,
) -> list[dict[str, object]]:
    sidecars: list[dict[str, object]] = []
    for candidate in _adoptable_sidecars(path, av_metadata_candidates(path, TRANSCRIPT_SUFFIXES)):
        encoding = "utf-8-sig"
        error = ""
        with candidate.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            raw = stream.read()
        media_sha256 = source_sha256 or source_hashes(path)["sha256"]
        hashes = hash_stream(io.BytesIO(raw))
        store_hashes(candidate, hashes, stat_result=opened)
        if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
            encoding = "utf-32"
        elif raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            encoding = "utf-16"
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError as exc:
            error = str(exc)
            text = raw.decode(encoding, errors="replace")
        sidecars.append(
            {
                "path": str(candidate.resolve()),
                "source_sha256": media_sha256,
                "sidecar_hashes": hashes,
                "format": candidate.suffix.lower().lstrip("."),
                "size": len(raw),
                "encoding": encoding,
                "decode_error": error,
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

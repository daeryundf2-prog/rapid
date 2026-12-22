"""Preview, codec-metadata and transcript sidecars of audio and video files."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path

from ...core.submission import compute_hashes
from .constants import AV_EXTENSIONS, CODEC_METADATA_SIDECAR_MAX_BYTES
from .pixels import preview_image_profile
from .text_sidecars import (
    contains_hangul,
    ocr_sidecar_candidates,
    translation_sidecar_candidates,
)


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
        if str(candidate) in seen or not candidate.is_file():
            continue
        seen.add(str(candidate))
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
    seen: set[Path] = set()
    for candidate in av_metadata_candidates(path, CODEC_METADATA_SUFFIXES):
        if candidate in seen or not candidate.is_file():
            continue
        seen.add(candidate)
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
            payload = json.loads(handle.read().decode("utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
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
    if isinstance(value, float):
        return int(value)
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def parse_float(value: object) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return round(float(value), 6)
    try:
        return round(float(str(value).strip()), 6)
    except (TypeError, ValueError):
        return None


def find_transcript_sidecars(
    path: Path, *, source_sha256: str | None = None, source_hashes: Callable[[Path], dict[str, str]] = compute_hashes,
) -> list[dict[str, object]]:
    sidecars: list[dict[str, object]] = []
    seen: set[Path] = set()
    for candidate in av_metadata_candidates(path, TRANSCRIPT_SUFFIXES):
        if candidate in seen or not candidate.is_file():
            continue
        seen.add(candidate)
        try:
            text = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        sidecars.append(
            {
                "path": str(candidate.resolve()),
                "source_sha256": source_sha256 or source_hashes(path)["sha256"],
                "sidecar_hashes": compute_hashes(candidate),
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

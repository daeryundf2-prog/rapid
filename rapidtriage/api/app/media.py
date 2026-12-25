from __future__ import annotations

import datetime as dt
import hashlib
import wave
from collections.abc import Mapping, Sequence
from pathlib import Path

from fastapi import HTTPException

from ...core.submission import compute_hashes
from .constants import (
    MEDIA_CUE_EXPORT_MAX_CHARS,
    MEDIA_TRANSCRIPT_PREVIEW_CHARS,
    MEDIA_TRANSCRIPT_SUFFIXES,
    SOURCE_VIEWER_VERSION,
)


def _media_metadata(source_path: Path) -> dict[str, object]:
    """Duration and stream metadata; only WAV headers are read, the rest stays unknown."""
    metadata: dict[str, object] = {
        "duration_seconds": None,
        "audio_channels": None,
        "sample_rate": None,
        "frame_count": None,
    }
    if source_path.suffix.lower() == ".wav":
        metadata.update(read_wav_metadata(source_path))
    return metadata


def build_media_preview(source_path: Path, *, mime_type: str) -> dict[str, object]:
    sidecars = collect_media_transcript_sidecars(source_path)
    metadata = _media_metadata(source_path)
    source_hashes = compute_hashes(source_path) if source_path.stat().st_size <= 128 * 1024 * 1024 else {}
    transcript_text = "\n\n".join(str(item.get("preview") or "") for item in sidecars)
    return {
        "preview_type": "media",
        "message": "Media metadata preview is available.",
        "text": transcript_text[:20000],
        "truncated": any(bool(item.get("truncated")) for item in sidecars),
        "viewer_metadata": {
            "source_format": source_path.suffix.lower().lstrip(".") or mime_type,
            "strategy": "bounded-media-metadata",
            "preview_status": "available",
            "parser": "rapidtriage.source-viewer.media",
            "parser_version": SOURCE_VIEWER_VERSION,
        },
        "media": {
            "mime_type": mime_type,
            "metadata": metadata,
            "source_hashes": source_hashes,
            "transcript_sidecar_count": len(sidecars),
            "transcript_sidecars": sidecars,
            "limitations": [
                "Media playback/transcoding is not performed by the local viewer.",
                "Transcript sidecars are imported as review aids and must be verified against the original media.",
            ],
        },
    }


def build_media_cue_package(
    *,
    run_id: str,
    source_path: Path,
    sidecar_index: int,
    cue_index: int,
    include_source_hashes: bool,
) -> dict[str, object]:
    sidecars = collect_media_transcript_sidecars(source_path)
    if sidecar_index > len(sidecars):
        raise HTTPException(status_code=404, detail="sidecar_index not found")
    sidecar = sidecars[sidecar_index - 1]
    cues = sidecar.get("cues") if isinstance(sidecar.get("cues"), Sequence) else []
    if cue_index > len(cues):
        raise HTTPException(status_code=404, detail="cue_index not found")
    cue = cues[cue_index - 1]
    if not isinstance(cue, Mapping):
        raise HTTPException(status_code=404, detail="cue_index not found")
    cue_text = str(cue.get("text") or "")[:MEDIA_CUE_EXPORT_MAX_CHARS]
    cue_sha256 = hashlib.sha256(cue_text.encode("utf-8", errors="replace")).hexdigest() if cue_text else ""
    source_hashes = compute_hashes(source_path) if include_source_hashes and source_path.stat().st_size <= 128 * 1024 * 1024 else {}
    citation_id = hashlib.sha256(
        f"{run_id}|{source_path}|{sidecar.get('path')}|{sidecar_index}|{cue_index}|{cue.get('start')}|{cue.get('end')}|{cue_sha256}".encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[:16]
    return {
        "command": "source-media-cue",
        "profile_version": "media-cue-citation-package-v1",
        "citation_id": citation_id,
        "path": str(source_path),
        "name": source_path.name,
        "sidecar_index": sidecar_index,
        "cue_index": cue_index,
        "sidecar_path": str(sidecar.get("path") or ""),
        "sidecar_name": str(sidecar.get("name") or ""),
        "sidecar_sha256": str(sidecar.get("sha256") or ""),
        "start": str(cue.get("start") or ""),
        "end": str(cue.get("end") or ""),
        "text": cue_text,
        "text_sha256": cue_sha256,
        "truncated": len(str(cue.get("text") or "")) > MEDIA_CUE_EXPORT_MAX_CHARS,
        "source_hashes": source_hashes,
        "source_hash_status": "computed" if source_hashes else "available-on-demand",
        "copy_safe_citation": {
            "text": (
                f"Source={source_path.name}; sidecar={sidecar.get('name', '')}; cue={cue_index}; "
                f"time={cue.get('start', '')}-{cue.get('end', '')}; text_sha256={cue_sha256}; citation_id={citation_id}"
            ),
            "redacts_full_path": True,
        },
    }


def collect_media_transcript_sidecars(source_path: Path) -> list[dict[str, object]]:
    candidates: list[Path] = []
    for suffix in MEDIA_TRANSCRIPT_SUFFIXES:
        candidates.append(source_path.with_suffix(source_path.suffix + suffix))
        candidates.append(source_path.with_suffix(suffix))
    output = []
    seen: set[Path] = set()
    for candidate in candidates:
        if candidate in seen or not candidate.is_file():
            continue
        seen.add(candidate)
        try:
            text = candidate.read_text(encoding="utf-8", errors="replace")
            stat = candidate.stat()
        except OSError:
            continue
        cues = parse_transcript_cues(text)
        output.append(
            {
                "path": str(candidate),
                "name": candidate.name,
                "size": stat.st_size,
                "modified_at": dt.datetime.fromtimestamp(stat.st_mtime, tz=dt.timezone.utc).isoformat(),
                "sha256": compute_hashes(candidate)["sha256"] if stat.st_size <= 20 * 1024 * 1024 else "",
                "preview": text[:MEDIA_TRANSCRIPT_PREVIEW_CHARS],
                "cues": cues,
                "cue_count": len(cues),
                "truncated": len(text) > MEDIA_TRANSCRIPT_PREVIEW_CHARS,
            }
        )
    return output


def parse_transcript_cues(text: str, *, limit: int = 20) -> list[dict[str, object]]:
    cues: list[dict[str, object]] = []
    lines = [line.strip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    index = 0
    while index < len(lines) and len(cues) < limit:
        line = lines[index]
        if "-->" not in line:
            index += 1
            continue
        start, end = [part.strip() for part in line.split("-->", 1)]
        cue_lines: list[str] = []
        index += 1
        while index < len(lines) and lines[index]:
            cue_lines.append(lines[index])
            index += 1
        text_value = " ".join(cue_lines).strip()
        cues.append(
            {
                "start": start,
                "end": end,
                "text": text_value[:500],
                "text_sha256": hashlib.sha256(text_value.encode("utf-8", errors="replace")).hexdigest() if text_value else "",
            }
        )
        index += 1
    return cues


def read_wav_metadata(source_path: Path) -> dict[str, object]:
    try:
        with wave.open(str(source_path), "rb") as wav_file:
            frames = wav_file.getnframes()
            rate = wav_file.getframerate()
            return {
                "duration_seconds": round(frames / rate, 3) if rate else None,
                "audio_channels": wav_file.getnchannels(),
                "sample_rate": rate,
                "frame_count": frames,
            }
    except (OSError, wave.Error):
        return {}

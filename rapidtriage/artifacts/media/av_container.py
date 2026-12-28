"""WAV and MP4 container profiles and the waveform preview."""

from __future__ import annotations

import struct
from collections.abc import Mapping
from pathlib import Path

from ...core.collection_index import read_current_head
from ...core.doc_text import is_blank
from ...core.no_content import EMPTY_FILE_STATUS
from .bmff import is_bmff_header, mp4_file_profile


def media_container_timestamp_fields(container_profile: Mapping[str, object]) -> dict[str, object]:
    """Top-level ``timestamp`` from the container's own clock (mvhd creation)."""
    mvhd = container_profile.get("mvhd_profile")
    if not isinstance(mvhd, Mapping):
        return {}
    fields: dict[str, object] = {}
    creation = str(mvhd.get("creation_time") or "")
    modification = str(mvhd.get("modification_time") or "")
    if creation:
        fields.update(
            {
                "timestamp": creation,
                "timestamp_kind": "mp4-mvhd-creation",
                "timestamp_label": "created",
                "timestamp_timezone": "UTC",
                "timestamp_note": "MP4/MOV mvhd 생성 시각("
                + (
                    "1904 기준 초, 규격상 UTC"
                    if mvhd.get("time_basis") != "unix-1970-epoch-assumed-from-value"
                    else f"원래 값 {mvhd.get('creation_time_raw')}. 규격대로 1904 기준으로 읽으면 1970년 이전이라 1970 기준 초로 읽음"
                )
                + "). 장치가 현지 시각을 기록했을 수 있어 검증이 필요합니다.",
            }
        )
    if modification:
        fields["container_modified_time"] = modification
    duration = mvhd.get("estimated_duration_seconds")
    if isinstance(duration, (int, float)):
        fields["duration_seconds"] = duration
    return fields


def media_container_profile(path: Path, *, media_kind: str) -> dict[str, object]:
    blob = read_prefix(path, 4096)
    suffix = path.suffix.lower()
    if media_kind == "audio" and blob.startswith(b"RIFF") and blob[8:12] == b"WAVE":
        return wav_container_profile(blob, file_size=path.stat().st_size)
    if is_bmff_header(blob):
        return mp4_file_profile(path, media_kind=media_kind)
    return {
        "profile_version": "media-container-profile-v1",
        "media_kind": media_kind,
        "container_hint": suffix.lstrip("."),
        "parse_status": EMPTY_FILE_STATUS if not blob else "zero-filled" if is_blank(blob) else "signature-not-recognized",
        "scan_bytes": len(blob),
    }


def _wav_chunk_offset(blob: bytes, tag: bytes) -> int:
    # WHY: Metadata can contain "data" or "fmt ". RIFF chunks start at even byte offsets.
    offset = 12
    declared = int.from_bytes(blob[4:8], "little")
    # WHY: a recording stopped before finalizing leaves the RIFF size 0; walk the bytes read then.
    end = len(blob) if declared < 4 else min(len(blob), 8 + declared)
    while offset + 8 <= end:
        chunk_id, size = struct.unpack_from("<4sI", blob, offset)
        if chunk_id == tag:
            if tag == b"fmt " and (size < 16 or offset + 24 > end):
                return -1
            return offset
        offset += 8 + size + (size & 1)
    return -1


def wav_container_profile(blob: bytes, *, file_size: int) -> dict[str, object]:
    profile: dict[str, object] = {
        "profile_version": "media-container-profile-v1",
        "media_kind": "audio",
        "container_hint": "wav",
        "parse_status": "riff-wave-header-parsed",
        "scan_bytes": len(blob),
    }
    fmt_offset = _wav_chunk_offset(blob, b"fmt ")
    data_offset = _wav_chunk_offset(blob, b"data")
    if fmt_offset >= 0:
        audio_format = int.from_bytes(blob[fmt_offset + 8 : fmt_offset + 10], "little", signed=False)
        channels = int.from_bytes(blob[fmt_offset + 10 : fmt_offset + 12], "little", signed=False)
        sample_rate = int.from_bytes(blob[fmt_offset + 12 : fmt_offset + 16], "little", signed=False)
        byte_rate = int.from_bytes(blob[fmt_offset + 16 : fmt_offset + 20], "little", signed=False)
        bits_per_sample = int.from_bytes(blob[fmt_offset + 22 : fmt_offset + 24], "little", signed=False)
        profile.update(
            {
                "audio_format": audio_format,
                "channels": channels,
                "sample_rate": sample_rate,
                "byte_rate": byte_rate,
                "bits_per_sample": bits_per_sample,
            }
        )
    if data_offset >= 0:
        data_size = int.from_bytes(blob[data_offset + 4 : data_offset + 8], "little", signed=False)
        profile["data_size"] = data_size
        available = max(0, file_size - data_offset - 8)
        # WHY: format: a streamed file has all ones as its data size, a cut one the size it should have had.
        played = min(data_size, available)
        if played != data_size:
            profile["duration_basis"] = "data-present-in-file"
        elif available and not data_size:
            profile["duration_basis"] = "data-size-unset"
        byte_rate = profile.get("byte_rate")
        if isinstance(byte_rate, int) and byte_rate > 0:
            profile["estimated_duration_seconds"] = round(played / byte_rate, 3)
    return profile


def read_prefix(path: Path, limit: int) -> bytes:
    try:
        return read_current_head(path, limit)
    except OSError:
        return b""


def build_waveform_preview(path: Path, container_profile: Mapping[str, object], *, bucket_count: int = 32) -> dict[str, object]:
    if container_profile.get("parse_status") != "riff-wave-header-parsed":
        return {"status": "unsupported-container", "bucket_count": 0, "peaks": []}
    if container_profile.get("audio_format") != 1 or container_profile.get("bits_per_sample") != 16:
        return {"status": "unsupported-pcm-format", "bucket_count": 0, "peaks": []}
    blob = read_prefix(path, 256 * 1024)
    data_offset = _wav_chunk_offset(blob, b"data")
    if data_offset < 0:
        return {"status": "data-chunk-not-found", "bucket_count": 0, "peaks": []}
    data_size = int.from_bytes(blob[data_offset + 4 : data_offset + 8], "little", signed=False)
    pcm = blob[data_offset + 8 : min(len(blob), data_offset + 8 + data_size)]
    sample_count = len(pcm) // 2
    if sample_count == 0:
        return {"status": "empty-pcm-sample", "bucket_count": 0, "peaks": []}
    samples = [int.from_bytes(pcm[index : index + 2], "little", signed=True) for index in range(0, len(pcm) - 1, 2)]
    bucket_size = max(1, len(samples) // bucket_count)
    peaks: list[dict[str, object]] = []
    for bucket_index, start in enumerate(range(0, len(samples), bucket_size)):
        if len(peaks) >= bucket_count:
            break
        bucket = samples[start : start + bucket_size]
        if not bucket:
            continue
        peak = max(abs(value) for value in bucket)
        peaks.append(
            {
                "bucket": bucket_index,
                "sample_start": start,
                "sample_end": start + len(bucket) - 1,
                "peak": peak,
                "normalized_peak": round(peak / 32768, 6),
            }
        )
    return {
        "status": "pcm16-peak-preview",
        "bucket_count": len(peaks),
        "sample_count_scanned": len(samples),
        "data_bytes_scanned": len(pcm),
        "peaks": peaks,
        "validation_status": "triage-preview-unvalidated",
    }

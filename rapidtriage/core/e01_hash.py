from __future__ import annotations

import datetime as dt
import hashlib
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from functools import partial
from pathlib import Path
from typing import cast

from .docs import write_result
from .e01 import (
    build_e01_segment_set_profile,
    discover_e01_segments,
    ewf_segment_number,
    is_e01_path,
    stable_manifest_sha256,
)
from .e01_native.media import EwfMediaHandle
from .evidence_text import PLAIN_ERRORS
from .ewf_chunks import acquisition_error_rows, damaged_chunk_rows
from .image_parts import ewf_image_parts
from .report_evidence import hash_damage_note

try:
    import pyewf  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - environment dependent
    pyewf = None

E01_STREAMING_HASH_VERSION = "e01-streaming-full-hash-v1"
E01_STREAMING_HASH_CHECKPOINT_VERSION = "e01-streaming-hash-checkpoint-v1"
DEFAULT_E01_HASH_CHUNK_SIZE = 8 * 1024 * 1024
DEFAULT_E01_HASH_ALGORITHMS = ("sha256", "sha1", "md5")
# WHY: the EWF acquisition hash covers decoded media bytes, read in one sequential pyewf pass.
EWF_MEDIA_HASH_CHUNK_SIZE = 8 * 1024 * 1024


def _media_hash_unavailable(reason: str) -> dict[str, object]:
    return {
        "available": False,
        "reason": reason,
        "embedded_hashes": {},
        "digests": {},
        "media_size_bytes": 0,
        "bytes_hashed": 0,
    }


def compare_stored_hashes(media: Mapping[str, object]) -> dict[str, object]:
    """Whether the hashes that the acquisition tool stored in the image are those of its content, by algorithm and in one Korean sentence.

    ``status`` is ``matched``, ``mismatched`` or, when nothing could be compared, ``not-compared``."""
    stored, computed = (cast(Mapping[str, str], media[key]) for key in ("embedded_hashes", "digests"))
    results = {name: "matched" if computed[name] == value else "mismatched" for name, value in stored.items() if name in computed}
    different = [name for name, result in results.items() if result == "mismatched"]
    same = ", ".join(name.upper() for name in results if name not in different)
    names = ", ".join(name.upper() for name in different)
    if different and same:
        # WHY: evidence: content that changed has neither hash, so with one of them equal the stored text of the other is what is wrong.
        status = "mismatched"
        said = (
            f"이미지에 저장된 해시 가운데 {names}은(는) 이미지의 내용으로 계산한 값과 다르고 {same}은(는) 같습니다. 내용이 바뀌었다면 둘 다 "
            f"다르므로, 저장된 {names} 값이 잘못되었을 수 있습니다. 취득 기록의 해시와 비교하세요."
        )
    elif different:
        status = "mismatched"
        said = (
            f"이미지에 저장된 해시와 이미지의 내용으로 계산한 해시가 다릅니다({names}). 이미지를 만든 뒤 내용이 바뀌었거나, 조각이 손상되었거나, "
            f"다른 이미지의 조각이 섞였을 수 있습니다{hash_damage_note(media)}. 보고에 쓰기 전에 취득 기록의 해시와 원본 이미지 파일을 확인하세요."
        )
    elif results:
        status, said = "matched", f"이미지에 저장된 해시와 이미지의 내용으로 계산한 해시가 같습니다({same})."
    else:
        status = "not-compared"
        said = f"이미지에 저장된 해시와 비교하지 못했습니다. {media['reason'] or '이미지에 비교할 수 있는 해시가 저장되어 있지 않습니다.'}"
    return {"status": status, "algorithms": results, "message_ko": said}


def compute_ewf_media_hash(
    segment_paths: Sequence[Path],
    *,
    chunk_size: int = EWF_MEDIA_HASH_CHUNK_SIZE,
    on_progress: Callable[[float], None] | None = None,
) -> dict[str, object]:
    """Decode the EWF media (disk) stream and hash it, alongside the acquisition tool's own embedded hash.

    WHY: an EWF file's embedded MD5/SHA1 covers the decoded evidence bytes, never the on-disk
    container/segment bytes, so it can only be compared against a digest of this decoded stream.
    """
    if pyewf is None:
        return _media_hash_unavailable("pyewf가 설치되지 않아 EWF 매체를 읽을 수 없습니다")
    if (parts := ewf_image_parts(segment_paths)).fault:
        return _media_hash_unavailable(f"매체 해시를 계산하지 못했습니다. {parts.problem}")
    segment_paths = parts.acquisition
    try:
        handle = pyewf.handle()
        handle.open([str(path) for path in segment_paths])
        handle = EwfMediaHandle(handle, segment_paths)
    except Exception as exc:
        return _media_hash_unavailable(f"EWF 이미지를 열 수 없어 매체 해시를 계산하지 못했습니다: {exc}")
    try:
        raw_hash_values = dict(handle.get_hash_values() or {})
        embedded_hashes = {
            str(name).lower(): str(value).lower() for name, value in raw_hash_values.items() if value
        }
        media_size = int(handle.get_media_size())
        hashers = {name: hashlib.new(name) for name in DEFAULT_E01_HASH_ALGORITHMS}
        bytes_read = 0
        while bytes_read < media_size:
            chunk = handle.read(min(chunk_size, media_size - bytes_read))
            if not chunk:
                break
            for hasher in hashers.values():
                hasher.update(chunk)
            bytes_read += len(chunk)
            if on_progress:
                on_progress(bytes_read / media_size)
        if bytes_read != media_size:
            # WHY: the acquisition hash covers the whole media, so a digest of a part is no media hash.
            return _media_hash_unavailable(f"EWF 매체 {media_size:,}바이트 중 {bytes_read:,}바이트만 읽어 매체 해시를 계산하지 못했습니다")
        digests = {name: hasher.hexdigest() for name, hasher in hashers.items()}
        damage = {**damaged_chunk_rows(handle.damage), **acquisition_error_rows(handle.damage.container)}
    except OSError as exc:
        return _media_hash_unavailable(f"EWF 매체를 끝까지 읽지 못해 매체 해시를 계산하지 못했습니다(세그먼트 누락 또는 손상): {exc} {parts.problem}".rstrip())
    finally:
        handle.close()
    return {
        "available": True,
        "reason": "",
        "embedded_hashes": embedded_hashes,
        "digests": digests,
        "media_size_bytes": media_size,
        "bytes_hashed": bytes_read,
        **damage,
    }


class E01StreamingHashError(ValueError):
    """Raised when E01 streaming hash input is invalid."""


def _file_state(path: Path) -> tuple[int, int]:
    state = path.stat()
    return state.st_size, state.st_mtime_ns


def _hash_segments(
    segment_sizes: Mapping[Path, int],
    hashers: Mapping[str, hashlib._Hash],
    *,
    chunk_size: int,
    checkpoint_interval_bytes: int,
    save_checkpoint: Callable[..., None],
    on_progress: Callable[[float], None] | None = None,
) -> tuple[list[dict[str, object]], int, int]:
    """Feed every segment to ``hashers`` in order; ``(segment rows, bytes hashed, checkpoints saved)``."""
    interval = max(chunk_size, checkpoint_interval_bytes)
    next_checkpoint = interval
    total = sum(segment_sizes.values())
    bytes_hashed = 0
    checkpoint_count = 0
    segment_rows: list[dict[str, object]] = []
    for segment_index, (segment_path, segment_size) in enumerate(segment_sizes.items()):
        segment_hashers = {name: hashlib.new(name) for name in hashers}
        segment_bytes = 0
        with segment_path.open("rb") as handle:
            while chunk := handle.read(chunk_size):
                for hasher in (*hashers.values(), *segment_hashers.values()):
                    hasher.update(chunk)
                bytes_hashed += len(chunk)
                segment_bytes += len(chunk)
                if on_progress and total:
                    on_progress(min(1.0, bytes_hashed / total))
                if bytes_hashed >= next_checkpoint:
                    checkpoint_count += 1
                    save_checkpoint(
                        bytes_hashed=bytes_hashed,
                        checkpoint_count=checkpoint_count,
                        status="running",
                        current_segment=str(segment_path),
                        segments_completed=segment_index,
                    )
                    next_checkpoint += interval
        segment_rows.append(
            {
                "path": str(segment_path),
                "name": segment_path.name,
                "segment_number": ewf_segment_number(segment_path),
                "size_bytes": segment_size,
                "bytes_hashed": segment_bytes,
                "digests": {name: hasher.hexdigest() for name, hasher in segment_hashers.items()},
            }
        )
    return segment_rows, bytes_hashed, checkpoint_count


def run_e01_streaming_hash(
    *,
    source_path: Path,
    output_dir: Path,
    algorithms: Iterable[str] = DEFAULT_E01_HASH_ALGORITHMS,
    chunk_size: int = DEFAULT_E01_HASH_CHUNK_SIZE,
    checkpoint_interval_bytes: int = 128 * 1024 * 1024,
    overwrite: bool = False,
    on_progress: Callable[[float], None] | None = None,
) -> dict[str, object]:
    source_path = source_path.expanduser().resolve()
    output_dir = output_dir.expanduser().resolve()
    if output_dir.exists() and any(output_dir.iterdir()) and not overwrite:
        raise E01StreamingHashError(f"E01 hash output directory is not empty: {output_dir}")
    if not source_path.is_file():
        raise E01StreamingHashError(f"source image not found: {source_path}")
    if chunk_size <= 0:
        raise E01StreamingHashError("chunk_size must be greater than zero")
    output_dir.mkdir(parents=True, exist_ok=True)
    normalized_algorithms = tuple(dict.fromkeys(str(item).lower() for item in algorithms if str(item).strip()))
    if not normalized_algorithms:
        raise E01StreamingHashError("at least one hash algorithm is required")
    try:
        hashers = {name: hashlib.new(name) for name in normalized_algorithms}
    except ValueError as exc:
        raise E01StreamingHashError(str(exc)) from exc

    checkpoint_path = output_dir / "e01-streaming-hash-checkpoint.json"
    json_path = output_dir / "e01-streaming-hash.json"
    markdown_path = output_dir / "e01-streaming-hash.md"
    is_e01 = is_e01_path(source_path)
    segment_profile = build_e01_segment_set_profile(source_path, max_sections=None) if is_e01 else {}
    segment_paths = tuple(discover_e01_segments(source_path)) if is_e01 else (source_path,)
    trailing = int(segment_profile.get("trailing_segment_count") or 0)
    if trailing:
        segment_paths = ewf_image_parts(segment_paths).acquisition
    states = {path: _file_state(path) for path in segment_paths}
    segment_sizes = {path: size for path, (size, _modified) in states.items()}
    segment_set_size = sum(segment_sizes.values())
    stat = source_path.stat()
    save_checkpoint = partial(
        write_e01_hash_checkpoint,
        checkpoint_path,
        source_path=source_path,
        source_size=stat.st_size,
        algorithms=normalized_algorithms,
        segment_set_size=segment_set_size,
    )
    # WHY: an EWF is read twice, once as stored bytes and once decoded for the acquisition hash.
    passes = 2 if is_e01 and pyewf is not None else 1
    started = time.perf_counter()
    segment_rows, bytes_hashed, checkpoint_count = _hash_segments(
        segment_sizes,
        hashers,
        chunk_size=chunk_size,
        checkpoint_interval_bytes=checkpoint_interval_bytes,
        save_checkpoint=save_checkpoint,
        on_progress=(lambda part: on_progress(part / passes)) if on_progress else None,
    )
    duration = time.perf_counter() - started
    digest_rows = {name: hasher.hexdigest() for name, hasher in hashers.items()}
    media = compute_ewf_media_hash(
        segment_paths, on_progress=(lambda part: on_progress((1 + part) / passes)) if on_progress else None
    ) if is_e01 else _media_hash_unavailable("not an EWF image")
    if is_e01:
        media["stored_hash_check"] = compare_stored_hashes(media)
    changed = [path.name for path, state in states.items() if _file_state(path) != state]
    if changed or bytes_hashed != segment_set_size:
        # WHY: a digest of bytes read before and after a change belongs to no state of the evidence file.
        raise E01StreamingHashError(
            f"해시를 계산하는 동안 원본 파일이 바뀌었습니다: {', '.join(changed or [source_path.name])}. "
            "수집이나 복사가 끝난 뒤 다시 계산하십시오"
        )
    checkpoint_count += 1
    save_checkpoint(
        bytes_hashed=bytes_hashed,
        checkpoint_count=checkpoint_count,
        status="complete",
        current_segment=str(segment_paths[-1]),
        segments_completed=len(segment_paths),
    )
    payload_core: dict[str, object] = {
        "command": "e01-streaming-hash",
        "profile_version": E01_STREAMING_HASH_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "source": {
            "path": str(source_path),
            "name": source_path.name,
            "size_bytes": stat.st_size,
            "supported_e01_extension": is_e01,
            "mtime_ns": stat.st_mtime_ns,
        },
        "segment_set_profile": segment_profile,
        "hash_scope": {
            "profile_version": "hash-scope-v1",
            "scope": "ewf-container-segment-bytes" if is_e01 else "file-bytes",
            "claims_decoded_media_hash": False,
            "claims_acquisition_media_hash": False,
            "segment_count": len(segment_paths),
            "coverage": "through-terminal-segment" if trailing else "all-discovered-segments" if len(segment_paths) > 1 else "single-file",
            "aggregate_definition": (
                "digests cover the acquisition through its terminal segment, excluding trailing files" if trailing else
                "digests cover every discovered segment's container bytes concatenated in "
                "discovered segment order"
            ),
            "note": (
                "EWF container bytes include acquisition metadata, checksums, and compression "
                "blocks; these digests do not equal the decoded acquisition-media hash recorded "
                "by the acquisition tool or verified by ewfverify."
            )
            if is_e01
            else (
                "Digests cover the selected file's bytes as stored; they do not decode or verify "
                "any embedded acquisition-media hash."
            ),
        },
        "algorithms": list(normalized_algorithms),
        "digests": digest_rows,
        "media": media,
        "segment_digests": segment_rows,
        "segment_set_size_bytes": segment_set_size,
        "bytes_hashed": bytes_hashed,
        "duration_seconds": round(duration, 6),
        "throughput_mb_s": round((bytes_hashed / (1024 * 1024)) / duration, 3) if duration else None,
        "checkpoint": {
            "path": str(checkpoint_path),
            "checkpoint_count": checkpoint_count,
            "checkpoint_interval_bytes": checkpoint_interval_bytes,
            "status": "complete",
        },
        "reportability_decision": {
            "decision": "container-segment-set-hash-computed",
            "allowed_use": "container-file integrity evidence for the on-disk segment set",
            "not_acquisition_media_hash": True,
            "must_compare_against": ["acquisition log hash", "ewfverify transcript", "Sleuth Kit img_cat hash when available"],
        },
        "background_job_ready": True,
        "outputs": {"json": str(json_path), "markdown": str(markdown_path), "checkpoint": str(checkpoint_path)},
    }
    payload = {**payload_core, "manifest_sha256": stable_manifest_sha256(payload_core)}
    write_result(payload, json_path)
    markdown_path.write_text(render_e01_streaming_hash_markdown(payload), encoding="utf-8", errors=PLAIN_ERRORS)
    return payload


def write_e01_hash_checkpoint(
    checkpoint_path: Path,
    *,
    source_path: Path,
    source_size: int,
    bytes_hashed: int,
    algorithms: Iterable[str],
    checkpoint_count: int,
    status: str,
    segment_set_size: int | None = None,
    current_segment: str = "",
    segments_completed: int = 0,
) -> None:
    progress_base = segment_set_size if segment_set_size else source_size
    checkpoint_core = {
        "profile_version": E01_STREAMING_HASH_CHECKPOINT_VERSION,
        "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "source_path": str(source_path),
        "source_size_bytes": source_size,
        "segment_set_size_bytes": segment_set_size if segment_set_size is not None else source_size,
        "current_segment": current_segment,
        "segments_completed": segments_completed,
        "bytes_hashed": bytes_hashed,
        "percent_complete": round((bytes_hashed / progress_base) * 100, 6) if progress_base else 0,
        "algorithms": list(algorithms),
        "checkpoint_count": checkpoint_count,
        "status": status,
        "resume_policy": "hash state is not serialized; interrupted jobs restart reading source but preserve last progress evidence",
    }
    payload = {**checkpoint_core, "checkpoint_hash": stable_manifest_sha256(checkpoint_core)}
    write_result(payload, checkpoint_path)


def render_e01_streaming_hash_markdown(payload: dict[str, object]) -> str:
    digests = payload.get("digests") if isinstance(payload.get("digests"), dict) else {}
    scope = payload.get("hash_scope") if isinstance(payload.get("hash_scope"), dict) else {}
    segment_rows = payload.get("segment_digests") if isinstance(payload.get("segment_digests"), list) else []
    lines = [
        "# E01 Streaming Full Hash",
        "",
        f"- Source: `{payload['source']['path']}`",
        f"- Size bytes: `{payload['source']['size_bytes']}`",
        f"- Bytes hashed: `{payload['bytes_hashed']}`",
        f"- Throughput MB/s: `{payload['throughput_mb_s']}`",
        f"- Manifest SHA256: `{payload['manifest_sha256']}`",
        "",
        "## Hash Scope",
        "",
        f"- Scope: `{scope.get('scope', '')}`",
        f"- Coverage: `{scope.get('coverage', '')}`",
        f"- Claims decoded-media hash: `{scope.get('claims_decoded_media_hash', '')}`",
        f"- Note: {scope.get('note', '')}",
        "",
        "## Aggregate Digests",
    ]
    lines.extend(f"- {name}: `{value}`" for name, value in digests.items())
    lines.append("")
    media = payload.get("media") if isinstance(payload.get("media"), dict) else {}
    if check := media.get("stored_hash_check"):
        lines.extend(["## EWF Media", "", f"- Stored hash: `{check['status']}`. {check['message_ko']}", ""])
    if media.get("available"):
        lines.extend(
            [
                *(f"- {name} of the content: `{value}`" for name, value in media["digests"].items()),
                *(f"- {name} stored in the image: `{value}`" for name, value in media["embedded_hashes"].items()),
                f"- Sectors in damaged chunks (read as zeros): `{media['damaged_sector_count']}`",
                *(f"  - {row['start_sector']} + {row['sector_count']}" for row in media["damaged_sector_ranges"]),
                f"- Sectors the acquisition could not read (zeros): `{media['acquisition_error_sector_count']}`",
                *(f"  - {row['start_sector']} + {row['sector_count']}" for row in media["acquisition_error_ranges"]),
                "",
            ]
        )
    if segment_rows:
        lines.append("## Segment Digests")
        lines.append("")
        for row in segment_rows:
            if not isinstance(row, dict):
                continue
            lines.append(f"### `{row.get('name', '')}`")
            lines.append("")
            lines.append(f"- Path: `{row.get('path', '')}`")
            lines.append(f"- Size bytes: `{row.get('size_bytes', '')}`")
            row_digests = row.get("digests") if isinstance(row.get("digests"), dict) else {}
            lines.extend(f"- {name}: `{value}`" for name, value in row_digests.items())
            lines.append("")
    return "\n".join(lines)

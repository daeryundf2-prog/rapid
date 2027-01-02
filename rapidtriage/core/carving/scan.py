"""Chunked signature scan of one source."""

from __future__ import annotations

import tempfile
from collections.abc import Callable, Sequence
from contextlib import ExitStack
from pathlib import Path

from ..carving_formats import classify_zip, classify_zip_window
from .allocation import source_deletion_state
from .candidates import _CLAIM_END, _buffer_matches, _build_candidate_entry, _Claims
from .publication import _stage_extracts
from .signatures import STATUS_REJECTED, CarvingError, CarvingSignature
from .sources import SCAN_CHUNK_BYTES, _hash_window, _open_source, _SourceStamp
from .zip_members import ZipMembers

SCAN_OVERLAP_BYTES = 4096
# With ``count_rejected=False`` (API) a signature kind whose rejections in one source exceed
# this is not evaluated again in that source (disclosed in the scan ``stats``).
MAX_UNCOUNTED_REJECTIONS_PER_KIND = 2_000


def _read_probe(handle, buffer: bytes, base: int, offset: int, size: int, read_limit: int) -> bytes:
    """``size`` header bytes at file ``offset``; ``buffer`` holds the bytes from ``base`` on."""
    local = offset - base
    if local >= 0 and local + size <= len(buffer):
        return buffer[local : local + size]
    handle_position = handle.tell()
    try:
        handle.seek(offset)
        return handle.read(min(size, max(0, read_limit - offset)))
    finally:
        handle.seek(handle_position)


def _scan_source(
    path: Path,
    *,
    read_limit: int,
    source_root: Path,
    output_dir: Path,
    extract: bool,
    max_carve_bytes: int,
    remaining: int,
    signatures: Sequence[CarvingSignature],
    expected_stamp: _SourceStamp | None = None,
    expected_sha256: str | None = None,
    check_cancel: Callable[[], None] | None = None,
    on_entry: Callable[[dict[str, object]], None] | None = None,
    count_rejected: bool = True,
    stats: dict[str, object] | None = None,
) -> tuple[list[dict[str, object]], int]:
    """Scan one source in overlapping chunks; returns (entries, bytes_scanned).

    Header matches in the final ``SCAN_OVERLAP_BYTES`` of a window are
    deferred to the next window so headers straddling chunk boundaries
    are not missed. Carving itself seeks to the candidate offset and
    reads a bounded window, so footers may live beyond the scan chunk.
    Matches are handled in offset order; a match inside a range an accepted
    candidate of the same ``group`` claimed is skipped, and a rejection
    whose reason is "not this format at all" (``carving_formats.SILENT_PREFIXES``)
    is dropped without an entry.

    Optional hooks (defaults keep the CLI behaviour): ``check_cancel`` is
    called before every chunk read and every candidate (it raises to stop);
    ``on_entry`` receives each entry as soon as it is built instead of the
    returned list collecting it (so a cancelled scan keeps what it emitted);
    ``count_rejected=False`` stops ``false-positive-rejected`` entries from
    counting toward ``remaining``; a signature kind with more than
    :data:`MAX_UNCOUNTED_REJECTIONS_PER_KIND` rejections in the source is then
    no longer evaluated there (``stats["rejection_capped_kinds"]``).
    """
    entries: list[dict[str, object]] = []
    rejections: dict[str, int] = {}
    capped_kinds: set[str] = set()
    counted = 0
    scanned = 0
    tail = b""
    base = 0  # file offset of buffer[0]
    claims = _Claims()
    deletion_state = source_deletion_state(path, source_root)
    staged = extract and expected_sha256 is not None
    with (
        _stage_extracts(output_dir, entries, staged) as destination,
        _open_source(path, expected_stamp) as source,
        ExitStack() as stack,
    ):
        handle = source
        if expected_sha256 is not None:
            # Candidate probes seek independently of the scanner. Serve every read from the
            # same verified bytes, even if the original changes after the resume preflight.
            handle = stack.enter_context(
                tempfile.SpooledTemporaryFile(max_size=SCAN_CHUNK_BYTES, dir=output_dir.parent)
            )
            if _hash_window(source, read_limit, copy_to=handle) != expected_sha256:
                raise CarvingError(f"input source changed before scan: {path}")
            handle.seek(0)
        zip_members = ZipMembers(lambda at, size: _read_probe(handle, b"", 0, at, size, read_limit), read_limit)
        while True:
            if check_cancel is not None:
                check_cancel()
            chunk = handle.read(min(SCAN_CHUNK_BYTES, read_limit - scanned))
            if not chunk:
                break
            scanned += len(chunk)
            eof = scanned >= read_limit
            buffer = tail + chunk
            # Matches starting in the last SCAN_OVERLAP_BYTES are deferred
            # to the next window; they reappear inside the next tail and
            # are emitted then. Matches already emitted sit below the
            # previous emit limit, which equals this window's base.
            emit_limit = base + len(buffer) - (0 if eof else SCAN_OVERLAP_BYTES)
            probes: dict[tuple[int, int], bytes] = {}
            deferred_offset = -1
            deferred_kind = None
            for offset, _tie, index in _buffer_matches(buffer, base, signatures):
                signature = signatures[index]
                # An anchored pattern (``ftyp`` at +4) whose file start lies before
                # this window was handled by the previous one.
                if offset >= emit_limit or offset < base:
                    continue
                if counted >= remaining:
                    break
                if claims.covers(signature.group, offset) or signature.kind in capped_kinds:
                    continue
                if signature.group == "zip" and zip_members.belongs_to_seen_archive(offset, generic=signature.fallback):
                    continue
                if check_cancel is not None:
                    check_cancel()
                # The probe comes from the buffer when it fits (no extra read);
                # matches at one offset share the same probe object.
                key = (offset, signature.probe_bytes)
                probe = probes.get(key)
                if probe is None:
                    probe = _read_probe(handle, buffer, base, offset, signature.probe_bytes, read_limit)
                    probes = {key: probe}
                if signature.group == "zip" and not signature.fallback and classify_zip(probe)[0] == "unknown":
                    # WHY: a shorter window cannot resolve the subtype. When the directory is already in the scan
                    # buffer, consult it once instead of reading the full carve window for each Office signature.
                    if max_carve_bytes < len(probe):
                        continue
                    if offset != deferred_offset:
                        deferred_offset = offset
                        local = offset - base
                        deferred_kind = classify_zip_window(buffer[local : local + max_carve_bytes])
                    if deferred_kind is not None and deferred_kind[0] != signature.kind:
                        continue
                # Building a candidate seeks to its offset and reads its window;
                # the scan resumes from the chunk position afterwards (without
                # this, the next chunk read continued after the carve window).
                position = handle.tell()
                try:
                    entry = _build_candidate_entry(
                        handle,
                        path=path,
                        file_size=read_limit,
                        offset=offset,
                        signature=signature,
                        output_dir=destination,
                        extract=extract,
                        max_carve_bytes=max_carve_bytes,
                        probe=probe,
                        deletion_state=deletion_state,
                    )
                finally:
                    handle.seek(position)
                if entry is None:  # silently not this format
                    if signature.rejected_span is not None:
                        claims.add(signature.group, offset, offset + signature.rejected_span(probe))
                    continue
                claims.claim(signature, entry)
                if signature.group == "zip" and entry.get("status") != STATUS_REJECTED:
                    zip_members.cover(int(entry["end_offset"]))  # type: ignore[call-overload]
                entry.pop(_CLAIM_END, None)
                if count_rejected or entry.get("status") != STATUS_REJECTED:
                    counted += 1
                else:
                    rejections[signature.kind] = rejections.get(signature.kind, 0) + 1
                    if rejections[signature.kind] >= MAX_UNCOUNTED_REJECTIONS_PER_KIND:
                        capped_kinds.add(signature.kind)
                if on_entry is not None and not staged:
                    on_entry(entry)
                else:
                    entries.append(entry)
            tail = buffer[-SCAN_OVERLAP_BYTES:]
            base = base + len(buffer) - len(tail)
            claims.prune(base - SCAN_OVERLAP_BYTES)
            if eof:
                break
        if expected_stamp is not None and scanned != read_limit:
            raise CarvingError(f"carving input changed during scan: {path}")
    if staged and on_entry is not None:
        for entry in entries:
            on_entry(entry)
        entries.clear()
    if stats is not None and capped_kinds:
        stats.setdefault("rejection_capped_kinds", {})
        capped = stats["rejection_capped_kinds"]
        if isinstance(capped, dict):
            for kind in sorted(capped_kinds):
                capped[kind] = int(capped.get(kind, 0)) + 1
    return entries, scanned

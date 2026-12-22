"""Disk areas outside every partition."""

from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence
from pathlib import Path

from .media import EwfSectorReader, open_image_media
from .partitions import GPT_HEADER_SIGNATURE

GAP_SCAN_CHUNK_SECTORS = 2048  # WHY: bytes read per chunk while scanning a gap sector range for evidence data (1 MiB at 512-byte sectors).


def _gpt_usable_lba_range(reader: EwfSectorReader, sector_size: int) -> tuple[int, int] | None:
    """``(first_usable_lba, last_usable_lba)`` from the primary GPT header; None when sector 1
    is not a GPT header (MBR or volume image)."""
    reader.seek(sector_size)
    header = reader.read(sector_size)
    if len(header) < 56 or header[:8] != GPT_HEADER_SIGNATURE:
        return None
    first_usable_lba, last_usable_lba = struct.unpack_from("<QQ", header, 40)
    return int(first_usable_lba), int(last_usable_lba)


def _gap_data_scan(
    reader: EwfSectorReader, start_sector: int, sector_count: int, sector_size: int, chunk_sectors: int
) -> tuple[int, int | None, int | None]:
    """``(nonzero_sector_count, first_nonzero_sector, last_nonzero_sector)`` over
    ``[start_sector, start_sector + sector_count)``, read ``chunk_sectors`` at a time."""
    nonzero_count = 0
    first_nonzero: int | None = None
    last_nonzero: int | None = None
    sector = start_sector
    remaining = sector_count
    zero_sector = b"\x00" * sector_size
    reader.seek(start_sector * sector_size)
    while remaining > 0:
        take = min(chunk_sectors, remaining)
        data = reader.read(take * sector_size)
        got = len(data) // sector_size
        if got == 0:
            break
        for index in range(got):
            if data[index * sector_size : (index + 1) * sector_size] != zero_sector:
                nonzero_count += 1
                if first_nonzero is None:
                    first_nonzero = sector + index
                last_nonzero = sector + index
        sector += got
        remaining -= got
        if got < take:
            break
    return nonzero_count, first_nonzero, last_nonzero


def compute_partition_gaps(
    image: Path,
    partitions: Sequence[Mapping[str, object]],
    sector_size: int,
    *,
    chunk_sectors: int = GAP_SCAN_CHUNK_SECTORS,
) -> list[dict[str, object]]:
    """Sector ranges outside every partition of ``image`` (before the first, between, and
    after the last), excluding the MBR/GPT table structures themselves.

    # WHY: evidence bytes can sit in unpartitioned sectors a partition-only view never reads.
    Each returned row reports ``start_sector``, ``sector_count``, ``size_bytes`` and whether the
    range holds data (``has_data``, ``nonzero_sector_count``, ``first_nonzero_sector``,
    ``last_nonzero_sector``). Returns ``[]`` when ``partitions`` is empty or is the single
    ``whole_media`` row ``native_partition_table`` returns for a volume image (no table to have
    gaps around).
    """
    rows = [row for row in partitions if not row.get("whole_media")]
    if not rows:
        return []
    with open_image_media(Path(image)) as (handle, _media_kind):
        reader = EwfSectorReader(handle)
        media_sectors = int(handle.get_media_size()) // sector_size
        bounds = _gpt_usable_lba_range(reader, sector_size)
        lower, upper = bounds if bounds is not None else (1, media_sectors - 1)
        ranges: list[tuple[int, int]] = []
        cursor = lower
        for row in sorted(rows, key=lambda item: int(item.get("start_sector") or 0)):
            start = int(row.get("start_sector") or 0)
            count = int(row.get("sector_count") or 0)
            if start > cursor:
                ranges.append((cursor, start - cursor))
            cursor = max(cursor, start + count)
        if cursor <= upper:
            ranges.append((cursor, upper - cursor + 1))
        results: list[dict[str, object]] = []
        for gap_start, gap_count in ranges:
            if gap_count <= 0:
                continue
            nonzero, first_nz, last_nz = _gap_data_scan(reader, gap_start, gap_count, sector_size, chunk_sectors)
            results.append(
                {
                    "start_sector": gap_start,
                    "sector_count": gap_count,
                    "size_bytes": gap_count * sector_size,
                    "has_data": nonzero > 0,
                    "nonzero_sector_count": nonzero,
                    "first_nonzero_sector": first_nz,
                    "last_nonzero_sector": last_nz,
                }
            )
        return results


def _format_gap_range(gap: Mapping[str, object]) -> str:
    start = int(gap["start_sector"])  # type: ignore[index]
    end = start + int(gap["sector_count"]) - 1  # type: ignore[index]
    return f"섹터 {start}\u2013{end}"


def format_partition_gap_lines(gaps: Sequence[Mapping[str, object]]) -> list[str]:
    """Korean console lines for ``compute_partition_gaps``' rows: one per range, except that an
    all-empty result collapses into a single summary line (still that one line's wording when
    there is only one range)."""
    if not gaps:
        return []
    if all(not gap["has_data"] for gap in gaps):
        if len(gaps) == 1:
            gap = gaps[0]
            size_kb = int(gap["size_bytes"]) / 1024
            return [f"파티션 밖 영역 {_format_gap_range(gap)} ({size_kb:.1f} KB): 빈 영역 — 데이터 없음"]
        ranges = ", ".join(_format_gap_range(gap) for gap in gaps)
        return [f"파티션 밖 영역 {ranges}: 모두 빈 영역 — 데이터 없음"]
    lines = []
    for gap in gaps:
        size_kb = int(gap["size_bytes"]) / 1024
        if gap["has_data"]:
            detail = f"데이터 있음 \u2014 0 아닌 섹터 {gap['nonzero_sector_count']}개"
        else:
            detail = "빈 영역 — 데이터 없음"
        lines.append(f"파티션 밖 영역 {_format_gap_range(gap)} ({size_kb:.1f} KB): {detail}")
    return lines


def partition_gap_facts(image: Path, partition_table: Sequence[Mapping[str, object]]) -> dict[str, object]:
    """Run-output record of the disk areas outside every partition of ``image``: never raises
    (a read failure yields an empty, explained result rather than breaking the run)."""
    rows = [dict(row) for row in partition_table or [] if isinstance(row, Mapping)]
    sector_size = next((int(row["sector_size_bytes"]) for row in rows if row.get("sector_size_bytes")), 512)
    try:
        gaps = compute_partition_gaps(Path(image), rows, sector_size)
    except Exception as exc:  # pragma: no cover - defensive: a run must not fail on this extra check
        return {
            "profile_version": "partition-gap-report-v1",
            "sector_size_bytes": sector_size,
            "gaps": [],
            "lines": [],
            "error": str(exc),
        }
    return {
        "profile_version": "partition-gap-report-v1",
        "sector_size_bytes": sector_size,
        "gaps": gaps,
        "lines": format_partition_gap_lines(gaps),
    }

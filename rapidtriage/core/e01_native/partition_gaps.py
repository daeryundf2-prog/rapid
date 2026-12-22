"""Disk areas outside every partition."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ..ewf_chunks import overlap
from .media import EwfSectorReader, open_image_media
from .partitions import extended_boot_records, read_gpt

GAP_SCAN_CHUNK_SECTORS = 2048  # WHY: bytes read per chunk while scanning a gap sector range for evidence data (1 MiB at 512-byte sectors).


def _gap_data_scan(
    reader: EwfSectorReader,
    start_sector: int,
    sector_count: int,
    sector_size: int,
    chunk_sectors: int,
    table_sectors: frozenset[int],
) -> tuple[int, int | None, int | None, int]:
    """``(nonzero_sector_count, first_nonzero_sector, last_nonzero_sector, unread_sector_count)`` over
    ``[start_sector, start_sector + sector_count)``, read ``chunk_sectors`` at a time.
    ``table_sectors`` hold partition table records, which are not data."""
    nonzero_count = 0
    unread = 0
    first_nonzero: int | None = None
    last_nonzero: int | None = None
    zero_sector = b"\x00" * sector_size
    end = start_sector + sector_count
    for sector in range(start_sector, end, chunk_sectors):
        take = min(chunk_sectors, end - sector)
        try:
            reader.seek(sector * sector_size)
            data = reader.read(take * sector_size) or b""
        except OSError:
            data = b""
        got = len(data) // sector_size
        unread += take - got
        for index in range(got):
            if data[index * sector_size : (index + 1) * sector_size] != zero_sector and sector + index not in table_sectors:
                nonzero_count += 1
                if first_nonzero is None:
                    first_nonzero = sector + index
                last_nonzero = sector + index
    return nonzero_count, first_nonzero, last_nonzero, unread


def compute_partition_gaps(
    image: Path,
    partitions: Sequence[Mapping[str, object]],
    sector_size: int,
    *,
    chunk_sectors: int | None = None,
) -> list[dict[str, object]]:
    """Sector ranges outside every partition of ``image`` (before the first, between, and
    after the last), excluding the MBR/GPT table structures and extended boot records themselves.

    # WHY: evidence bytes can sit in unpartitioned sectors a partition-only view never reads.
    Each returned row reports ``start_sector``, ``sector_count``, ``size_bytes`` and whether the
    range holds data (``has_data``, ``nonzero_sector_count``, ``first_nonzero_sector``,
    ``last_nonzero_sector``). Sectors that could not be read are counted in ``unread_sector_count``;
    ``has_data`` is None when none of the others holds data. Returns ``[]`` when ``partitions`` is empty or is the single row of
    a volume image (``whole_media`` from ``native_partition_table``, ``whole_volume_filesystem`` from fsstat: no
    table to have gaps around).
    """
    rows = [row for row in partitions if not (row.get("whole_media") or row.get("whole_volume_filesystem"))]
    if not rows:
        return []
    with open_image_media(Path(image)) as (handle, _media_kind):
        reader = EwfSectorReader(handle)
        media_sectors = int(handle.get_media_size()) // sector_size
        sector0 = reader.read(sector_size)
        gpt = read_gpt(reader, sector0, sector_size)
        lower, upper = (gpt.first_usable_lba, gpt.last_usable_lba) if gpt is not None else (1, media_sectors - 1)
        table_sectors = frozenset(
            sector for sector, _data in (extended_boot_records(reader, sector0, sector_size) if gpt is None else ())
        )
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
        if gpt is not None and gpt.source == "gpt-primary":
            # WHY: UEFI specification 5.3.1: the backup header ends the disk; a copy to a larger disk has more sectors after it.
            table_end = max(gpt.alternate_lba, upper, cursor - 1) + 1
            ranges.append((table_end, media_sectors - table_end))
        results: list[dict[str, object]] = []
        for gap_start, gap_count in ranges:
            if gap_count <= 0:
                continue
            nonzero, first_nz, last_nz, unread = _gap_data_scan(
                reader, gap_start, gap_count, sector_size, chunk_sectors or GAP_SCAN_CHUNK_SECTORS, table_sectors
            )
            damage = getattr(handle, "damage", None)
            if damage is not None:
                # WHY: libewf gives zeros for a damaged chunk of the evidence image; they do not show an empty area.
                unread += overlap(damage.damaged_sectors(), gap_start, gap_count)
            results.append(
                {
                    "start_sector": gap_start,
                    "sector_count": gap_count,
                    "size_bytes": gap_count * sector_size,
                    "has_data": True if nonzero else None if unread else False,
                    "nonzero_sector_count": nonzero,
                    "first_nonzero_sector": first_nz,
                    "last_nonzero_sector": last_nz,
                    "unread_sector_count": unread,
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
    if all(gap["has_data"] is False for gap in gaps):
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
        elif gap["has_data"] is None:
            detail = "데이터 유무를 확인하지 못함"
        else:
            detail = "빈 영역 — 데이터 없음"
        if gap.get("unread_sector_count"):
            detail += f" (읽지 못한 섹터 {gap['unread_sector_count']}개)"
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

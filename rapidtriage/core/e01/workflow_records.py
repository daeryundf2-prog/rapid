"""Record builders shared by the E01, RAW/split, virtual disk, and container workflows."""

from __future__ import annotations

from collections.abc import Mapping, Sequence


def sector_offset_arguments(start_sector: int | None, sector_size: int = 512) -> list[str]:
    """Sleuth Kit ``-o`` arguments of a partition; none for a whole image.

    ``start_sector`` counts sectors of ``sector_size`` bytes, the unit ``mmls`` states.
    """
    if start_sector is None:
        return []
    # WHY: mmls tries larger sectors for a GPT by itself; the other tools take 512 bytes for a raw image without -b.
    return [*(["-b", str(sector_size)] if sector_size != 512 else []), "-o", str(start_sector)]


def table_sector_size(partition_table: Sequence[Mapping[str, object]]) -> int:
    """Bytes per sector in which ``partition_table`` counts."""
    return int(str(partition_table[0].get("sector_size_bytes") or 512)) if partition_table else 512



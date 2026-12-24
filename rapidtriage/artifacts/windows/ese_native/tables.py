"""ESE table definitions and decoded rows."""

from __future__ import annotations

import bisect

from .pages import EseColumn

SYSTEM_CATALOG_TABLES = frozenset({"MSysObjects", "MSysObjectsShadow"})


class EseTable:
    __slots__ = ("catalog_incomplete", "column_id_map", "columns", "lv_objid", "lv_root_page", "name", "objid", "root_page")

    def __init__(self, name: str, root_page: int, *, objid: int = 0):
        self.name = name
        self.root_page = root_page
        self.objid = objid
        self.columns: list[EseColumn] = []
        self.column_id_map: dict[int, EseColumn] = {}
        self.lv_root_page = 0
        self.lv_objid = 0
        # Why this table's catalog definition may be incomplete or wrong (a
        # catalog record next to it was lost, out of key order or orphaned, a
        # duplicate column id, an unknown fixed offset). Rows then carry
        # TABLE_CATALOG_INCOMPLETE.
        self.catalog_incomplete: list[str] = []

    def add_column(self, column: EseColumn) -> None:
        self.columns.append(column)
        self.column_id_map[column.identifier] = column

    def resolve_fixed_offsets(self) -> None:
        """Set each fixed column's offset and whether it can be trusted.

        With catalog RecordOffsets (what ESE writes for every fixed column)
        the offsets are checked before use: fixed identifier 1 sits at 4 and
        each next identifier right after the previous column (only a deleted,
        purged column leaves an identifier gap, and only a gap may leave a
        hole). From the first offset that breaks this chain to the end of its
        run of consecutive identifiers values are withheld, and both columns
        of any overlap are withheld. Without stored offsets the offset is the
        sum of the preceding fixed sizes, known only while identifiers run
        1..n; a gap withholds every fixed column after it.
        """
        fixed = sorted((c for c in self.columns if c.is_fixed), key=lambda c: c.identifier)
        if not fixed:
            return
        if self.name in SYSTEM_CATALOG_TABLES and all(c.catalog_record_offset == 4 for c in fixed):
            # WHY: format: ESE describes the catalog tables with the start of the fixed columns as the offset of every
            # column and calculates the real offsets when it opens the catalog (cat.cxx).
            for column in fixed:
                column.catalog_record_offset = 0
        if all(c.catalog_record_offset for c in fixed):
            untrusted: list[EseColumn] = []
            previous: EseColumn | None = None
            run_broken = False
            for column in fixed:
                column.fixed_offset = column.catalog_record_offset - 4
                if previous is None or column.identifier != previous.identifier + 1:
                    run_broken = column.identifier == 1 and column.fixed_offset != 0
                else:
                    run_broken = run_broken or column.fixed_offset != previous.fixed_offset + previous.size
                if run_broken:
                    untrusted.append(column)
                previous = column
            if untrusted:
                self.catalog_incomplete.append(f"fixed-record-offset-mismatch:{untrusted[0].identifier}")
            holder: EseColumn | None = None
            for column in sorted(fixed, key=lambda c: (c.fixed_offset, c.identifier)):
                if holder is not None and column.fixed_offset < holder.fixed_offset + holder.size:
                    self.catalog_incomplete.append(f"fixed-record-offset-overlap:{holder.identifier}:{column.identifier}")
                    untrusted.extend((holder, column))
                if holder is None or column.fixed_offset + column.size > holder.fixed_offset + holder.size:
                    holder = column
            for column in untrusted:
                column.offset_trusted = False
            return
        if any(c.catalog_record_offset for c in fixed):
            self.catalog_incomplete.append("fixed-record-offset-missing")
        offset = 0
        gap = False
        for expected, column in enumerate(fixed, start=1):
            if not gap and column.identifier != expected:
                gap = True
                self.catalog_incomplete.append(f"fixed-column-identifier-gap:{expected}")
            column.fixed_offset = offset
            column.offset_trusted = not gap
            offset += column.size


def _off_every_longest_increasing_run(keys: list[tuple[int, int, int]]) -> set[int]:
    """Positions not on every longest strictly increasing subsequence.

    A clean catalog is strictly increasing (nothing returned). One wrong key
    falls off every longest run; where two records could each be the wrong
    one, neither lies on every run and both are returned.
    """
    count = len(keys)
    ending = [0] * count
    tails: list[tuple[int, int, int]] = []
    for position, key in enumerate(keys):
        slot = bisect.bisect_left(tails, key)
        tails[slot : slot + 1] = [key]
        ending[position] = slot + 1
    starting = [0] * count
    tails = []
    for position in range(count - 1, -1, -1):
        key = tuple(-part for part in keys[position])
        slot = bisect.bisect_left(tails, key)
        tails[slot : slot + 1] = [key]  # type: ignore[list-item]
        starting[position] = slot + 1
    longest = max(ending, default=0)
    on_some = [ending[p] + starting[p] - 1 == longest for p in range(count)]
    per_length: dict[int, int] = {}
    for position in range(count):
        if on_some[position]:
            per_length[ending[position]] = per_length.get(ending[position], 0) + 1
    return {p for p in range(count) if not on_some[p] or per_length[ending[p]] > 1}


class EseRow(dict):
    """Decoded row (column name -> value) plus the columns whose value could
    not be read: ``unreadable_values[name]`` keeps the long-value reference
    key(s) and the unreadable page locations apart from the value."""

    def __init__(self) -> None:
        super().__init__()
        self.unreadable_values: dict[str, dict[str, object]] = {}

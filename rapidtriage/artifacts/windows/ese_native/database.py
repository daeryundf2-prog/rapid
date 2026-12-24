"""ESE database reader: catalog bootstrap, table rows, and long values."""

from __future__ import annotations

import struct
from collections.abc import Iterable
from typing import Any

from .constants import (
    CATALOG_COLUMNS,
    COLUMN_TYPES,
    ESE_CATALOG_OBJID,
    ESE_CATALOG_PAGE,
    ESE_CLEAN_SHUTDOWN,
    ESE_DATABASE_STATES,
    ESE_MAGIC,
    ESE_MAX_BTREE_DEPTH,
    ESE_MAX_LONG_VALUE_BYTES,
    ESE_MAX_LONG_VALUE_CHUNKS,
    ESE_MAX_PAGES,
    ESE_PAGE_SIZES,
    PAGE_CHECKSUM_MISMATCH,
    PAGE_FLAG_NEW_CHECKSUM_FORMAT,
    PAGE_FLAG_NEW_RECORD_FORMAT,
    RECORD_DECODE_ERRORS,
    RECORD_STRUCTURE_INVALID,
    SYSOBJ_COLUMN,
    SYSOBJ_LONG_VALUE,
    SYSOBJ_TABLE,
    TABLE_CATALOG_INCOMPLETE,
)
from .pages import (
    EseColumn,
    EseNode,
    EsePage,
    damaged_page,
    page_checksum_residual,
    page_objid,
    read_u32,
)
from .records import EseRecordData
from .tables import EseRow, EseTable, _off_every_longest_increasing_run
from .values import decompress_ese_value

CatalogEntry = tuple[EseNode, "dict[int, Any] | None", str]


def _catalog_objid(row: dict[int, Any]) -> int:
    # A table record's ObjidTable equals its own Id.
    if row.get(2) == SYSOBJ_TABLE:
        return int(row.get(1) or row.get(3) or 0)
    return int(row.get(1) or 0)


def _catalog_key(row: dict[int, Any]) -> tuple[int, int, int]:
    # MSysObjects primary index "Id": +ObjidTable +Type +Id (unique).
    return _catalog_objid(row), int(row.get(2) or 0), int(row.get(3) or 0)


def _mark_tables_beside_lost_records(entries: list[CatalogEntry], tables_by_objid: dict[int, EseTable]) -> None:
    # A record not applied (undecodable, out of order, orphaned) may have
    # belonged to the tables around it, or to the one it names.
    for index, (node, row, reason) in enumerate(entries):
        if not reason:
            continue
        objids = set()
        if row is not None:
            objids.add(_catalog_objid(row))
        for step in (-1, 1):
            cursor = index + step
            while 0 <= cursor < len(entries) and (entries[cursor][1] is None or entries[cursor][2]):
                cursor += step
            if 0 <= cursor < len(entries):
                objids.add(_catalog_objid(entries[cursor][1]))  # type: ignore[arg-type]
        mark = f"{reason}:page={node.page_num}:tag={node.tag_num}:offset={node.record_file_offset}"
        for objid in sorted(objids):
            table = tables_by_objid.get(objid)
            if table is not None:
                table.catalog_incomplete.append(mark)


class EseDatabase:
    """Bounded ESE reader: catalog bootstrap + leaf-page row iteration."""

    def __init__(self, blob: bytes):
        self.blob = blob
        self.page_size = 0
        self.format_major = 0
        self.format_minor = 0
        self.tables: list[EseTable] = []
        self.limitations: list[str] = []
        self.errors: list[str] = []
        # Every page reference the walk could not read, in walk order:
        # (page number, reason). Callers slice it around a table walk to
        # attribute losses; page() never caches a failed page.
        self.page_failures: list[tuple[int, str]] = []
        # WHY: evidence of a page whose checksum does not hold is listed as a failure and still read: rows may be wrong or missing.
        self.damaged_pages: set[int] = set()
        # WHY: evidence values can come from pages other than their record's: a rise while a value is read means one was damaged.
        self.damaged_page_uses = 0
        # WHY: the older page format has another checksum, which is not checked: these pages are not verified evidence.
        self.unchecked_pages: set[int] = set()
        self._checksum_seen = False
        # Every record whose structure could not be decoded, in walk order;
        # the record is reported (marker + location), never silently dropped.
        self.record_failures: list[dict[str, object]] = []
        # Decodable catalog records not applied (out of primary-key order, or
        # naming no table): {reason, page_number, tag_number, ...}.
        self.catalog_anomalies: list[dict[str, object]] = []
        self._page_cache: dict[int, EsePage] = {}
        self._parse_header()
        if self.page_size:
            self._parse_catalog()

    def _parse_header(self) -> None:
        if len(self.blob) < 240 or read_u32(self.blob, 4) != ESE_MAGIC:
            self.errors.append("invalid-ese-header")
            return
        page_size = read_u32(self.blob, 0xEC)
        self.page_size = page_size if page_size in ESE_PAGE_SIZES else 4096
        self.format_major = read_u32(self.blob, 232)
        self.format_minor = read_u32(self.blob, 644) if len(self.blob) >= 648 else 0
        dbstate = read_u32(self.blob, 52)
        if dbstate != ESE_CLEAN_SHUTDOWN:
            self.limitations.append(
                f"database state={dbstate} ({ESE_DATABASE_STATES.get(dbstate, 'unknown')}), not a clean shutdown: "
                "transaction-log replay not performed, tail rows may be missing"
            )
        if self.format_major < 9:
            self.errors.append(f"unsupported-format-major={self.format_major}")
            self.page_size = 0

    @property
    def is_small_page(self) -> bool:
        return self.page_size <= 8192

    @property
    def page_count(self) -> int:
        # Pages 1 and 2 are the header and shadow-header pages; logical
        # page numbering starts at physical page index 2.
        return len(self.blob) // self.page_size - 2 if self.page_size else 0

    @property
    def pages_read_count(self) -> int:
        return len(self._page_cache)

    def release_pages(self) -> None:
        """Forget the pages read so far; a caller that walks a large table keeps its memory bounded with it."""
        self._page_cache.clear()

    def page_file_offset(self, num: int) -> int:
        return (num + 1) * self.page_size

    @property
    def suspect_pages(self) -> set[int]:
        """The unchecked pages of a database whose other pages do have the checksum: of an upgraded database, or written over."""
        return self.unchecked_pages if self._checksum_seen else set()

    def _page_of(self, num: int, buf: bytes, objid: int | None) -> EsePage:
        """The page, with its number in ``damaged_pages`` or ``unchecked_pages``; ``IndexError`` when these are not its bytes."""
        residual = page_checksum_residual(num, buf)
        if read_u32(buf, 36) & PAGE_FLAG_NEW_CHECKSUM_FORMAT:
            if any(residual):
                page = damaged_page(num, buf, residual, objid, is_small_page=self.is_small_page)
                self._note_damage(num)
                return page
            page = EsePage(num, buf, is_small_page=self.is_small_page)
            self._checksum_seen = True
            return page
        page = EsePage(num, buf, is_small_page=self.is_small_page)
        if residual[0] == PAGE_FLAG_NEW_CHECKSUM_FORMAT and not any(residual[1:]):
            # WHY: format: the checksum holds with the flag that says there is one, so that flag is the damaged bit.
            self._note_damage(num)
            return page
        # WHY: evidence: foreign data has the flag clear every second time, but does not name the object an old page of this database names.
        if self._checksum_seen and objid is not None and page_objid(buf) != objid:
            raise IndexError("the page is not one of this object")
        self.unchecked_pages.add(num)
        return page

    def _note_damage(self, num: int) -> None:
        self.page_failures.append((num, PAGE_CHECKSUM_MISMATCH))
        self.damaged_pages.add(num)
        self.damaged_page_uses += 1

    def page(self, num: int, objid: int | None = None) -> EsePage | None:
        """Page ``num``; ``objid``: the object of the B-tree that led to it."""
        if num in self._page_cache:
            self.damaged_page_uses += num in self.damaged_pages
            return self._page_cache[num]
        if num < 1:
            self.page_failures.append((num, "invalid-page-number"))
            return None
        if num > ESE_MAX_PAGES:
            self.page_failures.append((num, "beyond-page-limit"))
            return None
        if num > self.page_count:
            self.page_failures.append((num, "beyond-file-end"))
            return None
        start = self.page_file_offset(num)
        buf = self.blob[start : start + self.page_size]
        if len(buf) != self.page_size or len(buf) < 44:
            self.page_failures.append((num, "short-page"))
            return None
        try:
            page = self._page_of(num, buf, objid)
        except (IndexError, struct.error):
            self.page_failures.append((num, "page-structure-invalid"))
            return None
        self._page_cache[num] = page
        return page

    def page_failure_locations(self, start: int = 0) -> list[dict[str, object]]:
        """Distinct unreadable pages recorded since ``start``, each with the
        byte range it would occupy and the actual file size."""
        seen: dict[int, str] = {}
        for num, reason in self.page_failures[start:]:
            seen.setdefault(num, reason)
        locations = []
        for num, reason in seen.items():
            offset = self.page_file_offset(num) if num >= 1 else 0
            locations.append(
                {
                    "page_number": num,
                    "reason": reason,
                    "declared_file_offset": offset,
                    "declared_end_offset": offset + self.page_size,
                    "file_size": len(self.blob),
                }
            )
        return locations

    def iter_leaf_nodes(
        self,
        page: EsePage | None,
        objid: int | None = None,
        *,
        depth: int = 0,
        visited: set[int] | None = None,
    ) -> Iterable[EseNode]:
        if page is None or depth > 8:
            return
        visited = visited if visited is not None else set()
        if page.num in visited:
            return
        visited.add(page.num)
        last_leaf_page = 0
        for node in page.nodes():
            if page.is_leaf:
                yield node
            else:
                child = self.page(node.child_page, objid)
                yield from self.iter_leaf_nodes(child, objid, depth=depth + 1, visited=visited)
                if child is not None and child.is_leaf:
                    last_leaf_page = child.num
        if page.is_root and last_leaf_page:
            # dissect.esedb heuristic: the last leaf's next_page may hold
            # sibling leaves outside the branch walk on dirty databases.
            leaf = self.page(last_leaf_page, objid)
            next_page = leaf.next_page if leaf is not None else 0
            if next_page and next_page not in visited:
                yield from self.iter_leaf_nodes(self.page(next_page, objid), objid, depth=depth + 1, visited=visited)

    def _decode_catalog_record(self, node: EseNode, columns: list[EseColumn]) -> dict[int, Any]:
        record = EseRecordData(
            node.data,
            new_record_format=bool(node.page_flags & PAGE_FLAG_NEW_RECORD_FORMAT),
            is_small_page=self.is_small_page,
        )
        out: dict[int, Any] = {}
        for column in columns:
            value, _markers = record.value(column)
            out[column.identifier] = value
        return out

    def _parse_catalog(self) -> None:
        catalog_columns = [
            EseColumn(entry[0], entry[1], entry[2], codepage=entry[3] if len(entry) > 3 else 0)
            for entry in CATALOG_COLUMNS
        ]
        fixed_offset = 0
        for column in catalog_columns:
            if column.is_fixed:
                column.fixed_offset = fixed_offset
                fixed_offset += column.size
        root = self.page(ESE_CATALOG_PAGE, ESE_CATALOG_OBJID)
        if root is None:
            self.errors.append("catalog-root-page-unreadable")
            return
        entries = self._read_catalog_entries(root, catalog_columns)
        self._reject_misplaced_catalog_entries(entries)
        tables_by_objid = self._add_catalog_tables(entries)
        self._add_catalog_columns(entries, tables_by_objid)
        _mark_tables_beside_lost_records(entries, tables_by_objid)
        for table in self.tables:
            table.resolve_fixed_offsets()
        if not self.tables:
            self.errors.append("catalog-decoded-no-tables")

    def _read_catalog_entries(self, root: EsePage, catalog_columns: list[EseColumn]) -> list[CatalogEntry]:
        # Pass 1: decode every catalog record; a failure keeps its slot so its
        # neighbours name the table(s) it may have belonged to.
        entries: list[CatalogEntry] = []
        for node in self.iter_leaf_nodes(root, ESE_CATALOG_OBJID):
            try:
                entries.append((node, self._decode_catalog_record(node, catalog_columns), ""))
            except RECORD_DECODE_ERRORS as exc:
                failure = self._record_failure(node, "MSysObjects", exc, scope="catalog")
                self.errors.append(
                    f"catalog-record-undecodable:page={failure['page_number']}:tag={failure['tag_number']}"
                    f":{failure['reason']}:offset={failure['record_file_offset']}"
                )
                entries.append((node, None, "catalog-record-undecodable"))
        return entries

    def _reject_catalog_entry(self, entries: list[CatalogEntry], index: int, reason: str) -> None:
        node, row, _ = entries[index]
        entries[index] = (node, row, reason)
        self.catalog_anomalies.append(
            {
                "reason": reason,
                "page_number": node.page_num,
                "tag_number": node.tag_num,
                "record_file_offset": node.record_file_offset,
                "claimed_objid": _catalog_objid(row) if row is not None else None,
            }
        )
        self.errors.append(f"{reason}:page={node.page_num}:tag={node.tag_num}:offset={node.record_file_offset}")

    def _reject_misplaced_catalog_entries(self, entries: list[CatalogEntry]) -> None:
        # Pass 2: a catalog type outside sysobjTable..sysobjSLVOwnerMap (1..7)
        # is a corrupt record. Records are stored in primary-key order, so a
        # decodable record off that order carries a wrong key byte (ObjidTable,
        # Type or Id): only records on every longest strictly increasing run
        # of keys are applied; the rest (also where two candidates tie) are
        # rejected.
        for index, (_node, row, _reason) in enumerate(entries):
            if row is not None and not 1 <= int(row.get(2) or 0) <= 7:
                self._reject_catalog_entry(entries, index, "catalog-record-unknown-type")
        usable = [index for index, (_node, row, reason) in enumerate(entries) if row is not None and not reason]
        keys = [_catalog_key(entries[index][1]) for index in usable]  # type: ignore[arg-type]
        for position in sorted(_off_every_longest_increasing_run(keys)):
            self._reject_catalog_entry(entries, usable[position], "catalog-record-out-of-key-order")

    def _add_catalog_tables(self, entries: list[CatalogEntry]) -> dict[int, EseTable]:
        # Pass 3: tables, then columns / long-value trees attached by
        # ObjidTable (never by catalog position, which a lost record shifts).
        tables_by_objid: dict[int, EseTable] = {}
        for _node, row, reason in entries:
            if row is not None and not reason and row.get(2) == SYSOBJ_TABLE:
                objid = _catalog_objid(row)
                table = EseTable(str(row.get(128) or ""), int(row.get(4) or 0), objid=objid)
                self.tables.append(table)
                if objid in tables_by_objid:
                    # Its columns cannot be told apart from the first table's.
                    self.errors.append(f"catalog-duplicate-table-objid:{objid}:{table.name}")
                    table.catalog_incomplete.append(f"catalog-duplicate-table-objid:{objid}")
                    continue
                tables_by_objid[objid] = table
        return tables_by_objid

    def _add_catalog_columns(self, entries: list[CatalogEntry], tables_by_objid: dict[int, EseTable]) -> None:
        for index, (_node, row, reason) in enumerate(entries):
            if row is None or reason or row.get(2) not in (SYSOBJ_COLUMN, SYSOBJ_LONG_VALUE):
                continue
            table = tables_by_objid.get(_catalog_objid(row))
            if table is None:
                # Its table record was lost, or its ObjidTable is wrong.
                self._reject_catalog_entry(entries, index, "catalog-columns-without-table")
                continue
            if row.get(2) == SYSOBJ_LONG_VALUE:
                table.lv_root_page = int(row.get(4) or 0)
                table.lv_objid = int(row.get(3) or 0)
                continue
            column = EseColumn(
                int(row.get(3) or 0),
                str(row.get(128) or ""),
                int(row.get(4) or 0),
                size=int(row.get(5) or 0),
                codepage=int(row.get(7) or 0),
            )
            if column.identifier in table.column_id_map:
                table.catalog_incomplete.append(f"catalog-duplicate-column-id:{column.identifier}")
                continue
            record_offset = row.get(9)
            if column.is_fixed and isinstance(record_offset, int) and record_offset >= 4:
                column.catalog_record_offset = record_offset
            default_raw = row.get(131)
            if isinstance(default_raw, bytes) and default_raw:
                column.default = default_raw
            table.add_column(column)

    def _find_node(self, page: EsePage, key: bytes) -> EseNode | None:
        """Binary-search a page's nodes for ``key`` (dissect.esedb semantics)."""
        nodes = list(page.nodes())
        if not nodes:
            return None
        first, last = 0, len(nodes) - 1
        while first < last:
            mid = (first + last) // 2
            node = nodes[mid]
            if key < node.key:
                last = mid
            elif key == node.key:
                if not page.is_leaf:
                    node = nodes[min(mid + 1, len(nodes) - 1)]
                return node
            else:
                first = mid + 1
        return nodes[first]

    def _next_node(self, page: EsePage, node: EseNode, objid: int) -> tuple[EsePage, EseNode] | None:
        """Return the (page, node) after ``node``, crossing leaf pages."""
        next_tag = node.tag_num + 1
        if next_tag <= page.node_count:
            tag = page.tag(next_tag)
            if tag is not None:
                try:
                    return page, EseNode(tag, page)
                except (IndexError, struct.error):
                    return None
            return None
        if not page.next_page:
            return None
        next_page = self.page(page.next_page, objid)
        if next_page is None:
            return None
        tag = next_page.tag(1)
        if tag is None:
            return None
        try:
            return next_page, EseNode(tag, next_page)
        except (IndexError, struct.error):
            return None

    def get_long_value(self, table: EseTable, key: bytes) -> bytes | None:
        """Resolve a Separated tagged field against the table's LV btree.

        The field bytes are the LV key; the lookup key is the byte-reversed
        form. The header node (key == rkey) carries the total size; chunk
        nodes share the rkey prefix and end with a big-endian cumulative
        offset. Chunks whose stored length differs from their span are
        compressed. A value with a missing chunk is unreadable (``None``),
        never the bytes up to the gap.
        """
        if not key or not table.lv_root_page:
            return None
        rkey = key[::-1]
        page = self.page(table.lv_root_page, table.lv_objid)
        descended: set[int] = set()
        while page is not None and not page.is_leaf:
            if page.num in descended or len(descended) >= ESE_MAX_BTREE_DEPTH:
                return None
            descended.add(page.num)
            node = self._find_node(page, rkey)
            if node is None:
                return None
            page = self.page(node.child_page, table.lv_objid)
        if page is None:
            return None
        node = self._find_node(page, rkey)
        if node is None or node.key != rkey or len(node.data) < 8:
            return None
        _flags, size = struct.unpack("<2I", node.data[:8])
        size = int(size)
        if size > ESE_MAX_LONG_VALUE_BYTES:
            return None
        chunks: list[bytes] = []
        offsets: list[int] = []
        visited: set[tuple[int, int]] = {(page.num, node.tag_num)}
        stored = 0
        cursor = self._next_node(page, node, table.lv_objid)
        while cursor is not None and len(chunks) < ESE_MAX_LONG_VALUE_CHUNKS:
            cur_page, cur_node = cursor
            position_key = (cur_page.num, cur_node.tag_num)
            # A next-page pointer back into an already-read page (cycle) ends the walk.
            if position_key in visited or not cur_node.key.startswith(rkey):
                break
            visited.add(position_key)
            if len(cur_node.key) >= 4:
                offset = struct.unpack(">I", cur_node.key[-4:])[0]
                # Chunks are keyed by ascending offset inside [0, size).
                if offset >= size or (offsets and offset <= offsets[-1]):
                    break
                offsets.append(offset)
            data = bytes(cur_node.data)
            stored += len(data)
            if stored > size:
                break
            chunks.append(data)
            cursor = self._next_node(cur_page, cur_node, table.lv_objid)
        offsets.append(size)
        if offsets[0] != 0 or len(offsets) != len(chunks) + 1:
            return None
        out: list[bytes] = []
        for index, chunk in enumerate(chunks):
            span = offsets[index + 1] - offsets[index]
            if len(chunk) != span:
                decompressed = decompress_ese_value(chunk, max_output=span)
                if decompressed is None or len(decompressed) != span:
                    return None
                chunk = decompressed
            out.append(chunk)
        return b"".join(out)

    def _record_failure(
        self, node: EseNode, table_name: str, exc: Exception, *, scope: str = "table"
    ) -> dict[str, object]:
        failure: dict[str, object] = {
            "table": table_name,
            "scope": scope,
            "page_number": node.page_num,
            "tag_number": node.tag_num,
            "record_file_offset": node.record_file_offset,
            "reason": f"{RECORD_STRUCTURE_INVALID}:{'struct.error' if isinstance(exc, struct.error) else type(exc).__name__}",
            "detail": str(exc)[:200],
        }
        self.record_failures.append(failure)
        return failure

    def record_failure_locations(self, start: int = 0) -> list[dict[str, object]]:
        """Records whose structure could not be decoded since ``start``."""
        return [dict(failure) for failure in self.record_failures[start:]]

    def iter_table_rows(self, table: EseTable) -> Iterable[tuple[EseNode, EseRow, list[str]]]:
        root = self.page(table.root_page, table.objid)
        lv_getter = (lambda key, t=table: self.get_long_value(t, key)) if table.lv_root_page else None
        table_markers = [TABLE_CATALOG_INCOMPLETE] if table.catalog_incomplete else []
        for node in self.iter_leaf_nodes(root, table.objid):
            row = EseRow()
            markers: list[str] = list(table_markers)
            damaged_page_uses = self.damaged_page_uses
            try:
                record = EseRecordData(
                    node.data,
                    new_record_format=bool(node.page_flags & PAGE_FLAG_NEW_RECORD_FORMAT),
                    is_small_page=self.is_small_page,
                    lv_getter=lv_getter,
                    check_fixed_bounds=True,
                )
                for column in table.columns:
                    if column.is_fixed and not column.offset_trusted:
                        # The fixed offset is unknown (a fixed column before
                        # this one may be missing from the catalog): the value
                        # is withheld rather than read from a neighbour's bytes.
                        markers.append(f"{column.name}:fixed-offset-untrusted")
                        row.unreadable_values[column.name] = {
                            "status": "catalog-incomplete-fixed-offset-untrusted",
                            "catalog_failures": list(table.catalog_incomplete),
                        }
                        continue
                    failure_start = len(self.page_failures)
                    value, column_markers = record.value(column)
                    if column_markers:
                        markers.extend(f"{column.name}:{m}" for m in column_markers)
                        if "fixed-value-beyond-fixed-data" in column_markers:
                            row.unreadable_values[column.name] = {
                                "status": "fixed-value-beyond-fixed-data",
                                "declared_record_offset": 4 + column.fixed_offset,
                                "size": column.size,
                                "fixed_data_end": record.fixed_data_end,
                            }
                    if value is not None and not (
                        isinstance(value, list) and value and all(item is None for item in value)
                    ):
                        row[column.name] = value
                    compressed = record.undecompressed_values.get(column.identifier)
                    if compressed is not None:
                        row.unreadable_values[column.name] = {
                            "status": "compressed-value-not-decompressed",
                            "compression_scheme": compressed[0] >> 3 if compressed else None,
                            "stored_size": len(compressed),
                            "stored_hex": compressed[:256].hex(),
                        }
                    keys = record.unresolved_long_value_keys.get(column.identifier)
                    if keys:
                        row.unreadable_values[column.name] = {
                            "status": "long-value-unreadable",
                            "long_value_reference_keys_hex": list(keys),
                            "long_value_root_page": table.lv_root_page,
                            "unreadable_pages": self.page_failure_locations(failure_start),
                        }
            except RECORD_DECODE_ERRORS as exc:
                # One corrupt record must not end the table walk: the record
                # is still yielded at its location, with no (partial) values
                # and a marker naming why, and counted in record_failures.
                failure = self._record_failure(node, table.name, exc)
                row = EseRow()
                markers = [*table_markers, str(failure["reason"])]
            if node.page_num in self.damaged_pages or self.damaged_page_uses != damaged_page_uses:
                markers.append(PAGE_CHECKSUM_MISMATCH)
            yield node, row, markers


def decode_ese_database(blob: bytes, *, max_rows_per_table: int = 250_000) -> dict[str, object]:
    """Decode an ESE database blob into a structured profile + row map.

    Returns a dict with table metadata, per-table decoded rows (bounded),
    and explicit limitation markers. Rows are keyed by column name.
    """
    db = EseDatabase(blob)
    result: dict[str, object] = {
        "page_size": db.page_size,
        "page_count": db.page_count,
        "format_major": db.format_major,
        "format_minor": db.format_minor,
        "limitations": list(db.limitations),
        "errors": list(db.errors),
        "tables": [],
    }
    for table in db.tables:
        table_entry: dict[str, object] = {
            "name": table.name,
            "root_page": table.root_page,
            "columns": [
                {
                    "identifier": c.identifier,
                    "name": c.name,
                    "coltyp": c.coltyp,
                    "coltyp_name": COLUMN_TYPES.get(c.coltyp, ("Unknown", None))[0],
                    "class": "fixed" if c.is_fixed else "variable" if c.is_variable else "tagged",
                }
                for c in table.columns
            ],
            "lv_root_page": table.lv_root_page,
            "catalog_incomplete": list(table.catalog_incomplete),
            "rows": [],
            "row_count": 0,
            "truncated": False,
            "marker_counts": {},
        }
        marker_counts: dict[str, int] = {}
        count = 0
        failure_start = len(db.page_failures)
        record_failure_start = len(db.record_failures)
        for _node, row, markers in db.iter_table_rows(table):
            count += 1
            for marker in markers:
                marker_counts[marker] = marker_counts.get(marker, 0) + 1
            if len(table_entry["rows"]) < max_rows_per_table:
                serializable = {
                    key: (value.hex() if isinstance(value, (bytes, bytearray)) else value)
                    for key, value in row.items()
                }
                table_entry["rows"].append(serializable)
        table_entry["row_count"] = count
        table_entry["truncated"] = count > max_rows_per_table
        table_entry["marker_counts"] = marker_counts
        table_entry["unreadable_pages"] = db.page_failure_locations(failure_start)
        table_entry["undecodable_records"] = db.record_failure_locations(record_failure_start)
        result["tables"].append(table_entry)
    result["unreadable_pages"] = db.page_failure_locations()
    result["damaged_pages"] = sorted(db.damaged_pages)
    result["unchecked_pages"] = sorted(db.unchecked_pages)
    result["undecodable_records"] = db.record_failure_locations()
    return result

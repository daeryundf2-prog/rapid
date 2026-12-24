"""ESE catalog DefaultValue and per-record corruption containment (synthetic images).

- A column with a catalog DefaultValue that a record does not store must
  yield the typed default; it used to be parsed twice (TypeError), which
  failed the whole ``windows-execution`` kind (``failed-isolated``, 0 rows).
- One structurally corrupt record (odd first multi-value offset ->
  ``struct.error``; negative tagged-flag index -> ``IndexError``) must not end
  the table walk: it is reported at its location with a
  ``record-structure-invalid`` marker and counted, every other row is kept.
  SRUM, WebCache and Windows Mail all read through ``EseDatabase``.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.email_clients import EmailClientsProvider
from rapidtriage.artifacts.windows.browser_webcache import decode_webcache
from rapidtriage.artifacts.windows.ese_native import (
    EseDatabase,
    EseRecordData,
    decode_ese_database,
)
from rapidtriage.artifacts.windows.execution import collect_srum_dat_inventory
from rapidtriage.artifacts.windows.search_index import probe_edb_native_catalog
from rapidtriage.core.artifacts import run_artifact_collection
from tests import browser_cache_fixtures as webcache_fixtures
from tests import r5_l1_fixtures as mail_fixtures

PAGE_SIZE = 4096
CATALOG_FIXED = [(1, 4), (2, 2), (3, 4), (4, 4), (5, 4), (6, 4), (7, 4), (8, 1), (9, 2), (10, 4), (11, 2), (12, 4)]
PAGE_ROOT_LEAF_NEW_RECORD = 0x1 | 0x2 | 0x800
TAGFLD_MULTI_VALUES = 0x08
TABLE_NAME = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"
# (identifier, name, coltyp, size, codepage, raw DefaultValue)
COLUMNS = [
    (1, "AutoIncId", 4, 4, 0, None),
    (2, "Counter", 4, 4, 0, (7).to_bytes(4, "little")),
    (128, "Label", 10, 0, 1252, b"dflt"),
    (256, "Tags", 11, 0, 0, None),
]
CORRUPT_REASONS = ["record-structure-invalid:struct.error", "record-structure-invalid:IndexError"]


def record(last_fixed_id: int, fixed: bytes, variables: list[bytes | None], tagged: list[tuple[int, int, bytes]]) -> bytes:
    """Small-page RECHDR; tagged = (identifier, TAGFLD flags, data), extended flag byte always present."""
    bitmap = bytes((last_fixed_id + 7) // 8)
    offsets = bytearray()
    var_data = bytearray()
    for value in variables:
        if value is None:
            offsets += (len(var_data) | 0x8000).to_bytes(2, "little")
        else:
            var_data += value
            offsets += len(var_data).to_bytes(2, "little")
    entries = bytearray()
    tag_data = bytearray()
    for identifier, flags, data in tagged:
        entries += (identifier | ((4 * len(tagged) + len(tag_data)) | 0x4000) << 16).to_bytes(4, "little")
        tag_data += bytes([flags]) + data
    variable_offset_start = 4 + len(fixed) + len(bitmap)
    header = bytes([last_fixed_id, 127 + len(variables)]) + variable_offset_start.to_bytes(2, "little")
    return header + fixed + bitmap + bytes(offsets) + bytes(var_data) + bytes(entries) + bytes(tag_data)


def negative_flag_index_record() -> bytes:
    """Header puts the tagged region at -246 in a 245-byte record: the second
    tag entry (bytes 3..7) declares offset 0 with an extended flag byte, so
    the flag index is -246 (beyond the record start)."""
    body = bytearray(245)
    body[0:4] = bytes([0, 0]) + (8).to_bytes(2, "little")
    body[5:7] = (0x4000).to_bytes(2, "little")
    return bytes(body)


def catalog_record(fields: dict[int, int], name: str, default: bytes | None) -> bytes:
    fixed = b"".join((fields.get(identifier, 0)).to_bytes(size, "little") for identifier, size in CATALOG_FIXED)
    variables: list[bytes | None] = [name.encode("cp1252")]
    if default is not None:
        variables += [None, None, default]
    return record(12, fixed, variables, [])


def page(flags: int, nodes: list[bytes]) -> bytes:
    buf = bytearray(PAGE_SIZE)
    data = bytearray()
    tags = []
    for node in nodes:
        node = (0).to_bytes(2, "little") + node  # empty key
        tags.append((len(node), len(data)))
        data += node
    buf[40 : 40 + len(data)] = data
    buf[32:34] = len(data).to_bytes(2, "little")
    buf[34:36] = ((1 << 12) | (len(nodes) + 1)).to_bytes(2, "little")
    buf[36:40] = flags.to_bytes(4, "little")
    for index, (size, offset) in enumerate(tags):
        position = PAGE_SIZE - 4 * (index + 2)
        buf[position : position + 2] = size.to_bytes(2, "little")
        buf[position + 2 : position + 4] = offset.to_bytes(2, "little")
    return bytes(buf)


def srum_like_database(*, defaults: bool, corrupt: bool) -> bytes:
    """Catalog (page 4) + one SRUM-like table (page 5).

    Rows: id 1 stores every column; id 2 stores only AutoIncId (Counter and
    Label fall back to their DefaultValue when ``defaults``); with
    ``corrupt``, an odd multi-value record and a negative-flag-index record
    sit between them, then id 3.
    """
    catalog = [catalog_record({2: 1, 3: 2, 4: 5}, TABLE_NAME, None)]
    for identifier, name, coltyp, size, codepage, default in COLUMNS:
        fields = {1: 2, 2: 2, 3: identifier, 4: coltyp, 5: size, 7: codepage}
        catalog.append(catalog_record(fields, name, default if defaults else None))

    def full(row_id: int) -> bytes:
        fixed = row_id.to_bytes(4, "little") + (42).to_bytes(4, "little")
        return record(2, fixed, [b"hello"], [])

    rows = [full(1), record(1, (2).to_bytes(4, "little"), [], [])]
    if corrupt:
        rows.append(record(2, (9).to_bytes(4, "little") * 2, [b"x"], [(256, TAGFLD_MULTI_VALUES, b"\x03\x00abc")]))
        rows.append(negative_flag_index_record())
    rows.append(full(3))
    header = bytearray(PAGE_SIZE)
    header[4:8] = (0x89ABCDEF).to_bytes(4, "little")
    header[52:56] = (2).to_bytes(4, "little")
    header[232:236] = (0x620).to_bytes(4, "little")
    header[0xEC:0xF0] = PAGE_SIZE.to_bytes(4, "little")
    blocks = [bytes(header), *(bytes(PAGE_SIZE),) * 4, page(0x1 | 0x2, catalog), page(PAGE_ROOT_LEAF_NEW_RECORD, rows)]
    return b"".join(blocks)


def table_rows(blob: bytes) -> list[tuple[dict[str, object], list[str]]]:
    db = EseDatabase(blob)
    return [(dict(row), markers) for _node, row, markers in db.iter_table_rows(db.tables[0])]


class EseDefaultValueTests(unittest.TestCase):
    def test_missing_columns_take_the_typed_catalog_default(self) -> None:
        rows = table_rows(srum_like_database(defaults=True, corrupt=False))
        self.assertEqual(
            [row for row, _markers in rows],
            [
                {"AutoIncId": 1, "Counter": 42, "Label": "hello"},
                {"AutoIncId": 2, "Counter": 7, "Label": "dflt"},
                {"AutoIncId": 3, "Counter": 42, "Label": "hello"},
            ],
        )
        self.assertEqual(EseDatabase(srum_like_database(defaults=True, corrupt=False)).tables[0].columns[1].default, (7).to_bytes(4, "little"))

    def test_without_defaults_missing_columns_stay_absent(self) -> None:
        rows = table_rows(srum_like_database(defaults=False, corrupt=False))
        self.assertEqual(rows[1], ({"AutoIncId": 2}, []))

    def test_windows_execution_kind_keeps_its_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sru = root / "Windows" / "System32" / "sru"
            sru.mkdir(parents=True)
            (sru / "SRUDB.dat").write_bytes(srum_like_database(defaults=True, corrupt=True))
            payload = run_artifact_collection(root, kind="windows-execution", use_cache=False)
        summary = payload["summary"]
        self.assertEqual(summary["collection_status"], "completed", payload.get("parser_errors"))
        schema_rows = [
            artifact for artifact in payload["artifacts"] if artifact.get("artifact_type") == "srum-schema-row"
        ]
        self.assertEqual(len(schema_rows), 5)
        fields = [row["details"]["row_fields"] for row in schema_rows]
        self.assertIn({"AutoIncId": 2, "Counter": 7, "Label": "dflt"}, fields)
        undecodable = [row for row in schema_rows if not row["details"]["row_level_decoding_available"]]
        self.assertEqual(sorted(row["details"]["decode_markers"][0] for row in undecodable), sorted(CORRUPT_REASONS))
        for row in undecodable:
            details = row["details"]
            self.assertEqual((details["row_fields"], row["supported"]), ({}, False))
            self.assertTrue(details["source_offset"])
            self.assertEqual(details["coverage_status"], "native-ese-record-undecodable")
            self.assertEqual(details["evidence_strength"], "none-record-undecodable")
        decoded = [row for row in schema_rows if row["details"]["row_level_decoding_available"]]
        self.assertTrue(all(row["details"]["coverage_status"] == "native-ese-row-decode" and row["supported"] for row in decoded))


class EseRecordContainmentTests(unittest.TestCase):
    def test_corrupt_records_are_marked_and_counted_other_rows_kept(self) -> None:
        blob = srum_like_database(defaults=False, corrupt=True)
        db = EseDatabase(blob)
        rows = [(node, dict(row), markers) for node, row, markers in db.iter_table_rows(db.tables[0])]
        self.assertEqual([row.get("AutoIncId") for _node, row, _markers in rows], [1, 2, None, None, 3])
        self.assertEqual([markers for _node, _row, markers in rows[2:4]], [[reason] for reason in CORRUPT_REASONS])
        self.assertEqual([row for _node, row, _markers in rows[2:4]], [{}, {}])
        failures = db.record_failure_locations()
        self.assertEqual([failure["reason"] for failure in failures], CORRUPT_REASONS)
        self.assertEqual(
            [(failure["page_number"], failure["tag_number"], failure["record_file_offset"]) for failure in failures],
            [(node.page_num, node.tag_num, node.record_file_offset) for node, _row, _markers in rows[2:4]],
        )
        self.assertTrue(all(failure["table"] == TABLE_NAME and failure["scope"] == "table" for failure in failures))

    def test_decode_ese_database_counts_the_markers(self) -> None:
        table = decode_ese_database(srum_like_database(defaults=False, corrupt=True))["tables"][0]
        self.assertEqual(table["row_count"], 5)
        self.assertEqual(table["marker_counts"], {reason: 1 for reason in CORRUPT_REASONS})
        self.assertEqual(len(table["undecodable_records"]), 2)

    def test_srum_catalog_is_partial_with_record_locations(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            (folder / "SRUDB.dat").write_bytes(srum_like_database(defaults=False, corrupt=True))
            records = list(collect_srum_dat_inventory(folder))
        info = next(record.details for record in records if record.artifact_type == "srum-database-file")
        catalog = info["native_ese_catalog"]
        self.assertEqual(catalog["decode_status"], "partial")
        self.assertEqual(catalog["undecodable_record_count"], 2)
        self.assertEqual(catalog["loss_locations"], [])
        table = catalog["tables"][0]
        self.assertEqual((table["walk_status"], table["row_count"], table["undecodable_record_count"]), ("partial", 5, 2))
        self.assertEqual(sum(error.startswith("table-record-undecodable:") for error in catalog["errors"]), 2)
        validation = info["native_srudb_validation"]
        self.assertEqual(validation["validation_status"], "ese-partial-decode-records-undecodable")
        self.assertEqual(validation["ese_undecodable_record_count"], 2)
        self.assertEqual(info["coverage_status"], "ese-partial-decode-records-undecodable")
        schema = [record.details for record in records if record.artifact_type == "srum-schema-row"]
        self.assertEqual([row["row_fields"].get("AutoIncId") for row in schema], [1, 2, None, None, 3])
        self.assertTrue(all(row["table_walk_status"] == "partial" for row in schema))

    def test_corrupt_catalog_record_marks_its_table_incomplete(self) -> None:
        blob = bytearray(srum_like_database(defaults=False, corrupt=False))
        catalog_page = 5 * PAGE_SIZE
        nodes = [catalog_record({2: 1, 3: 2, 4: 5}, TABLE_NAME, None), negative_flag_index_record()]
        for identifier, name, coltyp, size, codepage, _default in COLUMNS:
            nodes.append(catalog_record({1: 2, 2: 2, 3: identifier, 4: coltyp, 5: size, 7: codepage}, name, None))
        blob[catalog_page : catalog_page + PAGE_SIZE] = page(PAGE_ROOT_LEAF_NEW_RECORD, nodes)
        db = EseDatabase(bytes(blob))
        self.assertEqual([table.name for table in db.tables], [TABLE_NAME])
        self.assertEqual(len(db.tables[0].columns), len(COLUMNS))
        self.assertEqual([failure["scope"] for failure in db.record_failures], ["catalog"])
        self.assertTrue(any(error.startswith("catalog-record-undecodable:") for error in db.errors))
        self.assertEqual(len(db.tables[0].catalog_incomplete), 1)
        rows = [(dict(row), markers) for _node, row, markers in db.iter_table_rows(db.tables[0])]
        # Fixed identifiers 1..2 are contiguous: their offsets stay known.
        self.assertEqual(rows[0], ({"AutoIncId": 1, "Counter": 42, "Label": "hello"}, ["table-catalog-incomplete"]))


def catalog_with_tagged(fields: dict[int, int], name: str, tagged: list[tuple[int, int, bytes]] | None = None) -> bytes:
    fixed = b"".join(fields.get(identifier, 0).to_bytes(size, "little") for identifier, size in CATALOG_FIXED)
    return record(12, fixed, [name.encode("cp1252")], tagged or [])


def int_row(*values: int) -> bytes:
    return record(len(values), b"".join(value.to_bytes(4, "little") for value in values), [], [])


def image(catalog_nodes: list[bytes], data_pages: list[bytes]) -> bytes:
    header = bytearray(PAGE_SIZE)
    header[4:8] = (0x89ABCDEF).to_bytes(4, "little")
    header[52:56] = (3).to_bytes(4, "little")  # WHY: ESE header format: dbstate 3 is a clean shutdown
    header[232:236] = (0x620).to_bytes(4, "little")
    header[0xEC:0xF0] = PAGE_SIZE.to_bytes(4, "little")
    catalog = page(PAGE_ROOT_LEAF_NEW_RECORD, catalog_nodes)
    return b"".join([bytes(header), *(bytes(PAGE_SIZE),) * 4, catalog, *data_pages])


# Odd first multi-value offset in a catalog record's tagged region (CallbackData):
# its fixed part is intact, the record still fails as a whole.
ODD_MULTI_VALUE = [(256, TAGFLD_MULTI_VALUES, b"\x03\x00abc")]


def lost_fixed_column_image(table_name: str, names: tuple[str, str, str]) -> bytes:
    """Columns 1..3 (int32 values 111/222/333); the definition of column 2 is corrupt."""
    nodes = [catalog_with_tagged({2: 1, 3: 2, 4: 5}, table_name)]
    for identifier, name in enumerate(names, start=1):
        nodes.append(
            catalog_with_tagged(
                {1: 2, 2: 2, 3: identifier, 4: 4, 5: 4}, name, ODD_MULTI_VALUE if identifier == 2 else None
            )
        )
    return image(nodes, [page(PAGE_ROOT_LEAF_NEW_RECORD, [int_row(111, 222, 333)])])


class EseCatalogCorruptionTests(unittest.TestCase):
    """Review repros (PR #202): a skipped catalog record must never shift
    another column's bytes or another table's columns into view."""

    def test_lost_fixed_column_definition_withholds_later_fixed_values(self) -> None:
        db = EseDatabase(lost_fixed_column_image("T1", ("A", "B", "C")))
        table = db.tables[0]
        self.assertEqual([column.name for column in table.columns], ["A", "C"])
        self.assertTrue(table.catalog_incomplete)
        [(_node, row, markers)] = list(db.iter_table_rows(table))
        self.assertEqual(dict(row), {"A": 111})  # never C=222 (B's bytes)
        self.assertEqual(markers, ["table-catalog-incomplete", "C:fixed-offset-untrusted"])
        self.assertEqual(row.unreadable_values["C"]["status"], "catalog-incomplete-fixed-offset-untrusted")

    def test_lost_table_record_does_not_move_its_columns_to_another_table(self) -> None:
        nodes = [
            catalog_with_tagged({2: 1, 3: 2, 4: 5}, "T1"),
            catalog_with_tagged({1: 2, 2: 2, 3: 1, 4: 4, 5: 4}, "A"),
            catalog_with_tagged({2: 1, 3: 3, 4: 6}, "T2", ODD_MULTI_VALUE),
            catalog_with_tagged({1: 3, 2: 2, 3: 1, 4: 4, 5: 4}, "X"),
            catalog_with_tagged({1: 3, 2: 2, 3: 2, 4: 4, 5: 4}, "Y"),
        ]
        blob = image(nodes, [page(PAGE_ROOT_LEAF_NEW_RECORD, [int_row(111)]), page(PAGE_ROOT_LEAF_NEW_RECORD, [int_row(7, 8)])])
        db = EseDatabase(blob)
        self.assertEqual([(table.name, [c.name for c in table.columns]) for table in db.tables], [("T1", ["A"])])
        self.assertEqual(sum(error.startswith("catalog-columns-without-table:") for error in db.errors), 2)
        self.assertEqual([item["claimed_objid"] for item in db.catalog_anomalies], [3, 3])
        # T1 neighbours the lost record, so it is marked; its own values are intact.
        self.assertTrue(db.tables[0].catalog_incomplete)
        self.assertEqual(
            [(dict(row), markers) for _node, row, markers in db.iter_table_rows(db.tables[0])],
            [({"A": 111}, ["table-catalog-incomplete"])],
        )

    def test_srum_rows_of_an_incomplete_catalog_table_are_not_decoded_rows(self) -> None:
        names = ("AutoIncId", "AppId", "UserId")
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            (folder / "SRUDB.dat").write_bytes(lost_fixed_column_image(TABLE_NAME, names))
            records = list(collect_srum_dat_inventory(folder))
        info = next(record.details for record in records if record.artifact_type == "srum-database-file")
        catalog = info["native_ese_catalog"]
        self.assertEqual(catalog["decode_status"], "partial")
        self.assertEqual(catalog["tables"][0]["walk_status"], "catalog-incomplete")
        self.assertEqual(info["native_srudb_validation"]["validation_status"], "ese-partial-decode-catalog-incomplete")
        self.assertEqual(info["coverage_status"], "ese-partial-decode-catalog-incomplete")
        [row] = [record.details for record in records if record.artifact_type == "srum-schema-row"]
        self.assertEqual(row["row_fields"], {"AutoIncId": 111})  # UserId never takes AppId's 222
        self.assertFalse(row["row_level_decoding_available"])
        self.assertEqual(row["coverage_status"], "native-ese-row-decode-catalog-incomplete")
        self.assertEqual(row["table_walk_status"], "catalog-incomplete")
        self.assertIn("table-catalog-incomplete", row["decode_markers"])
        self.assertEqual(row["unreadable_fields"]["UserId"]["status"], "catalog-incomplete-fixed-offset-untrusted")

    def test_windows_edb_catalog_probe_reports_an_incomplete_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "Windows.edb"
            path.write_bytes(lost_fixed_column_image("SystemIndex_PropertyStore", ("A", "B", "C")))
            profile = probe_edb_native_catalog(path)
        self.assertEqual((profile["catalog_decoded"], profile["catalog_status"]), (False, "incomplete"))
        self.assertEqual(profile["catalog_record_failure_count"], 1)
        self.assertEqual(profile["tables"], [{"name": "SystemIndex_PropertyStore", "columns": ["A", "C"], "catalog_incomplete": True}])

    def test_column_record_naming_no_table_marks_its_table(self) -> None:
        # Re-review repro C: B decodes but its ObjidTable byte reads 99.
        nodes = [
            catalog_with_tagged({2: 1, 3: 2, 4: 5}, "T1"),
            catalog_with_tagged({1: 2, 2: 2, 3: 1, 4: 4, 5: 4}, "A"),
            catalog_with_tagged({1: 99, 2: 2, 3: 2, 4: 4, 5: 4}, "B"),
            catalog_with_tagged({1: 2, 2: 2, 3: 3, 4: 4, 5: 4}, "C"),
        ]
        db = EseDatabase(image(nodes, [page(PAGE_ROOT_LEAF_NEW_RECORD, [int_row(111, 222, 333)])]))
        table = db.tables[0]
        self.assertTrue(table.catalog_incomplete)
        [(_node, row, markers)] = list(db.iter_table_rows(table))
        self.assertEqual(dict(row), {"A": 111})  # never C=222
        # B and C each break the key order alone (nothing follows to tell
        # them apart): neither is applied, so C is absent, never B's bytes.
        self.assertEqual(markers, ["table-catalog-incomplete"])
        self.assertEqual(
            [item["reason"] for item in db.catalog_anomalies], ["catalog-record-out-of-key-order"] * 2
        )

    def test_column_record_naming_another_table_is_not_attached(self) -> None:
        # Re-review repro D: T1's B carries T2's objid.
        nodes = [
            catalog_with_tagged({2: 1, 3: 2, 4: 5}, "T1"),
            catalog_with_tagged({1: 2, 2: 2, 3: 1, 4: 4, 5: 4}, "A"),
            catalog_with_tagged({1: 3, 2: 2, 3: 2, 4: 4, 5: 4}, "B"),
            catalog_with_tagged({1: 2, 2: 2, 3: 3, 4: 4, 5: 4}, "C"),
            catalog_with_tagged({2: 1, 3: 3, 4: 6}, "T2"),
            catalog_with_tagged({1: 3, 2: 2, 3: 1, 4: 4, 5: 4}, "X"),
            catalog_with_tagged({1: 3, 2: 2, 3: 2, 4: 4, 5: 4}, "Y"),
        ]
        blob = image(nodes, [page(PAGE_ROOT_LEAF_NEW_RECORD, [int_row(111, 222, 333)]), page(PAGE_ROOT_LEAF_NEW_RECORD, [int_row(7, 8)])])
        db = EseDatabase(blob)
        t1, t2 = db.tables
        self.assertEqual([c.name for c in t2.columns], ["X", "Y"])
        self.assertTrue(t1.catalog_incomplete and t2.catalog_incomplete)
        self.assertEqual([dict(row) for _n, row, _m in db.iter_table_rows(t1)], [{"A": 111}])
        self.assertEqual(
            [(dict(row), markers) for _n, row, markers in db.iter_table_rows(t2)],
            [({"X": 7, "Y": 8}, ["table-catalog-incomplete"])],
        )

    def test_srum_orphaned_column_record_is_a_partial_decode(self) -> None:
        nodes = [
            catalog_with_tagged({2: 1, 3: 2, 4: 5}, TABLE_NAME),
            catalog_with_tagged({1: 2, 2: 2, 3: 1, 4: 4, 5: 4}, "AutoIncId"),
            catalog_with_tagged({1: 99, 2: 2, 3: 2, 4: 4, 5: 4}, "AppId"),
            catalog_with_tagged({1: 2, 2: 2, 3: 3, 4: 4, 5: 4}, "UserId"),
        ]
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            (folder / "SRUDB.dat").write_bytes(image(nodes, [page(PAGE_ROOT_LEAF_NEW_RECORD, [int_row(1, 222, 333)])]))
            records = list(collect_srum_dat_inventory(folder))
        info = next(record.details for record in records if record.artifact_type == "srum-database-file")
        catalog = info["native_ese_catalog"]
        self.assertEqual((catalog["decode_status"], catalog["catalog_anomaly_count"]), ("partial", 2))
        self.assertEqual(catalog["tables"][0]["walk_status"], "catalog-incomplete")
        self.assertEqual(info["coverage_status"], "ese-partial-decode-catalog-incomplete")
        [row] = [record.details for record in records if record.artifact_type == "srum-schema-row"]
        self.assertEqual(row["row_fields"], {"AutoIncId": 1})  # UserId never takes AppId's 222
        self.assertFalse(row["row_level_decoding_available"])
        self.assertNotIn("UserId", row["row_fields"])

    def test_catalog_record_offsets_place_fixed_columns_after_a_deleted_one(self) -> None:
        # ESE stores each fixed column's RecordOffset (catalog field 9); a
        # deleted fixed column may be purged from the catalog, leaving an
        # identifier gap that the stored offsets bridge.
        nodes = [
            catalog_with_tagged({2: 1, 3: 2, 4: 5}, "T1"),
            catalog_with_tagged({1: 2, 2: 2, 3: 1, 4: 4, 5: 4, 9: 4}, "A"),
            catalog_with_tagged({1: 2, 2: 2, 3: 3, 4: 4, 5: 4, 9: 12}, "C"),
        ]
        db = EseDatabase(image(nodes, [page(PAGE_ROOT_LEAF_NEW_RECORD, [int_row(111, 222, 333)])]))
        table = db.tables[0]
        self.assertEqual(table.catalog_incomplete, [])
        self.assertEqual([(dict(row), markers) for _n, row, markers in db.iter_table_rows(table)], [({"A": 111, "C": 333}, [])])

    @staticmethod
    def record_offset_db(offsets: dict[str, int], ids: tuple[int, ...] = (1, 2, 3)) -> EseDatabase:
        """int32 columns A/B/C (values 111/222/333) with catalog RecordOffsets;
        64 bytes of variable data follow the fixed data."""
        nodes = [catalog_with_tagged({2: 1, 3: 2, 4: 5}, "T1")]
        for identifier, name in zip(ids, "ABC"):
            if name in offsets:
                fields = {1: 2, 2: 2, 3: identifier, 4: 4, 5: 4, 9: offsets[name]}
                nodes.append(catalog_with_tagged(fields, name))
        values = b"".join(value.to_bytes(4, "little") for value in (111, 222, 333))
        data = record(3, values, [b"Z" * 64], [])
        return EseDatabase(image(nodes, [page(PAGE_ROOT_LEAF_NEW_RECORD, [data])]))

    def test_record_offset_overshoot_is_withheld(self) -> None:
        # 3rd review repro: C's RecordOffset 12 -> 44 read variable-data bytes.
        db = self.record_offset_db({"A": 4, "B": 8, "C": 44})
        table = db.tables[0]
        self.assertEqual(table.catalog_incomplete, ["fixed-record-offset-mismatch:3"])
        self.assertEqual(
            [(dict(row), markers) for _n, row, markers in db.iter_table_rows(table)],
            [({"A": 111, "B": 222}, ["table-catalog-incomplete", "C:fixed-offset-untrusted"])],
        )

    def test_record_offset_overlap_withholds_both_columns(self) -> None:
        # 3rd review repro: B's RecordOffset 8 -> 10 overlaps C.
        db = self.record_offset_db({"A": 4, "B": 10, "C": 12})
        table = db.tables[0]
        self.assertEqual(table.catalog_incomplete, ["fixed-record-offset-mismatch:2", "fixed-record-offset-overlap:2:3"])
        self.assertEqual(
            [(dict(row), markers) for _n, row, markers in db.iter_table_rows(table)],
            [({"A": 111}, ["table-catalog-incomplete", "B:fixed-offset-untrusted", "C:fixed-offset-untrusted"])],
        )
        # After an identifier gap the chain cannot be checked; an overlap still
        # withholds both columns, the first one included.
        db = self.record_offset_db({"A": 4, "C": 6}, ids=(1, 3, 3))
        table = db.tables[0]
        self.assertEqual(table.catalog_incomplete, ["fixed-record-offset-overlap:1:3"])
        [(_node, row, markers)] = list(db.iter_table_rows(table))
        self.assertEqual((dict(row), markers), ({}, ["table-catalog-incomplete", "A:fixed-offset-untrusted", "C:fixed-offset-untrusted"]))

    def test_fixed_value_past_the_record_fixed_data_is_withheld(self) -> None:
        # Deleted-column layout (ids 1 and 3): C's RecordOffset starts a new
        # run, so only the record bounds can catch an overshoot.
        db = self.record_offset_db({"A": 4, "C": 44}, ids=(1, 3, 3))
        table = db.tables[0]
        self.assertEqual(table.catalog_incomplete, [])
        [(_node, row, markers)] = list(db.iter_table_rows(table))
        self.assertEqual((dict(row), markers), ({"A": 111}, ["C:fixed-value-beyond-fixed-data"]))
        self.assertEqual(row.unreadable_values["C"]["status"], "fixed-value-beyond-fixed-data")
        # The legitimate deleted-column layout keeps every value (main summed
        # sizes and read C from B's bytes).
        db = self.record_offset_db({"A": 4, "C": 12}, ids=(1, 3, 3))
        self.assertEqual([dict(row) for _n, row, _m in db.iter_table_rows(db.tables[0])], [{"A": 111, "C": 333}])

    def test_fixed_identifier_gap_without_record_offsets_withholds_later_columns(self) -> None:
        nodes = [
            catalog_with_tagged({2: 1, 3: 2, 4: 5}, "T1"),
            catalog_with_tagged({1: 2, 2: 2, 3: 1, 4: 4, 5: 4}, "A"),
            catalog_with_tagged({1: 2, 2: 2, 3: 3, 4: 4, 5: 4}, "C"),
        ]
        db = EseDatabase(image(nodes, [page(PAGE_ROOT_LEAF_NEW_RECORD, [int_row(111, 222, 333)])]))
        table = db.tables[0]
        self.assertEqual(table.catalog_incomplete, ["fixed-column-identifier-gap:2"])
        self.assertEqual(
            [(dict(row), markers) for _n, row, markers in db.iter_table_rows(table)],
            [({"A": 111}, ["table-catalog-incomplete", "C:fixed-offset-untrusted"])],
        )

    def test_negative_tagged_region_is_rejected_without_extended_flag(self) -> None:
        # Small page, entries without the 0x4000 extended bit: before, the tag
        # array was read from the record's end and its leading bytes came out
        # as a tagged value with no marker.
        body = bytearray(300)
        body[0:4] = bytes([0, 0]) + (8).to_bytes(2, "little")
        position = len(body) - 246
        body[position : position + 4] = (257 | (8 << 16)).to_bytes(4, "little")
        body[position + 4 : position + 8] = (258 | (260 << 16)).to_bytes(4, "little")
        body[14:20] = b"SECRET"
        with self.assertRaisesRegex(IndexError, "tagged-region-start-negative"):
            EseRecordData(bytes(body), new_record_format=True, is_small_page=True)


class EseConsumerContainmentTests(unittest.TestCase):
    def test_webcache_keeps_container_rows_around_a_corrupt_record(self) -> None:
        blob, _expected = webcache_fixtures.sample_webcache()
        db = EseDatabase(blob)
        history_table = next(table for table in db.tables if table.name == "Container_1")
        intact = [(0).to_bytes(2, "little") + bytes(node.data) for node in db.page(history_table.root_page).nodes()]
        self.assertEqual(len(intact), 3)
        corrupt = (0).to_bytes(2, "little") + negative_flag_index_record()
        offset = db.page_file_offset(history_table.root_page)
        patched = bytearray(blob)
        patched[offset : offset + webcache_fixtures.PAGE_SIZE] = webcache_fixtures._page(
            PAGE_ROOT_LEAF_NEW_RECORD, [corrupt, *intact]
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "WebCacheV01.dat"
            path.write_bytes(bytes(patched))
            result = decode_webcache(path)
        self.assertEqual(len([row for row in result.rows if row[0] == "browser-history"]), 3)
        entry = next(container for container in result.containers if container["name"] == "History")
        self.assertEqual((entry["row_count"], entry["error_count"], entry["undecodable_record_count"]), (4, 1, 1))
        self.assertTrue(any(error.startswith("History:record-structure-invalid:IndexError:offset=") for error in result.errors))

    def test_windows_mail_store_counts_corrupt_records(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            livecomm = mail_fixtures.windows_mail(mail_fixtures.home(root))
            store = next(livecomm.rglob("store.vol"))
            store.write_bytes(srum_like_database(defaults=True, corrupt=True))
            rows = [record.to_dict() for record in EmailClientsProvider().collect(root)]
        details = next(row["details"] for row in rows if row["artifact_type"] == "email-client-store")
        self.assertEqual(details["ese_decode_status"], "catalog-decoded", details["ese_decode_error"])
        table = next(item for item in details["ese_tables"] if item["name"] == TABLE_NAME)
        self.assertEqual((table["rows_counted"], table["records_undecodable"]), (5, 2))
        pages = [details[f"ese_{state}_page_count"] for state in ("unreadable", "damaged", "unchecked")]
        self.assertEqual(pages, [0, 0, 2])

    def test_windows_mail_store_counts_lost_pages(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = next(mail_fixtures.windows_mail(mail_fixtures.home(root)).rglob("store.vol"))
            store.write_bytes(srum_like_database(defaults=True, corrupt=False)[:-1])
            rows = [record.to_dict() for record in EmailClientsProvider().collect(root)]
        details = next(row["details"] for row in rows if row["artifact_type"] == "email-client-store")
        self.assertEqual((details["ese_table_count"], details["ese_unreadable_page_count"]), (1, 1))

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
from rapidtriage.artifacts.windows.ese_native import EseDatabase, decode_ese_database
from rapidtriage.artifacts.windows.execution import collect_srum_dat_inventory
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
        undecodable = [row["details"] for row in schema_rows if not row["details"]["row_level_decoding_available"]]
        self.assertEqual(sorted(row["decode_markers"][0] for row in undecodable), sorted(CORRUPT_REASONS))
        self.assertTrue(all(row["row_fields"] == {} and row["source_offset"] for row in undecodable))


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

    def test_corrupt_catalog_record_is_reported_and_skipped(self) -> None:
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

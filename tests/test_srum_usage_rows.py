"""SRUM usage rows of SRUDB.dat: identities, time, long-term table and the row limit.

Layout: libyal esedb-kb "System Resource Usage Monitor (SRUM)": every usage table starts with AutoIncId, TimeStamp
(OLE Automation date), AppId and UserId, the last two being ``IdIndex`` values of SruDbIdMapTable.
"""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.ese_native import EseDatabase
from rapidtriage.artifacts.windows.execution import (
    collect_srum_dat_inventory,
    srum_schema_rows,
)
from rapidtriage.artifacts.windows.execution.summary import (
    execution_group_correlation_status,
)
from rapidtriage.artifacts.windows.srum_ese import srum_id_map
from rapidtriage.core.silent_failure import (
    build_artifact_gap_checks,
    inventory_target_files,
)
from tests.test_d19_formats import ESE_PAGE, ese_catalog_entry, ese_page, id_map_row
from tests.windows_artifact_fixtures import _minimal_ese_database_with_catalog

NETWORK_USAGE = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
RESOURCE_USAGE = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"
ENERGY_USAGE_LONG_TERM = "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT"


def catalog(tables: list[tuple[str, list[tuple[str, int, int]]]]) -> bytes:
    """MSysObjects page: one table per leaf page from page 5 on, fixed columns ``(name, coltyp, size)``."""
    entries = []
    for number, (name, columns) in enumerate(tables):
        objid = 2 + number
        entries.append(ese_catalog_entry({1: objid, 2: 1, 3: objid, 4: 5 + number}, name))
        entries += [
            ese_catalog_entry({1: objid, 2: 2, 3: index, 4: coltyp, 5: size}, column)
            for index, (column, coltyp, size) in enumerate(columns, 1)
        ]
        if name == "SruDbIdMapTable":
            entries.append(ese_catalog_entry({1: objid, 2: 2, 3: 256, 4: 11}, "IdBlob"))
    return ese_page(3, entries)


ID_MAP_COLUMNS = [("IdType", 2, 1), ("IdIndex", 4, 4)]
USAGE_COLUMNS = [("AutoIncId", 4, 4), ("TimeStamp", 8, 8), ("AppId", 4, 4), ("UserId", 4, 4)]


def row_of(layout: str, *values: object) -> bytes:
    fixed = struct.pack(layout, *values)
    return bytes(2) + struct.pack("<BBH", layout.count("i") + layout.count("d") + layout.count("q"), 127, 4 + len(fixed) + 1) + fixed + bytes(1)


def usage_row(number: int, ole_date: float, app_id: int, user_id: int) -> bytes:
    fixed = struct.pack("<idii", number, ole_date, app_id, user_id)
    return bytes(2) + struct.pack("<BBH", 4, 127, 4 + len(fixed) + 1) + fixed + bytes(1)


def collect(tables: list[tuple[str, list[tuple[str, int, int]], list[bytes]]]) -> tuple[dict, list[dict]]:
    """``(inventory details, table row details)`` of a SRUDB.dat holding ``tables``."""
    inventory, records = collect_records(tables)
    return inventory, [record.details for record in records if "row_fields" in record.details]


def collect_records(tables: list[tuple[str, list[tuple[str, int, int]], list[bytes]]]) -> tuple[dict, list]:
    data = _minimal_ese_database_with_catalog()[: 5 * ESE_PAGE] + catalog([(name, columns) for name, columns, _rows in tables])
    data += b"".join(ese_page(0x802, rows) for _name, _columns, rows in tables)
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "SRUDB.dat").write_bytes(data)
        records = list(collect_srum_dat_inventory(Path(tmp)))
    inventory = next(record.details for record in records if record.artifact_type == "srum-database-file")
    return inventory, records


def id_map(*rows: bytes) -> tuple[str, list[tuple[str, int, int]], list[bytes]]:
    return "SruDbIdMapTable", ID_MAP_COLUMNS, list(rows)


def srum_id_map_of(page: bytes) -> dict[int, dict[str, object]]:
    data = _minimal_ese_database_with_catalog()[: 5 * ESE_PAGE] + catalog([("SruDbIdMapTable", ID_MAP_COLUMNS)]) + page
    database = EseDatabase(data)
    return srum_id_map(database.tables, database)


class SrumUsageRowTests(unittest.TestCase):
    MAP = id_map(
        id_map_row(0, 7, "!!cmd.exe!2024/01/01:10:00:00!1a2b!svc".encode("utf-16le")),
        id_map_row(3, 9, bytes.fromhex("010100000000000512000000")),
        id_map_row(0, 1, b""),
    )

    def usage(self, app_id: int, user_id: int) -> dict:
        _inventory, rows = collect([self.MAP, (NETWORK_USAGE, USAGE_COLUMNS, [usage_row(1, 45292.75, app_id, user_id)])])
        return next(row for row in rows if row["table_name"] == NETWORK_USAGE)

    def test_app_and_user_numbers_are_resolved_through_the_id_map(self) -> None:
        row = self.usage(7, 9)
        self.assertEqual(row["row_fields"]["AppId"], 7)
        self.assertEqual((row["app_identity"], row["user_sid"]), ("cmd.exe", "S-1-5-18"))
        self.assertEqual(row["app_id_text"], "!!cmd.exe!2024/01/01:10:00:00!1a2b!svc")
        self.assertEqual((row["app_id_status"], row["user_id_status"]), ("resolved", "resolved"))
        self.assertTrue(row["validation_checks"]["has_user_sid"])

    def test_network_usage_rows_have_the_fields_of_an_imported_export(self) -> None:
        """esedb-kb: {973F5D5C-...} is network data usage, {D10CA2FE-...89} application resource usage."""
        columns = [*USAGE_COLUMNS, ("InterfaceLuid", 15, 8), ("BytesSent", 15, 8), ("BytesRecvd", 15, 8)]
        network = (NETWORK_USAGE, columns, [row_of("<idiiqqq", 1, 45292.75, 7, 9, 11, 5_000_000_000, 0)])
        resource = (RESOURCE_USAGE, [*USAGE_COLUMNS, ("FaceTime", 15, 8)], [row_of("<idiiq", 1, 45292.75, 7, 9, 42)])
        energy = (ENERGY_USAGE_LONG_TERM, USAGE_COLUMNS, [usage_row(1, 45292.75, 7, 9)])
        _inventory, records = collect_records([self.MAP, network, resource, energy])
        found = {record.details["table_name"]: record for record in records if "row_fields" in record.details}
        sent = found[NETWORK_USAGE]
        self.assertEqual(sent.artifact_type, "srum-network-usage")
        self.assertEqual(
            [sent.details[key] for key in ("app_id", "user", "bytes_sent", "bytes_received", "bytes_total", "interface_luid")],
            ["cmd.exe", "S-1-5-18", 5_000_000_000, 0, 5_000_000_000, "11"],
        )
        used = found[RESOURCE_USAGE]
        self.assertEqual(used.artifact_type, "srum-app-resource-usage")
        self.assertEqual(used.details["srum_app_resource_counters"]["face_time"]["value"], 42)
        self.assertEqual(found[ENERGY_USAGE_LONG_TERM].artifact_type, "srum-schema-row")

    def test_a_collected_database_is_not_reported_as_unread(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "SRUDB.dat").write_bytes(b"")
            targets = inventory_target_files(Path(tmp))
        read = {"windows-execution": {"summary": {"artifact_count": 3}}, "windows-search-index": {"summary": {"artifact_count": 0}}}
        self.assertEqual([check["level"] for check in build_artifact_gap_checks(targets, read) if check["level"] != "pass"], [])
        unread = {**read, "windows-execution": {"summary": {"artifact_count": 0}}}
        self.assertEqual([check["level"] for check in build_artifact_gap_checks(targets, unread) if check["level"] != "pass"], ["warning"])

    def test_two_tables_of_one_database_are_one_signal(self) -> None:
        both = ["srum-app-resource-usage", "srum-network-usage"]
        self.assertEqual(execution_group_correlation_status(both), "single-signal-correlation-required")
        self.assertEqual(execution_group_correlation_status([*both, "prefetch-file"]), "multi-signal-corroborated")

    def test_a_table_without_byte_columns_has_unknown_totals(self) -> None:
        row = self.usage(7, 9)
        self.assertEqual((row["bytes_sent"], row["bytes_total"]), (None, ""))

    def test_a_number_that_leads_nowhere_is_not_an_identity(self) -> None:
        row = self.usage(1, 55)
        self.assertEqual((row["app_identity"], row["user_sid"]), ("", ""))
        self.assertEqual((row["app_id_status"], row["user_id_status"]), ("id-map-entry-without-value", "not-in-id-map"))
        self.assertFalse(row["validation_checks"]["has_app_identity"])

    def test_a_deleted_id_map_row_does_not_name_a_number_in_use_again(self) -> None:
        """libesedb: the top three bits of a page tag offset are flags; 0x2 marks a deleted value."""
        page = bytearray(ese_page(0x802, [id_map_row(0, 7, "old.exe".encode("utf-16le")), id_map_row(0, 7, "cmd.exe".encode("utf-16le"))]))
        page[ESE_PAGE - 5] |= 0x2 << 5
        entries = srum_id_map_of(bytes(page))
        self.assertEqual({number: (row["IdBlob"].decode("utf-16le")) for number, row in entries.items()}, {7: "cmd.exe"})

    def test_conflicting_ids_do_not_assign_traffic_by_page_order(self) -> None:
        mappings = [
            id_map_row(0, 7, name.encode("utf-16le")) for name in ("보고.exe", "인쇄.exe")
        ] + [id_map_row(3, 9, bytes.fromhex("0101000000000005") + struct.pack("<I", rid)) for rid in (18, 19)]
        columns = [*USAGE_COLUMNS, ("BytesSent", 15, 8), ("BytesRecvd", 15, 8)]
        usage = (NETWORK_USAGE, columns, [row_of("<idiiqq", 1, 45292.75, 7, 9, 100, 50)])
        for order in (mappings, mappings[::-1]):
            _, rows = collect([id_map(*order), usage])
            self.assertEqual(len(rows), 5)
            row = rows[-1]
            self.assertEqual((row["app_id"], row["user"], row["bytes_total"]), ("", "", 150))
            self.assertEqual((row["app_id_status"], row["user_id_status"]), ("ambiguous-id-map", "ambiguous-id-map"))

    def test_deleted_mapping_alone_does_not_identify_live_usage(self) -> None:
        page = bytearray(ese_page(0x802, [id_map_row(0, 7, "old.exe".encode("utf-16le"))]))
        page[ESE_PAGE - 5] |= 0x2 << 5
        identity = srum_schema_rows.srum_schema_row_identities({"AppId": 7}, srum_id_map_of(bytes(page)))
        self.assertEqual((identity["app_identity"], identity["app_id_status"]), ("", "deleted-id-map"))

    def test_time_stamp_is_utc(self) -> None:
        """Microsoft Learn, "Date Data Type": 45292.75 is 2024-01-01 18:00; SRUM stores UTC (dissect sru.py, SrumECmd)."""
        self.assertEqual(self.usage(7, 9)["timestamp"], "2024-01-01T18:00:00+00:00")

    def test_long_term_energy_table_is_a_data_table(self) -> None:
        """esedb-kb: {FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT holds long-term energy usage rows."""
        _inventory, rows = collect([self.MAP, (ENERGY_USAGE_LONG_TERM, USAGE_COLUMNS, [usage_row(3, 45292.75, 7, 9)])])
        [row] = [row for row in rows if row["table_name"] == ENERGY_USAGE_LONG_TERM]
        self.assertEqual((row["app_identity"], row["row_fields"]["AutoIncId"]), ("cmd.exe", 3))

    def test_usage_rows_resolve_through_id_map_rows_that_the_limit_cuts(self) -> None:
        tables = [self.MAP, (NETWORK_USAGE, USAGE_COLUMNS, [usage_row(1, 45292.75, 7, 9)])]
        with mock.patch.object(srum_schema_rows, "MAX_NATIVE_SRUM_SCHEMA_ROWS", 1):
            inventory, rows = collect(tables)
        self.assertEqual([cut["table_name"] for cut in inventory["schema_row_tables_cut"]], ["SruDbIdMapTable"])
        [usage] = [row for row in rows if row["table_name"] == NETWORK_USAGE]
        self.assertEqual((usage["app_identity"], usage["app_id_status"], usage["user_id_status"]), ("cmd.exe", "resolved", "resolved"))

    def test_rows_cut_by_the_limit_are_disclosed(self) -> None:
        tables = [self.MAP, (NETWORK_USAGE, USAGE_COLUMNS, [usage_row(number, 45292.75, 7, 9) for number in range(1, 6)])]
        with mock.patch.object(srum_schema_rows, "MAX_NATIVE_SRUM_SCHEMA_ROWS", 3):
            inventory, rows = collect(tables)
        self.assertEqual((inventory["schema_row_total"], inventory["schema_row_limit"]), (8, 3))
        usage = [row for row in rows if row["table_name"] == NETWORK_USAGE]
        self.assertEqual((len(rows), len(usage)), (6, 3))
        self.assertTrue(inventory["schema_rows_truncated"])
        self.assertEqual(
            inventory["schema_row_tables_cut"], [{"table_name": NETWORK_USAGE, "row_count": 5, "emitted_row_count": 3}]
        )
        inventory, rows = collect(tables)
        self.assertEqual((len(rows), inventory["schema_rows_truncated"], inventory["schema_row_tables_cut"]), (8, False, []))

    def test_a_long_table_does_not_hide_the_other_usage_tables(self) -> None:
        def table(name: str, count: int) -> tuple:
            return name, USAGE_COLUMNS, [usage_row(number, 45292.75, 7, 9) for number in range(1, count + 1)]

        tables = [self.MAP, table(NETWORK_USAGE, 9), table(ENERGY_USAGE_LONG_TERM, 2)]
        with mock.patch.object(srum_schema_rows, "MAX_NATIVE_SRUM_SCHEMA_ROWS", 6):
            inventory, rows = collect(tables)
        listed = {name: sum(row["table_name"] == name for row in rows) for name in (NETWORK_USAGE, ENERGY_USAGE_LONG_TERM)}
        self.assertEqual(listed, {NETWORK_USAGE: 4, ENERGY_USAGE_LONG_TERM: 2})
        self.assertEqual(
            inventory["schema_row_tables_cut"], [{"table_name": NETWORK_USAGE, "row_count": 9, "emitted_row_count": 4}]
        )


if __name__ == "__main__":
    unittest.main()

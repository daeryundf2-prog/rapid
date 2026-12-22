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

from rapidtriage.artifacts.windows.execution import (
    collect_srum_dat_inventory,
    srum_schema_rows,
)
from tests.test_d19_formats import ESE_PAGE, ese_catalog_entry, ese_page, id_map_row
from tests.windows_artifact_fixtures import _minimal_ese_database_with_catalog

NETWORK_USAGE = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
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


def usage_row(number: int, ole_date: float, app_id: int, user_id: int) -> bytes:
    fixed = struct.pack("<idii", number, ole_date, app_id, user_id)
    return bytes(2) + struct.pack("<BBH", 4, 127, 4 + len(fixed) + 1) + fixed + bytes(1)


def collect(tables: list[tuple[str, list[tuple[str, int, int]], list[bytes]]]) -> tuple[dict, list[dict]]:
    """``(inventory details, srum-schema-row details)`` of a SRUDB.dat holding ``tables``."""
    data = _minimal_ese_database_with_catalog()[: 5 * ESE_PAGE] + catalog([(name, columns) for name, columns, _rows in tables])
    data += b"".join(ese_page(0x802, rows) for _name, _columns, rows in tables)
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "SRUDB.dat").write_bytes(data)
        records = list(collect_srum_dat_inventory(Path(tmp)))
    inventory = next(record.details for record in records if record.artifact_type == "srum-database-file")
    return inventory, [record.details for record in records if record.artifact_type == "srum-schema-row"]


def id_map(*rows: bytes) -> tuple[str, list[tuple[str, int, int]], list[bytes]]:
    return "SruDbIdMapTable", ID_MAP_COLUMNS, list(rows)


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

    def test_a_number_that_leads_nowhere_is_not_an_identity(self) -> None:
        row = self.usage(1, 55)
        self.assertEqual((row["app_identity"], row["user_sid"]), ("", ""))
        self.assertEqual((row["app_id_status"], row["user_id_status"]), ("id-map-entry-without-value", "not-in-id-map"))
        self.assertFalse(row["validation_checks"]["has_app_identity"])

    def test_time_stamp_is_utc(self) -> None:
        """Microsoft Learn, "Date Data Type": 45292.75 is 2024-01-01 18:00; SRUM stores UTC (dissect sru.py, SrumECmd)."""
        self.assertEqual(self.usage(7, 9)["timestamp"], "2024-01-01T18:00:00+00:00")

    def test_long_term_energy_table_is_a_data_table(self) -> None:
        """esedb-kb: {FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT holds long-term energy usage rows."""
        _inventory, rows = collect([self.MAP, (ENERGY_USAGE_LONG_TERM, USAGE_COLUMNS, [usage_row(3, 45292.75, 7, 9)])])
        [row] = [row for row in rows if row["table_name"] == ENERGY_USAGE_LONG_TERM]
        self.assertEqual((row["app_identity"], row["row_fields"]["AutoIncId"]), ("cmd.exe", 3))

    def test_rows_cut_by_the_limit_are_disclosed(self) -> None:
        tables = [self.MAP, (NETWORK_USAGE, USAGE_COLUMNS, [usage_row(number, 45292.75, 7, 9) for number in range(1, 6)])]
        with mock.patch.object(srum_schema_rows, "MAX_NATIVE_SRUM_SCHEMA_ROWS", 5):
            inventory, rows = collect(tables)
        self.assertEqual(len(rows), 5)
        self.assertEqual((inventory["schema_row_total"], inventory["schema_row_limit"]), (8, 5))
        self.assertTrue(inventory["schema_rows_truncated"])
        self.assertEqual(
            inventory["schema_row_tables_cut"], [{"table_name": NETWORK_USAGE, "row_count": 5, "emitted_row_count": 2}]
        )
        inventory, rows = collect(tables)
        self.assertEqual((len(rows), inventory["schema_rows_truncated"], inventory["schema_row_tables_cut"]), (8, False, []))


if __name__ == "__main__":
    unittest.main()

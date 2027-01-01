"""Which registry keys and shell items are folders a user opened, and which names are only a part."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.shellbags import WindowsShellbagsProvider
from rapidtriage.core.user_activity import classify_row
from tests.registry_hive_gen import REG_BINARY, GenKey, GenValue, RegfBuilder
from tests.test_shell_item_decoding import (
    file_entry,
)

FOLDER = 0x10


def folder(name: str) -> bytes:
    return file_entry(0x31, name.encode() + b"\0", attributes=FOLDER) + b"\0\0"


class ShellbagRowTests(unittest.TestCase):
    def rows(self, tree: GenKey) -> list[dict]:
        blob = RegfBuilder().build(GenKey("ROOT", children=[GenKey("Shell", children=[tree])]))
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "UsrClass.dat").write_bytes(blob)
            return [record.to_dict() for record in WindowsShellbagsProvider().collect(Path(tmp))]

    def entries(self, tree: GenKey) -> list[dict]:
        return [row["details"] for row in self.rows(tree) if row["artifact_type"] == "shellbag-entry" and row["details"]["depth"]]

    def opened(self, tree: GenKey) -> list[str]:
        found = (classify_row(row["artifact_type"], "windows-shellbags", row) for row in self.rows(tree))
        return [activity.target for activity in found if activity]

    def test_a_key_without_a_number_is_no_slot(self) -> None:
        tree = GenKey("BagMRU", values=[GenValue("0", REG_BINARY, folder("A"))], children=[GenKey("0"), GenKey("Notes"), GenKey("7")])
        self.assertEqual([row["slot_name"] for row in self.entries(tree)], ["0", "7"])
        self.assertEqual(self.opened(tree), ["A", "<슬롯 7>"])
        summary = self.rows(tree)[-1]["details"]
        self.assertEqual((summary["shellbag_entry_count"], summary["bagmru_slot_reconciliation"]["other_key_count"]), (2, 1))


if __name__ == "__main__":
    unittest.main()

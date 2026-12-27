"""Which registry keys and shell items are folders a user opened, and which names are only a part."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.shellbags import WindowsShellbagsProvider
from rapidtriage.artifacts.windows.shellbags.shell_items import decode_shell_item_entry
from rapidtriage.core.user_activity import classify_row
from tests.registry_hive_gen import REG_BINARY, GenKey, GenValue, RegfBuilder
from tests.test_shell_item_decoding import (
    ACCESSED,
    CREATED,
    FMTID_ITEM,
    beef0004,
    file_entry,
    guid,
    item,
    property_storage,
    property_view,
    utf16z,
    wide_property,
)

FOLDER = 0x10


def folder(name: str) -> bytes:
    return file_entry(0x31, name.encode() + b"\0", attributes=FOLDER) + b"\0\0"


def slot(data: bytes, *children: GenKey) -> GenKey:
    return GenKey("0", values=[GenValue("0", REG_BINARY, data)], children=list(children))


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

    def test_an_item_of_a_file_is_kept_but_opened_no_folder(self) -> None:
        tree = GenKey("BagMRU", values=[GenValue("0", REG_BINARY, file_entry(0x32, b"A.ZIP\0") + b"\0\0")])
        self.assertEqual([(row["item_kind"], row["shell_path"]) for row in self.entries(tree)], [("file", "A.ZIP")])
        self.assertEqual(self.opened(tree), [])

    def test_a_cut_name_is_marked_in_the_paths_below_it(self) -> None:
        cut = file_entry(0x31, b"LONGNAME\0", attributes=FOLDER)[:-4]
        tree = GenKey("BagMRU", values=[GenValue("0", REG_BINARY, cut)], children=[slot(folder("CHILD"), GenKey("0"))])
        parent, child = self.entries(tree)
        self.assertEqual((parent["item_name"], parent["shell_path"], child["shell_path"]), ("LONGNA", "LONGNA…", "LONGNA…\\CHILD"))
        self.assertEqual((parent["shell_path_truncated"], child["shell_path_truncated"]), (True, True))
        self.assertEqual([row["validation_checks"]["shellitem_decoded"] for row in (parent, child)], [False, True])
        whole = self.entries(GenKey("BagMRU", values=[GenValue("0", REG_BINARY, folder("LONGNAME"))]))[0]
        self.assertNotIn("shell_path_truncated", whole)

    def test_exported_keys(self) -> None:
        base = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\"
        keys = [f"{base}Shell\\BagMRU", f"{base}Shell\\BagMRU\\0", f"{base}ShellNoRoam\\bagmru\\1"]
        others = ["HKEY_CURRENT_USER\\Software\\Vendor\\MyShell\\BagMRUBackup", f"{base}Shell\\BagMRUBackup", f"{base}MyShell\\BagMRU"]
        text = "Windows Registry Editor Version 5.00\r\n" + "".join(f'\r\n[{key}]\r\n"x"="y"\r\n' for key in [*keys, *others])
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.reg").write_text(text, encoding="utf-16")
            rows = [(row.artifact_type, row.details) for row in WindowsShellbagsProvider().collect(Path(tmp))]
        self.assertEqual([(kind, details["key"]) for kind, details in rows], [("shellbag-key", key) for key in keys])
        self.assertEqual(rows[0][1]["user_activity"]["user_activity_category"], "shellbag")


class ItemNameTests(unittest.TestCase):
    def test_name_behind_the_extension_block_belongs_to_no_block(self) -> None:
        block = struct.pack("<HHI", 20, 3, 0xBEEF0004) + CREATED + ACCESSED + bytes(4)
        decoded = decode_shell_item_entry(file_entry(0x31, b"SAFE\0", attributes=FOLDER, extension=block + utf16z("OTHER")))
        self.assertEqual((decoded["name"], decoded["created_at"]), ("SAFE", "2019-12-31T01:02:04+00:00"))

    def test_long_name_that_is_whole_in_a_cut_item_is_not_partial(self) -> None:
        whole = file_entry(0x31, b"SHORT~1\0", attributes=FOLDER, extension=beef0004(9, "보고서", CREATED, ACCESSED))
        decoded = decode_shell_item_entry(whole[:-2])
        self.assertEqual((decoded["name"], decoded["item_truncated"], decoded["name_truncated"]), ("보고서", True, False))
        decoded = decode_shell_item_entry(whole[:-6])
        self.assertEqual((decoded["name"], decoded["name_truncated"]), ("보고", True))

    def test_delegate_folder_is_named_by_its_inner_entry(self) -> None:
        for flag, stored in ((0x35, utf16z("ALPHA")), (0x31, b"ALPHA\0")):
            inner = struct.pack("<BBI", flag, 0, 0) + CREATED + struct.pack("<H", FOLDER) + stored
            body = b"\x74\0" + struct.pack("<H", len(inner) + 8) + b"CFSF" + struct.pack("<H", len(inner)) + inner + b"\0\0"
            with self.subTest(flag=flag):
                self.assertEqual(decode_shell_item_entry(item(body + guid(FMTID_ITEM) * 2))["name"], "ALPHA")

    def test_stored_display_name_needs_no_known_alphabet(self) -> None:
        for name in ("東京資料", "Отчёт", "분기 보고"):
            store = property_storage(FMTID_ITEM, wide_property(4, "A much longer item type description"), wide_property(10, name))
            with self.subTest(name=name):
                self.assertEqual(decode_shell_item_entry(property_view(store))["name"], name)


if __name__ == "__main__":
    unittest.main()

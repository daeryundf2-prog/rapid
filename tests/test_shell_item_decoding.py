"""Shell item decoding against the libfwsi "Windows Shell Item format" documentation.

Property stores follow [MS-PROPSTORE] §2.2 (serialized property storage, version 0x53505331 "1SPS").
"""

from __future__ import annotations

import struct
import tempfile
import unittest
import uuid
from pathlib import Path

from rapidtriage.artifacts.windows.shellbags import collect_native_shellbag_hive
from rapidtriage.artifacts.windows.shellbags.shell_items import (
    decode_shell_item_entry,
    decode_shell_item_list,
    shell_item_dos_datetime,
    shell_item_property_strings,
    split_shell_item_list,
)
from tests.registry_hive_gen import (
    REG_BINARY,
    REG_DWORD,
    GenKey,
    GenValue,
    RegfBuilder,
)

MY_COMPUTER = "20d04fe0-3aea-1069-a2d8-08002b30309d"
NETWORK = "208d2c60-3aea-1069-a2d7-08002b30309d"
UNKNOWN_FOLDER = "11111111-2222-3333-4444-555555555555"
FMTID_ITEM = "b725f130-47ef-101a-a5f1-02608c9eebac"
FMTID_NAMED = "d5cdd505-2e9c-101b-9397-08002b2cf9ae"
VT_UI4, VT_LPWSTR = 0x13, 0x1F


def guid(text: str) -> bytes:
    return uuid.UUID(text).bytes_le


def item(body: bytes) -> bytes:
    return struct.pack("<H", len(body) + 2) + body


def utf16z(text: str) -> bytes:
    return text.encode("utf-16-le") + b"\x00\x00"


def fat(year: int, month: int, day: int, hour: int, minute: int, second: int) -> bytes:
    """FAT date then time (libfwsi: "FAT date and time in UTC")."""
    return struct.pack("<HH", (year - 1980) << 9 | month << 5 | day, hour << 11 | minute << 5 | second // 2)


def beef0004(version: int, name: str, created: bytes, accessed: bytes, reference: int = 0) -> bytes:
    """File entry extension block 0xbeef0004 of the given version, long name last."""
    body = struct.pack("<HI", version, 0xBEEF0004) + created + accessed + struct.pack("<H", 0)
    if version >= 7:
        body += b"\x00\x00" + struct.pack("<Q", reference) + b"\xcc" * 8
    if version >= 3:
        body += struct.pack("<H", 0)
    if version >= 9:
        body += b"\xcc" * 4
    if version >= 8:
        body += b"\xcc" * 4
    body += utf16z(name) + struct.pack("<H", 0x18)
    return struct.pack("<H", len(body) + 2) + body


def file_entry(class_type: int, primary: bytes, *, size: int = 0, modified: bytes = b"\x00" * 4, attributes: int = 0x20, extension: bytes = b"") -> bytes:
    body = struct.pack("<BBI", class_type, 0, size) + modified + struct.pack("<H", attributes) + primary
    return item(body + b"\x00" * (len(body) % 2) + extension)


def wide_property(property_id: int, text: str) -> bytes:
    raw = utf16z(text)
    raw += b"\x00" * (-len(raw) % 4)
    typed = struct.pack("<HHI", VT_LPWSTR, 0, len(text) + 1) + raw
    return struct.pack("<IIB", len(typed) + 9, property_id, 0) + typed


def number_property(property_id: int, value: int) -> bytes:
    return struct.pack("<IIBHHI", 17, property_id, 0, VT_UI4, 0, value)


def property_storage(format_id: str, *values: bytes) -> bytes:
    body = b"1SPS" + guid(format_id) + b"".join(values) + b"\x00\x00\x00\x00"
    return struct.pack("<I", len(body) + 4) + body


def property_view(store: bytes) -> bytes:
    """Root item holding users property view data with signature 0x23a3dfd5 and a property store."""
    data = struct.pack("<IHH", 0x23A3DFD5, len(store), 0) + store + b"\x00\x00"
    return item(b"\x1f\x00" + struct.pack("<H", len(data)) + data)


MODIFIED = fat(2024, 2, 29, 23, 58, 56)
CREATED = fat(2019, 12, 31, 1, 2, 4)
ACCESSED = fat(2023, 7, 15, 12, 30, 0)


class FileEntryTests(unittest.TestCase):
    def test_every_extension_block_version_puts_the_long_name_at_its_own_offset(self) -> None:
        for version in (3, 7, 8, 9):
            block = beef0004(version, "보고서 2024.docx", CREATED, ACCESSED, reference=0x0005_0000_0001_E240)
            decoded = decode_shell_item_entry(file_entry(0x32, b"REPORT~1.DOC\x00", size=0x12345, modified=MODIFIED, extension=block))
            with self.subTest(version=version):
                self.assertEqual((decoded["item_kind"], decoded["name"], decoded["short_name"]), ("file", "보고서 2024.docx", "REPORT~1.DOC"))
                self.assertEqual((decoded["file_size"], decoded["file_attributes"]), (0x12345, 0x20))
                self.assertEqual(decoded["modified_at"], "2024-02-29T23:58:56+00:00")
                self.assertEqual(decoded["created_at"], "2019-12-31T01:02:04+00:00")
                self.assertEqual(decoded["accessed_at"], "2023-07-15T12:30:00+00:00")
                # WHY: NTFS file reference: 6-byte entry index 123456, 2-byte sequence 5; absent before Vista.
                self.assertEqual((decoded.get("mft_entry"), decoded.get("mft_sequence")), (123456, 5) if version >= 7 else (None, None))

    def test_class_type_flag_0x04_makes_the_primary_name_utf16(self) -> None:
        decoded = decode_shell_item_entry(file_entry(0x35, utf16z("한글 폴더"), attributes=0x10))
        self.assertEqual((decoded["item_kind"], decoded["name"]), ("directory", "한글 폴더"))

    def test_korean_ansi_short_name_and_missing_times(self) -> None:
        decoded = decode_shell_item_entry(file_entry(0x31, "새폴더~1\x00".encode("cp949")))
        self.assertEqual((decoded["name"], decoded["modified_at"], decoded["item_kind"]), ("새폴더~1", "", "directory"))

    def test_impossible_fat_date_is_not_reported_as_a_time(self) -> None:
        self.assertEqual(shell_item_dos_datetime(44 << 9 | 13 << 5 | 1, 0), "")
        self.assertEqual(shell_item_dos_datetime(44 << 9 | 2 << 5 | 30, 0), "")

    def test_extension_block_cut_before_its_name_keeps_the_short_name(self) -> None:
        block = beef0004(9, "보고서.docx", CREATED, ACCESSED, reference=0x0001_0000_0000_0007)[:0x20]
        decoded = decode_shell_item_entry(file_entry(0x32, b"REPORT~1.DOC\x00", extension=block))
        self.assertEqual((decoded["name"], decoded["long_name"]), ("REPORT~1.DOC", ""))
        self.assertEqual((decoded["created_at"], decoded["mft_entry"]), ("2019-12-31T01:02:04+00:00", 7))

    def test_users_files_delegate_wraps_a_file_entry(self) -> None:
        """Users Files delegate item 0x74: "CFSF" signature, inner file entry, then the 0xbeef0004 block."""
        inner = struct.pack("<BBI", 0x31, 0, 0) + MODIFIED + struct.pack("<H", 0x10) + b"DOWNLO~1\x00\x00"
        delegate = guid("5e591a74-df96-48d3-8d67-1733bcee28ba") + guid("dffacdc5-679f-4156-8947-c5c76bc0b67f")
        body = b"\x74\x00" + struct.pack("<H", len(inner) + 8) + b"CFSF" + struct.pack("<H", len(inner)) + inner + b"\x00\x00" + delegate
        decoded = decode_shell_item_entry(item(body + beef0004(9, "Downloads", CREATED, ACCESSED)))
        self.assertEqual((decoded["item_kind"], decoded["name"], decoded["created_at"]), ("delegate", "Downloads", "2019-12-31T01:02:04+00:00"))
        # WHY: libfwsi "Delegate folder": size, FAT time and attributes of the inner entry belong to the folder.
        self.assertEqual((decoded["modified_at"], decoded["file_attributes"]), ("2024-02-29T23:58:56+00:00", 0x10))
        self.assertEqual(decoded["short_name"], "DOWNLO~1")
        without_block = decode_shell_item_entry(item(body))
        self.assertEqual((without_block["name"], without_block["decode_method"]), ("DOWNLO~1", "delegate-ansi"))


class VirtualFolderTests(unittest.TestCase):
    def test_volume_by_letter_and_by_guid(self) -> None:
        letter = decode_shell_item_entry(item(b"\x2fE:\\".ljust(23, b"\x00")))
        self.assertEqual((letter["item_kind"], letter["name"]), ("volume", "E:\\"))
        by_guid = decode_shell_item_entry(item(b"\x2e\x80" + guid(UNKNOWN_FOLDER)))
        self.assertEqual((by_guid["item_kind"], by_guid["name"]), ("volume", "{" + UNKNOWN_FOLDER + "}"))
        # WHY: public sample UsrClass.dat of regipy, BagMRU\4\0: 0x3A, the first GUID byte, is also ":".
        desktop = decode_shell_item_entry(item(b"\x2e\x80" + guid("b4bfcc3a-db2c-424c-b029-7fe99a87c641")))
        self.assertEqual((desktop["name"], desktop["decode_method"]), ("Desktop", "volume-guid"))

    def test_unlisted_root_folder_keeps_its_guid(self) -> None:
        decoded = decode_shell_item_entry(item(b"\x1f\x50" + guid(UNKNOWN_FOLDER)))
        self.assertEqual((decoded["name"], decoded["sort_index"]), ("{" + UNKNOWN_FOLDER + "}", 0x50))

    def test_control_panel_item_guid_is_at_offset_14(self) -> None:
        decoded = decode_shell_item_entry(item(b"\x71\x80" + b"\x00" * 10 + guid("2227a280-3aea-1069-a2de-08002b30309d")))
        self.assertEqual((decoded["item_kind"], decoded["name"]), ("control-panel", "Printers"))

    def test_control_panel_category_number(self) -> None:
        body = struct.pack("<BBII", 0x01, 0, 0x39DE2184, 9)
        decoded = decode_shell_item_entry(item(body))
        self.assertEqual((decoded["item_kind"], decoded["category_id"], decoded["name"]), ("control-panel-category", 9, "사용자 계정"))
        unlisted = decode_shell_item_entry(item(struct.pack("<BBII", 0x01, 0, 0x39DE2184, 42)))
        self.assertEqual(unlisted["category_id"], 42)
        self.assertIn("42", str(unlisted["name"]))

    def test_unicode_uri_item(self) -> None:
        """URI item 0x61: flag 0x80 = UTF-16 string, no data block (size 0)."""
        decoded = decode_shell_item_entry(item(b"\x61\x80\x00\x00" + utf16z("ftp://files.example.com/pub")))
        self.assertEqual((decoded["item_kind"], decoded["name"]), ("uri", "ftp://files.example.com/pub"))

    def test_uri_string_follows_flag_and_data_size(self) -> None:
        """libfwsi "URI shell item": flags at 3 (0x80 = UTF-16), data size at 4, the data, then the URI string."""

        def sized(text: str, encoding: str) -> bytes:
            raw = (text + "\x00").encode(encoding)
            raw += bytes(-len(raw) % 4)
            return struct.pack("<I", len(raw)) + raw

        uri, extension = "ftp://files.example.com/공개", struct.pack("<HHI", 12, 0, 0xBEEF0014) + bytes(4)
        for flags, encoding in ((0x03, "cp949"), (0x83, "utf-16-le")):
            text = (uri + "\x00").encode(encoding)
            data = bytes(36) + sized("files.example.com", encoding) + sized("a-long-user-name-of-this-server", encoding) + sized("secret", encoding)
            with_data = struct.pack("<BBH", 0x61, flags, len(data)) + data
            cases = {
                "no data": (struct.pack("<BBH", 0x61, flags, 0) + text, uri, "uri-string"),
                "data": (with_data + text + b"\x00\x00", uri, "uri-string"),
                "extension": (with_data + text + b"\x00\x00" + extension, uri, "uri-string"),
                "host only": (with_data, "files.example.com", "uri-host"),
                "host and extension": (with_data + extension, "files.example.com", "uri-host"),
                "neither": (struct.pack("<BBH", 0x61, flags, 0), "<URI>", "unresolved"),
                "data past the item": (struct.pack("<BBH", 0x61, flags, 500) + text, "<URI>", "unresolved"),
            }
            for name, (body, expected, method) in cases.items():
                with self.subTest(flags=flags, case=name):
                    decoded = decode_shell_item_entry(item(body))
                    self.assertEqual((decoded["name"], decoded["decode_method"]), (expected, method))

    def test_network_location_flags_are_at_offset_4(self) -> None:
        """libfwsi "Network location shell item": 3 unknown, 4 flags (0x80 = has description), 5 location."""
        decoded = decode_shell_item_entry(item(b"\x42\x00\x80\\\\SRV\x00Desc\x00"))
        self.assertEqual((decoded["network_flags"], decoded["network_path"]), (0x80, "\\\\SRV"))
        self.assertEqual(decode_shell_item_entry(item(b"\xc3\x01\xc5\\\\SRV\\share\x00"))["network_flags"], 0xC5)


class PropertyStoreTests(unittest.TestCase):
    def test_strings_carry_their_format_id_and_property_id(self) -> None:
        """Every VT_LPWSTR of every storage; other types and string-named properties are not listed."""
        named = property_storage(FMTID_NAMED, struct.pack("<IIB", 13 + 12, 4, 0) + utf16z("k") + struct.pack("<HHI", VT_LPWSTR, 0, 1) + b"x\x00")
        store = (
            named
            + property_storage(FMTID_ITEM, number_property(12, 0x1F), wide_property(10, "분기 보고"), wide_property(4, "File folder"))
            + property_storage(UNKNOWN_FOLDER, wide_property(30, "D:\\자료"))
        )
        self.assertEqual(
            shell_item_property_strings(property_view(store)),
            [(FMTID_ITEM, 10, "분기 보고"), (FMTID_ITEM, 4, "File folder"), (UNKNOWN_FOLDER, 30, "D:\\자료")],
        )

    def test_value_size_past_the_storage_stops_that_storage_only(self) -> None:
        second = 24 + len(wide_property(10, "first"))
        # WHY: The first byte size only reaches into the next storage, the second one past the whole item.
        for size in (len(wide_property(4, "second")) + 12, 0x7FFFFFFF):
            damaged = bytearray(property_storage(FMTID_ITEM, wide_property(10, "first"), wide_property(4, "second")))
            struct.pack_into("<I", damaged, second, size)
            store = bytes(damaged) + property_storage(UNKNOWN_FOLDER, wide_property(30, "kept"))
            with self.subTest(size=size):
                self.assertEqual(shell_item_property_strings(property_view(store)), [(FMTID_ITEM, 10, "first"), (UNKNOWN_FOLDER, 30, "kept")])

    def test_users_property_view_is_named_by_system_item_name_display(self) -> None:
        """{B725F130-...}, 10 is System.ItemNameDisplay; the longer type text must not win."""
        store = property_storage(FMTID_ITEM, wide_property(4, "A much longer item type description"), wide_property(10, "분기 보고"))
        decoded = decode_shell_item_entry(property_view(store))
        self.assertEqual((decoded["item_kind"], decoded["name"]), ("users-property-view", "분기 보고"))
        self.assertNotIn("embedded_path", decoded)

    def test_users_property_view_with_an_embedded_unc_id_list(self) -> None:
        id_list = item(b"\x1f\x58" + guid(NETWORK)) + item(b"\xc3\x01\x85" + b"\\\\FILESRV\\share\x00") + b"\x00\x00"
        store = property_storage(FMTID_ITEM, wide_property(10, "share")) + id_list
        decoded = decode_shell_item_entry(property_view(store))
        self.assertEqual((decoded["name"], decoded["embedded_path"]), ("share", "\\\\FILESRV\\share"))

    def test_view_without_an_item_name_falls_back_to_the_embedded_path(self) -> None:
        id_list = item(b"\x1f\x58" + guid(NETWORK)) + item(b"\xc3\x01\x85" + b"\\\\FILESRV\\share\x00") + b"\x00\x00"
        decoded = decode_shell_item_entry(property_view(property_storage(FMTID_ITEM, number_property(12, 5)) + id_list))
        self.assertEqual((decoded["name"], decoded["decode_method"]), ("\\\\FILESRV\\share", "embedded-idlist"))


class ItemListTests(unittest.TestCase):
    def test_path_of_a_complete_list_stops_at_the_terminator(self) -> None:
        blob = (
            item(b"\x1f\x50" + guid(MY_COMPUTER))
            + item(b"\x2fD:\\".ljust(23, b"\x00"))
            + file_entry(0x31, b"DOCS\x00", attributes=0x10, extension=beef0004(9, "문서", CREATED, ACCESSED))
            + file_entry(0x32, b"A.TXT\x00")
            + b"\x00\x00"
            + item(b"\x2fZ:\\".ljust(23, b"\x00"))
        )
        path, items = decode_shell_item_list(blob)
        self.assertEqual(path, "My Computer\\D:\\문서\\A.TXT")
        self.assertEqual([entry["item_kind"] for entry in items], ["root", "volume", "directory", "file"])

    def test_item_size_past_the_blob_keeps_the_remaining_bytes(self) -> None:
        whole = item(b"\x2fD:\\".ljust(23, b"\x00"))
        cut = file_entry(0x31, b"LONGNAME\x00", attributes=0x10)[:-4]
        self.assertEqual(split_shell_item_list(whole + cut), [whole, cut])
        path, _items = decode_shell_item_list(whole + cut)
        self.assertTrue(path.startswith("D:\\LONG"), path)

    def test_truncated_item_does_not_invent_a_name(self) -> None:
        self.assertEqual(decode_shell_item_entry(b"\x14\x00")["item_kind"], "truncated")
        self.assertEqual(decode_shell_item_entry(item(b"\x1f\x50" + guid(MY_COMPUTER)[:9]))["name"], "<root>")


class BagMruTests(unittest.TestCase):
    def test_another_parents_child_cannot_supply_a_slot_or_timestamp(self) -> None:
        def branch(number, name, slot):
            value = GenValue("0", REG_BINARY, file_entry(0x31, name + b"\0", attributes=0x10) + b"\0\0")
            return GenKey(number, values=[value], children=[GenKey("0", values=[
                GenValue("NodeSlot", REG_DWORD, struct.pack("<I", slot)),
            ])])
        tree = GenKey("BagMRU", children=[branch("0", b"ALPHA", 11), branch("1", b"BETA", 22)])
        builder = RegfBuilder()
        blob = bytearray(builder.build(GenKey("ROOT", children=[GenKey("Shell", children=[tree])])))
        a, b = builder.key_offsets[4], builder.key_offsets[6]
        pointer = next(4096 + n + 8 for n in builder.list_offsets if struct.unpack_from("<I", blob, 4096 + n + 8)[0] == a)
        struct.pack_into("<I", blob, pointer, b)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "UsrClass.dat"
            path.write_bytes(blob)
            rows = {r.details.get("item_name"): r.details for r in collect_native_shellbag_hive(path)}
        self.assertEqual((rows["ALPHA"]["node_slot"], rows["ALPHA"]["key_last_written_at"]), (None, ""))
        self.assertEqual(rows["ALPHA"]["conflicting_child_offsets"], [4096 + b])
        self.assertEqual(rows["BETA"]["node_slot"], 22)
        self.assertTrue(rows["BETA"]["key_last_written_at"])

    def test_slots_follow_their_value_and_not_the_key_order(self) -> None:
        """A BagMRU value ``N`` names child key ``N``; MRUListEx orders slots, newest first, up to 0xffffffff."""

        def binary(name: str, data: bytes) -> GenValue:
            return GenValue(name, REG_BINARY, data)

        def mru(*slots: int) -> GenValue:
            return binary("MRUListEx", struct.pack(f"<{len(slots)}I", *slots) + b"\xff\xff\xff\xff" + struct.pack("<I", 0))

        folder = lambda name: file_entry(0x31, name.encode() + b"\x00", attributes=0x10) + b"\x00\x00"
        share = item(b"\xc3\x01\x85" + b"\\\\FILESRV\\share\x00") + b"\x00\x00"
        drive = item(b"\x2fE:\\".ljust(23, b"\x00")) + b"\x00\x00"
        drive_key = GenKey(
            "0",
            values=[binary("0", folder("ALPHA")), binary("10", folder("KAPPA")), mru(10, 7, 0), GenValue("NodeSlot", REG_DWORD, struct.pack("<I", 31))],
            children=[GenKey("0"), GenKey("3")],
        )
        share_key = GenKey("2", values=[binary("0", folder("TEAM")), mru(0)], children=[GenKey("0")])
        bagmru = GenKey("BagMRU", values=[binary("0", drive), binary("2", share), mru(2, 0)], children=[drive_key, share_key])
        root = GenKey("ROOT", children=[GenKey("Shell", children=[bagmru])])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "UsrClass.dat"
            path.write_bytes(RegfBuilder().build(root))
            records = [record.details for record in collect_native_shellbag_hive(path)]
        rows = {row["node_key_path"].removeprefix("Shell\\BagMRU") + "#" + row["slot_name"]: row for row in records if row.get("depth")}

        def fields(key: str, *names: str) -> tuple[object, ...]:
            return tuple(rows[key][name] for name in names)

        self.assertEqual(fields("\\2#2", "shell_path", "mru_position", "network_location", "volume"), ("\\\\FILESRV\\share", 0, "\\\\FILESRV\\share", ""))
        self.assertEqual(fields("\\0#0", "shell_path", "mru_position", "volume", "node_slot"), ("E:\\", 1, "E:\\", 31))
        self.assertEqual(fields("\\2\\0#0", "shell_path", "network_location", "volume"), ("\\\\FILESRV\\share\\TEAM", "\\\\FILESRV\\share", ""))
        self.assertEqual(fields("\\0\\0#0", "shell_path", "mru_position", "slot_reconciliation"), ("E:\\ALPHA", 2, "value-and-child-key"))
        # WHY: Slot 10 lost its child key: still evidence, cited at the parent key and without a time of its own.
        self.assertEqual(
            fields("\\0#10", "shell_path", "mru_position", "slot_reconciliation", "timestamp"), ("E:\\KAPPA", 0, "value-without-child-key", "")
        )
        self.assertEqual(fields("\\0\\3#3", "mru_position", "slot_reconciliation"), (None, "child-key-without-value"))
        self.assertEqual(len(rows), 6)
        counts = next(row for row in records if "bagmru_slot_reconciliation" in row)["bagmru_slot_reconciliation"]
        self.assertEqual(counts["mru_slot_without_value_or_key_count"], 1)  # WHY: the evidence lacks slot 7 of the drive


if __name__ == "__main__":
    unittest.main()

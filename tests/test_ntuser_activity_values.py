"""Explorer MRU values of NTUSER.DAT: which bytes are the name, which slot is newest, whose time it is.

MRUListEx is a u32 slot list, newest first, closed by 0xffffffff; MRUList is the same with one letter per value.
RecentDocs values are a NUL-terminated UTF-16LE name followed by a shell item list (libfwsi documentation).
"""

from __future__ import annotations

import struct
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from rapidtriage.artifacts.windows.registry import WindowsRegistryProvider
from tests.registry_hive_gen import REG_BINARY, REG_SZ, GenKey, GenValue, RegfBuilder

EXPLORER = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"


def ticks(moment: datetime) -> int:
    return int((moment - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 10_000_000


KEY_TIME = datetime(2024, 3, 4, 5, 6, 7, tzinfo=timezone.utc)
KEY_TIME_TEXT = "2024-03-04T05:06:07+00:00"


def utf16z(text: str) -> bytes:
    return text.encode("utf-16-le") + b"\x00\x00"


def text(name: str, value: str) -> GenValue:
    return GenValue(name, REG_SZ, utf16z(value))


def binary(name: str, data: bytes) -> GenValue:
    return GenValue(name, REG_BINARY, data)


def mru_list_ex(*slots: int) -> GenValue:
    return binary("MRUListEx", struct.pack(f"<{len(slots)}I", *slots) + b"\xff\xff\xff\xff")


def item(body: bytes) -> bytes:
    return struct.pack("<H", len(body) + 2) + body


def file_item(name: str, *, directory: bool = False) -> bytes:
    """File entry item whose primary name is UTF-16 (class type flag 0x04)."""
    head = struct.pack("<BBIIH", 0x35 if directory else 0x36, 0, 0, 0, 0x10 if directory else 0x20)
    return item(head + utf16z(name))


def drive_item(letter: str) -> bytes:
    return item(f"\x2f{letter}:\\".encode().ljust(23, b"\x00"))


def tree(entries: dict[str, list[GenValue]]) -> GenKey:
    root = GenKey("ROOT", stamp=ticks(KEY_TIME))
    for relative, values in entries.items():
        node = root
        for part in relative.split("\\"):
            child = next((key for key in node.children if key.name == part), None)
            if child is None:
                child = GenKey(part, stamp=ticks(KEY_TIME))
                node.children.append(child)
            node = child
        node.values = values
    return root


class NtuserActivityTests(unittest.TestCase):
    def rows(self, entries: dict[str, list[GenValue]], category: str) -> dict[tuple[str, str], dict[str, object]]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Users" / "kim" / "NTUSER.DAT"
            path.parent.mkdir(parents=True)
            path.write_bytes(RegfBuilder().build(tree(entries)))
            records = [record.details for record in WindowsRegistryProvider().collect(Path(tmp)) if record.artifact_type == "registry-user-activity"]
        return {
            (str(row["key_path"]).rsplit("\\", 1)[-1], str(row["value_name"])): row for row in records if row["user_activity_category"] == category
        }

    def test_recent_docs_name_shortcut_and_order(self) -> None:
        def entry(name: str, shortcut: str) -> bytes:
            return utf16z(name) + file_item(shortcut) + b"\x00\x00"

        rows = self.rows(
            {
                f"{EXPLORER}\\RecentDocs": [
                    binary("0", entry("견적서.pdf", "견적서.lnk")),
                    binary("1", entry("notes.txt", "notes (2).lnk")),
                    binary("2", utf16z("cut off")[:-2]),
                    binary("MRUListEx", struct.pack("<4I", 1, 0, 0xFFFFFFFF, 2)),  # WHY: slot 2 is stale bytes after the end mark
                ],
                f"{EXPLORER}\\RecentDocs\\.pdf": [binary("0", entry("견적서.pdf", "견적서.lnk")), mru_list_ex(0)],
            },
            "recent-document",
        )
        self.assertEqual(
            {key: (row["activity_value"], row["lnk_name"], row["mru_position"], row["timestamp"], row["extension_scope"]) for key, row in rows.items()},
            {
                ("RecentDocs", "0"): ("견적서.pdf", "견적서.lnk", 1, "", ""),
                ("RecentDocs", "1"): ("notes.txt", "notes (2).lnk", 0, KEY_TIME_TEXT, ""),
                ("RecentDocs", "2"): ("cut off", "", None, "", ""),
                (".pdf", "0"): ("견적서.pdf", "견적서.lnk", 0, KEY_TIME_TEXT, ".pdf"),
            },
        )

    def test_run_dialog_order_comes_from_the_letter_list(self) -> None:
        """RunMRU: values a, b, ... end in "\\1"; MRUList "ba" means b is the newest."""
        for label in ("MRUList", "mrulist"):
            with self.subTest(label=label):
                rows = self.rows({f"{EXPLORER}\\RunMRU": [text("a", "cmd\\1"), text("b", "\\\\srv\\c$\\1"), text(label, "ba")]}, "run-dialog-mru")
                self.assertEqual(
                    {name: (row["activity_value"], row["mru_position"], row["timestamp"]) for (_key, name), row in rows.items()},
                    {"a": ("cmd", 1, ""), "b": ("\\\\srv\\c$", 0, KEY_TIME_TEXT)},
                )

    def test_typed_url_time_belongs_to_the_url_of_the_same_name(self) -> None:
        """TypedURLsTime\\urlN is the FILETIME of TypedURLs\\urlN; url1 is the newest."""
        typed = datetime(2023, 12, 31, 15, 0, 1, tzinfo=timezone.utc)
        base = "Software\\Microsoft\\Internet Explorer"
        rows = self.rows(
            {
                f"{base}\\TypedURLs": [text("url1", "https://a.example/"), text("url2", "https://b.example/"), text("url10", "https://c.example/")],
                f"{base}\\TypedURLsTime": [binary("url2", struct.pack("<Q", ticks(typed))), binary("url1", b"\x00" * 8)],
            },
            "typed-url",
        )
        self.assertEqual(
            {name: (row["activity_value"], row["mru_position"], row["timestamp"], row["timestamp_label"]) for (_key, name), row in rows.items()},
            {
                "url1": ("https://a.example/", 0, KEY_TIME_TEXT, "last_written_mru_head"),
                "url2": ("https://b.example/", 1, "2023-12-31T15:00:01+00:00", "typed_url_time"),
                "url10": ("https://c.example/", 9, "", ""),
            },
        )

    def test_file_dialog_id_lists_give_the_full_path(self) -> None:
        document = drive_item("D") + file_item("자료", directory=True) + file_item("계약.docx") + b"\x00\x00"
        folder = drive_item("E") + file_item("백업", directory=True) + b"\x00\x00"
        entries = {
            f"{EXPLORER}\\ComDlg32\\OpenSavePidlMRU\\docx": [binary("0", document), binary("1", drive_item("C") + b"\x00\x00"), mru_list_ex(0, 1)],
            f"{EXPLORER}\\ComDlg32\\LastVisitedPidlMRU": [binary("0", utf16z("WINWORD.EXE") + folder), mru_list_ex(0)],
        }
        opened = self.rows(entries, "file-dialog-mru")
        self.assertEqual(
            {key: (row["activity_value"], row["mru_position"]) for key, row in opened.items()},
            {("docx", "0"): ("D:\\자료\\계약.docx", 0), ("docx", "1"): ("C:\\", 1)},
        )
        visited = self.rows(entries, "file-dialog-folder-mru")[("LastVisitedPidlMRU", "0")]
        self.assertEqual((visited["program"], visited["activity_value"], visited["timestamp"]), ("WINWORD.EXE", "E:\\백업", KEY_TIME_TEXT))

    def test_run_dialog_slot_lookup_uses_registry_case_and_keeps_the_stored_name(self) -> None:
        for letter in "abcdefghij":
            with self.subTest(letter=letter):
                name = letter.upper()
                values = [text(name, "calc.exe\\1"), text("z", "cmd.exe\\1"), text("MrULiSt", letter + "Z")]
                rows = self.rows({f"{EXPLORER}\\RunMRU": values}, "run-dialog-mru")
                self.assertEqual(
                    {slot: (row["mru_position"], row["timestamp"]) for (_, slot), row in rows.items()},
                    {name: (0, KEY_TIME_TEXT), "z": (1, "")},
                )

    def test_run_dialog_binary_order_is_not_a_command(self) -> None:
        values = [text("1", "calc.exe\\1"), mru_list_ex(1)]
        rows = self.rows({f"{EXPLORER}\\RunMRU": values}, "run-dialog-mru")
        self.assertEqual([(name, row["activity_value"], row["mru_position"]) for (_, name), row in rows.items()],
                         [("1", "calc.exe", 0)])


if __name__ == "__main__":
    unittest.main()

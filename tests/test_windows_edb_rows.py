"""Rows of ``Windows.edb``: indexed files, visited pages and messages with their times and text."""

from __future__ import annotations

import functools
import operator
import random
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.ese_native import EseDatabase
from rapidtriage.artifacts.windows.ese_native.pages import page_checksum_residual
from rapidtriage.artifacts.windows.search_index import (
    WindowsSearchIndexProvider,
    property_store,
)
from rapidtriage.artifacts.windows.search_index.inventory import (
    probe_edb_native_catalog,
)
from tests.browser_cache_fixtures import PAGE_SIZE, ese_database
from tests.windows_artifact_fixtures import build_minimal_ese_database_with_lv

SENT = 130_716_119_620_860_000
TEXT, BINARY = 10, 9


def masked(data: bytes) -> bytes:
    """The masking of a Windows 7 summary (libesedb ``windows_search.c``), which is its own inverse."""
    mask = (0x05000113 ^ len(data)).to_bytes(4, "little")
    return bytes(byte ^ mask[index & 3] ^ (index & 0xFF) for index, byte in enumerate(data))


def clean(data: bytes) -> bytes:
    """The database after a clean shutdown (``dbstate`` 3); the fixture writes a dirty one."""
    return data[:52] + (3).to_bytes(4, "little") + data[56:]


def xor(data: bytes, start: int) -> int:
    return functools.reduce(operator.xor, struct.unpack(f"<{len(data) // 4}I", data), start)


def sealed(data: bytes, size: int = PAGE_SIZE) -> bytes:
    """The database with its object id and the checksum of its format in every page."""
    pages = bytearray(data)
    owners = {4: 2}
    for table in EseDatabase(data).tables:
        owners |= {table.root_page: table.objid, table.lv_root_page: table.lv_objid}
    for page, objid in owners.items():
        pages[(page + 1) * size + 24 : (page + 1) * size + 28] = objid.to_bytes(4, "little")
    for start in range(2 * size, len(pages), size):
        if any(pages[start : start + size]):
            flags = int.from_bytes(pages[start + 36 : start + 40], "little") | 0x2000
            pages[start + 36 : start + 40] = flags.to_bytes(4, "little")
            checksum = xor(pages[start + 8 : start + size], start // size - 1)
            pages[start : start + 4] = checksum.to_bytes(4, "little")
    return bytes(pages)


def columns(prefix: str = "") -> list[tuple[int, str, int, int, int]]:
    names = ["System_ItemPathDisplay", "System_ItemUrl", "System_Link_TargetUrl", "System_Subject"]
    binary = ["System_DateModified", "System_Message_DateSent", "System_Size", "System_Search_AutoSummary"]
    listed = [(name, TEXT, 1200) for name in names] + [(name, BINARY, 0) for name in binary]
    return [(1, "DocID", 15, 8, 0)] + [
        (128 + index, f"{prefix}{name}", kind, 0, codepage) for index, (name, kind, codepage) in enumerate(listed)
    ]


class WindowsEdbRowTests(unittest.TestCase):
    def collect(self, data: bytes) -> tuple[list[dict], dict, list[str]]:
        """``(rows of the items, what was read, notes)`` of an index in its original place."""
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ProgramData" / "Microsoft" / "Search" / "Data" / "Applications" / "Windows" / "Windows.edb"
            path.parent.mkdir(parents=True)
            path.write_bytes(data)
            provider = WindowsSearchIndexProvider()
            rows = [row.details for row in provider.collect(Path(folder))]
        [summary] = [row["index_read"] for row in rows if "index_read" in row]
        return [row for row in rows if "index_item_id" in row], summary, provider.collection_notes

    def test_windows_7_message_and_visited_page(self) -> None:
        """NIST CFReDS "Data Leakage Case", answers 44 and 45: two messages are left only in this index. Times are
        FILETIME with the most significant byte first."""
        runs = b"\x00" + b"".join(bytes([1, *char.encode("utf-16-be")]) for char in "OK \uac00\uac01")
        message = {
            "DocID": 393, "System_ItemPathDisplay": "/kim@example.com/Sent Items/RE: plan",
            "System_ItemUrl": "mapi15://{S-1-5-21-1}/kim@example.com/0/Sent Items/x", "System_Subject": "RE: plan",
            "System_DateModified": SENT.to_bytes(8, "big"), "System_Message_DateSent": SENT.to_bytes(8, "big"),
            "System_Size": (1_821_980).to_bytes(8, "big"), "System_Search_AutoSummary": masked(runs),
        }
        page = {
            "DocID": 394, "System_ItemPathDisplay": "http://a.example/", "System_ItemUrl": "iehistory://{S-1-5-21-1}/http://a.example",
            "System_Link_TargetUrl": "http://a.example/", "System_DateModified": SENT.to_bytes(8, "big"),
        }
        [first, second], summary, notes = self.collect(clean(sealed(ese_database([("SystemIndex_0A", columns(), [message, page])]))))
        self.assertEqual((summary["status"], summary["indexed_items"], len(notes)), ("read", 2, 1))
        self.assertEqual((first["index_item_id"], first["subject"], first["account"]), (393, "RE: plan", "kim@example.com"))
        self.assertEqual((first["submit_time"], first["message_size"]), ("2015-03-23T19:19:22.086000+00:00", 1821980))
        self.assertEqual(first["body_excerpt"], "OK \uac00\uac01")
        self.assertEqual((second["url"], second["visited_at"]), ("http://a.example/", "2015-03-23T19:19:22.086000+00:00"))
        self.assertFalse(any("page_checksum" in row for row in (first, second)))

    def test_numbered_columns_with_the_other_byte_order(self) -> None:
        row = {"DocID": 1, "4447-System_ItemUrl": "file:C:/plan.docx", "4447-System_DateModified": SENT.to_bytes(8, "little"),
               "4447-System_Size": (4096).to_bytes(8, "little")}
        rows, _summary, _notes = self.collect(ese_database([("SystemIndex_PropertyStore", columns("4447-"), [row])]))
        self.assertEqual(
            [(row["item_path"], row["modified_at"], row["size"]) for row in rows],
            [("C:\\plan.docx", "2015-03-23T19:19:22.086000+00:00", 4096)],
        )

    def test_a_database_without_the_property_table_says_that_no_row_was_read(self) -> None:
        rows, summary, notes = self.collect(ese_database([("SystemIndex_Gthr", columns(), [])]))
        self.assertEqual((rows, summary["status"]), ([], "error"))
        self.assertIn("속성 표 없음", " ".join(notes))

    def test_the_table_decides_the_byte_order_of_a_time(self) -> None:
        """2022-12-18 08:21:44 read the wrong way round is 1982-04-06, so a plausible time does not prove the order."""
        stamp = next(
            value for value in range(133_158_253_040_000_000, 133_158_253_040_000_000 + 10_000_000)
            if 119_600_064_000_000_000 <= int.from_bytes(value.to_bytes(8, "little"), "big") < 157_469_184_000_000_000
        )
        for table, prefix, order in (("SystemIndex_PropertyStore", "4447-", "little"), ("SystemIndex_0A", "", "big")):
            with self.subTest(table=table):
                item = {"DocID": 1, f"{prefix}System_ItemUrl": "file:C:/a", f"{prefix}System_DateModified": stamp.to_bytes(8, order)}  # type: ignore[arg-type]
                [row], _summary, _notes = self.collect(ese_database([(table, columns(prefix), [item])]))
                self.assertTrue(row["modified_at"].startswith("2022-12-18T08:21:44"), row["modified_at"])

    def test_rows_lost_with_a_page_or_a_transaction_log_are_told(self) -> None:
        """The CFReDS 2015 index lost up to all of its 464 rows, cut or with zeroed pages, without a word, and is itself
        from a database that was not shut down cleanly."""
        dirty = ese_database([("SystemIndex_0A", columns(), [{"DocID": 1, "System_ItemUrl": "file:C:/a"}])])
        whole = clean(dirty)
        for data, count, words in (
            (whole, 1, ""), (dirty, 1, "트랜잭션 로그"), (whole[:-PAGE_SIZE], 0, "페이지 1개"), (whole[:-PAGE_SIZE] + bytes(PAGE_SIZE), 0, "페이지 1개"),
        ):
            with self.subTest(words=words, size=len(data)):
                rows, summary, notes = self.collect(data)
                self.assertEqual((len(rows), summary["status"]), (count, "partial" if words else "read"))
                self.assertIn(words, " ".join(notes))

    def test_a_partly_damaged_page_is_told_by_its_checksum(self) -> None:
        """With the last 512 bytes of ten pages zeroed the CFReDS 2015 index gave 239 of 464 rows and no word."""
        items = [{"DocID": number, "System_ItemUrl": f"file:C:/{number}.txt"} for number in range(1, 30)]
        whole = sealed(clean(ese_database([("SystemIndex_0A", columns(), items)])))
        start = len(whole) - PAGE_SIZE
        for damage, count, pages in (
            (None, 29, (0, 0)), ((PAGE_SIZE - 512, 512, 0), 1, (0, 1)), ((0, 4096, 0), 0, None), ((200, 100, 0), 29, (0, 1)),
            ((0, PAGE_SIZE, 0xFF), 0, None), ((60, 1, 0x41), 29, (0, 1)),
        ):
            with self.subTest(damage=damage):
                data = bytearray(whole)
                if damage:
                    offset, length, value = damage
                    data[start + offset : start + offset + length] = bytes([value]) * length
                found, summary, notes = self.collect(bytes(data))
                self.assertEqual(summary["status"], "partial" if damage else "read")
                self.assertLessEqual(len(found), count)
                self.assertEqual({row.get("page_checksum") for row in found}, {"page-checksum-mismatch" if damage else None} if found else set())
                if pages is not None:
                    self.assertEqual((summary["unreadable_pages"], summary["damaged_pages"]), pages)
                    self.assertEqual(any("읽지 못한 색인" in note and "페이지" in note for note in notes), False)
                    self.assertEqual(any("체크섬이 맞지 않음" in note for note in notes), bool(damage))
                else:
                    self.assertEqual(summary["unreadable_pages"] + summary["damaged_pages"], 1)

    def test_a_message_of_a_damaged_page_carries_the_mark(self) -> None:
        item = {"DocID": 1, "System_ItemUrl": "mapi15://{S-1-5-21-1}/kim@example.com/0/Inbox/x", "System_Subject": "plan of May"}
        data = bytearray(sealed(clean(ese_database([("SystemIndex_0A", columns(), [item])]))))
        data[data.rindex("May".encode("utf-16-le"))] ^= 1
        [row], summary, _notes = self.collect(bytes(data))
        self.assertEqual((row["subject"], row["page_checksum"], summary["damaged_pages"]), ("plan of Lay", "page-checksum-mismatch", 1))

    def test_a_damaged_page_is_counted_once_when_pages_are_released(self) -> None:
        """A large index is walked with few pages in memory, so its damaged pages are read more than once."""
        items = [{"DocID": number, "System_ItemUrl": f"file:C:/{number}.txt"} for number in range(1, 30)]
        data = bytearray(sealed(clean(ese_database([("SystemIndex_0A", columns(), items)]))))
        data[len(data) - PAGE_SIZE + 60] ^= 1
        with mock.patch.object(property_store, "MAX_CACHED_PAGES", 0):
            _rows, summary, _notes = self.collect(bytes(data))
        self.assertEqual((summary["unreadable_pages"], summary["damaged_pages"]), (0, 1))

    def test_a_long_text_from_a_damaged_page_marks_its_row(self) -> None:
        """Long texts lie on pages of their own; here the page of the record itself is whole."""
        text = "plan of May".encode("utf-16-le")
        names = ("SystemIndex_PropertyStore", "System_ItemUrl", "System_Search_AutoSummary")
        data = bytearray(sealed(clean(build_minimal_ese_database_with_lv(lv_chunks=[text], names=names, label=b"file:C:/a.txt")), 4096))
        [whole], _summary, _notes = self.collect(bytes(data))
        data[data.rindex("May".encode("utf-16-le"))] ^= 1
        [row], summary, _notes = self.collect(bytes(data))
        self.assertEqual((whole["body_excerpt"], "page_checksum" in whole), ("plan of May", False))
        self.assertEqual((row["body_excerpt"], row["page_checksum"], summary["damaged_pages"]), ("plan of Lay", "page-checksum-mismatch", 1))
        [(_node, _row, markers)] = EseDatabase(bytes(data)).iter_table_rows(EseDatabase(bytes(data)).tables[0])
        self.assertEqual(markers, ["page-checksum-mismatch"])

    def test_a_damaged_free_space_offset_does_not_cost_the_records(self) -> None:
        """One flipped bit in ibMicFree (page offset 32, ese.h PGHDR) leaves the records and the tag array as they were."""
        items = [{"DocID": number, "System_ItemUrl": f"file:C:/{number}.txt"} for number in range(1, 4)]
        whole = sealed(clean(ese_database([("SystemIndex_0A", columns(), items)])))
        for page, name in ((6, "table"), (5, "catalog")):
            with self.subTest(page=name):
                data = bytearray(whole)
                data[page * PAGE_SIZE + 33] ^= 0x40
                rows, summary, _notes = self.collect(bytes(data))
                self.assertEqual([row["item_path"] for row in rows], ["C:\\1.txt", "C:\\2.txt", "C:\\3.txt"])
                self.assertEqual({row.get("page_checksum") for row in rows}, {"page-checksum-mismatch" if name == "table" else None})
                self.assertEqual(summary["unreadable_pages"], 0)
        no_room = bytearray(whole)
        no_room[6 * PAGE_SIZE + 34 : 6 * PAGE_SIZE + 36] = b"\xff\x1f"
        rows, summary, _notes = self.collect(bytes(no_room))
        self.assertEqual((rows, summary["unreadable_pages"]), ([], 1))

    def test_a_damaged_catalog_page_was_read_but_is_not_a_complete_catalog(self) -> None:
        data = bytearray(sealed(clean(ese_database([("SystemIndex_0A", columns(), [])]))))
        data[5 * PAGE_SIZE + 24] ^= 1
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "Windows.edb"
            path.write_bytes(data)
            profile = probe_edb_native_catalog(path)
        self.assertEqual((profile["catalog_unreadable_pages"], profile["catalog_damaged_pages"]), ([], [4]))
        self.assertEqual((profile["catalog_status"], profile["table_count"]), ("incomplete", 1))

    def test_a_page_written_over_by_other_data_is_always_told(self) -> None:
        """Other data has the bit that says "this page has a checksum" clear every second time."""
        items = [{"DocID": number, "System_ItemUrl": f"file:C:/{number}.txt"} for number in range(1, 4)]
        whole = sealed(clean(ese_database([("SystemIndex_0A", columns(), items)])))
        other = random.Random(5)
        for _attempt in range(300):
            foreign = bytearray(other.randbytes(PAGE_SIZE))
            foreign[32:36] = b"\x10\x00\x04\x00"
            database = EseDatabase(whole[:-PAGE_SIZE] + bytes(foreign))
            self.assertEqual(list(database.iter_table_rows(database.tables[0])), [])
            self.assertEqual(database.page_failures, [(5, "page-structure-invalid")])
        two = sealed(clean(ese_database([("Other", columns(), items), ("SystemIndex_0A", columns(), items)])))
        rows, summary, _notes = self.collect(two[:-PAGE_SIZE] + two[-2 * PAGE_SIZE : -PAGE_SIZE])
        self.assertEqual((rows, summary["unreadable_pages"], summary["status"]), ([], 1, "partial"))

    def test_one_changed_bit_in_a_page_header_costs_no_record(self) -> None:
        items = [{"DocID": number, "System_ItemUrl": f"file:C:/{number}.txt"} for number in range(1, 20)]
        whole = sealed(clean(ese_database([("SystemIndex_0A", columns(), items)])))
        intact = EseDatabase(whole)
        expected = [bytes(node.data) for node in intact.page(5, intact.tables[0].objid).nodes()]
        for bit in range(8 * 8, 36 * 8):
            with self.subTest(offset=bit // 8, bit=bit % 8):
                data = bytearray(whole)
                data[len(data) - PAGE_SIZE + bit // 8] ^= 1 << bit % 8
                database = EseDatabase(bytes(data))
                page = database.page(5, database.tables[0].objid)
                self.assertEqual([bytes(node.data) for node in page.nodes()], expected)
                self.assertEqual(database.damaged_pages, {5})
        for flag in range(32):
            data = bytearray(whole)
            data[len(data) - PAGE_SIZE + 36 + flag // 8] ^= 1 << flag % 8
            database = EseDatabase(bytes(data))
            list(database.iter_table_rows(database.tables[0]))
            self.assertEqual(database.damaged_pages, {5})

    def test_pages_without_a_checksum_are_told(self) -> None:
        items = [{"DocID": 1, "System_ItemUrl": "file:C:/1.txt"}]
        old_format = clean(ese_database([("SystemIndex_0A", columns(), items)]))
        rows, summary, notes = self.collect(old_format)
        self.assertEqual((len(rows), summary["status"], summary["unchecked_pages"]), (1, "read", 2))
        self.assertTrue(any("페이지 2개에는 체크섬이 없음" in note for note in notes))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "Windows.edb"
            path.write_bytes(old_format)
            profile = probe_edb_native_catalog(path)
        self.assertEqual((profile["catalog_unchecked_pages"], profile["catalog_status"]), ([4], "complete"))
        too_full = bytearray(old_format)
        too_full[len(too_full) - PAGE_SIZE + 33] = 0x7F
        rows, summary, _notes = self.collect(bytes(too_full))
        self.assertEqual((rows, summary["status"], summary["unreadable_pages"]), ([], "partial", 1))
        mixed = bytearray(sealed(old_format))
        mixed[len(mixed) - PAGE_SIZE + 37] ^= 0x20
        mixed[len(mixed) - PAGE_SIZE + 60] ^= 1
        rows, summary, _notes = self.collect(bytes(mixed))
        self.assertEqual((len(rows), summary["status"], summary["unchecked_pages"]), (1, "partial", 1))
        _rows, summary, notes = self.collect(sealed(old_format))
        self.assertEqual((summary["unchecked_pages"], any("체크섬" in note for note in notes)), (0, False))

    def test_a_large_page_has_four_checksums(self) -> None:
        page = bytearray(range(256)) * 128
        page[36:40] = (0x2000).to_bytes(4, "little")
        stored = (0, 40, 48, 56)
        for index in (3, 2, 1, 0):
            quarter = page[index * 8192 + (0 if index else 8) : (index + 1) * 8192]
            page[stored[index] : stored[index] + 4] = xor(quarter, 7).to_bytes(4, "little")
        self.assertFalse(any(page_checksum_residual(7, bytes(page))))
        for offset in (100, 9000, 20000, 32767):
            changed = bytearray(page)
            changed[offset] ^= 1
            self.assertTrue(any(page_checksum_residual(7, bytes(changed))))
        self.assertTrue(any(page_checksum_residual(8, bytes(page))))


if __name__ == "__main__":
    unittest.main()

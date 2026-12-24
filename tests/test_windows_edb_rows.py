"""Rows of ``Windows.edb``: indexed files, visited pages and messages with their times and text."""

from __future__ import annotations

import functools
import gc
import operator
import struct
import tempfile
import unittest
import weakref
from pathlib import Path

from rapidtriage.artifacts.windows.ese_native.pages import page_checksum_matches
from rapidtriage.artifacts.windows.search_index import WindowsSearchIndexProvider
from tests.browser_cache_fixtures import PAGE_SIZE, ese_database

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


def sealed(data: bytes) -> bytes:
    """The database with the checksum of its format in every page."""
    pages = bytearray(data)
    for start in range(2 * PAGE_SIZE, len(pages), PAGE_SIZE):
        if any(pages[start : start + PAGE_SIZE]):
            flags = int.from_bytes(pages[start + 36 : start + 40], "little") | 0x2000
            pages[start + 36 : start + 40] = flags.to_bytes(4, "little")
            checksum = xor(pages[start + 8 : start + PAGE_SIZE], start // PAGE_SIZE - 1)
            pages[start : start + 4] = checksum.to_bytes(4, "little")
    return bytes(pages)


def columns(prefix: str = "") -> list[tuple[int, str, int, int, int]]:
    names = ["System_ItemPathDisplay", "System_ItemUrl", "Microsoft_IE_TargetUrl", "System_Search_Store", "System_Subject"]
    binary = ["System_DateModified", "System_Message_DateSent", "System_Size", "System_Search_AutoSummary"]
    listed = [(name, TEXT, 1200) for name in names] + [(name, BINARY, 0) for name in binary]
    return [(1, "DocID", 15, 8, 0)] + [
        (128 + index, f"{prefix}{name}", kind, 0, codepage) for index, (name, kind, codepage) in enumerate(listed)
    ]


class WindowsEdbRowTests(unittest.TestCase):
    def collect(self, data: bytes) -> tuple[list[dict], list[str]]:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ProgramData" / "Microsoft" / "Search" / "Data" / "Applications" / "Windows" / "Windows.edb"
            path.parent.mkdir(parents=True)
            path.write_bytes(data)
            provider = WindowsSearchIndexProvider()
            rows = [row.details for row in provider.collect(Path(folder)) if row.artifact_type == "windows-search-index-entry"]
        return rows, provider.collection_notes

    def test_windows_7_message_and_visited_page(self) -> None:
        """NIST CFReDS "Data Leakage Case", answers 44 and 45: two messages are left only in this index. Times are
        FILETIME with the most significant byte first."""
        runs = b"\x00" + bytes((3, 0)) + b"OK " + bytes((2, 0xAC)) + b"\x00\x01"
        message = {
            "DocID": 393, "System_ItemPathDisplay": "/kim@example.com/Sent Items/RE: plan", "System_Search_Store": "mapi15",
            "System_ItemUrl": "mapi15://{S-1-5-21-1}/kim@example.com/0/Sent Items/x", "System_Subject": "RE: plan",
            "System_DateModified": SENT.to_bytes(8, "big"), "System_Message_DateSent": SENT.to_bytes(8, "big"),
            "System_Size": (1_821_980).to_bytes(8, "big"), "System_Search_AutoSummary": masked(runs),
        }
        page = {
            "DocID": 394, "System_ItemPathDisplay": "http://a.example/", "System_ItemUrl": "iehistory://{S-1-5-21-1}/http://a.example",
            "Microsoft_IE_TargetUrl": "http://a.example/", "System_Search_Store": "iehistory",
            "System_DateModified": SENT.to_bytes(8, "big"), "System_Search_AutoSummary": masked(b"\x01caf\xe9"),
        }
        rows, notes = self.collect(clean(ese_database([("SystemIndex_0A", columns(), [message, page])])))
        self.assertEqual(notes, [])
        first, second = rows
        self.assertEqual((first["entry_id"], first["title"], first["store"]), ("393", "RE: plan", "mapi15"))
        self.assertEqual(first["raw"]["System_Message_DateSent"], "2015-03-23T19:19:22.086000+00:00")
        self.assertEqual((first["content_snippet"], first["size"]), ("OK \uac00\uac01", "1821980"))
        self.assertEqual((second["url"], second["modified_at"]), ("http://a.example/", "2015-03-23T19:19:22.086000+00:00"))
        self.assertEqual(second["content_snippet"], "caf\xe9")

    def test_numbered_columns_with_the_other_byte_order(self) -> None:
        row = {"DocID": 1, "4447-System_ItemPathDisplay": "C:\\plan.docx", "4447-System_DateModified": SENT.to_bytes(8, "little"),
               "4447-System_Size": (4096).to_bytes(8, "little")}
        rows, _notes = self.collect(ese_database([("SystemIndex_PropertyStore", columns("4447-"), [row])]))
        self.assertEqual(
            [(row["item_path"], row["modified_at"], row["size"]) for row in rows],
            [("C:\\plan.docx", "2015-03-23T19:19:22.086000+00:00", "4096")],
        )

    def test_a_database_without_the_property_table_says_that_no_row_was_read(self) -> None:
        rows, notes = self.collect(ese_database([("SystemIndex_Gthr", columns(), [])]))
        self.assertEqual(rows, [])
        self.assertIn("SystemIndex_PropertyStore", notes[0])

    def test_the_table_decides_the_byte_order_of_a_time(self) -> None:
        """2022-12-18 08:21:44 read the wrong way round is 1982-04-06. With both readings plausible the bytes stay visible."""
        stamp = next(
            value for value in range(133_158_253_040_000_000, 133_158_253_040_000_000 + 10_000_000)
            if 119_600_064_000_000_000 <= int.from_bytes(value.to_bytes(8, "little"), "big") < 157_469_184_000_000_000
        )
        for table, prefix, order in (("SystemIndex_PropertyStore", "4447-", "little"), ("SystemIndex_0A", "", "big")):
            with self.subTest(table=table):
                raw = stamp.to_bytes(8, order)  # type: ignore[arg-type]
                [row], _notes = self.collect(ese_database([(table, columns(prefix), [{"DocID": 1, f"{prefix}System_DateModified": raw}])]))
                self.assertTrue(row["modified_at"].startswith("2022-12-18T08:21:44"), row["modified_at"])
                self.assertEqual(row["raw_times"], {"System_DateModified": raw.hex()})
        [row], _notes = self.collect(ese_database([("SystemIndex_0A", columns(), [{"DocID": 1, "System_DateModified": SENT.to_bytes(8, "little")}])]))
        self.assertEqual((row["modified_at"], row["raw_times"]), ("", {"System_DateModified": SENT.to_bytes(8, "little").hex()}))

    def test_rows_lost_with_a_page_or_a_transaction_log_are_told(self) -> None:
        """The CFReDS 2015 index lost up to all of its 464 rows, cut or with zeroed pages, without a word, and is itself
        from a database that was not shut down cleanly."""
        dirty = ese_database([("SystemIndex_0A", columns(), [{"DocID": 1}])])
        whole, page = clean(dirty), 8192
        for data, count, words in (
            (whole, 1, None), (dirty, 1, "dirty"), (whole[:-page], 0, "페이지 1개"), (whole[:-page] + bytes(page), 0, "페이지 1개"),
        ):
            with self.subTest(words=words, size=len(data)):
                rows, notes = self.collect(data)
                self.assertEqual(len(rows), count)
                self.assertEqual(bool(notes), words is not None)
                self.assertIn(words or "", " ".join(notes))

    def test_a_partly_damaged_page_is_told_by_its_checksum(self) -> None:
        """With the last 512 bytes of ten pages zeroed the CFReDS 2015 index gave 239 of 464 rows and no word."""
        rows = [{"DocID": number, "System_ItemPathDisplay": f"C:\\{number}.txt"} for number in range(1, 30)]
        whole = sealed(clean(ese_database([("SystemIndex_0A", columns(), rows)])))
        start = len(whole) - PAGE_SIZE
        for damage, count in (
            (None, 29), ((PAGE_SIZE - 512, 512, 0), 1), ((0, 4096, 0), 0), ((200, 100, 0), 29), ((0, PAGE_SIZE, 0xFF), 0), ((60, 1, 0x41), 29),
        ):
            with self.subTest(damage=damage):
                data = bytearray(whole)
                if damage:
                    offset, length, value = damage
                    data[start + offset : start + offset + length] = bytes([value]) * length
                found, notes = self.collect(bytes(data))
                self.assertEqual(bool(notes), damage is not None)
                self.assertLessEqual(len(found), count)
                self.assertEqual({row.get("page_checksum") for row in found} - {None}, {"page-checksum-mismatch"} if damage and found else set())

    def test_a_large_page_has_four_checksums(self) -> None:
        page = bytearray(range(256)) * 128
        page[36:40] = (0x2000).to_bytes(4, "little")
        stored = (0, 40, 48, 56)
        for index in (3, 2, 1, 0):
            quarter = page[index * 8192 + (0 if index else 8) : (index + 1) * 8192]
            page[stored[index] : stored[index] + 4] = xor(quarter, 7).to_bytes(4, "little")
        self.assertTrue(page_checksum_matches(7, bytes(page)))
        for offset in (100, 9000, 20000, 32767):
            changed = bytearray(page)
            changed[offset] ^= 1
            self.assertFalse(page_checksum_matches(7, bytes(changed)))
        self.assertFalse(page_checksum_matches(8, bytes(page)))

    def test_rows_are_passed_on_and_not_kept(self) -> None:
        """An index of a used PC has hundreds of thousands of rows."""
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "Windows.edb").write_bytes(ese_database([("SystemIndex_0A", columns(), [{"DocID": n} for n in range(20)])]))
            kept, summary = [], None
            for record in WindowsSearchIndexProvider().collect(Path(folder)):
                kept.append(weakref.ref(record))
                summary = record.details
            del record
            gc.collect()
            self.assertEqual(sum(item() is not None for item in kept), 0)
        self.assertEqual(summary["entry_count"], 20)


if __name__ == "__main__":
    unittest.main()

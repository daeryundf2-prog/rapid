"""DestList entries of Jump Lists: property stores, damaged entries and stream names.

Layout: EricZimmerman/JumpList ``DestList.cs`` and ``DestListEntry.cs``; libyal dtformats "Jump lists format"
(entry number at 88, last modification at 100, pin status at 108, numbered streams are hexadecimal).
"""

from __future__ import annotations

import struct
import unittest
from datetime import datetime, timezone

from rapidtriage.artifacts.windows.recent_files import parse_destlist_metadata
from rapidtriage.artifacts.windows.recent_files.cfb import parse_ole_compound_streams
from rapidtriage.artifacts.windows.recent_files.destlist import (
    enrich_destinations_with_destlist_candidates,
)
from rapidtriage.artifacts.windows.recent_files.jumplist import (
    extract_jumplist_destinations,
    jumplist_entry_payloads,
)
from tests.test_parser_quality_prefetch_lnk import destlist_v3_entry
from tests.windows_artifact_fixtures import (
    build_minimal_lnk,
    build_minimal_ole_jumplist_streams,
)


def entry(number: int, *, property_store: bytes = b"") -> bytes:
    """One version 2+ entry: fixed part and path, then a u32 size and that many bytes of property store."""
    raw = destlist_v3_entry(
        number=number,
        host=b"host",
        path=f"C:\\d\\{number}.txt",
        modified=datetime(2024, 1, number, tzinfo=timezone.utc),
        pin=-1 if number % 2 else number,
        access_count=number,
    )
    return raw[:-4] + struct.pack("<I", len(property_store)) + property_store


def parse(entries: list[bytes], *, version: int = 6, declared: int | None = None, streams: tuple[str, ...] = ()) -> dict:
    header = struct.pack("<II", version, len(entries) if declared is None else declared).ljust(32, b"\0")
    data = header + b"".join(entries)
    sources = [{"name": "DestList", "path": "DestList", "index": 1, "size": len(data), "start_sector": 0, "data": data}]
    sources += [{"name": name, "path": name, "index": 2, "size": 0, "start_sector": 0, "data": b""} for name in streams]
    return parse_destlist_metadata(sources)


class DestListLayoutTests(unittest.TestCase):
    def test_extended_drive_and_share_paths_keep_the_shortcut_and_time(self) -> None:
        for path, target in (
            (r"C:\d\1.txt", r"\\?\C:\d\1.txt"),
            (r"\\?\UNC\server\share\d", r"\\server\share\d"),
        ):
            with self.subTest(target=target):
                entries = parse([entry(1)], streams=("1",))["destlist_entries_all"]
                entries[0].update(path=path, path_candidate=path)
                destinations = [{"stream_name": "1", "lnk_offset": 0, "target_path": target, "target_is_directory": True}]
                enrich_destinations_with_destlist_candidates(destinations, entries)
                self.assertIn("destlist_entry_citation", destinations[0])
                (row,) = jumplist_entry_payloads("jumplist-automatic", entries, destinations)
                self.assertEqual((row["target_path"], row["destlist_path"]), (target, path))
                self.assertTrue(row["timestamp"])
                self.assertTrue(row["target_is_directory"])

    def test_only_the_numbered_shortcut_can_supply_a_second_spelling(self) -> None:
        for recorded, target in (
            (r"Z:\영업\견적서.xlsx", r"\\nas\share\영업\견적서.xlsx"),
            (r"\\desktop\공유\a.hwp", r"C:\공유\a.hwp"),
            (r"C:\Users\HONGGI~1\Desktop\a.txt", r"C:\Users\honggildong\Desktop\a.txt"),
            (r"C:\d\Annual Report.xlsx", r"C:\d\ANNUAL~1.XLS"),
            (r"\\192.0.2.1\docs\a.hwp", r"\\nas\docs\a.hwp"),
        ):
            with self.subTest(recorded=recorded):
                entries = parse([entry(10)], streams=("A",))["destlist_entries_all"]
                entries[0].update(path=recorded, path_candidate=recorded)
                links = [{"stream_name": name, "lnk_offset": 0, "target_path": target} for name in ("A", "b")]
                enrich_destinations_with_destlist_candidates(links, entries)
                self.assertEqual(links[0]["destlist_path_candidate"], recorded)
                joined, other = jumplist_entry_payloads("jumplist-automatic", entries, links)
                self.assertEqual((joined["destlist_path"], joined["target_path"]), (recorded, target))
                self.assertTrue(joined["timestamp"])
                self.assertFalse(other["timestamp"])
                self.assertNotIn("destlist_path", other)

    def test_stream_number_does_not_give_another_file_the_open_time(self) -> None:
        entries = parse([entry(1)], streams=("1",))["destlist_entries_all"]
        for path in (r"C:\other\1.txt", r"\\server\share\1.txt", r"..\else\b.txt"):
            with self.subTest(path=path):
                destinations = [{"stream_name": "1", "lnk_offset": 0, "target_path": path}]
                enrich_destinations_with_destlist_candidates(destinations, entries)
                rows = jumplist_entry_payloads("jumplist-automatic", entries, destinations)
                self.assertEqual(len(rows), 2)
                opened, link = rows
                self.assertEqual((opened["destlist_path"], opened["timestamp"]), (r"C:\d\1.txt", "2024-01-01T00:00:00+00:00"))
                self.assertTrue(opened["destlist_path_conflict"])
                self.assertNotIn("target_path", opened)
                self.assertEqual((link["target_path"], link["timestamp"]), (path, ""))
                self.assertNotIn("destlist_entry_citation", destinations[0])
        same = [{"stream_name": "1", "lnk_offset": 0, "target_path": "c:/D/1.TXT"}]
        (joined,) = jumplist_entry_payloads("jumplist-automatic", entries, same)
        self.assertTrue(joined["timestamp"])

    def test_only_the_shortcut_at_the_stream_start_gets_the_destlist_time(self) -> None:
        first, second = (build_minimal_lnk(path, datetime(2023, 6, 1, tzinfo=timezone.utc))
                         for path in (r"C:\d\1.txt", r"C:\old\B.txt"))
        data = build_minimal_ole_jumplist_streams([
            ("DestList", struct.pack("<II", 3, 1).ljust(32, b"\0") + entry(1)), ("1", first + second),
        ])
        streams = parse_ole_compound_streams(data)
        entries = parse_destlist_metadata(streams)["destlist_entries_all"]
        destinations = extract_jumplist_destinations(data, streams)
        enrich_destinations_with_destlist_candidates(destinations, entries)
        self.assertEqual(destinations[0]["destlist_path_candidate"], r"C:\d\1.txt")
        self.assertNotIn("destlist_entry_citation", destinations[1])
        rows = jumplist_entry_payloads("jumplist-automatic", entries, destinations)
        self.assertEqual([(r["target_path"], r["lnk_offset"], r["timestamp"]) for r in rows], [
            (r"C:\d\1.txt", 0, "2024-01-01T00:00:00+00:00"), (r"C:\old\B.txt", len(first), ""),
        ])

    def test_entries_after_a_property_store_are_read(self) -> None:
        store = struct.pack("<I4s16sI", 28, b"1SPS", bytes(range(16)), 0) + bytes(4)
        for version in (2, 3, 4, 5, 6):
            with self.subTest(version=version):
                metadata = parse([entry(1, property_store=store), entry(2), entry(3, property_store=store)], version=version)
                self.assertEqual(metadata["destlist_layout_status"], f"decoded-destlist-v{version}")
                self.assertEqual(metadata["destlist_entry_coverage"], "complete")
                self.assertEqual(
                    [
                        (item["entry_number"], item["path"], item["last_modified_at"], item["pin_status"], item["access_count"], item["property_store_size"])
                        for item in metadata["destlist_entries_all"]
                    ],
                    [
                        (1, "C:\\d\\1.txt", "2024-01-01T00:00:00+00:00", -1, 1, 32),
                        (2, "C:\\d\\2.txt", "2024-01-02T00:00:00+00:00", 2, 2, 0),
                        (3, "C:\\d\\3.txt", "2024-01-03T00:00:00+00:00", -1, 3, 32),
                    ],
                )

    def test_a_damaged_entry_does_not_hide_the_entries_before_it(self) -> None:
        """DestList.cs keeps the entries it has read and stops at the one whose path runs past the stream."""
        damaged = bytearray(entry(3))
        struct.pack_into("<H", damaged, 0x80, 0x7000)
        metadata = parse([entry(1), entry(2), bytes(damaged), entry(4)])
        self.assertEqual([item["path"] for item in metadata["destlist_entries_all"]], ["C:\\d\\1.txt", "C:\\d\\2.txt"])
        self.assertEqual(
            (metadata["destlist_layout_status"], metadata["destlist_entry_coverage"], metadata["destlist_unparsed_entry_count"]),
            ("decoded-destlist-v6", "partial", 2),
        )

    def test_scanned_candidates_use_the_field_offsets_and_hexadecimal_stream_names(self) -> None:
        """A stream of an unknown version is only scanned; entry 16 is stream "10", entry 10 is stream "a"."""
        [candidate] = parse([entry(16)], version=0, streams=("10", "16"))["destlist_entry_candidates"]
        self.assertEqual((candidate["entry_id_candidate"], candidate["pin_status_candidate"]), (16, 16))
        self.assertEqual({item["stream_name_candidate"] for item in candidate["matched_lnk_stream_candidates"]}, {"10"})

    def test_multiple_offsets_in_one_legacy_candidate_are_one_link(self) -> None:
        matches = [{"field_offset": offset, "stream_name_candidate": "1"} for offset in (80, 100)]
        candidate = {"matched_lnk_stream_candidates": matches, "destlist_entry_citation": {"offsets": [80, 100]}}
        destinations = [{"stream_name": "1", "lnk_offset": 0}, {"stream_name": "1", "lnk_offset": 128}]
        enrich_destinations_with_destlist_candidates(destinations, [candidate])
        self.assertEqual(destinations[0]["destlist_entry_citation"], {"offsets": [80, 100]})
        self.assertNotIn("destlist_entry_citation", destinations[1])

    def test_ambiguous_stream_numbers_keep_links_and_entries_separate(self) -> None:
        for numbers, names in (((10, 10), ("A",)), ((10,), ("A", "a"))):
            with self.subTest(numbers=numbers, names=names):
                entries = parse([entry(n) for n in numbers], streams=names)["destlist_entries_all"]
                destinations = [{"stream_name": name, "lnk_offset": 0, "target_path": name} for name in names]
                enrich_destinations_with_destlist_candidates(destinations, entries)
                rows = jumplist_entry_payloads("jumplist-automatic", entries, destinations)
                self.assertTrue(all("destlist_entry_citation" not in d for d in destinations))
                self.assertEqual([r.get("target_path") for r in rows], [None] * len(numbers) + list(names))
                self.assertEqual([bool(r["timestamp"]) for r in rows], [True] * len(numbers) + [False] * len(names))


if __name__ == "__main__":
    unittest.main()

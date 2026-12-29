"""DestList entries of Jump Lists: property stores, damaged entries and stream names.

Layout: EricZimmerman/JumpList ``DestList.cs`` and ``DestListEntry.cs``; libyal dtformats "Jump lists format"
(entry number at 88, last modification at 100, pin status at 108, numbered streams are hexadecimal).
"""

from __future__ import annotations

import hashlib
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

    def test_bad_path_text_does_not_hide_fields_or_the_next_entry(self) -> None:
        for bad_char in (b"\0\0", b"\x00\xd8"):
            with self.subTest(bad_char=bad_char):
                middle = bytearray(entry(2, property_store=b"abc"))
                middle[0x82:0x84] = bad_char
                metadata = parse([entry(1), bytes(middle), entry(3)])
                rows = jumplist_entry_payloads("jumplist-automatic", metadata["destlist_entries_all"], [])
                self.assertEqual([r["destlist_path"] for r in rows], [r"C:\d\1.txt", "", r"C:\d\3.txt"])
                self.assertEqual(rows[1]["destlist_path_raw_hex"], middle[0x82:0x82 + len(r"C:\d\2.txt") * 2].hex())
                self.assertEqual([r["timestamp"] for r in rows], [f"2024-01-0{n}T00:00:00+00:00" for n in (1, 2, 3)])
                self.assertEqual((metadata["destlist_entry_coverage"], metadata["destlist_unparsed_entry_count"]), ("partial", 0))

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

    def test_scanned_candidates_are_not_decoded_entries(self) -> None:
        metadata = parse([entry(1)], version=0)
        self.assertEqual(
            tuple(metadata[f"destlist_{key}"] for key in ("entry_candidate_count", "parsed_entry_count", "unparsed_entry_count", "entry_coverage")),
            (1, 0, 1, "candidates-only"),
        )

    def test_zero_padding_is_no_entry(self) -> None:
        metadata = parse([entry(1), bytes(134)], declared=1)
        self.assertEqual((metadata["destlist_parsed_entry_count"], metadata["destlist_entry_coverage"]), (1, "complete"))
        self.assertEqual(parse([bytes(134)], declared=0)["destlist_parsed_entry_count"], 0)
        behind = parse([entry(1), entry(2)], declared=1)
        self.assertEqual(behind["destlist_parsed_entry_count"], 2, "a wrong count in the header hides no entry")

    def test_stream_name_is_found_in_any_case_and_kept_as_stored(self) -> None:
        link = build_minimal_lnk(r"C:\d\10.txt", datetime(2023, 6, 1, tzinfo=timezone.utc))
        data = build_minimal_ole_jumplist_streams([("DestList", struct.pack("<II", 3, 1).ljust(32, b"\0") + entry(10)), ("A", link)])
        streams = parse_ole_compound_streams(data)
        entries = parse_destlist_metadata(streams)["destlist_entries_all"]
        (row,) = jumplist_entry_payloads("jumplist-automatic", entries, extract_jumplist_destinations(data, streams))
        self.assertEqual((row["target_path"], row["lnk_stream_name"], row["lnk_stream_present"]), (r"C:\d\10.txt", "A", True))

    def test_link_found_without_its_stream_has_no_stream_hash(self) -> None:
        link = build_minimal_lnk(r"C:\d\1.txt", datetime(2023, 6, 1, tzinfo=timezone.utc))
        data = bytearray(build_minimal_ole_jumplist_streams([("1", link)]))
        struct.pack_into("<I", data, 0x30, 0xFFFFFFFE)
        streams = parse_ole_compound_streams(bytes(data))
        (row,) = jumplist_entry_payloads("jumplist-automatic", [], extract_jumplist_destinations(bytes(data), streams))
        self.assertEqual((row["target_path"], row["lnk_stream_sha256"]), (r"C:\d\1.txt", ""))
        found = bytes(data)[row["lnk_offset"] : row["lnk_offset"] + row["lnk_size"]]
        self.assertEqual(row["lnk_sha256"], hashlib.sha256(found).hexdigest())


if __name__ == "__main__":
    unittest.main()

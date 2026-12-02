"""$I30 / INDX directory index: allocated entries, slack (deleted) names, rejection reasons.

Fixtures are synthetic index buffers built with the same field layout the test
volume generator writes (``tests/ntfs_volume_gen._index_entry`` /
``_directory_index``); no real evidence file is involved.
"""

from __future__ import annotations

import datetime as dt
import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.filesystem import (
    build_indx_entry_record,
    collect_ntfs_indx_artifacts,
    is_native_indx_path,
)
from rapidtriage.core.ntfs_indx import (
    DEFAULT_INDEX_BUFFER_SIZE,
    NODE_HEADER_OFFSET,
    parse_indx_blob,
)
from rapidtriage.core.timeline import extract_artifact_events
from rapidtriage.core.triage_rules.catalog import load_catalog
from tests.ntfs_volume_gen import apply_usa, file_name_value, file_ref

SECTOR = 512
USA_OFFSET = 0x28
ENTRIES_OFFSET = 0x28  # relative to the node header at 0x18 -> entries start at 0x40
PARENT = file_ref(5, 5)  # the root directory


def filetime(moment: dt.datetime) -> int:
    return int((moment - dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)).total_seconds()) * 10_000_000


def times_at(year: int, month: int = 1, day: int = 1, hour: int = 0) -> tuple[int, int, int, int]:
    """Four distinct FILETIMEs (created, modified, MFT-modified, accessed)."""
    base = dt.datetime(year, month, day, hour, tzinfo=dt.timezone.utc)
    return (
        filetime(base),
        filetime(base + dt.timedelta(hours=1)),
        filetime(base + dt.timedelta(hours=2)),
        filetime(base + dt.timedelta(hours=3)),
    )


def index_entry(record: int, name: str, times: tuple[int, int, int, int], *, size: int = 4096) -> bytes:
    key = file_name_value(PARENT, name, 1, times, size=size)
    length = (0x10 + len(key) + 7) & ~7
    out = bytearray(length)
    struct.pack_into("<QHHHH", out, 0, file_ref(record), length, len(key), 0, 0)
    out[0x10 : 0x10 + len(key)] = key
    return bytes(out)


def end_entry() -> bytes:
    return struct.pack("<QHHHH", 0, 0x10, 0, 2, 0)


def index_buffer(
    allocated: list[bytes],
    slack: bytes = b"",
    *,
    vcn: int = 0,
    size: int = DEFAULT_INDEX_BUFFER_SIZE,
    fixups: bool = True,
) -> bytes:
    """One INDX buffer: ``allocated`` entries in the used area, ``slack`` bytes after it."""
    body = b"".join(allocated) + end_entry()
    buf = bytearray(size)
    buf[0:4] = b"INDX"
    struct.pack_into("<HHQQ", buf, 4, USA_OFFSET, size // SECTOR + 1, 0, vcn)
    struct.pack_into("<IIIB", buf, NODE_HEADER_OFFSET, ENTRIES_OFFSET, ENTRIES_OFFSET + len(body), size - NODE_HEADER_OFFSET, 0)
    start = NODE_HEADER_OFFSET + ENTRIES_OFFSET
    buf[start : start + len(body)] = body
    slack_at = start + len(body)
    buf[slack_at : slack_at + len(slack)] = slack
    if fixups:
        apply_usa(buf, USA_OFFSET)
    return bytes(buf)


ALPHA = times_at(2023, 5, 4)
BRAVO = times_at(2024, 6, 5)
DELETED = times_at(2025, 7, 6)


def standard_buffer(slack: bytes = b"") -> bytes:
    return index_buffer(
        [index_entry(64, "alpha.txt", ALPHA), index_entry(65, "bravo.docx", BRAVO)],
        slack or index_entry(66, "비밀계약서.hwp", DELETED, size=20480),
    )


class IndxParserTests(unittest.TestCase):
    def test_slack_entry_recovers_deleted_name_and_four_times(self) -> None:
        rows, scan = parse_indx_blob(standard_buffer())
        slack = [row for row in rows if row["entry_region"] == "slack"]
        self.assertEqual([row["file_name"] for row in slack], ["비밀계약서.hwp"])
        row = slack[0]
        self.assertEqual(row["created_at"], "2025-07-06T00:00:00+00:00")
        self.assertEqual(row["modified_at"], "2025-07-06T01:00:00+00:00")
        self.assertEqual(row["mft_modified_at"], "2025-07-06T02:00:00+00:00")
        self.assertEqual(row["accessed_at"], "2025-07-06T03:00:00+00:00")
        self.assertEqual(row["file_record_number"], 66)
        self.assertEqual(row["parent_record_number"], 5)
        self.assertEqual(row["file_size"], 20480)
        self.assertFalse(row["also_in_allocated"])
        self.assertTrue(row["usa_fixup_applied"])
        self.assertEqual(scan.slack_entries, 1)

    def test_allocated_entries_are_separate_from_slack(self) -> None:
        rows, scan = parse_indx_blob(standard_buffer())
        allocated = [row for row in rows if row["entry_region"] == "allocated"]
        self.assertEqual([row["file_name"] for row in allocated], ["alpha.txt", "bravo.docx"])
        self.assertEqual(allocated[0]["created_at"], "2023-05-04T00:00:00+00:00")
        self.assertEqual(scan.allocated_entries, 2)
        self.assertEqual(scan.buffers, 1)
        self.assertEqual(scan.index_buffer_size, DEFAULT_INDEX_BUFFER_SIZE)
        self.assertEqual(scan.index_buffer_size_basis, "node-header-allocated-size")

    def test_slack_copy_of_a_live_name_is_not_a_deletion(self) -> None:
        rows, _ = parse_indx_blob(standard_buffer(index_entry(64, "alpha.txt", ALPHA)))
        slack = [row for row in rows if row["entry_region"] == "slack"]
        self.assertEqual(len(slack), 1)
        self.assertTrue(slack[0]["also_in_allocated"])
        self.assertIn("name-also-allocated-in-same-node", slack[0]["warnings"])

    def test_slack_name_requires_same_record_and_sequence_to_match_live_entry(self) -> None:
        for record, sequence in ((88, 1), (64, 2)):
            with self.subTest(record=record, sequence=sequence):
                entry = bytearray(index_entry(record, "alpha.txt", DELETED))
                struct.pack_into("<Q", entry, 0, file_ref(record, sequence))
                rows, scan = parse_indx_blob(standard_buffer(bytes(entry)))
                slack = rows[-1]
                details = build_indx_entry_record(Path("sample.indx"), slack, 2, scan, {}, "demo").details
                self.assertFalse(slack["also_in_allocated"])
                self.assertEqual(details["recovery"]["candidate_kind"], "deleted-entry")
                self.assertIsNone(details["in_use"])

    def test_implausible_filetime_is_rejected_with_a_reason(self) -> None:
        broken = bytearray(index_entry(66, "ghost.txt", DELETED))
        struct.pack_into("<Q", broken, 0x10 + 8, 0x7FFF_FFFF_FFFF_FFFF)  # created: far future
        rows, scan = parse_indx_blob(standard_buffer(bytes(broken)))
        self.assertEqual([row["file_name"] for row in rows if row["entry_region"] == "slack"], [])
        self.assertIn("slack:filetime-implausible", scan.rejected_reasons)
        self.assertTrue(any(sample["reason"] == "slack:filetime-implausible" for sample in scan.rejected_samples))

    def test_control_characters_in_a_name_are_rejected(self) -> None:
        broken = bytearray(index_entry(66, "ghost.txt", DELETED))
        broken[0x10 + 0x42 : 0x10 + 0x44] = b"\x01\x00"  # first name character -> U+0001
        rows, scan = parse_indx_blob(standard_buffer(bytes(broken)))
        self.assertEqual([row for row in rows if row["entry_region"] == "slack"], [])
        self.assertIn("slack:name-control-characters", scan.rejected_reasons)

    def test_zero_parent_reference_produces_no_row(self) -> None:
        broken = bytearray(index_entry(66, "ghost.txt", DELETED))
        struct.pack_into("<Q", broken, 0x10, 0)  # parent reference -> record 0 ($MFT)
        rows, scan = parse_indx_blob(standard_buffer(bytes(broken)))
        self.assertEqual([row for row in rows if row["entry_region"] == "slack"], [])
        self.assertEqual(scan.slack_entries, 0)

    def test_name_claiming_more_bytes_than_the_node_has_is_rejected(self) -> None:
        entry = bytearray(index_entry(66, "ghost.txt", DELETED))
        entry[0x10 + 64] = 0xFF  # 255 characters: runs past the end of the index buffer
        buffer = bytearray(index_buffer([index_entry(64, "alpha.txt", ALPHA)], fixups=False))
        buffer[len(buffer) - len(entry) :] = entry  # at the very tail of the node
        apply_usa(buffer, USA_OFFSET)
        rows, scan = parse_indx_blob(bytes(buffer))
        self.assertEqual([row for row in rows if row["entry_region"] == "slack"], [])
        self.assertIn("slack:name-past-end-of-buffer", scan.rejected_reasons)

    def test_absurd_name_length_leaves_a_reason_and_no_row(self) -> None:
        broken = bytearray(index_entry(66, "ghost.txt", DELETED))
        broken[0x10 + 64] = 0xFF  # 255 characters: the name runs into zeroed slack
        broken.extend(b"\x00" * 8)
        rows, scan = parse_indx_blob(standard_buffer(bytes(broken)))
        self.assertEqual([row for row in rows if row["entry_region"] == "slack"], [])
        self.assertIn("slack:name-control-characters", scan.rejected_reasons)

    def test_failed_fixups_still_parse_but_flag_every_row(self) -> None:
        buffer = bytearray(standard_buffer())
        buffer[SECTOR - 2 : SECTOR] = b"\xaa\xbb"  # sector trailer no longer the update sequence number
        rows, scan = parse_indx_blob(bytes(buffer))
        self.assertEqual(scan.fixup_failed_buffers, 1)
        self.assertTrue(rows)
        for row in rows:
            self.assertFalse(row["usa_fixup_applied"])
            self.assertTrue(any(str(warning).startswith("usa-fixup-failed") for warning in row["warnings"]))

    def test_implausible_node_header_carves_the_whole_node(self) -> None:
        buffer = bytearray(index_buffer([index_entry(64, "alpha.txt", ALPHA)], fixups=False))
        struct.pack_into("<I", buffer, NODE_HEADER_OFFSET + 4, 0xFFFF)  # used length past the buffer
        apply_usa(buffer, USA_OFFSET)
        rows, scan = parse_indx_blob(bytes(buffer))
        self.assertEqual(scan.malformed_buffers, 1)
        self.assertEqual([row["file_name"] for row in rows], ["alpha.txt"])
        self.assertEqual(rows[0]["entry_region"], "slack")
        self.assertTrue(any("index-node-header-implausible" in str(w) for w in rows[0]["warnings"]))

    def test_multiple_buffers_keep_their_vcn_and_offsets(self) -> None:
        blob = standard_buffer() + index_buffer([index_entry(70, "charlie.pdf", ALPHA)], vcn=1)
        rows, scan = parse_indx_blob(blob)
        self.assertEqual(scan.buffers, 2)
        charlie = [row for row in rows if row["file_name"] == "charlie.pdf"][0]
        self.assertEqual(charlie["index_buffer_vcn"], 1)
        self.assertEqual(charlie["buffer_offset"], DEFAULT_INDEX_BUFFER_SIZE)
        self.assertGreater(charlie["entry_offset"], DEFAULT_INDEX_BUFFER_SIZE)

    def test_entry_cap_is_disclosed(self) -> None:
        rows, scan = parse_indx_blob(standard_buffer())
        self.assertFalse(scan.entry_cap_reached)
        summary = scan.summary()
        self.assertFalse(summary["scan_truncated"])
        self.assertEqual(summary["allocated_entry_count"], 2)
        self.assertEqual(summary["slack_entry_count"], 1)

    def test_truncated_read_is_disclosed(self) -> None:
        _rows, scan = parse_indx_blob(standard_buffer(), source_size=DEFAULT_INDEX_BUFFER_SIZE * 4)
        self.assertTrue(scan.summary()["scan_truncated"])


class IndxCollectorTests(unittest.TestCase):
    def test_path_detection(self) -> None:
        self.assertTrue(is_native_indx_path(Path("/evidence/Users/$I30")))
        self.assertTrue(is_native_indx_path(Path("/evidence/Users_$I30")))
        self.assertTrue(is_native_indx_path(Path("/evidence/Users.$i30")))
        self.assertTrue(is_native_indx_path(Path("/evidence/dump.indx")))
        self.assertFalse(is_native_indx_path(Path("/evidence/$MFT")))

    def test_collector_yields_inventory_and_entry_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Users_$I30").write_bytes(standard_buffer())
            records = list(collect_ntfs_indx_artifacts(root))
        types = [record.artifact_type for record in records]
        self.assertEqual(types.count("indx-file"), 1)
        self.assertEqual(types.count("indx-slack-entry"), 1)
        self.assertEqual(types.count("indx-allocated-entry"), 2)

        slack = [record for record in records if record.artifact_type == "indx-slack-entry"][0]
        details = slack.details
        self.assertEqual(details["file_name"], "비밀계약서.hwp")
        self.assertEqual(details["file_path"], "Users\\비밀계약서.hwp")
        self.assertTrue(details["deleted_hint"])
        self.assertEqual(details["fn_created_at"], "2025-07-06T00:00:00+00:00")
        self.assertEqual(details["fn_modified_at"], "2025-07-06T01:00:00+00:00")
        self.assertEqual(details["fn_mft_modified_at"], "2025-07-06T02:00:00+00:00")
        self.assertEqual(details["fn_accessed_at"], "2025-07-06T03:00:00+00:00")
        self.assertEqual(details["timestamp"], details["fn_modified_at"])
        self.assertEqual(details["parent_reference"], str(PARENT))
        self.assertEqual(details["recovery"]["candidate_kind"], "deleted-entry")
        self.assertEqual(details["artifact_family"], "indx")

        allocated = [record for record in records if record.artifact_type == "indx-allocated-entry"][0]
        self.assertFalse(allocated.details["deleted_hint"])
        self.assertEqual(allocated.details["recovery"]["candidate_kind"], "existing")

        inventory = [record for record in records if record.artifact_type == "indx-file"][0]
        self.assertEqual(inventory.details["slack_entry_count"], 1)
        self.assertEqual(inventory.details["allocated_entry_count"], 2)
        self.assertFalse(inventory.details["scan_truncated"])

    def test_collector_reports_a_file_without_indx_buffers(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "$I30").write_bytes(b"\x00" * 4096)
            records = list(collect_ntfs_indx_artifacts(root))
        self.assertEqual([record.artifact_type for record in records], ["indx-file"])
        self.assertEqual(records[0].details["coverage_status"], "no-indx-signature")

    def test_rejected_candidates_are_counted_on_the_inventory_row(self) -> None:
        broken = bytearray(index_entry(66, "ghost.txt", DELETED))
        struct.pack_into("<Q", broken, 0x10 + 8, 0x7FFF_FFFF_FFFF_FFFF)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Docs_$I30").write_bytes(standard_buffer(bytes(broken)))
            records = list(collect_ntfs_indx_artifacts(root))
        inventory = [record for record in records if record.artifact_type == "indx-file"][0]
        self.assertEqual(inventory.details["slack_entry_count"], 0)
        self.assertIn("slack:filetime-implausible", inventory.details["rejected_candidate_reasons"])
        self.assertTrue(inventory.details["rejected_candidate_samples"])

    def test_slack_entry_reaches_the_timeline_and_the_catalogue(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Users_$I30").write_bytes(standard_buffer())
            records = list(collect_ntfs_indx_artifacts(root))
            slack = [record for record in records if record.artifact_type == "indx-slack-entry"][0]
            payload = {
                "kind": "windows-filesystem",
                "artifacts": [
                    {"artifact_type": slack.artifact_type, "path": slack.path, "details": slack.details}
                ],
            }
            events = extract_artifact_events(payload, root / "artifacts-windows-filesystem.json")
        self.assertEqual(
            sorted(event["timestamp_kind"] for event in events),
            ["fn-accessed", "fn-created", "fn-mft-modified", "fn-modified"],
        )
        self.assertEqual(load_catalog().family_for("indx-slack-entry"), "indx")
        self.assertEqual(load_catalog().family_for("indx-allocated-entry"), "indx")


if __name__ == "__main__":
    unittest.main()

"""EVTX rows of a log whose header or records declare more than the file holds."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.eventlog import WindowsEventLogProvider
from tests.evtx_engine_corpus import (
    BASE_TIME,
    CHUNK_SIZE,
    Chunk,
    Event,
    add_event,
    file_bytes,
    filetime,
    wstr,
)

CREATED = filetime(BASE_TIME)


def chunk(record_id: int) -> bytes:
    writer = Chunk()
    assert add_event(writer, Event(record_id, CREATED, data=[("K", wstr("v"))]))
    return writer.finish()


def collect(blob: bytes) -> dict[str, list[dict[str, object]]]:
    rows: dict[str, list[dict[str, object]]] = {}
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp, "Windows/System32/winevt/Logs/events.evtx")
        log.parent.mkdir(parents=True)
        log.write_bytes(blob)
        for record in WindowsEventLogProvider(structure_rows=True).collect(Path(tmp)):
            rows.setdefault(record.artifact_type, []).append(record.details)
    return rows


class DeclaredBoundsTests(unittest.TestCase):
    def test_chunk_count_has_four_bytes(self) -> None:
        for declared in (65_536, 0xFFFF_FFFF):
            blob = bytearray(file_bytes([chunk(7)]))
            struct.pack_into("<I", blob, 42, declared)
            rows = collect(bytes(blob))
            (event,), (log,) = rows["eventlog-event"], rows["eventlog-file"]
            self.assertEqual(event["evtx_record_state"], "live")
            self.assertEqual(log["native_declared_chunk_count"], declared)
            self.assertEqual(log["native_missing_declared_chunk_count"], declared - 1)
            self.assertEqual(log["native_first_missing_chunk_index"], 1)

    def test_record_does_not_take_bytes_of_the_next_chunk(self) -> None:
        gap = bytearray(CHUNK_SIZE)
        struct.pack_into("<4sIQQ", gap, CHUNK_SIZE - 32, b"**\0\0", 64, 77, CREATED)
        rows = collect(file_bytes([bytes(gap), chunk(78)]))
        self.assertEqual([event["record_id"] for event in rows["eventlog-event"]], ["78"])
        (candidate,) = rows["eventlog-record-candidate"]
        self.assertIn("record-extends-past-chunk", str(candidate))

    def test_record_that_fits_the_last_bytes_of_a_slot_is_an_event(self) -> None:
        gap = bytearray(CHUNK_SIZE)
        struct.pack_into("<4sIQQ", gap, CHUNK_SIZE - 64, b"**\0\0", 64, 77, CREATED)
        rows = collect(file_bytes([bytes(gap), chunk(78)]))
        self.assertEqual([event["record_id"] for event in rows["eventlog-event"]], ["77", "78"])

    def test_shifted_log_loses_no_intact_record(self) -> None:
        """Bytes put into a log move its chunks off the 64 KiB slots; a record that crosses one is still whole."""
        writers = [Chunk() for _ in range(3)]
        number = 1
        for writer in writers:
            while add_event(writer, Event(number, CREATED, data=[("K", wstr("v" * 200))])):
                number += 1
        good = file_bytes([writer.finish() for writer in writers])
        for added, follows in ((512, bytes(4)), (4096, b"**\0\0")):
            shifted = bytearray(good[:4096] + bytes(added) + good[4096:])
            with self.subTest(added=added):
                self.assertEqual([int(row["record_id"]) for row in collect(bytes(shifted))["eventlog-event"]], list(range(1, number)))
            # WHY: the size at the end of a record is damaged: the bytes behind it still show where it ends.
            crossing = shifted.rfind(b"**\0\0", 0, 4096 + CHUNK_SIZE)
            size = struct.unpack_from("<I", shifted, crossing + 4)[0]
            self.assertGreater(crossing + size, 4096 + CHUNK_SIZE)
            shifted[crossing + size - 4] ^= 0xFF
            with self.subTest(added=added, trailer="damaged"):
                self.assertEqual(bytes(shifted[crossing + size : crossing + size + 4]), follows)
                found = [int(row["record_id"]) for row in collect(bytes(shifted))["eventlog-event"]]
                self.assertEqual(found, list(range(1, number)))

    def test_documented_chunk_header_size_is_no_warning(self) -> None:
        (row,) = collect(file_bytes([chunk(1)]))["eventlog-chunk"]
        self.assertTrue(row["evtx_chunk_integrity"]["structure_plausible"])
        self.assertEqual(row["risk_score"], 0)


if __name__ == "__main__":
    unittest.main()

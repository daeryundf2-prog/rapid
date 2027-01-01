"""Hunt 8 (memory and network) regressions. Synthetic inputs only."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events


def timeline_times(record) -> list[tuple[str, str]]:
    return [(event["timestamp"], event["timestamp_kind"]) for event in iter_artifact_detail_events(record.artifact_type, record.details)]


class MinidumpStreamPastEndTests(unittest.TestCase):
    """HM-03: a stream that points past the end of the file costs that stream only."""

    def test_header_time_and_pid_survive_an_exception_stream_past_eof(self) -> None:
        import struct

        from rapidtriage.artifacts.memory.dump_record import (
            collect_memory_dump_indicators,
        )

        streams = [(15, 24, 0x40), (6, 168, 0x10000)]
        data = bytearray(struct.pack("<4sIIIIIQ", b"MDMP", 0xA793, len(streams), 0x20, 0, 1_700_000_000, 0))
        for kind, size, rva in streams:
            data += struct.pack("<III", kind, size, rva)
        data += b"\0" * (0x40 - len(data))
        data += struct.pack("<IIIIII", 24, 0x3, 4242, 1_699_990_000, 1, 2)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.dmp"
            path.write_bytes(bytes(data))
            record = collect_memory_dump_indicators(path)
        details = record.details
        self.assertEqual((details["dump_time"], details["pid"]), ("2023-11-14T22:13:20+00:00", 4242))
        self.assertEqual(details["minidump"]["unreadable_streams"], [{"type": 6, "name": "Exception", "rva": 0x10000, "size": 168}])
        self.assertNotIn("exception", details["minidump"])
        self.assertIn("minidump-stream-unreadable", details["risk_flags"])
        self.assertIn("2023-11-14T22:13:20+00:00", [time for time, _kind in timeline_times(record)])


if __name__ == "__main__":
    unittest.main()

"""Hunt 8 (memory and network) review regressions. Synthetic inputs only."""

from __future__ import annotations

import unittest


def minidump(streams: list[tuple[int, int, int]], body: bytes) -> bytes:
    """An MDMP header and stream directory ``(type, size, rva)`` followed by ``body`` at 0x40."""
    import struct

    data = bytearray(struct.pack("<4sIIIIIQ", b"MDMP", 0xA793, len(streams), 0x20, 0, 1_700_000_000, 0))
    for kind, size, rva in streams:
        data += struct.pack("<III", kind, size, rva)
    data += b"\0" * (0x40 - len(data))
    return bytes(data + body)


class MinidumpPartialStreamTests(unittest.TestCase):
    """R-6: a MiscInfo stream past the end and a module list cut by the end are named in unreadable_streams."""

    def test_misc_info_past_the_end(self) -> None:
        from rapidtriage.artifacts.memory.minidump import parse_minidump_bytes

        result = parse_minidump_bytes(minidump([(15, 1364, 0x10000), (6, 168, 0x20000)], b"\0" * 100))
        self.assertNotIn("misc_info", result)
        self.assertEqual([stream["name"] for stream in result["unreadable_streams"]], ["MiscInfo", "Exception"])

    def test_misc_info_read_in_part(self) -> None:
        import struct

        from rapidtriage.artifacts.memory.minidump import parse_minidump_bytes

        result = parse_minidump_bytes(minidump([(15, 1364, 0x40)], struct.pack("<IIIIII", 1364, 0x3, 4242, 1_699_990_000, 1, 2)))
        self.assertEqual(result["misc_info"]["process_id"], 4242)
        self.assertEqual(result["unreadable_streams"], [{"type": 15, "name": "MiscInfo", "rva": 0x40, "size": 1364, "available_bytes": 24}])

    def test_module_list_cut_by_the_end(self) -> None:
        import struct

        from rapidtriage.artifacts.memory.minidump import parse_minidump_bytes

        module = struct.pack("<QIIII", 0x400000, 0x1000, 0, 0, 0) + b"\0" * (108 - 24)
        result = parse_minidump_bytes(minidump([(4, 4 + 3 * 108, 0x40)], struct.pack("<I", 3) + module * 2 + b"\0" * 10))
        self.assertEqual(result["module_count"], 2)
        (entry,) = result["unreadable_streams"]
        self.assertEqual((entry["name"], entry["read_count"], entry["stated_count"]), ("ModuleList", 2, 3))


if __name__ == "__main__":
    unittest.main()

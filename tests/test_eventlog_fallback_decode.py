"""Records the chunk decoder rejects: token scan plus the chunk's own template definition."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.eventlog import (
    collect_native_evtx_events,
    parse_native_evtx_binxml,
)
from rapidtriage.artifacts.windows.eventlog.indicators import (
    native_evtx_promoted_fields,
)
from tests.evtx_engine_corpus import (
    BASE_TIME,
    CHUNK_SIZE,
    CharRef,
    file_bytes,
    filetime,
    undecodable_chunk,
)

WHEN = filetime(BASE_TIME)


def event_details(blob: bytes) -> list[dict[str, object]]:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "Application.evtx"
        path.write_bytes(blob)
        return [row.details for row in collect_native_evtx_events(path, structure_rows=False)]


class TemplateCacheScopeTests(unittest.TestCase):
    def test_template_at_the_same_offset_of_another_chunk_is_not_reused(self) -> None:
        first, second, third = (
            undecodable_chunk(record_id, WHEN, channel) for record_id, channel in ((1, "Alpha"), (2, "Bravo"), (3, "Delta"))
        )
        without_header = bytes(8)
        layouts = {
            "chunks": [first, second, third],
            "slot without a chunk header first": [without_header + first[8:], second, third],
            "slot without a chunk header between": [first, without_header + second[8:], third],
        }
        for layout, chunks in layouts.items():
            with self.subTest(layout=layout):
                self.assertTrue(all(len(chunk) == CHUNK_SIZE for chunk in chunks))
                rows = event_details(file_bytes(chunks))
                self.assertEqual({row["evtx_decoder_version"] for row in rows}, {"legacy-token-scan"})
                self.assertEqual(
                    [(row["record_id"], row["channel"]) for row in rows], [("1", "Alpha"), ("2", "Bravo"), ("3", "Delta")]
                )


class UnsupportedTokenProfileTests(unittest.TestCase):
    def assert_unsupported(self, row: dict[str, object], names: list[str], warning: str) -> None:
        profile = row["evtx_binxml_grammar_coverage_profile"]
        self.assertEqual((profile["unsupported_token_names"], profile["unsupported_token_count"]), (names, len(names)))
        self.assertIn(warning, profile["warnings"])
        self.assertIn("full-binxml-object-model-not-implemented", profile["commercial_blockers"])
        satisfied = row["core_accuracy_gates"][0]["satisfied_checks"]
        self.assertNotIn("known BinXML token coverage", satisfied)
        self.assertIn("unsupported grammar warning coverage", satisfied)

    def test_token_that_stops_the_template_definition_walk(self) -> None:
        (row,) = event_details(file_bytes([undecodable_chunk(1, WHEN, "Alpha", CharRef(0x41))]))
        (warning,) = row["evtx_system_decode"]["warnings"]
        self.assertRegex(warning, r"^definition-unsupported-token:0x08@\d+$")
        self.assert_unsupported(row, ["UnknownToken0x08"], warning)

    def test_template_instance_token_inside_a_template_body(self) -> None:
        body = b"\x0f\x01\x01\x00\x0c\x00"
        payload = b"\x0f\x01\x01\x00\x0c\xb0" + bytes(16) + struct.pack("<I", len(body)) + body + struct.pack("<I", 0) + b"\x00"
        size = 24 + len(payload) + 4
        record = struct.pack("<4sIQQ", b"**\0\0", size, 9, WHEN) + payload + struct.pack("<I", size)
        (row,) = event_details(file_bytes([]) + record)
        self.assert_unsupported(row, ["UnknownToken0x0c"], "unsupported-template-token:0x0c@4")


class EmptyEventDataTests(unittest.TestCase):
    def test_empty_value_keeps_its_place_in_the_sequence(self) -> None:
        """A message's %n counts the event's values, so an empty one cannot be left out of the sequence."""
        fields = [
            {"element_path": "Event/EventData/Data/@Name", "text": "Domain"},
            {"element_path": "Event/EventData/Data", "text": ""},
            {"element_path": "Event/EventData/Data/@Name", "text": "User"},
            {"element_path": "Event/EventData/Data", "text": "kim"},
        ]
        promoted = native_evtx_promoted_fields({"value_fields": fields})
        self.assertEqual([(row["name"], row["value"]) for row in promoted["event_data_sequence"]], [("Domain", ""), ("User", "kim")])
        self.assertEqual(promoted["event_data_fields"], {"User": "kim"})


if __name__ == "__main__":
    unittest.main()

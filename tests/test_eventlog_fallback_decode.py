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


class StartElementLayoutTests(unittest.TestCase):
    """MS-EVEN6 2.2.12: StartElement = token [DependencyId] ElementByteLength Name [AttributeListByteLength 1*Attribute]."""

    # WHY: bytes of the format's own example, MS-EVEN6 4.7 "Simple BinXml Example".
    SIMPLE_EXAMPLE = bytes.fromhex(
        "0f 01 01 00 01 f2 00 00 00 ba 0c 05 00 45 00 76 00 65 00 6e 00 74 00 00 00 02 01 22 00 00 00 b5"
        "79 08 00 45 00 6c 00 65 00 6d 00 65 00 6e 00 74 00 31 00 00 00 02 05 01 03 00 61 00 62 00 63 00"
        "04 01 44 00 00 00 b6 79 08 00 45 00 6c 00 65 00 6d 00 65 00 6e 00 74 00 32 00 00 00 02 45 01 05"
        "00 20 00 64 00 65 00 66 00 20 00 49 24 fb 03 00 61 00 6d 00 70 00 00 00 48 3c 00 05 01 05 00 20"
        "00 67 00 68 00 69 00 20 00 04 41 6b 00 00 00 b7 79 08 00 45 00 6c 00 65 00 6d 00 65 00 6e 00 74"
        "00 33 00 00 00 50 00 00 00 46 90 d8 05 00 41 00 74 00 74 00 72 00 41 00 00 00 05 01 03 00 61 00"
        "62 00 63 00 06 91 d8 05 00 41 00 74 00 74 00 72 00 42 00 00 00 45 01 03 00 64 00 65 00 66 00 49"
        "24 fb 03 00 61 00 6d 00 70 00 00 00 48 3c 00 05 01 03 00 67 00 68 00 69 00 03 04 00"
    )

    @staticmethod
    def name(text: str) -> bytes:
        return struct.pack("<HH", 0, len(text)) + text.encode("utf-16le") + b"\0\0"

    @staticmethod
    def value(text: str) -> bytes:
        return b"\x05\x01" + struct.pack("<H", len(text)) + text.encode("utf-16le")

    def test_example_without_a_template_has_no_dependency_id(self) -> None:
        parsed = parse_native_evtx_binxml(self.SIMPLE_EXAMPLE)
        self.assertEqual(
            [(item["path"], item["dependency_id"], item["byte_length"], item["has_attribute_list"]) for item in parsed["elements"]],
            [
                ("Event", None, 0xF2, False),
                ("Event/Element1", None, 0x22, False),
                ("Event/Element2", None, 0x44, False),
                ("Event/Element3", None, 0x6B, True),
            ],
        )
        fields = parsed["value_field_map"]
        self.assertEqual((fields["Event/Element1"], fields["Event/Element3/@AttrA"]), (["abc"], ["abc"]))
        self.assertEqual(parsed["warnings"], [])

    def test_attribute_list_length_is_not_a_token(self) -> None:
        attribute = b"\x06" + self.name("Name") + self.value("PROV")
        no_dependency = b"\xff\xff\0\0\0\0"
        provider = b"\x41" + no_dependency + self.name("Provider") + struct.pack("<I", len(attribute))
        event = b"\x0f\x01\x01\0\x01" + no_dependency + self.name("Event") + b"\x02" + provider
        event_id = b"\x01" + no_dependency + self.name("EventID") + b"\x02" + self.value("4104") + b"\x04"
        parsed = parse_native_evtx_binxml(event + attribute + b"\x03" + event_id + b"\x04\0")
        self.assertEqual(parsed["value_field_map"], {"Event/Provider/@Name": ["PROV"], "Event/EventID": ["4104"]})
        self.assertEqual(parsed["elements"][0]["dependency_id"], 0xFFFF)
        self.assertEqual(parse_native_evtx_binxml(event[:-2])["warnings"], [f"truncated-attribute-list:{len(event) - len(provider)}"])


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

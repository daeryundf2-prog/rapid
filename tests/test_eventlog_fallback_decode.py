"""Records the chunk decoder rejects: token scan plus the chunk's own template definition."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.eventlog import (
    EvtxChunkDecoder,
    collect_native_evtx_events,
    parse_native_evtx_binxml,
)
from rapidtriage.artifacts.windows.eventlog.indicators import (
    native_evtx_promoted_fields,
)
from rapidtriage.core.timeline.detail_events import eventlog_detail_event
from tests.evtx_engine_corpus import (
    BASE_TIME,
    CHUNK_SIZE,
    CharRef,
    Chunk,
    Event,
    Sub,
    add_event,
    add_slack_event,
    el,
    file_bytes,
    filetime,
    undecodable_chunk,
)

WHEN = filetime(BASE_TIME)
EXAMPLES = Path(__file__).parent / "fixtures" / "evtx"


def specification_example(name: str) -> bytes:
    """Bytes printed in MS-EVEN6 4.7 "Simple BinXml Example" and 4.8 "BinXml Example Using Templates"."""
    return bytes.fromhex((EXAMPLES / f"ms-even6-{name}.hex").read_text(encoding="ascii"))


def event_details(blob: bytes) -> list[dict[str, object]]:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "Application.evtx"
        path.write_bytes(blob)
        return [row.details for row in collect_native_evtx_events(path, structure_rows=False)]


class DamagedFileHeaderTests(unittest.TestCase):
    def test_slack_has_the_activity_of_its_containing_chunk(self) -> None:
        chunks = []
        for number in range(1, 11):
            chunk = Chunk()
            self.assertTrue(add_event(chunk, Event(number, WHEN)))
            self.assertTrue(add_slack_event(chunk, Event(100 + number, WHEN)))
            chunks.append(chunk.finish())
        for count in (5, 10):
            rows = event_details(file_bytes(chunks, declared_chunks=count))
            self.assertEqual(len(rows), 20)
            for number, (record, slack) in enumerate(zip(rows[::2], rows[1::2]), 1):
                self.assertEqual(record["record_id"], str(number))
                self.assertEqual(slack["record_id"], str(100 + number))
                self.assertEqual(slack["evtx_record_state"], "slack-recovered")
                self.assertIs(record["evtx_chunk_active"], number <= count)
                self.assertIs(slack["evtx_chunk_active"], number <= count)

    def test_corrupt_signature_and_overlong_record_preserve_unknown_activity(self) -> None:
        chunk = Chunk()
        for number in (1, 2, 3):
            self.assertTrue(add_event(chunk, Event(number, WHEN)))
        blob = bytearray(file_bytes([chunk.finish()]))
        blob[0] ^= 1
        first = 4096 + 512
        size, = struct.unpack_from("<I", blob, first + 4)
        struct.pack_into("<I", blob, first + 4, size + 1)

        rows = event_details(bytes(blob))
        self.assertEqual([row["record_id"] for row in rows], ["1", "2", "3"])
        self.assertEqual(rows[1]["evtx_record_offset"], first + size)
        self.assertFalse(rows[0]["evtx_record_integrity"]["declared_size_valid"])
        for row in rows:
            self.assertIsNone(row["evtx_chunk_active"])
            self.assertEqual(row["evtx_record_state"], "chunk-activity-unknown")

    def test_aligned_chunks_survive_without_claiming_the_records_are_live(self) -> None:
        chunks = []
        for number in (1, 2):
            chunk = Chunk()
            self.assertTrue(add_event(chunk, Event(number, WHEN)))
            chunks.append(chunk.finish())
        blob = bytearray(file_bytes(chunks))
        blob[0] ^= 1
        rows = event_details(bytes(blob))
        self.assertEqual([r["record_id"] for r in rows], ["1", "2"])
        for row in rows:
            self.assertIsNone(row["evtx_chunk_active"])
            self.assertEqual(row["evtx_record_state"], "chunk-activity-unknown")
            self.assertTrue(row["evtx_validation_required"])
            event = eventlog_detail_event("eventlog-event", row)
            self.assertEqual(event["event_type"], "eventlog-activity-unknown")
            self.assertNotIn("recovery_candidate", event["context"])
            self.assertEqual((event["context"]["record_state"], event["context"]["record_offset"]),
                             ("chunk-activity-unknown", row["evtx_record_offset"]))
        self.assertEqual(event_details(b"not an event log" + bytes(blob)), [])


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
        payload = b"\x0f\x01\x01\x00\x0c\x00" + bytes(16) + struct.pack("<I", len(body)) + body + struct.pack("<I", 0) + b"\x00"
        size = 24 + len(payload) + 4
        record = struct.pack("<4sIQQ", b"**\0\0", size, 9, WHEN) + payload + struct.pack("<I", size)
        (row,) = event_details(file_bytes([]) + record)
        self.assert_unsupported(row, ["UnknownToken0x0c"], "unsupported-template-token:0x0c@4")


class StartElementLayoutTests(unittest.TestCase):
    """MS-EVEN6 2.2.12: StartElement = token [DependencyId] ElementByteLength Name [AttributeListByteLength 1*Attribute]."""

    @staticmethod
    def name(text: str) -> bytes:
        return struct.pack("<HH", 0, len(text)) + text.encode("utf-16le") + b"\0\0"

    @staticmethod
    def value(text: str) -> bytes:
        return b"\x05\x01" + struct.pack("<H", len(text)) + text.encode("utf-16le")

    def test_example_without_a_template_has_no_dependency_id(self) -> None:
        parsed = parse_native_evtx_binxml(specification_example("4.7-simple-fragment"))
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


class SpecificationExampleTests(unittest.TestCase):
    def test_attribute_value_made_of_several_parts(self) -> None:
        """MS-EVEN6 2.2.12: AttributeCharData = 0*(ValueText / Substitution / CharRef / EntityRef)."""
        parsed = parse_native_evtx_binxml(specification_example("4.7-simple-fragment"))
        self.assertEqual(parsed["value_field_map"]["Event/Element3/@AttrB"], ["def&<ghi"])
        self.assertNotIn("Event/Element3", parsed["value_field_map"])
        self.assertIn("<Element3 AttrA=\"abc\" AttrB=\"def&amp;&lt;ghi\"/>", parsed["rendered_preview"])

    def test_element_text_made_of_several_parts(self) -> None:
        """MS-EVEN6 2.2.12.5: an EntityRef stands for its character; Content is one run of character data."""
        parsed = parse_native_evtx_binxml(specification_example("4.7-simple-fragment"))
        (field,) = [item for item in parsed["value_fields"] if item["element_path"] == "Event/Element2"]
        self.assertEqual((field["text"], field["value_type"]), (" def &< ghi ", "StringType"))
        self.assertIn("<Element2> def &amp;&lt; ghi </Element2>", parsed["rendered_preview"])

    def test_template_instance(self) -> None:
        """MS-EVEN6 4.8: "0c 00" (the grammar's %b0 is a binary zero) and substitutions inside attributes."""
        parsed = parse_native_evtx_binxml(specification_example("4.8-template-instance"))
        self.assertEqual((parsed["warnings"], parsed["template_ids"]), ([], ["cc4c464a-dc16-8e46-80a2-dc45ea949cbd"]))
        system_fields = native_evtx_promoted_fields(parsed)["system_fields"]
        self.assertLessEqual(
            {
                "ProviderName": "Microsoft-Windows-Wevttest",
                "ProviderGuid": "{03f41308-fa7b-4fb3-98b8-c2ed0a40d1ef}",
                "EventID": "100",
                "Version": "0",
                "Level": "1",
                "Task": "100",
                "Opcode": "1",
                "Keywords": "0x4000000000e00000",
                "TimeCreated": "2006-06-14T21:40:54.625807+00:00",
                "EventRecordID": "6",
                "ProcessID": "2088",
                "ThreadID": "2464",
                "Channel": "Microsoft-Windows-Wevttest/Operational/Wevttest",
                "Computer": "michaelm4-lh.ntdev.corp.microsoft.com",
                "UserID": "S-1-5-21-397955417-626881126-188441444-2967838",
            }.items(),
            system_fields.items(),
        )
        nested = next(item["nested_binxml"] for item in parsed["value_fields"] if item["element_path"] == "Event/UserData")
        self.assertEqual(nested["value_field_map"]["MyEvent/Property2"], ["2"])

    def test_on_disk_template_instance_is_not_scanned_as_tokens(self) -> None:
        """libevtx EVTX format: on disk 0x01 and chunk offsets follow the token; only the chunk decoder resolves them."""
        chunk = Chunk()
        self.assertTrue(add_event(chunk, Event(7, WHEN)))
        blob = bytearray(chunk.finish())
        record = chunk.last_record_offset
        definition = struct.unpack_from("<I", blob, record + 24 + 10)[0]
        struct.pack_into("<I", blob, definition, 0x40)
        size = struct.unpack_from("<I", blob, record + 4)[0]
        parsed = parse_native_evtx_binxml(bytes(blob[record + 24 : record + size - 4]))
        self.assertEqual((parsed["elements"], parsed["warnings"]), ([], ["template-marker-missing:4"]))
        self.assertEqual(EvtxChunkDecoder(bytes(blob)).decode_record(record, size)["system_fields"]["EventRecordID"], "7")


class EmptyEventDataTests(unittest.TestCase):
    def test_provider_guid_of_a_fallback_row(self) -> None:
        guid = bytes.fromhex("d1085955d7a69546 8e1e26931d2012f4")
        system = el("System", children=[el("Provider", attrs=[("Guid", Sub(1, 0x0F))]), el("Execution", attrs=[("ProcessorID", Sub(2, 0x04))]), el("Task", children=[Sub(0, 0x06)])])
        chunk = Chunk()
        values = [(0x06, b"\x01"), (0x0F, guid), (0x04, b"\x03")]
        chunk.add(1, WHEN, lambda at: b"\x0f\x01\x01\x00" + chunk.instance(at + 4, "guid", el("Event", children=[system]), values))
        (row,) = event_details(file_bytes([chunk.finish()]))
        self.assertEqual((row["evtx_decoder_version"], row["provider_guid"]), ("legacy-token-scan", "555908d1-a6d7-4695-8e1e-26931d2012f4"))
        self.assertEqual(row["binxml_system_fields"]["ProcessorID"], "3")
        self.assertNotIn("@Guid", row["binxml_system_fields"])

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

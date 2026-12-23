"""Typed BinXML values of EVTX records, by the Python chunk decoder and by the System-section fallback.

Value types: [MS-EVEN6] §2.2.12 (BinXml) and the EVT_VARIANT_TYPE table of winevt.h. Expected texts are
written by hand from the encoded number, date or identifier, not from another engine.
"""

from __future__ import annotations

import datetime as dt
import struct
import unittest
import xml.etree.ElementTree as ET

from rapidtriage.artifacts.windows.eventlog import (
    EvtxChunkDecoder,
    EvtxDecodeError,
    render_evtx_element_xml,
)
from rapidtriage.artifacts.windows.eventlog.binxml_system import (
    decode_evtx_system_section,
)
from rapidtriage.artifacts.windows.eventlog.binxml_values import systime_to_iso
from rapidtriage.artifacts.windows.eventlog.messages import render_message_template
from rapidtriage.artifacts.windows.eventlog.native_records import (
    native_evtx_decoded_parts,
)
from tests import evtx_engine_corpus as evtx

FIRST_RECORD = 512
WHEN = evtx.filetime(dt.datetime(2024, 2, 29, 23, 59, 58, tzinfo=dt.timezone.utc), 1234567)
WHEN_TEXT = "2024-02-29T23:59:58"


def record_size(chunk: bytes, offset: int = FIRST_RECORD) -> int:
    return struct.unpack_from("<I", chunk, offset + 4)[0]


def chunk_of(*events: evtx.Event) -> bytes:
    chunk = evtx.Chunk()
    for event in events:
        assert evtx.add_event(chunk, event)
    return chunk.finish()


def decode(chunk: bytes, offset: int = FIRST_RECORD) -> dict[str, object]:
    return EvtxChunkDecoder(chunk).decode_record(offset, record_size(chunk, offset))


class ScalarValueTests(unittest.TestCase):
    VALUES = (
        ("Int8", evtx.i8(-5), "-5"),
        ("UInt8", evtx.u8(200), "200"),
        ("Int16", evtx.i16(-300), "-300"),
        ("UInt16", evtx.u16(60_000), "60000"),
        ("Int32", evtx.i32(-70_000), "-70000"),
        ("UInt32", evtx.u32(4_000_000_000), "4000000000"),
        ("Int64", evtx.i64(-(2**40)), "-1099511627776"),
        ("UInt64", evtx.u64(2**63 + 5), "9223372036854775813"),
        ("Real32", evtx.real32(1.5), "1.5"),
        ("Real64", evtx.real64(-0.0625), "-0.0625"),
        ("True", evtx.boolean(1), "true"),
        ("False", evtx.boolean(0), "false"),
        ("Binary", evtx.binary(b"\x00\x0f\xfe"), "000FFE"),
        ("Guid", evtx.guid(bytes.fromhex("40fc296b47ca6710b31d00dd010662da")), "{6B29FC40-CA47-1067-B31D-00DD010662DA}"),
        ("Pointer", evtx.sizet(0x7FFE1234), "0x7ffe1234"),
        ("SysTime", evtx.systime(2024, 2, 29, 23, 5, 58, 7), "2024-02-29T23:05:58.007Z"),
        ("Sid", evtx.sid("S-1-5-21-1111-2222-3333-500"), "S-1-5-21-1111-2222-3333-500"),
        ("Hex32", evtx.hex32(0xC000006D), "0xc000006d"),
        ("Hex64", evtx.hex64(0x8020000000000000), "0x8020000000000000"),
        ("Ansi", evtx.ansi(b"plain\x00"), "plain"),
        ("AnsiKorean", evtx.ansi("진료실".encode("cp949")), "진료실"),
        ("Unicode", evtx.wstr("관리자"), "관리자"),
        ("Null", evtx.null(), ""),
    )
    ARRAYS = (
        ("Strings", evtx.array(0x01, evtx.utf16("alpha\x00베타\x00")), "alpha, 베타"),
        ("StringsWithGap", evtx.array(0x01, evtx.utf16("a\x00\x00c\x00")), "a, , c"),
        ("AnsiStrings", evtx.array(0x02, b"one\x00two\x00"), "one, two"),
        ("UInt16s", evtx.array(0x06, struct.pack("<3H", 1, 2, 65535)), "1, 2, 65535"),
        ("Int64s", evtx.array(0x09, struct.pack("<2q", -1, 2**33)), "-1, 8589934592"),
        ("Reals", evtx.array(0x0C, struct.pack("<2d", 0.5, -2.25)), "0.5, -2.25"),
        ("Guids", evtx.array(0x0F, bytes.fromhex("40fc296b47ca6710b31d00dd010662da")), "{6B29FC40-CA47-1067-B31D-00DD010662DA}"),
        ("SysTimes", evtx.array(0x12, struct.pack("<8H", 2020, 1, 4, 2, 3, 4, 5, 6)), "2020-01-02T03:04:05.006Z"),
        ("Sids", evtx.array(0x13, evtx.sid_bytes("S-1-5-18") + evtx.sid_bytes("S-1-5-32-544")), "S-1-5-18, S-1-5-32-544"),
        ("Hex32s", evtx.array(0x14, struct.pack("<2I", 10, 255)), "0xa, 0xff"),
    )

    def test_each_value_type(self) -> None:
        cases = [*self.VALUES, *self.ARRAYS]
        event = evtx.Event(7, WHEN, data=[(name, value) for name, value, _text in cases])
        data = {row["name"]: row["value"] for row in decode(chunk_of(event))["event_data_sequence"]}
        for name, _value, text in cases:
            with self.subTest(name=name):
                self.assertEqual(data[name], text)

    def test_filetime_keeps_all_seven_digits(self) -> None:
        event = evtx.Event(7, WHEN, data=[("When", evtx.ft(WHEN)), ("Many", evtx.array(0x11, struct.pack("<2Q", WHEN, 0))), ("Never", evtx.ft(0))])
        data = decode(chunk_of(event))["event_data"]
        self.assertEqual(data["When"], f"{WHEN_TEXT}.1234567Z")
        self.assertEqual(data["Many"], f"{WHEN_TEXT}.1234567Z, ")
        self.assertEqual(data["Never"], "")

    def test_integer_shorter_than_its_type_is_refused(self) -> None:
        """A 2-byte UInt32 must fall back, not be zero-extended with the bytes of the next value."""
        chunk = chunk_of(evtx.Event(7, WHEN, data=[("Short", (0x08, b"\x01\x00")), ("Next", evtx.u32(9))]))
        with self.assertRaises(EvtxDecodeError):
            decode(chunk)


class TokenTests(unittest.TestCase):
    """[MS-EVEN6] §2.2.12: tokens written directly in the record instead of through a template."""

    def test_text_references_cdata_and_processing_instructions(self) -> None:
        chunk = evtx.Chunk()
        when = struct.pack("<Q", WHEN)
        system = evtx.el(
            "System",
            children=[
                evtx.el("Provider", attrs=[("Name", [evtx.Text("Synthetic-"), evtx.Text("Tokens")])]),
                evtx.el("EventID", attrs=[("Qualifiers", evtx.Inline(0x06, struct.pack("<H", 16384)))], children=[evtx.Inline(0x06, struct.pack("<H", 4242))]),
                evtx.el("TimeCreated", attrs=[("SystemTime", evtx.Inline(0x11, when))]),
                evtx.el("Security", attrs=[("UserID", evtx.Inline(0x13, evtx.sid_bytes("S-1-5-21-9-8-7-1001")))]),
                evtx.el("Channel", children=[evtx.Text("Setup")]),
            ],
        )
        data = evtx.el(
            "EventData",
            children=[
                evtx.el("Data", attrs=[("Name", evtx.Text("Markup"))], children=[evtx.CData("<a & b>"), evtx.Text("!")]),
                evtx.el(
                    "Data",
                    attrs=[("Name", evtx.Text("Refs"))],
                    children=[evtx.Text("x"), evtx.EntityRef("lt"), evtx.EntityRef("amp"), evtx.CharRef(0xD55C), evtx.Text("y")],
                ),
                evtx.el("Data", attrs=[("Name", evtx.Text("Pi"))], children=[evtx.PI("style", 'href="x"'), evtx.Text("after")]),
                evtx.el("Data", attrs=[("Name", evtx.Text("Blob"))], children=[evtx.Inline(0x0E, b"\x00\xff")]),
                evtx.el("Data", attrs=[("Name", evtx.Text("Empty"))]),
                evtx.el("Data", children=[evtx.Text("unnamed")]),
            ],
        )
        chunk.add(7, WHEN, evtx.direct_payload(chunk, evtx.el("Event", children=[system, data])))
        decoded = decode(chunk.finish())
        fields = decoded["system_fields"]
        self.assertEqual(
            {name: fields[name] for name in ("ProviderName", "EventID", "EventIDQualifiers", "TimeCreated", "UserID", "Channel")},
            {
                "ProviderName": "Synthetic-Tokens",
                "EventID": "4242",
                "EventIDQualifiers": "16384",
                "TimeCreated": f"{WHEN_TEXT}.1234567Z",
                "UserID": "S-1-5-21-9-8-7-1001",
                "Channel": "Setup",
            },
        )
        self.assertEqual(
            list(decoded["event_data"].items()),
            [("Markup", "<a & b>!"), ("Refs", "x<&한y"), ("Pi", "after"), ("Blob", "00FF"), ("Empty", ""), ("data_1", "unnamed")],
        )

    def test_nested_fragment_value_is_expanded_in_place(self) -> None:
        """BinXmlType 0x21: the substitution value is itself a fragment with its own template instance."""
        chunk = evtx.Chunk()
        tree = evtx.el("Detail", children=[evtx.el("User", children=[evtx.Sub(0)]), evtx.el("Code", children=[evtx.Sub(1, 0x08)])])
        event = evtx.Event(
            7,
            WHEN,
            section=evtx.el("UserData", children=[evtx.Sub(evtx.SYSTEM_VALUE_COUNT, 0x21)]),
            section_values=[chunk.nested("detail", tree, [evtx.wstr("홍길동"), evtx.u32(5)])],
        )
        self.assertTrue(evtx.add_event(chunk, event))
        decoded = decode(chunk.finish())
        self.assertEqual((decoded["event_data"], decoded["event_data_source"]), ({"User": "홍길동", "Code": "5"}, "UserData"))

    def test_nested_value_that_is_an_element_has_no_dependency_id(self) -> None:
        """MS-EVEN6 4.7: "no Dependency ID because this is not a template definition"; libevtx says the same of 0x21."""
        chunk = evtx.plain_fragment_chunk(WHEN)
        for record, offset in (("with fragment header", FIRST_RECORD), ("element only", FIRST_RECORD + record_size(chunk))):
            with self.subTest(record=record):
                decoded = decode(chunk, offset)
                self.assertEqual(
                    (decoded["event_data"], decoded["event_data_source"]),
                    ({"Detail.Kind": "on-disk", "User": "홍길동", "Code": "5"}, "UserData"),
                )
                self.assertIn('<Detail Kind="on-disk"><User>', render_evtx_element_xml(decoded["root"]))


class NullSubstitutionTests(unittest.TestCase):
    """[MS-EVEN6] §2.2.12.1 and §3.1.4.7.2: a NULL optional substitution leaves out the element around it."""

    def setUp(self) -> None:
        self.chunk = evtx.null_substitution_chunk(WHEN)
        offsets = [FIRST_RECORD]
        for _ in range(3):
            offsets.append(offsets[-1] + record_size(self.chunk, offsets[-1]))
        self.records = [decode(self.chunk, offset) for offset in offsets]

    def test_the_same_elements_as_windows(self) -> None:
        def outline(node: ET.Element) -> tuple[object, ...]:
            return node.tag, node.text or "", dict(node.attrib), [outline(child) for child in node]

        event = ET.fromstring(render_evtx_element_xml(self.records[0]["root"]))
        self.assertEqual(outline(event.find("EventData")), outline(ET.fromstring(evtx.WINDOWS_NULL_SUBSTITUTION_XML)))

    def test_an_omitted_element_is_no_field_but_keeps_its_insert_number(self) -> None:
        record = self.records[1]
        self.assertEqual(record["event_data"], {"param2": "d"})
        self.assertEqual(
            [(row["index"], row["name"], row["value"], row.get("omitted", False)) for row in record["event_data_sequence"]],
            [(0, "param1", "", True), (1, "param2", "d", False)],
        )
        message, missing, _used = render_message_template("%1 entered %2", {"binxml_event_data_sequence": record["event_data_sequence"]})
        self.assertEqual((message, missing), ("entered d", ["%1"]))
        parts = native_evtx_decoded_parts(record)
        self.assertEqual(parts["promoted"]["event_data_values_by_name"], {"param2": ["d"]})
        self.assertNotIn("param1", parts["rendered"])

    def test_omitted_section_and_nested_root(self) -> None:
        self.assertEqual((self.records[2]["event_data"], self.records[2]["event_data_source"]), ({}, ""))
        self.assertTrue(render_evtx_element_xml(self.records[3]["root"]).endswith("<UserData></UserData></Event>"))
        self.assertEqual(self.records[3]["event_data"], {})

    def test_other_system_fields_are_unchanged(self) -> None:
        fields = self.records[1]["system_fields"]
        self.assertEqual(
            (fields["EventRecordID"], fields["EventID"], fields["Channel"], fields["UserID"]), ("2", "4624", "Security", "S-1-5-18")
        )
        system = evtx.el("System", children=[evtx.el("Task", children=[evtx.Sub(0, 0x06)]), evtx.el("Channel", children=[evtx.Sub(1)])])
        chunk = evtx.Chunk()
        chunk.add(7, WHEN, lambda at: b"\x0f\x01\x01\x00" + chunk.instance(at + 4, "task", evtx.el("Event", children=[system]), [evtx.null(), evtx.wstr("Setup")]))
        self.assertEqual(decode(chunk.finish())["system_fields"], {"Channel": "Setup"})


class SystemSectionFallbackTests(unittest.TestCase):
    """The template walk used when the chunk decoder refuses a record."""

    def test_defining_and_referencing_records_keep_their_own_values(self) -> None:
        """The first record of a template carries the definition inline; later ones only its chunk offset."""
        first = evtx.Event(7, WHEN, computer="PC-A", user_sid="S-1-5-21-1-2-3-1001", data=[("User", evtx.wstr("kim")), ("Size", evtx.i32(-2))])
        second = evtx.Event(8, WHEN + 10_000_000, computer="PC-B", user_sid="S-1-5-18", data=[("User", evtx.wstr("lee")), ("Size", evtx.i32(3))])
        chunk = chunk_of(first, second)
        expected = (
            (FIRST_RECORD, "7", "PC-A", "S-1-5-21-1-2-3-1001", WHEN_TEXT, ["kim", "-2"]),
            (FIRST_RECORD + record_size(chunk), "8", "PC-B", "S-1-5-18", "2024-02-29T23:59:59", ["lee", "3"]),
        )
        cache: dict = {}
        for offset, record_id, computer, sid, when, values in expected:
            decoded = decode_evtx_system_section(chunk, offset, template_cache=cache)
            fields = decoded["system_fields"]
            with self.subTest(record=record_id):
                self.assertEqual(decoded["status"], "decoded")
                self.assertEqual((fields["EventRecordID"], fields["Computer"], fields["UserID"]), (record_id, computer, sid))
                self.assertEqual((fields["EventID"], fields["Channel"], fields["ProcessID"]), ("4624", "Security", "612"))
                self.assertTrue(str(fields["TimeCreated"]).startswith(when), fields["TimeCreated"])
                self.assertEqual(int(str(fields["Keywords"]), 16), 0x8020000000000000)
                self.assertEqual([row["text"] for row in decoded["value_fields"] if row["element_path"] == "Event/EventData/Data"], values)
        self.assertEqual(len(cache), 1)

    def test_inline_definition_linked_to_the_next_template(self) -> None:
        """libevtx EVTX format, "Template definition": its first dword is the next definition's offset, not a marker."""
        chunk = bytearray(chunk_of(evtx.Event(7, WHEN)))
        definition = struct.unpack_from("<I", chunk, FIRST_RECORD + 24 + 10)[0]
        self.assertEqual(definition, FIRST_RECORD + 24 + 14)
        for next_offset in (0, 0x3000):
            struct.pack_into("<I", chunk, definition, next_offset)
            with self.subTest(next_offset=next_offset):
                decoded = decode_evtx_system_section(bytes(chunk), FIRST_RECORD)
                self.assertEqual((decoded["system_fields"].get("EventRecordID"), decoded["warnings"]), ("7", []))

    def test_constant_text_of_the_definition_is_labelled_static(self) -> None:
        chunk = evtx.Chunk()
        tree = evtx.el(
            "Event",
            children=[
                evtx.el(
                    "System",
                    children=[
                        evtx.el("Provider", attrs=[("Name", evtx.Text("Synthetic-Static"))]),
                        evtx.el("EventID", children=[evtx.Sub(0, 0x06)]),
                        evtx.el("Channel", children=[evtx.Text("Setup")]),
                    ],
                )
            ],
        )
        chunk.add(7, WHEN, lambda position: b"\x0f\x01\x01\x00" + chunk.instance(position + 4, "static", tree, [evtx.u16(65001)]))
        decoded = decode_evtx_system_section(chunk.finish(), FIRST_RECORD)
        self.assertEqual(
            {row["element_path"]: (row["text"], row["confidence"]) for row in decoded["value_fields"]},
            {
                "Event/System/EventID": ("65001", "binxml-template-substitution-named"),
                "Event/System/Provider/@Name": ("Synthetic-Static", "binxml-template-static-text"),
                "Event/System/Channel": ("Setup", "binxml-template-static-text"),
            },
        )

    def test_damaged_template_references_give_no_fields(self) -> None:
        chunk = chunk_of(evtx.Event(7, WHEN))
        template = struct.unpack_from("<I", chunk, FIRST_RECORD + 24 + 10)[0]
        cases = {
            "template-offset-out-of-bounds": (FIRST_RECORD + 24 + 10, 0xFFFF),
            "template-length-out-of-bounds": (template + 20, 0x10000),
            "no-template-instance": (FIRST_RECORD + 24 + 4, 0x01),
            "missing-fragment-header": (FIRST_RECORD + 24, 0),
        }
        for status, (offset, value) in cases.items():
            damaged = bytearray(chunk)
            struct.pack_into("<I", damaged, offset, value)
            with self.subTest(status=status):
                decoded = decode_evtx_system_section(bytes(damaged), FIRST_RECORD)
                self.assertEqual((decoded["status"], decoded["system_fields"]), (status, {}))

    def test_value_types_of_the_fallback(self) -> None:
        cases = [
            ("Int8", evtx.i8(-5), "-5"),
            ("UInt16", evtx.u16(60_000), "60000"),
            ("UInt64", evtx.u64(2**63 + 5), "9223372036854775813"),
            # WHY: byte order of the MS-EVEN6 2.2.12 format: SizeTValue is a little-endian UInt32Value or UInt64Value.
            ("SizeT32", (0x10, struct.pack("<I", 0x1234)), "0x1234"),
            ("SizeT64", (0x10, struct.pack("<Q", 0x1234)), "0x1234"),
            ("Real64", evtx.real64(-0.0625), "-0.0625"),
            ("Real32", evtx.real32(1.5), "1.5"),
            ("Bool", evtx.boolean(1), "true"),
            ("Guid", evtx.guid(bytes.fromhex("40fc296b47ca6710b31d00dd010662da")), "6b29fc40-ca47-1067-b31d-00dd010662da"),
            ("SysTime", evtx.systime(2024, 2, 29, 23, 5, 58, 7), "2024-02-29T23:05:58.007000+00:00"),
            ("Sid", evtx.sid("S-1-5-32-544"), "S-1-5-32-544"),
            ("Binary", evtx.binary(b"\x00\xfe"), "00fe"),
            ("Ansi", evtx.ansi(b"plain\x00"), "plain"),
        ]
        chunk = chunk_of(evtx.Event(7, WHEN, data=[(name, value) for name, value, _text in cases]))
        rows = [row for row in decode_evtx_system_section(chunk, FIRST_RECORD)["value_fields"] if row["element_path"] == "Event/EventData/Data"]
        self.assertEqual([row["text"] for row in rows], [text for _name, _value, text in cases])


class SystemTimeTests(unittest.TestCase):
    """SYSTEMTIME (minwinbase.h): year, month, day of week, day, hour, minute, second, milliseconds; UTC."""

    def test_day_of_week_is_not_the_day(self) -> None:
        # WHY: SYSTEMTIME format: the third field is the day of the week; 2024-02-29 is a Thursday (4).
        raw = struct.pack("<8H", 2024, 2, 4, 29, 23, 5, 58, 7)
        self.assertEqual(systime_to_iso(raw), "2024-02-29T23:05:58.007000+00:00")
        self.assertEqual(systime_to_iso(raw + b"\xff\xff"), "2024-02-29T23:05:58.007000+00:00")

    def test_unset_impossible_and_short_values_have_no_time(self) -> None:
        for raw in (b"\x00" * 16, struct.pack("<8H", 2023, 2, 3, 29, 0, 0, 0, 0), struct.pack("<8H", 2023, 2, 3, 1, 0, 0, 0, 1000), b"\xe8\x07" * 7):
            with self.subTest(raw=raw.hex()):
                self.assertEqual(systime_to_iso(raw), "")


if __name__ == "__main__":
    unittest.main()

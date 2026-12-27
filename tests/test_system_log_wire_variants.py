"""Unified Log entries with optional fields, format conversions, and damaged systemd journals.

Entry layout: mandiant/macos-UnifiedLogs (firehose_activity.rs, firehose_log.rs, firehose_signpost.rs, flags.rs) and
libyal dtformats "Apple Unified Logging and Activity Tracing formats". Conversions: ISO C 7.21.6.1 and Apple os_log(3)
privacy annotations. Journal objects: https://systemd.io/JOURNAL_FILE_FORMAT/.
"""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts import journald, unified_log, unified_sidecars
from rapidtriage.artifacts.unified_trace import parse_trace
from tests.test_journald import make_journal
from tests.test_unified_sidecars import make_timesync, make_uuidtext
from tests.unified_log_fixture import write_fixture
from tests.unified_trace_fixture import BOOT, MAIN, chunk, entry, make_trace

OTHER = "44" * 16


def trace(*records: bytes) -> bytes:
    """``make_trace`` with the given Firehose entries instead of its own."""
    whole = make_trace()
    head = whole[: whole.index(struct.pack("<II", 0x600D, 0))]
    body = b"".join(records)
    firehose = chunk(0x6001, struct.pack("<QI4xHH4xQ", 17, 3, 16 + len(body), 0x1000, 1000) + body)
    return head + chunk(0x600D, b"bv4-" + struct.pack("<I", len(firehose)) + firehose + b"bv4$")


def integers(*values: tuple[int, int]) -> bytes:
    """Log items: flags, count, then (type 0, size, little-endian value)."""
    return bytes([0, len(values)]) + b"".join(bytes([0, size]) + (value & (1 << 8 * size) - 1).to_bytes(size, "little") for value, size in values)


def decode(template: str, *records: bytes) -> list[dict]:
    return list(parse_trace(trace(*records), lambda kind, uuid, address: (template if address >= 0 else "", "proc"), lambda boot, ticks: ""))


class RenderTests(unittest.TestCase):
    def message(self, template: str, items: bytes) -> tuple[str, str]:
        (row,) = decode(template, entry(4, 0, 2, 0x100, 1, struct.pack("<I", 0) + items))
        return row["message"], row["message_status"]

    def test_integer_conversions(self) -> None:
        """``%d`` is signed at the stored width, ``%u`` and ``%x`` are not; ``%llu`` keeps all 64 bits."""
        for template, value, expected in (
            ("%d", (-5, 4), "-5"), ("%u", (-5, 4), "4294967291"), ("%x", (0xBEEF, 4), "beef"), ("%X", (0xBEEF, 4), "BEEF"), ("%o", (8, 4), "10"),
            ("%hhd", (-1, 1), "-1"), ("%i", (-300, 2), "-300"), ("%llu", (2**64 - 1, 8), "18446744073709551615"), ("%lld", (-(2**63), 8), "-9223372036854775808"),
            ("%c", (65, 4), "A"), ("%p", (0x7FFF0010, 8), "0x7fff0010"),
        ):
            with self.subTest(template=template, value=value):
                self.assertEqual(self.message(f"a {template} b", integers(value)), (f"a {expected} b", "rendered"))

    def test_a_double_is_eight_bytes(self) -> None:
        bits = int.from_bytes(struct.pack("<d", 2.5), "little")
        self.assertEqual(self.message("%.2f", integers((bits, 8))), ("2.50", "rendered"))

    def test_a_text_that_the_writer_cut_keeps_its_start(self) -> None:
        """macos-UnifiedLogs firehose_log.rs: the descriptor holds the full size, the entry what fitted into it."""
        items = b"\x00\x01\x22\x04" + struct.pack("<HH", 2, 9) + b"short"
        self.assertEqual(self.message("%s", items), ("ort", "rendered-truncated"))

    def test_percent_sign_takes_no_argument(self) -> None:
        self.assertEqual(self.message("%d%% of %d", integers((50, 4), (7, 4))), ("50% of 7", "rendered"))

    def test_private_values_stay_private(self) -> None:
        """os_log(3): ``%{private}d`` is redacted even though the number is stored in clear."""
        self.assertEqual(self.message("%{private}d/%{public}d/%{sensitive}d", integers((111, 4), (2, 4), (333, 4))), ("<private>/2/<private>", "rendered"))
        self.assertEqual(self.message("%{public}d %{private}s", integers((1, 4))), ("1 <private>", "rendered"))

    def test_unreadable_formats_give_no_text(self) -> None:
        for template, items, status in (
            ("%d %d", integers((1, 4)), "missing-argument"),
            ("%{uuid_t}s", integers((1, 4)), "unsupported-argument-conversion"),
            ("%{mask.hash}s", integers((1, 4)), "unsupported-format-annotation"),
            ("%s", integers((1, 4)), "unsupported-argument-conversion"),
            ("%d", b"\x00\x01\x50\x04abcd", "unsupported-argument-type"),
            ("%s", b"\x00\x01\x22\x04" + struct.pack("<HH", 9, 2) + b"short", "damaged-entry"),
        ):
            with self.subTest(template=template):
                rows = decode(template, entry(4, 0, 2, 0x100, 1, struct.pack("<I", 0) + items), entry(4, 0, 2, 0x100, 2, struct.pack("<I", 0) + integers((9, 4), (9, 4))))
                events = [row for row in rows if "diagnostic" not in row]
                self.assertEqual((events[0]["message"], events[0]["message_status"]), ("", status))
                self.assertEqual(events[1]["continuous_time"], 1002)


class EntryLayoutTests(unittest.TestCase):
    def test_activity_with_every_optional_field(self) -> None:
        """Order: activity id, unique pid (0x10, 8 bytes), current activity (0x1), other activity (0x200), code
        location; the top bit of an id's second word is a flag, not part of the id."""
        body = struct.pack("<II", 1001, 0x80000000) + struct.pack("<Q", 4242) + struct.pack("<II", 1002, 0x80000000) + struct.pack("<II", 1003, 0x80000000) + struct.pack("<I", 0)
        (row,) = decode("start", entry(2, 1, 0x213, 0x100, 1, body))
        self.assertEqual((row["activity_id"], row["current_activity_id"], row["other_activity_id"], row["message"]), (1001, 1002, 1003, "start"))
        # WHY: tracev3 format: a user action (type 3) has no activity id of its own.
        (row,) = decode("tap", entry(2, 3, 0x3, 0x100, 1, struct.pack("<III", 1002, 0, 0)))
        self.assertEqual((row.get("activity_id"), row["current_activity_id"], row["message"]), (None, 1002, "tap"))

    def test_absolute_format_names_another_image(self) -> None:
        """Flag 0xA: the 16-byte UUID of the image that owns the format string follows the code location."""
        (row,) = decode("x", entry(4, 0, 0x000A, 0x100, 1, struct.pack("<I", 0) + bytes.fromhex(OTHER)))
        self.assertEqual((row["format_uuid"], row["process_uuid"], row["format_source"], row["message"]), (OTHER, MAIN, "uuidtext", "x"))

    def test_log_and_signpost_optional_fields(self) -> None:
        """0x1 current activity, 0x100 private range (4 bytes), 0x200 subsystem, signpost id, 0x400 TTL (1 byte),
        0x8000 signpost name; label 7 of the fixture catalogue is example.synthetic / fixture."""
        prefix = struct.pack("<II", 77, 0) + struct.pack("<HH", 5, 6) + struct.pack("<I", 0) + struct.pack("<H", 7)
        (row,) = decode("n=%u", entry(4, 16, 0x0703, 0x100, 1, prefix + b"\x0e" + integers((3, 4))))
        self.assertEqual((row["current_activity_id"], row["subsystem"], row["category"], row["log_type"], row["message"]), (77, "example.synthetic", "fixture", 16, "n=3"))
        (row,) = decode("n=%u", entry(6, 0x81, 0x8703, 0x100, 1, prefix + struct.pack("<Q", 2**40) + b"\x0e" + struct.pack("<I", 0x222) + integers((3, 4))))
        self.assertEqual((row["signpost_id"], row["signpost_name_offset"], row["message"]), (2**40, 0x222, "n=3"))

    def test_trace_arguments_are_sized_from_the_end(self) -> None:
        """Trace entries: values first, then one size byte per value, then the count."""
        body = struct.pack("<I", 0) + struct.pack("<BHI", 1, 0x0203, 0x04050607) + b"\x01\x02\x04\x03"
        (row,) = decode("%u %x %x", entry(3, 0, 2, 0x100, 1, body))
        self.assertEqual(row["message"], "1 203 4050607")
        for damaged in (body[:-1] + b"\x09", body[:-2] + b"\x02\x03", body[:-2] + b"\x03\x03"):
            with self.subTest(tail=damaged[-4:]):
                events = [r for r in decode("%u %x %x", entry(3, 0, 2, 0x100, 1, damaged)) if "diagnostic" not in r]
                self.assertEqual([(r["message"], r["message_status"]) for r in events], [("", "damaged-entry")])

    def test_unknown_layout_keeps_the_header_facts(self) -> None:
        for kind, flags, address, status in ((4, 0x2002, 1, "entry-flags"), (4, 0x0802, 1, "oversize-arguments"), (4, 2, 0x80000001, "dynamic-format"), (4, 6, 1, "formatter-mode")):
            with self.subTest(status=status):
                (row,) = decode("never", entry(kind, 17, flags, address, 5, bytes(40)))
                self.assertEqual((row["message"], row["message_status"], row["pid"], row["thread_id"], row["continuous_time"]), ("", f"unsupported-{status}", 42, 7, 1005))

    def test_header_without_a_boot_id_gives_no_wall_clock(self) -> None:
        """Continuous time restarts with every boot: without the boot UUID (section 0x6102) a time of another
        boot must not be applied."""
        good = make_trace()
        for name, header in {
            "no boot section": bytes(40) + struct.pack("<II", 0x6100, 8) + bytes(8),
            "short boot section": bytes(40) + struct.pack("<II", 0x6102, 8) + bytes(8),
            "section past the end": bytes(40) + struct.pack("<II", 0x6102, 99) + bytes(16),
            "short header": bytes(20),
        }.items():
            with self.subTest(name):
                body = good[good.index(struct.pack("<I", 0x600B)) :]
                rows = list(parse_trace(good + chunk(0x1000, header) + body, lambda *_: ("", ""), lambda boot, ticks: "wall"))
                events = [r for r in rows if "diagnostic" not in r]
                self.assertEqual([r.get("timestamp") for r in events], ["wall"] * 4 + [None] * 4)
                self.assertEqual({r["boot_uuid"] for r in events[4:]}, {""})
                self.assertEqual([r["diagnostic"] for r in rows if "diagnostic" in r], ["damaged-header"])


class SidecarTests(unittest.TestCase):
    def test_conflicting_clocks_keep_the_first_calibration(self) -> None:
        """Two timesync files of one boot must agree; a contradiction is reported and moves no event."""
        index = unified_sidecars.Sidecars()
        base = 1_700_000_000_000_000_000
        index.add_timesync(make_timesync(BOOT, 125, 3, base, [(24, base + 5_000)]))
        before = index.wall_time(BOOT, 48)
        self.assertEqual(before, "2023-11-14T22:13:20.000006000Z")  # WHY: timestamp 24 ticks later at 125/3 ns each
        for other in (make_timesync(BOOT, 1, 1, base, []), make_timesync(BOOT, 125, 3, base + 1, []), make_timesync(BOOT, 125, 3, base, [(24, base + 9)])):
            with self.subTest(other=other[:32]), self.assertRaises(unified_sidecars.SidecarError):
                index.add_timesync(other)
        self.assertEqual(index.wall_time(BOOT, 48), before)

    def test_second_dictionary_for_one_image_is_refused(self) -> None:
        index = unified_sidecars.Sidecars()
        index.add_strings("uuidtext", MAIN, make_uuidtext([(0, b"first\0")], "/a"))
        with self.assertRaises(unified_sidecars.SidecarError):
            index.add_strings("uuidtext", MAIN, make_uuidtext([(0, b"second\0")], "/b"))
        self.assertEqual(index.resolve("uuidtext", MAIN, 0), ("first", "/a"))


class ArchiveLimitTests(unittest.TestCase):
    def collect(self, root: Path) -> list:
        return [row for row in unified_log.UnifiedLogProvider().collect(root) if row.artifact_type != "collection-error"]

    def test_file_that_shrinks_and_file_limit_are_reported(self) -> None:
        """Bytes missing between fstat and read mean the evidence changed: no event may come from the rest."""
        with tempfile.TemporaryDirectory() as temp:
            store = Path(temp) / "a.logarchive"
            write_fixture(store, store)
            trace_path = store / "Persist/sample.tracev3"
            real = unified_log.os.fstat

            class Longer:
                def __init__(self, info: object) -> None:
                    self.st_mode, self.st_size = info.st_mode, info.st_size + 1

            with patch.object(unified_log.os, "fstat", lambda number: Longer(real(number))):
                rows = self.collect(store)
            self.assertEqual({(Path(r.path).name, r.supported, r.details["reason"]) for r in rows},
                             {("boot.timesync", False, "short-read"), ("sample.tracev3", False, "short-read")})
            (store / "Persist/second.tracev3").write_bytes(trace_path.read_bytes())
            with patch.object(unified_log, "MAX_FILES", 1):
                rows = self.collect(store)
            self.assertTrue(rows and not any(r.supported for r in rows))
            self.assertIn("file-count-limit", {r.details["reason"] for r in rows})


class JournalDamageTests(unittest.TestCase):
    def rows(self, data: bytes) -> list[dict]:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "var/log/journal/machine/a.journal"
            path.parent.mkdir(parents=True)
            path.write_bytes(data)
            return [r.details for r in journald.JournaldProvider().collect(Path(temp)) if r.artifact_type != "collection-error"]

    def test_repeated_field_keeps_every_value_in_order(self) -> None:
        """An entry may carry one field several times, e.g. several CODE_FILE or _AUDIT fields."""
        data, _offsets = make_journal([[b"K=1", b"MESSAGE=x", b"K=2", b"K=3", b"K=4=5"]])
        (row,) = self.rows(data)
        self.assertEqual(row["fields"]["K"], ["1", "2", "3", "4=5"])

    def test_entry_array_that_goes_backwards_repeats_nothing(self) -> None:
        """Entry offsets rise in a journal; an item pointing back would show one event twice."""
        data, offsets = make_journal([[b"MESSAGE=one"], [b"MESSAGE=two"], [b"MESSAGE=three"]])
        struct.pack_into("<Q", data, offsets["arrays"][1] + 24, offsets["entries"][0])
        rows = self.rows(data)
        self.assertEqual([r["fields"]["MESSAGE"] if "fields" in r else r["reason"] for r in rows], ["invalid-entry-order", "one", "three"])

    def test_damaged_field_objects_leave_the_entry_readable(self) -> None:
        """DATA object: type at 0, compression flag at 1, size at 8, payload at 64 (``NAME=value``)."""
        for name, offset, value, reason in (
            ("two compression flags", 1, b"\x03", "invalid-compression-flags"),
            ("flag the file does not announce", 1, b"\x04", "invalid-compression-flags"),
            ("lower-case name", 64, b"b", "invalid-field-name"),
            ("size past the file", 8, struct.pack("<Q", 1 << 40), "truncated-object"),
            ("size below the header", 8, struct.pack("<Q", 10), "invalid-object-header"),
        ):
            with self.subTest(name):
                data, offsets = make_journal([[b"BAD=x", b"MESSAGE=kept"]])
                start = offsets["data"][0] + offset
                data[start : start + len(value)] = value
                (row,) = self.rows(data)
                self.assertEqual((row["fields"].get("MESSAGE"), "BAD" in row["fields"], row["coverage_status"]), ("kept", False, "partial"))
                self.assertIn(reason, [issue["reason"] for issue in row["limitations"]])

    def test_unusable_headers(self) -> None:
        good, _offsets = make_journal([[b"MESSAGE=x"]])
        for name, offset, value, reason in (
            ("signature", 0, b"X", "invalid-signature"), ("state", 16, b"\x09", "invalid-state"),
            ("header size", 88, struct.pack("<Q", 100), "invalid-header-size"), ("unknown incompatible flag", 12, b"\x40", "unsupported-incompatible-flags"),
        ):
            with self.subTest(name):
                data = bytearray(good)
                data[offset : offset + len(value)] = value
                (row,) = self.rows(data)
                self.assertEqual((row["reason"], row["source_offset"]), (reason, offset))


if __name__ == "__main__":
    unittest.main()

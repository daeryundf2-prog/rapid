"""D16 review: Recycle Bin, MFT/USN, USB and SetupAPI regressions.

- A ``$I`` entry pairs only with the ``$R`` file of the identical suffix; a
  double-extension sibling is another file (item 4).
- Truncated MFT records (short tail, rewritten allocated length) keep the
  volume slot geometry and never link a foreign file reference (item 5).
- A USN record whose parent slot was reused gets no historical path (item 6).
- A USBSTOR serial and ContainerID naming different devices in the same hive
  is reported as a conflict; a ContainerID shared by two devices keeps both
  candidates (item 9).
- SetupAPI sections past the 500th keep their times (item 20).
- Empty or truncated ``$I`` metadata is not "recycled, high" (item 21).
- Quoted SetupAPI device strings do not create a separate device (item 24).
"""

from __future__ import annotations

import hashlib
import struct
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from rapidtriage.artifacts.windows import registry, system
from rapidtriage.artifacts.windows.filesystem import (
    WindowsFilesystemProvider,
    collect_recycle_bin_artifacts,
)
from tests.test_d14_artefacts import mft_record
from tests.test_parser_quality_registry import REG_SZ, HiveWriter, Key, sz, write_hive
from tests.windows_artifact_fixtures import build_minimal_usn_journal

BASE_FILETIME = 133485408000000000


def recycle_v1(path: str) -> bytes:
    return struct.pack("<QQQ", 1, 7, BASE_FILETIME) + (path + "\0").encode("utf-16le").ljust(520, b"\0")


def recycle_v2(path: str) -> bytes:
    name = (path + "\0").encode("utf-16le")
    return struct.pack("<QQQI", 2, 8, BASE_FILETIME, len(name) // 2) + name


class RecycleBinTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.base = self.root / "$Recycle.Bin" / "S-1-5-21-1-2-3-1001"
        self.base.mkdir(parents=True)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def rows(self) -> dict[str, dict[str, object]]:
        return {Path(row.path).name: row.details for row in collect_recycle_bin_artifacts(self.root)}

    def test_payload_pairs_only_with_exact_suffix(self) -> None:
        path = "C:\\docs\\unit.txt"
        (self.base / "$IA.txt").write_bytes(recycle_v1(path))
        (self.base / "$IB.txt").write_bytes(recycle_v2(path))
        (self.base / "$IC.txt").write_bytes(recycle_v2(path))
        (self.base / "$RA.txt").write_bytes(b"1234567")
        (self.base / "$RB.txt").write_bytes(b"12345678")
        (self.base / "$RC.txt.txt").write_bytes(b"unrelated-file")

        rows = self.rows()

        for name, payload in (("$IA.txt", b"1234567"), ("$IB.txt", b"12345678")):
            with self.subTest(name=name):
                details = rows[name]
                self.assertTrue(str(details["paired_payload_path"]).endswith("$R" + name[2:]))
                self.assertEqual(details["paired_payload_hashes"]["sha256"], hashlib.sha256(payload).hexdigest())
                self.assertEqual(details["coverage_status"], "i-r-pair-mapped")
                self.assertEqual(details["original_path"], path)
        orphan = rows["$IC.txt"]
        self.assertEqual(orphan["paired_payload_path"], "")
        self.assertEqual(orphan["paired_payload_hashes"], {})
        self.assertEqual(orphan["coverage_status"], "i-file-only")

    def test_different_unicode_suffixes_never_share_content(self) -> None:
        (self.base / "$IABC123.ß").write_bytes(recycle_v2(r"C:\서류.ß"))
        (self.base / "$RABC123.ss").write_bytes(b"12345678")
        row = self.rows()["$IABC123.ß"]
        self.assertEqual(row["recycle_body_status"], "missing")
        self.assertEqual(row["paired_payload_path"], "")
        self.assertEqual(row["paired_payload_hashes"], {})

    def test_bin_compares_utf16_units_even_for_supplementary_letters(self) -> None:
        # The two Deseret letters differ in their low surrogate, which has no case mapping.
        (self.base / "$IABC123.𐐀").write_bytes(recycle_v2(r"C:\file.𐐀"))
        (self.base / "$RABC123.𐐨").write_bytes(b"12345678")
        (self.base / "$IABC124.TxT").write_bytes(recycle_v2(r"C:\file.TxT"))
        (self.base / "$RABC124.txt").write_bytes(b"12345678")
        rows = self.rows()
        self.assertEqual(rows["$IABC123.𐐀"]["paired_payload_hashes"], {})
        self.assertEqual(rows["$IABC124.TxT"]["recycle_body_status"], "present")

    def test_damaged_path_does_not_identify_a_different_file(self) -> None:
        for make in (recycle_v1, recycle_v2):
            (self.base / f"$I{make.__name__}").write_bytes(make(r"C:\x.txt").replace(b"x\0", b"\0\xd8"))
        (self.base / "$INUL").write_bytes(recycle_v2("C:\\x\0other.txt"))
        rows = self.rows()
        for name in ("$Irecycle_v1", "$Irecycle_v2", "$INUL"):
            with self.subTest(name=name):
                row = rows[name]
                self.assertEqual((row["metadata_status"], row["original_path"]), ("partial", ""))
                self.assertEqual(row["deleted_at_filetime"], BASE_FILETIME)
                self.assertEqual(row["recovery"]["confidence"], "low")
                self.assertTrue(row["metadata_issue"])

    def test_unpaired_utf16_units_remain_visible_without_claiming_a_path(self) -> None:
        for make in (recycle_v1, recycle_v2):
            raw = make(r"C:\x.txt").replace(b"x\0", b"\0\xd8")
            (self.base / f"$I{make.__name__}").write_bytes(raw)
        rows = self.rows()
        self.assertEqual(set(rows), {"$Irecycle_v1", "$Irecycle_v2"})
        for row in rows.values():
            self.assertEqual((row["metadata_status"], row["original_path"]), ("partial", ""))
            self.assertEqual(row["original_path_escaped"], r"C:\\\ud800.t\ud800t")

    def test_v1_padding_after_the_path_is_not_part_of_the_name(self) -> None:
        raw = recycle_v1(r"C:\ok.txt")
        (self.base / "$IPAD").write_bytes(raw[:-2] + b"\0\xd8")
        row = self.rows()["$IPAD"]
        self.assertEqual((row["metadata_status"], row["original_path"]), ("parsed", r"C:\ok.txt"))
        self.assertEqual(row["recovery"]["confidence"], "high")

    def test_out_of_range_deletion_time_keeps_the_path_and_raw_ticks(self) -> None:
        path = r"C:\계약.txt"
        raw = bytearray(recycle_v2(path))
        struct.pack_into("<Q", raw, 16, 2**64 - 1)
        (self.base / "$ITIME").write_bytes(raw)
        row = self.rows()["$ITIME"]
        self.assertEqual((row["metadata_status"], row["original_path"]), ("partial", path))
        self.assertEqual((row["deleted_at"], row["deleted_at_100ns"]), ("", ""))
        self.assertEqual(row["deleted_at_filetime"], 2**64 - 1)
        self.assertEqual(row["recovery"]["deletion_state"], "unknown")
        self.assertIn("deleted-at", row["metadata_issue"])

    def test_empty_and_truncated_metadata_withhold_recycled_state(self) -> None:
        path = "C:\\docs\\unit.txt"
        (self.base / "$IA.txt").write_bytes(recycle_v1(path))
        (self.base / "$IB.txt").write_bytes(recycle_v2(path))
        (self.base / "$ID.txt").write_bytes(b"")
        (self.base / "$IE.txt").write_bytes(recycle_v2(path)[:-10])

        rows = self.rows()

        for name in ("$IA.txt", "$IB.txt"):
            with self.subTest(name=name):
                self.assertEqual(rows[name]["metadata_status"], "parsed")
                self.assertEqual(rows[name]["recovery"]["deletion_state"], "recycled")
                self.assertEqual(rows[name]["recovery"]["confidence"], "high")
        for name, status in (("$ID.txt", "unreadable"), ("$IE.txt", "partial")):
            with self.subTest(name=name):
                details = rows[name]
                self.assertEqual(details["metadata_status"], status)
                self.assertEqual(details["original_path"], "")
                self.assertNotEqual(details["recovery"]["deletion_state"], "recycled")
                self.assertNotEqual(details["recovery"]["confidence"], "high")
                self.assertTrue(details["metadata_issue"])


def mft_file(slot: int, sequence: int, name: str, parent: int, *, directory: bool = False, size: int = 1024) -> bytearray:
    data = bytearray(mft_record(size, slot))
    label = data.index("deleted.txt".encode("utf-16le"))
    field = label - 66
    data[field + 64] = len(name)
    data[label : label + len(name) * 2] = name.encode("utf-16le")
    struct.pack_into("<Q", data, field, parent)
    struct.pack_into("<H", data, 0x10, sequence)
    struct.pack_into("<H", data, 0x16, 3 if directory else 1)
    return data


def reference(slot: int, sequence: int) -> int:
    return sequence << 48 | slot


def usn_record(name: str, sequence: int, parent: int, slot: int = 42) -> bytearray:
    data = bytearray(build_minimal_usn_journal(name, datetime(2024, 1, 1, tzinfo=timezone.utc), 0x200))
    struct.pack_into("<QQ", data, 8, reference(slot, sequence), parent)
    return data


class MftUsnLinkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_damaged_record_keeps_volume_slot_and_links_nothing_else(self) -> None:
        size = 4096
        for label, allocated, trim in (("control", 4096, 0), ("wrong-length", 1024, 0), ("clipped-last", 4096, 1)):
            with self.subTest(label=label):
                folder = self.root / label
                folder.mkdir()
                previous = mft_file(2, 3, "previous", reference(5, 1), size=size)
                record = mft_file(3, 3, "third.txt", reference(5, 1), size=size)
                struct.pack_into("<I", record, 0x1C, allocated)
                (folder / "$MFT").write_bytes(bytes(2 * size) + previous + record[: size - trim])
                (folder / "$J").write_bytes(usn_record("slot12.txt", 3, reference(5, 1), 12))

                rows = list(WindowsFilesystemProvider().collect(folder))

                mft = next(
                    row.details
                    for row in rows
                    if row.artifact_type == "mft-record" and row.details["record_offset"] == 3 * size
                )
                usn = next(row.details["usn_bounded_mft_path"] for row in rows if row.artifact_type == "usn-record")
                self.assertEqual(mft["record_number"], "3")
                self.assertFalse(mft["record_number_header_mismatch"])
                self.assertEqual(usn["path_candidate"], "")
                self.assertFalse(usn["complete_within_bounded_mft_cache"])
                if label == "control":
                    self.assertEqual(mft["record_geometry_status"], "consistent")
                else:
                    self.assertEqual(mft["record_geometry_status"], "damaged")
                    self.assertTrue(mft["record_geometry_issues"])
                    self.assertEqual(mft["validation_status"], "valid-with-warnings")

    def test_parent_generation_reuse_leaves_historic_path_unresolved(self) -> None:
        table = bytearray(43 * 1024)
        for slot, record in (
            (5, mft_file(5, 1, ".", reference(5, 1), directory=True)),
            (11, mft_file(11, 4, "newfolder", reference(5, 1), directory=True)),
            (42, mft_file(42, 3, "current.txt", reference(11, 4))),
        ):
            table[slot * 1024 : (slot + 1) * 1024] = record
        (self.root / "$MFT").write_bytes(table)
        journal = bytearray()
        for name, sequence, parent_sequence in (("former.txt", 3, 2), ("current.txt", 3, 4)):
            data = usn_record(name, sequence, reference(11, parent_sequence))
            struct.pack_into("<q", data, 24, len(journal))
            journal.extend(data)
        (self.root / "$J").write_bytes(journal)

        provider = WindowsFilesystemProvider()
        rows = {
            row.details["file_name"]: row.details["usn_bounded_mft_path"]
            for row in provider.collect(self.root)
            if row.artifact_type == "usn-record"
        }
        self.assertEqual(provider.collection_notes, [])
        (self.root / "$J").unlink()
        list(provider.collect(self.root))
        self.assertTrue(any("$UsnJrnl" in note for note in provider.collection_notes))
        for exported in ("$UsnJrnl_$J", "$UsnJrnl.$J", "$UsnJrnl%3A$J", "UsnJrnl_J.bin"):
            with self.subTest(exported=exported):
                (self.root / exported).write_bytes(journal)
                names = {row.details["file_name"] for row in provider.collect(self.root) if row.artifact_type == "usn-record"}
                (self.root / exported).unlink()
                self.assertEqual((names, provider.collection_notes), ({"former.txt", "current.txt"}, []))
        extracted = self.root / "$Extend" / "$UsnJrnl" / "$J"
        extracted.parent.mkdir(parents=True)
        extracted.write_bytes(journal)
        list(provider.collect(self.root))
        self.assertEqual(provider.collection_notes, [])
        for unread in (b"", bytes(4096)):
            extracted.write_bytes(unread)
            list(provider.collect(self.root))
            self.assertEqual(["읽은 기록이 없습니다" in note for note in provider.collection_notes], [True], f"{len(unread)} bytes")
        extracted.unlink()
        # WHY: format: MFTECmd puts "MFT" into the name of every export, so only the columns tell a journal.
        header = "Name,Extension,EntryNumber,SequenceNumber,ParentEntryNumber,ParentSequenceNumber,ParentPath,UpdateSequenceNumber,UpdateTimestamp,UpdateReasons,FileAttributes,OffsetToData,SourceFile"
        mft_only = "EntryNumber,FullPath,Deleted,Created0x10\n42,Users/a.txt,false,2024-01-01 00:00:00\n"
        for text, noted in ((f"{header}\nformer.txt,.txt,42,3,11,2,.\\,0,2024-01-01 00:00:00.0000000,FileDelete,Archive,0,$J\n", False), (mft_only, True)):
            with self.subTest(journal_exported=not noted):
                (self.root / "20240101_MFTECmd_Output.csv").write_text(text, encoding="utf-8")
                list(provider.collect(self.root))
                self.assertEqual([("$UsnJrnl" in note, "\u2014" in note) for note in provider.collection_notes], [(True, False)] if noted else [])
        (self.root / "20240101_MFTECmd_Output.csv").unlink()

        former = rows["former.txt"]
        self.assertTrue(former["file_reference_link"]["file_sequence_match"])
        self.assertFalse(former["file_reference_link"]["parent_sequence_match"])
        self.assertEqual(former["path_candidate"], "")
        self.assertFalse(former["complete_within_bounded_mft_cache"])
        self.assertEqual(former["status"], "unresolved-mft-parent-sequence-mismatch")
        self.assertIn("parent-reference-sequence-mismatch:usn=2,mft=4", former["file_reference_link"]["unresolved_reasons"])
        self.assertEqual(former["current_mft_path"]["path"], "\\newfolder\\current.txt")
        current = rows["current.txt"]
        self.assertEqual(current["path_candidate"], "\\newfolder\\current.txt")
        self.assertTrue(current["complete_within_bounded_mft_cache"])


def container(number: int) -> str:
    return "{00000000-0000-0000-0000-" + f"{number:012d}" + "}"


def usb(hive: Key, control_set: int, pid: str, instance: str, container_number: int) -> None:
    node = hive.path(f"ControlSet{control_set:03d}\\Enum\\USB\\VID_1234&PID_{pid}\\{instance}")
    node.value("ContainerID", REG_SZ, sz(container(container_number)))


def storage(hive: Key, control_set: int, name: str, instance: str, container_number: int) -> None:
    node = hive.path(f"ControlSet{control_set:03d}\\Enum\\USBSTOR\\Disk&Ven_Sample&Prod_{name}&Rev_1\\{instance}&0")
    node.value("ContainerID", REG_SZ, sz(container(container_number)))


class UsbJoinConflictTests(unittest.TestCase):
    def test_instance_prefixes_cannot_distinguish_two_drives_of_one_model(self) -> None:
        hive = Key("ROOT")
        hive.path("Select").value("Current", 4, (1).to_bytes(4, "little"))
        prefix = "0123456789ABCDEF"
        enum = r"ControlSet001\Enum"
        for i in (1, 2):
            usb(hive, 1, "AAAA", f"{prefix}{i}", i)
            parent = hive.path(f"{enum}\\USB\\VID_1234&PID_AAAA\\{prefix}{i}")
            parent.value("ParentIdPrefix", REG_SZ, sz("7&abc&0"))
        for name, serial in (("Clipped", prefix), ("Parent", "7&abc&0")):
            hive.path(f"{enum}\\USBSTOR\\Disk&Ven_Test&Prod_{name}\\{serial}&0")
        storage(hive, 1, "Resolved", prefix, 2)
        storage(hive, 1, "Conflict", prefix + "1", 2)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_hive(root, "Windows/System32/config/SYSTEM", HiveWriter().build(hive))
            rows = {
                row.details["product"]: row.details
                for row in registry.WindowsRegistryProvider().collect(root)
                if row.artifact_type == "windows-usb-device"
            }
        self.assertEqual(rows["Resolved"]["usb_instance_id"], prefix + "2")
        for name in ("Clipped", "Parent", "Conflict"):
            self.assertEqual(rows[name]["usb_instance_id"], "")
            self.assertEqual(rows[name]["usb_key_last_written_at"], "")
            self.assertEqual(len(rows[name]["usb_join_ambiguous_candidates"]), 2)

    def test_serial_and_container_conflict_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Rows carry resolved paths; on Windows the temp dir may be an 8.3 short name.
            root = Path(tmp).resolve()
            for label, current in (("A", 2), ("B", 1)):
                hive = Key("ROOT")
                hive.path("Select").value("Current", 4, current.to_bytes(4, "little"))
                for control_set in (1, 2):
                    usb(hive, control_set, f"{label}00{control_set}", "BASE", 1)
                    storage(hive, control_set, "Baseline", "BASE", 1)
                if label == "A":
                    usb(hive, current, "C001", "SHARED", 2)
                    usb(hive, current, "C002", "OTHER", 3)
                    storage(hive, current, "Conflict", "SHARED", 3)
                    usb(hive, current, "D001", "DIFF1", 4)
                    usb(hive, current, "D002", "DIFF2", 4)
                    storage(hive, current, "Ambiguous", "NO-SERIAL-MATCH", 4)
                write_hive(root, f"{label}/Windows/System32/config/SYSTEM", HiveWriter().build(hive))

            rows = {
                (Path(row.path).relative_to(root).parts[0], row.details["product"]): row.details
                for row in registry.WindowsRegistryProvider().collect(root)
                if row.artifact_type == "windows-usb-device"
            }

        self.assertEqual(rows[("A", "Baseline")]["pid"], "A002")
        self.assertEqual(rows[("B", "Baseline")]["pid"], "B001")
        conflict = rows[("A", "Conflict")]
        self.assertEqual(conflict["pid"], "")
        self.assertEqual(conflict["usb_join_method"], "conflict-serial-vs-container-id")
        self.assertEqual(sorted(item["pid"] for item in conflict["usb_join_ambiguous_candidates"]), ["C001", "C002"])
        ambiguous = rows[("A", "Ambiguous")]
        self.assertEqual(ambiguous["pid"], "")
        self.assertEqual(ambiguous["usb_join_method"], "ambiguous-container-id")
        self.assertEqual(sorted(item["pid"] for item in ambiguous["usb_join_ambiguous_candidates"]), ["D001", "D002"])


def setupapi_section(index: int, *, start: bool = True, body: str = "", status: str = "0x00000000") -> str:
    day = 1 + index % 20
    rows = [f">>>  [Device Install - USB\\VID_1234&PID_{index:04X}\\UNIT{index}]"]
    if start:
        rows.append(f">>>  2024/03/{day:02d} 12:34:56.789: Section start")
    rows.extend([body, f"<<<  [2024/03/{day:02d} 12:36:00.000: Section end]", f"<<<  [Exit Status({status})]", ""])
    return "\r\n".join(rows)


class SetupApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.log = Path(self.temp.name) / "setupapi.dev.log"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_utf16_headers_and_section_times_are_read_together(self) -> None:
        for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
            with self.subTest(encoding=encoding):
                raw = (setupapi_section(1, body="장치") + setupapi_section(2)).encode(encoding)
                self.log.write_bytes(raw)
                summary, first, last = system.collect_setupapi_usb_artifacts(self.log.parent)
                self.assertEqual(summary.details["scan_window_bytes"], len(raw))
                self.assertEqual(first.details["first_install_at"], "2024-03-02T12:34:56.789")
                self.assertEqual(last.details["setupapi_line_numbers"], [6])
                self.assertEqual(last.details["serial_number"], "UNIT2")

    def test_summary_sample_does_not_limit_device_rows(self) -> None:
        self.log.write_bytes("".join(setupapi_section(i) for i in range(101)).encode("ascii"))
        summary, *devices = system.collect_setupapi_usb_artifacts(self.log.parent)
        profile = summary.details["usb_device_review_profile"]
        self.assertEqual((profile["device_count"], len(profile["devices"])), (101, 100))
        self.assertTrue(profile["devices_truncated"])
        self.assertCountEqual([row.details["serial_number"] for row in devices], [f"UNIT{i}" for i in range(101)])

    def test_sections_past_the_500th_keep_their_times(self) -> None:
        for count in (499, 500, 501):
            with self.subTest(count=count):
                self.log.write_bytes("".join(setupapi_section(i) for i in range(1, count + 1)).encode("ascii"))
                entries = system.parse_setupapi_usb_entries(self.log)
                self.assertEqual(len(entries), count)
                for index in (count - 1, count):
                    day = 1 + index % 20
                    entry = entries[index - 1]
                    self.assertTrue(str(entry["device_id"]).endswith(f"\\UNIT{index}"))
                    self.assertEqual(entry["section_start"], f"2024-03-{day:02d}T12:34:56.789")
                    self.assertEqual(entry["section_end"], f"2024-03-{day:02d}T12:36:00.000")

    def test_quoted_device_string_is_the_same_device(self) -> None:
        mention = 'dvi: Parameter = "USB\\VID_1234&PID_0001\\UNIT1"'
        self.log.write_bytes(
            (
                setupapi_section(1, body=mention)
                + setupapi_section(2, start=False)
                + setupapi_section(3, status="0x00000001")
            ).encode("ascii")
        )

        details = next(system.collect_setupapi_usb_artifacts(self.log.parent)).details

        self.assertEqual(details["usb_device_review_profile"]["device_count"], 3)
        first = [entry for entry in details["install_entries"] if str(entry["device_id"]).endswith("\\UNIT1")]
        self.assertEqual(len(first), 2)
        self.assertEqual({entry["device_id"] for entry in first}, {"USB\\VID_1234&PID_0001\\UNIT1"})
        self.assertEqual(len({entry["line_number"] for entry in first}), 2)
        self.assertFalse(details["scan_truncated"])

    def test_each_device_gets_its_own_row_in_the_usb_family_keys(self) -> None:
        """SetupAPI 의 장치가 레지스트리 USB 행 옆에 설 수 있어야 한다 (한 묶음)."""
        storage = (
            ">>>  [Device Install - USBSTOR\\Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.00\\AA11BB22&0]\r\n"
            ">>>  2024/03/05 08:00:00.000: Section start\r\n"
            "<<<  [2024/03/05 08:00:10.000: Section end]\r\n"
            "<<<  [Exit Status(0x00000000)]\r\n\r\n"
        )
        self.log.write_bytes((storage + setupapi_section(7)).encode("ascii"))

        records = list(system.collect_setupapi_usb_artifacts(self.log.parent))
        kinds = [record.artifact_type for record in records]
        self.assertEqual(kinds[0], "usb-setupapi-device-install-candidate", "로그 단위 요약은 그대로")
        devices = [record for record in records if record.artifact_type == "usb-setupapi-device"]
        self.assertEqual(len(devices), 2, "장치마다 한 행")

        by_serial = {str(record.details["serial_number"]): record.details for record in devices}
        flash = by_serial["AA11BB22&0"]
        # The USB family reads exactly these keys, so this row and the registry's line up.
        self.assertEqual(flash["vendor"], "SanDisk")
        self.assertEqual(flash["product"], "Cruzer")
        self.assertEqual(flash["revision"], "1.00")
        self.assertEqual(flash["device_type"], "usb-storage")
        self.assertEqual(flash["first_install_at"], "2024-03-05T08:00:00.000")
        self.assertEqual(flash["timestamp"], flash["first_install_at"])
        self.assertIn("usb-storage-device-candidate", flash["risk_flags"])
        self.assertEqual(flash["evidence_source"], "setupapi.dev.log")

        # A non-storage device still gets a row, with its VID/PID.
        other = by_serial["UNIT7"]
        self.assertEqual((other["vid"], other["pid"]), ("1234", "0007"))
        self.assertEqual(other["device_type"], "usb-device")
        self.assertNotIn("usb-storage-device-candidate", other["risk_flags"])

    def test_the_usb_family_claims_the_new_type_and_shows_연결_시각(self) -> None:
        from rapidtriage.core.triage_rules.engine import load_catalog

        family = next(item for item in load_catalog().families if item["id"] == "usb")
        self.assertIn("usb-setupapi-device", family["types"])
        core = [column["key"] for column in family["core_columns"]]
        # "언제 꽂았나" was behind the column menu.
        for key in ("last_arrival_at", "last_removal_at", "drive_letters"):
            self.assertIn(key, core)
        aux = [column["key"] for column in family["aux_columns"]]
        self.assertNotIn("drive_letters", aux)
        # The serial still carries the device semantic that ties the three sources in 통합 보기.
        serial = next(column for column in family["core_columns"] if column["key"] == "serial_number")
        self.assertEqual(serial["semantic"], "device")
        self.assertIn("usb_serial_number", serial["aliases"])


class UsbEventLogTests(unittest.TestCase):
    """이벤트 로그의 연결·분리 기록도 USB 묶음에 들어온다."""

    def test_connect_and_disconnect_providers_are_usb_device_events(self) -> None:
        from rapidtriage.artifacts.windows.eventlog import (
            event_category_for,
            event_message_template,
        )

        cases = [
            ("Microsoft-Windows-DriverFrameworks-UserMode", "Microsoft-Windows-DriverFrameworks-UserMode/Operational", "2003"),
            ("Microsoft-Windows-DriverFrameworks-UserMode", "Microsoft-Windows-DriverFrameworks-UserMode/Operational", "2100"),
            ("Microsoft-Windows-DriverFrameworks-UserMode", "Microsoft-Windows-DriverFrameworks-UserMode/Operational", "2102"),
            ("Microsoft-Windows-Partition", "Microsoft-Windows-Partition/Diagnostic", "1006"),
        ]
        for provider, channel, event_id in cases:
            with self.subTest(provider=provider, event_id=event_id):
                category, _description = event_category_for(event_id, channel, provider)
                self.assertEqual(category, "usb-device-event")
                template = event_message_template(provider, event_id, category)
                self.assertTrue(template, "연결·분리 이벤트에 읽을 수 있는 문장이 있어야 한다")
                # The device identifier is what ties the event to the registry row and SetupAPI.
                self.assertRegex(template, r"\{(InstanceId|DeviceGuid)")

        # Kernel-PnP was already recognised and stays so.
        self.assertEqual(event_category_for("410", "System", "Microsoft-Windows-Kernel-PnP")[0], "usb-device-event")
        # An unrelated provider is not swept in.
        self.assertNotEqual(
            event_category_for("8001", "Microsoft-Windows-WLAN-AutoConfig/Operational", "Microsoft-Windows-WLAN-AutoConfig")[0],
            "usb-device-event",
        )


if __name__ == "__main__":
    unittest.main()

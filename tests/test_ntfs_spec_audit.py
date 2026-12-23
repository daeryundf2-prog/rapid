"""NTFS values checked against the format documents, with bytes from encoders that are not Rapid's.

Sources: libfsntfs "New Technologies File System (NTFS)", [MS-FSCC], winioctl.h (USN_RECORD_V2/V3/V4), Linux
``fs/ntfs3`` (``ntfs.h``, ``fslog.c``, ``fsntfs.c``) and The Sleuth Kit ``tsk_ntfs.h``.
"""

from __future__ import annotations

import hashlib
import os
import struct
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from rapidtriage.artifacts.windows import filesystem
from rapidtriage.core import ntfs_unalloc, ntfs_volume
from rapidtriage.core.files import classify_file_categories
from rapidtriage.core.ntfs_logfile import LogFileScan, iter_logfile_rows
from rapidtriage.core.triage_rules.base import FlagContext, RowView
from rapidtriage.core.triage_rules.ntfs import SiSetBack
from tests import ntfs_r3_fixtures as log
from tests import ntfs_synthetic as synth
from tests import test_rapidtriage_ntfs_indx as indx
from tests.test_rapid_ntfs_parity import run_ntfs_meta
from tests.triage_cases import row_refs, run_case

USERS = synth.reference(64, 2)
ROOT = synth.reference(5, 5)
ROOT_RECORD = synth.MftSpec(5, sequence=5, directory=True, names=[(".", synth.WIN32_AND_DOS, ROOT)])


def large_sector_record(attributes: list[bytes]) -> bytes:
    """A 4,096-byte FILE record as NTFS writes it on a 4Kn disk: nine update sequence words, one per 512 bytes."""
    record = bytearray(4096)
    record[0:4] = b"FILE"
    struct.pack_into("<HH", record, 4, 0x30, 9)
    struct.pack_into("<HHHHII", record, 0x10, 1, 1, 0x48, 1, 0, 4096)
    at = 0x48
    for attribute in attributes:
        record[at : at + len(attribute)] = attribute
        at += len(attribute)
    record[at : at + 4] = b"\xff\xff\xff\xff"
    struct.pack_into("<I", record, 0x18, at + 8)
    struct.pack_into("<H", record, 0x30, 0x0007)
    for block in range(1, 9):
        tail = block * 512 - 2
        record[0x30 + 2 * block : 0x32 + 2 * block] = record[tail : tail + 2]
        struct.pack_into("<H", record, tail, 0x0007)
    return bytes(record)


class FixupStrideTests(unittest.TestCase):
    """libfsntfs, "The fix-up values": the last 2 bytes of each 512-byte block; ``NTFS_UPDATE_SEQ_STRIDE`` is 512 (TSK)."""

    def boot_sector(self) -> bytes:
        """[MS] boot sector fields: 4,096 bytes per sector, one per cluster, $MFT at cluster 0x01020304, 2^12-byte records."""
        boot = bytearray(512)
        boot[3:11] = b"NTFS    "
        struct.pack_into("<HB", boot, 0x0B, 4096, 1)
        struct.pack_into("<QQ", boot, 0x28, 0x02000000, 0x01020304)
        boot[0x40] = 0xF4
        return bytes(boot)

    def test_volume_label_across_a_block_end_of_a_4kn_record(self) -> None:
        label = "가나다라마바사아자차카타파하거너더러머버서어저처커터퍼허"
        padding = synth._resident(0x50, bytes(376), attribute_id=1)
        record = large_sector_record([padding, synth._resident(0x60, label.encode("utf-16le"), attribute_id=2)])
        self.assertFalse(label.encode("utf-16le") in record)
        with tempfile.TemporaryDirectory() as tmp:
            boot, mft = Path(tmp, "$Boot"), Path(tmp, "$MFT")
            boot.write_bytes(self.boot_sector())
            mft.write_bytes(bytes(3 * 4096) + record)
            fields = ntfs_volume.read_volume_information(boot, mft)
        self.assertEqual((fields["bytes_per_sector"], fields["mft_record_size"], fields["volume_label"]), (4096, 4096, label))

    def test_volume_record_of_a_4kn_disk_without_its_boot_sector(self) -> None:
        """libfsntfs, "MFT entry header": offset 28 holds the total entry size (without $Boot, 1,024 was assumed)."""
        volume = large_sector_record([synth._resident(0x60, "자료".encode("utf-16-le"), attribute_id=1)])
        with tempfile.TemporaryDirectory() as tmp:
            mft = Path(tmp, "$MFT")
            mft.write_bytes(large_sector_record([]) * 3 + volume)
            fields = ntfs_volume.read_volume_information(None, mft)
        self.assertEqual((fields["volume_record_status"], fields.get("volume_label")), ("parsed", "자료"))

    def test_first_run_across_a_block_end_of_a_4kn_record(self) -> None:
        padding = synth._resident(0x50, bytes(344), attribute_id=1)
        runs = b"\x43" + (16).to_bytes(3, "little") + struct.pack("<I", 0x01020304) + b"\x00"
        record = large_sector_record([padding, synth._nonresident(0x80, runs, attribute_id=2, real_size=65536)])
        self.assertFalse(runs in record)
        self.assertEqual(ntfs_unalloc.boot_mft_consistency(self.boot_sector(), record, 4096), ("match", ""))


class MftScanTests(unittest.TestCase):
    """libfsntfs, "The MFT entry": $MFT is an array of entries of one size."""

    def test_file_text_in_resident_data_is_not_a_record(self) -> None:
        """A resident note that holds the word FILE gave a second, deleted record under the number of its host."""
        note = b"PROFILE\r\n[DEFAULT]\r\nPATH=..\r\nTITLE=Annual report of 2023, second edition\r\n"
        blob = synth.build_mft([synth.MftSpec(5, sequence=5, directory=True), synth.MftSpec(40, names=[("win.ini", synth.WIN32, USERS)], resident_data=note)])
        records = filesystem.parse_mft_record_headers(blob)
        self.assertEqual([(record["record_number_candidate"], record["in_use"]) for record in records], [(5, True), (40, True)])

    def test_text_that_repeats_file_does_not_use_up_the_record_limit(self) -> None:
        specs = [synth.MftSpec(number, names=[(f"{number}.txt", synth.WIN32, USERS)], resident_data=b"FILE" * 100) for number in range(60)]
        records = filesystem.parse_mft_record_headers(synth.build_mft(specs))
        self.assertEqual([record["record_number_candidate"] for record in records], list(range(60)))


class AttributeListTests(unittest.TestCase):
    """libfsntfs, "The attribute list entry": file reference, attribute identifier, first VCN."""

    def resolution(self, *specs: synth.MftSpec) -> dict[str, object]:
        return filesystem.parse_mft_record_headers(synth.build_mft(list(specs)))[0]["attribute_list_resolution"]

    def test_entries_of_record_zero_are_found(self) -> None:
        """A fragmented $MFT lists the attributes that stay in record 0 with a reference to record 0."""
        listed = [(0x10, synth.reference(0, 1), 0), (0x80, synth.reference(0, 1), 4)]
        resolution = self.resolution(synth.MftSpec(0, attribute_list_entries=listed, nonresident_runlist=synth.RUNLIST_MIXED))
        self.assertEqual((resolution["resolution_status"], resolution["unresolved_entries"]), ("all-resolved-bounded-scan", []))


    def test_entry_whose_attribute_is_missing_is_not_resolved(self) -> None:
        """The attribute identifier tells the listed $DATA extent from another $DATA of the extension record."""
        extension = synth.MftSpec(6, nonresident_runlist=synth.RUNLIST_MIXED)
        for attribute_type, identifier, status in ((0x80, 4, "all-resolved-bounded-scan"), (0x80, 9, "partial-bounded-resolution"), (0x30, 4, "partial-bounded-resolution")):
            with self.subTest(attribute_type=attribute_type, identifier=identifier):
                listed = [(0x10, synth.reference(5, 1), 0), (attribute_type, synth.reference(6, 1), identifier)]
                resolution = self.resolution(synth.MftSpec(5, attribute_list_entries=listed), extension)
                self.assertEqual(resolution["resolution_status"], status)
                self.assertEqual([entry["resolution_status"] for entry in resolution["unresolved_entries"]], ["extension-record-attribute-not-found"] * (status != "all-resolved-bounded-scan"))


    def test_nonresident_list_is_reported_as_not_read(self) -> None:
        """A long list is stored in clusters; its entries are not in the $MFT file."""
        listed = synth._nonresident(0x20, b"\x21\x01\x00\x10\x00", attribute_id=5, real_size=4096)
        blob = synth.build_mft([synth.MftSpec(40, names=[("big.vhdx", synth.WIN32, USERS)], extra_attribute=listed)])
        (record,) = filesystem.parse_mft_record_headers(blob)
        self.assertEqual(record["attribute_list_resolution"]["resolution_status"], "attribute-list-entries-not-read")
        self.assertTrue(record["validation_checks"]["attribute_list_unresolved_extension_records"])
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "$MFT").write_bytes(blob)
            row = filesystem.build_native_mft_record(Path(tmp, "$MFT"), record, 0)
        profile = row.details["mft_attribute_list_profile"]
        self.assertEqual((profile["present"], profile["resolution_status"]), (True, "attribute-list-entries-not-read"))


class MftNameTests(unittest.TestCase):
    """libfsntfs, "The file name attribute": the name of a file is its $FILE_NAME attribute, a short name has the DOS namespace."""

    def rows(self, *specs: synth.MftSpec) -> dict[str, dict[str, object]]:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "$MFT").write_bytes(synth.build_mft(list(specs)))
            found = filesystem.collect_native_ntfs_artifacts(Path(tmp))
            return {str(row.details["record_number"]): row.details for row in found if row.artifact_type == "mft-record"}

    def test_path_in_the_content_is_not_the_path_of_the_file(self) -> None:
        note = "C:\\Users\\kim\\secret.docx".encode("utf-16le")
        rows = self.rows(
            synth.MftSpec(5, sequence=5, directory=True, names=[(".", synth.WIN32_AND_DOS, synth.reference(5, 5))]),
            synth.MftSpec(40, names=[("todo.txt", synth.WIN32, synth.reference(5, 5))], resident_data=note),
            synth.MftSpec(41, resident_data=note),
            synth.MftSpec(42, names=[("secret.docx", synth.WIN32, synth.reference(5, 5))], resident_data=note),
        )
        self.assertEqual([rows[number]["file_path"] for number in ("40", "41", "42")], ["\\todo.txt", "", "\\secret.docx"])
        self.assertEqual(rows["40"]["path_candidates"], ["C:\\Users\\kim\\secret.docx"])
        self.assertEqual(rows["40"]["mft_path_reconstruction_profile"]["best_available_path"], "\\todo.txt")
        self.assertEqual(rows["41"]["mft_bounded_parent_path"]["path"], "")


    def test_long_name_is_named_before_the_short_one(self) -> None:
        """Windows stores the DOS name of a file before or after the long one; the long one is the name users see."""
        root, documents = synth.reference(5, 5), synth.reference(39, 1)
        rows = self.rows(
            synth.MftSpec(5, sequence=5, directory=True, names=[(".", synth.WIN32_AND_DOS, root)]),
            synth.MftSpec(39, directory=True, names=[("DOCUME~1", synth.DOS, root), ("Documents and Settings", synth.WIN32, root)]),
            synth.MftSpec(40, names=[("SALARY~1.XLS", synth.DOS, documents), ("Salary table 2024.xlsx", synth.WIN32, documents)]),
        )
        self.assertEqual(rows["40"]["file_path"], "\\Documents and Settings\\Salary table 2024.xlsx")
        profile = rows["40"]["mft_path_reconstruction_profile"]
        self.assertEqual((profile["best_file_name"], profile["best_available_path"]), ("Salary table 2024.xlsx", "\\Documents and Settings\\Salary table 2024.xlsx"))
        self.assertEqual([entry["file_name"] for entry in rows["40"]["file_name_entries"]], ["SALARY~1.XLS", "Salary table 2024.xlsx"])


    def test_path_text_across_a_block_end_is_whole(self) -> None:
        path = "C:\\Users\\kim\\Documents\\2024\\contract-final-version.docx"
        blob = synth.build_mft([synth.MftSpec(40, names=[("a.txt", synth.WIN32, USERS)], resident_data=bytes(180) + path.encode("utf-16le"))])
        self.assertFalse(path.encode("utf-16le") in blob)
        (record,) = filesystem.parse_mft_record_headers(blob)
        self.assertEqual(record["path_candidates"], [path])


    def test_name_with_an_unpaired_surrogate_is_not_shortened(self) -> None:
        """libfsntfs: "The name string is not strict UTF-16 since it allows for unpaired surrogates"."""
        names = [("report.pdf", synth.WIN32, USERS), ("report\ud800.pdf", synth.WIN32, USERS)]
        (record,) = filesystem.parse_mft_record_headers(synth.build_mft([synth.MftSpec(40, names=names)]))
        self.assertEqual([entry["file_name"] for entry in record["file_name_entries"]], ["report.pdf", "report\ufffd.pdf"])
        scan = filesystem.parse_usn_record_scan(synth.usn_v2("report\ud800.pdf", 0x100, synth.reference(40, 1), USERS, 0, synth.ticks(1)))
        self.assertEqual((scan["records"][0]["file_name"], scan["records"][0]["file_name_decode_status"]), ("report\ufffd.pdf", "invalid-utf16"))


class FlagNameTests(unittest.TestCase):
    """[MS-FSCC] 2.6 File Attributes, winnt.h FILE_ATTRIBUTE_*, winioctl.h USN_REASON_*."""

    def test_documented_file_attributes_are_not_unknown(self) -> None:
        attributes = 0x0010_2220 | 0x0040_0000
        scan = filesystem.parse_usn_record_scan(synth.usn_v2("a.mp4", 0x8000, synth.reference(40, 1), USERS, 0, synth.ticks(1), attributes=attributes))
        (record,) = scan["records"]
        self.assertEqual(record["file_attribute_names"], ["ARCHIVE", "SPARSE_FILE", "NOT_CONTENT_INDEXED", "UNPINNED", "RECALL_ON_DATA_ACCESS"])
        self.assertEqual(record["unknown_file_attribute_mask"], 0)

    def test_directory_flag_of_a_file_name_attribute(self) -> None:
        """libfsntfs, "File attribute flags": 0x10000000 is a directory, 0x00000010 is not used by NTFS."""
        value = synth.file_name("Users", synth.reference(5, 5), (synth.ticks(1),) * 4)
        value = value[:56] + struct.pack("<I", 0x1000_0010 & ~0x10) + value[60:]
        self.assertEqual(filesystem.parse_file_name_attribute(value)["file_attribute_names"], ["DIRECTORY"])

    def test_documented_reasons_are_not_unknown(self) -> None:
        for reason, name in ((0x0040_0000, "TRANSACTED_CHANGE"), (0x0080_0000, "INTEGRITY_CHANGE"), (0x0100_0000, "DESIRED_STORAGE_CLASS_CHANGE")):
            with self.subTest(name=name):
                (record,) = filesystem.parse_usn_record_scan(synth.usn_v2("a", reason | 0x8000_0000, synth.reference(40, 1), USERS, 0, synth.ticks(1)))["records"]
                self.assertEqual((record["reason_flags"], record["unknown_reason_mask"], record["validation_status"]), ([name, "CLOSE"], 0, "valid"))


class NonresidentAttributeTests(unittest.TestCase):
    def test_last_vcn_of_an_attribute_without_clusters(self) -> None:
        """ntfs3 ``struct ATTR_NONRESIDENT``: the cluster count is evcn + 1, so evcn is -1 when nothing is allocated."""
        attribute = bytearray(synth._nonresident(0x80, b"\x00", attribute_id=3, real_size=0))
        struct.pack_into("<q", attribute, 24, -1)
        parsed = filesystem.parse_mft_attribute(bytes(attribute), 0)
        self.assertEqual(parsed["nonresident_metadata"]["highest_vcn"], -1)


class UsnReferenceTests(unittest.TestCase):
    """winioctl.h USN_RECORD_V3: FileReferenceNumber is a FILE_ID_128; NTFS puts its 64-bit file reference in the low half."""

    def test_v3_and_v4_references_of_ntfs_have_a_record_number(self) -> None:
        reference = synth.reference(40, 7)
        for blob in (synth.usn_v3("a.txt", 0x100, reference, USERS, 8, synth.ticks(1)), synth.usn_v4(reference, USERS, 8, 0x100, [(0, 4096)])):
            (record,) = filesystem.parse_usn_record_scan(blob)["records"]
            with self.subTest(version=record["major_version"]):
                decoded = record["file_reference_number_decoded"]
                self.assertEqual((decoded.get("record_number"), decoded.get("sequence_number")), (40, 7))
                self.assertEqual(record["parent_file_reference_number_decoded"].get("record_number"), 64)

    def test_128_bit_file_id_is_not_cut_to_an_mft_record(self) -> None:
        """An ID with a high half (ReFS, or damage) is no $MFT record; its low bits named the file of another record."""
        volume = [
            synth.MftSpec(5, sequence=5, directory=True, names=[(".", synth.WIN32_AND_DOS, synth.reference(5, 5))]),
            synth.MftSpec(64, sequence=2, directory=True, names=[("Users", synth.WIN32_AND_DOS, synth.reference(5, 5))]),
        ]
        cache = filesystem.build_mft_bounded_path_cache(filesystem.parse_mft_record_headers(synth.build_mft(volume)))
        (record,) = filesystem.parse_usn_record_scan(synth.usn_v3("a.txt", 0x100, 1 << 100 | 40, 1 << 100 | USERS, 8, synth.ticks(1)))["records"]
        found = filesystem.usn_bounded_mft_path_correlation(record, cache)
        self.assertEqual((found["path_candidate"], found["parent_file_reference_number"]), ("", ""))


    def test_record_number_of_a_change_record_is_the_mft_record(self) -> None:
        """MS FILE_REFERENCE: 48 bits of record number, 16 bits of sequence number; the row and its $MFT row name the same record."""
        reference = synth.reference(40, 7)
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "$MFT").write_bytes(synth.build_mft([synth.MftSpec(40, sequence=7, names=[("a.txt", synth.WIN32, USERS)])]))
            Path(tmp, "$J").write_bytes(synth.usn_v2("a.txt", 0x8000, reference, USERS, 8, synth.ticks(1)))
            rows = {row.artifact_type: row.details for row in filesystem.collect_native_ntfs_artifacts(Path(tmp))}
        usn, mft = rows["usn-record"], rows["mft-record"]
        self.assertEqual((usn["record_number"], usn["sequence_number"], usn["file_reference_number"]), ("40", 7, str(reference)))
        self.assertEqual((usn["record_number"], usn["sequence_number"]), (mft["record_number"], mft["sequence_number"]))
        self.assertEqual((usn["source_viewer_locator"]["frn"], mft["source_viewer_locator"]["frn"]), (str(reference), str(reference)))
        self.assertIn(f"FRN {reference} ", usn["source_viewer_locator"]["source_citation"])


class NtfsMetaRowTests(unittest.TestCase):
    """Rows of the ntfs-meta analysis (``MFT.bin`` / ``UsnJrnl_J.bin``)."""

    def rows(self, specs: list[synth.MftSpec], journal: bytes = b"") -> list[dict[str, object]]:
        _summary, rows = run_ntfs_meta(synth.build_mft(specs), journal, "python")
        return [row["details"] for row in rows if row["details"]["source"] in {"mft", "usn"}]

    def test_size_is_the_size_of_the_unnamed_data_stream(self) -> None:
        """[CARRIER05] p. 363 in libfsntfs: the sizes in $FILE_NAME "do not always contain accurate values"."""
        zone = synth._resident(0x80, b"[ZoneTransfer]\r\nZoneId=3\r\n", attribute_id=6, name="Zone.Identifier")
        later_extent = bytearray(synth._nonresident(0x80, synth.RUNLIST_MIXED, attribute_id=6, real_size=0))
        struct.pack_into("<Q", later_extent, 16, 512)
        written = synth.MftSpec(40, names=[("a.txt", synth.WIN32, USERS)], resident_data=b"x" * 77)
        stale = bytearray(synth.mft_record(written))
        name_size = stale.index("a.txt".encode("utf-16le")) - 66 + 48
        self.assertEqual(struct.unpack_from("<Q", stale, name_size)[0], 77)
        struct.pack_into("<Q", stale, name_size, 0)
        cases = {
            "resident": (bytes(stale), 77),
            "nonresident": (synth.mft_record(synth.MftSpec(40, nonresident_runlist=synth.RUNLIST_MIXED)), 123_457),
            "stream only": (synth.mft_record(synth.MftSpec(40, names=[("d", synth.WIN32, USERS)], directory=True, extra_attribute=zone)), None),
            "later extent": (synth.mft_record(synth.MftSpec(40, extra_attribute=bytes(later_extent))), None),
        }
        for label, (record, size) in cases.items():
            with self.subTest(label):
                _summary, (row, *_rest) = run_ntfs_meta(bytes(40 * 1024) + record, b"", "python")
                self.assertEqual(row["details"]["size"], size)


    def test_change_record_does_not_get_the_path_of_a_reused_parent(self) -> None:
        """Record 50 was \\old when "a.txt" changed (sequence 3) and is \\Payroll now (sequence 4)."""
        root = synth.reference(5, 5)
        specs = [
            synth.MftSpec(5, sequence=5, directory=True, names=[(".", synth.WIN32_AND_DOS, root)]),
            synth.MftSpec(50, sequence=4, directory=True, names=[("Payroll", synth.WIN32, root)]),
            synth.MftSpec(51, sequence=1, directory=True, names=[("lost", synth.WIN32, synth.reference(9_000, 1))]),
        ]
        parents = (synth.reference(50, 3), synth.reference(50, 4), synth.reference(51, 1), synth.reference(8_000, 1))
        journal = b"".join(synth.usn_v2("a.txt", 0x100, synth.reference(60, 7), parent, index, synth.ticks(index)) for index, parent in enumerate(parents))
        rows = [row for row in self.rows(specs, journal) if row["source"] == "usn"]
        self.assertEqual([row["path"] for row in rows], ["a.txt", "\\Payroll\\a.txt", "\\lost\\a.txt", "a.txt"])
        self.assertEqual(
            [row["path_status"] for row in rows],
            ["partial-parent-sequence-mismatch", "reconstructed-bounded-parent-cache"] + ["partial-parent-outside-bounded-scan"] * 2,
        )
        self.assertEqual({(row["entry_number"], row["sequence_number"]) for row in rows}, {(60, 7)})


    def test_files_of_a_deleted_folder_keep_its_path(self) -> None:
        """MS FILE_RECORD_SEGMENT_HEADER.SequenceNumber is "incremented each time that a file record segment is freed"."""
        root = synth.reference(5, 5)
        specs = [
            synth.MftSpec(5, sequence=5, directory=True, names=[(".", synth.WIN32_AND_DOS, root)]),
            synth.MftSpec(50, sequence=4, in_use=False, directory=True, names=[("plans", synth.WIN32, root)]),
            synth.MftSpec(60, sequence=8, in_use=False, names=[("a.txt", synth.WIN32, synth.reference(50, 3))]),
        ]
        journal = b"".join(
            synth.usn_v2("a.txt", 0x8000_0200, synth.reference(60, 7), synth.reference(50, sequence), index, synth.ticks(index)) for index, sequence in enumerate((3, 2))
        )
        rows = self.rows(specs, journal)
        self.assertEqual([row["path"] for row in rows[1:]], ["\\plans", "\\plans\\a.txt", "\\plans\\a.txt", "a.txt"])
        cache = filesystem.build_mft_bounded_path_cache(filesystem.parse_mft_record_headers(synth.build_mft(specs)))
        found = [filesystem.usn_bounded_mft_path_correlation(record, cache) for record in filesystem.parse_usn_record_scan(journal)["records"]]
        self.assertEqual([(item["path_candidate"], item["file_reference_link"]["file_sequence_match"]) for item in found], [("\\plans\\a.txt", True), ("", True)])


    def test_file_in_the_root_directory(self) -> None:
        """libfsntfs: record 5 is the root directory; its $FILE_NAME is "." and it is its own parent."""
        root = synth.reference(5, 5)
        specs = [
            synth.MftSpec(5, sequence=5, directory=True, names=[(".", synth.WIN32_AND_DOS, root)]),
            synth.MftSpec(40, sequence=7, names=[("pagefile.sys", synth.WIN32, root)]),
        ]
        journal = synth.usn_v2("pagefile.sys", 0x100, synth.reference(40, 7), root, 0, synth.ticks(1)) + synth.usn_v2("gone.txt", 0x200, synth.reference(41, 1), root, 1, synth.ticks(2))
        rows = self.rows(specs, journal)
        self.assertEqual([row["path"] for row in rows], ["\\", "\\pagefile.sys", "\\pagefile.sys", "\\gone.txt"])
        cache = filesystem.build_mft_bounded_path_cache(filesystem.parse_mft_record_headers(synth.build_mft(specs)))
        found = [filesystem.usn_bounded_mft_path_correlation(record, cache)["path_candidate"] for record in filesystem.parse_usn_record_scan(journal)["records"]]
        self.assertEqual(found, ["\\pagefile.sys", "\\gone.txt"])


    def test_name_and_size_in_an_extension_record_belong_to_the_base_record(self) -> None:
        """libfsntfs, "The MFT entry header": the base record file reference names the entry an extension entry belongs to."""
        root = synth.reference(5, 5)

        def extension(number: int, base: int, **parts: object) -> synth.MftSpec:
            return synth.MftSpec(number, base_reference=base, standard_information=False, **parts)

        specs = [
            synth.MftSpec(5, sequence=5, directory=True, names=[(".", synth.WIN32_AND_DOS, root)]),
            synth.MftSpec(40, sequence=7, directory=True, attribute_list_entries=[(0x30, synth.reference(41, 1), 1)]),
            extension(41, synth.reference(40, 7), names=[("Archive", synth.WIN32, root)]),
            synth.MftSpec(42, sequence=2, names=[("BIGFIL~1.VHD", synth.DOS, synth.reference(40, 7))]),
            extension(43, synth.reference(42, 2), names=[("Big file.vhdx", synth.WIN32, synth.reference(40, 7))], nonresident_runlist=synth.RUNLIST_MIXED),
            synth.MftSpec(44, sequence=9),
            extension(45, synth.reference(44, 3), names=[("of an earlier file.txt", synth.WIN32, root)]),
        ]
        rows = {row["entry_number"]: row for row in self.rows(specs)}
        self.assertEqual([rows[number]["path"] for number in (40, 42, 44)], ["\\Archive", "\\Archive\\Big file.vhdx", ""])
        self.assertEqual((rows[42]["name"], rows[42]["parent_entry_number"], rows[42]["size"]), ("Big file.vhdx", 40, 123_457))
        self.assertEqual(rows[42]["fn_created_at"], rows[43]["fn_created_at"])
        self.assertEqual([rows[number]["base_entry_number"] for number in (40, 41, 42, 43)], [None, 40, None, 42])
        self.assertEqual([rows[number]["path"] for number in (41, 43, 45)], ["\\Archive", "\\Archive\\Big file.vhdx", "of an earlier file.txt"])
        self.assertEqual({rows[number]["path_status"] for number in (41, 43, 45)}, {"extension-record-of-base-entry"})


class ExtensionRecordTests(unittest.TestCase):
    def test_collector_rows_of_a_base_record_and_its_extension_records(self) -> None:
        """libfsntfs, "The MFT entry header": a base record file reference marks an entry with "additional attributes for another MFT entry"."""
        root = synth.reference(5, 5)
        blob = synth.build_mft([
            synth.MftSpec(5, sequence=5, directory=True, names=[(".", synth.WIN32_AND_DOS, root)]),
            synth.MftSpec(40, sequence=7, attribute_list_entries=[(0x30, synth.reference(41, 1), 1), (0x80, synth.reference(42, 1), 4)]),
            synth.MftSpec(41, base_reference=synth.reference(40, 7), standard_information=False, names=[("Big file.vhdx", synth.WIN32, root)]),
            synth.MftSpec(42, base_reference=synth.reference(40, 7), standard_information=False, nonresident_runlist=synth.RUNLIST_MIXED),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "$MFT").write_bytes(blob)
            rows = {row.details["record_number"]: row.details for row in filesystem.collect_native_ntfs_artifacts(Path(tmp)) if row.artifact_type == "mft-record"}
        self.assertEqual(rows["40"]["file_path"], "\\Big file.vhdx")
        kinds = {number: (rows[number]["recovery"]["candidate_kind"], rows[number]["recovery"].get("subtype")) for number in ("40", "42")}
        self.assertEqual(kinds, {"40": ("existing", None), "42": ("existing", "mft-extension-record")})
        self.assertIn("$MFT record 40 (sequence 7)", rows["42"]["recovery"]["limitations"][0])


class TimestampRuleTests(unittest.TestCase):
    def analysis(self, si: tuple[int, int, int, int], fn: tuple[int, int, int, int]) -> dict[str, object]:
        names = [filesystem.parse_file_name_attribute(synth.file_name("a.txt", USERS, fn))]
        return filesystem.mft_timestamp_stomping_analysis(filesystem.parse_standard_information(synth.standard_information(si)), names)

    def test_copied_file_is_not_called_time_stomping(self) -> None:
        """Microsoft KB 299648: a copy "keeps the same modified date and time but changes the created date and time"."""
        copied, written = synth.ticks(1), synth.ticks(1) - 90 * 86_400 * 10_000_000
        copy = self.analysis((copied, written, copied, copied), (copied,) * 4)
        self.assertEqual((copy["suspected"], copy["risk_flags"], copy["mismatch_count"]), (None, [], 1))
        backdated = self.analysis((written, written, copied, copied), (copied,) * 4)
        self.assertEqual((backdated["suspected"], backdated["anomaly_indicators"]), (None, ["created_at:sia-earlier-than-fna"]))


class UsnPathClaimTests(unittest.TestCase):
    def test_path_below_an_unknown_folder_is_not_complete(self) -> None:
        """The parent "reports" is in the scan, its own parent (record 9000) is not: \\reports\\a.txt has no known start."""
        specs = [
            synth.MftSpec(50, sequence=4, directory=True, names=[("reports", synth.WIN32, synth.reference(9_000, 1))]),
            synth.MftSpec(60, sequence=7, names=[("a.txt", synth.WIN32, synth.reference(50, 4))]),
        ]
        cache = filesystem.build_mft_bounded_path_cache(filesystem.parse_mft_record_headers(synth.build_mft(specs)))
        for name in ("a.txt", "earlier name.txt"):
            (record,) = filesystem.parse_usn_record_scan(synth.usn_v2(name, 0x100, synth.reference(60, 7), synth.reference(50, 4), 0, synth.ticks(1)))["records"]
            found = filesystem.usn_bounded_mft_path_correlation(record, cache)
            with self.subTest(name=name):
                self.assertEqual((found["path_candidate"], found["complete_within_bounded_mft_cache"]), (f"\\reports\\{name}", False))


class DamagedJournalTests(unittest.TestCase):
    def test_damaged_record_of_a_system_file_hides_no_other_record(self) -> None:
        """winioctl.h: USN_RECORD_V2 has SecurityId at 48 and FileAttributes at 52, where a v4 record has its length and version."""
        damaged = bytearray(synth.usn_v2("pagefile.sys", 0x2, synth.reference(40, 7), USERS, 0, synth.ticks(0), attributes=0x4))
        struct.pack_into("<I", damaged, 48, 5_000)
        struct.pack_into("<H", damaged, 58, 0)
        intact = [synth.usn_v2(f"{index:03d}.docx", 0x8000_0200, synth.reference(100 + index, 1), USERS, 88 * (index + 1), synth.ticks(index)) for index in range(80)]
        scan = filesystem.parse_usn_record_scan(bytes(damaged) + b"".join(intact))
        self.assertEqual([record["file_name"] for record in scan["records"]], [f"{index:03d}.docx" for index in range(80)])
        self.assertEqual(scan["skipped_bytes_during_scan"], len(damaged))


class UsnReplayTests(unittest.TestCase):
    """winioctl.h USN_RECORD_V2: FileName is the name at the time of the change; the $MFT holds the state after the last one."""

    def transitions(self, specs: list[synth.MftSpec], journal: bytes) -> list[tuple[object, ...]]:
        cache = filesystem.build_mft_bounded_path_cache(filesystem.parse_mft_record_headers(synth.build_mft(specs)))
        preview = filesystem.usn_bounded_state_replay_preview(filesystem.parse_usn_record_scan(journal)["records"], cache)
        return [(item["transition"], item["previous_path"], item["new_path"], item["confidence"]) for item in preview["transitions"]]

    def test_deleted_file_does_not_get_the_path_of_the_next_file_in_its_record(self) -> None:
        root = synth.reference(5, 5)
        specs = [
            synth.MftSpec(5, sequence=5, directory=True, names=[(".", synth.WIN32_AND_DOS, root)]),
            synth.MftSpec(40, sequence=3, names=[("holiday.jpg", synth.WIN32, root)]),
        ]
        deletion = synth.usn_v2("accounts.xlsx", 0x8000_0200, synth.reference(40, 2), root, 8, synth.ticks(1))
        self.assertEqual(self.transitions(specs, deletion), [("delete", "\\accounts.xlsx", "", "high")])
        orphan = synth.usn_v2("accounts.xlsx", 0x8000_0200, synth.reference(40, 2), synth.reference(700, 1), 8, synth.ticks(1))
        self.assertEqual(self.transitions(specs, orphan), [("delete", "", "", "medium")])

    def test_rename_without_its_old_name_record_has_no_previous_path(self) -> None:
        """The journal starts after RENAME_OLD_NAME; the $MFT path is the new name, or a later one."""
        root = synth.reference(5, 5)
        specs = [
            synth.MftSpec(5, sequence=5, directory=True, names=[(".", synth.WIN32_AND_DOS, root)]),
            synth.MftSpec(40, sequence=2, names=[("final.docx", synth.WIN32, root)]),
        ]
        renamed = synth.usn_v2("draft 2.docx", 0x2000, synth.reference(40, 2), root, 8, synth.ticks(1))
        self.assertEqual(self.transitions(specs, renamed), [("rename-new-name", "", "\\draft 2.docx", "medium")])


    def test_events_of_two_files_in_one_record_are_not_paired(self) -> None:
        """MS MFT_SEGMENT_REFERENCE: a reused record has another sequence number."""
        records = filesystem.parse_usn_record_scan(
            synth.usn_v2("old.txt", 0x1000, synth.reference(40, 2), USERS, 8, synth.ticks(1))
            + synth.usn_v2("first.txt", 0x100, synth.reference(41, 2), USERS, 9, synth.ticks(2))
            + synth.usn_v2("other.txt", 0x2000, synth.reference(40, 3), USERS, 10, synth.ticks(3))
            + synth.usn_v2("second.txt", 0x8000_0200, synth.reference(41, 3), USERS, 11, synth.ticks(4))
        )["records"]
        self.assertEqual(filesystem.usn_rename_pair_preview(records)["candidate_pair_count"], 0)
        self.assertEqual(filesystem.usn_delete_lifecycle_preview(records)["paired_create_delete_count"], 0)


class IndexSlackTests(unittest.TestCase):
    """libfsntfs, "The index entry"; Carrier p. 268: entries that move to another node stay in the slack of the old one."""

    def rows(self, blob: bytes) -> list[dict[str, object]]:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "Docs_$I30").write_bytes(blob)
            return [row.details for row in filesystem.WindowsFilesystemProvider().collect(Path(tmp)) if row.artifact_type.startswith("indx-")]

    def test_entry_moved_by_a_node_split_is_not_deleted(self) -> None:
        moved, gone = indx.index_entry(71, "zebra.docx", indx.ALPHA), indx.index_entry(72, "zero.docx", indx.ALPHA)
        first = indx.index_buffer([indx.index_entry(70, "alpha.docx", indx.ALPHA)], moved + gone)
        inventory, *rows = self.rows(first + indx.index_buffer([moved], vcn=1))
        slack = {row["file_name"]: row for row in rows if row["entry_region"] == "slack"}
        self.assertEqual({name: row["deleted_hint"] for name, row in slack.items()}, {"zebra.docx": False, "zero.docx": True})
        self.assertEqual(slack["zebra.docx"]["recovery"]["candidate_kind"], "existing")
        self.assertEqual((inventory["deleted_name_count"], inventory["deleted_name_samples"]), (1, ["zero.docx"]))

    def test_former_name_of_a_renamed_file_is_not_a_deleted_file(self) -> None:
        """The same file reference (record and sequence number) is in the used area under its new name."""
        blob = indx.index_buffer([indx.index_entry(70, "contract signed.docx", indx.ALPHA)], indx.index_entry(70, "contract.docx", indx.ALPHA))
        _inventory, _live, former = self.rows(blob)
        self.assertEqual((former["file_name"], former["deleted_hint"], former["current_file_name"]), ("contract.docx", False, "contract signed.docx"))


    def test_live_entries_with_unusual_values_are_listed(self) -> None:
        """libfsntfs: POSIX names hold ":" and names hold unpaired surrogates; a time can be any FILETIME (1970 from an archive)."""
        unix_epoch = 116_444_736_000_000_000
        odd_times = indx.index_entry(70, "from-tar.txt", (unix_epoch, unix_epoch, indx.ALPHA[2], 0))
        posix = bytearray(indx.index_entry(71, "a:b.txt", indx.ALPHA))
        posix[0x10 + 65] = 0
        surrogate = bytearray(indx.index_entry(72, "x?y.txt", indx.ALPHA))
        struct.pack_into("<H", surrogate, 0x10 + 66 + 2, 0xD800)
        inventory, *rows = self.rows(indx.index_buffer([odd_times, bytes(posix), bytes(surrogate)]))
        self.assertEqual([(row["file_name"], row["entry_region"]) for row in rows], [("from-tar.txt", "allocated"), ("a:b.txt", "allocated"), ("x\ufffdy.txt", "allocated")])
        self.assertEqual((rows[0]["fn_created_at"], rows[0]["fn_accessed_at"]), ("1970-01-01T00:00:00+00:00", ""))
        self.assertEqual([row["validation_warnings"] for row in rows], [["filetime-implausible"], [], ["name-not-utf16"]])
        self.assertEqual(inventory["allocated_entry_count"], 3)

    def test_damaged_live_entry_does_not_hide_the_entries_behind_it(self) -> None:
        damaged = bytearray(indx.index_entry(70, "alpha.docx", indx.ALPHA))
        struct.pack_into("<H", damaged, 8, 7)
        _inventory, *rows = self.rows(indx.index_buffer([bytes(damaged), indx.index_entry(71, "bravo.docx", indx.ALPHA), indx.index_entry(72, "charlie.docx", indx.ALPHA)]))
        self.assertEqual([(row["file_name"], row["entry_region"], row["deleted_hint"]) for row in rows], [("bravo.docx", "allocated", False), ("charlie.docx", "allocated", False)])


class LogFilePageTests(unittest.TestCase):
    """Linux ntfs3 fslog.c: ``read_log_rec_buf`` (last LSN of the page, wrap to the first page), ``log_init_pg_hdr`` (first page 4)."""

    def fill(self, page: int, sequence: int, rest: bytes, names: list[str], last: str = "", *, copy: bool = False) -> tuple[bytes, bytes]:
        """``(page, rest of its last record)``: ``rest`` of an earlier record, one record per name, then one that crosses the end."""
        blob = rest + bytes(-len(rest) % 8)
        lsn = 0
        for name in [*names, *([last] if last else [])]:
            at = log.DATA_OFFSET + len(blob)
            lsn = log.lsn_for(page * log.PAGE + at, sequence)
            image = b"FILE" + bytes(60) + log.file_name_value(name, parent=5, created="2024-05-01T10:00:00Z")
            if name == last:
                image = image.rjust(log.PAGE - at + 60, b"\x11")
            blob += log.log_record(lsn=lsn, redo_op=0x02, undo_op=0, redo=image)
        room = log.PAGE - log.DATA_OFFSET
        return log.page_with(blob[:room], log.PAGE if last else log.DATA_OFFSET + len(blob), last_lsn=lsn, copy_of=page * log.PAGE if copy else 0), blob[room:]

    def parse(self, *pages: bytes) -> tuple[list[tuple[object, object]], LogFileScan]:
        restart = log.rstr_page(log.lsn_for(4 * log.PAGE))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "LogFile.bin")
            path.write_bytes(restart * 2 + b"".join(pages))
            scan = LogFileScan()
            rows = list(iter_logfile_rows(path, scan=scan))
        return [(row.get("file_name"), row.get("spanning_reassembled")) for row in rows], scan

    EMPTY = b"\xff" * log.PAGE

    def test_tail_copy_is_not_joined_with_the_page_behind_it(self) -> None:
        """Page 2 is a tail copy of page 5; the rest of its last record is on page 6, not on tail copy 3."""
        fifth, rest = self.fill(5, 3, b"", ["one.txt"], last="payroll.xlsx")
        sixth, _ = self.fill(6, 3, rest, ["two.txt"])
        other, _ = self.fill(4, 3, b"", ["x.txt"])
        rows, scan = self.parse(fifth, other, other, fifth, sixth, self.EMPTY)
        self.assertEqual(rows, [("one.txt", None), ("payroll.xlsx", True), ("x.txt", None), ("two.txt", None)])
        self.assertEqual((scan.unresolved_spanning_records, scan.duplicate_lsn_records), (0, 3))

    def test_newest_page_that_is_only_in_the_tail_copies(self) -> None:
        """As in the CFReDS data leakage image: both tail copies hold page 6, the page itself is still that of the round before."""
        fifth, rest = self.fill(5, 4, b"", ["one.txt"], last="payroll.xlsx")
        newest, _ = self.fill(6, 4, rest, ["two.txt", "three.txt"], copy=True)
        copy, _ = self.fill(6, 4, rest, ["two.txt"], copy=True)
        stale, _ = self.fill(6, 3, b"", ["earlier.txt"])
        for copies in ((newest, copy), (copy, newest)):
            rows, scan = self.parse(*copies, self.EMPTY, fifth, stale)
            self.assertEqual(sorted(rows, key=str), sorted([("one.txt", None), ("payroll.xlsx", True), ("two.txt", None), ("three.txt", None), ("earlier.txt", None)], key=str))
            self.assertEqual((scan.unresolved_spanning_records, scan.duplicate_lsn_records), (0, 1))

    def test_page_of_an_earlier_round_does_not_complete_a_record(self) -> None:
        fifth, _rest = self.fill(5, 4, b"", ["new.txt"], last="payroll.xlsx")
        _before, old_rest = self.fill(5, 3, b"", ["old.txt"], last="budget-2019-old.xlsx")
        sixth, _ = self.fill(6, 3, old_rest, ["earlier.txt"])
        rows, scan = self.parse(self.EMPTY, self.EMPTY, self.EMPTY, fifth, sixth)
        self.assertEqual(rows, [("new.txt", None), (None, False), ("earlier.txt", None)])
        self.assertEqual(scan.unresolved_spanning_records, 1)

    def test_record_on_the_last_page_continues_on_the_first_log_page(self) -> None:
        last, rest = self.fill(6, 3, b"", ["one.txt"], last="payroll.xlsx")
        first, _ = self.fill(4, 4, rest, ["two.txt"])
        rows, scan = self.parse(self.EMPTY, self.EMPTY, first, self.EMPTY, last)
        self.assertEqual(rows, [("two.txt", None), ("one.txt", None), ("payroll.xlsx", True)])
        self.assertEqual(scan.unresolved_spanning_records, 0)

    def test_records_behind_a_damaged_page_are_found(self) -> None:
        fifth, rest = self.fill(5, 3, b"", ["one.txt"], last="payroll.xlsx")
        sixth, _ = self.fill(6, 3, rest, ["two.txt", "three.txt"])
        damaged = bytearray(fifth)
        damaged[1022:1024] = b"\x99\x99"
        rows, scan = self.parse(self.EMPTY, self.EMPTY, self.EMPTY, bytes(damaged), sixth)
        self.assertEqual((rows, scan.corrupt_pages), ([("two.txt", None), ("three.txt", None)], 1))


class LogFileInventoryTests(unittest.TestCase):
    def inventory(self, blob: bytes) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "$LogFile").write_bytes(blob)
            return next(iter(filesystem.logfile.collect_ntfs_logfile_artifacts(Path(tmp)))).details

    def test_scan_of_a_part_is_not_completed_and_counts_every_page(self) -> None:
        """A $LogFile is 64 MiB on most volumes; the inventory reads the first 8 MiB."""
        details = self.inventory(log.rstr_page(1) * 2 + (b"RCRD" + bytes(4092)) * 2_100)
        self.assertEqual((details["scan_bytes"], details["scan_truncated"]), (8 * 1024 * 1024, True))
        self.assertFalse(details["validation_checks"]["bounded_scan_completed"])
        self.assertEqual(details["signature_counts"], [{"value": "log_record_page", "count": 2_046}, {"value": "restart_page", "count": 2}])
        self.assertTrue(self.inventory(log.logfile())["validation_checks"]["bounded_scan_completed"])


    def test_word_in_a_file_name_is_not_an_operation(self) -> None:
        name = "C:\\Users\\kim\\Deleted items\\Removed clients.docx"
        (hint,) = self.inventory(b"RCRD" + bytes(60) + name.encode("utf-16le") + bytes(64))["transaction_operation_hints"]
        self.assertEqual((hint["operation_candidate"], hint["operation_keyword_hits"], hint["confidence"]), ("unknown", [], "low"))


def live_streams(listing) -> unittest.mock._patch:
    """A live NTFS volume whose streams are ``listing(path)``."""
    return unittest.mock.patch.multiple(filesystem.ads, _streams_supported=lambda root: True, named_streams=listing)


class AlternateStreamTests(unittest.TestCase):
    """The stream rows of the windows-filesystem collector; exported streams are files named ``host:stream``."""

    def live_row(self, content: bytes, stream: str) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as tmp:
            host = Path(tmp, "note.txt")
            host.write_bytes(b"note")
            Path(f"{host}:{stream}:$DATA").write_bytes(content)
            with live_streams(lambda path: [(stream, len(content))] if path == host else []):
                (row,) = filesystem.ads.collect_native_ads_stream_artifacts(Path(tmp))
        return row.details

    def test_hash_is_of_the_whole_stream(self) -> None:
        content = b"MZ" + bytes(range(256)) * 40
        details = self.live_row(content, "svc.bin")
        self.assertEqual((details["source_size"], details["source_hashes"]), (len(content), {"sha256": hashlib.sha256(content).hexdigest()}))

    def test_download_address_is_not_cut(self) -> None:
        """[MS-FSCC] 5.6.1: Zone.Identifier is a text of key=value lines; it sets no length for the values."""
        url = "https://bucket.s3.amazonaws.com/report.docx?X-Amz-Security-Token=" + "A" * 3_000 + "&X-Amz-Signature=" + "b" * 64
        referrer = "https://drive.example/share?id=" + "c" * 2_000
        details = self.live_row(f"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl={referrer}\r\nHostUrl={url}\r\n".encode(), "Zone.Identifier")
        self.assertEqual((details["zone_id"], details["referrer_url"], details["host_url"]), ("3", referrer, url))

    def test_stream_behind_the_ten_thousandth_file_is_listed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp, "z.docx.Zone.Identifier")
            sidecar.write_bytes(b"[ZoneTransfer]\r\nZoneId=3\r\n")
            files = [Path(tmp, f"{index}.txt") for index in range(10_000)] + [sidecar]
            with unittest.mock.patch.object(filesystem.ads, "sorted_evidence_files", return_value=files), live_streams(lambda path: []):
                rows = list(filesystem.ads.collect_ads_stream_artifacts(Path(tmp)))
        self.assertEqual([row.details["zone_id"] for row in rows], ["3"])

    @unittest.skipUnless(os.name == "nt", "alternate streams of a live NTFS volume")
    def test_streams_of_folders_are_listed(self) -> None:
        """MS-FSCC 2.4.44: a directory can have named $DATA streams; it has no unnamed one."""
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp, "보고 o'brien $(calc)")
            folder.mkdir()
            Path(folder, "plain.txt").write_bytes(b"no stream")
            Path(f"{folder}:notes").write_bytes(b"MZ hidden")
            Path(f"{folder / 'plain.txt'}:second.txt").write_bytes(b"two")
            rows = [row.details for row in filesystem.ads.collect_native_ads_stream_artifacts(Path(tmp))]
        self.assertEqual(
            {(row["host_file_name"], row["stream_name"], row["source_size"], row["host_is_directory"], row["bounded_preview"]) for row in rows},
            {(folder.name, "notes", 9, True, "MZ hidden"), ("plain.txt", "second.txt", 3, False, "two")},
        )
        self.assertEqual({row["source_hashes"]["sha256"] for row in rows}, {hashlib.sha256(content).hexdigest() for content in (b"MZ hidden", b"two")})

    def test_unfinished_scan_says_so(self) -> None:
        def listing(path: Path) -> list[tuple[str, int]]:
            if path.name == "locked.txt":
                raise PermissionError(5, "denied")
            return []

        with tempfile.TemporaryDirectory() as tmp:
            for name in ("a.txt", "locked.txt"):
                Path(tmp, name).write_bytes(b"x")
            for seconds, counts in ((300, (3, 1)), (-1, (0, 0))):
                with self.subTest(seconds=seconds), live_streams(listing), unittest.mock.patch.object(filesystem.ads, "ADS_SCAN_SECONDS", seconds):
                    (row,) = filesystem.ads.collect_native_ads_stream_artifacts(Path(tmp))
                    self.assertEqual((row.artifact_type, row.details["examined_path_count"], row.details["unreadable_path_count"]), ("collection-error", *counts))


class InventoryLimitTests(unittest.TestCase):
    def inventory(self, name: str, blob: bytes) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, name).write_bytes(blob)
            return next(iter(filesystem.collect_native_ntfs_artifacts(Path(tmp)))).details

    def test_mft_inventory_says_that_records_are_left_out(self) -> None:
        details = self.inventory("$MFT", synth.bench_mft(5_200))
        self.assertEqual((details["native_record_count"], details["record_limit"], details["record_limit_reached"]), (5_000, 5_000, True))
        self.assertIn("validation-check-failed:record-limit-not-reached", details["commercial_grade_blockers"])
        whole = self.inventory("$MFT", synth.bench_mft(3))
        self.assertEqual((whole["record_limit_reached"], whole["scan_truncated"]), (False, False))

    def test_journal_that_starts_with_a_hole_is_read_from_its_first_page(self) -> None:
        """winioctl.h, FSCTL_CREATE_USN_JOURNAL: the start of $J is freed; USN_RECORD_V2.Usn is the offset of the record in $J."""
        hole = 17 * 1024 * 1024 + 8_192
        journal = b"".join(synth.usn_v2(f"{index:06d}.txt", 0x100, synth.reference(40, 1), USERS, hole + 80 * index, synth.ticks(1)) for index in range(3))
        self.assertEqual(len(journal), 240)
        inventory, *rows = [spec["row"]["details"] for spec in collected({"$J": bytes(hole) + journal + bytes(4096 - 240)})]
        self.assertEqual([row["file_name"] for row in rows], ["000000.txt", "000001.txt", "000002.txt"])
        self.assertEqual([row["record_offset"] for row in rows], [row["usn"] for row in rows])
        self.assertEqual((inventory["scan_start_offset"], inventory["scan_end_offset"], inventory["scan_bytes"]), (hole, hole + 4096, 4096))
        self.assertEqual((inventory["scan_metadata"]["scan_truncated"], inventory["scan_metadata"]["first_record_offset"]), (False, hole))

    def test_journal_longer_than_the_limit_is_not_exhausted(self) -> None:
        hole = 8_192
        journal = synth.usn_v2("a.txt", 0x100, 1, 2, hole, synth.ticks(1)) + bytes(16 * 1024 * 1024)
        details = self.inventory("$J", bytes(hole) + journal)
        self.assertEqual((details["native_record_count"], details["scan_start_offset"], details["scan_end_offset"]), (1, hole, hole + 16 * 1024 * 1024))
        self.assertTrue(details["scan_metadata"]["scan_truncated"] and details["next_cursor_available"])
        self.assertEqual(details["cursor_window_profile"]["window_boundary_reason"], "more-bytes-after-window")
        self.assertFalse(details["validation_checks"]["full_journal_pagination_validated"])


class VolumeFlagTests(unittest.TestCase):
    def test_check_disk_was_interrupted(self) -> None:
        """libfsntfs, "Volume flags": 0x4000 VOLUME_CHKDSK_UNDERWAY."""
        information = bytes(8) + bytes([3, 1]) + struct.pack("<HI", 0x4001, 0)
        fields = ntfs_volume.parse_volume_record(large_sector_record([synth._resident(0x70, information, attribute_id=1)]))
        self.assertEqual((fields["volume_flags"], fields["volume_flag_names"]), (0x4001, ["dirty", "chkdsk-underway"]))


class RecycleBinPathTests(unittest.TestCase):
    def test_path_keeps_its_last_space(self) -> None:
        """libfsntfs: only Windows names "cannot end with a . (dot) or ' ' (space)"; a POSIX name such as "report.txt " can."""
        path = "C:\\data\\report.txt "
        name = (path + "\0").encode("utf-16le")
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "$IABCDEF.txt").write_bytes(struct.pack("<QQQI", 2, 8, synth.ticks(1), len(name) // 2) + name)
            parsed = filesystem.recycle_bin.parse_recycle_bin_i_file(Path(tmp, "$IABCDEF.txt"))
        self.assertEqual((parsed["original_path"], parsed["metadata_status"]), (path, "parsed"))


class StreamNameTests(unittest.TestCase):
    def test_hash_of_an_alternate_stream_is_named(self) -> None:
        """libfsntfs, "Data streams": a file can have several $DATA attributes, told apart by their names."""
        note, zone = b"meeting at nine", b"[ZoneTransfer]\r\nZoneId=3\r\n"
        stream = synth._resident(0x80, zone, attribute_id=6, name="Zone.Identifier")
        blob = synth.build_mft([synth.MftSpec(40, names=[("a.txt", synth.WIN32, USERS)], resident_data=note, extra_attribute=stream)])
        (record,) = filesystem.parse_mft_record_headers(blob)
        self.assertEqual([(item["stream_name"], item["resident_size"]) for item in record["data_attributes"]], [("", 15), ("Zone.Identifier", 26)])
        evidence = filesystem.mft_rows.mft_record_evidence(record, "a.txt")["attribute_evidence"]
        self.assertEqual(
            evidence["resident_data_hashes"],
            [{"stream_name": name, "sha256": hashlib.sha256(content).hexdigest()} for name, content in (("", note), ("Zone.Identifier", zone))],
        )


class UnreadableRecordTests(unittest.TestCase):
    def test_records_without_a_file_signature_are_counted(self) -> None:
        """libfsntfs, "The MFT entry header": NTFS marks an entry that check disk found damaged with the signature "BAAD"."""
        blob = bytearray(synth.build_mft([synth.MftSpec(number, names=[(f"{number}.txt", synth.WIN32, USERS)]) for number in (0, 1, 2, 3, 6)]))
        blob[1024:1028], blob[2048:2052] = b"BAAD", b"\x13\x37\x13\x37"
        summary, _rows = run_ntfs_meta(bytes(blob), b"", "python")
        self.assertEqual((summary["mft_record_count"], summary.get("mft_unreadable_record_count")), (3, 2))
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "$MFT").write_bytes(blob)
            details = next(iter(filesystem.collect_native_ntfs_artifacts(Path(tmp)))).details
        self.assertEqual((details["native_record_count"], details["unreadable_record_count"]), (3, 2))

def collected(files: dict[str, bytes]) -> list[dict[str, object]]:
    """Rows of the native collector for an evidence folder with ``files``, as a run stores them."""
    with tempfile.TemporaryDirectory() as tmp:
        for name, content in files.items():
            Path(tmp, name).parent.mkdir(parents=True, exist_ok=True)
            Path(tmp, name).write_bytes(content)
        return [{"kind": "windows-filesystem", "row": row.to_dict()} for row in filesystem.collect_native_ntfs_artifacts(Path(tmp))]


def flagged_paths(rows: list[dict[str, object]], rule: str) -> list[str]:
    refs, _expected, summary = run_case({"rows": rows}, rule)
    assert not summary["rule_errors"]
    return [spec["row"]["details"]["file_path"] for spec, ref in zip(rows, row_refs(rows)) if ref in refs]


class CollectorRowRuleTests(unittest.TestCase):
    def test_time_rules_read_the_rows_of_the_native_collector(self) -> None:
        """The rows hold the times one level deeper ("timestamps") than the rules looked, so no rule could match."""
        old, new = (synth.BASE_FILETIME - 400 * 86_400 * 10_000_000,) * 4, (synth.ticks(1),) * 4
        mft = synth.build_mft([ROOT_RECORD, synth.MftSpec(40, names=[("svc.exe", synth.WIN32, ROOT)], si_times=old, fn_times=new)])
        rows = collected({"$MFT": mft})
        self.assertEqual([path.rsplit("\\", 1)[-1] for path in flagged_paths(rows, "ntfs.zero_subsecond")], ["svc.exe"])

    def test_copied_files_of_the_inventory_are_counted_not_flagged(self) -> None:
        """A copy keeps the modified time of its source (CFReDS data leakage image: 19,437 of 59,036 files); less than a second is none."""
        made, source = synth.ticks(1), synth.BASE_FILETIME - 400 * 86_400 * 10_000_000
        times = {"copy.txt": (made, source, made, made), "written.txt": (made, made - 5_000_000, made, made), "own.txt": (made,) * 4}
        specs = [synth.MftSpec(number, names=[(name, synth.WIN32, ROOT)], si_times=si, fn_times=(made,) * 4) for number, (name, si) in enumerate(times.items(), 40)]
        rows = collected({"$MFT": synth.build_mft([ROOT_RECORD, *specs])})
        self.assertEqual(flagged_paths(rows, "ntfs.time_inversion"), [])
        self.assertEqual([row["row"]["details"].get("si_modified_before_created_count") for row in rows][:1], [1])


class SetBackTimesTests(unittest.TestCase):
    """Palmbach/Breitinger, DFRWS EU 2020 (doi 10.1016/j.fsidi.2020.300920), 5.3; USN_RECORD_V2.Reason adds up until the file is closed."""

    MADE, CHANGED = synth.ticks(0), synth.ticks(86_400)
    OLD = synth.BASE_FILETIME - 400 * 86_400 * 10_000_000

    def collected(self, *files: tuple[str, tuple[int, int, int, int], tuple[int, ...]]) -> list[dict[str, object]]:
        """Rows for files (name, $SI times, reasons of its two journal records); $FN has the time of the creation."""
        specs, journal = [ROOT_RECORD], b""
        for number, (name, si_times, reasons) in enumerate(files, 40):
            specs.append(synth.MftSpec(number, sequence=7, names=[(name, synth.WIN32, ROOT)], si_times=si_times, fn_times=(self.MADE,) * 4))
            for moment, reason in zip((self.MADE, self.CHANGED), reasons):
                journal += synth.usn_v2(name, reason, synth.reference(number, 7), ROOT, len(journal), moment)
        return collected({"$MFT": synth.build_mft(specs), "$Extend/$UsnJrnl/$J": journal})

    def check(self, rows: list[dict[str, object]], expected: dict[str, str]) -> None:
        """The rule and ``time_stomping_suspected`` agree; the plain $SI/$FN difference stays in every row."""
        found: dict[str, str] = {}
        rule = SiSetBack({})
        views = [RowView(kind="windows-filesystem", collection="artifacts", source_kind="windows-filesystem", index=index, row=spec["row"]) for index, spec in enumerate(rows)]
        for view in views:
            rule.apply(view, FlagContext())
        for (_kind, index), result in rule.finalize(FlagContext()):
            found[views[index].text("file_path").rsplit("\\", 1)[-1]] = result.grade
        self.assertEqual(found, expected)
        records = [view for view in views if view.type == "mft-record" and view.number("record_number") >= 40]
        for view in records:
            name = view.text("file_path").rsplit("\\", 1)[-1]
            with self.subTest(name=name):
                self.assertEqual(view.details["time_stomping_suspected"], expected.get(name, "C") != "C")
                self.assertEqual("time-stomping-suspected" in view.details["risk_flags"], expected.get(name, "C") != "C")
                self.assertIn("created_at:sia-earlier-than-fna", view.details["timestamp_stomping_analysis"]["anomaly_indicators"])

    WRITTEN, ATTRIBUTES, INSTALLED = 0x8000_0102, 0x8000_8000, 0x8000_8102

    def test_files_whose_times_were_set_after_they_were_made(self) -> None:
        old, copied, made, changed = self.OLD, self.OLD + 7_654_321, self.MADE, self.CHANGED
        self.check(
            self.collected(
                ("all-four.exe", (old,) * 4, (self.WRITTEN, self.ATTRIBUTES)),
                ("whole-second.exe", (old, old, changed, old), (self.WRITTEN, self.ATTRIBUTES)),
                ("copied-times.exe", (copied, copied, changed, copied), (self.WRITTEN, self.ATTRIBUTES)),
                ("installed.dll", (old, old, made, old), (self.INSTALLED,)),
                ("from-setup.dll", (old, old, made, old), ()),
            ),
            {"all-four.exe": "A", "whole-second.exe": "B", "copied-times.exe": "B"},
        )

    def test_extraction_of_several_files_is_the_weakest_grade(self) -> None:
        """CFReDS data leakage image: 20 files of the .NET setup get their times within a second after they were closed."""
        files = [(f"SetupResources{index}.dll", (self.OLD, self.OLD, self.CHANGED, self.OLD), (self.WRITTEN, self.ATTRIBUTES)) for index in range(5)]
        self.check(self.collected(*files), {name: "C" for name, _times, _reasons in files})

    def test_wiped_files_are_found_together(self) -> None:
        """CFReDS data leakage image, NIST answer document v1.32 (Eraser, 11:13:39 to 11:14:44): nine files, all with $SI 1601-01-01 00:00:00.001."""
        files = [(f"$R{index}.jpg", (10_000, 10_000, self.CHANGED, 10_000), (self.WRITTEN, self.ATTRIBUTES)) for index in range(9)]
        self.check(self.collected(*files), {name: "A" for name, _times, _reasons in files})

    def test_without_the_journal_nothing_is_said(self) -> None:
        mft = synth.build_mft([ROOT_RECORD, synth.MftSpec(40, names=[("a.exe", synth.WIN32, ROOT)], si_times=(self.OLD,) * 4, fn_times=(self.MADE,) * 4)])
        (details,) = [spec["row"]["details"] for spec in collected({"$MFT": mft}) if spec["row"]["details"].get("record_number") == "40"]
        self.assertEqual((details["time_stomping_suspected"], details["risk_flags"]), (None, []))


class SeveralVolumesTests(unittest.TestCase):
    """MFT_SEGMENT_REFERENCE: a file reference is a record number and a sequence number of one volume."""

    def backdated(self, name: str) -> bytes:
        old = (synth.ticks(-400 * 86_400),) * 4
        return synth.build_mft([ROOT_RECORD, synth.MftSpec(40, names=[(name, synth.WIN32, ROOT)], si_times=old)])

    def test_journal_is_not_named_from_the_mft_of_another_volume(self) -> None:
        journal = synth.usn_v2("report.docx", 0x8000_8000, synth.reference(40, 1), ROOT, 8, synth.ticks(1))
        backdated, other = self.backdated("report.docx"), self.backdated("holiday.jpg")
        for files, path, flagged in (
            ({"C/$MFT": backdated, "C/$Extend/$UsnJrnl/$J": journal}, "\\report.docx", ["\\report.docx"]),
            ({"C/$MFT": backdated, "C/$J": journal}, "\\report.docx", ["\\report.docx"]),
            ({"$MFT": other, "D/$Extend/$J": journal}, "", []),
            ({"C/$MFT": other, "D/$MFT": self.backdated("report.docx"), "C/x/$Extend/$J": journal}, "", []),
        ):
            with self.subTest(files=list(files)):
                rows = collected(files)
                (row,) = [spec["row"]["details"] for spec in rows if spec["row"]["artifact_type"] == "usn-record"]
                self.assertEqual(row["usn_bounded_mft_path"]["path_candidate"], path)
                self.assertEqual(flagged_paths(rows, "ntfs.usn_basic_info_change"), flagged)

    def test_burst_is_counted_in_one_journal(self) -> None:
        """$UsnJrnl belongs to one volume; the evidence of a run can hold several."""
        journal = b"".join(synth.usn_v2(f"{index}.txt", 0x8000_0200, synth.reference(40 + index, 1), ROOT, 8, synth.ticks(1)) for index in range(3))
        for files, flagged in (({"C/$J": journal, "D/$J": journal}, 0), ({"C/$J": journal * 2}, 6)):
            with self.subTest(files=list(files)):
                rows = collected(files)
                refs, _expected, _summary = run_case({"rows": rows, "params": {"min_count": 6}}, "ntfs.mass_change")
                self.assertEqual(len(refs), flagged)


class KnownPathTests(unittest.TestCase):
    """libfsntfs, "The file name attribute": a $FILE_NAME holds the name and the reference of the parent directory."""

    def test_rows_name_the_file_by_its_path_when_every_folder_is_known(self) -> None:
        plans = synth.MftSpec(50, directory=True, names=[("plans", synth.WIN32, ROOT)])
        lost = synth.MftSpec(41, names=[("lost.txt", synth.WIN32, synth.reference(9_000, 1))])
        mft = synth.build_mft([ROOT_RECORD, synth.MftSpec(40, names=[("a.txt", synth.WIN32, synth.reference(50, 1))]), lost, plans])
        journal = b"".join(
            synth.usn_v2(name, 0x100, synth.reference(number, 1), synth.reference(parent, 1), 8, synth.ticks(1))
            for name, number, parent in (("a.txt", 40, 50), ("lost.txt", 41, 9_000))
        )
        rows = [spec["row"]["details"] for spec in collected({"$MFT": mft, "$J": journal})]
        found = {(row["artifact_family"], row["record_number"]): row for row in rows if row.get("record_number")}
        self.assertEqual([found["mft", number]["file_path"] for number in ("40", "41")], ["\\plans\\a.txt", "lost.txt"])
        self.assertEqual([found["mft", number]["path_status"] for number in ("40", "41")], ["reconstructed-bounded-parent-cache", "partial-parent-outside-bounded-scan"])
        self.assertEqual([(found["usn", number]["file_path"], found["usn", number]["file_name"]) for number in ("40", "41")], [("\\plans\\a.txt", "a.txt"), ("lost.txt", "lost.txt")])

    def test_text_in_the_record_is_not_the_path_of_the_file(self) -> None:
        """libfsntfs, "The file name attribute": the place of a file is its parent reference; a text in $DATA is what somebody wrote."""
        note = "C:\\Backup\\old\\a.txt\0".encode("utf-16le")
        record = synth.MftSpec(40, names=[("a.txt", synth.WIN32, synth.reference(9_000, 1))], resident_data=note)
        rows = [spec["row"]["details"] for spec in collected({"$MFT": synth.build_mft([ROOT_RECORD, record])})]
        (row,) = [row for row in rows if row.get("record_number") == "40"]
        self.assertEqual((row["file_path"], row["path_status"], row["path_candidates"]), ("a.txt", "partial-parent-outside-bounded-scan", ["C:\\Backup\\old\\a.txt"]))

    def test_inventory_reads_the_path_texts_after_the_fixups(self) -> None:
        """libfsntfs, "The fix-up values": the last two bytes of each 512-byte block are kept in the record header."""
        text = "C:\\Users\\kim\\Documents\\" + "salary-" * 20 + "2024.xlsx"
        mft = synth.build_mft([synth.MftSpec(0, names=[("list.txt", synth.WIN32, ROOT)], resident_data=(text + "\0").encode("utf-16le"))])
        self.assertEqual(collected({"$MFT": mft})[0]["row"]["details"]["path_candidates"], [text])


class TrustedDiffTests(unittest.TestCase):
    def test_rows_without_a_common_value_do_not_pass(self) -> None:
        """The rows are paired by record number and path; with every other field blank nothing was compared."""
        rapid = {"record_number": "40", "file_path": "\\a.txt", "timestamp": "2024-01-01T00:00:00Z"}
        named = {"EntryNumber": "40", "file_path": "\\a.txt"}
        for trusted, status, matched, coverage in (
            (named, "diffs-present", 0, {"blank-in-trusted": 1}),
            ({**named, "timestamp": rapid["timestamp"]}, "pass", 1, {"equal": 1}),
        ):
            with self.subTest(trusted=trusted):
                result = filesystem.build_mft_trusted_diff([rapid], [trusted], trusted_tool="MFTECmd")
                self.assertEqual((result["status"], result["matched_count"], result["commercial_grade_evidence"]), (status, matched, status == "pass"))
                self.assertEqual((result["uncompared_count"], result["field_comparison_counts"]["timestamp"]), (1 - matched, coverage))
                self.assertEqual(result["field_comparison_counts"]["resident_data_sha256"], {"blank-in-both": 1})


class FileSizeTests(unittest.TestCase):
    def test_row_has_the_size_and_attributes_of_the_file(self) -> None:
        """libfsntfs: the "used size" of an entry (offset 24) is that of the FILE record; a file's size is in its unnamed $DATA."""
        big = synth.MftSpec(40, names=[("big.bin", synth.WIN32, ROOT)], nonresident_runlist=synth.RUNLIST_MIXED)
        small = synth.MftSpec(41, names=[("small.txt", synth.WIN32, ROOT)], resident_data=b"meeting at nine")
        stream = synth.MftSpec(42, names=[("only.txt", synth.WIN32, ROOT)], extra_attribute=synth._resident(0x80, b"x" * 26, attribute_id=6, name="s"))
        rows = [spec["row"]["details"] for spec in collected({"$MFT": synth.build_mft([ROOT_RECORD, big, small, stream])})]
        found = {row["record_number"]: row for row in rows if row.get("record_number")}
        self.assertEqual([found[number]["file_size"] for number in ("5", "40", "41", "42")], [None, 123_457, 15, None])
        self.assertEqual(found["41"]["file_attribute_names"], ["ARCHIVE"])


class ContentSignatureTests(unittest.TestCase):
    """PE format, "MS-DOS Stub" (64-byte MZ header); ISO 32000-1, 7.5.2 (the first line of a PDF is the header %PDF-1.n)."""

    def test_text_is_not_a_program_or_a_pdf(self) -> None:
        cases = {
            "MZ generation": ("MZ세대 소비 동향 보고서\r\n1. 개요\r\n".encode() * 4, "text"),
            "MZ in the Korean code page": ("MZ세대 회의록\r\n".encode("cp949"), "text"),
            "script that names the header": (b'if (head.startsWith("%PDF-1.4")) return "pdf";\n', "text"),
            "DOS header": (b"MZ\x90\x00\x03\x00\x00\x00\x04\x00" + bytes(54), "windows-pe"),
            "PDF behind a mail header": (b"Content-Type: application/pdf\r\n\r\n%PDF-1.7\r\n%\xe2\xe3\xcf\xd3\r\n", "pdf"),
        }
        for name, (content, kind) in cases.items():
            with self.subTest(name):
                self.assertEqual(filesystem.sniff_content_kind(content)["kind"], kind)

    def test_text_stream_is_not_an_executable_stream(self) -> None:
        stream = filesystem.ads.ads_risk_flags("note", "MZ세대 메모".encode(), filesystem.ads.detect_file_signature("MZ세대 메모".encode()), {}, True)
        self.assertEqual(stream, ["alternate-data-stream-candidate"])

    def test_logfile_is_not_a_hibernation_file(self) -> None:
        """libfsntfs, "$LogFile": the restart page header begins with "RSTR" and the fix-up values offset (30)."""
        with tempfile.TemporaryDirectory() as tmp:
            journal, resumed = Path(tmp, "$LogFile"), Path(tmp, "hiber")
            journal.write_bytes(log.logfile())
            resumed.write_bytes(b"RSTR" + bytes(4092))
            found = [classify_file_categories(path, root=Path(tmp))[0] for path in (journal, resumed)]
        self.assertEqual(found, [["other"], ["memory-dumps"]])


if __name__ == "__main__":
    unittest.main()

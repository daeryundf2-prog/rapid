"""Rows of $MFT and $UsnJrnl records that are damaged or keep a part of the file in another record."""

from __future__ import annotations

import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows import filesystem
from rapidtriage.artifacts.windows.filesystem.usn_renames import find_later_renames
from tests import ntfs_synthetic as synth
from tests.test_ntfs_spec_audit import ROOT, ROOT_RECORD, collected

WIN32 = synth.WIN32
RENAME_OLD, RENAME_NEW = 0x1000, 0x2000


def mft_rows(*specs: synth.MftSpec) -> dict[int, dict[str, object]]:
    rows = [row["row"]["details"] for row in collected({"$MFT": synth.build_mft([ROOT_RECORD, *specs])})]
    return {int(row["record_number"]): row for row in rows if row.get("record_number")}


class MftRowTests(unittest.TestCase):
    def test_header_bytes_are_not_hashed_as_file_content(self) -> None:
        attribute = bytearray(synth._resident(0x80, b"REAL", attribute_id=3))
        attribute[20:22] = b"\0\0"
        row = mft_rows(synth.MftSpec(40, names=[("a.bin", WIN32, ROOT)], extra_attribute=bytes(attribute)))[40]
        self.assertNotIn(hashlib.sha256(bytes(attribute[:4])).hexdigest(), json.dumps(row))
        self.assertTrue(any(text.startswith("resident-value-outside-content:") for text in row["validation_warnings"]))
        self.assertEqual(row["file_path"], "\\a.bin")

    def test_parent_is_the_one_of_the_hard_link_that_gives_the_path(self) -> None:
        folder_a, folder_b = synth.reference(50, 1), synth.reference(51, 1)
        row = mft_rows(
            synth.MftSpec(50, directory=True, names=[("A", WIN32, ROOT)]),
            synth.MftSpec(51, directory=True, names=[("B", WIN32, ROOT)]),
            synth.MftSpec(
                40, names=[("long-name.txt", WIN32, folder_a)],
                attribute_list_entries=[(0x30, synth.reference(40, 1), 1), (0x30, synth.reference(41, 1), 1)],
            ),
            synth.MftSpec(41, base_reference=synth.reference(40, 1), names=[("x.txt", WIN32, folder_b)]),
        )[40]
        self.assertEqual((row["file_path"], row["parent_reference_decoded"]["record_number"]), ("\\B\\x.txt", 51))
        self.assertEqual(row["parent_reference"], str(folder_b))
        self.assertEqual([entry["file_name"] for entry in row["file_name_entries"]], ["long-name.txt"])

    def cut_name(self) -> bytes:
        value = bytearray(synth.file_name("x", ROOT, (synth.ticks(1),) * 4))
        value[64] = 20
        return synth._resident(0x30, bytes(value), attribute_id=2)

    def test_name_that_cannot_be_read_does_not_hide_the_other_one(self) -> None:
        row = mft_rows(synth.MftSpec(40, names=[("good.txt", WIN32, ROOT)], extra_attribute=self.cut_name()))[40]
        self.assertEqual(row["file_path"], "\\good.txt")
        self.assertTrue(any(text.startswith("file-name-overruns-value:") for text in row["validation_warnings"]))

    def test_file_without_a_readable_name_is_not_its_folder(self) -> None:
        row = mft_rows(synth.MftSpec(40, names=[], extra_attribute=self.cut_name()))[40]
        self.assertEqual((row["file_path"], row["path_status"]), ("", "partial-file-name-unreadable"))

    def test_file_is_not_the_parent_folder_of_another_file(self) -> None:
        specs = [
            synth.MftSpec(50, names=[("notes.txt", WIN32, ROOT)], resident_data=b"text"),
            synth.MftSpec(40, names=[("child.txt", WIN32, synth.reference(50, 1))]),
        ]
        row = mft_rows(*specs)[40]
        self.assertEqual((row["file_path"], row["path_status"]), ("child.txt", "partial-parent-not-a-directory"))
        self.assertEqual(filesystem.resolve_mft_bounded_path(2, {
            1: {"name": ".", "parent_record_number": 1, "sequence_number": 1},
            2: {"name": "a", "parent_record_number": 1, "sequence_number": 1},
        })["path"], "\\a")

    def test_size_of_the_unnamed_stream_in_an_extension_record(self) -> None:
        base = synth.MftSpec(40, names=[("memo.txt", WIN32, ROOT)], attribute_list_entries=[(0x80, synth.reference(41, 1), 3)])
        extension = {"resident_data": b"hello"}
        self.assertEqual(mft_rows(base, synth.MftSpec(41, base_reference=synth.reference(40, 1), **extension))[40]["file_size"], 5)
        self.assertIsNone(mft_rows(base, synth.MftSpec(41, base_reference=synth.reference(40, 7), **extension))[40]["file_size"])


    def test_a_record_of_uncertain_number_keeps_its_own_name(self) -> None:
        for lost_parent in (True, False):
            specs = [synth.MftSpec(5, sequence=5, directory=True, names=[(".", 3, synth.reference(5, 5))])]
            specs += [
                synth.MftSpec(n, names=[(f"file{n}.txt", 1, synth.reference(9999, 1) if n == 30 and lost_parent else synth.reference(5, 5))])
                for n in range(24, 40)
            ]
            blob = bytearray(synth.build_mft(specs))
            struct.pack_into("<I", blob, 30 * 1024 + 0x1C, 4096)  # WHY: the allocated length of record 30 in bytes; its second sector is lost
            with self.subTest(lost_parent=lost_parent), tempfile.TemporaryDirectory() as tmp:
                Path(tmp, "$MFT").write_bytes(bytes(blob[: 30 * 1024 + 512] + blob[31 * 1024 :]))
                rows = [row.details for row in filesystem.WindowsFilesystemProvider().collect(Path(tmp)) if row.artifact_type == "mft-record"]
            [row] = [row for row in rows if row["record_number_header"] == 31]
            self.assertFalse(row["record_number_trusted"])
            self.assertEqual((row["file_path"], row["parent_reference_decoded"]["record_number"]), ("file31.txt", 5))


class LaterRenameTests(unittest.TestCase):
    def test_note_names_the_record_whose_new_name_is_unreadable(self) -> None:
        old = synth.usn_v2("a.docx", RENAME_OLD, 42, 5, 10, 133485408000000007)
        new = bytearray(synth.usn_v2("b.docx", RENAME_NEW, 42, 5, 11, 133485408000000007))
        whole = old + bytes(new)
        struct.pack_into("<H", new, 58, len(new))
        with tempfile.TemporaryDirectory() as tmp:
            journal = Path(tmp, "$J")
            journal.write_bytes(old + new)
            damaged = find_later_renames(journal, 0)
            journal.write_bytes(whole)
            intact = find_later_renames(journal, 0)
        self.assertEqual([row["file_name"] for row in damaged.listed], ["a.docx"])
        self.assertIn(f"1개는 읽지 못해 목록에 없습니다(저널 오프셋 {len(old)}).", damaged.note())
        self.assertNotIn("찾아 목록에 넣었습니다", damaged.note())
        self.assertIn("1건을 찾아 목록에 넣었습니다", intact.note())


if __name__ == "__main__":
    unittest.main()

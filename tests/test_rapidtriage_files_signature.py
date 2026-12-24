from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.filesystem.signature_mismatch import (
    collect_signature_mismatch_artifacts,
)
from rapidtriage.core.files import run_files_scan


class FileSignatureMismatchTests(unittest.TestCase):
    def test_file_scan_flags_extension_signature_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            disguised = root / "holiday.jpg"
            normal = root / "screenshot.png"
            disguised.write_bytes(b"MZ\x90\x00not really a jpeg")
            normal.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)

            payload = run_files_scan(root, categories=["images"])

        self.assertEqual(payload["summary"]["signature_checked_count"], 2)
        self.assertEqual(payload["summary"]["signature_mismatch_count"], 1)
        self.assertEqual(payload["summary"]["signature_unrecognized_known_extension_count"], 0)
        by_name = {row["name"]: row for row in payload["candidates"]}
        self.assertEqual(by_name["holiday.jpg"]["file_signature"]["status"], "extension-signature-mismatch")
        self.assertEqual(by_name["holiday.jpg"]["file_signature"]["detected"], "windows-pe")
        self.assertEqual(by_name["screenshot.png"]["file_signature"]["status"], "signature-matches-extension")
        self.assertEqual(payload["signature_mismatch_candidates"][0]["name"], "holiday.jpg")
        self.assertEqual(payload["signature_mismatch_candidates"][0]["forensic_review"]["status"], "needs-review")

    def test_document_or_archive_behind_a_text_or_media_extension_is_a_disguise(self) -> None:
        """Office files renamed before copying ("report.docx" to "diary.txt") must not pass without a row."""
        ole, ooxml = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(504), b"PK\x03\x04\x14\x00\x06\x00" + b"\x01" * 504
        disguised = {"diary.txt": ooxml, "storm.amr": ole, "bowl.avi": ole, "friends.svg": ole, "calendar.one": ooxml}
        ordinary = {
            "Thumbs.db": ole, "plugin.xpi": ooxml, "notes.txt": b"plain text\n" * 20, "clip.avi": b"RIFF\x00\x10\x00\x00AVI LIST",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, content in {**disguised, **ordinary}.items():
                (root / name).write_bytes(content)
            rows = {Path(row.path).name: row.details for row in collect_signature_mismatch_artifacts(root)}
            payload = run_files_scan(root)

        self.assertEqual(set(rows), set(disguised))
        self.assertEqual({row["mismatch_class"] for row in rows.values()}, {"cross-category"})
        self.assertEqual({row["name"] for row in payload["signature_mismatch_candidates"]}, set(disguised))

    def test_any_known_content_behind_a_text_or_media_extension_is_a_disguise(self) -> None:
        """Only documents and archives were called one: a program, a photo or a copied SAM hive in "notes.txt" was not."""
        pad = bytes(range(1, 250)) * 3
        program, jpeg, hive, gzip = b"MZ\x90\x00" + pad, b"\xff\xd8\xff\xe0" + pad, b"regf" + pad, b"\x1f\x8b\x08\x00" + pad
        crossed = {"notes.txt": program, "song.mp3": jpeg, "sam.csv": hive, "backup.txt": gzip, "clip.mp4": b"%PDF-1.7\n" + pad}
        ordinary = {"NTUSER.DAT.LOG": hive, "access.log": gzip, "map.svg": gzip}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, content in {**crossed, **ordinary, "scan.tif": jpeg}.items():
                (root / name).write_bytes(content)
            classes = {Path(row.path).name: row.details["mismatch_class"] for row in collect_signature_mismatch_artifacts(root)}
        self.assertEqual(classes, {**dict.fromkeys(crossed, "cross-category"), "scan.tif": "same-category"})

    def test_the_header_of_a_file_that_took_the_storage_is_no_disguise(self) -> None:
        """Only the first cluster decides: a file whose later part was overwritten still starts with its own bytes."""
        with tempfile.TemporaryDirectory() as tmp:
            swept = Path(tmp) / "fs" / "_deleted_mft"
            swept.mkdir(parents=True)
            for name in ("100-old.txt", "101-tail.txt", "102-free.txt"):
                (swept / name).write_bytes(b"SQLite format 3\x00" + bytes(range(1, 200)))
            (Path(tmp) / "ads-map.json").write_text("{}", encoding="utf-8")
            listed = [{"name": "100-old.txt", "start_reused": True}, {"name": "101-tail.txt", "start_reused": False}]
            (Path(tmp) / "deleted-reused.json").write_text(json.dumps({"files": listed}), encoding="utf-8")
            rows = {Path(row.path).name: row.details for row in collect_signature_mismatch_artifacts(swept.parent)}
            payload = run_files_scan(swept.parent)
        self.assertEqual(
            {name: row["mismatch_class"] for name, row in rows.items()},
            {"100-old.txt": "storage-reused", "101-tail.txt": "cross-category", "102-free.txt": "cross-category"},
        )
        self.assertNotIn("signature-mismatch-disguise-candidate", rows["100-old.txt"]["risk_flags"])
        flagged = {row["name"] for row in payload["signature_mismatch_candidates"] if "signature-mismatch-class:storage-reused" in row["risk_flags"]}
        self.assertEqual((len(payload["signature_mismatch_candidates"]), flagged), (3, {"100-old.txt"}))

    def test_a_deleted_file_that_still_ends_as_its_extension_says_was_overwritten_at_its_start(self) -> None:
        """NIST "Data Leakage Case": a deleted "drive-sync256.png" starts as a Prefetch file whose own record is gone."""
        prefetch, png_end = b"\x17\x00\x00\x00SCCA" + bytes(range(1, 250)) * 20, b"\x00\x00\x00\x00IEND\xaeB`\x82"
        program = b"MZ\x90\x00" + bytes(range(1, 250)) * 20
        files = {
            "1-sync.png": prefetch + png_end, "2-renamed.png": prefetch, "3-program.png": program + png_end,
            "6-zero.png": bytes(5000) + png_end,
            "4-note.pdf": b"SQLite format 3\x00" + bytes(4000) + b"\n%%EOF\r\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "fs"
            (root / "_deleted_mft").mkdir(parents=True)
            for name, content in files.items():
                (root / "_deleted_mft" / name).write_bytes(content)
            (root / "5-live.png").write_bytes(files["1-sync.png"])
            classes = {Path(row.path).name: row.details["mismatch_class"] for row in collect_signature_mismatch_artifacts(root)}
            payload = run_files_scan(root)
        self.assertEqual(
            classes,
            {"1-sync.png": "storage-reused", "2-renamed.png": "cross-category", "3-program.png": "cross-category",
             "4-note.pdf": "storage-reused", "6-zero.png": "unidentified-content", "5-live.png": "cross-category"},
        )
        flagged = {row["name"] for row in payload["signature_mismatch_candidates"] if "signature-mismatch-class:storage-reused" in row["risk_flags"]}
        self.assertEqual(flagged, {"1-sync.png", "4-note.pdf"})

    def test_recycle_bin_files_recovered_after_emptying_are_not_mismatches(self) -> None:
        """An $I file has the recycled file's extension and its own format, also as "<record>-$IXXXXXX.jpg"."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("$IKXD1U3.jpg", "74757-$IKXD1U3.jpg"):
                (root / name).write_bytes((1).to_bytes(8, "little") + bytes(536))
            self.assertEqual(list(collect_signature_mismatch_artifacts(root)), [])
            self.assertEqual(run_files_scan(root)["summary"]["signature_mismatch_count"], 0)

    def test_a_disguised_file_recovered_from_an_emptied_bin_is_a_mismatch(self) -> None:
        """A $R file is the recycled file itself: only the $I file has a format of its own."""
        disguised = {"100-$RABC123.jpg": b"PK\x03\x04" + b"\x01" * 60, "101-$RABC124.pdf": b"MZ\x90\x00" + bytes(60)}
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in disguised.items():
                (Path(tmp) / name).write_bytes(content)
            rows = {Path(row.path).name for row in collect_signature_mismatch_artifacts(Path(tmp))}
            payload = run_files_scan(Path(tmp))
        self.assertEqual(rows, set(disguised))
        self.assertEqual({row["name"] for row in payload["signature_mismatch_candidates"]}, set(disguised))

    def test_unknown_header_for_known_extension_is_not_hidden_or_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            truncated_pdf = root / "broken.pdf"
            truncated_pdf.write_bytes(b"not a pdf header")

            payload = run_files_scan(root, categories=["documents"])

        self.assertEqual(payload["summary"]["candidate_count"], 1)
        self.assertEqual(payload["summary"]["signature_checked_count"], 1)
        # r2: same rule as the windows-filesystem artifact: a known extension
        # without its signature is a mismatch ("expected signature missing").
        self.assertEqual(payload["summary"]["signature_mismatch_count"], 1)
        self.assertEqual(payload["summary"]["signature_unrecognized_known_extension_count"], 1)
        signature = payload["candidates"][0]["file_signature"]
        self.assertEqual(signature["status"], "extension-signature-mismatch")
        self.assertEqual(signature["mismatch_direction"], "extension-expected-signature-missing")

    def test_windows_memory_files_are_not_drivers(self) -> None:
        """The paging, swap and hibernation files end in .sys but hold memory pages (Microsoft, "Page files")."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, content in (("pagefile.sys", bytes(4096)), ("SwapFile.sys", b"\x91\x3c" * 2048),
                                  ("hiberfil.sys", b"HIBR" + bytes(4092)), ("evil.sys", b"\x91\x3c" * 2048)):
                (root / name).write_bytes(content)
            payload = run_files_scan(root)
            rows = list(collect_signature_mismatch_artifacts(root))
        self.assertEqual([row["name"] for row in payload["signature_mismatch_candidates"]], ["evil.sys"])
        self.assertEqual([Path(row.path).name for row in rows], ["evil.sys"])
        self.assertEqual(rows[0].details["signature_scan_summary"]["skipped_extension_without_rule"], 3)

    def test_a_program_named_like_the_page_file_is_still_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pagefile.sys").write_bytes(b"MZ\x90\x00" + bytes(200))
            payload = run_files_scan(root)
            rows = list(collect_signature_mismatch_artifacts(root))
        self.assertEqual([row["detected"] for row in payload["signature_mismatch_candidates"]], ["windows-pe"])
        self.assertEqual([row.details["mismatch_direction"] for row in rows], ["magic-not-expected-for-extension"])


if __name__ == "__main__":
    unittest.main()

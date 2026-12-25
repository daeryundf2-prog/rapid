from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.filesystem.signature_mismatch import (
    collect_signature_mismatch_artifacts,
)
from rapidtriage.core.extraction_failures.deleted_listing import write_deleted_log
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

    def test_an_overwritten_start_is_noted_and_stays_a_disguise_candidate(self) -> None:
        """Only the first cluster decides: a file whose later part was overwritten still starts with its own bytes."""
        with tempfile.TemporaryDirectory() as tmp:
            swept = Path(tmp) / "fs" / "_deleted_mft"
            swept.mkdir(parents=True)
            for name in ("100-old.txt", "101-tail.txt", "102-free.txt"):
                (swept / name).write_bytes(b"SQLite format 3\x00" + bytes(range(1, 200)))
            listed = [
                {"output_path": f"_deleted_mft/{name}", "source_path": name, "path_state": "complete", "record": 100, "size": 215, "content": content,
                 "content_clusters": 2, "reused_clusters": count, "start_reused": start}
                for name, content, count, start in (("100-old.txt", "partly-reused", 1, True), ("101-tail.txt", "partly-reused", 1, False), ("102-free.txt", "free", 0, False))
            ]
            write_deleted_log(Path(tmp), "mft", listed)
            rows = {Path(row.path).name: row.details for row in collect_signature_mismatch_artifacts(swept.parent)}
            payload = run_files_scan(swept.parent)
        self.assertEqual(
            {name: row["mismatch_class"] for name, row in rows.items()},
            {"100-old.txt": "cross-category", "101-tail.txt": "cross-category", "102-free.txt": "cross-category"},
        )
        self.assertIn("signature-mismatch-disguise-candidate", rows["100-old.txt"]["risk_flags"])
        self.assertEqual({name for name, row in rows.items() if "덮임" in str(row.get("deleted_storage_note"))}, {"100-old.txt"})
        flagged = {row["name"] for row in payload["signature_mismatch_candidates"] if "signature-mismatch-class:storage-reused" in row["risk_flags"]}
        self.assertEqual((len(payload["signature_mismatch_candidates"]), flagged), (3, {"100-old.txt"}))

    def test_an_end_mark_makes_an_overwritten_start_possible_and_clears_nothing(self) -> None:
        """NIST "Data Leakage Case": a deleted "drive-sync256.png" starts as a Prefetch file whose own record is gone. Two bytes
        put behind an archive give the same picture, so such a file stays a candidate."""
        png_end, pad = b"\x00\x00\x00\x00IEND\xaeB`\x82", bytes(range(1, 250)) * 20
        prefetch, archive = b"\x17\x00\x00\x00SCCA" + pad, b"PK\x03\x04\x14\x00\x00\x00" + pad
        files = {
            "1-sync.png": (prefetch + png_end, "cross-category", True),
            "2-renamed.png": (prefetch, "cross-category", False),
            "3-archive.jpg": (archive + b"\xff\xd9", "cross-category", True),
            "4-small.jpg": (archive[:140] + b"\xff\xd9", "cross-category", False),
            "5-script.pdf": (b"%!PS-Adobe-3.0\n" + b"showpage\n" * 900 + b"%%EOF\n", "cross-category", False),
            "6-zero.png": (bytes(5000) + png_end, "unidentified-content", False),
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "fs"
            (root / "_deleted_mft").mkdir(parents=True)
            for name, (content, _class, _possible) in files.items():
                (root / "_deleted_mft" / name).write_bytes(content)
            (root / "7-live.png").write_bytes(files["1-sync.png"][0])
            rows = {Path(row.path).name: row.details for row in collect_signature_mismatch_artifacts(root)}
            payload = run_files_scan(root)
        found = {name: (row["mismatch_class"], "deleted-storage-possibly-reused" in row["risk_flags"]) for name, row in rows.items()}
        expected = {name: (kind, possible) for name, (_content, kind, possible) in files.items()}
        self.assertEqual(found, {**expected, "7-live.png": ("cross-category", False)})
        self.assertIn("signature-mismatch-disguise-candidate", rows["1-sync.png"]["risk_flags"])
        self.assertIn("덮였을 가능성", rows["1-sync.png"]["deleted_storage_note"])
        flagged = {row["name"] for row in payload["signature_mismatch_candidates"] if "deleted-storage-possibly-reused" in row["risk_flags"]}
        self.assertEqual(flagged, {"1-sync.png", "3-archive.jpg"})

    def test_an_unknown_order_of_writing_does_not_clear_a_disguise(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            swept = Path(tmp) / "fs" / "_deleted_mft"
            swept.mkdir(parents=True)
            (swept / "9-photo.jpg").write_bytes(b"MZ\x90\x00" + bytes(200))
            write_deleted_log(Path(tmp), "mft", [{
                "output_path": "_deleted_mft/9-photo.jpg", "source_path": "photo.jpg", "path_state": "complete", "record": 9, "size": 204, "content": "free",
                "content_clusters": 1, "reused_clusters": 0, "start_reused": False, "possibly_reused_clusters": 1, "start_possibly_reused": True,
            }])
            [row] = collect_signature_mismatch_artifacts(swept.parent)
            [candidate] = run_files_scan(swept.parent)["candidates"]
        self.assertEqual(row.details["mismatch_class"], "cross-category")
        self.assertIn("deleted-storage-possibly-reused", row.details["risk_flags"])
        self.assertTrue(any("확인되지 않습니다" in text for text in candidate["recovery"]["limitations"]))
        self.assertEqual(candidate["recovery"]["confidence"], "low")

    def test_a_text_that_begins_with_the_letters_of_a_binary_format_is_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in (("notes.log", b"MDMP analysis notes\n"), ("hive.txt", b"regf header is 4096 bytes\n")):
                (Path(tmp) / name).write_bytes(text * 9)
            self.assertEqual(list(collect_signature_mismatch_artifacts(Path(tmp))), [])

    def test_recycle_bin_files_recovered_after_emptying_are_not_mismatches(self) -> None:
        """An $I file has the recycled file's extension and its own format, also as "<record>-$IXXXXXX.jpg"."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("$IKXD1U3.jpg", "74757-$IKXD1U3.jpg"):
                (root / name).write_bytes((1).to_bytes(8, "little") + bytes(536))
            self.assertEqual(list(collect_signature_mismatch_artifacts(root)), [])
            self.assertEqual(run_files_scan(root)["summary"]["signature_mismatch_count"], 0)

    def test_a_name_like_that_of_a_recovered_index_file_hides_nothing(self) -> None:
        """A $I file starts with its version, 1 or 2; a program of such a name does not."""
        names = {"2024-$Item.pdf", "2024-$IABCDEF.pdf"}
        with tempfile.TemporaryDirectory() as tmp:
            for name in names:
                (Path(tmp) / name).write_bytes(b"MZ\x90\x00" + bytes(60))
            rows = {Path(row.path).name: row.details["mismatch_class"] for row in collect_signature_mismatch_artifacts(Path(tmp))}
            payload = run_files_scan(Path(tmp))
        self.assertEqual(rows, dict.fromkeys(names, "cross-category"))
        self.assertEqual({row["name"] for row in payload["signature_mismatch_candidates"]}, names)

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

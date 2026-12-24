"""A ZIP locator must identify the same member for preview, hashing and byte reads."""

import hashlib
import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.artifacts.cloud.collection import CloudSkips, collect_cloud_archive
from rapidtriage.artifacts.generic.archive import collect_archive_inventory
from rapidtriage.artifacts.windows.browser.ai_exports import (
    collect_ai_service_export_archive_artifacts,
)
from rapidtriage.core.archive_entry import (
    ArchiveEntryError,
    hash_source,
    list_archive_entries,
    open_source,
    resolve_archive_entry,
)
from rapidtriage.core.doc_text.hwp import extract_hwpx_text
from rapidtriage.core.source_reader import (
    SourceReadError,
    build_archived_source_preview,
    parse_archived_source_request,
)


class ZipEntryIdentityTests(unittest.TestCase):
    def test_spaces_in_member_name_are_part_of_the_locator(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "export.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("notes.txt", "other")
                archive.writestr(" notes.txt ", "reviewed")
            request = parse_archived_source_request(f"{path}:: notes.txt ")
            preview, metadata = build_archived_source_preview(
                path, entry_name=request["entry_name"], max_chars=100, hex_bytes=20
            )
            self.assertEqual(preview["text"], "reviewed")
            self.assertEqual(metadata["archive_entry_index"], 1)

    def test_a_name_that_equals_another_undecoded_name_opens_its_own_bytes(self):
        name = "가a.txt"
        stored = name.encode("cp949")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "notes.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("A" * len(stored), b"reviewed")
                archive.writestr(stored.decode("cp437"), b"decoy")
            path.write_bytes(path.read_bytes().replace(b"A" * len(stored), stored))
            [row] = [entry for entry in list_archive_entries(path, offset=0, limit=10)["entries"] if entry["name"] == name]
            self.assertTrue(row["openable"])

            entry = resolve_archive_entry(path, name)

            with open_source(entry) as handle:
                self.assertEqual(handle.read(), b"reviewed")
            self.assertEqual(hash_source(entry)["sha256"], hashlib.sha256(b"reviewed").hexdigest())

    def test_duplicate_names_are_ambiguous_even_on_separate_pages(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "notes.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("notes.txt", "first")
                archive.writestr("Notes.txt", "distinct")
                with self.assertWarns(UserWarning):
                    archive.writestr("notes.txt", "replacement")

            with self.subTest("preview"), self.assertRaises(SourceReadError):
                build_archived_source_preview(path, entry_name="notes.txt", max_chars=100, hex_bytes=20)
            with self.subTest("bytes"), self.assertRaises(ArchiveEntryError):
                resolve_archive_entry(path, "notes.txt")
            for offset in (0, 2):
                with self.subTest(offset=offset):
                    page = list_archive_entries(path, offset=offset, limit=1)
                    self.assertEqual(page["total"], 3)
                    self.assertFalse(page["entries"][0]["openable"])
                    self.assertTrue(page["entries"][0]["refusal_reason"])

            preview, metadata = build_archived_source_preview(path, entry_name="Notes.txt", max_chars=100, hex_bytes=20)
            self.assertEqual(metadata["archive_entry_index"], 1)
            self.assertEqual(preview["text"], "distinct")
            self.assertEqual(resolve_archive_entry(path, "Notes.txt").size, 8)

    def test_case_insensitive_fallback_requires_one_match(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "export.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("Notes.txt", "first")
                archive.writestr("notes.txt", "second")
                archive.writestr("other.txt", "third")
            with self.assertRaises(SourceReadError):
                build_archived_source_preview(path, entry_name="NOTES.txt", max_chars=100, hex_bytes=20)
            _, metadata = build_archived_source_preview(path, entry_name="OTHER.txt", max_chars=100, hex_bytes=20)
            self.assertEqual(metadata["archive_entry_index"], 2)

    def test_korean_names_written_without_the_utf8_flag(self):
        """APPNOTE appendix D: without flag bit 11 the name is in the writer's code page; Korean Windows writes cp949."""
        name = "수사보고서/진술 조서.hwp"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "explorer.zip"
            info = zipfile.ZipInfo("X" * len(name.encode("cp949")))
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(info, "body")
                archive.writestr("plain.txt", "other")
            path.write_bytes(path.read_bytes().replace(info.filename.encode(), name.encode("cp949")))
            page = list_archive_entries(path, offset=0, limit=10, name_contains="보고서")
            self.assertEqual([(entry["name"], entry["name_encoding"]) for entry in page["entries"]], [(name, "cp949")])
            located = page["entries"][0]["path"].split("::", 1)[1]
            self.assertEqual(resolve_archive_entry(path, located).size, 4)
            everything = list_archive_entries(path, offset=0, limit=10)
            self.assertEqual([entry["name"] for entry in everything["entries"]], [name, "plain.txt"])

    def test_a_decoded_name_equal_to_the_stored_name_of_another_member_is_ambiguous(self) -> None:
        """APPNOTE appendix D: cp949 bytes without flag bit 11 and a cp437 reading stored as UTF-8 give one text for two members."""
        stored = "가".encode("cp949").decode("cp437") + ".txt"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "two.zip"
            placeholder = "XY.txt"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(placeholder, "first")
                archive.writestr(stored, "second")
            path.write_bytes(path.read_bytes().replace(placeholder.encode(), "가.txt".encode("cp949")))
            page = list_archive_entries(path, offset=0, limit=10)
            self.assertEqual([entry["name"] for entry in page["entries"]], ["가.txt", stored])
            self.assertEqual([entry["openable"] for entry in page["entries"]], [True, False])
            self.assertEqual(resolve_archive_entry(path, "가.txt").size, 5)
            with self.assertRaises(ArchiveEntryError):
                resolve_archive_entry(path, stored)

    def test_a_directory_python_refuses_does_not_stop_the_inventory(self):
        """APPNOTE 4.4.3 and 4.4.4: a version-needed or UTF-8 flag that does not hold is damage of one archive."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            good = root / "z-good.zip"
            with zipfile.ZipFile(good, "w") as archive:
                archive.writestr("\u00e9.txt", "x")
            entry = good.read_bytes().index(b"PK\x01\x02")
            for name, offset, value in (("a-version.zip", 6, 99), ("b-name.zip", 46, 0xFF)):
                data = bytearray(good.read_bytes())
                data[entry + offset] = value
                (root / name).write_bytes(bytes(data))
                with self.subTest(name):
                    self.assertEqual(list(collect_cloud_archive(root / name, skips=CloudSkips())), [])
                    self.assertEqual(list(collect_ai_service_export_archive_artifacts(root / name, root=root)), [])
                    self.assertEqual(extract_hwpx_text(root / name).status, "error")
                with self.subTest(name), self.assertRaises(ArchiveEntryError):
                    list_archive_entries(root / name, offset=0, limit=1)
                with self.subTest(name), self.assertRaises(SourceReadError):
                    build_archived_source_preview(root / name, entry_name="x", max_chars=9, hex_bytes=9)
            rows = {Path(row.path).name: row.details for row in collect_archive_inventory(root)}
            self.assertEqual(
                {name: details["coverage_status"] for name, details in rows.items()},
                {"a-version.zip": "zip-open-failed", "b-name.zip": "zip-open-failed", "z-good.zip": "zip-central-directory-parsed"},
            )
            for name in ("a-version.zip", "b-name.zip"):
                self.assertIn("archive-open-failed", rows[name]["risk_flags"])
                self.assertTrue(rows[name]["archive_inventory_profile"]["open_error"])

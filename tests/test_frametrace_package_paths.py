"""FrameTrace package import: files outside the package are never read, and damage is always reported."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.frametrace_import import (
    FrametraceImportError,
    import_frametrace_package,
    main,
    parse_checksum_manifest,
    read_video_index,
    safe_package_member,
    verify_frametrace_package,
    video_file_candidate,
    video_source_path,
)
from tests.test_rapidtriage_frametrace_import import build_package, two_videos


class PackageCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.package = build_package(self.root, videos=two_videos())


class ConfinementTests(PackageCase):
    def test_paths_that_leave_the_package(self) -> None:
        outside = self.root / "outside.txt"
        outside.write_text("secret", encoding="utf-8")
        (self.root / "package_1700000000-other").mkdir()
        for path in ("../outside.txt", "db/../../outside.txt", str(outside), "/etc/passwd", "../package_1700000000-other/x", ".."):
            with self.subTest(path=path):
                self.assertIsNone(safe_package_member(self.package, path))
        self.assertEqual(safe_package_member(self.package, "db/./case.db"), self.package / "db" / "case.db")

    def test_listed_outside_file_is_not_hashed(self) -> None:
        outside = self.root / "outside.txt"
        outside.write_bytes(b"secret")
        digest = hashlib.sha256(b"secret").hexdigest()
        with (self.package / "manifest.sha256").open("a", encoding="utf-8") as handle:
            handle.write(f"{digest}  ../outside.txt\n{digest}  {outside}\n")
        result = verify_frametrace_package(self.package)
        unsafe = [entry for entry in result["entries"] if entry["status"] == "unsafe-path"]
        self.assertEqual(len(unsafe), 2)
        self.assertTrue(all("actual_sha256" not in entry and "size_bytes" not in entry for entry in unsafe))
        self.assertEqual((result["status"], result["summary"]["unsafe_path_count"], result["summary"]["verified_count"]), ("mismatch", 2, 6))

    def test_video_with_an_escaping_relative_path_gets_no_path_outside(self) -> None:
        self.assertEqual(video_source_path({"relative_path": "../../x.mp4"}, self.package), "")
        self.assertEqual(video_source_path({"relative_path": "media/x.mp4"}, self.package), str(self.package / "media" / "x.mp4"))
        self.assertEqual(video_source_path({"source_path": " ", "path": "D:/cam/x.mp4", "relative_path": "x.mp4"}, self.package), "D:/cam/x.mp4")
        self.assertEqual(video_source_path({"relative_path": "../x", "file_url": "file:///evidence/x.mp4"}, self.package), "/evidence/x.mp4")
        candidate = video_file_candidate({"source_path": "D:/cam/X.MP4", "size_bytes": 7, "mtime": "2024-01-01"}, self.package)
        self.assertEqual(candidate, {"path": "D:/cam/X.MP4", "extension": "mp4", "size": 7, "modified_at": "2024-01-01"})


    def test_file_url_is_decoded_to_the_path_it_names(self) -> None:
        """RFC 8089 (file URL) 2 and appendix E.2 (drive letter), E.3 (UNC); RFC 3986 2.1 (percent-encoding)."""
        for url, path in (
            ("file:///evidence/my%20cam.mp4", "/evidence/my cam.mp4"),
            ("file:///evidence/%ED%95%9C%EA%B8%80%23.mp4", "/evidence/\ud55c\uae00#.mp4"),
            ("file:///C:/evidence/cam1.mp4", "C:/evidence/cam1.mp4"),
            ("file://localhost/evidence/x.mp4", "/evidence/x.mp4"),
            ("FILE://nas/share/x.mp4", "//nas/share/x.mp4"),
            ("https://cam.example/a%20b.mp4", "https://cam.example/a%20b.mp4"),
        ):
            with self.subTest(url=url):
                self.assertEqual(video_source_path({"file_url": url}, self.package), path)


class VerificationTests(PackageCase):
    def test_each_kind_of_damage_has_its_own_status(self) -> None:
        manifest_path = self.package / "package-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for row in manifest["files"]:
            if row["relative_path"] == "case.json":
                row["sha256"] = "0" * 64
        manifest["files"].append({"relative_path": "media/unlisted.mp4", "sha256": "1" * 64})
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        (self.package / "db" / "case.db").unlink()
        (self.package / "db" / "video_paths.tsv").write_bytes(b"changed")
        result = verify_frametrace_package(self.package)
        self.assertEqual(
            {entry["relative_path"]: entry["status"] for entry in result["entries"] if entry["status"] != "ok"},
            {"case.json": "manifest-disagreement", "db/case.db": "missing", "db/video_paths.tsv": "mismatch"},
        )
        self.assertEqual(result["manifest_only_entries"], ["media/unlisted.mp4"])
        self.assertEqual(result["status"], "mismatch")

    def test_a_checksum_list_without_files_verifies_nothing(self) -> None:
        (self.package / "package-manifest.json").unlink()
        for text in ("", "# no files\n\n"):
            (self.package / "manifest.sha256").write_text(text, encoding="utf-8")
            with self.subTest(text=text):
                self.assertEqual(verify_frametrace_package(self.package)["status"], "incomplete")
                database = self.root / f"case{len(text)}.db"
                imported = import_frametrace_package(self.package, case_id="C", db_path=database)
                self.assertEqual((imported["status"], imported["video_count"]), ("imported-with-integrity-findings", 2))

    def test_a_video_index_without_a_checksum_is_a_finding(self) -> None:
        (self.package / "package-manifest.json").unlink()
        sums = self.package / "manifest.sha256"
        whole = sums.read_text(encoding="utf-8")
        for names in (("db/video_index.json",), ("db/videos.jsonl",), ("db/video_index.json", "db/videos.jsonl")):
            sums.write_text("".join(line for line in whole.splitlines(True) if not line.rstrip().endswith(names)), encoding="utf-8")
            with self.subTest(names=names):
                result = verify_frametrace_package(self.package)
                self.assertEqual({entry["relative_path"] for entry in result["entries"] if entry["status"] == "not-in-checksum"}, set(names))
                self.assertEqual((result["status"], result["summary"]["unlisted_index_count"], result["summary"]["listed_file_count"]),
                                 ("incomplete", len(names), 6 - len(names)))
                imported = import_frametrace_package(self.package, case_id="C", db_path=self.root / f"{len(names)}{names[0][-4:]}.db")
                self.assertEqual(imported["status"], "imported-with-integrity-findings")
                (self.package / "case.json").write_bytes(b"changed")
                self.assertEqual(verify_frametrace_package(self.package)["status"], "mismatch")
                (self.package / "case.json").write_bytes(b'{"case_id":"FT-1"}')
        sums.write_text(whole.replace("  db/video", "  ./db/video"), encoding="utf-8")
        self.assertEqual(verify_frametrace_package(self.package)["status"], "verified")

    def test_checksum_lines(self) -> None:
        """GNU coreutils sha256sum: hash, then two spaces (text) or a space and ``*`` (binary), then the name."""
        path = self.root / "sums"
        first, second = "A" * 64, "b" * 64
        path.write_text(f"# note\n\n{first}  dir/name with  spaces.mp4\r\n{second} *binary.bin\n", encoding="utf-8")
        self.assertEqual(parse_checksum_manifest(path), [("dir/name with  spaces.mp4", "a" * 64), ("binary.bin", "b" * 64)])
        for line in (f"{'a' * 63}  short.txt", f"{'g' * 64}  nothex.txt", f"{first}", "text"):
            path.write_text(f"{second}  ok.txt\n{line}\n", encoding="utf-8")
            with self.subTest(line=line), self.assertRaises(FrametraceImportError):
                parse_checksum_manifest(path)

    def test_damaged_package_manifest_is_an_error(self) -> None:
        for text in ('{"files": [', "[]"):
            (self.package / "package-manifest.json").write_text(text, encoding="utf-8")
            with self.subTest(text=text), self.assertRaises(FrametraceImportError):
                verify_frametrace_package(self.package)


class VideoIndexTests(PackageCase):
    def test_jsonl_is_used_when_the_index_lists_no_video(self) -> None:
        index = self.package / "db" / "video_index.json"
        rows = self.package / "db" / "videos.jsonl"
        self.assertEqual([video["id"] for video in read_video_index(self.package)], ["vid_000001", "vid_000002"])
        rows.write_text('{"id": "from-jsonl"}\n\n{"id": "cut\n{"id": "\ud55c\uae00"}\n[1]\n', encoding="utf-8")
        self.assertEqual([video["id"] for video in read_video_index(self.package)], ["vid_000001", "vid_000002"])
        for prepare in (lambda: index.write_text('{"videos": []}', encoding="utf-8"), index.unlink):
            prepare()
            self.assertEqual([video["id"] for video in read_video_index(self.package)], ["from-jsonl", "\ud55c\uae00"])
        rows.unlink()
        self.assertEqual(read_video_index(self.package), [])

    def test_line_separators_inside_a_value_do_not_end_the_row(self) -> None:
        """RFC 8259 7 lets U+2028 and U+0085 stand unescaped in a string."""
        (self.package / "db" / "video_index.json").unlink()
        ids = ["a\u2028b", "c\u0085d"]
        (self.package / "db" / "videos.jsonl").write_bytes("".join(json.dumps({"id": i}, ensure_ascii=False) + "\r\n" for i in ids).encode())
        self.assertEqual([video["id"] for video in read_video_index(self.package)], ids)
        sums = self.root / "sums"
        sums.write_bytes(f"{'a' * 64}  cam\u2028one.mp4\r\n".encode())
        self.assertEqual(parse_checksum_manifest(sums), [("cam\u2028one.mp4", "a" * 64)])

    def test_damaged_index_is_an_error_not_an_empty_case(self) -> None:
        (self.package / "db" / "video_index.json").write_text('{"videos": [{"id": ', encoding="utf-8")
        with self.assertRaises(FrametraceImportError):
            read_video_index(self.package)

    def test_verify_only_leaves_no_database(self) -> None:
        database = self.root / "case.db"
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main([str(self.package), "--db", str(database), "--verify-only"]), 0)
        self.assertEqual(json.loads(output.getvalue())["summary"]["verified_count"], 6)
        self.assertFalse(database.exists())


if __name__ == "__main__":
    unittest.main()

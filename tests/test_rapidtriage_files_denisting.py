from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.files.known_good import (
    build_known_good_index_payload,
    load_known_good_hash_feeds,
    parse_known_good_hash_feed,
)
from rapidtriage.core.hash_cache import reset_hash_cache
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.search import run_unified_search
from rapidtriage.core.search_index.hashsets import create_hash_set


class FileKnownGoodSuppressionTests(unittest.TestCase):
    def test_known_good_feed_marks_rows_without_hiding_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            known_good = root / "known-good-note.txt"
            suspicious = root / "suspicious-note.txt"
            known_good.write_text("standard operating system help text\n", encoding="utf-8")
            suspicious.write_text("needle exfil staging note\n", encoding="utf-8")
            feed = Path(tmp) / "known-good.txt"
            feed.write_text(hashlib.sha256(known_good.read_bytes()).hexdigest() + "\n", encoding="utf-8")

            reset_hash_cache()
            payload = run_files_scan(root, categories=["documents"], known_good_hash_feeds=[feed])

        self.assertEqual(payload["summary"]["raw_candidate_count"], 2)
        self.assertEqual(payload["summary"]["candidate_count"], 2)
        self.assertEqual(payload["summary"]["known_good_match_count"], 1)
        self.assertEqual(payload["summary"]["known_good_suppressed_count"], 0)
        by_name = {row["name"]: row for row in payload["candidates"]}
        self.assertEqual(by_name["known-good-note.txt"]["known_good_status"], "known-good-feed-match")
        self.assertEqual(by_name["known-good-note.txt"]["report_suppression_status"], "candidate-known-good-reviewable")
        self.assertEqual(by_name["suspicious-note.txt"]["known_good_status"], "not-known-good")
        self.assertTrue(payload["known_good_suppression_profile"]["configured"])
        self.assertFalse(payload["known_good_suppression_profile"]["hide_known_good"])

    def test_hide_known_good_removes_rows_but_preserves_suppression_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            known_good = root / "known-good-note.txt"
            suspicious = root / "suspicious-note.txt"
            known_good.write_text("standard operating system help text\n", encoding="utf-8")
            suspicious.write_text("needle exfil staging note\n", encoding="utf-8")
            feed = Path(tmp) / "known-good.json"
            feed.write_text(json.dumps({"sha256": hashlib.sha256(known_good.read_bytes()).hexdigest()}), encoding="utf-8")

            reset_hash_cache()
            payload = run_files_scan(
                root,
                categories=["documents"],
                known_good_hash_feeds=[feed],
                hide_known_good=True,
            )

        self.assertEqual(payload["summary"]["raw_candidate_count"], 2)
        self.assertEqual(payload["summary"]["candidate_count"], 1)
        self.assertEqual(payload["summary"]["known_good_match_count"], 1)
        self.assertEqual(payload["summary"]["known_good_suppressed_count"], 1)
        self.assertEqual([row["name"] for row in payload["candidates"]], ["suspicious-note.txt"])
        self.assertEqual(payload["known_good_suppressed_candidates"][0]["name"], "known-good-note.txt")
        self.assertEqual(
            payload["known_good_suppressed_candidates"][0]["known_good_match"]["algorithm"],
            "sha256",
        )

    def test_files_cli_accepts_known_good_feed_options(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            known_good = root / "known-good-note.txt"
            suspicious = root / "suspicious-note.txt"
            known_good.write_text("standard operating system help text\n", encoding="utf-8")
            suspicious.write_text("needle exfil staging note\n", encoding="utf-8")
            feed = Path(tmp) / "known-good.csv"
            feed.write_text("sha256\n" + hashlib.sha256(known_good.read_bytes()).hexdigest() + "\n", encoding="utf-8")
            output = Path(tmp) / "files.json"

            reset_hash_cache()
            exit_code = main(
                [
                    "files",
                    str(root),
                    "--category",
                    "documents",
                    "--known-good-hash-feed",
                    str(feed),
                    "--hide-known-good",
                    "--output",
                    str(output),
                ]
            )

            payload = json.loads(output.read_text(encoding="utf-8"))

        self.assertEqual(exit_code, 0)
        self.assertEqual(payload["summary"]["candidate_count"], 1)
        self.assertEqual(payload["summary"]["known_good_suppressed_count"], 1)
        self.assertEqual(payload["known_good_suppression_profile"]["feed_count"], 1)

    def test_csv_row_ends_only_at_a_line_break(self) -> None:
        """RFC 4180: records end at a line break outside quotes; U+2028, U+0085 and form feed are field text."""
        name = "a\u2028b\x85c\x0cd\r\ne.txt"
        text = f'"SHA-1","MD5","FileName","ProductCode"\r\n"{"a" * 40}","{"b" * 32}","{name}","7"\r\n"{"c" * 40}","{"d" * 32}",f\u2028.txt,8\r\n'
        with tempfile.TemporaryDirectory() as tmp:
            plain, member = Path(tmp) / "nsrl.csv", Path(tmp) / "nsrl.zip"
            listing = Path(tmp) / "nsrl.txt"
            for path in (plain, listing):
                path.write_bytes(text.encode())
            with zipfile.ZipFile(member, "w") as archive:
                archive.writestr("NSRLFile.txt", text.encode())
            for path in (plain, listing, member):
                with self.subTest(feed=path.name):
                    parsed = parse_known_good_hash_feed(path)
                    rows = [
                        (record["token"][0], record["source"]["row_number"], record["source"]["nsrl_file_name"], record["source"]["nsrl_product_code"])
                        for record in parsed["records"]
                    ]
                    self.assertEqual(parsed["row_count"], 2)
                    self.assertEqual([row[0::3] for row in rows], [("a", "7"), ("b", "7"), ("c", "8"), ("d", "8")])
                    self.assertEqual([row[1] for row in rows], [2, 2, 3, 3])
                    self.assertEqual([row[2] for row in rows], [name, name, "f\u2028.txt", "f\u2028.txt"])

    def test_nsrl_rds_csv_feed_marks_rows_with_source_traceability(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            known_good = root / "windows-help.txt"
            suspicious = root / "exfil-note.txt"
            known_good.write_text("standard windows help payload\n", encoding="utf-8")
            suspicious.write_text("needle staging payload\n", encoding="utf-8")
            body = known_good.read_bytes()
            feed = Path(tmp) / "nsrl-rds.csv"
            feed.write_text(
                "\n".join(
                    [
                        "SHA-1,MD5,CRC32,FileName,FileSize,ProductCode,OpSystemCode,SpecialCode",
                        ",".join(
                            [
                                hashlib.sha1(body).hexdigest(),
                                hashlib.md5(body).hexdigest(),
                                "00000000",
                                "windows-help.txt",
                                str(len(body)),
                                "12345",
                                "362",
                                "",
                            ]
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            reset_hash_cache()
            payload = run_files_scan(root, categories=["documents"], known_good_hash_feeds=[feed])

        by_name = {row["name"]: row for row in payload["candidates"]}
        known_row = by_name["windows-help.txt"]
        self.assertEqual(known_row["known_good_status"], "known-good-feed-match")
        self.assertEqual(known_row["known_good_match"]["feed_format"], "nsrl-rds-csv")
        self.assertEqual(known_row["known_good_match"]["feed_name"], "nsrl-rds.csv")
        source_detail = known_row["known_good_match"]["source_detail"]
        self.assertEqual(source_detail["row_number"], 2)
        self.assertIn(source_detail["hash_column"], {"MD5", "SHA-1"})
        self.assertEqual(source_detail["nsrl_file_name"], "windows-help.txt")
        self.assertEqual(payload["summary"]["known_good_nsrl_rds_feed_count"], 1)
        self.assertEqual(payload["summary"]["known_good_nsrl_rds_row_count"], 1)
        profile = payload["known_good_suppression_profile"]
        self.assertEqual(profile["feed_format_counts"]["nsrl-rds-csv"], 1)
        self.assertEqual(profile["feed_summaries"][0]["format"], "nsrl-rds-csv")
        self.assertTrue(profile["feed_summaries"][0]["nsrl_rds_header_detected"])
        self.assertEqual(profile["feed_summaries"][0]["row_count"], 1)

    def test_nsrl_rows_marked_malicious_are_not_known_good(self) -> None:
        """NIST, Data Formats of the NSRL RDS, FILE record: SpecialCode "" normal, "M" malicious file, "S" special file."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            lines = ['"SHA-1","MD5","CRC32","FileName","FileSize","ProductCode","OpSystemCode","SpecialCode"']
            for name, code in (("tool.txt", "M"), ("help.txt", ""), ("disk.txt", "S")):
                body = f"content of {name}".encode()
                (root / name).write_bytes(body)
                lines.append(f'"{hashlib.sha1(body).hexdigest()}","{hashlib.md5(body).hexdigest()}","0","{name}",9,1,"WIN","{code}"')
                if code == "M":
                    lines.append(lines[-1].replace('"M"', '""'))
            feed = Path(tmp) / "NSRLFile.txt"
            feed.write_text("\n".join(lines) + "\n", encoding="utf-8")
            index = Path(tmp) / "index.json"
            index.write_text(json.dumps(build_known_good_index_payload([feed])), encoding="utf-8")
            for source in (feed, index):
                with self.subTest(source.name):
                    reset_hash_cache()
                    payload = run_files_scan(root, categories=["documents"], known_good_hash_feeds=[source], hide_known_good=True)
                    self.assertEqual([row["name"] for row in payload["candidates"]], ["tool.txt"])
                    self.assertEqual(payload["candidates"][0]["known_good_status"], "not-known-good")
            summary = load_known_good_hash_feeds([feed])["feed_summaries"][0]
            self.assertEqual((summary["accepted_hash_count"], summary["malicious_hash_count"]), (4, 2))

            data = feed.read_bytes()
            with patch.dict("os.environ", {"RAPIDTRIAGE_DATA_DIR": tmp}):
                good = create_hash_set(name="good", label="known-good", data=data, filename="NSRLFile.txt")
                bad = create_hash_set(name="all", label="custom", data=data, filename="NSRLFile.txt")
            self.assertEqual((good["count"], bad["count"]), (4, 6))
            self.assertEqual([row["line"] for row in good["rejected_lines"]], [2, 3])

    def test_nsrl_rds_txt_feed_is_parsed_as_structured_csv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            known_good = root / "windows-help.txt"
            known_good.write_text("standard windows help payload\n", encoding="utf-8")
            body = known_good.read_bytes()
            feed = Path(tmp) / "NSRLFile.txt"
            feed.write_text(
                "\n".join(
                    [
                        "SHA-1,MD5,CRC32,FileName,FileSize,ProductCode,OpSystemCode,SpecialCode",
                        ",".join(
                            [
                                hashlib.sha1(body).hexdigest(),
                                hashlib.md5(body).hexdigest(),
                                "00000000",
                                "windows-help.txt",
                                str(len(body)),
                                "12345",
                                "362",
                                "",
                            ]
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            reset_hash_cache()
            payload = run_files_scan(root, categories=["documents"], known_good_hash_feeds=[feed])

        known_row = payload["candidates"][0]
        self.assertEqual(known_row["known_good_status"], "known-good-feed-match")
        self.assertEqual(known_row["known_good_match"]["feed_format"], "nsrl-rds-csv")
        self.assertEqual(known_row["known_good_match"]["source_detail"]["nsrl_file_name"], "windows-help.txt")
        self.assertEqual(payload["summary"]["known_good_nsrl_rds_feed_count"], 1)
        self.assertEqual(payload["summary"]["known_good_nsrl_rds_row_count"], 1)

    def test_known_good_index_cli_builds_reusable_feed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            feed_dir = Path(tmp) / "feeds"
            root.mkdir()
            feed_dir.mkdir()
            known_good = root / "known-good-note.txt"
            known_good.write_text("standard operating system help text\n", encoding="utf-8")
            feed = feed_dir / "known-good.sha256"
            feed.write_text(hashlib.sha256(known_good.read_bytes()).hexdigest() + "\n", encoding="utf-8")
            index_output = Path(tmp) / "known-good-index.json"

            exit_code = main(
                [
                    "known-good-index",
                    str(feed_dir),
                    "--output",
                    str(index_output),
                ]
            )
            reset_hash_cache()
            payload = run_files_scan(root, categories=["documents"], known_good_hash_feeds=[index_output])
            index_payload = json.loads(index_output.read_text(encoding="utf-8"))

        self.assertEqual(exit_code, 0)
        self.assertEqual(index_payload["profile_version"], "known-good-index-v1")
        self.assertEqual(index_payload["summary"]["record_count"], 1)
        self.assertEqual(index_payload["records"][0]["algorithm"], "sha256")
        self.assertEqual(payload["summary"]["known_good_match_count"], 1)
        self.assertEqual(payload["known_good_suppression_profile"]["feed_format_counts"]["json-index"], 1)

    def test_known_good_index_cli_accepts_zipped_nsrl_rds_feed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            known_good = root / "windows-calc.exe"
            known_good.write_bytes(b"MZstandard windows executable fixture\n")
            body = known_good.read_bytes()
            nsrl_text = (
                "SHA-1,MD5,CRC32,FileName,FileSize,ProductCode,OpSystemCode,SpecialCode\n"
                + ",".join(
                    [
                        hashlib.sha1(body).hexdigest(),
                        hashlib.md5(body).hexdigest(),
                        "00000000",
                        "windows-calc.exe",
                        str(len(body)),
                        "12345",
                        "362",
                        "",
                    ]
                )
                + "\n"
            )
            zip_feed = Path(tmp) / "NSRL-RDS.zip"
            with zipfile.ZipFile(zip_feed, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("RDS/NSRLFile.txt", nsrl_text)
            index_output = Path(tmp) / "known-good-index.json"

            exit_code = main(["known-good-index", str(zip_feed), "--output", str(index_output)])
            reset_hash_cache()
            payload = run_files_scan(root, categories=["executables"], known_good_hash_feeds=[index_output])
            index_payload = json.loads(index_output.read_text(encoding="utf-8"))

        self.assertEqual(exit_code, 0)
        self.assertEqual(index_payload["summary"]["zip_feed_count"], 1)
        self.assertEqual(index_payload["summary"]["zip_parsed_member_count"], 1)
        self.assertEqual(index_payload["summary"]["nsrl_rds_feed_count"], 1)
        self.assertEqual(index_payload["summary"]["nsrl_rds_row_count"], 1)
        self.assertEqual(index_payload["feed_summaries"][0]["format"], "zip")
        self.assertEqual(index_payload["feed_summaries"][0]["archive_members"][0]["member"], "RDS/NSRLFile.txt")
        self.assertEqual(payload["summary"]["known_good_match_count"], 1)
        match = payload["candidates"][0]["known_good_match"]
        self.assertEqual(match["source_detail"]["archive_member"], "RDS/NSRLFile.txt")
        self.assertEqual(match["source_detail"]["feed_container_format"], "zip")
        self.assertEqual(match["source_detail"]["nsrl_file_name"], "windows-calc.exe")

    def test_an_nsrl_malicious_record_does_not_hide_a_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            rows = ["SHA-1,MD5,CRC32,FileName,FileSize,ProductCode,OpSystemCode,SpecialCode"]
            for name, code in (("tool.txt", "M"), ("tool.txt", ""), ("help.txt", "")):
                (root / name).write_text(f"payload of {name}\n", encoding="utf-8")
                body = (root / name).read_bytes()
                rows.append(f"{hashlib.sha1(body).hexdigest()},{hashlib.md5(body).hexdigest()},0,{name},1,1,WIN,{code}")
            feed = Path(tmp) / "NSRLFile.txt"
            feed.write_text("\n".join(rows) + "\n", encoding="utf-8")
            index = Path(tmp) / "index.json"
            self.assertEqual(main(["known-good-index", str(feed), "--output", str(index)]), 0)
            for source in (feed, index):
                with self.subTest(source=source.name):
                    reset_hash_cache()
                    payload = run_files_scan(root, categories=["documents"], known_good_hash_feeds=[source], hide_known_good=True)
                    self.assertEqual([row["name"] for row in payload["candidates"]], ["tool.txt"])
                    self.assertEqual(payload["candidates"][0]["known_good_status"], "not-known-good")

    def test_unified_search_can_hide_known_good_file_hits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            known_good = root / "known-good-note.txt"
            suspicious = root / "suspicious-note.txt"
            known_good.write_text("standard operating system help text\n", encoding="utf-8")
            suspicious.write_text("needle exfil staging note\n", encoding="utf-8")
            feed = Path(tmp) / "known-good.txt"
            feed.write_text(hashlib.sha256(known_good.read_bytes()).hexdigest() + "\n", encoding="utf-8")

            reset_hash_cache()
            files_payload = run_files_scan(root, categories=["documents"], known_good_hash_feeds=[feed])
            files_output = Path(tmp) / "rapidtriage-files.json"
            files_output.write_text(json.dumps(files_payload), encoding="utf-8")
            run_summary = {"outputs": {"files": str(files_output)}}

            reviewable = run_unified_search(
                run_summary,
                ["known-good-note"],
                include_ocr=False,
            )
            hidden = run_unified_search(
                run_summary,
                ["known-good-note"],
                include_ocr=False,
                hide_known_good=True,
            )

        self.assertEqual(reviewable["summary"]["match_count"], 1)
        self.assertEqual(reviewable["summary"]["known_good_match_count"], 1)
        self.assertEqual(reviewable["summary"]["known_good_suppressed_count"], 0)
        self.assertEqual(reviewable["matches"][0]["known_good_search_status"], "known-good-reviewable")
        self.assertEqual(hidden["summary"]["match_count"], 0)
        self.assertEqual(hidden["summary"]["known_good_match_count"], 1)
        self.assertEqual(hidden["summary"]["known_good_suppressed_count"], 1)
        profile = hidden["known_good_search_suppression_profile"]
        self.assertTrue(profile["hide_known_good"])
        self.assertEqual(profile["suppressed_previews"][0]["title"], "known-good-note.txt")


class KnownGoodRowsOfRunSearchTests(unittest.TestCase):
    """Hiding known-good files in the search of a run hides every row that stands for such a file."""

    @classmethod
    def setUpClass(cls) -> None:
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.base = Path(temporary.name)
        cls.root = cls.base / "case"
        cls.root.mkdir()
        (cls.root / "a-good.txt").write_text("needle in a system text", encoding="utf-8")
        (cls.root / "b-good.eml").write_text(
            "From: a@x.example\nTo: b@y.example\nSubject: needle\nDate: Mon, 01 Jan 2024 00:00:00 +0000\n\nneedle\n", encoding="utf-8"
        )
        with zipfile.ZipFile(cls.root / "c-good.docx", "w") as archive:
            archive.writestr("word/document.xml", "<w:document xmlns:w='x'><w:body><w:p><w:r><w:t>needle</w:t></w:r></w:p></w:body></w:document>")
            archive.writestr("docProps/core.xml", "<cp:coreProperties xmlns:cp='c' xmlns:dc='d'><dc:creator>needle</dc:creator></cp:coreProperties>")
        cls.feed = cls.base / "feed.txt"
        cls.feed.write_text("\n".join(hashlib.sha256(path.read_bytes()).hexdigest() for path in cls.root.iterdir()), encoding="utf-8")
        (cls.root / "z-other.txt").write_text("needle in another text", encoding="utf-8")
        reset_hash_cache()
        cls.summary = run_triage_mode(cls.root, mode="fraud", output_dir=cls.base / "out", known_good_hash_feeds=[cls.feed])

    def search(self, summary: dict[str, object] | None = None, **options: object) -> dict[str, object]:
        return run_unified_search(summary or self.summary, ["needle"], include_ocr=False, **options)

    def test_documents_mails_and_metadata_of_a_known_good_file_are_hidden(self) -> None:
        for use_case_db, backend in ((True, "fts"), (False, "scan")):
            with self.subTest(backend=backend):
                shown = self.search(use_case_db=use_case_db)
                hidden = self.search(use_case_db=use_case_db, hide_known_good=True)
                self.assertEqual((shown["backend"], hidden["backend"]), (backend, backend))
                self.assertEqual({match["source"] for match in shown["matches"]}, {"documents", "artifacts", "timeline"})
                self.assertEqual([(match["source"], Path(match["path"]).name) for match in hidden["matches"]], [("documents", "z-other.txt")])
                left_out = len(shown["matches"]) - 1
                self.assertGreaterEqual(left_out, 6)
                self.assertEqual(shown["summary"]["known_good_match_count"], left_out)
                self.assertEqual(shown["summary"]["known_good_suppressed_count"], 0)
                self.assertEqual(hidden["summary"]["known_good_suppressed_count"], left_out)
                previews = hidden["known_good_search_suppression_profile"]["suppressed_previews"]
                self.assertEqual(len(previews), left_out)
                self.assertEqual({(row["known_good_status"], row["known_good_match"]["algorithm"]) for row in previews}, {("known-good-feed-match", "sha256")})

    def test_the_limit_counts_only_the_rows_that_are_shown(self) -> None:
        for use_case_db in (True, False):
            with self.subTest(use_case_db=use_case_db):
                result = self.search(use_case_db=use_case_db, hide_known_good=True, limit=1, sources=["documents"])
                self.assertEqual([Path(match["path"]).name for match in result["matches"]], ["z-other.txt"])
                self.assertFalse(result["truncated"])

    def test_files_that_the_run_itself_left_out_are_known_good_too(self) -> None:
        reset_hash_cache()
        summary = run_triage_mode(
            self.root, mode="fraud", output_dir=self.base / "out-hidden", known_good_hash_feeds=[self.feed], hide_known_good=True
        )
        result = self.search(summary, hide_known_good=True)
        self.assertEqual([Path(match["path"]).name for match in result["matches"]], ["z-other.txt"])
        self.assertEqual(result["warnings"], [])
        files = Path(summary["outputs"]["files"])
        payload = json.loads(files.read_text(encoding="utf-8"))
        payload["known_good_suppression_profile"]["suppressed_count"] = 205
        files.write_text(json.dumps(payload), encoding="utf-8")
        warnings = self.search(summary, hide_known_good=True, use_case_db=False)["warnings"]
        self.assertEqual([warning for warning in warnings if "정상 파일" in warning and "202개" in warning], warnings)

    def test_a_run_without_a_known_good_list_hides_nothing(self) -> None:
        summary = run_triage_mode(self.root, mode="fraud", output_dir=self.base / "out-plain")
        result = self.search(summary, hide_known_good=True)
        self.assertEqual(result["summary"]["known_good_suppressed_count"], 0)
        self.assertEqual(len(result["matches"]), len(self.search()["matches"]))


if __name__ == "__main__":
    unittest.main()

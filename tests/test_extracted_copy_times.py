"""An image extraction restores the times of files only; folder, access and change times are those of the copy."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.os_account.provider import collect_user_profiles
from rapidtriage.artifacts.windows.system.webshell import (
    collect_webshell_and_server_log_artifacts,
)
from rapidtriage.core.extraction_failures import E01_STAGE_STATUS_NAME, FLS_LISTING_NAME

PAGE = '<?php eval(base64_decode($_REQUEST["c"])); ?>'


class ExtractedCopyTimeTests(unittest.TestCase):
    def collect(self, root: Path) -> tuple[dict, dict]:
        (root / "Users" / "kim").mkdir(parents=True)
        (root / "Users" / "kim" / "NTUSER.DAT").write_bytes(b"")
        page = root / "inetpub" / "wwwroot" / "up.php"
        page.parent.mkdir(parents=True)
        page.write_text(PAGE, encoding="utf-8")
        profile = next(iter(collect_user_profiles(root))).details
        shell = next(r for r in collect_webshell_and_server_log_artifacts(root) if r.path.endswith("up.php")).details
        return profile, shell["webshell_timeline_correlation"]

    def test_only_a_mounted_source_shows_folder_access_and_change_times(self) -> None:
        for stage in (False, True):
            with self.subTest(extracted=stage), tempfile.TemporaryDirectory() as name:
                root = Path(name).resolve() / "fs"
                if stage:
                    (root.parent / E01_STAGE_STATUS_NAME).write_text("{}", encoding="utf-8")
                profile, times = self.collect(root)
                shown = [bool(value) for value in (
                    profile["profile_modified_at"], times["source_accessed_at"], times["source_metadata_changed_at"]
                )]
                self.assertEqual(shown, [not stage] * 3)
                self.assertTrue(times["source_modified_at"])

    def test_a_page_with_the_time_of_the_extraction_is_not_compared_with_the_web_log(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve() / "fs"
            (root.parent / E01_STAGE_STATUS_NAME).write_text("{}", encoding="utf-8")
            (root.parent / FLS_LISTING_NAME).write_text("", encoding="utf-8")
            log = root / "inetpub" / "logs" / "LogFiles" / "W3SVC1" / "u_ex240501.log"
            log.parent.mkdir(parents=True)
            log.write_text(
                "#Fields: date time c-ip cs-method cs-uri-stem sc-status\n2024-05-01 10:00:00 10.0.0.1 POST /up.php 200\n", encoding="utf-8"
            )
            _profile, times = self.collect(root)
            self.assertTrue(times["first_log_seen"])
            self.assertEqual(times["relation"], "not-compared-modification-time-of-the-copy")
            self.assertEqual((times["source_modified_at"], times["seconds_from_modified_to_first_log"]), ("", None))
            row = next(r for r in collect_webshell_and_server_log_artifacts(root) if r.path.endswith("up.php")).details
            kinds = [ref["kind"] for ref in row["webshell_report_citation_package"]["evidence_refs"]]
            self.assertIn("web-log-correlation", kinds)
            self.assertNotIn("filesystem-log-timeline", kinds)

    def test_a_page_with_the_time_of_the_extraction_gives_no_time_and_cites_no_order(self) -> None:
        for restored in (True, False):
            with self.subTest(restored=restored), tempfile.TemporaryDirectory() as name:
                root = Path(name).resolve() / "fs"
                (root.parent / E01_STAGE_STATUS_NAME).write_text("{}", encoding="utf-8")
                if not restored:
                    (root.parent / FLS_LISTING_NAME).write_text("", encoding="utf-8")
                self.collect(root)
                row = next(r for r in collect_webshell_and_server_log_artifacts(root) if r.path.endswith("up.php")).details
                package = row["webshell_report_citation_package"]
                self.assertNotIn("filesystem-log-timeline", [ref["kind"] for ref in package["evidence_refs"]])
                self.assertEqual(row["webshell_timeline_correlation"]["relation"], "log-correlation-not-available")
                shown = [bool(row["timestamp"]), bool(row["modified_at"]), bool(package["source"]["modified_at"])]
                self.assertEqual(shown, [restored] * 3)
                self.assertEqual("source_file_mtime" in row, not restored)


if __name__ == "__main__":
    unittest.main()

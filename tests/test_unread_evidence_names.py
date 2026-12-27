"""Evidence files that a collector or an analysis knows are named when a run read nothing from them."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from rapidtriage.api.app.analysis_kinds.ntfs_inputs import (
    NtfsMetaOptions,
    prepare_ntfs_meta,
)
from rapidtriage.api.app.run_problems import summary_problem_items
from rapidtriage.cli import main
from rapidtriage.core.artifacts.collection import run_artifact_collection
from rapidtriage.core.disk_image import extract_raw_image_to_directory
from rapidtriage.core.e01_native import ntfs_engine_choice
from rapidtriage.core.input_root import InputRoot
from rapidtriage.core.ntfs_logfile import is_logfile
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.source import build_run_source_record
from rapidtriage.core.silent_failure import (
    build_artifact_gap_checks,
    inventory_target_files,
)
from tests import ntfs_r3_fixtures, ntfs_volume_gen

ROAMING, LOCAL = "Users/kim/AppData/Roaming", "Users/kim/AppData/Local"
# WHY: evidence names that code of this program looks for, each with the check that has to name it.
KNOWN_NAMES = {
    "$LogFile": "ntfs-logfile",
    "C/%24LogFile": "ntfs-logfile",
    "C_$LogFile": "ntfs-logfile",
    "ntfs/LogFile.bin": "ntfs-logfile",
    "ntfs/MFT.bin": "ntfs-mft-copy",
    "C/%24MFT": "ntfs-mft-copy",
    "C_$MFT": "ntfs-mft-copy",
    "$Boot": "windows-filesystem",
    "Windows/appcompat/pca/PcaAppLaunchDic.txt": "windows-execution",
    "Windows/appcompat/pca/PcaGeneralDb0.txt": "windows-execution",
    "Windows/INF/setupapi.dev.log": "windows-system",
    f"{ROAMING}/FileZilla/recentservers.xml": "windows-system",
    f"{ROAMING}/Mozilla/Firefox/Profiles/a.default/logins.json": "browser",
    "var/log/auth.log": "linux-system",
    "var/log/secure": "linux-system",
    "var/log/audit/audit.log": "linux-system",
    "var/lib/dpkg/status": "linux-system",
    "etc/shadow": "linux-system",
    ".fseventsd/0000000000000001": "macos-system",
    f"{ROAMING}/Apple Computer/MobileSync/Backup/0123/Manifest.db": "mobile-export",
}
OTHER_FILES = (
    "var/log/nginx/LogFile", "Users/kim/Documents/logfile.txt", f"{LOCAL}/app/manifest.db", "project/firefox/logins.json",
    "Windows/INF/setupapi.setup.log", "Users/kim/status",
)


class NamedFilesCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()

    def folder(self, name: str, files: dict[str, bytes]) -> Path:
        root = self.base / name
        for relative, data in files.items():
            (root / relative).parent.mkdir(parents=True, exist_ok=True)
            (root / relative).write_bytes(data)
        return root


class UnreadNameTests(NamedFilesCase):
    def test_a_damaged_file_of_a_known_name_is_never_passed_over(self) -> None:
        for number, (name, kind) in enumerate(KNOWN_NAMES.items()):
            with self.subTest(name):
                root = self.folder(str(number), {name: b"\xa5\x5a" * 5000})
                payloads = {} if kind.startswith("ntfs-") else {kind: run_artifact_collection(root, kind=kind)}
                said = [check["id"] for check in build_artifact_gap_checks(inventory_target_files(root), payloads) if check["level"] == "warning"]
                errors = [payload["summary"].get("parser_error_count") for payload in payloads.values()]
                self.assertTrue(f"artifact-yield-{kind}" in said or any(errors), said)

    def test_files_of_other_programs_are_not_named(self) -> None:
        root = self.folder("other", dict.fromkeys(OTHER_FILES, b"x"))
        self.assertEqual({kind: count for kind, count in inventory_target_files(root)["target_counts"].items() if count}, {})


class LogFileTests(NamedFilesCase):
    def test_a_run_over_a_folder_names_the_file_and_the_analysis_that_reads_it(self) -> None:
        record = ntfs_volume_gen.mft_record(0, [], flags=1)
        for name, files in (("alone", {}), ("beside its table", {"$MFT": record * 4})):
            with self.subTest(name):
                root = self.folder(name, {"$LogFile": ntfs_r3_fixtures.logfile(), **files})
                output = self.base / f"out {name}"
                summary = run_triage_mode(root, mode="recovery", output_dir=output)
                self.assertTrue(summary["silent_failure_detection"]["silent_failure_risk"])
                said = [item["message"] for item in summary_problem_items(summary) if "$LogFile" in item["message"]]
                self.assertEqual(len(said), 1)
                self.assertIn("NTFS 메타 분석", said[0])
                report = (output / "rapidtriage-run-report.md").read_text(encoding="utf-8")
                self.assertIn("$LogFile", report)

    @unittest.skipUnless(ntfs_engine_choice()[0], "needs an NTFS engine")
    def test_an_image_run_says_that_its_log_was_not_read(self) -> None:
        image = self.base / "disk.raw"
        ntfs_volume_gen.build_disk_image(image, bulk_files=5, bulk_dirs=1)
        result = extract_raw_image_to_directory(image, self.base / "stage", tool_resolver=lambda _name: None)
        source = build_run_source_record(InputRoot(str(image), result.extract_dir, "disk-image-derived"), image_result=result)
        self.assertTrue(any("$LogFile" in note and "NTFS 메타 분석" in note for note in source["extraction_reading_notes"]))
        self.assertNotIn("image_parts_missing", source)

    def test_a_log_is_known_by_its_restart_pages(self) -> None:
        whole = ntfs_r3_fixtures.logfile()
        cases = {
            "first page damaged": (bytes(512) + whole[512:], True),
            "after chkdsk": (b"CHKD" + whole[4:], True),
            "whole": (whole, True),
            "table": (b"FILE" + bytes(8192), False),
            "disk": (bytes(8192), False),
        }
        for name, (data, expected) in cases.items():
            with self.subTest(name):
                path = self.base / "log"
                path.write_bytes(data)
                self.assertEqual(is_logfile(path), expected)

    def test_only_the_log_can_be_given_for_a_folder(self) -> None:
        root = self.folder("evidence", {"$LogFile": ntfs_r3_fixtures.logfile()})
        scope = mock.Mock()
        scope.source_path.return_value = root
        scope.resolve_input_path.side_effect = lambda value, label: Path(value)
        options = prepare_ntfs_meta(NtfsMetaOptions(logfile_path=str(root / "$LogFile")), scope)
        self.assertEqual((options["source"], options["image_path"], options["logfile_path"]), ("logfile", *[str(root / "$LogFile")] * 2))

    def test_the_command_reads_the_log_and_writes_its_records(self) -> None:
        root = self.folder("evidence", {"$LogFile": ntfs_r3_fixtures.logfile(bad_fixup_page=False)})
        output = self.base / "meta"
        with redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(main(["ntfs-meta", str(root / "$LogFile"), "--output-dir", str(output), "--parse", "--json"]), 0)
        payload = json.loads(printed.getvalue())
        self.assertEqual(payload["parse"]["logfile"]["logfile_record_count"], 4)
        rows = (output / "LogFile-transactions.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(rows), 4)
        self.assertIn("lsn", json.loads(rows[0]))


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core.audit import audit_path_for, write_audit_record
from rapidtriage.core.run import run_triage_mode
from tests.test_rapidtriage_run import build_run_fixture


class RapidTriageAuditTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Windows refuses to replace a file another handle keeps open")
    def test_audit_rewrite_replaces_the_receipt_instead_of_truncating_it_in_place(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            audit_path = Path(tmp_dir) / "receipt.audit.json"
            write_audit_record(audit_path, command="first", notes=["synthetic first receipt"])
            original = audit_path.read_bytes()
            with audit_path.open("rb") as reader:
                write_audit_record(audit_path, command="second")
                self.assertEqual(reader.read(), original)
            self.assertEqual(json.loads(audit_path.read_text(encoding="utf-8"))["command"], "second")
            self.assertEqual([path.name for path in Path(tmp_dir).iterdir()], ["receipt.audit.json"])

    def test_failed_audit_rewrite_keeps_the_previous_receipt_and_no_temp_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            audit_path = Path(tmp_dir) / "receipt.audit.json"
            write_audit_record(audit_path, command="first")
            original = audit_path.read_bytes()
            with patch("rapidtriage.core.atomic_files.os.replace", side_effect=OSError("synthetic replace failure")):
                with self.assertRaises(OSError):
                    write_audit_record(audit_path, command="second")
            self.assertEqual(audit_path.read_bytes(), original)
            self.assertEqual([path.name for path in Path(tmp_dir).iterdir()], ["receipt.audit.json"])

    @unittest.skipIf(os.name == "nt", "folder fsync is POSIX only")
    def test_a_refused_folder_fsync_after_the_replace_keeps_the_written_receipt(self) -> None:
        real_fsync = os.fsync

        def refuse_folders(descriptor: int) -> None:
            if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise OSError(22, "synthetic EINVAL on folder fsync")
            real_fsync(descriptor)

        with tempfile.TemporaryDirectory() as tmp_dir:
            audit_path = Path(tmp_dir) / "receipt.audit.json"
            with patch("rapidtriage.core.atomic_files.os.fsync", side_effect=refuse_folders), self.assertLogs("rapidtriage.core.atomic_files", "WARNING"):
                write_audit_record(audit_path, command="second")
            self.assertEqual(json.loads(audit_path.read_text(encoding="utf-8"))["command"], "second")

    def test_stale_temp_files_of_a_killed_writer_are_removed_and_fresh_ones_kept(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            audit_path = Path(tmp_dir) / "receipt.audit.json"
            stale = Path(tmp_dir) / f".receipt.audit.json.{'a' * 32}.tmp"
            fresh = Path(tmp_dir) / f".receipt.audit.json.{'b' * 32}.tmp"
            other = Path(tmp_dir) / ".other.json.cccccccccccccccccccccccccccccccc.tmp"
            for path in (stale, fresh, other):
                path.write_text("partial", encoding="utf-8")
            two_hours_ago = stale.stat().st_mtime - 7200
            os.utime(stale, (two_hours_ago, two_hours_ago))
            os.utime(other, (two_hours_ago, two_hours_ago))
            write_audit_record(audit_path, command="first")
            self.assertFalse(stale.exists())
            self.assertTrue(fresh.exists())
            self.assertTrue(other.exists())

    def test_audit_input_root_inventory_is_bounded_for_large_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            root.mkdir(parents=True, exist_ok=True)
            for index in range(6):
                (root / f"item-{index}.txt").write_text(f"artifact {index}", encoding="utf-8")

            audit_path = Path(tmp_dir) / "bounded-audit.json"
            payload = write_audit_record(
                audit_path,
                command="artifacts",
                input_root=root,
                input_root_inventory_max_files=3,
                input_root_inventory_max_dirs=20,
            )

            input_root = payload["provenance"]["input_root"]
            self.assertEqual(input_root["file_count"], 3)
            self.assertEqual(input_root["inventory_scope"], "bounded")
            self.assertTrue(input_root["inventory_truncated"])
            self.assertEqual(input_root["inventory_limits"]["max_files"], 3)

    def test_audit_lists_many_outputs_in_order_with_each_file_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            records = []
            for index in range(40):
                path = root / f"out-{index:02d}.bin"
                path.write_bytes(bytes([index]) * (index + 1))
                records.append((f"output-{index:02d}", path))
            records.insert(7, ("missing", root / "absent.bin"))

            payload = write_audit_record(root / "many.audit.json", command="run", output_files=records)

            outputs = payload["integrity"]["generated_outputs"]
            self.assertEqual([row["label"] for row in outputs], [f"output-{index:02d}" for index in range(40)])
            self.assertEqual(
                [row["sha256"] for row in outputs],
                [hashlib.sha256(bytes([index]) * (index + 1)).hexdigest() for index in range(40)],
            )

    def test_standalone_commands_write_audit_sidecars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)

            manifest_path = root / "manifest.json"
            docs_path = root / "docs.json"
            files_path = root / "files.json"
            artifacts_path = root / "artifacts-browser.json"
            extract_dir = root / "extract-out"
            extract_path = extract_dir / "rapidtriage-extract-manifest.json"

            self.assertEqual(main(["manifest", str(root), "--output", str(manifest_path)]), 0)
            self.assertEqual(main(["docs", str(root), "-k", "fraud", "--output", str(docs_path)]), 0)
            self.assertEqual(main(["files", str(root), "--output", str(files_path)]), 0)
            self.assertEqual(main(["artifacts", str(root), "--kind", "browser", "--output", str(artifacts_path)]), 0)
            self.assertEqual(main(["extract", str(files_path), str(extract_dir)]), 0)

            for command, output_path in (
                ("manifest", manifest_path),
                ("docs", docs_path),
                ("files", files_path),
                ("artifacts", artifacts_path),
                ("extract", extract_path),
            ):
                audit_path = audit_path_for(output_path)
                self.assertTrue(audit_path.is_file(), f"missing audit sidecar for {command}")
                audit_payload = json.loads(audit_path.read_text(encoding="utf-8"))
                self.assertEqual(audit_payload["command"], command)
                self.assertIn("provenance", audit_payload)
                self.assertIn("integrity", audit_payload)
                if command != "extract":
                    self.assertEqual(audit_payload["provenance"]["input_root"]["root_path"], str(root.resolve()))
                self.assertGreaterEqual(len(audit_payload["integrity"]["generated_outputs"]), 1)

            extract_audit = json.loads(audit_path_for(extract_path).read_text(encoding="utf-8"))
            extracted_outputs = extract_audit["integrity"]["generated_outputs"]
            self.assertTrue(any(item["label"] == "extract-manifest" for item in extracted_outputs))
            self.assertTrue(any(item["label"].startswith("extracted:") for item in extracted_outputs))
            self.assertEqual(extract_audit["provenance"]["input_files"][0]["label"], "input-json")

    def test_run_writes_audit_manifest_for_generated_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)

            self.assertEqual(main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir), "--extract"]), 0)

            audit_path = output_dir / "rapidtriage-run-audit.json"
            self.assertTrue(audit_path.is_file())
            audit_payload = json.loads(audit_path.read_text(encoding="utf-8"))

            self.assertEqual(audit_payload["command"], "run")
            self.assertEqual(audit_payload["provenance"]["options"]["mode"], "fraud")
            self.assertEqual(audit_payload["provenance"]["input_root"]["root_path"], str(root.resolve()))

            output_labels = {item["label"] for item in audit_payload["integrity"]["generated_outputs"]}
            self.assertIn("run-summary", output_labels)
            self.assertIn("run-report", output_labels)
            self.assertIn("manifest", output_labels)
            self.assertTrue(any(label.startswith("docs-extract:") for label in output_labels))
            self.assertTrue(any(label.startswith("files-extract:") for label in output_labels))

    def test_run_summary_json_matches_returned_payload_including_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)

            payload = run_triage_mode(root, mode="fraud", output_dir=output_dir)

            summary_path = output_dir / "rapidtriage-run-summary.json"
            self.assertTrue(summary_path.is_file())

            summary_payload = json.loads(summary_path.read_text(encoding="utf-8"))
            self.assertEqual(summary_payload, payload)
            self.assertEqual(summary_payload["audit"], str((output_dir / "rapidtriage-run-audit.json").resolve()))


if __name__ == "__main__":
    unittest.main()

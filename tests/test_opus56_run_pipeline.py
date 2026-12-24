"""Run records, exports and collection outputs that lost, hid or misattributed evidence (synthetic inputs)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows import evtx_engine
from rapidtriage.cli.runops import replay_engine_differences
from rapidtriage.core import (
    columnar_store,
    indicator_kernel,
    native_engines,
    run,
)
from rapidtriage.core import extract as extract_module
from rapidtriage.core.analysis import build_search_analysis
from rapidtriage.core.collect_plan import build_collect_plan, run_collect_export
from rapidtriage.core.collection_scope import capture_provider_decoders
from rapidtriage.core.compare import compare_paths
from rapidtriage.core.docs import run_docs_search
from rapidtriage.core.extract import run_extract
from rapidtriage.core.files import (
    disable_evidence_path_cache,
    enable_evidence_path_cache,
    run_files_scan,
)
from rapidtriage.core.run import profiles as run_profiles
from rapidtriage.core.run import progress as run_progress
from rapidtriage.core.run import stage_reuse
from rapidtriage.core.run.plan import boot_id

READS_ALL = os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0


class FolderCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()


class ColumnarStoreTests(FolderCase):
    @staticmethod
    def record(number: int, message: str, offset: int | None = None) -> dict[str, object]:
        return {
            "schema": "ArtifactRecordV1", "artifact_id": f"a{number}", "artifact_family": "f", "artifact_type": "t",
            "parser": "p", "parser_version": "1", "confidence": 0.5, "validation_required": True,
            "commercial_grade_ready": False, "commercial_grade_blockers": [], "legal_limitations": [],
            "source": {"case_id": "c", "source_id": "s", "source_path": "x", "offset": offset, "length": None, "hashes": {}},
            "fields": {"message": message},
        }

    def setUp(self) -> None:
        super().setUp()
        if not columnar_store.columnar_capabilities()["parquet_write_available"]:
            self.skipTest("pyarrow is not installed")

    def test_a_failed_conversion_leaves_no_file(self) -> None:
        def broken():
            yield self.record(1, "x")
            raise ValueError("damaged line")

        with self.assertRaises(ValueError):
            columnar_store.write_parquet_artifacts(broken(), output_path=self.root / "a.parquet", row_group_size=1)
        self.assertEqual(list(self.root.iterdir()), [])


class CompareTextTests(FolderCase):
    def diff(self, left: bytes, right: bytes) -> dict[str, object]:
        paths = self.root / "a.txt", self.root / "b.txt"
        for path, data in zip(paths, (left, right)):
            path.write_bytes(data)
        return compare_paths(*paths)["results"][0]["diff"]

    def test_line_ending_change_says_why_no_line_differs(self) -> None:
        self.assertEqual(self.diff(b"x\ny\n", b"x\r\ny\r\n"), {"included": False, "reason": "same-lines-different-bytes"})

    def test_cp949_text_is_compared(self) -> None:
        diff = self.diff("금액 100\n".encode("cp949"), "금액 900\n".encode("cp949"))
        self.assertEqual((diff["included"], diff["encodings"]), (True, ["cp949", "cp949"]))
        self.assertIn("+금액 900", diff["preview"])


class CollectExportTests(FolderCase):
    LOGS = "Windows/System32/winevt/Logs"

    def setUp(self) -> None:
        super().setUp()
        self.evidence = self.root / "evidence"
        self.logs = self.evidence / self.LOGS
        self.logs.mkdir(parents=True)

    def export(self, **options: object) -> tuple[dict[str, bytes], dict[str, str], dict[str, object]]:
        payload = run_collect_export(self.evidence, self.root / "out", copy_files=True, **options)
        copied = {row["relative_path"]: Path(row["destination_path"]).read_bytes() for row in payload["entries"]}
        skipped = {
            Path(row["source_path"]).relative_to(self.evidence).as_posix(): row["reason"]
            for row in payload["skipped"] if row["reason"] != "missing-target"
        }
        return copied, skipped, payload["summary"]

    def link(self, link: Path, target: Path | str, *, folder: bool = False) -> None:
        try:
            link.symlink_to(target, target_is_directory=folder)
        except OSError as exc:
            self.skipTest(f"symlinks unavailable: {exc}")

    def test_folder_link_out_of_the_evidence_is_not_followed(self) -> None:
        host = self.root / "host"
        host.mkdir()
        (host / "NTUSER.DAT").write_bytes(b"analyst")
        (self.evidence / "Users").mkdir()
        self.link(self.evidence / "Users" / "evil", host, folder=True)
        copied, skipped, _summary = self.export()
        self.assertEqual(copied, {})
        self.assertEqual(skipped["Users/evil/NTUSER.DAT"], "outside-root-link")

    def test_a_link_does_not_displace_the_file_it_names(self) -> None:
        (self.logs / "b.evtx").write_bytes(b"real")
        self.link(self.logs / "a.evtx", "b.evtx")
        copied, skipped, summary = self.export()
        self.assertEqual(copied, {f"{self.LOGS}/b.evtx": b"real"})
        self.assertEqual(skipped[f"{self.LOGS}/a.evtx"], "symlink-skipped")
        self.assertEqual(summary["copy_mismatch_count"], 0)

    @unittest.skipIf(READS_ALL, "needs files the test user cannot read")
    def test_unreadable_files_and_folders_are_named_and_the_rest_is_exported(self) -> None:
        (self.logs / "ok.evtx").write_bytes(b"ok")
        locked, closed = self.logs / "locked.evtx", self.logs / "closed"
        locked.write_bytes(b"x")
        closed.mkdir()
        for path in (locked, closed):
            path.chmod(0)
            self.addCleanup(path.chmod, 0o700)
        copied, skipped, _summary = self.export()
        self.assertEqual(copied, {f"{self.LOGS}/ok.evtx": b"ok"})
        self.assertEqual(skipped[f"{self.LOGS}/locked.evtx"], "read-failed")
        self.assertEqual(skipped[f"{self.LOGS}/closed"], "unreadable-directory")

    @unittest.skipIf(READS_ALL, "needs a folder the test user cannot read")
    def test_plan_names_an_unreadable_parent_folder(self) -> None:
        closed = self.evidence / "Windows" / "System32"
        closed.chmod(0)
        self.addCleanup(closed.chmod, 0o700)
        target = next(row for row in build_collect_plan(self.evidence)["targets"] if row["relative_path"] == self.LOGS)
        self.assertFalse(target["exists"])
        self.assertEqual(target["unreadable"], [str(closed)])

    def test_dry_run_applies_the_byte_limit(self) -> None:
        for name in ("a.evtx", "b.evtx"):
            (self.logs / name).write_bytes(b"x" * 10)
        payload = run_collect_export(self.evidence, self.root / "out", max_total_bytes=15)
        self.assertEqual(payload["summary"]["selected_file_count"], 1)


class DocumentStageTests(FolderCase):
    def test_a_mail_header_the_library_cannot_read_does_not_abort_the_stage(self) -> None:
        (self.root / "bad.eml").write_bytes(b"To: a:b,c;d@\nSubject: x\n\nsecret one")
        (self.root / "ok.txt").write_text("secret two", encoding="utf-8")
        payload = run_docs_search(self.root, ["secret"], manifest={"providers": []})
        self.assertEqual(payload["summary"]["match_count"], 2)

    def test_any_reader_failure_is_the_documents_own(self) -> None:
        (self.root / "a.txt").write_text("secret", encoding="utf-8")
        (self.root / "b.txt").write_text("secret", encoding="utf-8")

        def extract(path: Path, kind: str, **options: object):
            if path.name == "a.txt":
                raise AttributeError("library defect")
            return original(path, kind, **options)

        module = sys.modules["rapidtriage.core.docs.document_search"]
        original = module.extract_document_text
        with mock.patch.object(module, "extract_document_text", side_effect=extract):
            payload = run_docs_search(self.root, ["secret"], manifest={"providers": []})
        self.assertEqual((payload["summary"]["match_count"], payload["summary"]["extraction_error_count"]), (1, 1))


class BuildProvenanceTests(FolderCase):
    def test_eventlog_output_names_the_decoder_build(self) -> None:
        enable_evidence_path_cache()
        self.addCleanup(disable_evidence_path_cache)
        native = evtx_engine.EvtxEngineSelection("rust", "rust", native_module=object())
        handed = {evtx_engine._FALLBACK_CHUNK_STAT: 1, evtx_engine._FALLBACK_FIRST_STAT + "reason_index": 1}
        python = evtx_engine.EvtxEngineSelection("python", "python")
        status = {"engine": "evtx", "active": "rust", "sha256": "a" * 64}
        for selection, stats, executed in ((native, {}, "rust"), (native, handed, "mixed"), (python, {}, "python")):
            with self.subTest(executed), capture_provider_decoders() as counts, mock.patch(
                "rapidtriage.core.native_engines.engine_statuses", return_value=[status]
            ):
                selection.file_row_fields(stats)
                (entry,) = native_engines.decoder_history(counts, "2026-01-01T00:00:00+00:00", "b" * 64)
                self.assertEqual((entry["executed"], entry["sha256"]), (executed, "a" * 64))
                expected = 0 if executed != "python" else 1
                self.assertEqual(len(replay_engine_differences([entry], [{**status, "selected": "rust"}])), expected)

    def test_indicator_matches_name_the_worker_build(self) -> None:
        worker = self.root / "worker"
        worker.write_bytes(b"build A")
        with mock.patch.object(indicator_kernel, "worker_path", return_value=worker), mock.patch.object(
            indicator_kernel, "scan_batch", return_value={}
        ):
            batch = indicator_kernel.IndicatorBatch(lambda *_row: None)
            self.assertIsNone(batch.metadata["executed_sha256"])
            batch.add("http://a.example", {})
            batch.flush()
        self.assertEqual(batch.metadata["executed_sha256"], hashlib.sha256(b"build A").hexdigest())


class KnownGoodFeedTests(FolderCase):
    HEADER = '"SHA-1","MD5","CRC32","FileName","FileSize","ProductCode","OpSystemCode","SpecialCode"\n'

    def setUp(self) -> None:
        super().setUp()
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        self.tool = self.evidence / "tool.exe"
        self.tool.write_bytes(b"MZ tool")
        self.calc = self.evidence / "calc.exe"
        self.calc.write_bytes(b"MZ calc")

    def row(self, path: Path, code: str) -> str:
        sha1 = hashlib.sha1(path.read_bytes()).hexdigest()
        return f'"{sha1}","{hashlib.md5(path.read_bytes()).hexdigest()}","0","{path.name}",7,1,1,"{code}"\n'

    def visible(self, feed: Path) -> tuple[list[str], dict[str, object]]:
        payload = run_files_scan(self.evidence, known_good_hash_feeds=[feed], hide_known_good=True)
        return sorted(Path(row["path"]).name for row in payload["candidates"]), payload["known_good_suppression_profile"]

    def test_nsrl_malicious_rows_never_hide_a_file(self) -> None:
        text = self.HEADER + self.row(self.tool, "M") + self.row(self.tool, "") + self.row(self.calc, "")
        plain, packed = self.root / "NSRLFile.txt", self.root / "nsrl.zip"
        plain.write_text(text, encoding="utf-8")
        with zipfile.ZipFile(packed, "w") as archive:
            archive.writestr("NSRLFile.txt", text)
            archive.writestr("broken.json", "{")
        for feed in (plain, packed):
            with self.subTest(feed.name):
                names, profile = self.visible(feed)
                self.assertEqual(names, ["tool.exe"])
                self.assertEqual(profile["feed_summaries"][0]["malicious_hash_count"], 2)
        self.assertEqual(profile["feed_summaries"][0]["skipped_archive_members"][0]["reason"], "unreadable-member")

    def test_utf16_feed_is_read(self) -> None:
        feed = self.root / "hashes.txt"
        feed.write_text(hashlib.sha256(self.calc.read_bytes()).hexdigest() + "\n", encoding="utf-16")
        self.assertEqual(self.visible(feed)[0], ["tool.exe"])


class ExtractTests(FolderCase):
    def setUp(self) -> None:
        super().setUp()
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        for name in "abc":
            (self.evidence / f"{name}.txt").write_text(f"plan {name}", encoding="utf-8")
        self.out = self.root / "out"

    def extract(self) -> tuple[list[str], dict[str, str]]:
        payload = {
            "command": "docs", "root": str(self.evidence), "summary": {}, "candidates": [],
            "results": [{"path": str(self.evidence / f"{name}.txt"), "kind": "txt"} for name in "abc"],
        }
        self.manifest = run_extract(self.root / "docs.json", self.out, payload=payload)
        return (
            sorted(entry["relative_path"] for entry in self.manifest["entries"]),
            {Path(row["original_path"]).name: row["reason"] for row in self.manifest["skipped"]},
        )

    def test_one_failed_copy_does_not_stop_the_others(self) -> None:
        copy = shutil.copy2

        def flaky(source, destination, **options):
            if Path(source).name == "b.txt":
                Path(destination).write_bytes(b"pl")
                raise OSError(5, "Input/output error")
            return copy(source, destination, **options)

        with mock.patch("rapidtriage.core.extract.shutil.copy2", side_effect=flaky):
            self.assertEqual(self.extract(), (["a.txt", "c.txt"], {"b.txt": "copy-failed"}))
        self.assertEqual(sorted(path.name for path in self.out.iterdir()), ["a.txt", "c.txt"])
        self.assertEqual(self.extract(), (["a.txt", "b.txt", "c.txt"], {}))
        self.assertTrue(extract_module.extracted_files_present(self.manifest))
        (self.out / "a.txt").unlink()
        self.assertFalse(extract_module.extracted_files_present(self.manifest))


class RunFolderTests(FolderCase):
    def test_reuse_needs_every_row_the_summary_counts(self) -> None:
        records = self.root / "rapidtriage-artifacts-x.jsonl"
        output = records.with_suffix(".json")
        output.write_text(json.dumps({
            "command": "artifacts", "kind": "x", "summary": {"artifact_count": 2}, "artifacts": [], "record_count": 2,
            "records_path": str(records), "records_file": records.name,
        }), encoding="utf-8")
        for text, reused in (("{}\n{}\n", True), ("{}\n", False), ("{}\n{}", False)):
            with self.subTest(text):
                records.write_text(text, encoding="utf-8", newline="\n")
                self.assertEqual(stage_reuse.load_reusable_artifact_payload(output) is not None, reused)

    def test_a_folder_another_live_process_writes_is_refused(self) -> None:
        evidence, out = self.root / "evidence", self.root / "out"
        evidence.mkdir()
        other = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE)
        self.addCleanup(other.wait)
        self.addCleanup(other.stdin.close)
        owner = {"pid": other.pid, "boot_id": boot_id(), "heartbeat_at": time.time()}
        progress = out / run_progress.RUN_PROGRESS_FILE_NAME
        progress.parent.mkdir()
        progress.write_text(json.dumps({"command": "run-progress", "status": "running", "_owner": owner}), encoding="utf-8")
        before = progress.read_bytes()
        with self.assertRaisesRegex(run_profiles.RunModeError, "쓰고 있습니다"):
            run.run_triage_mode(evidence, mode="fraud", output_dir=out)
        self.assertEqual(progress.read_bytes(), before)


class SearchAnalysisTests(unittest.TestCase):
    def test_entities_are_the_evidence_text(self) -> None:
        preview = "연락처:\nkim@corp.example\thttps://Drive.Example/File/AbC?id=Xy 2024-01-01 09:00 010-1234-5678"
        match = {"source": "docs", "path": "C:\\temp\\note.txt", "preview": preview, "metadata": {"items": ["lee@corp.example"]}}
        found = {(row["type"], row["value"]) for row in build_search_analysis([match], ["x"])["entities"]["entities"]}
        self.assertEqual(found, {
            ("email", "kim@corp.example"), ("email", "lee@corp.example"), ("url", "https://drive.example/File/AbC?id=Xy"),
            ("domain", "drive.example"), ("phone", "010-1234-5678"),
        })


if __name__ == "__main__":
    unittest.main()

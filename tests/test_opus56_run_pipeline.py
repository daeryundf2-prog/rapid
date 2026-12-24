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
    artifacts,
    collection_index,
    columnar_store,
    crash,
    hash_cache,
    indicator_kernel,
    jobs,
    run,
)
from rapidtriage.core.analysis import build_search_analysis
from rapidtriage.core.archive_image import ArchiveImageExtractionResult
from rapidtriage.core.artifact_export import (
    ArtifactTypeSource,
    build_artifact_export_workbook,
)
from rapidtriage.core.collect_plan import build_collect_plan, run_collect_export
from rapidtriage.core.collection_scope import capture_provider_decoders, current_scope
from rapidtriage.core.compare import compare_paths
from rapidtriage.core.docs import run_docs_search
from rapidtriage.core.extract import extracted_files_present, run_extract
from rapidtriage.core.files import (
    disable_evidence_path_cache,
    enable_evidence_path_cache,
    run_files_scan,
)
from rapidtriage.core.input_root import resolve_input_root
from rapidtriage.core.jobs import RunJobStore, RunRequest
from rapidtriage.core.models import ArtifactRecord
from rapidtriage.core.native_engines import decoder_history
from rapidtriage.core.run.plan import boot_id
from rapidtriage.core.run.source import build_run_source_record
from rapidtriage.core.search_index import hashsets

LONE = "\ud83d"
READS_ALL = os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0


class FolderCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()


class RunListTests(FolderCase):
    def setUp(self) -> None:
        super().setUp()
        self.state = self.root / "state" / "runs.json"
        self.state.parent.mkdir()
        runner = mock.patch.object(jobs, "execute_run_request", return_value={"outputs": {}})
        self.execute = runner.start()
        self.addCleanup(runner.stop)

    def request(self, name: str) -> RunRequest:
        return RunRequest(root=str(self.root), mode="hacking", output_dir=str(self.root / name))

    def run_one(self, store: RunJobStore, name: str) -> jobs.RunJob:
        job = store.submit(self.request(name))
        store.completion_future(job.run_id).result(timeout=30)
        return job

    def test_damaged_run_list_is_kept_beside_the_new_one(self) -> None:
        first = self.run_one(RunJobStore(state_path=self.state), "a")
        saved = self.state.read_bytes()
        for damaged in (saved[:-20], saved[:-20] + b"\xff\xfe", b"[]"):
            with self.subTest(damaged[-4:]):
                self.state.write_bytes(damaged)
                with self.assertLogs("rapidtriage.core.jobs", "ERROR"):
                    store = RunJobStore(state_path=self.state)
                self.assertEqual(store.list(), [])
                self.run_one(store, "b")
                self.assertIn(damaged, [path.read_bytes() for path in self.state.parent.glob("runs.json.damaged-*")])
        self.assertTrue(first.run_id)

    @unittest.skipIf(READS_ALL, "needs a file the test user cannot read")
    def test_unreadable_run_list_is_not_replaced(self) -> None:
        self.run_one(RunJobStore(state_path=self.state), "a")
        saved = self.state.read_bytes()
        self.state.chmod(0)
        with self.assertLogs("rapidtriage.core.jobs", "ERROR"):
            store = RunJobStore(state_path=self.state)
        self.run_one(store, "b")
        self.state.chmod(0o600)
        self.assertEqual(self.state.read_bytes(), saved)

    def test_a_record_this_version_cannot_read_survives_the_next_save(self) -> None:
        self.run_one(RunJobStore(state_path=self.state), "a")
        payload = json.loads(self.state.read_text(encoding="utf-8"))
        odd = {"run_id": "odd", "retry_attempt": "many"}
        payload["runs"].append(odd)
        self.state.write_text(json.dumps(payload), encoding="utf-8")
        with self.assertLogs("rapidtriage.core.jobs", "ERROR"):
            store = RunJobStore(state_path=self.state)
        self.run_one(store, "b")
        self.assertIn(odd, json.loads(self.state.read_text(encoding="utf-8"))["runs"])
        self.assertEqual(len(store.list()), 2)

    def test_a_failed_save_does_not_leave_a_queued_run_or_a_busy_folder(self) -> None:
        store = RunJobStore(state_path=self.state)
        with mock.patch.object(store, "_write_state_locked", side_effect=OSError(28, "No space left")), self.assertRaises(OSError):
            store.submit(self.request("a"))
        self.assertEqual(store.list(), [])
        self.assertIsNone(store.busy_output_dir_job(self.root / "a"))

    def test_a_failed_save_while_a_run_works_does_not_stop_it(self) -> None:
        store = RunJobStore(max_workers=1, state_path=self.state)
        write, calls = store._write_state_locked, []

        def flaky() -> None:
            calls.append(1)
            if len(calls) == 2:
                raise OSError(28, "No space left")
            write()

        with mock.patch.object(store, "_write_state_locked", side_effect=flaky), self.assertLogs("rapidtriage.core.jobs", "ERROR"):
            job = self.run_one(store, "a")
        self.assertEqual(job.status, "completed")
        self.execute.assert_called_once()

    def test_cancelling_a_finished_run_records_nothing(self) -> None:
        store = RunJobStore()
        job = self.run_one(store, "a")
        before = len(job.transition_log)
        store.cancel(job.run_id)
        self.assertEqual((job.status, job.cancellation_requested, len(job.transition_log)), ("completed", False, before))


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

    def test_keyword_is_literal_text_and_finds_windows_paths(self) -> None:
        if not columnar_store.columnar_capabilities()["duckdb_query_available"]:
            self.skipTest("duckdb is not installed")
        path = self.root / "a.parquet"
        rows = [self.record(1, r"C:\Users\Kim\a_b.txt"), self.record(2, "axb"), self.record(3, "100%")]
        columnar_store.write_parquet_artifacts(rows, output_path=path)
        for keyword, expected in {r"c:\users\kim": ["a1"], "a_b": ["a1"], "%": ["a3"], "X": ["a1", "a2"]}.items():
            with self.subTest(keyword):
                found = columnar_store.query_columnar_artifact_records(parquet_path=path, keyword=keyword)["records"]
                self.assertEqual([row["artifact_id"] for row in found], expected)

    def test_an_offset_after_a_row_group_without_one_is_stored(self) -> None:
        path = self.root / "a.parquet"
        rows = [self.record(1, "x"), self.record(2, "y", 5)]
        self.assertEqual(columnar_store.write_parquet_artifacts(rows, output_path=path, row_group_size=1).record_count, 2)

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


class LoneSurrogateTests(FolderCase):
    def test_one_value_does_not_cost_the_provider_its_rows(self) -> None:
        class Collector:
            name = description = target_platform = collector_kind = "fixture"

            @staticmethod
            def supported() -> bool:
                return True

            @staticmethod
            def collect(root: Path):
                for number, text in enumerate(("a", f"cut {LONE}", "c")):
                    yield ArtifactRecord("fixture", "row", f"/{number}", True, {"message": text})

        records = self.root / "rows.jsonl"
        payload = artifacts.stream_artifact_collection(
            Collector(), resolve_input_root(self.root), kind="fixture", options={}, rule_set=None, records_path=records
        )
        self.assertEqual((payload["summary"]["artifact_count"], payload["parser_errors"]), (3, []))
        rows = list(artifacts.iter_payload_records(payload, payload_path=self.root / "rows.json", expand=True))
        self.assertEqual([row["details"]["message"] for row in rows], ["a", "cut \\ud83d", "c"])

    def test_workbook_with_characters_xml_cannot_hold_opens(self) -> None:
        import openpyxl

        path = self.root / "a.xlsx"
        source = ArtifactTypeSource("row", [{"text": f"a{LONE}b\uffffc"}], 1, [("text", "text")])
        stats = build_artifact_export_workbook(path, cover={}, type_sources=[source])
        self.assertEqual(stats["control_char_cells"], 1)
        workbook = openpyxl.load_workbook(path, read_only=True)
        self.addCleanup(workbook.close)
        self.assertEqual(list(workbook.worksheets[1].values)[-1], ("abc",))


class DocumentStageTests(FolderCase):
    def test_a_mail_header_the_library_cannot_read_does_not_abort_the_stage(self) -> None:
        (self.root / "bad.eml").write_bytes(b"To: a:b,c;d@\nSubject: x\n\nsecret one")
        (self.root / "ok.txt").write_text("secret two", encoding="utf-8")
        payload = run_docs_search(self.root, ["secret"], manifest={"providers": []})
        self.assertEqual(payload["summary"]["match_count"], 2)

    def test_any_reader_failure_is_the_documents_own(self) -> None:
        (self.root / "a.txt").write_text("secret", encoding="utf-8")
        (self.root / "b.txt").write_text("secret", encoding="utf-8")

        def extract(path: Path, kind: str):
            if path.name == "a.txt":
                raise AttributeError("library defect")
            return original(path, kind)

        module = sys.modules[run_docs_search.__module__]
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
                (entry,) = decoder_history(counts, "2026-01-01T00:00:00+00:00")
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

    def test_hash_set_label_decides_about_malicious_rows(self) -> None:
        data = (self.HEADER + self.row(self.tool, "M") + self.row(self.calc, "")).encode()
        counts = {label: len(set(hashsets._parse_csv(data, label)[0])) for label in ("known-good", "known-bad")}
        self.assertEqual(counts, {"known-good": 2, "known-bad": 4})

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
        self.assertTrue(extracted_files_present(self.manifest))
        (self.out / "a.txt").unlink()
        self.assertFalse(extracted_files_present(self.manifest))

    def test_a_different_existing_file_is_kept(self) -> None:
        self.out.mkdir()
        (self.out / "a.txt").write_text("other", encoding="utf-8")
        self.assertEqual(self.extract(), (["b.txt", "c.txt"], {"a.txt": "destination-exists"}))
        self.assertEqual((self.out / "a.txt").read_text(encoding="utf-8"), "other")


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
                self.assertEqual(run.load_reusable_artifact_payload(output) is not None, reused)

    def test_a_folder_another_live_process_writes_is_refused(self) -> None:
        other = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE)
        self.addCleanup(other.wait)
        self.addCleanup(other.stdin.close)
        owner = {"pid": other.pid, "boot_id": boot_id(), "heartbeat_at": time.time()}
        progress = self.root / "out" / run.RUN_PROGRESS_FILE_NAME
        progress.parent.mkdir()
        progress.write_text(json.dumps({"command": "run-progress", "status": "running", "_owner": owner}), encoding="utf-8")
        before = progress.read_bytes()
        with self.assertRaisesRegex(run.RunModeError, "still writing"):
            run.run_triage_mode(self.root, mode="fraud", output_dir=progress.parent)
        self.assertEqual(progress.read_bytes(), before)

    def test_image_warnings_reach_the_source_record(self) -> None:
        result = ArchiveImageExtractionResult.__new__(ArchiveImageExtractionResult)
        values = {
            "source_path": self.root / "a.iso", "extract_dir": self.root / "fs", "stage_dir": self.root, "tool": "7z",
            "source_integrity": {}, "commercial_grade_ready": False, "warnings": ("second volume not extracted",),
        }
        for name, value in values.items():
            object.__setattr__(result, name, value)
        record = build_run_source_record(resolve_input_root(self.root), image_result=result)
        self.assertEqual(record["warnings"], ["second volume not extracted"])


class HashCacheScopeTests(FolderCase):
    def test_file_names_of_another_case_never_reach_a_run(self) -> None:
        hash_cache.reset_hash_cache()
        self.addCleanup(hash_cache.reset_hash_cache)
        payloads = {}
        for case in ("a", "b"):
            folder = self.root / case
            folder.mkdir()
            for number in range(2):
                (folder / f"{case}-secret-{number}.txt").write_text(f"same bytes {case}", encoding="utf-8")
            payloads[case] = json.dumps(run_files_scan(folder, categories=["documents"]))
        self.assertIn("a-secret", payloads["a"])
        self.assertGreater(hash_cache.build_hash_cache_manifest(scope=(self.root / "a").resolve())["entry_count"], 0)
        self.assertNotIn("a-secret", payloads["b"])


class OddNameTests(FolderCase):
    def setUp(self) -> None:
        super().setUp()
        self.addCleanup(hash_cache.reset_hash_cache)

    def test_a_name_utf8_cannot_hold_is_hashed_and_reported(self) -> None:
        hash_cache.append_hash_cache_event("miss", Path(f"/evidence/{LONE}.txt"), ("x", 1, 1, 1, 1), cache_hit=False)
        report = crash.write_crash_report(ValueError(f"cannot read {LONE}"), context={"path": LONE}, output_dir=self.root / "crash")
        saved = json.loads(Path(report["path"]).read_text(encoding="utf-8"))
        self.assertEqual(saved["exception"]["message"], f"cannot read {LONE}")


class SearchAnalysisTests(unittest.TestCase):
    def test_entities_are_the_evidence_text(self) -> None:
        preview = "연락처:\nkim@corp.example\thttps://Drive.Example/File/AbC?id=Xy 2024-01-01 09:00 010-1234-5678"
        match = {"source": "docs", "path": "C:\\temp\\note.txt", "preview": preview, "metadata": {"items": ["lee@corp.example"]}}
        found = {(row["type"], row["value"]) for row in build_search_analysis([match], ["x"])["entities"]["entities"]}
        self.assertEqual(found, {
            ("email", "kim@corp.example"), ("email", "lee@corp.example"), ("url", "https://drive.example/File/AbC?id=Xy"),
            ("domain", "drive.example"), ("phone", "010-1234-5678"),
        })

    def test_a_time_without_a_zone_is_counted_as_such(self) -> None:
        matches = [
            {"source": "files", "path": path, "metadata": {"timestamp": value}}
            for path, value in (("a", "2024-01-01T09:00:00"), ("b", "2024-01-01T09:00:00+09:00"))
        ]
        timeline = build_search_analysis(matches, ["x"])["timeline"]
        self.assertEqual(timeline["summary"]["missing_timezone_count"], 1)
        self.assertEqual({event["path"]: event.get("timezone_assumed", False) for event in timeline["events"]}, {"a": True, "b": False})


class StandaloneCollectionTests(FolderCase):
    def test_the_evidence_root_is_named_for_working_copies(self) -> None:
        profile = self.root / "Users" / "kim" / "profile"
        profile.mkdir(parents=True)
        inside, outside = self.root / "Users" / "Temp", self.root / "outside"
        inside.mkdir()
        outside.mkdir()
        chosen: list[Path | None] = []

        class Collector:
            name = description = target_platform = collector_kind = "fixture"

            @staticmethod
            def supported() -> bool:
                return True

            @staticmethod
            def collect(root: Path):
                chosen.append(collection_index.snapshot_scratch_directory(profile / "History"))
                yield ArtifactRecord("fixture", "row", str(profile), True, {})

        with mock.patch.object(artifacts, "get_artifact_collector", return_value=Collector()), mock.patch.object(
            tempfile, "tempdir", str(inside)
        ), mock.patch.dict(os.environ, dict.fromkeys(("TMPDIR", "TEMP", "TMP"), str(inside))):
            artifacts.run_artifact_collection(self.root / "Users", kind="fixture", use_cache=False)
            artifacts.run_artifact_collection(self.root / "Users", kind="fixture", records_path=outside / "rows.jsonl")
        for folder in chosen:
            self.assertFalse(folder is not None and folder.resolve().is_relative_to(self.root / "Users"), folder)
        self.assertEqual(chosen[1], outside.resolve())
        self.assertIsNone(current_scope())


if __name__ == "__main__":
    unittest.main()

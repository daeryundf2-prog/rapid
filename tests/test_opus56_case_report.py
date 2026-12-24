"""Case DB, review, report and export defects found in the 2026-12-22 review (synthetic data only)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sqlite3
import tempfile
import threading
import unittest
import zipfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main as cli_main
from rapidtriage.core import cross_tool
from rapidtriage.core.case_catalog import CaseCatalog
from rapidtriage.core.case_db import trusted_diffs
from rapidtriage.core.case_db.base import CaseDatabaseError
from rapidtriage.core.case_db.case_memory import case_memory_markdown
from rapidtriage.core.case_db.database import CaseDatabase
from rapidtriage.core.case_db.review_verdict import CarriedReviewOrigin
from rapidtriage.core.case_db.run_locator import RunLocatorIndex
from rapidtriage.core.cross_case import correlate_case_databases
from rapidtriage.core.cross_tool.datasets import load_tool_dataset
from rapidtriage.core.cross_tool.trusted_manifest import file_integrity
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.review_submission import (
    ReviewMarksUnreadableError,
    review_mark_bookmarks,
)
from rapidtriage.core.validation import (
    ValidationError,
    build_known_answer_trusted_diff,
    build_known_answer_validation,
)
from rapidtriage.core.validation.known_answer import COMPARED_FIELDS

try:
    import rapidtriage.api.app  # noqa: F401 - only tells whether fastapi is installed
    from tests.test_rapidtriage_api import api_test_client
except ModuleNotFoundError as exc:  # pragma: no cover - optional dependency
    if exc.name != "fastapi":
        raise
    api_test_client = None

SHA = "0123456789abcdef" * 4


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name).resolve()

    def write_json(self, relative: str, payload: object) -> str:
        path = self.tmp / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, default=str), encoding="utf-8")
        return str(path)

    def import_run(self, name: str, case_id: str, outputs: dict[str, object], **options: object) -> CaseDatabase:
        """A case DB holding one run whose outputs are the given payloads."""
        paths = {key: self.write_json(f"{name}/{key}.json", payload) for key, payload in outputs.items()}
        database = CaseDatabase(self.tmp / name / "case.db")
        database.import_run_output(self.summary(name, paths), case_id=case_id, hash_files=False, **options)
        return database

    def summary(self, name: str, paths: dict[str, str]) -> dict[str, object]:
        return {"root": str(self.tmp / "evidence"), "output_dir": str(self.tmp / name), "mode": "directory", "outputs": paths}



class ReviewMarkTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        evidence = self.tmp / "evidence"
        evidence.mkdir()
        (evidence / "report.txt").write_text("synthetic", encoding="utf-8")
        self.database = self.import_run("run", "c1", {"files": run_files_scan(evidence)})
        self.outputs = {"files": str(self.tmp / "run/files.json")}

    def mark(self, **fields: object) -> dict[str, object]:
        return self.database.mark_review(
            case_id="c1", target_type="file_record", target_id="1", status="relevant", include_in_report=True, **fields
        )

    def bookmarks(self) -> list[dict[str, object]]:
        return review_mark_bookmarks(self.database.path, "c1", self.outputs, output_dir=self.tmp / "run")

    def test_submission_dates_the_decision_not_its_own_generation(self) -> None:
        with patch("rapidtriage.core.case_db.database.review_marks.now_iso", return_value="2026-01-02T03:04:05+00:00"):
            self.mark()
        bookmark, = self.bookmarks()
        self.assertEqual(bookmark["review"]["reviewed_at"], "2026-01-02T03:04:05+00:00")
        self.assertEqual(bookmark["review_history"][0]["at"], "2026-01-02T03:04:05+00:00")

    def test_an_unreadable_case_db_is_not_an_empty_review(self) -> None:
        self.mark()
        with closing(sqlite3.connect(self.database.path)) as connection:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            connection.execute("PRAGMA journal_mode = DELETE")
            page_size = connection.execute("PRAGMA page_size").fetchone()[0]
            root = connection.execute("SELECT rootpage FROM sqlite_master WHERE name = 'review_mark'").fetchone()[0]
        raw = bytearray(self.database.path.read_bytes())
        raw[(root - 1) * page_size : (root - 1) * page_size + 200] = b"\xff" * 200
        self.database.path.write_bytes(raw)
        with self.assertRaises(ReviewMarksUnreadableError):
            self.bookmarks()

    def test_a_tag_that_cannot_be_stored_is_refused_with_the_mark(self) -> None:
        with self.assertRaises(CaseDatabaseError):
            self.mark(tags=["x" * 61, "ok"])
        self.assertEqual(self.database.list_review_marks("c1"), [])

    def test_migration_keeps_an_old_long_tag(self) -> None:
        self.mark(tags=["ok"])
        with closing(sqlite3.connect(self.database.path)) as connection:
            connection.execute("UPDATE review_mark SET tags_json = ?", (json.dumps(["증거" * 40, "ok"]),))
            connection.execute("ALTER TABLE review_mark DROP COLUMN tag_ids_json")
            connection.commit()
        self.database.search_index_health("c1")
        mark, = self.database.list_review_marks("c1")
        self.assertEqual([tag[:4] for tag in mark["tags"]], ["증거증거", "ok"])


class CaseDatabaseTests(TempCase):
    def documents(self, name: str, *documents: tuple[str, str]) -> CaseDatabase:
        rows = [{"path": f"/evidence/{title}", "kind": "txt"} for title, _body in documents]
        texts = [(f"/evidence/{title}", body, None) for title, body in documents]
        return self.import_run(name, "c1", {"docs": {"candidates": rows}}, document_texts=texts)

    def search(self, database: CaseDatabase, *keywords: str, source: str = "documents") -> dict[str, object]:
        return database.search_case(case_id="c1", keywords=keywords, sources=[source])["summary"]

    def test_an_empty_document_index_is_not_healthy_and_a_rebuild_fills_it(self) -> None:
        database = self.documents("run", ("a.txt", "confidential"))
        with database.connect() as connection:
            connection.execute("INSERT INTO indexed_document_trigram(indexed_document_trigram) VALUES('delete-all')")
        self.assertEqual(self.search(database, "confidential")["search_index_health_status"], "needs-rebuild")
        self.assertEqual(database.rebuild_search_indexes("c1")["status"], "rebuilt")
        self.assertEqual(self.search(database, "confidential")["match_count"], 1)


class CrossCaseTests(TempCase):
    def case(self, name: str, count: int, url: str) -> Path:
        files = {"candidates": [{"path": f"/{name}/{n}.bin", "hashes": {"sha256": SHA}} for n in range(count)]}
        artifacts = {
            "kind": "browser",
            "artifacts": [
                {"artifact_type": "browser-download", "details": {"data_url": url}},
                {"artifact_type": "plain-type", "details": {}},
            ],
        }
        return self.import_run(name, name, {"files": files, "artifacts_browser": artifacts}).path

    def test_every_sharing_case_is_shown_and_cut_titles_do_not_match(self) -> None:
        prefix = "https://example.com/" + "a" * 90
        result = correlate_case_databases([self.case("one", 250, prefix + "/1"), self.case("two", 1, prefix + "/2")])
        shared, = result["shared_hashes"]
        self.assertEqual((shared["occurrence_count"], len(shared["occurrences"])), (251, 200))
        self.assertEqual({entry["case_id"] for entry in shared["occurrences"]}, {"one", "two"})
        self.assertEqual([pair["shared_entity_count"] for pair in result["correlated_scope_pairs"]], [1])
        self.assertEqual(result["shared_artifact_identifiers"], [])


class CatalogAndAuditTests(TempCase):
    def run_summary(self, name: str) -> dict[str, object]:
        path = str(self.tmp / name / "rapidtriage-run-summary.json")
        payload = self.summary(name, {"summary": path})
        self.write_json(f"{name}/rapidtriage-run-summary.json", payload)
        return payload

    def test_export_holds_every_run_summary(self) -> None:
        catalog = CaseCatalog(self.tmp / "catalog.json")
        for name in ("r1", "r2"):
            catalog.add_run(run_output=self.run_summary(name), case_id="c")
        catalog.export_case(case_id="c", output_zip=self.tmp / "c.zip")
        with zipfile.ZipFile(self.tmp / "c.zip") as archive:
            names = archive.namelist()
            roots = {json.loads(archive.read(name))["output_dir"] for name in names if name.startswith("runs/")}
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(roots, {str(self.tmp / "r1"), str(self.tmp / "r2")})

    def test_simultaneous_adds_keep_every_run(self) -> None:
        catalog = CaseCatalog(self.tmp / "catalog.json")
        summaries = [self.run_summary(f"r{n}") for n in range(2)]
        both_loaded = threading.Barrier(2)
        load = CaseCatalog.load

        def slow_load(self: CaseCatalog) -> dict[str, object]:
            payload = load(self)
            try:
                both_loaded.wait(timeout=0.5)
            except threading.BrokenBarrierError:
                pass
            return payload

        with patch.object(CaseCatalog, "load", slow_load):
            threads = [threading.Thread(target=catalog.add_run, kwargs={"run_output": s, "case_id": "c"}) for s in summaries]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        case, = catalog.list_cases()
        self.assertEqual(len(case["runs"]), 2)


class CrossToolTests(TempCase):
    def rows(self, start: int, stop: int) -> list[dict[str, object]]:
        return [{"record_id": f"{n:06d}", "note": "n"} for n in range(start, stop)]

    def compare(self, rapid: object, reference: object) -> dict[str, object]:
        return cross_tool.build_cross_tool_validation_report(
            rapid_output=Path(self.write_json("rapid.json", rapid)),
            reference_outputs={"tool": Path(self.write_json("reference.json", reference))},
        )

    def test_keys_past_the_reported_sample_are_compared(self) -> None:
        report = self.compare(self.rows(0, 5000), self.rows(0, 6200))
        comparison, = report["comparisons"]
        self.assertGreaterEqual(comparison["reference_key_count"], 6200)
        self.assertLess(comparison["overlap_ratio"], 0.85)
        self.assertEqual(len(report["reference_outputs"][0]["keys"]), 5000)
        self.assertTrue(comparison["record_field_comparison"]["truncated"])

    def test_jsonl_cap_counts_records(self) -> None:
        path = self.tmp / "rows.jsonl"
        path.write_text("\n".join(["", "", *(json.dumps(row) for row in self.rows(0, 9))]), encoding="utf-8")
        with patch("rapidtriage.core.cross_tool.datasets.MAX_ROWS_PER_TOOL", 5):
            dataset = load_tool_dataset("tool", path)
        self.assertEqual((dataset["row_count"], dataset["truncated"]), (5, True))

    def test_run_output_is_read_from_its_records_file(self) -> None:
        rows = self.rows(0, 9)
        (self.tmp / "a.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        head = Path(self.write_json("a.json", {"artifacts": rows[:2], "records_file": "a.jsonl", "record_count": 9}))
        self.assertEqual(load_tool_dataset("rapidtriage", head)["row_count"], 9)
        (self.tmp / "a.jsonl").unlink()
        with self.assertRaises(cross_tool.CrossToolValidationError):
            load_tool_dataset("rapidtriage", head)

    def test_reference_files_are_read_as_the_tools_write_them(self) -> None:
        rows = [{"Channel": "Security", "RecordNumber": number, "EventId": 4624, "Name": "증거"} for number in range(3)]
        lines = "\n".join(json.dumps(row, ensure_ascii=False) for row in rows)
        table = "Channel,RecordNumber,Payload\n" + "".join(f"Security,{number},{'x' * 140_000}\n" for number in range(3))
        files = {
            "bom.json": json.dumps(rows).encode("utf-8-sig"),
            "lines.json": lines.encode("utf-8-sig"),
            "bom.jsonl": lines.encode("utf-8-sig"),
            "utf16.json": json.dumps(rows).encode("utf-16"),
            "utf16.csv": table.encode("utf-16"),
            "long.csv": table.encode("utf-8-sig"),
        }
        for name, data in files.items():
            with self.subTest(name=name):
                (self.tmp / name).write_bytes(data)
                dataset = load_tool_dataset("tool", self.tmp / name)
                self.assertEqual(dataset["row_count"], 3)
                self.assertIn("evtx-record:security:1", dataset["keys"])
        (self.tmp / "cut.jsonl").write_text(lines + "\n{cut", encoding="utf-8")
        with self.assertRaisesRegex(cross_tool.CrossToolValidationError, "line 4"):
            load_tool_dataset("tool", self.tmp / "cut.jsonl")

    def test_folder_evidence_is_hashed_without_reading_whole_files(self) -> None:
        (self.tmp / "folder").mkdir()
        (self.tmp / "folder/a.bin").write_bytes(b"a" * 10)
        with patch.object(Path, "read_bytes", side_effect=AssertionError("whole file read into memory")):
            self.assertEqual(file_integrity(self.tmp / "folder")["size_bytes"], 10)


class SecondPassReportTests(TempCase):
    def test_case_memory_source_text_stays_on_its_line(self) -> None:
        source = {
            "collection": "timeline", "kind": "", "locator": "/events/1", "event_type": "a\n## forged", "row_time": "",
            "row_sha256": SHA, "target_type": "event",
        }
        entry = {
            "citation_id": "M-1", "kind": "fact", "claim_level": "observed", "state": "active", "author": "kim",
            "created_at": "2026-01-01", "text": "t", "sources": [source],
        }
        self.assertNotIn("\n## forged", case_memory_markdown({"entries": [entry]}))


class SecondPassDatabaseTests(TempCase):
    def test_every_failed_document_is_counted(self) -> None:
        rows = [{"path": f"/e/{number}.txt", "kind": "txt"} for number in range(130)]
        texts = [(str(row["path"]), "", "ValueError: synthetic") for row in rows]
        database = self.import_run("run", "c1", {"docs": {"candidates": rows}}, document_texts=texts)
        summary = database.search_case(case_id="c1", keywords=["none"])["summary"]
        self.assertEqual(summary["document_error_count"], 130)

    def test_a_keyword_too_common_to_look_up_blocks_absence_claims(self) -> None:
        names = [{"path": f"/e/x{number:05d}q.bin"} for number in range(1100)]
        database = self.import_run("run", "c1", {"files": {"candidates": names}})
        for keyword, ready in (("q", False), ("missing", True)):
            with self.subTest(keyword=keyword):
                found = database.search_case(case_id="c1", keywords=[keyword], sources=["files"])
                self.assertEqual(found["reportability_decision"]["ready_for_absence_claim"], ready)

    def test_a_run_without_a_root_is_not_the_working_directory(self) -> None:
        database = CaseDatabase(self.tmp / "c.db")
        database.import_run_output({"outputs": {"files": self.write_json("f.json", {"candidates": []})}}, case_id="c1")
        self.assertEqual(database.get_case("c1").case_root, "")
        warnings = database.export_reviewed_items(case_id="c1")["contamination_warnings"]["warnings"]
        self.assertEqual([item["type"] for item in warnings], ["acquisition-metadata-missing-for-evidence-source"])

    def test_rebuild_removes_index_rows_without_evidence(self) -> None:
        database = self.import_run("run", "c1", {"files": {"candidates": [{"path": "/e/a.txt"}]}})
        with database.connect() as connection:
            connection.execute("INSERT INTO file_record_fts(rowid, path) VALUES (999, 'gone')")
        self.assertEqual(database.rebuild_search_indexes("c1")["status"], "rebuilt")

    def test_source_digest_is_of_the_bytes_on_disk(self) -> None:
        image = self.tmp / "image.dd"
        image.write_bytes(b"A" * 64)
        before = image.stat()
        summary = {"root": str(image), "outputs": {"files": self.write_json("f.json", {"candidates": []})}}
        database = CaseDatabase(self.tmp / "c.db")
        database.import_run_output(summary, case_id="a")
        image.write_bytes(b"B" * 64)
        os.utime(image, ns=(before.st_atime_ns, before.st_mtime_ns))
        database.import_run_output(summary, case_id="b")
        with database.connect() as connection:
            digests = {row[0] for row in connection.execute("SELECT hash_sha256 FROM evidence_source")}
        self.assertEqual(len(digests), 2)

    def test_a_run_locator_resolves_in_its_own_run(self) -> None:
        database = CaseDatabase(self.tmp / "c.db")
        outputs = {}
        for name in ("a", "b"):
            outputs[name] = {"files": self.write_json(f"{name}/files.json", {"candidates": [{"path": f"/{name}/x.bin"}]})}
            database.import_run_output(self.summary(name, outputs[name]), case_id="c1", hash_files=False)
        with database.connect() as connection:
            for name in ("a", "b"):
                _type, row_id = RunLocatorIndex(connection, "c1", outputs[name]).resolve("files", "/candidates/0")
                path = connection.execute("SELECT path FROM file_record WHERE id = ?", (row_id,)).fetchone()[0]
                self.assertEqual(path, f"/{name}/x.bin")

    def test_replay_keeps_a_mark_with_an_old_long_tag(self) -> None:
        database = self.import_run("run", "c1", {"files": {"candidates": [{"path": "/e/a.txt"}]}})
        origin = CarriedReviewOrigin(case_id="old", citation_id="R-1", updated_at="", status_by="kim", status_at="")
        mark = database.mark_review(
            case_id="c1", target_type="file_record", target_id="1", status="relevant", tags=["증거" * 40], carry_origin=origin
        )
        self.assertEqual([len(tag) for tag in mark["tags"]], [60])

    def test_catalog_keeps_runs_without_a_summary_path(self) -> None:
        catalog = CaseCatalog(self.tmp / "catalog.json")
        for name in ("r1", "r2", "r2"):
            catalog.add_run(run_output={"output_dir": f"/runs/{name}", "outputs": {}}, case_id="c")
        case, = catalog.list_cases()
        self.assertEqual([run["output_dir"] for run in case["runs"]], ["/runs/r1", "/runs/r2"])

    def test_acquisition_is_not_ready_while_a_source_has_no_record(self) -> None:
        database = CaseDatabase(self.tmp / "c.db")
        for name in ("a", "b"):
            (self.tmp / f"{name}.dd").write_bytes(name.encode() * 8)
            output = self.write_json(f"{name}.json", {"candidates": []})
            database.import_run_output({"root": str(self.tmp / f"{name}.dd"), "outputs": {"files": output}}, case_id="c1")
        with database.connect() as connection:
            sources = [row[0] for row in connection.execute("SELECT citation_id FROM evidence_source ORDER BY id")]
        record = {
            "case_id": "c1", "operator": "kim", "acquisition_started_at": "2026-01-01", "acquisition_completed_at": "2026-01-02",
            "source_identifier": "S", "write_blocker": "W",
        }
        with self.assertRaises(CaseDatabaseError):
            database.record_acquisition_metadata(**record, whole_source_sha256="not-a-hash")
        for source, ready in zip(sources, (False, True), strict=True):
            database.record_acquisition_metadata(**record, evidence_source_citation_id=source, whole_source_sha256=SHA)
            acquisition = database.export_reviewed_items(case_id="c1")["acquisition_metadata"]
            self.assertEqual(acquisition["validation_assessment"]["ready_for_submission"], ready)
        with self.assertRaises(CaseDatabaseError):
            database.list_acquisition_metadata("no-such-case")

    def test_cli_says_what_a_search_or_import_left_out(self) -> None:
        def run(*arguments: str) -> tuple[int, str]:
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                try:
                    code = cli_main(list(arguments))
                except SystemExit as exc:
                    code = int(exc.code or 0)
            return code, output.getvalue()

        missing = self.tmp / "typo.db"
        for command in (
            ["case-search", str(missing), "--case-id", "c1", "-k", "x"],
            ["case-db-report", str(missing), "--case-id", "c1"],
            ["case-acquisition", str(missing), "--case-id", "c1", "--list"],
        ):
            code, text = run(*command)
            self.assertEqual((code, missing.exists()), (2, False), command[0])
            self.assertIn("case database not found", text)
        self.write_json("run/rapidtriage-run-summary.json", self.summary("run", {
            "files": self.write_json("run/files.json", {"candidates": [{"path": f"/e/note{number}.txt"} for number in range(9)]}),
            "docs": str(self.tmp / "run/gone.json"),
        }))
        database = str(self.tmp / "c.db")
        _code, text = run("case-db", database, "--create-case", "c1", "--import-run", str(self.tmp / "run/rapidtriage-run-summary.json"))
        self.assertIn("NOT imported (missing, cut or unreadable output): docs", text)
        _code, text = run("case-search", database, "--case-id", "c1", "-k", "txt", "--limit", "5")
        self.assertIn("first page only", text)


class ValidationManifestTests(TempCase):
    def manifest(self, datasets: list[object], name: str = "m.json") -> Path:
        return Path(self.write_json(name, {"datasets": datasets}))

    def test_an_unreadable_dataset_row_is_not_all_passed(self) -> None:
        result = build_known_answer_validation(self.manifest([{"id": "a", "status": "pass"}, "b: fail"]))
        self.assertEqual(result["status"], "invalid")
        self.assertIn("datasets[1]", result["manifest_error"])

    def test_a_manifest_in_another_encoding_is_an_error_message(self) -> None:
        path = self.tmp / "m.json"
        path.write_bytes('{"datasets": [{"id": "증거"}]}'.encode("cp949"))
        with self.assertRaises(ValidationError):
            build_known_answer_validation(path)
        path.write_text('{"datasets": [{"id": "증거"}]}', encoding="utf-8-sig")
        self.assertEqual(build_known_answer_validation(path)["dataset_count"], 1)

    def test_a_repeated_dataset_does_not_hide_the_first_result(self) -> None:
        failed, passed = ({**dict.fromkeys(COMPARED_FIELDS), "id": "a", "status": status} for status in ("fail", "pass"))
        rapid, trusted = {"datasets": [failed, passed]}, {"datasets": [passed, passed]}
        self.assertEqual(build_known_answer_trusted_diff(rapid, trusted)["status"], "fail")

    def test_an_empty_reference_is_not_a_passed_comparison(self) -> None:
        results = {
            "known-answer": build_known_answer_trusted_diff({"datasets": []}, {"datasets": []}),
            "custody": trusted_diffs.build_custody_workflow_trusted_diff({}, {}),
            "provenance": trusted_diffs.build_report_provenance_trusted_diff([{"parser": "a"}], [{"parser": "b"}]),
            "contamination": trusted_diffs.build_contamination_warning_trusted_diff({}, {}),
        }
        for name, result in results.items():
            with self.subTest(name=name):
                self.assertEqual(result["status"], "fail")


@unittest.skipIf(api_test_client is None, "fastapi is required for RapidTriage API tests")
class SubmissionRouteTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        evidence = self.tmp / "evidence"
        evidence.mkdir()
        (evidence / "report.txt").write_text("synthetic", encoding="utf-8")
        paths = {"files": self.write_json("run/files.json", run_files_scan(evidence))}
        paths["artifacts_gone"] = str(self.tmp / "run/gone.json")
        summary = self.tmp / "run/rapidtriage-run-summary.json"
        self.write_json("run/rapidtriage-run-summary.json", self.summary("run", {**paths, "summary": str(summary)}))
        self.store = RunJobStore()
        self.run_id = self.store.import_completed_run(self.tmp / "run").run_id
        self.client = api_test_client(self.store, case_db_roots=[str(self.tmp)])
        self.addCleanup(self.client.close)
        self.base = f"/api/runs/{self.run_id}"
        self.handle = self.client.post(f"{self.base}/case-db/ensure", json={}).json()

    def mark(self, **fields: object) -> None:
        response = self.client.post("/api/case-db/review-batch", json={
            "database": self.handle["database"], "case_id": self.handle["case_id"], "run_id": self.run_id,
            "targets": [{"collection": "files", "locator": "/candidates/0"}], **fields,
        })
        self.assertEqual(response.status_code, 200, response.text)

    def test_a_locked_case_db_stops_the_report(self) -> None:
        self.mark(status="relevant", include_in_report=True)
        with patch("rapidtriage.api.app.runops.submission.review_mark_bookmarks", side_effect=ReviewMarksUnreadableError("잠김")):
            for method, route in (("GET", "submission-manifest"), ("POST", "case-report"), ("POST", "reviewer-bundle")):
                response = self.client.request(method, f"{self.base}/{route}", json={} if method == "POST" else None)
                self.assertEqual(response.status_code, 503, route)


if __name__ == "__main__":
    unittest.main()

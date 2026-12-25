from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from rapidtriage.cli import build_parser, main
from rapidtriage.core import case_db as case_db_module
from rapidtriage.core.case import REVIEW_STATUSES
from rapidtriage.core.case_db import (
    SCHEMA_VERSION,
    CaseDatabase,
    CaseDatabaseError,
    list_tables,
    open_case_database,
)
from rapidtriage.core.case_db.review import normalize_tags
from rapidtriage.core.sample_case import run_sample_workflow
from tests.test_rapidtriage_macos_artifacts import build_macos_fixture
from tests.windows_artifact_fixtures import build_windows_artifact_fixture

REQUIRED_TABLES = {
    "schema_info",
    "case_record",
    "citation_sequence",
    "evidence_source",
    "file_record",
    "file_record_fts",
    "hash_record",
    "acquisition_metadata",
    "artifact",
    "artifact_fts",
    "event",
    "event_fts",
    "indexed_document",
    "indexed_document_fts",
    "review_mark",
    "review_mark_history",
    "saved_search",
    "audit_event",
    "report_item",
    "job",
    "job_step",
}


class RapidTriageCaseDatabaseTests(unittest.TestCase):
    def test_parser_exposes_case_db_subcommand(self) -> None:
        parser = build_parser()
        commands = parser._subparsers._group_actions[0].choices

        self.assertIn("case-db", commands)
        self.assertIn("--create-case", commands["case-db"].format_help())
        self.assertIn("--import-run", commands["case-db"].format_help())
        self.assertIn("--import-vsc-compare", commands["case-db"].format_help())
        self.assertIn("--import-worker-jsonl", commands["case-db"].format_help())
        self.assertIn("--search-index-health", commands["case-db"].format_help())
        self.assertIn("--rebuild-search-indexes", commands["case-db"].format_help())
        self.assertIn("case-search", commands)
        self.assertIn("--case-id", commands["case-search"].format_help())
        self.assertIn("--source", commands["case-search"].format_help())
        self.assertIn("--metadata", commands["case-search"].format_help())
        self.assertIn("--review-status", commands["case-search"].format_help())
        self.assertIn("--verification-status", commands["case-search"].format_help())
        self.assertIn("--save-as", commands["case-search"].format_help())
        self.assertIn("--keyword-pack", commands["case-search"].format_help())
        self.assertIn("--cursor", commands["case-search"].format_help())
        self.assertIn("case-review", commands)
        self.assertIn("--include-in-report", commands["case-review"].format_help())
        self.assertIn("--exclude-from-report", commands["case-review"].format_help())
        self.assertIn("--source-read-json", commands["case-review"].format_help())
        self.assertIn("case-db-report", commands)
        self.assertIn("--include-all", commands["case-db-report"].format_help())
        self.assertIn("evidence", commands)

    def test_initialize_creates_schema_v1_tables_idempotently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "case.db"
            database = CaseDatabase(db_path)

            first = database.initialize()
            second = database.initialize()

            self.assertEqual(first["schema_version"], SCHEMA_VERSION)
            self.assertEqual(second["schema_version"], SCHEMA_VERSION)
            self.assertTrue(REQUIRED_TABLES.issubset(set(second["tables"])))

            with contextlib.closing(sqlite3.connect(db_path)) as connection:
                connection.row_factory = sqlite3.Row
                self.assertTrue(REQUIRED_TABLES.issubset(set(list_tables(connection))))
                columns = {
                    table: {str(row["name"]) for row in connection.execute(f"PRAGMA table_info({table})")}
                    for table in REQUIRED_TABLES
                }
                self.assertIn("hash_scope", columns["hash_record"])
                self.assertIn("verification_status", columns["review_mark"])
                self.assertIn("version", columns["review_mark_history"])
                self.assertIn("filters_json", columns["saved_search"])
                self.assertIn("citation_id", columns["audit_event"])
                self.assertIn("write_blocker", columns["acquisition_metadata"])
                indexes = {
                    str(row["name"])
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'idx_%'"
                    ).fetchall()
                }
                self.assertIn("idx_review_mark_case_target", indexes)

    def test_initialize_rejects_future_schema_without_mutating_database(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "case.db"
            with contextlib.closing(sqlite3.connect(db_path)) as connection:
                connection.execute("CREATE TABLE schema_info (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                connection.execute("INSERT INTO schema_info (key, value) VALUES ('schema_version', '999')")
                connection.execute("CREATE TABLE sentinel (value TEXT NOT NULL)")
                connection.execute("INSERT INTO sentinel (value) VALUES ('preserve-me')")
                connection.commit()
            before_hash = hashlib.sha256(db_path.read_bytes()).hexdigest()

            with self.assertRaisesRegex(CaseDatabaseError, "더 새로운 버전의 Rapid로 만든 케이스 DB.*999"):
                CaseDatabase(db_path).initialize()

            after_hash = hashlib.sha256(db_path.read_bytes()).hexdigest()
            self.assertEqual(after_hash, before_hash)

    def test_create_list_and_get_case(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            database = open_case_database(Path(tmp_dir) / "case.db")

            created = database.create_case(
                case_id="CASE 2026/001",
                name="RapidTriage Sample",
                description="Synthetic evidence smoke case.",
                examiner="Analyst A",
                organization="Lab",
                case_root=Path(tmp_dir) / "evidence",
            )
            fetched = database.get_case(created.case_id)
            listed = database.list_cases()

            self.assertEqual(created.case_id, "CASE-2026-001")
            self.assertEqual(created.name, "RapidTriage Sample")
            self.assertEqual(created.citation_prefix, "CASE-2026-001")
            self.assertEqual(fetched.to_dict(), created.to_dict())
            self.assertEqual([item.case_id for item in listed], [created.case_id])

    def test_acquisition_metadata_records_required_submission_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            database = open_case_database(Path(tmp_dir) / "case.db")
            database.create_case(case_id="CASE-ACQ", examiner="Analyst A", organization="Lab")

            record = database.record_acquisition_metadata(
                case_id="CASE-ACQ",
                operator="Analyst A",
                acquisition_started_at="2026-04-28T09:00:00+09:00",
                acquisition_completed_at="2026-04-28T10:00:00+09:00",
                source_identifier="Disk SN ABC123",
                write_blocker="Tableau TX1 SN WB-01 verified read-only",
                acquisition_tool="RapidTriage",
                acquisition_tool_version="dev",
                whole_source_sha256="b" * 64,
                notes="Recorded before processing.",
            )
            records = database.list_acquisition_metadata("CASE-ACQ")
            export = database.export_reviewed_items(case_id="CASE-ACQ")

            self.assertTrue(record["citation_id"].startswith("CASE-ACQ-ACQ-"))
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["write_blocker"], "Tableau TX1 SN WB-01 verified read-only")
            self.assertEqual(export["acquisition_metadata"]["status"], "metadata-recorded")
            self.assertEqual(export["summary"]["acquisition_metadata_missing_count"], 0)
            self.assertTrue(export["acquisition_metadata"]["validation_assessment"]["ready_for_submission"])
            self.assertEqual(len(export["acquisition_metadata"]["records"][0]["acquisition_metadata_row_hash"]), 64)

    def test_create_case_rejects_duplicate_case_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            database = open_case_database(Path(tmp_dir) / "case.db")
            database.create_case(case_id="CASE-1")

            with self.assertRaisesRegex(CaseDatabaseError, "case already exists"):
                database.create_case(case_id="CASE-1")

    def test_citation_ids_are_stable_incrementing_and_per_kind(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            database = open_case_database(Path(tmp_dir) / "case.db")
            database.create_case(case_id="CASE-001")

            first_file = database.next_citation_id("CASE-001", "file")
            second_file = database.next_citation_id("CASE-001", "file")
            first_artifact = database.next_citation_id("CASE-001", "artifact")

            reopened = open_case_database(Path(tmp_dir) / "case.db")
            third_file = reopened.next_citation_id("CASE-001", "file")

            self.assertEqual(first_file, "CASE-001-FILE-000001")
            self.assertEqual(second_file, "CASE-001-FILE-000002")
            self.assertEqual(first_artifact, "CASE-001-ART-000001")
            self.assertEqual(third_file, "CASE-001-FILE-000003")

    def test_citation_ids_reject_unknown_kind_and_missing_case(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            database = open_case_database(Path(tmp_dir) / "case.db")
            database.create_case(case_id="CASE-001")

            with self.assertRaisesRegex(CaseDatabaseError, "unsupported citation kind"):
                database.next_citation_id("CASE-001", "unknown")
            with self.assertRaisesRegex(CaseDatabaseError, "case not found"):
                database.next_citation_id("CASE-404", "file")

    def test_add_audit_event_records_citation_and_updates_case(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "case.db"
            database = open_case_database(db_path)
            case = database.create_case(case_id="CASE-001")

            citation = database.add_audit_event(
                case_id=case.case_id,
                action="case.created",
                target_type="case",
                target_id=case.case_id,
                params_json='{"source":"unit-test"}',
            )

            self.assertEqual(citation, "CASE-001-AUD-000001")
            with contextlib.closing(sqlite3.connect(db_path)) as connection:
                connection.row_factory = sqlite3.Row
                row = connection.execute("SELECT * FROM audit_event WHERE citation_id = ?", (citation,)).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row["action"], "case.created")
                self.assertEqual(row["params_json"], '{"source":"unit-test"}')

            updated = database.get_case(case.case_id)
            self.assertGreaterEqual(updated.updated_at, case.updated_at)

    def test_audit_event_table_is_append_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "case.db"
            database = open_case_database(db_path)
            case = database.create_case(case_id="CASE-001")
            citation = database.add_audit_event(
                case_id=case.case_id,
                action="case.created",
                target_type="case",
                target_id=case.case_id,
            )

            with contextlib.closing(sqlite3.connect(db_path)) as connection:
                with self.assertRaises(sqlite3.DatabaseError):
                    connection.execute(
                        "UPDATE audit_event SET action = 'tampered' WHERE citation_id = ?",
                        (citation,),
                    )
                with self.assertRaises(sqlite3.DatabaseError):
                    connection.execute("DELETE FROM audit_event WHERE citation_id = ?", (citation,))

    def test_cli_case_db_initializes_creates_and_lists_case(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "case.db"
            stdout = io.StringIO()

            with contextlib.redirect_stdout(stdout):
                exit_code = main(
                    [
                        "case-db",
                        str(db_path),
                        "--create-case",
                        "CASE-001",
                        "--name",
                        "Case One",
                        "--list",
                        "--json",
                    ]
                )

            self.assertEqual(exit_code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["command"], "case-db")
            self.assertEqual(payload["schema_version"], SCHEMA_VERSION)
            self.assertEqual(payload["created_case"]["case_id"], "CASE-001")
            self.assertEqual(payload["cases"][0]["name"], "Case One")
            self.assertTrue(REQUIRED_TABLES.issubset(set(payload["tables"])))

    def test_import_run_output_populates_case_db_tables(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            sample_payload = run_sample_workflow(root / "sample", overwrite=True, read_only=True)
            db_path = root / "case.db"
            database = open_case_database(db_path)

            import_payload = database.import_run_output(
                Path(sample_payload["run"]["output_dir"]),
                case_id="CASE-IMPORT-001",
                case_name="Imported sample",
            )

            self.assertEqual(import_payload["case_id"], "CASE-IMPORT-001")
            self.assertEqual(import_payload["summary"]["evidence_source_count"], 1)
            self.assertGreaterEqual(import_payload["summary"]["file_record_count"], 1)
            self.assertGreaterEqual(import_payload["summary"]["indexed_document_count"], 1)
            self.assertGreaterEqual(import_payload["summary"]["artifact_count"], 1)
            self.assertGreaterEqual(import_payload["summary"]["event_count"], 1)

            with contextlib.closing(sqlite3.connect(db_path)) as connection:
                counts = {
                    table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                    for table in ("case_record", "evidence_source", "file_record", "indexed_document", "artifact", "event", "audit_event")
                }
                fts_count = connection.execute("SELECT COUNT(*) FROM indexed_document_fts WHERE body MATCH 'password'").fetchone()[0]

            self.assertEqual(counts["case_record"], 1)
            self.assertEqual(counts["evidence_source"], 1)
            self.assertGreaterEqual(counts["file_record"], 1)
            self.assertGreaterEqual(counts["indexed_document"], 1)
            self.assertGreaterEqual(counts["artifact"], 1)
            self.assertGreaterEqual(counts["event"], 1)
            self.assertGreaterEqual(counts["audit_event"], 1)
            self.assertGreaterEqual(fts_count, 1)

    def test_case_db_rebuilds_missing_search_indexes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "case.db"
            database = open_case_database(db_path)
            database.create_case(case_id="CASE-INDEX-REBUILD")

            with database.connect() as connection:
                file_id = connection.execute(
                    """
                    INSERT INTO file_record (
                        citation_id, case_id, path, normalized_path, extension,
                        mime_type, size_bytes, modified_at, hash_sha256
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "FILE-INDEX-1",
                        "CASE-INDEX-REBUILD",
                        "/evidence/needle-report.txt",
                        "/evidence/needle-report.txt",
                        ".txt",
                        "text/plain",
                        12,
                        "2026-01-01T00:00:00+00:00",
                        "needlehash",
                    ),
                ).lastrowid
                artifact_id = connection.execute(
                    """
                    INSERT INTO artifact (
                        citation_id, case_id, artifact_type, parser_name, title,
                        summary, data_json, confidence, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "ART-INDEX-1",
                        "CASE-INDEX-REBUILD",
                        "browser-history",
                        "fixture",
                        "Needle artifact",
                        "artifact summary",
                        json.dumps({"url": "https://example.test/needle"}, sort_keys=True),
                        0.9,
                        "2026-01-01T00:00:00+00:00",
                    ),
                ).lastrowid
                event_id = connection.execute(
                    """
                    INSERT INTO event (
                        citation_id, case_id, event_type, timestamp, target,
                        description, source
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "EVT-INDEX-1",
                        "CASE-INDEX-REBUILD",
                        "file-observed",
                        "2026-01-01T00:00:00+00:00",
                        "/evidence/needle-report.txt",
                        "needle event",
                        "fixture",
                    ),
                ).lastrowid
                connection.execute("DELETE FROM file_record_fts WHERE rowid = ?", (file_id,))
                connection.execute("DELETE FROM artifact_fts WHERE rowid = ?", (artifact_id,))
                connection.execute("DELETE FROM event_fts WHERE rowid = ?", (event_id,))

            unhealthy = database.search_index_health("CASE-INDEX-REBUILD")
            self.assertEqual(unhealthy["status"], "needs-rebuild")
            self.assertEqual(unhealthy["summary"]["missing_index_rows"], 3)

            warning_payload = database.search_case(
                case_id="CASE-INDEX-REBUILD",
                keywords=["needle"],
                sources=["files"],
                limit=5,
            )
            file_plan = {
                item["source"]: item
                for item in warning_payload["large_case_search_plan"]["sources"]
            }["files"]
            self.assertEqual(warning_payload["summary"]["search_index_health_status"], "needs-rebuild")
            self.assertEqual(warning_payload["summary"]["search_index_missing_rows"], 3)
            self.assertEqual(file_plan["search_index_status"], "needs-rebuild")
            self.assertEqual(file_plan["missing_index_rows"], 1)
            self.assertEqual(file_plan["partial_coverage_warning"], True)
            self.assertEqual(
                warning_payload["reportability_decision"]["profile_version"],
                "case-search-reportability-decision-v1",
            )
            self.assertFalse(warning_payload["reportability_decision"]["ready_for_absence_claim"])
            self.assertIn(
                "case-search-index-rebuild-required-before-absence-claims",
                warning_payload["reportability_decision"]["blockers"],
            )

            rebuilt = database.rebuild_search_indexes("CASE-INDEX-REBUILD")
            self.assertEqual(rebuilt["status"], "rebuilt")
            self.assertEqual(rebuilt["after"]["status"], "healthy")
            self.assertEqual(rebuilt["after"]["summary"]["missing_index_rows"], 0)
            self.assertEqual(
                {action["source"]: action["status"] for action in rebuilt["actions"]},
                {
                    "documents": "rebuilt",
                    "files": "rebuilt",
                    "artifacts": "rebuilt",
                    "timeline": "rebuilt",
                },
            )

            for source in ("files", "artifacts", "timeline"):
                with self.subTest(source=source):
                    payload = database.search_case(
                        case_id="CASE-INDEX-REBUILD",
                        keywords=["needle"],
                        sources=[source],
                        limit=5,
                    )
                    self.assertEqual(payload["summary"]["match_count"], 1)
                    self.assertEqual(
                        payload["large_case_search_plan"]["sources"][1 if source == "files" else 2 if source == "artifacts" else 3]["backend"],
                        "sqlite-fts5",
                    )

    def test_cli_case_db_reports_and_rebuilds_search_index_health(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "case.db"
            database = open_case_database(db_path)
            database.create_case(case_id="CASE-CLI-INDEX")

            with database.connect() as connection:
                file_id = connection.execute(
                    """
                    INSERT INTO file_record (citation_id, case_id, path, normalized_path, extension, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "FILE-CLI-1",
                        "CASE-CLI-INDEX",
                        "/tmp/cli-needle.txt",
                        "/tmp/cli-needle.txt",
                        ".txt",
                        "2026-01-01T00:00:00+00:00",
                    ),
                ).lastrowid
                connection.execute("DELETE FROM file_record_fts WHERE rowid = ?", (file_id,))

            with contextlib.redirect_stdout(io.StringIO()) as output:
                exit_code = main(
                    [
                        "case-db",
                        str(db_path),
                        "--case-id",
                        "CASE-CLI-INDEX",
                        "--search-index-health",
                        "--json",
                    ]
                )
            self.assertEqual(exit_code, 0)
            payload = json.loads(output.getvalue())
            self.assertEqual(payload["search_index_health"]["status"], "needs-rebuild")

            with contextlib.redirect_stdout(io.StringIO()) as output:
                exit_code = main(
                    [
                        "case-db",
                        str(db_path),
                        "--case-id",
                        "CASE-CLI-INDEX",
                        "--rebuild-search-indexes",
                        "--json",
                    ]
                )
            self.assertEqual(exit_code, 0)
            payload = json.loads(output.getvalue())
            self.assertEqual(payload["rebuilt_search_indexes"]["status"], "rebuilt")
            self.assertEqual(payload["search_index_health"]["status"], "healthy")

    def test_import_run_output_records_encrypted_and_unsupported_documents_as_not_indexed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            contents = {
                "locked.docx": bytes.fromhex("d0cf11e0a1b11ae1") + bytes(512),
                "renamed.xlsx": b"not an Office container",
                "plain.txt": b"readable text",
            }
            for name, data in contents.items():
                (root / name).write_bytes(data)
            docs_output = root / "rapidtriage-docs.json"
            candidates = [{"path": str(root / name), "kind": name.rsplit(".", 1)[1]} for name in contents]
            docs_output.write_text(json.dumps({"candidates": candidates}), encoding="utf-8")
            db_path = root / "case.db"
            open_case_database(db_path).import_run_output(
                {"root": str(root), "outputs": {"docs": str(docs_output)}}, case_id="CASE-NOT-INDEXED"
            )
            with contextlib.closing(sqlite3.connect(db_path)) as connection:
                errors = {
                    Path(json.loads(params)["path"]).name: error
                    for params, error in connection.execute(
                        "SELECT params_json, error FROM audit_event WHERE action = 'document-text-extraction'"
                    )
                }
                bodies = dict(connection.execute("SELECT title, body FROM indexed_document"))
        self.assertEqual({name: error.split(":")[0] for name, error in errors.items()},
                         {"locked.docx": "encrypted", "renamed.xlsx": "unsupported"})
        self.assertIn("암호화된 Office 문서", errors["locked.docx"])
        self.assertIn("readable text", bodies["plain.txt"])

    def test_import_run_output_audits_document_extraction_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            docs_output = root / "rapidtriage-docs.json"
            missing_document = root / "missing.pdf"
            docs_output.write_text(
                json.dumps(
                    {
                        "candidates": [{"path": str(missing_document), "kind": "pdf"}],
                        "results": [{"path": str(missing_document)}],
                    }
                ),
                encoding="utf-8",
            )
            summary = {
                "root": str(root),
                "outputs": {
                    "summary": str(root / "summary.json"),
                    "docs": str(docs_output),
                },
            }
            db_path = root / "case.db"
            database = open_case_database(db_path)

            import_payload = database.import_run_output(summary, case_id="CASE-DOC-ERROR")

            self.assertEqual(import_payload["summary"]["indexed_document_count"], 1)
            with contextlib.closing(sqlite3.connect(db_path)) as connection:
                connection.row_factory = sqlite3.Row
                row = connection.execute(
                    "SELECT action, target_type, result, error, params_json FROM audit_event WHERE action = ?",
                    ("document-text-extraction",),
                ).fetchone()

            self.assertIsNotNone(row)
            assert row is not None
            self.assertEqual(row["target_type"], "indexed_document")
            self.assertEqual(row["result"], "failed")
            self.assertIn("FileNotFoundError", row["error"])
            self.assertEqual(json.loads(row["params_json"])["path"], str(missing_document))

            search_payload = database.search_case(
                case_id="CASE-DOC-ERROR",
                keywords=["definitely-not-present"],
                sources=["documents"],
                limit=10,
            )

            self.assertEqual(search_payload["summary"]["match_count"], 0)
            self.assertEqual(search_payload["summary"]["document_error_count"], 1)
            self.assertEqual(search_payload["documents"]["errors"][0]["path"], str(missing_document))
            self.assertEqual(
                search_payload["documents"]["errors"][0]["effect"],
                "case-search-documents-partial-coverage",
            )

    def test_case_search_caps_scan_candidates_before_materializing_large_tables(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "case.db"
            database = open_case_database(db_path)
            database.create_case(case_id="CASE-SCAN-CAP")
            with contextlib.closing(sqlite3.connect(db_path)) as connection:
                connection.executemany(
                    """
                    INSERT INTO file_record (citation_id, case_id, path, normalized_path, extension)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            f"CASE-SCAN-CAP-FILE-{index:06d}",
                            "CASE-SCAN-CAP",
                            f"/evidence/ordinary-{index}.txt",
                            f"/evidence/ordinary-{index}.txt",
                            ".txt",
                        )
                        for index in range(10_050)
                    ],
                )
                connection.executemany(
                    """
                    INSERT INTO artifact (citation_id, case_id, artifact_type, parser_name, title, summary, data_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            f"CASE-SCAN-CAP-ARTIFACT-{index:06d}",
                            "CASE-SCAN-CAP",
                            "browser-history",
                            "test-parser",
                            f"ordinary artifact {index}",
                            "ordinary summary",
                            json.dumps({"url": f"https://example.test/{index}"}),
                            "2026-05-11T00:00:00+00:00",
                        )
                        for index in range(10_050)
                    ],
                )
                connection.executemany(
                    """
                    INSERT INTO event (citation_id, case_id, event_type, timestamp, target, description, source)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            f"CASE-SCAN-CAP-EVENT-{index:06d}",
                            "CASE-SCAN-CAP",
                            "file-observed",
                            f"2026-05-11T00:00:{index % 60:02d}+00:00",
                            f"/evidence/ordinary-{index}.txt",
                            "ordinary event",
                            "test-timeline",
                        )
                        for index in range(10_050)
                    ],
                )
                connection.execute(
                    """
                    INSERT INTO file_record (citation_id, case_id, path, normalized_path, extension)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        "CASE-SCAN-CAP-FILE-999999",
                        "CASE-SCAN-CAP",
                        "/evidence/needle-after-cap.txt",
                        "/evidence/needle-after-cap.txt",
                        ".txt",
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO artifact (citation_id, case_id, artifact_type, parser_name, title, summary, data_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "CASE-SCAN-CAP-ARTIFACT-999999",
                        "CASE-SCAN-CAP",
                        "browser-history",
                        "test-parser",
                        "needle artifact after cap",
                        "needle summary after cap",
                        json.dumps({"url": "https://needle.example.test"}),
                        "2026-05-11T00:00:00+00:00",
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO event (citation_id, case_id, event_type, timestamp, target, description, source)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "CASE-SCAN-CAP-EVENT-999999",
                        "CASE-SCAN-CAP",
                        "file-observed",
                        "9999-12-31T23:59:59+00:00",
                        "/evidence/needle-after-cap.txt",
                        "needle event after cap",
                        "test-timeline",
                    ),
                )
                connection.commit()


    def test_case_search_source_filter_skips_unrequested_large_backends(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "case.db"
            database = open_case_database(db_path)
            database.create_case(case_id="CASE-SOURCE-SCOPE")

            with mock.patch.object(case_db_module.search.case_search, "search_indexed_documents", side_effect=AssertionError("documents scanned")), mock.patch.object(
                case_db_module.search.case_search,
                "search_artifacts",
                side_effect=AssertionError("artifacts scanned"),
            ), mock.patch.object(case_db_module.search.case_search, "search_events", side_effect=AssertionError("events scanned")):
                payload = database.search_case(case_id="CASE-SOURCE-SCOPE", keywords=["needle"], limit=10, sources=["files"])

            self.assertEqual(payload["summary"]["match_count"], 0)

    def test_cli_case_review_appends_source_read_citation_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            db_path = root / "case.db"
            database = open_case_database(db_path)
            database.create_case(case_id="CASE-SOURCE-NOTE")
            with database.connect() as connection:
                cursor = connection.execute(
                    """
                    INSERT INTO indexed_document (
                        citation_id, case_id, source_type, field_name, title, body, indexed_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "CASE-SOURCE-NOTE-IDX-000001",
                        "CASE-SOURCE-NOTE",
                        "source-read-fixture",
                        "body",
                        "Users/alice/note.txt",
                        "password note",
                        "2026-05-16T00:00:00+00:00",
                    ),
                )
                target_id = str(cursor.lastrowid)
            source_read_path = root / "source-read.json"
            source_read_path.write_text(
                json.dumps(
                    {
                        "source_citation_package": {
                            "review_note_template": "Current-file hit: Users/alice/note.txt [text preview length 12]\nSnippet: password",
                            "citation_text": "Users/alice/note.txt [text preview length 12] sha256:abc123",
                            "package_hash": "f" * 64,
                        }
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main(
                    [
                        "case-review",
                        str(db_path),
                        "--case-id",
                        "CASE-SOURCE-NOTE",
                        "--target-type",
                        "indexed_document",
                        "--target-id",
                        target_id,
                        "--status",
                        "relevant",
                        "--verification-status",
                        "source_opened",
                        "--note",
                        "Analyst verified the opened source.",
                        "--source-read-json",
                        str(source_read_path),
                        "--include-in-report",
                        "--json",
                    ]
                )

            self.assertEqual(exit_code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["status"], "relevant")
            self.assertEqual(payload["verification_status"], "source_opened")
            self.assertTrue(payload["include_in_report"])
            self.assertIn("Analyst verified the opened source.", payload["note"])
            self.assertIn("Current-file hit:", payload["note"])
            self.assertIn("Source citation:", payload["note"])
            self.assertIn("Source citation package hash:", payload["note"])

    def test_source_read_citation_package_is_structured_in_report_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            db_path = root / "case.db"
            database = open_case_database(db_path)
            database.create_case(case_id="CASE-SOURCE-STRUCT")
            with database.connect() as connection:
                cursor = connection.execute(
                    """
                    INSERT INTO indexed_document (
                        citation_id, case_id, source_type, field_name, title, body, indexed_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "CASE-SOURCE-STRUCT-IDX-000001",
                        "CASE-SOURCE-STRUCT",
                        "source-read-fixture",
                        "body",
                        "Users/alice/Databases/chat.sqlite",
                        "wire transfer password appears here",
                        "2026-05-16T00:00:00+00:00",
                    ),
                )
                target_id = str(cursor.lastrowid)

            source_read_path = root / "source-read.json"
            source_read_path.write_text(
                json.dumps(
                    {
                        "source_citation_package": {
                            "profile_version": "source-read-citation-package-v1",
                            "citation_id": "SRCREAD-0001",
                            "citation_text": "Users/alice/Databases/chat.sqlite [SQLite row 2] sha256:aaaaaaaa",
                            "relative_path": "Users/alice/Databases/chat.sqlite",
                            "source_sha256": "a" * 64,
                            "snippet": "wire transfer password appears here",
                            "snippet_sha256": "b" * 64,
                            "source_locator": {
                                "locator_type": "sqlite-table-row",
                                "table": "messages",
                                "rowid": 2,
                            },
                            "review_note_template": "Current-file hit: Users/alice/Databases/chat.sqlite [SQLite row 2]\nSnippet: password",
                            "package_hash": "f" * 64,
                        }
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main(
                    [
                        "case-review",
                        str(db_path),
                        "--case-id",
                        "CASE-SOURCE-STRUCT",
                        "--target-type",
                        "indexed_document",
                        "--target-id",
                        target_id,
                        "--status",
                        "relevant",
                        "--verification-status",
                        "source_opened",
                        "--source-read-json",
                        str(source_read_path),
                        "--include-in-report",
                        "--json",
                    ]
                )

            self.assertEqual(exit_code, 0)
            review_payload = json.loads(stdout.getvalue())
            self.assertEqual(review_payload["source_citation_package_hash"], "f" * 64)
            self.assertTrue(review_payload["source_review_handoff"]["source_locator_present"])
            self.assertTrue(review_payload["source_review_handoff"]["source_sha256_present"])

            export = database.export_reviewed_items(case_id="CASE-SOURCE-STRUCT")
            item = export["items"][0]
            self.assertEqual(item["source_citation_package_hash"], "f" * 64)
            self.assertEqual(item["source_citation_package"]["citation_id"], "SRCREAD-0001")
            self.assertEqual(item["source_reference"]["source_hashes"]["sha256"], "a" * 64)
            self.assertEqual(item["source_reference"]["record_hashes"]["snippet_sha256"], "b" * 64)
            self.assertEqual(item["source_reference"]["source_locator"]["table"], "messages")
            self.assertEqual(item["source_reference"]["row_id"], 2)
            self.assertEqual(item["provenance"]["source_citation_package_hash"], "f" * 64)
            self.assertEqual(item["provenance"]["source_locator"]["locator_type"], "sqlite-table-row")
            self.assertEqual(item["report_citation_profile"]["source_hash_status"], "present")
            source_citation = next(row for row in export["citation_index"] if row["role"] == "source-record")
            self.assertEqual(source_citation["source_citation_package_hash"], "f" * 64)
            self.assertTrue(source_citation["source_review_handoff"]["source_locator_present"])

    def test_cli_case_db_import_run_outputs_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            sample_payload = run_sample_workflow(root / "sample", overwrite=True, read_only=True)
            db_path = root / "case.db"
            stdout = io.StringIO()

            with contextlib.redirect_stdout(stdout):
                exit_code = main(
                    [
                        "case-db",
                        str(db_path),
                        "--import-run",
                        str(sample_payload["run"]["output_dir"]),
                        "--case-id",
                        "CASE-CLI-IMPORT",
                        "--name",
                        "CLI Import",
                        "--json",
                    ]
                )

            self.assertEqual(exit_code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["imported_run"]["case_id"], "CASE-CLI-IMPORT")
            self.assertGreaterEqual(payload["imported_run"]["summary"]["file_record_count"], 1)
            self.assertGreaterEqual(payload["imported_run"]["summary"]["indexed_document_count"], 1)

    def test_case_db_cloud_artifact_search_preserves_source_viewer_locator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            archive_path = root / "takeout-archive.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                # Export-root signature: every Takeout archive carries archive_browser.html.
                archive.writestr("Takeout/archive_browser.html", "<html>Takeout</html>")
                archive.writestr(
                    "Takeout/Mail/All mail Including Spam and Trash.mbox",
                    "\n".join(
                        [
                            "From alice@example.com Fri May 01 00:00:00 2026",
                            "Message-ID: <gmail-mbox-1@example.com>",
                            "Date: Fri, 01 May 2026 00:30:00 +0000",
                            "From: Alice <alice@example.com>",
                            "To: Bob <bob@example.com>",
                            "Subject: Invoice password from MBOX",
                            "",
                            "Please review the invoice password from archived mail.",
                            "",
                        ]
                    ),
                )
            artifacts_output = root / "cloud-artifacts.json"
            self.assertEqual(
                main(["artifacts", str(root), "--kind", "cloud-export", "--output", str(artifacts_output)]),
                0,
            )

            database = open_case_database(root / "case.db")
            imported = database.import_run_output(
                {
                    "root": str(root),
                    "source": {"type": "folder", "source_path": str(root), "analysis_root": str(root)},
                    "outputs": {"artifacts_cloud_export": str(artifacts_output)},
                },
                case_id="CASE-CLOUD-SRC",
            )
            self.assertGreaterEqual(imported["summary"]["artifact_count"], 1)

            search = database.search_case(
                case_id="CASE-CLOUD-SRC",
                keywords=["invoice", "password"],
                sources=["artifacts"],
            )
            match = next(item for item in search["matches"] if item["kind"] == "cloud-mail")
            source_reference = match["source_reference"]

            self.assertEqual(
                match["metadata"]["source_viewer_locator"]["viewer"],
                "google-takeout-product-row",
            )
            self.assertEqual(source_reference["source_viewer_locator"]["viewer"], "google-takeout-product-row")
            self.assertEqual(source_reference["source_locator"]["viewer"], "google-takeout-product-row")
            self.assertEqual(source_reference["row_citation_hash"], match["metadata"]["row_citation_hash"])
            self.assertIn("sha256", source_reference["source_hashes"])
            self.assertIn("google_takeout", source_reference["parser_manifest_hashes"])
            self.assertEqual(
                search["review_workflow_summary"]["review_queue"][0]["source_viewer_locator"][
                    "upstream_source_viewer_locator"
                ]["viewer"],
                "google-takeout-product-row",
            )

            database.mark_review(
                case_id="CASE-CLOUD-SRC",
                target_type=str(match["target_type"]),
                target_id=str(match["target_id"]),
                status="relevant",
                verification_status="source_opened",
                tags=["cloud", "mail"],
                note="Confirmed cloud export row locator.",
                include_in_report=True,
                reviewer="unit-test",
            )
            export = database.export_reviewed_items(case_id="CASE-CLOUD-SRC")
            item = export["items"][0]
            self.assertEqual(item["source_reference"]["source_viewer_locator"]["viewer"], "google-takeout-product-row")
            self.assertEqual(item["provenance"]["source_viewer_locator"]["viewer"], "google-takeout-product-row")
            source_citation = next(row for row in export["citation_index"] if row["role"] == "source-record")
            self.assertEqual(
                source_citation["source_viewer_locator"]["upstream_source_viewer_locator"]["viewer"],
                "google-takeout-product-row",
            )

    def test_cli_case_db_imports_vsc_compare_as_searchable_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            current = root / "current"
            snapshot = root / "snapshot"
            current.mkdir()
            snapshot.mkdir()
            (snapshot / "deleted-secret.txt").write_text("snapshot only", encoding="utf-8")
            (current / "added.txt").write_text("current only", encoding="utf-8")
            vsc_output = root / "vsc.json"
            db_path = root / "case.db"

            self.assertEqual(main(["vsc-compare", str(current), str(snapshot), "--output", str(vsc_output)]), 0)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(
                    main(
                        [
                            "case-db",
                            str(db_path),
                            "--import-vsc-compare",
                            str(vsc_output),
                            "--case-id",
                            "CASE-VSC",
                            "--json",
                        ]
                    ),
                    0,
                )
            import_payload = json.loads(stdout.getvalue())
            self.assertEqual(import_payload["imported_vsc_compare"]["summary"]["artifact_count"], 2)

            database = open_case_database(db_path)
            payload = database.search_case(
                case_id="CASE-VSC",
                keywords=["deleted-secret"],
                sources=["artifacts"],
                metadata_filters=["status=deleted"],
            )

            self.assertEqual(payload["summary"]["match_count"], 1)
            match = payload["matches"][0]
            self.assertEqual(match["kind"], "vsc-deleted-file")
            self.assertEqual(match["metadata"]["status"], "deleted")
            self.assertEqual(match["metadata"]["relative_path"], "deleted-secret.txt")
            self.assertEqual(match["metadata"]["snapshot_label"], "snapshot")
            filtered_out = database.search_case(
                case_id="CASE-VSC",
                keywords=["deleted-secret"],
                sources=["artifacts"],
                metadata_filters=["status=added"],
            )
            self.assertEqual(filtered_out["summary"]["match_count"], 0)

    def test_cli_case_db_imports_worker_jsonl_as_searchable_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            db_path = root / "case.db"
            worker_jsonl = root / "worker-artifacts.jsonl"
            worker_record = {
                "schema": "ArtifactRecordV1",
                "artifact_id": "CASE-WORKER:SRC:eventlog:1",
                "artifact_family": "eventlog",
                "artifact_type": "eventlog-event",
                "parser": "rapid-worker",
                "parser_version": "0.1.0",
                "source": {
                    "case_id": "CASE-WORKER",
                    "source_id": "SRC",
                    "source_path": str(root / "Security.evtx"),
                    "offset": 4096,
                    "length": 128,
                    "hashes": {"sha256": "abc123"},
                },
                "confidence": 0.83,
                "validation_required": True,
                "commercial_grade_ready": False,
                "commercial_grade_blockers": ["provider-message-rendering-preview-only"],
                "legal_limitations": ["triage import requires source validation"],
                "fields": {
                    "record_id": 42,
                    "channel": "Security",
                    "computer": "LAB-PC",
                    "message_rendering": {
                        "preview": "PowerShell logon investigation keyword hit",
                    },
                },
            }
            worker_jsonl.write_text(json.dumps(worker_record, ensure_ascii=False) + "\n", encoding="utf-8")
            stdout = io.StringIO()

            with contextlib.redirect_stdout(stdout):
                self.assertEqual(
                    main(
                        [
                            "case-db",
                            str(db_path),
                            "--import-worker-jsonl",
                            str(worker_jsonl),
                            "--case-id",
                            "CASE-WORKER",
                            "--json",
                        ]
                    ),
                    0,
                )

            import_payload = json.loads(stdout.getvalue())
            self.assertEqual(import_payload["imported_worker_jsonl"]["summary"]["artifact_count"], 1)
            self.assertEqual(import_payload["imported_worker_jsonl"]["summary"]["indexed_document_count"], 1)
            database = open_case_database(db_path)
            payload = database.search_case(case_id="CASE-WORKER", keywords=["PowerShell"], sources=["artifacts"])

            self.assertEqual(payload["summary"]["match_count"], 1)
            match = payload["matches"][0]
            self.assertEqual(match["kind"], "eventlog-event")
            self.assertEqual(match["metadata"]["parser"], "rapid-worker")
            self.assertEqual(match["path"], str(root / "Security.evtx"))

    def test_search_case_finds_documents_files_artifacts_and_timeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            sample_payload = run_sample_workflow(root / "sample", overwrite=True, read_only=True)
            database = open_case_database(root / "case.db")
            database.import_run_output(Path(sample_payload["run"]["output_dir"]), case_id="CASE-SEARCH-001")

            payload = database.search_case(
                case_id="CASE-SEARCH-001",
                keywords=["password", "payload-installer", "download"],
                limit=50,
            )

            self.assertEqual(payload["command"], "case-search")
            self.assertGreaterEqual(payload["summary"]["match_count"], 3)
            sources = {match["source"] for match in payload["matches"]}
            self.assertIn("documents", sources)
            self.assertIn("files", sources)
            self.assertIn("artifacts", sources)
            self.assertIn("timeline", sources)
            self.assertTrue(all(str(match["citation_id"]).startswith("CASE-SEARCH-001-") for match in payload["matches"]))
            manifest = payload["case_search_result_window_manifest"]
            self.assertEqual(manifest["profile_version"], "case-search-result-window-manifest-v1")
            self.assertEqual(payload["summary"]["case_search_result_window_manifest_hash"], manifest["manifest_hash"])
            self.assertEqual(len(manifest["manifest_hash"]), 64)
            self.assertEqual(len(manifest["page_window_hash"]), 64)
            self.assertEqual(manifest["counts"]["returned_count"], payload["summary"]["returned_count"])
            self.assertGreaterEqual(manifest["counts"]["backend_counts"]["sqlite-fts5"], 1)
            self.assertGreaterEqual(len(manifest["match_rows"]), 1)
            self.assertEqual(manifest["match_rows"][0]["source_viewer_locator"]["viewer"], "case-review-source")

            first_page = database.search_case(
                case_id="CASE-SEARCH-001",
                keywords=["password", "payload-installer", "download"],
                limit=1,
            )
            self.assertEqual(first_page["summary"]["returned_count"], 1)
            self.assertTrue(first_page["summary"]["has_more"])
            self.assertTrue(first_page["summary"]["next_cursor"])
            self.assertEqual(first_page["summary"]["cursor_api"]["profile_version"], "case-search-cursor-v1")
            self.assertEqual(first_page["options"]["page_offset"], 0)
            first_manifest = first_page["case_search_result_window_manifest"]
            self.assertEqual(first_manifest["cursor"]["offset"], 0)
            self.assertEqual(first_manifest["cursor"]["page_size"], 1)
            self.assertEqual(first_manifest["match_rows"][0]["window_position"], 1)

            second_page = database.search_case(
                case_id="CASE-SEARCH-001",
                keywords=["password", "payload-installer", "download"],
                limit=1,
                cursor=first_page["summary"]["next_cursor"],
            )
            self.assertEqual(second_page["options"]["page_offset"], 1)
            self.assertEqual(second_page["summary"]["returned_count"], 1)
            second_manifest = second_page["case_search_result_window_manifest"]
            self.assertEqual(second_manifest["query_scope_hash"], first_manifest["query_scope_hash"])
            self.assertNotEqual(second_manifest["page_window_hash"], first_manifest["page_window_hash"])
            self.assertEqual(second_manifest["match_rows"][0]["window_position"], 2)
            self.assertNotEqual(first_page["matches"][0]["citation_id"], second_page["matches"][0]["citation_id"])
            with self.assertRaisesRegex(CaseDatabaseError, "cursor does not match"):
                database.search_case(
                    case_id="CASE-SEARCH-001",
                    keywords=["different"],
                    limit=1,
                    cursor=first_page["summary"]["next_cursor"],
                )

    def test_case_search_exposes_windows_artifact_paths_and_metadata_for_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            evidence_root = root / "windows-case"
            output_dir = root / "run-out"
            evidence_root.mkdir()
            build_windows_artifact_fixture(evidence_root)

            self.assertEqual(
                main(["run", str(evidence_root), "--mode", "hacking", "--output-dir", str(output_dir), "--read-only"]),
                0,
            )
            database = open_case_database(root / "case.db")
            database.import_run_output(output_dir, case_id="CASE-WINDOWS-ARTIFACTS")

            payload = database.search_case(
                case_id="CASE-WINDOWS-ARTIFACTS",
                keywords=["powershell", "10.0.0.5", "deleted.txt"],
                sources=["artifacts"],
                limit=50,
            )

            self.assertEqual(payload["command"], "case-search")
            self.assertGreaterEqual(payload["summary"]["match_count"], 3)
            self.assertTrue(all(match["source"] == "artifacts" for match in payload["matches"]))
            self.assertTrue(all(match.get("path") for match in payload["matches"]))

            eventlog_matches = [
                match
                for match in payload["matches"]
                if match["kind"] in {"eventlog-event", "eventlog-detection"}
            ]
            self.assertTrue(eventlog_matches)
            self.assertTrue(any(match["metadata"].get("event_id") == "4104" for match in eventlog_matches))
            self.assertTrue(any(match["metadata"].get("event_family") == "execution" for match in eventlog_matches))
            self.assertTrue(any(match["metadata"].get("channel_family") == "powershell" for match in eventlog_matches))
            self.assertTrue(any(match["metadata"].get("source_ip") == "10.0.0.5" for match in eventlog_matches))
            self.assertTrue(any("powershell -enc" in str(match["metadata"].get("command_line", "")).lower() for match in eventlog_matches))
            high_priority_events = [
                match
                for match in eventlog_matches
                if match["review_priority"]["level"] == "high"
            ]
            self.assertTrue(high_priority_events)
            self.assertTrue(any("high-value Windows artifact" in match["review_priority"]["reasons"] for match in high_priority_events))
            self.assertTrue(all(match["source_reference"].get("source_format") for match in eventlog_matches))
            self.assertTrue(any(match["source_reference"].get("source_hashes", {}).get("sha256") for match in eventlog_matches))

            filesystem_matches = [match for match in payload["matches"] if match["kind"] in {"mft-record", "usn-record"}]
            self.assertTrue(filesystem_matches)
            self.assertTrue(any("deleted.txt" in str(match["metadata"].get("file_path", "")) for match in filesystem_matches))

    def test_case_search_exposes_macos_artifact_metadata_for_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            evidence_root = root / "mac-case"
            output_dir = root / "run-out"
            build_macos_fixture(evidence_root)

            self.assertEqual(
                main(["run", str(evidence_root), "--mode", "hacking", "--output-dir", str(output_dir), "--read-only"]),
                0,
            )
            database = open_case_database(root / "case.db")
            database.import_run_output(output_dir, case_id="CASE-MACOS-ARTIFACTS")

            payload = database.search_case(
                case_id="CASE-MACOS-ARTIFACTS",
                keywords=["example.test", "com.example.persist", "osascript"],
                sources=["artifacts"],
                limit=50,
            )

            self.assertEqual(payload["command"], "case-search")
            self.assertGreaterEqual(payload["summary"]["match_count"], 3)
            self.assertTrue(all(match["source"] == "artifacts" for match in payload["matches"]))

            quarantine_matches = [match for match in payload["matches"] if match["kind"] == "macos-quarantine-event"]
            self.assertTrue(quarantine_matches)
            self.assertTrue(any(match["metadata"].get("agent_name") == "Safari" for match in quarantine_matches))
            self.assertTrue(any(match["metadata"].get("origin_url") == "https://example.test" for match in quarantine_matches))

            launch_agent_matches = [match for match in payload["matches"] if match["kind"] == "macos-launch-agent"]
            self.assertTrue(launch_agent_matches)
            self.assertTrue(any(match["metadata"].get("label") == "com.example.persist" for match in launch_agent_matches))
            self.assertTrue(any("/usr/bin/osascript" in match["metadata"].get("program_arguments", []) for match in launch_agent_matches))

            browser_matches = [match for match in payload["matches"] if match["kind"] == "macos-browser-history-downloads"]
            self.assertTrue(browser_matches)
            self.assertTrue(any(match["metadata"].get("browser") == "safari" for match in browser_matches))
            self.assertTrue(any("example.test" in str(match["metadata"].get("preview_value", "")) for match in browser_matches))

    def test_cli_case_search_outputs_json_and_can_write_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            sample_payload = run_sample_workflow(root / "sample", overwrite=True, read_only=True)
            db_path = root / "case.db"
            output_path = root / "case-search.json"
            database = open_case_database(db_path)
            database.import_run_output(Path(sample_payload["run"]["output_dir"]), case_id="CASE-CLI-SEARCH")
            stdout = io.StringIO()

            with contextlib.redirect_stdout(stdout):
                exit_code = main(
                    [
                        "case-search",
                        str(db_path),
                        "--case-id",
                        "CASE-CLI-SEARCH",
                        "-k",
                        "password",
                        "--output",
                        str(output_path),
                    ]
                )

            self.assertEqual(exit_code, 0)
            payload = json.loads(output_path.read_text(encoding="utf-8"))
            printed = json.loads(stdout.getvalue())
            self.assertEqual(payload["command"], "case-search")
            self.assertEqual(printed["summary"], payload["summary"])
            self.assertGreaterEqual(payload["summary"]["match_count"], 1)

    def test_review_marks_attach_to_search_results_and_can_filter_by_source_and_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            sample_payload = run_sample_workflow(root / "sample", overwrite=True, read_only=True)
            database = open_case_database(root / "case.db")
            database.import_run_output(Path(sample_payload["run"]["output_dir"]), case_id="CASE-REVIEW-SEARCH")

            unfiltered = database.search_case(
                case_id="CASE-REVIEW-SEARCH",
                keywords=["password"],
                sources=["documents"],
                limit=20,
            )
            self.assertEqual(
                unfiltered["review_workflow_summary"]["profile_version"],
                "case-search-review-workflow-summary-v1",
            )
            self.assertGreaterEqual(unfiltered["review_workflow_summary"]["review_queue_count"], 1)
            self.assertEqual(
                unfiltered["review_workflow_summary"]["review_queue"][0]["source_viewer_locator"]["viewer"],
                "case-review-source",
            )
            document_match = unfiltered["matches"][0]

            review = database.mark_review(
                case_id="CASE-REVIEW-SEARCH",
                target_type=str(document_match["target_type"]),
                target_id=str(document_match["target_id"]),
                status="relevant",
                verification_status="source_opened",
                tags=["credential", "credential", "report"],
                note="Confirmed in source preview.",
                reviewer="unit-test",
                include_in_report=True,
            )

            self.assertTrue(review["citation_id"].startswith("CASE-REVIEW-SEARCH-REV-"))
            self.assertEqual(review["tags"], ["credential", "report"])
            self.assertEqual(review["status"], "relevant")
            self.assertEqual(review["verification_status"], "source_opened")
            self.assertEqual(review["include_in_report"], True)

            filtered = database.search_case(
                case_id="CASE-REVIEW-SEARCH",
                keywords=["password"],
                sources=["documents"],
                verification_status="source_opened",
                limit=20,
            )

            self.assertGreaterEqual(filtered["summary"]["match_count"], 1)
            self.assertEqual(filtered["options"]["sources"], ["documents"])
            self.assertEqual(filtered["options"]["verification_status"], "source_opened")
            self.assertEqual(filtered["review_workflow_summary"]["filters"]["verification_status"], "source_opened")
            self.assertEqual(filtered["review_workflow_summary"]["assigned_count"], 0)
            self.assertGreaterEqual(filtered["review_workflow_summary"]["report_candidate_count"], 1)
            self.assertTrue(all(match["source"] == "documents" for match in filtered["matches"]))
            self.assertTrue(all(match["review"]["verification_status"] == "source_opened" for match in filtered["matches"]))
            self.assertEqual(filtered["matches"][0]["review"]["status"], "relevant")

    def test_cli_case_review_marks_result_for_filtered_case_search(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            sample_payload = run_sample_workflow(root / "sample", overwrite=True, read_only=True)
            db_path = root / "case.db"
            database = open_case_database(db_path)
            database.import_run_output(Path(sample_payload["run"]["output_dir"]), case_id="CASE-CLI-REVIEW")
            search_payload = database.search_case(case_id="CASE-CLI-REVIEW", keywords=["password"], sources=["documents"])
            target = search_payload["matches"][0]
            review_stdout = io.StringIO()
            search_stdout = io.StringIO()

            with contextlib.redirect_stdout(review_stdout):
                review_exit_code = main(
                    [
                        "case-review",
                        str(db_path),
                        "--case-id",
                        "CASE-CLI-REVIEW",
                        "--target-type",
                        str(target["target_type"]),
                        "--target-id",
                        str(target["target_id"]),
                        "--status",
                        "relevant",
                        "--verification-status",
                        "source_opened",
                        "--tag",
                        "credential",
                        "--include-in-report",
                        "--json",
                    ]
                )

            with contextlib.redirect_stdout(search_stdout):
                search_exit_code = main(
                    [
                        "case-search",
                        str(db_path),
                        "--case-id",
                        "CASE-CLI-REVIEW",
                        "-k",
                        "password",
                        "--source",
                        "documents",
                        "--verification-status",
                        "source_opened",
                        "--review-status",
                        "relevant",
                        "--save-as",
                        "Reviewed credentials",
                        "--json",
                    ]
                )

            self.assertEqual(review_exit_code, 0)
            self.assertEqual(search_exit_code, 0)
            review_payload = json.loads(review_stdout.getvalue())
            filtered_payload = json.loads(search_stdout.getvalue())
            self.assertEqual(review_payload["status"], "relevant")
            self.assertEqual(filtered_payload["saved_search"]["name"], "Reviewed credentials")
            self.assertGreaterEqual(filtered_payload["summary"]["match_count"], 1)
            self.assertEqual(filtered_payload["matches"][0]["review"]["verification_status"], "source_opened")

    def test_case_review_updates_preserve_report_selection_until_explicitly_changed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "case.db"
            database = open_case_database(db_path)
            database.create_case(case_id="CASE-PRESERVE")
            with database.connect() as connection:
                cursor = connection.execute(
                    """
                    INSERT INTO artifact (
                        citation_id, case_id, artifact_type, parser_name, title, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "CASE-PRESERVE-ART-000001",
                        "CASE-PRESERVE",
                        "browser-history-visit",
                        "rapidtriage-browser",
                        "visit example.com",
                        "2026-05-16T00:00:00+00:00",
                    ),
                )
                artifact_target_id = str(cursor.lastrowid)

            created = database.mark_review(
                case_id="CASE-PRESERVE",
                target_type="artifact",
                target_id=artifact_target_id,
                status="relevant",
                verification_status="source_opened",
                tags=["credential"],
                note="Initial review",
                reviewer="analyst-a",
                include_in_report=True,
            )
            updated = database.mark_review(
                case_id="CASE-PRESERVE",
                target_type="artifact",
                target_id=artifact_target_id,
                verification_status="verified",
                include_in_report=None,
                status=None,
                tags=None,
                note=None,
                reviewer=None,
            )

            self.assertTrue(created["include_in_report"])
            self.assertTrue(updated["include_in_report"])
            self.assertEqual(updated["status"], "relevant")
            self.assertEqual(updated["verification_status"], "verified")
            self.assertEqual(updated["tags"], ["credential"])
            self.assertEqual(updated["note"], "Initial review")
            self.assertEqual(updated["reviewer"], "analyst-a")

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main(
                    [
                        "case-review",
                        str(db_path),
                        "--case-id",
                        "CASE-PRESERVE",
                        "--target-type",
                        "artifact",
                        "--target-id",
                        artifact_target_id,
                        "--exclude-from-report",
                        "--json",
                    ]
                )

            self.assertEqual(exit_code, 0)
            excluded = json.loads(stdout.getvalue())
            self.assertFalse(excluded["include_in_report"])
            self.assertEqual(excluded["status"], "relevant")
            self.assertEqual(excluded["verification_status"], "verified")

    def test_mark_review_rejects_unknown_target_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "case.db"
            database = open_case_database(db_path)
            database.create_case(case_id="CASE-UNKNOWN-TARGET")

            with self.assertRaises(CaseDatabaseError) as raised:
                database.mark_review(
                    case_id="CASE-UNKNOWN-TARGET",
                    target_type="indexed_document",
                    target_id="999",
                    status="relevant",
                )
            self.assertIn("review target not found", str(raised.exception))
            self.assertIn("case-search", str(raised.exception))

            with database.connect() as connection:
                count = connection.execute("SELECT COUNT(*) FROM review_mark").fetchone()[0]
            self.assertEqual(count, 0)

    def test_saved_searches_and_batch_review_support_repeated_case_work(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            sample_payload = run_sample_workflow(root / "sample", overwrite=True, read_only=True)
            database = open_case_database(root / "case.db")
            database.import_run_output(Path(sample_payload["run"]["output_dir"]), case_id="CASE-75")

            search_payload = database.search_case(
                case_id="CASE-75",
                keywords=["password"],
                sources=["documents"],
                limit=10,
            )
            targets = [
                {"target_type": str(match["target_type"]), "target_id": str(match["target_id"])}
                for match in search_payload["matches"][:2]
            ]
            saved = database.save_search(
                case_id="CASE-75",
                name="Credential review",
                keywords=["password"],
                sources=["documents"],
                review_status="unreviewed",
                verification_status="unverified",
                created_by="unit-test",
            )
            batch = database.mark_reviews_batch(
                case_id="CASE-75",
                targets=targets,
                status="relevant",
                verification_status="source_opened",
                tags=["credential", "batch"],
                note="Batch reviewed.",
                include_in_report=True,
                reviewer="unit-test",
                assignee="analyst-a",
                priority="high",
            )
            database.mark_review(
                case_id="CASE-75",
                target_type=targets[0]["target_type"],
                target_id=targets[0]["target_id"],
                status="relevant",
                verification_status="verified",
                tags=["credential", "batch"],
                note="Source was verified.",
                include_in_report=True,
                reviewer="unit-test",
                assignee="analyst-a",
                priority="urgent",
            )
            reviewed = database.search_case(
                case_id="CASE-75",
                keywords=["password"],
                sources=["documents"],
                review_status="relevant",
                verification_status="source_opened",
                limit=10,
            )

            self.assertTrue(saved["citation_id"].startswith("CASE-75-SRCH-"))
            self.assertEqual(database.list_saved_searches("CASE-75")[0]["name"], "Credential review")
            self.assertEqual(batch["updated_count"], len(targets))
            self.assertGreaterEqual(reviewed["summary"]["match_count"], max(0, len(targets) - 1))
            self.assertTrue(all(match["review"]["status"] == "relevant" for match in reviewed["matches"]))

            export = database.export_reviewed_items(case_id="CASE-75")
            self.assertEqual(export["command"], "case-db-report-export")
            self.assertEqual(export["summary"]["exported_item_count"], len(targets))
            self.assertTrue(all(item["review"]["include_in_report"] for item in export["items"]))
            self.assertTrue(all(item["review_citation_id"].startswith("CASE-75-REV-") for item in export["items"]))
            self.assertTrue(all(item["target_citation_id"].startswith("CASE-75-") for item in export["items"]))
            self.assertTrue(all("source_reference" in item for item in export["items"]))
            self.assertGreaterEqual(export["summary"]["citation_count"], len(targets) * 2)
            self.assertTrue(all("validation-required" in item["warning_display_profile"]["state_badges"] for item in export["items"]))
            warning_summary = export["summary"]["warning_ux_summary"]
            self.assertEqual(warning_summary["profile_count"], len(export["items"]))
            self.assertGreaterEqual(warning_summary["validation_required_count"], 1)
            self.assertEqual(export["summary"]["warning_ux_profile_count"], len(export["items"]))
            self.assertTrue(all(len(item["report_citation_profile"]["profile_hash"]) == 64 for item in export["items"]))
            self.assertTrue(all(item["report_citation_profile"]["citation_pair_available"] for item in export["items"]))
            self.assertTrue(all(item["report_citation_profile"]["source_path"] for item in export["items"]))
            self.assertTrue(all(item["report_citation_profile"]["legal_limitation_status"] == "present" for item in export["items"]))
            self.assertTrue(all("trusted-citation-index-diff-is-required-before-commercial-claim" in item["report_citation_profile"]["blockers"] for item in export["items"]))
            citation_workflow_summary = export["summary"]["report_citation_profile_summary"]
            self.assertEqual(citation_workflow_summary["profile_count"], len(export["items"]))
            self.assertGreaterEqual(citation_workflow_summary["ready_for_report_export_count"], 1)
            self.assertGreaterEqual(citation_workflow_summary["legal_limitation_count"], len(export["items"]))
            self.assertEqual(export["summary"]["report_citation_ready_count"], citation_workflow_summary["ready_for_report_export_count"])
            self.assertEqual(export["summary"]["report_citation_blocker_count"], citation_workflow_summary["blocker_count"])
            report_package = export["report_generation_package"]
            self.assertEqual(report_package["manifest"]["profile_version"], "case-db-report-generation-manifest-v1")
            self.assertEqual(len(report_package["manifest"]["manifest_hash"]), 64)
            self.assertEqual(len(report_package["hash_bundle_sha256"]), 64)
            self.assertIn("# RapidForensic Case DB Report Export", report_package["markdown_document"])
            self.assertIn("Report Candidates", report_package["markdown_document"])
            self.assertEqual(report_package["manifest"]["hash_bundle_sha256"], report_package["hash_bundle_sha256"])
            self.assertEqual(export["summary"]["report_generation_manifest_hash"], report_package["manifest"]["manifest_hash"])
            self.assertEqual(export["summary"]["report_generation_hash_bundle_sha256"], report_package["hash_bundle_sha256"])
            self.assertEqual(len(report_package["hash_bundle"]["item_row_hashes"]), len(export["items"]))
            self.assertEqual(len(report_package["hash_bundle"]["citation_row_hashes"]), len(export["citation_index"]))
            exhibit_package = export["court_exhibit_package"]
            self.assertEqual(exhibit_package["manifest"]["profile_version"], "court-exhibit-package-manifest-v1")
            self.assertEqual(exhibit_package["manifest"]["exhibit_count"], len(export["items"]))
            self.assertEqual(len(exhibit_package["manifest"]["manifest_hash"]), 64)
            self.assertEqual(len(exhibit_package["package_hash"]), 64)
            package_inputs = exhibit_package["manifest"]["package_inputs"]
            self.assertEqual(package_inputs["custody_manifest_hash"], export["custody_workflow"]["custody_manifest_hash"])
            self.assertEqual(package_inputs["audit_head_hash"], export["audit_integrity"]["summary"]["head_hash"])
            self.assertEqual(package_inputs["stable_payload_sha256"], export["reproducibility"]["stable_payload_sha256"])
            self.assertTrue(all(package_inputs.values()))
            self.assertEqual(export["summary"]["court_exhibit_manifest_hash"], exhibit_package["manifest"]["manifest_hash"])
            self.assertEqual(export["summary"]["court_exhibit_package_hash"], exhibit_package["package_hash"])
            self.assertEqual(export["summary"]["court_exhibit_count"], len(export["items"]))
            self.assertTrue(all(row["exhibit_id"].startswith("EXH-") for row in exhibit_package["exhibits"]))
            self.assertTrue(all(len(row["exhibit_row_hash"]) == 64 for row in exhibit_package["exhibits"]))
            self.assertTrue(all(row["review_citation_id"] for row in exhibit_package["exhibits"]))
            self.assertTrue(all(row["source_citation_id"] for row in exhibit_package["exhibits"]))
            self.assertTrue(export["citation_index"])
            self.assertTrue(all(item.get("copy_safe_citation") for item in export["citation_index"]))
            self.assertTrue(all(len(item.get("citation_row_hash", "")) == 64 for item in export["citation_index"]))
            self.assertTrue(all(item.get("source_viewer_locator", {}).get("viewer") == "report-citation-source" for item in export["citation_index"]))
            source_citations = [item for item in export["citation_index"] if item["role"] == "source-record"]
            self.assertTrue(source_citations)
            self.assertTrue(all(item["source_hash_status"] in {"present", "missing"} for item in source_citations))
            self.assertTrue(all(item["parser_version_status"] in {"present", "missing"} for item in source_citations))
            # WHY: both evidence marks can get one timestamp (the Windows clock moves in 15 ms steps), so the item order is open.
            reviewed_item = next(item for item in export["items"] if item["target_id"] == targets[0]["target_id"])
            self.assertGreaterEqual(len(reviewed_item["review_history"]), 1)
            self.assertEqual(reviewed_item["review_history"][0]["target_type"], targets[0]["target_type"])
            self.assertEqual(reviewed_item["review_history"][0]["target_id"], targets[0]["target_id"])
            self.assertEqual(
                reviewed_item["review_history"][0]["history_viewer_locator"]["viewer"],
                "evidence-selection-history",
            )
            self.assertEqual(len(reviewed_item["review_history"][0]["row_hash"]), 64)
            with database.connect() as connection:
                with self.assertRaises(sqlite3.DatabaseError):
                    connection.execute(
                        "UPDATE review_mark_history SET actor = actor WHERE id = (SELECT id FROM review_mark_history LIMIT 1)"
                    )
                with self.assertRaises(sqlite3.DatabaseError):
                    connection.execute(
                        "DELETE FROM review_mark_history WHERE id = (SELECT id FROM review_mark_history LIMIT 1)"
                    )
            self.assertIn("custody_workflow", export)
            self.assertGreaterEqual(export["custody_workflow"]["summary"]["evidence_source_count"], 1)
            self.assertTrue(all(len(item["custody_row_hash"]) == 64 for item in export["custody_workflow"]["evidence_sources"]))
            self.assertTrue(all(len(item["custody_row_hash"]) == 64 for item in export["custody_workflow"]["custody_events"]))
            self.assertIn("acquisition_hash_workflow", export)
            self.assertTrue(
                all(len(item["acquisition_hash_row_hash"]) == 64 for item in export["acquisition_hash_workflow"]["hashes"])
            )
            self.assertIn("audit_integrity", export)
            self.assertGreaterEqual(export["audit_integrity"]["summary"]["event_count"], 1)
            self.assertTrue(export["audit_integrity"]["summary"]["head_hash"])
            self.assertIn("reproducibility", export)
            self.assertTrue(export["reproducibility"]["stable_payload_sha256"])
            self.assertTrue(all("provenance" in item for item in export["items"]))
            self.assertTrue(all(len(item["provenance"]["provenance_row_hash"]) == 64 for item in export["items"]))
            self.assertTrue(all(item["provenance"]["review_citation_id"].startswith("CASE-75-REV-") for item in export["items"]))
            self.assertTrue(all("validation_assessment" in item for item in export["items"]))
            self.assertTrue(all(item["validation_assessment"]["confidence_band"] for item in export["items"]))
            self.assertTrue(all(isinstance(item["validation_assessment"]["warning_details"], list) for item in export["items"]))
            self.assertTrue(all(isinstance(item["validation_assessment"]["warning_severity_counts"], dict) for item in export["items"]))
            self.assertTrue(all(isinstance(item["validation_assessment"]["warning_ux_badges"], list) for item in export["items"]))
            self.assertGreaterEqual(export["summary"]["validation_warning_count"], 0)
            self.assertTrue(all(item["legal_limitations"] for item in export["items"]))
            self.assertTrue(all(isinstance(item["legal_limitations_assessment"]["limitation_details"], list) for item in export["items"]))
            self.assertTrue(all(isinstance(item["legal_limitations_assessment"]["limitation_category_counts"], dict) for item in export["items"]))
            self.assertIn("acquisition_metadata", export)
            self.assertGreaterEqual(export["summary"]["acquisition_metadata_missing_count"], 1)
            self.assertTrue(
                all(
                    len(source["acquisition_evidence_source_row_hash"]) == 64
                    for source in export["acquisition_metadata"]["evidence_sources"]
                )
            )
            self.assertIn("timezone_validation", export)
            # Parser-quality r1: every imported event now records its timezone
            # (UTC storage), so source-timezone completeness no longer blocks.
            self.assertTrue(
                all("normalized_utc" in sample for sample in export["timezone_validation"]["samples"])
            )
            self.assertTrue(
                all(len(sample["timezone_sample_row_hash"]) == 64 for sample in export["timezone_validation"]["samples"])
            )
            self.assertIn("clock_skew_analysis", export)
            self.assertIn("contamination_warnings", export)

            output_path = root / "case-db-report.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main(
                    [
                        "case-db-report",
                        str(root / "case.db"),
                        "--case-id",
                        "CASE-75",
                        "--output",
                        str(output_path),
                    ]
                )
            self.assertEqual(exit_code, 0)
            output_payload = json.loads(output_path.read_text(encoding="utf-8"))
            printed_payload = json.loads(stdout.getvalue())
            self.assertEqual(output_payload["summary"], printed_payload["summary"])


class ReviewMarkTargetValidationTests(unittest.TestCase):
    """QC-by-horon findings 1-3, 5, 6: what a review mark write accepts and how it is read back."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.database = open_case_database(Path(self.temp.name) / "case.db")
        self.database.create_case(case_id="CASE-A")
        self.database.create_case(case_id="CASE-B")
        with self.database.connect() as connection:
            self.own_id = self._artifact(connection, "CASE-A", "CASE-A-ART-000001")
            self.other_id = self._artifact(connection, "CASE-B", "CASE-B-ART-000001")

    def tearDown(self) -> None:
        self.temp.cleanup()

    @staticmethod
    def _artifact(connection: sqlite3.Connection, case_id: str, citation_id: str) -> str:
        cursor = connection.execute(
            "INSERT INTO artifact (citation_id, case_id, artifact_type, parser_name, title, created_at) "
            "VALUES (?, ?, 'test', 'synthetic', 'title', '2026-12-17T00:00:00+00:00')",
            (citation_id, case_id),
        )
        return str(cursor.lastrowid)

    def _mark_count(self) -> int:
        with self.database.connect() as connection:
            return int(connection.execute("SELECT COUNT(*) FROM review_mark").fetchone()[0])

    def test_bare_string_tags_and_keywords_stay_one_term(self) -> None:
        self.assertEqual(normalize_tags("credential"), ["credential"])
        mark = self.database.mark_review(
            case_id="CASE-A", target_type="artifact", target_id=self.own_id, status="relevant", tags="credential"
        )
        self.assertEqual(mark["tags"], ["credential"])
        merged = self.database.mark_review(
            case_id="CASE-A", target_type="artifact", target_id=self.own_id, add_tags="foo"
        )
        self.assertEqual(merged["tags"], ["credential", "foo"])
        saved = self.database.save_search(case_id="CASE-A", name="secret", keywords="secret")
        self.assertEqual(saved["filters"]["keywords"], ["secret"])

    def test_unknown_target_type_is_refused(self) -> None:
        for target_type in ("bogus", "", "case"):
            with self.subTest(target_type=target_type), self.assertRaises(CaseDatabaseError):
                self.database.mark_review(case_id="CASE-A", target_type=target_type, target_id="999999", status="relevant")
        with self.assertRaises(CaseDatabaseError):
            self.database.mark_reviews_batch(
                case_id="CASE-A", targets=[{"target_type": "bogus", "target_id": "1"}], status="relevant"
            )
        self.assertEqual(self._mark_count(), 0)
        # WHY: analysis-workbench rows are not case-DB schema tables but are a supported target (run_locator).
        row = self.database.mark_review(case_id="CASE-A", target_type="analysis_row", target_id="a1/0", status="relevant")
        self.assertEqual(row["target_type"], "analysis_row")

    def test_target_row_of_another_case_is_refused(self) -> None:
        with self.assertRaises(CaseDatabaseError) as raised:
            self.database.mark_review(case_id="CASE-A", target_type="artifact", target_id=self.other_id, status="relevant")
        self.assertIn("review target not found", str(raised.exception))
        with self.assertRaises(CaseDatabaseError):
            self.database.mark_reviews_batch(
                case_id="CASE-A",
                targets=[
                    {"target_type": "artifact", "target_id": self.own_id},
                    {"target_type": "artifact", "target_id": self.other_id},
                ],
                status="relevant",
            )
        self.assertEqual(self._mark_count(), 0)
        mark = self.database.mark_review(case_id="CASE-B", target_type="artifact", target_id=self.other_id, status="relevant")
        self.assertEqual(mark["case_id"], "CASE-B")

    def test_get_review_mark_normalizes_case_id_like_the_writer(self) -> None:
        self.database.mark_review(case_id="CASE A", target_type="artifact", target_id=self.own_id, status="relevant")
        mark = self.database.get_review_mark("CASE A", target_type="artifact", target_id=self.own_id)
        self.assertEqual((mark["case_id"], mark["status"]), ("CASE-A", "relevant"))

    def test_status_and_verification_status_must_be_supported_values(self) -> None:
        for fields in ({"status": "totally-bogus"}, {"verification_status": "nope"}):
            with self.subTest(fields=fields), self.assertRaises(CaseDatabaseError):
                self.database.mark_review(case_id="CASE-A", target_type="artifact", target_id=self.own_id, **fields)
        self.assertEqual(self._mark_count(), 0)
        for status in REVIEW_STATUSES:
            mark = self.database.mark_review(case_id="CASE-A", target_type="artifact", target_id=self.own_id, status=status)
            self.assertEqual(mark["status"], status)
        for verification in ("unverified", "source_opened", "hash_verified", "cross_tool_verified", "verified"):
            mark = self.database.mark_review(
                case_id="CASE-A", target_type="artifact", target_id=self.own_id, verification_status=verification
            )
            self.assertEqual(mark["verification_status"], verification)

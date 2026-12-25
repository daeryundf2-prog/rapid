"""Regression tests of the slop-audit bugs in core, Windows artifacts and run summaries (2026-12-25 verification)."""

from __future__ import annotations

import contextlib
import datetime as dt
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path, PureWindowsPath
from unittest import mock

import rapidtriage.artifacts.windows.registry.provider as registry_provider
from rapidtriage.artifacts.windows.recent_files.lnk import parse_lnk_metadata
from rapidtriage.artifacts.windows.registry.report_grade import (
    registry_commercial_uplift_evidence,
)
from rapidtriage.artifacts.windows.search_index.inventory import (
    build_edb_inventory_record,
)
from rapidtriage.core import benchmark
from rapidtriage.core.analysis.deduplication import build_search_hit_deduplication
from rapidtriage.core.analysis.review_workflow import (
    build_analysis_review_workflow_manifest,
)
from rapidtriage.core.case_catalog import build_run_record
from rapidtriage.core.case_db import open_case_database
from rapidtriage.core.case_db.acquisition.contamination import _source_warnings
from rapidtriage.core.case_db.audit_trail import build_audit_integrity_chain
from rapidtriage.core.case_db.audit_trail.validation_warnings import (
    build_validation_warning_checklist_manifest,
)
from rapidtriage.core.case_db.custody.custody_chain import (
    build_custody_report_grade_validation_plan,
)
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.files.known_good import apply_known_good_hash_profile
from rapidtriage.core.hash_cache import reset_hash_cache
from rapidtriage.core.kakaotalk import (
    KakaoTalkDecryptError,
    detect_file_signature,
    infer_kakaotalk_userdir,
    run_kakaotalk_userdir_bruteforce,
)
from rapidtriage.core.review_carryover import original_run
from rapidtriage.core.run.summary.large_data_profiles import streaming_parser_stage_row
from tests.windows_artifact_fixtures import (
    _minimal_ese_database_with_catalog,
    build_minimal_lnk,
)


@contextlib.contextmanager
def working_directory(path: Path):
    previous = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


class WindowsArtifactBugTests(unittest.TestCase):
    def test_shell_shortcut_uplift_cites_its_own_artifact_type(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tool.lnk"
            path.write_bytes(build_minimal_lnk(r"C:\Tools\tool.exe", dt.datetime(2024, 1, 1, tzinfo=dt.timezone.utc)))
            metadata = parse_lnk_metadata(path, "shell-shortcut")
        self.assertEqual(metadata["lnk_parse_status"], "parsed")
        refs = metadata["commercial_uplift_evidence"]["source_refs"]
        self.assertIn("artifact_type:shell-shortcut", refs)
        self.assertNotIn("artifact_type:recent-shortcut", refs)

    def test_hive_string_cap_is_reported_when_a_secret_was_filtered_out(self) -> None:
        strings = [f"value-{index:03d}" for index in range(registry_provider.MAX_HIVE_STRINGS - 1)] + ["password=s3cret"]
        hive = mock.Mock(_data=b"")
        hive.utf16le_strings.return_value = strings
        with (
            mock.patch.object(registry_provider, "hive_secret_strings", return_value={"s3cret"}),
            mock.patch.object(registry_provider, "deleted_secret_value_strings", return_value=set()),
        ):
            record = registry_provider._hive_strings_record(Path("NTUSER.DAT"), hive, 4096, [], {"regf_valid": True}, {})
        self.assertNotIn("password=s3cret", record.details["extracted_strings"])
        self.assertTrue(record.details["string_limit_reached"])

    def test_deleted_cell_uplift_does_not_cite_the_bounded_cell_scanner(self) -> None:
        details = {
            "validation_matrix": [],
            "report_grade_assessment": {"status": "blocked", "blockers": []},
            "recovery_profile": {"profile_version": "v1", "reportability_decision": {}},
            "recovery_identity_profile": {
                "identity_hash": "a",
                "profile_version": "v1",
                "allocator_context_hash": "b",
                "allocator_neighbor_context_hash": "c",
            },
            "transaction_log_evidence": {},
            "source_path": "/case/SYSTEM",
            "cell_offset": 4096,
            "source_hashes": {"sha256": "d"},
        }
        controls = registry_commercial_uplift_evidence(details)["large_data_controls"]
        self.assertNotEqual(controls["reader"], "bounded-hbin-cell-scan")
        self.assertIsNone(controls["cell_record_limit"])
        self.assertIsNone(controls["bounded_cell_scan_bytes"])

    def test_reg_export_depth_limits_are_disclosed_on_the_summary(self) -> None:
        text = (
            "Windows Registry Editor Version 5.00\r\n\r\n"
            "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Vendor\\App]\r\n"
            '"Blob"=hex:01,02,03,\\\r\n'
            "  04,05,06\r\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "export.reg").write_text(text, encoding="utf-8")
            with mock.patch("rapidtriage.artifacts.windows.registry_depth.reg_export.MAX_EXPORT_VALUE_CHARS", 4):
                records = list(registry_provider.WindowsRegistryProvider().collect(root))
            summary = next(record for record in records if record.artifact_type == "registry-summary")
            depth = summary.details["reg_export_depth"]
            self.assertEqual([item["source_path"] for item in depth], [str((root / "export.reg").resolve())])
        self.assertEqual(depth[0]["oversized_export_value_count"], 1)

    def test_edb_inventory_modified_at_is_iso_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Windows.edb"
            path.write_bytes(_minimal_ese_database_with_catalog())
            os.utime(path, (1709618830, 1709618830))
            details = build_edb_inventory_record(path).details
        self.assertEqual(details["modified_at"], "2024-03-05T06:07:10+00:00")


class AnalysisBugTests(unittest.TestCase):
    def test_duplicate_group_holding_match_zero_keeps_representative_zero(self) -> None:
        match = {"source": "docs", "path": "/case/a.txt", "metadata": {"sha256": "ab" * 32}}
        result = build_search_hit_deduplication([dict(match), dict(match, path="/case/b.txt")])
        entry = result["search_dedup_manifest"]["group_entries"][0]
        self.assertEqual(result["groups"][0]["representative_index"], 0)
        self.assertEqual(entry["representative_index"], 0)
        self.assertEqual(entry["representative_source_viewer_locator"]["match_index"], 0)

    def test_entity_needing_merge_split_review_is_high_priority(self) -> None:
        entities = {
            "entity_review_profile": {
                "review_queue": [
                    {"entity_id": "e-1", "type": "email", "count": 2, "merge_split_review_required": True},
                    {"entity_id": "e-2", "type": "url", "count": 1, "merge_split_review_required": False},
                ]
            }
        }
        manifest = build_analysis_review_workflow_manifest(
            matches=[], clusters={}, entities=entities, graph={}, timeline={}, workbook={}, deduplication={}
        )
        priorities = {row["source_id"]: row["priority"] for row in manifest["assignment_queue"]}
        self.assertEqual(priorities, {"e-1": "high", "e-2": "normal"})

    def test_benchmark_of_a_real_root_counts_its_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp) / "evidence"
            (evidence / "sub").mkdir(parents=True)
            for name in ("a.txt", "b.txt", "sub/c.txt", "sub/d.txt"):
                (evidence / name).write_text("x", encoding="utf-8")
            with (
                mock.patch.object(benchmark, "_measure_run", return_value=({}, 2.0, 0)),
                mock.patch.object(benchmark, "_measure_searches", return_value=({}, [0.1], 0, True)),
            ):
                payload = benchmark.run_benchmark(output_dir=Path(tmp) / "out", root=evidence)
        self.assertEqual(payload["metrics"]["evidence_file_count"], 4)
        self.assertEqual(payload["metrics"]["records_per_second"], 2.0)

    def test_streaming_parser_rows_read_extract_step_counts(self) -> None:
        step = {
            "name": "files-extract",
            "status": "skipped",
            "output": "/case/files-extract/rapidtriage-extract-manifest.json",
            "selected_count": 3,
            "extracted_count": 0,
            "skipped_count": 3,
        }
        row = streaming_parser_stage_row(step)
        self.assertEqual((row["selected_count"], row["extracted_count"], row["skipped_count"]), (3, 0, 3))
        self.assertEqual(row["full_read_risk"], "medium")
        self.assertTrue(row["audit_required"])


class CaseDatabaseBugTests(unittest.TestCase):
    def test_custody_plan_catalog_lists_custody_blockers(self) -> None:
        plan = build_custody_report_grade_validation_plan(
            evidence_sources=[],
            custody_events=[],
            custody_event_manifest={},
            custody_chain_manifest={},
            trusted_diff=None,
        )
        external = {slot["blocker"] for slot in plan["blocking_slots"] if slot["status"] == "external-required"}
        self.assertEqual(set(plan["external_blocker_catalog"]), external)

    def test_run_record_keeps_output_dir_without_summary_output(self) -> None:
        record = build_run_record({"output_dir": "/runs/run-1", "outputs": {}})
        self.assertEqual(record["output_dir"], "/runs/run-1")

    def test_empty_staged_and_original_paths_are_not_read_as_the_working_directory(self) -> None:
        metadata = {"write_blocker": "Tableau T35u", "citation_id": "ACQ-1"}
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp) / "evidence"
            inside = evidence / "work"
            inside.mkdir(parents=True)
            with working_directory(inside):
                staged = _source_warnings({"citation_id": "E-1", "original_path": str(evidence), "staged_path": ""}, metadata)
                unnamed = _source_warnings({"citation_id": "E-2", "original_path": "", "staged_path": ""}, metadata)
        self.assertNotIn("staged-output-under-evidence-root", {warning["type"] for warning in staged})
        self.assertEqual(unnamed, [])

    def test_audit_plan_reads_the_append_only_triggers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "case.db"
            open_case_database(path).create_case(case_id="C-1")
            with contextlib.closing(sqlite3.connect(path)) as connection:
                connection.row_factory = sqlite3.Row
                protected = build_audit_integrity_chain(connection, "C-1")["immutable_audit_report_grade_validation_plan"]
                connection.execute("DROP TRIGGER audit_event_no_update")
                exposed = build_audit_integrity_chain(connection, "C-1")["immutable_audit_report_grade_validation_plan"]
        self.assertIn("database-level-audit-append-only", {slot["slot_id"] for slot in protected["ready_slots"]})
        self.assertNotIn("database-level-audit-append-only-required", protected["blockers"])
        self.assertIn("database-level-audit-append-only-required", exposed["blockers"])

    def test_warning_manifest_hashes_a_lone_surrogate(self) -> None:
        manifest = build_validation_warning_checklist_manifest(["reportability-\ud800"])
        self.assertRegex(manifest["manifest_hash"], r"^[0-9a-f]{64}$")


class FilesAndCarryoverBugTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_hash_cache()

    def test_kakaotalk_signature_reads_only_the_header(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "image.png"
            path.write_bytes(b"\x89PNG\r\n\x1a\n" + bytes(64))
            with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("whole file read")):
                self.assertEqual(detect_file_signature(path), "png")

    def test_kakaotalk_userdir_is_not_guessed_between_two_accounts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ("a" * 40) / "chat_data").mkdir(parents=True)
            self.assertEqual(infer_kakaotalk_userdir(root), "a" * 40)
            (root / ("b" * 40) / "chat_data").mkdir(parents=True)
            self.assertEqual(infer_kakaotalk_userdir(root), "")
            with self.assertRaisesRegex(KakaoTalkDecryptError, f"2 KakaoTalk accounts.*{'a' * 40}, {'b' * 40}"):
                run_kakaotalk_userdir_bruteforce(root, output=root / "out.json")

    def test_zip_nsrl_feed_is_counted_in_the_files_profile(self) -> None:
        index = {"feed_summaries": [{"format": "zip", "nsrl_rds_header_detected": True, "row_count": 3}], "hashes": {}}
        profile = apply_known_good_hash_profile([], known_good_index=index, hide_known_good=False, max_hash_bytes=0)["profile"]
        self.assertEqual((profile["nsrl_rds_feed_count"], profile["nsrl_rds_row_count"]), (1, 3))

    def test_files_scan_top_level_duplicate_gate_is_the_assessment_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("a.txt", "b.txt"):
                (root / name).write_text("same incident notes", encoding="utf-8")
            payload = run_files_scan(root)
        gates = [gate for gate in payload["core_accuracy_gates"] if gate["gap_id"] == "#77"]
        self.assertEqual(gates, payload["duplicate_detection_assessment"]["core_accuracy_gates"])

    def test_original_case_db_is_opened_through_the_unc_safe_uri(self) -> None:
        share = PureWindowsPath(r"\\server\share\run\rapidtriage-case.db")
        uri = "file:////server/share/run/rapidtriage-case.db?mode=ro"
        with (
            mock.patch.object(original_run, "sqlite_file_uri", return_value=uri) as build_uri,
            mock.patch.object(original_run.sqlite3, "connect") as connect,
        ):
            original_run._open_read_only(share)  # type: ignore[arg-type]
        build_uri.assert_called_once_with(share)
        connect.assert_called_once_with(uri, uri=True)


if __name__ == "__main__":
    unittest.main()

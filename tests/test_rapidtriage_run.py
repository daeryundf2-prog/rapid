from __future__ import annotations

import contextlib
import json
import re
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path
from typing import Any

from rapidtriage.cli import build_parser, main
from rapidtriage.core.artifacts import SUPPORTED_ARTIFACT_KINDS
from rapidtriage.core.docs import MANIFEST_COLLECT_MAX_WORKERS
from rapidtriage.core.input_root import InputRoot
from rapidtriage.core.run import (
    RUN_PROFILES,
    run_triage_mode,
)
from rapidtriage.core.run.memory import (
    memory_cap_ledger,
    memory_cap_stage_check_row,
)
from rapidtriage.core.run.parser_isolation import (
    isolated_parser_error_payload,
)
from rapidtriage.core.run_report import build_run_report
from rapidtriage.core.silent_failure import build_silent_failure_report
from tests.windows_artifact_fixtures import build_windows_artifact_fixture


def write_minimal_docx(path: Path, text: str) -> None:
    xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>"
    )
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "")
        archive.writestr("word/document.xml", xml)


def write_minimal_pdf(path: Path, text: str) -> None:
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1")
    objects = []
    objects.append(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n")
    objects.append(b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n")
    objects.append(b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >> endobj\n")
    objects.append(f"4 0 obj << /Length {len(stream)} >> stream\n".encode("latin-1") + stream + b"\nendstream endobj\n")
    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for item in objects:
        offsets.append(len(output))
        output.extend(item)
    xref_offset = len(output)
    output.extend(f"xref\n0 {len(offsets)}\n".encode("latin-1"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("latin-1"))
    output.extend(
        (
            f"trailer << /Root 1 0 R /Size {len(offsets)} >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("latin-1")
    )
    path.write_bytes(bytes(output))


def build_run_fixture(root: Path) -> None:
    build_windows_artifact_fixture(root)
    suspicious_blob = (
        "invoice payment wire transfer payroll login password credential phishing "
        "powershell remote access persistence ransomware browser history shellbags "
        "download recent evidence restore deleted"
    )
    user_root = root / "Users" / "alice"

    docs_dir = user_root / "Documents"
    docs_dir.mkdir(parents=True, exist_ok=True)
    (docs_dir / "wire-transfer-notes.txt").write_text(suspicious_blob, encoding="utf-8")
    write_minimal_docx(docs_dir / "breach-summary.docx", suspicious_blob)
    write_minimal_pdf(docs_dir / "attacker-activity.pdf", suspicious_blob)

    downloads_dir = user_root / "Downloads"
    downloads_dir.mkdir(parents=True, exist_ok=True)
    (downloads_dir / "evidence-bundle.zip").write_bytes(b"PK\x03\x04" + (b"A" * 262144))
    (downloads_dir / "payload-installer.exe").write_bytes(b"MZ\x90\x00")

    desktop_dir = user_root / "Desktop"
    desktop_dir.mkdir(parents=True, exist_ok=True)
    (desktop_dir / "persistence-runner.bat").write_text("@echo off\r\npowershell -enc AAA=", encoding="utf-8")
    (desktop_dir / "screen-capture.png").write_bytes(b"\x89PNG\r\n\x1a\n")

    startup_dir = user_root / "Startup"
    startup_dir.mkdir(parents=True, exist_ok=True)
    (startup_dir / "startup-dropper.ps1").write_text("Write-Host compromised", encoding="utf-8")

    db_dir = user_root / "Databases"
    db_dir.mkdir(parents=True, exist_ok=True)
    (db_dir / "browser-cache.sqlite").write_text("SQLite format 3", encoding="utf-8")

    recycle_dir = root / "$Recycle.Bin" / "alice"
    recycle_dir.mkdir(parents=True, exist_ok=True)
    (recycle_dir / "deleted-wallet-note.txt").write_text("deleted recovery note with recent restore hints", encoding="utf-8")
    (recycle_dir / "deleted-bundle.zip").write_bytes(b"PK\x03\x04" + (b"B" * 131072))
    (recycle_dir / "deleted-photo.jpg").write_bytes(b"\xff\xd8\xff" + (b"\x00" * 4096))


class RapidTriageRunTests(unittest.TestCase):
    def test_parser_exposes_run_subcommand_and_examples(self) -> None:
        parser = build_parser()
        commands = parser._subparsers._group_actions[0].choices

        self.assertIn("run", commands)

        root_help = parser.format_help()
        run_help = commands["run"].format_help()

        self.assertIn("rapidtriage run", root_help)
        self.assertIn("--mode", run_help)
        self.assertIn("fraud", run_help)
        self.assertIn("hacking", run_help)
        self.assertIn("--memory-cap-bytes", run_help)
        self.assertIn("--resume", run_help)
        self.assertIn("source-read", commands)
        self.assertIn("--sqlite-table", commands["source-read"].format_help())
        self.assertIn("source-search", commands)
        self.assertIn("archive.zip::entry", commands["source-search"].format_help())
        self.assertIn("--byte-offset", commands["source-search"].format_help())
        self.assertIn("--sqlite-row-scan-limit", commands["source-search"].format_help())

    def test_default_run_output_dir_for_file_root_uses_sibling_directory(self) -> None:
        from rapidtriage.core.jobs import default_run_output_dir

        with tempfile.TemporaryDirectory() as tmp_dir:
            image = Path(tmp_dir) / "case.E01"
            image.write_bytes(b"EVF")

            output_dir = default_run_output_dir(image, "fraud", run_id="abc123")

            self.assertEqual(output_dir.parent, image.parent)
            self.assertIn("case", output_dir.name)
            self.assertIn("rapidtriage-run-fraud-abc123", output_dir.name)
            self.assertNotEqual(output_dir.parent, image)

    def test_default_run_output_dir_for_directory_root_is_a_sibling(self) -> None:
        from rapidtriage.core.jobs import default_run_output_dir

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "evidence-root"
            root.mkdir()

            output_dir = default_run_output_dir(root, "seizure", run_id="abc123")

            self.assertEqual(output_dir, root.parent / "evidence-root-rapidtriage-run-seizure-abc123")

    def test_run_fraud_mode_writes_component_outputs_summary_and_report(self) -> None:
        self.assert_run_mode_outputs("fraud")

    def test_run_hacking_mode_writes_component_outputs_summary_and_report(self) -> None:
        self.assert_run_mode_outputs("hacking")

    def test_run_seizure_mode_writes_component_outputs_summary_and_report(self) -> None:
        self.assert_run_mode_outputs("seizure")

    def test_run_recovery_mode_writes_component_outputs_summary_and_report(self) -> None:
        self.assert_run_mode_outputs("recovery")

    def test_run_max_file_count_caps_docs_and_files_scans(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-output"
            build_run_fixture(root)
            extra_docs = root / "Users" / "alice" / "Documents" / "extra"
            extra_docs.mkdir(parents=True, exist_ok=True)
            for index in range(10):
                (extra_docs / f"extra-note-{index}.txt").write_text("wire transfer evidence", encoding="utf-8")

            run_triage_mode(
                root,
                mode="hacking",
                output_dir=output_dir,
                read_only=True,
                max_file_count=2,
                overwrite=True,
            )

            docs_payload = json.loads((output_dir / "rapidtriage-docs.json").read_text(encoding="utf-8"))
            files_payload = json.loads((output_dir / "rapidtriage-files.json").read_text(encoding="utf-8"))

            self.assertEqual(docs_payload["summary"]["candidate_count"], 2)
            self.assertEqual(docs_payload["summary"]["indexed_with_text_count"], 2)
            self.assertEqual(files_payload["filters"]["limit"], 2)
            self.assertLessEqual(files_payload["summary"]["raw_candidate_count"], 2)

    def test_investigative_run_profiles_cover_all_supported_artifact_collectors(self) -> None:
        supported = set(SUPPORTED_ARTIFACT_KINDS)

        for mode in ("seizure", "fraud", "hacking"):
            with self.subTest(mode=mode):
                self.assertEqual(set(RUN_PROFILES[mode].artifacts_kinds), supported)

        self.assertEqual(
            supported - set(RUN_PROFILES["recovery"].artifacts_kinds),
            {"browser", "p2p", "windows-execution", "windows-system"},
        )

    def test_investigative_modes_run_p2p_but_recovery_does_not(self) -> None:
        # R6 S1 Q-S1-4: `run --mode hacking|seizure|fraud` must schedule the p2p collector.
        for mode in ("seizure", "fraud", "hacking"):
            with self.subTest(mode=mode):
                self.assertIn("p2p", RUN_PROFILES[mode].artifacts_kinds)
                self.assertEqual(RUN_PROFILES[mode].artifacts_kinds.count("p2p"), 1)
        self.assertNotIn("p2p", RUN_PROFILES["recovery"].artifacts_kinds)

    def test_parser_error_payload_and_memory_cap_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            payload = isolated_parser_error_payload(
                "eventlog",
                input_root=InputRoot(source_path=tmp_dir, root_path=Path(tmp_dir), kind="directory"),
                exc=RuntimeError("synthetic parser crash"),
            )
            self.assertEqual(payload["summary"]["parser_error_count"], 1)
            self.assertRegex(payload["parser_errors"][0]["error_hash"], r"^[0-9a-f]{64}$")
            self.assertEqual(
                payload["parser_errors"][0]["crash_context"]["profile_version"],
                "isolated-parser-crash-context-v1",
            )

        stage_rows = [
            memory_cap_stage_check_row("prepare", 123456, sequence=1, current_rss_bytes=4096),
            memory_cap_stage_check_row("docs", 123456, sequence=2, current_rss_bytes=154320),
        ]
        ledger = memory_cap_ledger(memory_cap_bytes=123456, stage_checks=stage_rows)
        self.assertEqual((ledger["stage_check_count"], ledger["over_cap_stage_count"]), (2, 1))
        self.assertEqual([row["over_cap"] for row in ledger["stage_rows"]], [False, True])
        self.assertEqual(ledger["stage_rows"][1]["utilization_percent"], 125.0)


    def test_run_supports_read_only_extract_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)

            exit_code = main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir), "--read-only", "--extract"])

            self.assertEqual(exit_code, 0)
            summary_payload: dict[str, Any] = json.loads(
                (output_dir / "rapidtriage-run-summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(summary_payload["safety"]["read_only"], True)
            self.assertEqual(summary_payload["processing"]["profile_label"], "Fast first pass - read-only")
            self.assertGreaterEqual(summary_payload["processing"]["warning_count"], 1)

            docs_extract_step = next(
                step for step in summary_payload["steps"] if step["name"] == "docs-extract"
            )
            files_extract_step = next(
                step for step in summary_payload["steps"] if step["name"] == "files-extract"
            )
            self.assertEqual(docs_extract_step["status"], "skipped")
            self.assertEqual(files_extract_step["status"], "skipped")
            self.assertEqual(docs_extract_step["skip_reasons"]["read-only"], docs_extract_step["skipped_count"])
            self.assertIn("읽기 전용이라 추출하지 않았습니다.", docs_extract_step["warning_messages"])

            docs_extract_payload = json.loads(
                (output_dir / "docs-extract" / "rapidtriage-extract-manifest.json").read_text(encoding="utf-8")
            )
            files_extract_payload = json.loads(
                (output_dir / "files-extract" / "rapidtriage-extract-manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(docs_extract_payload["summary"]["extracted_count"], 0)
            self.assertGreaterEqual(docs_extract_payload["summary"]["skipped_count"], 1)
            self.assertEqual(files_extract_payload["summary"]["extracted_count"], 0)
            self.assertGreaterEqual(files_extract_payload["summary"]["skipped_count"], 1)

            report_text = (output_dir / "rapidtriage-run-report.md").read_text(encoding="utf-8")
            self.assertIn("| 읽기 전용 실행 | 예<br>", report_text)
            left_out = report_text.partition("### 실행하지 않은 처리")[2].partition("##")[0]
            self.assertRegex(left_out, r"문서 추출.*읽기 전용")

    def test_silent_failure_detector_flags_target_files_without_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            logs = root / "Windows" / "System32" / "winevt" / "Logs"
            logs.mkdir(parents=True)
            (logs / "Security.evtx").write_bytes(b"ElfFile\x00")

            report = build_silent_failure_report(
                root=root,
                docs_payload={"summary": {"candidate_count": 0, "match_count": 0}},
                files_payload={"summary": {"scanned_file_count": 1, "candidate_count": 0}},
                docs_extract_payload={"summary": {"selected_count": 0, "extracted_count": 0, "skipped_count": 0}},
                files_extract_payload={"summary": {"selected_count": 0, "extracted_count": 0, "skipped_count": 0}},
                artifact_payloads={"eventlog": {"summary": {"artifact_count": 0, "parser_error_count": 0}}},
                timeline_payload={"summary": {"event_count": 0}},
                safety={},
            )

            self.assertEqual(report["status"], "warning")
            self.assertTrue(report["silent_failure_risk"])
            self.assertGreaterEqual(report["risk_check_count"], 1)
            self.assertEqual(report["target_inventory"]["target_counts"]["eventlog"], 1)
            warning_ids = {item["id"] for item in report["checks"] if item["level"] == "warning"}
            self.assertIn("artifact-yield-eventlog", warning_ids)

    def test_run_resume_reuses_valid_stage_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)

            self.assertEqual(main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]), 0)
            self.assertEqual(main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir), "--resume"]), 0)

            summary_payload: dict[str, Any] = json.loads(
                (output_dir / "rapidtriage-run-summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(summary_payload["safety"]["resume"], True)
            self.assertIn("docs", summary_payload["safety"]["reused_outputs"])
            self.assertIn("files", summary_payload["safety"]["reused_outputs"])
            self.assertIn("timeline", summary_payload["safety"]["reused_outputs"])
            self.assertTrue(summary_payload["safety"]["resume_effective"])
            self.assertGreaterEqual(summary_payload["processing"]["reused_output_count"], 5)
            parser_crash_ledger = json.loads(
                Path(summary_payload["outputs"]["parser_crash_isolation"]).read_text(encoding="utf-8")
            )
            self.assertTrue(parser_crash_ledger["run_continuation_verified"])
            memory_cap_ledger = json.loads(
                Path(summary_payload["outputs"]["memory_cap_enforcement"]).read_text(encoding="utf-8")
            )
            self.assertGreaterEqual(memory_cap_ledger["stage_check_count"], 8)
            self.assertEqual(memory_cap_ledger["stage_rows"][0]["stage"], "prepare")
            # The last stage before the report: 통합 보기 runs after triage-flags (axiom-adoption §3.2).
            self.assertEqual(memory_cap_ledger["stage_rows"][-1]["stage"], "derived")
            scheduler_manifest = summary_payload["safety"]["artifact_scheduler"]["manifest"]
            self.assertTrue(scheduler_manifest["deterministic_order_verified"])
            # Bounded pool shared with the manifest stage: min(8, cpu_count).
            self.assertLessEqual(scheduler_manifest["resource_policy"]["cpu_worker_limit"], MANIFEST_COLLECT_MAX_WORKERS)
            self.assertTrue(scheduler_manifest["events"])
            # Unset cap now defaults to half of physical RAM (fail-fast guard).
            self.assertGreater(summary_payload["resource_caps"]["memory_cap_bytes"], 0)
            self.assertIn("checkpoints", summary_payload["outputs"])
            checkpoints = json.loads((output_dir / "rapidtriage-run-checkpoints.json").read_text(encoding="utf-8"))
            self.assertEqual(checkpoints["command"], "run-checkpoints")
            self.assertTrue(checkpoints["resume"]["effective"])
            self.assertGreaterEqual(checkpoints["summary"]["reused_count"], 5)
            self.assertEqual(checkpoints["summary"]["checkpoint_count"], len(checkpoints["checkpoints"]))
            self.assertEqual(checkpoints["summary"]["missing_output_stages"], [])
            fingerprint = json.loads((output_dir / "rapidtriage-run-fingerprint.json").read_text(encoding="utf-8"))
            self.assertGreater(fingerprint["summary"]["content_hashed_file_count"], 0)
            self.assertGreater(len(fingerprint["files"]), 0)
            self.assertTrue(any(item.get("sha256") for item in fingerprint["files"]))
            self.assertEqual(fingerprint["incremental_reuse_plan"]["reindex_recommendation"], "safe-to-reuse-stage-outputs")

            step_statuses = {step["name"]: step["status"] for step in summary_payload["steps"]}
            self.assertEqual(step_statuses["docs"], "reused")
            self.assertEqual(step_statuses["files"], "reused")
            self.assertEqual(step_statuses["timeline"], "reused")

            report_text = (output_dir / "rapidtriage-run-report.md").read_text(encoding="utf-8")
            self.assertRegex(report_text, r"\| 다시 쓴 결과 \| .*문서 검색·색인.*타임라인")

    def test_run_resume_changed_source_records_incremental_reuse_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)

            self.assertEqual(main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]), 0)
            changed_file = root / "Users" / "alice" / "Documents" / "wire-transfer-notes.txt"
            changed_file.write_text("changed password evidence for incremental reuse plan", encoding="utf-8")
            self.assertEqual(main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir), "--resume"]), 0)

            summary_payload: dict[str, Any] = json.loads(
                (output_dir / "rapidtriage-run-summary.json").read_text(encoding="utf-8")
            )
            self.assertFalse(summary_payload["safety"]["resume_effective"])
            self.assertEqual(
                summary_payload["safety"]["resume_disabled_reason"],
                "input fingerprint changed; rebuilding stage outputs",
            )
            fingerprint = json.loads((output_dir / "rapidtriage-run-fingerprint.json").read_text(encoding="utf-8"))
            plan = fingerprint["incremental_reuse_plan"]
            self.assertEqual(plan["profile_version"], "incremental-reuse-plan-v1")
            self.assertEqual(plan["reindex_recommendation"], "rebuild-affected-stages")
            self.assertGreaterEqual(plan["counts"]["changed"], 1)
            self.assertIn("Users/alice/Documents/wire-transfer-notes.txt", plan["changed"])

    def test_search_command_finds_keyword_across_completed_run_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            search_output = Path(tmp_dir) / "search.json"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)

            self.assertEqual(main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]), 0)
            self.assertEqual(
                main(["search", str(output_dir), "-k", "password", "--no-ocr", "--output", str(search_output)]),
                0,
            )

            payload = json.loads(search_output.read_text(encoding="utf-8"))
            self.assertEqual(payload["command"], "search")
            self.assertGreaterEqual(payload["summary"]["match_count"], 1)
            sources = {match["source"] for match in payload["matches"]}
            self.assertIn("documents", sources)
            self.assertIn("password", payload["summary"]["keyword_counts"])

    def test_source_read_command_previews_and_hashes_analyzed_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            source_output = Path(tmp_dir) / "source-read.json"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)

            self.assertEqual(main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]), 0)
            self.assertEqual(
                main(
                    [
                        "source-read",
                        str(output_dir),
                        "--path",
                        "Users/alice/Documents/wire-transfer-notes.txt",
                        "--hash",
                        "--output",
                        str(source_output),
                    ]
                ),
                0,
            )

            payload = json.loads(source_output.read_text(encoding="utf-8"))
            self.assertEqual(payload["command"], "source-read")
            self.assertEqual(payload["profile_version"], "source-read-v1")
            self.assertEqual(payload["relative_path"], "Users/alice/Documents/wire-transfer-notes.txt")
            self.assertEqual(payload["preview"]["preview_type"], "text")
            self.assertIn("wire transfer", payload["preview"]["text"])
            self.assertEqual(set(payload["hashes"]), {"md5", "sha1", "sha256"})
            citation = payload["source_citation_package"]
            self.assertEqual(citation["profile_version"], "source-read-citation-package-v1")
            self.assertEqual(citation["source_hash_status"], "present")
            self.assertIn("Users/alice/Documents/wire-transfer-notes.txt", citation["citation_text"])
            self.assertIn("sha256:", citation["citation_text"])
            self.assertIn("Current-file hit:", citation["review_note_template"])
            self.assertIn("Snippet:", citation["review_note_template"])
            self.assertEqual(len(citation["package_hash"]), 64)

    def test_source_read_command_previews_zip_entry_with_archive_locator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            source_output = Path(tmp_dir) / "source-read-zip.json"
            export_path = root / "Users" / "alice" / "Documents" / "ChatGPT-export.zip"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            export_path.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(export_path, "w") as archive:
                archive.writestr(
                    "conversations.json",
                    json.dumps(
                        [
                            {
                                "title": "Incident notes",
                                "mapping": {
                                    "1": {"message": {"author": {"role": "user"}, "content": {"parts": ["find evtx"]}}},
                                    "2": {"message": {"author": {"role": "assistant"}, "content": {"parts": ["check 4624"]}}},
                                },
                            }
                        ],
                        ensure_ascii=False,
                    ),
                )

            self.assertEqual(main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]), 0)
            self.assertEqual(
                main(
                    [
                        "source-read",
                        str(output_dir),
                        "--path",
                        "Users/alice/Documents/ChatGPT-export.zip::conversations.json",
                        "--hash",
                        "--output",
                        str(source_output),
                        "--json",
                    ]
                ),
                0,
            )

            payload = json.loads(source_output.read_text(encoding="utf-8"))
            self.assertEqual(payload["relative_path"], "Users/alice/Documents/ChatGPT-export.zip::conversations.json")
            self.assertEqual(payload["path"], str(export_path.resolve()))
            self.assertEqual(payload["container_relative_path"], "Users/alice/Documents/ChatGPT-export.zip")
            self.assertEqual(payload["extension"], ".json")
            self.assertEqual(payload["archive_entry"]["container_type"], "zip")
            self.assertEqual(payload["archive_entry"]["archive_entry_name"], "conversations.json")
            self.assertEqual(len(payload["archive_entry"]["entry_hashes"]["sha256"]), 64)
            self.assertEqual(payload["preview"]["preview_type"], "text")
            self.assertEqual(payload["preview"]["strategy"], "bounded-zip-entry-text")
            self.assertIn("find evtx", payload["preview"]["text"])
            self.assertEqual(payload["source_locator"]["locator_type"], "zip-entry-text-preview")
            self.assertEqual(payload["source_locator"]["archive_entry_name"], "conversations.json")
            citation = payload["source_citation_package"]
            self.assertIn("ChatGPT-export.zip::conversations.json", citation["citation_text"])
            self.assertIn("zip entry conversations.json", citation["citation_text"])
            self.assertEqual(citation["source_locator"]["locator_type"], "zip-entry-text-preview")

    def test_source_search_command_finds_zip_entry_hit_with_archive_locator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            source_output = Path(tmp_dir) / "source-search-zip.json"
            export_path = root / "Users" / "alice" / "Documents" / "ChatGPT-export.zip"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            export_path.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(export_path, "w") as archive:
                archive.writestr("conversations.json", '{"message":"find evtx then check 4624"}\n')

            self.assertEqual(main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]), 0)
            self.assertEqual(
                main(
                    [
                        "source-search",
                        str(output_dir),
                        "--path",
                        "Users/alice/Documents/ChatGPT-export.zip::conversations.json",
                        "-k",
                        "evtx",
                        "--output",
                        str(source_output),
                        "--json",
                    ]
                ),
                0,
            )

            payload = json.loads(source_output.read_text(encoding="utf-8"))
            self.assertEqual(payload["command"], "source-search")
            self.assertEqual(payload["profile_version"], "source-search-cli-v1")
            self.assertEqual(payload["relative_path"], "Users/alice/Documents/ChatGPT-export.zip::conversations.json")
            self.assertTrue(payload["summary"]["zip_entry_search"])
            self.assertEqual(payload["summary"]["match_count"], 1)
            self.assertEqual(payload["matches"][0]["keyword"], "evtx")
            self.assertIn("ChatGPT-export.zip::conversations.json", payload["matches"][0]["citation"])

    def test_source_search_command_scans_sqlite_text_columns_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            source_output = Path(tmp_dir) / "source-search-sqlite.json"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            db_path = root / "Users" / "alice" / "Databases" / "chat.sqlite"
            with contextlib.closing(sqlite3.connect(db_path)) as connection:
                with connection:
                    connection.execute("CREATE TABLE messages(id INTEGER PRIMARY KEY, sender TEXT, body TEXT)")
                    connection.executemany(
                        "INSERT INTO messages(sender, body) VALUES (?, ?)",
                        [
                            ("alice", "normal hello"),
                            ("bob", "wire transfer password appears here"),
                            ("carol", "later message"),
                        ],
                    )

            self.assertEqual(main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]), 0)
            self.assertEqual(
                main(
                    [
                        "source-search",
                        str(output_dir),
                        "--path",
                        "Users/alice/Databases/chat.sqlite",
                        "-k",
                        "password",
                        "--sqlite-row-scan-limit",
                        "2",
                        "--output",
                        str(source_output),
                    ]
                ),
                0,
            )

            payload = json.loads(source_output.read_text(encoding="utf-8"))
            self.assertEqual(payload["command"], "source-search")
            self.assertEqual(payload["summary"]["search_mode"], "bounded-sqlite-table-scan")
            self.assertTrue(payload["summary"]["sqlite_search"])
            self.assertEqual(payload["summary"]["sqlite_status"], "searched")
            self.assertGreaterEqual(payload["summary"]["sqlite_scanned_tables"], 1)
            self.assertEqual(payload["summary"]["sqlite_row_scan_limit"], 2)
            self.assertGreaterEqual(payload["summary"]["match_count"], 1)
            match = payload["matches"][0]
            self.assertEqual(match["table"], "messages")
            self.assertEqual(match["column"], "body")
            self.assertIn("table messages", match["citation"])
            self.assertIn("password", match["snippet"])

    def test_source_search_command_scans_sqlite_without_rowid_tables(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            source_output = Path(tmp_dir) / "source-search-without-rowid.json"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            db_path = root / "Users" / "alice" / "Databases" / "chat.sqlite"
            with contextlib.closing(sqlite3.connect(db_path)) as connection:
                with connection:
                    connection.execute("CREATE TABLE messages(id TEXT PRIMARY KEY, body TEXT) WITHOUT ROWID")
                    connection.execute("INSERT INTO messages(id, body) VALUES (?, ?)", ("m-1", "password in rowidless table"))

            self.assertEqual(main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]), 0)
            self.assertEqual(
                main(
                    [
                        "source-search",
                        str(output_dir),
                        "--path",
                        "Users/alice/Databases/chat.sqlite",
                        "-k",
                        "password",
                        "--output",
                        str(source_output),
                    ]
                ),
                0,
            )

            payload = json.loads(source_output.read_text(encoding="utf-8"))
            self.assertEqual(payload["summary"]["sqlite_status"], "searched")
            self.assertEqual(payload["summary"]["match_count"], 1)
            match = payload["matches"][0]
            self.assertEqual(match["table"], "messages")
            self.assertEqual(match["column"], "body")
            self.assertEqual(match["rowid"], "")

    def test_source_search_command_streams_large_plain_text_windows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            source_output = Path(tmp_dir) / "source-search-large-log.json"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            log_path = root / "Users" / "alice" / "Logs" / "application.log"
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_path.write_text(("A" * 1_500_000) + "\ncritical evtx marker after first window\n", encoding="utf-8")

            self.assertEqual(main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]), 0)
            self.assertEqual(
                main(
                    [
                        "source-search",
                        str(output_dir),
                        "--path",
                        "Users/alice/Logs/application.log",
                        "-k",
                        "evtx",
                        "--byte-offset",
                        "1000000",
                        "--max-search-bytes",
                        "800000",
                        "--output",
                        str(source_output),
                    ]
                ),
                0,
            )

            payload = json.loads(source_output.read_text(encoding="utf-8"))
            self.assertEqual(payload["summary"]["search_mode"], "bounded-plain-text-stream")
            self.assertTrue(payload["summary"]["plain_text_stream_search"])
            self.assertEqual(payload["summary"]["stream_status"], "searched")
            self.assertEqual(payload["summary"]["byte_offset"], 1_000_000)
            self.assertGreaterEqual(payload["summary"]["bytes_read"], 500_000)
            self.assertGreater(payload["summary"]["next_byte_offset"], payload["summary"]["byte_offset"])
            self.assertEqual(payload["summary"]["match_count"], 1)
            self.assertEqual(payload["matches"][0]["keyword"], "evtx")
            self.assertGreater(payload["matches"][0]["offset"], 1_000_000)
            self.assertIn("byte-window 1000000", payload["matches"][0]["citation"])

    def test_source_read_command_opens_bounded_sqlite_table_locator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            source_output = Path(tmp_dir) / "source-read-sqlite.json"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            db_path = root / "Users" / "alice" / "Databases" / "chat.sqlite"
            with contextlib.closing(sqlite3.connect(db_path)) as connection:
                with connection:
                    connection.execute("CREATE TABLE messages(id INTEGER PRIMARY KEY, sender TEXT, body TEXT)")
                    connection.executemany(
                        "INSERT INTO messages(sender, body) VALUES (?, ?)",
                        [
                            ("alice", "normal hello"),
                            ("bob", "wire transfer password appears here"),
                            ("carol", "later message"),
                        ],
                    )

            self.assertEqual(main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]), 0)
            self.assertEqual(
                main(
                    [
                        "source-read",
                        str(output_dir),
                        "--path",
                        "Users/alice/Databases/chat.sqlite",
                        "--sqlite-table",
                        "messages",
                        "--sqlite-where-column",
                        "body",
                        "--sqlite-where-contains",
                        "password",
                        "--sqlite-limit",
                        "5",
                        "--hash",
                        "--output",
                        str(source_output),
                        "--json",
                    ]
                ),
                0,
            )

            payload = json.loads(source_output.read_text(encoding="utf-8"))
            preview = payload["preview"]
            self.assertEqual(preview["preview_type"], "sqlite-table")
            self.assertEqual(preview["table"], "messages")
            self.assertEqual(preview["row_count"], 1)
            self.assertEqual(preview["total_matching_rows"], 1)
            self.assertEqual(preview["rows"][0]["values"]["sender"], "bob")
            self.assertIn("password", preview["rows"][0]["values"]["body"])
            self.assertEqual(payload["source_locator"]["locator_type"], "sqlite-table-page")
            self.assertEqual(len(preview["sqlite_table_locator_manifest_hash"]), 64)
            self.assertIn("sha256", payload["hashes"])
            citation = payload["source_citation_package"]
            self.assertIn("sqlite table messages", citation["citation_text"])
            self.assertIn("password", citation["snippet"])
            self.assertEqual(citation["source_locator"]["locator_type"], "sqlite-table-page")

    def test_source_read_command_rejects_paths_outside_analysis_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            source_output = Path(tmp_dir) / "source-read.json"
            outside = Path(tmp_dir) / "outside.txt"
            root.mkdir(parents=True, exist_ok=True)
            outside.write_text("outside evidence root", encoding="utf-8")
            build_run_fixture(root)

            self.assertEqual(main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]), 0)
            with self.assertRaises(SystemExit):
                main(
                    [
                        "source-read",
                        str(output_dir),
                        "--path",
                        str(outside),
                        "--output",
                        str(source_output),
                    ]
                )

    def test_hacking_run_surfaces_windows_forensic_artifacts_in_search_and_timeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            search_output = Path(tmp_dir) / "search.json"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)

            self.assertEqual(main(["run", str(root), "--mode", "hacking", "--output-dir", str(output_dir)]), 0)

            summary_payload: dict[str, Any] = json.loads(
                (output_dir / "rapidtriage-run-summary.json").read_text(encoding="utf-8")
            )
            for kind in (
                "email",
                "cloud-export",
                "mobile-export",
                "kakaotalk-windows",
                "android-apk",
                "media-image",
                "memory-volatility",
                "eventlog",
                "windows-os-account",
                "windows-execution",
                "windows-registry",
                "windows-shellbags",
                "windows-prefetch",
                "windows-filesystem",
            ):
                self.assertIn(kind, summary_payload["summary"]["artifacts"])
                self.assertIn(f"artifacts_{kind}", summary_payload["outputs"])
                self.assertTrue(Path(summary_payload["outputs"][f"artifacts_{kind}"]).is_file())

            self.assertGreaterEqual(
                summary_payload["summary"]["artifacts"]["eventlog"]["artifact_count"],
                1,
            )
            self.assertGreaterEqual(
                summary_payload["summary"]["artifacts"]["windows-execution"]["artifact_count"],
                1,
            )
            self.assertGreaterEqual(
                summary_payload["summary"]["artifacts"]["windows-prefetch"]["artifact_count"],
                1,
            )
            self.assertGreaterEqual(
                summary_payload["summary"]["artifacts"]["windows-filesystem"]["artifact_count"],
                1,
            )

            timeline_payload: dict[str, Any] = json.loads(
                (output_dir / "rapidtriage-timeline.json").read_text(encoding="utf-8")
            )
            timeline_text = json.dumps(timeline_payload, ensure_ascii=False)
            self.assertIn("eventlog-event", timeline_text)
            self.assertIn("powershell-history-command", timeline_text)
            self.assertIn("prefetch-file", timeline_text)
            self.assertIn("mft-record", timeline_text)
            # Parser-quality r1: shellbag-native-candidate is gone (W2: shellbag-entry
            # rows carry their own timestamp contract; this fixture's hives yield
            # only shellbag-hive-summary rows, which are not timeline events).
            self.assertNotIn("artifact-shellbag-native-candidate", timeline_text)

            self.assertEqual(
                main(["search", str(output_dir), "-k", "powershell", "--no-ocr", "--output", str(search_output)]),
                0,
            )
            search_payload = json.loads(search_output.read_text(encoding="utf-8"))
            sources = {match["source"] for match in search_payload["matches"]}
            self.assertIn("artifacts", sources)
            self.assertIn("timeline", sources)
            self.assertIn("powershell", search_payload["summary"]["keyword_counts"])

    def test_hacking_run_includes_broad_forensic_artifact_collectors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            search_output = Path(tmp_dir) / "search.json"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            self.add_broad_artifact_fixture(root)

            self.assertEqual(main(["run", str(root), "--mode", "hacking", "--output-dir", str(output_dir)]), 0)

            summary_payload: dict[str, Any] = json.loads(
                (output_dir / "rapidtriage-run-summary.json").read_text(encoding="utf-8")
            )
            expected = {
                "email": 1,
                "cloud-export": 1,
                "mobile-export": 1,
                "media-image": 1,
                "memory-volatility": 1,
            }
            for kind, minimum_count in expected.items():
                with self.subTest(kind=kind):
                    self.assertIn(kind, summary_payload["summary"]["artifacts"])
                    self.assertIn(f"artifacts_{kind}", summary_payload["outputs"])
                    self.assertTrue(Path(summary_payload["outputs"][f"artifacts_{kind}"]).is_file())
                    self.assertGreaterEqual(
                        summary_payload["summary"]["artifacts"][kind]["artifact_count"],
                        minimum_count,
                    )
            self.assertIn("kakaotalk-windows", summary_payload["summary"]["artifacts"])
            self.assertIn("android-apk", summary_payload["summary"]["artifacts"])

            self.assertEqual(
                main(
                    [
                        "search",
                        str(output_dir),
                        "-k",
                        "ChatGPT",
                        "-k",
                        "mobile",
                        "-k",
                        "token",
                        "--no-ocr",
                        "--output",
                        str(search_output),
                    ]
                ),
                0,
            )
            search_payload = json.loads(search_output.read_text(encoding="utf-8"))
            self.assertIn("artifacts", {match["source"] for match in search_payload["matches"]})
            self.assertGreaterEqual(search_payload["summary"]["keyword_counts"]["chatgpt"], 1)
            self.assertGreaterEqual(search_payload["summary"]["keyword_counts"]["mobile"], 1)
            self.assertGreaterEqual(search_payload["summary"]["keyword_counts"]["token"], 1)

    def add_broad_artifact_fixture(self, root: Path) -> None:
        mail_dir = root / "Users" / "alice" / "Mail"
        mail_dir.mkdir(parents=True, exist_ok=True)
        (mail_dir / "case-message.eml").write_text(
            "From: alice@example.com\n"
            "To: bob@example.com\n"
            "Subject: cloud invoice\n\n"
            "Please review the invoice and password reset.",
            encoding="utf-8",
        )

        cloud_dir = root / "Users" / "alice" / "Cloud" / "Takeout"
        cloud_dir.mkdir(parents=True, exist_ok=True)
        # Export-root signature for the Google Takeout fixture.
        (cloud_dir / "archive_browser.html").write_text("<html>Takeout</html>", encoding="utf-8")
        (cloud_dir / "google-activity.json").write_text(
            '[{"title":"Visited ChatGPT","time":"2024-05-01T10:00:00Z","products":["Search"]}]',
            encoding="utf-8",
        )

        mobile_dir = root / "Users" / "alice" / "Mobile"
        mobile_dir.mkdir(parents=True, exist_ok=True)
        # Acquisition-root signature for the Cellebrite UFED fixture.
        (mobile_dir / "Phone.ufd").write_text("[General]\nVersion=7.66\n", encoding="utf-8")
        (mobile_dir / "messages.csv").write_text(
            "service,chat_id,sender,text,timestamp\n"
            "WhatsApp,room1,Alice,hello from mobile chat,2024-05-01T11:00:00Z\n",
            encoding="utf-8",
        )

        pictures_dir = root / "Users" / "alice" / "Pictures"
        pictures_dir.mkdir(parents=True, exist_ok=True)
        (pictures_dir / "photo.jpg").write_bytes(b"\xff\xd8\xff" + b"\x00" * 128)

        memory_dir = root / "Memory"
        memory_dir.mkdir(parents=True, exist_ok=True)
        (memory_dir / "sample.dmp").write_bytes(b"MEMORY powershell cmd.exe 192.168.1.5 password token")

    def assert_run_mode_outputs(self, mode: str) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)

            exit_code = main(
                ["run", str(root), "--mode", mode, "--output-dir", str(output_dir), "--extract"]
            )

            self.assertEqual(exit_code, 0)
            self.assertTrue(output_dir.is_dir())

            manifest_path = output_dir / "rapidtriage-manifest.json"
            docs_path = output_dir / "rapidtriage-docs.json"
            files_path = output_dir / "rapidtriage-files.json"
            docs_extract_manifest_path = output_dir / "docs-extract" / "rapidtriage-extract-manifest.json"
            files_extract_manifest_path = output_dir / "files-extract" / "rapidtriage-extract-manifest.json"
            timeline_path = output_dir / "rapidtriage-timeline.json"
            timeline_report_path = output_dir / "rapidtriage-timeline-report.md"
            indicators_path = output_dir / "rapidtriage-indicators.json"
            summary_path = output_dir / "rapidtriage-run-summary.json"
            report_path = output_dir / "rapidtriage-run-report.md"
            artifact_paths = {
                path.name: path
                for path in (output_dir / "artifacts").glob("rapidtriage-artifacts-*.json")
            }

            expected_output_paths = [
                manifest_path,
                docs_path,
                files_path,
                docs_extract_manifest_path,
                files_extract_manifest_path,
                timeline_path,
                timeline_report_path,
                indicators_path,
                summary_path,
                report_path,
            ]
            for path in expected_output_paths:
                self.assertTrue(path.is_file(), f"missing expected output: {path}")

            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            provider_names = {provider["name"] for provider in manifest["providers"]}
            self.assertIn("windows-browser-artifacts", provider_names)
            self.assertIn("windows-recent-files", provider_names)

            docs_payload = json.loads(docs_path.read_text(encoding="utf-8"))
            files_payload = json.loads(files_path.read_text(encoding="utf-8"))
            docs_extract_payload = json.loads(docs_extract_manifest_path.read_text(encoding="utf-8"))
            files_extract_payload = json.loads(files_extract_manifest_path.read_text(encoding="utf-8"))
            summary_payload: dict[str, Any] = json.loads(summary_path.read_text(encoding="utf-8"))
            timeline_payload: dict[str, Any] = json.loads(timeline_path.read_text(encoding="utf-8"))
            indicators_payload: dict[str, Any] = json.loads(indicators_path.read_text(encoding="utf-8"))

            min_file_candidates = {"fraud": 4, "hacking": 3, "seizure": 4, "recovery": 3}[mode]
            min_doc_matches = {"fraud": 1, "hacking": 1, "seizure": 1, "recovery": 1}[mode]

            self.assertGreaterEqual(files_payload["summary"]["candidate_count"], min_file_candidates)
            self.assertGreaterEqual(docs_payload["summary"]["candidate_count"], 1)
            self.assertGreaterEqual(docs_payload["summary"]["match_count"], min_doc_matches)
            self.assertGreaterEqual(docs_extract_payload["summary"]["selected_count"], 1)
            self.assertGreaterEqual(docs_extract_payload["summary"]["extracted_count"], 1)
            self.assertGreaterEqual(files_extract_payload["summary"]["selected_count"], 1)
            self.assertGreaterEqual(files_extract_payload["summary"]["extracted_count"], 1)
            for extract_payload in (docs_extract_payload, files_extract_payload):
                for entry in extract_payload["entries"]:
                    self.assertTrue(Path(entry["extracted_path"]).is_file())
                    self.assertTrue(Path(entry["extracted_path"]).is_relative_to(output_dir.resolve()))

            self.assertEqual(summary_payload["mode"], mode)
            self.assertEqual(summary_payload["command"], "run")
            self.assertEqual(Path(summary_payload["outputs"]["manifest"]).resolve(), manifest_path.resolve())
            self.assertEqual(Path(summary_payload["outputs"]["docs"]).resolve(), docs_path.resolve())
            self.assertEqual(Path(summary_payload["outputs"]["files"]).resolve(), files_path.resolve())
            self.assertEqual(
                Path(summary_payload["outputs"]["docs_extract_manifest"]).resolve(),
                docs_extract_manifest_path.resolve(),
            )
            self.assertEqual(
                Path(summary_payload["outputs"]["files_extract_manifest"]).resolve(),
                files_extract_manifest_path.resolve(),
            )
            self.assertEqual(Path(summary_payload["outputs"]["timeline"]).resolve(), timeline_path.resolve())
            self.assertEqual(Path(summary_payload["outputs"]["timeline_report"]).resolve(), timeline_report_path.resolve())
            self.assertEqual(Path(summary_payload["outputs"]["indicators"]).resolve(), indicators_path.resolve())
            self.assertEqual(Path(summary_payload["outputs"]["summary"]).resolve(), summary_path.resolve())
            self.assertEqual(Path(summary_payload["outputs"]["report"]).resolve(), report_path.resolve())
            self.assertGreaterEqual(summary_payload["summary"]["timeline_event_count"], 1)
            counts = summary_payload["summary"]["counts"]
            self.assertEqual(counts["outputs"], len(summary_payload["outputs"]))
            # parser-quality r3: only warning/failed items are issues; notices are counted apart.
            warning_levels = [str(item.get("level")) for item in summary_payload["processing"]["warnings"]]
            step_warnings = sum(1 for level in warning_levels if level in ("warning", "failed"))
            self.assertEqual(
                counts["validation_issues"],
                step_warnings + sum(int(step.get("parser_error_count") or 0) for step in summary_payload["steps"]),
            )
            self.assertEqual(counts["validation_issue_breakdown"]["step_warnings"], step_warnings)
            self.assertEqual(counts["validation_notices"], warning_levels.count("notice"))
            self.assertEqual(
                counts["docs"], summary_payload["summary"]["document_match_count"]
            )
            self.assertEqual(
                counts["files"], summary_payload["summary"]["file_candidate_count"]
            )
            self.assertEqual(
                counts["timeline_events"], summary_payload["summary"]["timeline_event_count"]
            )
            self.assertEqual(counts["review_items"], 0)
            self.assertIn("indicators", counts)
            self.assertIn("artifacts", counts)
            self.assertIn("silent_failure_detection", summary_payload)
            self.assertIn("silent_failure_risk", summary_payload["summary"])
            self.assertIn("silent-failure-detector", {step["name"] for step in summary_payload["steps"]})
            self.assertGreaterEqual(timeline_payload["summary"]["event_count"], 1)
            self.assertIn("recent_file_candidates", summary_payload["highlights"])
            self.assertIn("large_file_candidates", summary_payload["highlights"])

            if mode == "recovery":
                self.assertIn("recent-files", summary_payload["summary"]["artifacts"])
                self.assertIn("windows-os-account", summary_payload["summary"]["artifacts"])
                self.assertIn("eventlog", summary_payload["summary"]["artifacts"])
                self.assertIn("windows-registry", summary_payload["summary"]["artifacts"])
                self.assertIn("windows-shellbags", summary_payload["summary"]["artifacts"])
                self.assertIn("windows-prefetch", summary_payload["summary"]["artifacts"])
                self.assertIn("windows-filesystem", summary_payload["summary"]["artifacts"])
                self.assertIn("images", files_payload["summary"]["category_counts"])
            else:
                self.assertIn("browser", summary_payload["summary"]["artifacts"])
                self.assertIn("recent-files", summary_payload["summary"]["artifacts"])
                self.assertIn("email", summary_payload["summary"]["artifacts"])
                self.assertIn("cloud-export", summary_payload["summary"]["artifacts"])
                self.assertIn("mobile-export", summary_payload["summary"]["artifacts"])
                self.assertIn("kakaotalk-windows", summary_payload["summary"]["artifacts"])
                self.assertIn("android-apk", summary_payload["summary"]["artifacts"])
                self.assertIn("media-image", summary_payload["summary"]["artifacts"])
                self.assertIn("memory-volatility", summary_payload["summary"]["artifacts"])
                self.assertIn("windows-os-account", summary_payload["summary"]["artifacts"])
                self.assertIn("eventlog", summary_payload["summary"]["artifacts"])
                self.assertIn("windows-execution", summary_payload["summary"]["artifacts"])
                self.assertIn("windows-registry", summary_payload["summary"]["artifacts"])
                self.assertIn("windows-shellbags", summary_payload["summary"]["artifacts"])
                self.assertIn("windows-prefetch", summary_payload["summary"]["artifacts"])
                self.assertIn("windows-filesystem", summary_payload["summary"]["artifacts"])
            for artifact_path in artifact_paths.values():
                self.assertTrue(artifact_path.is_file())

            report_text = report_path.read_text(encoding="utf-8")
            self.assertEqual(
                build_run_report(
                    summary_payload,
                    docs_payload=docs_payload,
                    docs_extract_payload=docs_extract_payload,
                    files_extract_payload=files_extract_payload,
                    timeline_payload=timeline_payload,
                    indicators_payload=indicators_payload,
                ),
                report_text,
            )
            self.assertNotIn("수집된 행 없음", report_text)
            headings = [line for line in report_text.splitlines() if line.startswith("#")]
            names = {re.sub(r"^#+ (?:부록 )?(?:\d+\. )?", "", line) for line in headings}
            for name in ("요약", "결과에 영향을 주는 것", "찾은 자료", "먼저 볼 항목", "추출한 파일", "처리 설정", "파일 위치"):
                self.assertIn(name, names)
            self.assertEqual([line for line in headings if not re.search("[가-힣]", line)], [])

    def test_columnar_store_sidecar_writes_parquet_and_registers_outputs(self) -> None:
        from rapidtriage.core.columnar_store import columnar_capabilities

        capabilities = columnar_capabilities()
        if not capabilities.get("parquet_write_available"):
            self.skipTest("pyarrow from the columnar extra is not installed; the written path needs it")
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-output"
            build_run_fixture(root)

            payload = run_triage_mode(
                root,
                mode="hacking",
                output_dir=output_dir,
                read_only=True,
                overwrite=True,
                columnar_store=True,
            )

            sidecar_path = output_dir / "rapidtriage-columnar-artifacts-sidecar.json"
            self.assertTrue(sidecar_path.is_file())
            sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
            self.assertEqual(sidecar["profile_version"], "columnar-artifacts-sidecar-manifest-v1")
            self.assertEqual(sidecar["status"], "written")
            self.assertGreater(sidecar["record_count"], 0)
            self.assertIn("columnar_artifacts", payload["outputs"])
            self.assertIn("columnar_artifacts_jsonl", payload["outputs"])
            self.assertTrue(Path(str(payload["outputs"]["columnar_artifacts"])).is_file())
            jsonl_manifest_path = output_dir / "rapidtriage-artifacts-records.jsonl.manifest.json"
            self.assertTrue(jsonl_manifest_path.is_file())
            summary = json.loads((output_dir / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
            self.assertIn("columnar_artifacts", summary["outputs"])
            self.assertIn("columnar_artifacts_jsonl", summary["outputs"])

    def test_columnar_store_sidecar_is_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-output"
            build_run_fixture(root)

            payload = run_triage_mode(
                root,
                mode="hacking",
                output_dir=output_dir,
                read_only=True,
                overwrite=True,
            )

            self.assertNotIn("rapidtriage-columnar-artifacts-sidecar.json", [
                path.name for path in output_dir.iterdir() if path.is_file()
            ])
            self.assertNotIn("columnar_artifacts", payload["outputs"])
            self.assertNotIn("columnar_artifacts_jsonl", payload["outputs"])

    def test_columnar_store_sidecar_skips_when_dependency_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-output"
            build_run_fixture(root)
            import rapidtriage.core.run as run_module

            original = run_module.columnar_sidecar.convert_jsonl_to_parquet

            def unavailable(*, input_jsonl, output_parquet, row_group_size=100_000):
                raise run_module.columnar_sidecar.ColumnarStoreUnavailable("pyarrow is not installed")

            run_module.columnar_sidecar.convert_jsonl_to_parquet = unavailable
            try:
                payload = run_triage_mode(
                    root,
                    mode="hacking",
                    output_dir=output_dir,
                    read_only=True,
                    overwrite=True,
                    columnar_store=True,
                )
            finally:
                run_module.columnar_sidecar.convert_jsonl_to_parquet = original

            sidecar = json.loads(
                (output_dir / "rapidtriage-columnar-artifacts-sidecar.json").read_text(encoding="utf-8")
            )
            self.assertEqual(sidecar["status"], "skipped")
            self.assertIn("columnar-dependency-unavailable", str(sidecar["reason"]))
            self.assertIn("install_hint", sidecar)
            self.assertNotIn("columnar_artifacts", payload["outputs"])


if __name__ == "__main__":
    unittest.main()

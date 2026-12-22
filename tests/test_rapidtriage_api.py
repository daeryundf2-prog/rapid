from __future__ import annotations

import hashlib
import io
import json
import os
import plistlib
import sqlite3
import struct
import tempfile
import threading
import unittest
import wave
import zipfile
import zlib
from datetime import datetime
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

HAS_FASTAPI = True
try:
    from fastapi.testclient import TestClient
except ModuleNotFoundError as exc:
    if exc.name == "fastapi":
        HAS_FASTAPI = False
    else:
        raise

if HAS_FASTAPI:
    from rapidtriage.api.app import (
        build_email_conversation_trusted_diff,
        build_hex_viewer_trusted_diff,
        build_large_sqlite_fts_trusted_diff,
        build_media_transcript_trusted_diff,
        build_pagination_cursor_manifest,
        build_pagination_cursor_report_grade_validation_plan,
        build_pagination_trusted_diff,
        build_preview_sandbox_trusted_diff,
        build_run_validation_diff_inventory,
        build_run_validation_package,
        build_source_preview,
        build_source_search,
        build_sqlite_viewer_trusted_diff,
        build_ui_virtualization_manifest,
        build_ui_virtualization_report_grade_validation_plan,
        build_ui_virtualization_trusted_diff,
        build_xml_preview,
        create_app,
        email_viewer_core_accuracy_gates,
        encode_source_search_file_resume_token,
        encode_source_search_resume_token,
        hex_viewer_core_accuracy_gates,
        large_sqlite_fts_core_accuracy_gates,
        media_viewer_core_accuracy_gates,
        pagination_core_accuracy_gates,
        preview_sandbox_core_accuracy_gates,
        sqlite_viewer_core_accuracy_gates,
        sqlite_wal_sidecar_info,
        ui_virtualization_core_accuracy_gates,
    )
    from rapidtriage.api.app.models import CaseDbReportExportRequest
from rapidtriage.cli import build_web_parser
from rapidtriage.core.crash import write_crash_report
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.keyword_packs import (
    build_keyword_pack_trusted_diff,
    keyword_pack_core_accuracy_gates,
)
from rapidtriage.core.large_case_controls import build_large_case_resilience_contract
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.submission import REPORT_MAX_ITEMS
from tests.schema_validation import validate
from tests.test_rapidtriage_run import build_run_fixture
from tests.windows_artifact_fixtures import build_windows_artifact_fixture

REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_API_TOKEN = "rapidtriage-test-token"


def hash_file(path: Path, algorithm: str) -> str:
    hasher = hashlib.new(algorithm)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def api_test_client(store: RunJobStore | None = None, case_db_roots=None):
    return TestClient(
        create_app(store or RunJobStore(), auth_token=TEST_API_TOKEN, case_db_roots=case_db_roots),
        headers={"X-RapidTriage-Token": TEST_API_TOKEN},
    )


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class RapidTriageApiTests(unittest.TestCase):
    def test_legacy_regex_search_rejects_catastrophic_patterns_with_400(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run_dir = Path(temp)
            evidence = run_dir / "notes.txt"
            evidence.write_text("a" * 18 + "! PowerShell", encoding="utf-8")
            docs_path = run_dir / "rapidtriage-docs.json"
            docs_path.write_text(json.dumps({"candidates": [{"path": str(evidence), "kind": "txt"}], "results": []}), encoding="utf-8")
            (run_dir / "rapidtriage-run-summary.json").write_text(
                json.dumps({"output_dir": str(run_dir), "outputs": {"docs": str(docs_path)}}), encoding="utf-8"
            )
            store = RunJobStore()
            run_id = store.import_completed_run(run_dir).run_id
            client = api_test_client(store)
            params = {"ocr": "false", "analysis": "false", "search_mode": "regex"}
            rejected = client.get(f"/api/runs/{run_id}/search", params={**params, "keyword": r"(a+)+$"})
            self.assertEqual(rejected.status_code, 400, rejected.text)
            self.assertIn("정규식이 너무 복잡합니다", rejected.json()["detail"])
            benign = client.get(f"/api/runs/{run_id}/search", params={**params, "keyword": r"power[s]hell"})
            self.assertEqual(benign.status_code, 200, benign.text)
            self.assertEqual(benign.json()["summary"]["match_count"], 1)

    def test_source_search_finds_sqlite_hits_after_legacy_5000_row_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            db_path = Path(temp) / "large.db"
            connection = sqlite3.connect(db_path)
            try:
                connection.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)")
                connection.executemany(
                    "INSERT INTO notes(body) VALUES (?)",
                    [(f"ordinary row {index}",) for index in range(6000)] + [("needle after legacy boundary",)],
                )
                connection.commit()
            finally:
                connection.close()

            payload = build_source_search(db_path, ["needle"], limit=10, context=40)

        self.assertEqual(payload["summary"]["match_count"], 1)
        self.assertEqual(payload["matches"][0]["row_number"], 6001)
        self.assertEqual(payload["summary"]["sqlite_scanned_row_count"], 6001)
        self.assertEqual(payload["summary"]["sqlite_row_scan_limit"], 100_000)
        self.assertTrue(payload["summary"]["sqlite_full_cursor_scan"])
        self.assertFalse(payload["summary"]["sqlite_scan_truncated"])
        self.assertEqual(payload["source_search_profile"]["qc_prep_item_number"], 56)
        self.assertEqual(
            payload["source_search_full_cursor_contract"]["profile_version"],
            "source-search-full-cursor-scan-contract-v1",
        )

    def test_source_search_sqlite_result_limit_discloses_resume_state(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            db_path = Path(temp) / "many-hits.db"
            connection = sqlite3.connect(db_path)
            try:
                connection.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)")
                connection.executemany("INSERT INTO notes(body) VALUES (?)", [("needle",) for _ in range(5)])
                connection.commit()
            finally:
                connection.close()

            payload = build_source_search(db_path, ["needle"], limit=2, context=10)
            resume_token = payload["summary"]["sqlite_resume_token"]
            resumed = build_source_search(db_path, ["needle"], limit=2, context=10, sqlite_resume_token=resume_token)

        self.assertEqual(payload["summary"]["match_count"], 2)
        self.assertTrue(payload["summary"]["sqlite_result_limit_reached"])
        self.assertEqual(payload["summary"]["sqlite_resume_state"]["reason"], "result-limit")
        self.assertTrue(payload["summary"]["sqlite_resume_token"])
        self.assertEqual(len(payload["summary"]["sqlite_resume_token_hash"]), 64)
        self.assertFalse(payload["summary"]["sqlite_full_cursor_scan"])
        self.assertTrue(payload["truncated"])
        self.assertEqual(resumed["summary"]["match_count"], 2)
        self.assertTrue(resumed["summary"]["sqlite_resume_requested"])
        self.assertEqual([match["row_number"] for match in resumed["matches"]], [3, 4])

    def test_source_search_sqlite_resume_token_requires_next_row_state(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            db_path = Path(temp) / "bad-resume.db"
            connection = sqlite3.connect(db_path)
            try:
                connection.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)")
                connection.execute("INSERT INTO notes(body) VALUES (?)", ("needle",))
                connection.commit()
            finally:
                connection.close()
            token = encode_source_search_resume_token(
                source_path=db_path,
                keywords=["needle"],
                state={"table": "notes", "reason": "bad-test-token"},
            )

            with self.assertRaises(Exception) as raised:
                build_source_search(db_path, ["needle"], sqlite_resume_token=token)

        self.assertEqual(getattr(raised.exception, "status_code", None), 400)
        self.assertEqual(getattr(raised.exception, "detail", ""), "sqlite_resume_token is missing resume state")

    def test_source_search_sqlite_default_row_scan_limit_prevents_full_db_sweep(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            db_path = Path(temp) / "bounded.db"
            connection = sqlite3.connect(db_path)
            try:
                connection.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)")
                connection.executemany("INSERT INTO notes(body) VALUES (?)", [(f"ordinary row {index}",) for index in range(25)])
                connection.commit()
            finally:
                connection.close()

            payload = build_source_search(db_path, ["needle"], limit=10, context=10, sqlite_row_scan_limit=12)

        self.assertEqual(payload["summary"]["match_count"], 0)
        self.assertEqual(payload["summary"]["sqlite_row_scan_limit"], 12)
        self.assertEqual(payload["summary"]["sqlite_scanned_row_count"], 12)
        self.assertTrue(payload["summary"]["sqlite_scan_truncated"])
        self.assertFalse(payload["summary"]["sqlite_full_cursor_scan"])
        self.assertEqual(payload["summary"]["sqlite_resume_state"]["reason"], "sqlite-row-scan-limit")
        self.assertTrue(payload["summary"]["sqlite_resume_token"])
        self.assertTrue(payload["source_search_profile"]["large_data_controls"]["sqlite_resume_token"])
        self.assertTrue(payload["source_search_profile"]["large_data_controls"]["sqlite_scan_truncated"])

    def test_source_search_api_preserves_sqlite_scan_limit_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "evidence"
            run_dir = Path(temp) / "run"
            root.mkdir()
            run_dir.mkdir()
            db_path = root / "bounded-api.db"
            connection = sqlite3.connect(db_path)
            try:
                connection.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)")
                connection.executemany("INSERT INTO notes(body) VALUES (?)", [(f"ordinary row {index}",) for index in range(100_000)])
                connection.execute("INSERT INTO notes(body) VALUES (?)", ("needle after row cap",))
                connection.commit()
            finally:
                connection.close()
            summary_path = run_dir / "rapidtriage-run-summary.json"
            summary_path.write_text(
                json.dumps(
                    {
                        "profile_version": "rapidtriage-run-summary-v1",
                        "mode": "fraud",
                        "root": str(root),
                        "output_dir": str(run_dir),
                        "outputs": {"summary": str(summary_path)},
                    }
                ),
                encoding="utf-8",
            )
            store = RunJobStore()
            job = store.import_completed_run(run_dir)
            client = api_test_client(store)

            response = client.get(
                f"/api/runs/{job.run_id}/source-search",
                params={"path": str(db_path), "keyword": "needle", "limit": 10, "context": 40},
            )
            resume_token = response.json()["summary"]["sqlite_resume_token"]
            resumed_response = client.get(
                f"/api/runs/{job.run_id}/source-search",
                params={
                    "path": str(db_path),
                    "keyword": "needle",
                    "limit": 10,
                    "context": 40,
                    "sqlite_resume_token": resume_token,
                },
            )

        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertEqual(payload["summary"]["match_count"], 0)
        self.assertEqual(payload["summary"]["sqlite_row_scan_limit"], 100_000)
        self.assertEqual(payload["summary"]["sqlite_scanned_row_count"], 100_000)
        self.assertTrue(payload["summary"]["sqlite_scan_truncated"])
        self.assertFalse(payload["summary"]["sqlite_full_cursor_scan"])
        self.assertEqual(payload["summary"]["sqlite_resume_state"]["reason"], "sqlite-row-scan-limit")
        self.assertEqual(
            payload["source_search_full_cursor_contract"]["profile_version"],
            "source-search-full-cursor-scan-contract-v1",
        )
        self.assertEqual(
            payload["source_search_profile"]["large_data_controls"]["sqlite_resume_state"]["reason"],
            "sqlite-row-scan-limit",
        )
        self.assertTrue(payload["summary"]["sqlite_resume_token"])
        self.assertEqual(payload["source_search_profile"]["large_data_controls"]["sqlite_resume_token"], payload["summary"]["sqlite_resume_token"])
        self.assertEqual(resumed_response.status_code, 200, resumed_response.text)
        resumed_payload = resumed_response.json()
        self.assertEqual(resumed_payload["summary"]["match_count"], 1)
        self.assertTrue(resumed_payload["summary"]["sqlite_resume_requested"])
        self.assertEqual(resumed_payload["matches"][0]["row_number"], 100_001)
        self.assertEqual(resumed_payload["matches"][0]["source_viewer_locator"]["offset"], 100_000)

    def test_property_list_preview_decodes_xml_and_binary_key_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "settings.plist"
            for encoding in (plistlib.FMT_XML, plistlib.FMT_BINARY):
                with self.subTest(encoding=encoding):
                    path.write_bytes(plistlib.dumps({"Nested": {"Enabled": True}, "Data": b"\x00\x01"}, fmt=encoding))

                    preview = build_source_preview("run-1", path)

                    self.assertEqual(preview["viewer_metadata"]["source_format"], "plist")
                    self.assertIn('$["Nested"]["Enabled"]: True', preview["text"])
                    self.assertIn('$["Data"]: 이진 데이터 (2바이트)', preview["text"])

    def test_property_list_preview_keeps_shared_binary_container_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "settings.plist"
            shared = [{"Enabled": True}]
            path.write_bytes(plistlib.dumps({"Home": shared, "Work": shared}, fmt=plistlib.FMT_BINARY))

            preview = build_source_preview("run-1", path)

            self.assertFalse(preview["redacted"])
            self.assertIn('$["Home"][0]["Enabled"]: True', preview["text"])
            self.assertIn('$["Work"][0]["Enabled"]: True', preview["text"])

    def test_property_list_preview_labels_dates_as_utc(self) -> None:
        # WHY: plistlib returns naive datetimes that represent UTC; without a label they read as local time.
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "settings.plist"
            for encoding in (plistlib.FMT_XML, plistlib.FMT_BINARY):
                with self.subTest(encoding=encoding):
                    path.write_bytes(plistlib.dumps({"LastLogin": datetime(2025, 5, 27, 1, 51, 29)}, fmt=encoding))

                    preview = build_source_preview("run-1", path)

                    self.assertIn('$["LastLogin"]: 날짜 2025-05-27T01:51:29Z (UTC)', preview["text"])

    def test_property_list_preview_withholds_protected_store_contents(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "Microsoft" / "Credentials" / "settings.plist"
            path.parent.mkdir(parents=True)
            path.write_bytes(plistlib.dumps({"Fixture": 123}, fmt=plistlib.FMT_BINARY))

            preview = build_source_preview("run-1", path)

        self.assertTrue(preview["redacted"])
        self.assertNotIn("Fixture", str(preview["text"]))
        self.assertNotIn("123", str(preview["text"]))

    def test_property_list_preview_handles_invalid_dates_as_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "settings.plist"
            path.write_text('<plist version="1.0"><date>unknown</date></plist>', encoding="utf-8")

            preview = build_source_preview("run-1", path)

        self.assertEqual(preview["preview_type"], "binary")

    def test_property_list_preview_guards_report_limits_and_still_withhold_secrets(self) -> None:
        def bplist(objects: list[bytes], ref_size: int) -> bytes:
            out = bytearray(b"bplist00")
            offsets = []
            for item in objects:
                offsets.append(len(out))
                out += item
            table = len(out)
            for offset in offsets:
                out += struct.pack(">I", offset)
            return bytes(out + b"\x00" * 6 + bytes([4, ref_size]) + struct.pack(">QQQ", len(objects), 0, table))

        def array(refs: list[int]) -> bytes:
            return b"\xaf\x11" + struct.pack(">H", len(refs)) + b"".join(struct.pack(">H", ref) for ref in refs)

        def string(text: str) -> bytes:
            return b"\x5f\x10" + bytes([len(text)]) + text.encode("ascii")

        key = "000011-000022-000033-000044-000055-000066-000077-000088"
        harmless = {
            "cycle": (bplist([b"\xa1\x00"], 1), "cyclic"),
            "shared fan-out": (bplist([array([1] * 2300), array([2] * 2300), b"\x40"], 2), "values"),
            "shared text fan-out": (bplist([array([1] * 2300), array([2] * 2300), string("y" * 55)], 2), "bytes"),
        }
        secret = {
            "cycle holding a key": bplist([b"\xa2\x00\x01", string(key)], 1),
            "shared fan-out of a key": bplist([array([1] * 2300), array([2] * 2300), string(key)], 2),
            "key after a text fan-out": bplist([array([1, 3]), array([2] * 2300), array([4] * 2300), string(key), string("y" * 55)], 2),
            "password split after a fan-out": bplist(
                [array([1, 3]), array([2] * 2300), array([7] * 2300), array([4, 5, 6]), string("<Pass>"), string("QZJQZJ"), string("</Pass>"), b"\x40"], 2,
            ),
        }
        with tempfile.TemporaryDirectory() as temp:
            for name, (data, message) in harmless.items():
                with self.subTest(name):
                    path = Path(temp) / f"{name}.plist"
                    path.write_bytes(data)

                    preview = build_source_preview("run-1", path)

                    self.assertEqual(preview["preview_type"], "binary")
                    self.assertFalse(preview.get("redacted"))
                    self.assertIn(message, str(preview["message"]))
            for name, data in secret.items():
                with self.subTest(name):
                    path = Path(temp) / f"{name}.plist"
                    path.write_bytes(data)

                    preview = build_source_preview("run-1", path)

                    self.assertEqual(preview["preview_type"], "text")
                    self.assertTrue(preview["redacted"])
                    self.assertNotIn("000033", json.dumps(preview))
                    self.assertNotIn("QZJQZJ", json.dumps(preview))

    def test_property_list_guard_never_hands_the_expanded_text_to_the_redactor(self) -> None:
        from rapidtriage.api.app import previews

        def bplist(objects: list[bytes]) -> bytes:
            out = bytearray(b"bplist00")
            offsets = []
            for item in objects:
                offsets.append(len(out))
                out += item
            table = len(out)
            for offset in offsets:
                out += struct.pack(">I", offset)
            return bytes(out + b"\x00" * 6 + bytes([4, 2]) + struct.pack(">QQQ", len(objects), 0, table))

        def array(refs: list[int]) -> bytes:
            return b"\xaf\x11" + struct.pack(">H", len(refs)) + b"".join(struct.pack(">H", ref) for ref in refs)

        redact = previews.redact_document_text
        seen: list[int] = []

        def bounded(path: Path, text: str) -> str:
            seen.append(len(text))
            if len(text) > 64 * 1024:
                raise AssertionError(f"{len(text)} characters of fan-out text handed to the redactor")
            return redact(path, text)

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "open-pass.plist"
            path.write_bytes(bplist([array([1] * 2300), array([2] * 2300), b"\x56<Pass>"]))
            with patch.object(previews, "redact_document_text", bounded):
                preview = previews.build_plist_preview(path)
        self.assertEqual(preview["preview_type"], "binary")
        self.assertIn("bytes", str(preview["message"]))
        self.assertTrue(seen)

    def test_property_list_guard_checks_each_repeated_string_object_once(self) -> None:
        from rapidtriage.api.app import previews

        def bplist(objects: list[bytes]) -> bytes:
            out = bytearray(b"bplist00")
            offsets = []
            for item in objects:
                offsets.append(len(out))
                out += item
            table = len(out)
            for offset in offsets:
                out += struct.pack(">I", offset)
            return bytes(out + b"\x00" * 6 + bytes([4, 2]) + struct.pack(">QQQ", len(objects), 0, table))

        redact = previews.redact_document_text
        seen: list[int] = []

        def bounded(path: Path, text: str) -> str:
            seen.append(len(text))
            if len(text) > 64 * 1024:
                raise AssertionError(f"{len(text)} characters of repeated-reference text handed to the redactor")
            return redact(path, text)

        # WHY: 2,300 references to one 3,000-byte string trip the text guard; the once-per-object evidence
        # check must not rebuild the 6.9 M characters those references expand to.
        flat = b"\xaf\x11" + struct.pack(">H", 2300) + struct.pack(">H", 1) * 2300
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "repeated.plist"
            path.write_bytes(bplist([flat, b"\x5f\x11" + struct.pack(">H", 3000) + b"y" * 3000]))
            with patch.object(previews, "redact_document_text", bounded):
                preview = previews.build_plist_preview(path)
        self.assertEqual(preview["preview_type"], "binary")
        self.assertIn("bytes", str(preview["message"]))
        self.assertTrue(seen)

    def test_property_list_parse_failure_message_never_quotes_decoded_evidence(self) -> None:
        key = "-".join(["110011"] * 8)
        head = '<?xml version="1.0"?><plist version="1.0">'
        cases = {
            "integer split by a comment": f"{head}<integer>{key[:27]}<!---->{key[27:]}</integer></plist>",
            "real split by a comment": f"{head}<real>{key[:27]}<!---->{key[27:]}</real></plist>",
            "dangling key split by a comment": f"{head}<dict><key>{key[:27]}<!---->{key[27:]}</key></dict></plist>",
            "integer behind a character reference": f"{head}<integer>&#49;{key[1:]}</integer></plist>",
            "escaped password element": f"{head}<dict><key>&lt;Pass&gt;hunter2&lt;/Pass&gt;</key></dict></plist>",
        }
        with tempfile.TemporaryDirectory() as temp:
            for name, document in cases.items():
                with self.subTest(name):
                    path = Path(temp) / "settings.plist"
                    path.write_text(document, encoding="utf-8")

                    preview = build_source_preview("run-1", path)

                    self.assertEqual(preview["preview_type"], "binary")
                    self.assertIn("parse failed", str(preview["message"]))
                    self.assertNotIn("110011", json.dumps(preview))
                    self.assertNotIn("hunter2", json.dumps(preview))

    def test_property_list_secret_check_reads_each_key_before_its_value(self) -> None:
        def bplist(objects: list[bytes]) -> bytes:
            out = bytearray(b"bplist00")
            offsets = []
            for item in objects:
                offsets.append(len(out))
                out += item
            table = len(out)
            for offset in offsets:
                out += struct.pack(">I", offset)
            return bytes(out + b"\x00" * 6 + bytes([4, 2]) + struct.pack(">QQQ", len(objects), 0, table))

        def array(refs: list[int]) -> bytes:
            return b"\xaf\x11" + struct.pack(">H", len(refs)) + b"".join(struct.pack(">H", ref) for ref in refs)

        def string(text: str) -> bytes:
            return b"\x5f\x10" + bytes([len(text)]) + text.encode("ascii")

        pair = {"<Pass>": "QZJQZJ</Pass>"}
        plists = {
            "dictionary": plistlib.dumps(pair, fmt=plistlib.FMT_BINARY),
            "dictionary after a fan-out": bplist(
                [array([1, 3]), array([2] * 2300), array([6] * 2300), b"\xd1\x00\x04\x00\x05", string("<Pass>"), string("QZJQZJ</Pass>"), b"\x40"],
            ),
        }
        with tempfile.TemporaryDirectory() as temp:
            for name, data in plists.items():
                with self.subTest(name):
                    path = Path(temp) / f"{name}.plist"
                    path.write_bytes(data)

                    preview = build_source_preview("run-1", path)

                    self.assertTrue(preview["redacted"])
                    self.assertNotIn("QZJQZJ", json.dumps(preview))

    def test_property_list_secret_split_across_two_values_of_one_dictionary_is_withheld(self) -> None:
        groups = ["000011", "000022", "000033", "000044", "000055", "000066", "000077", "000088"]
        pair = {"a": "-".join(groups[:4]), "b": "-".join(groups[4:])}
        with tempfile.TemporaryDirectory() as temp:
            for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
                with self.subTest(fmt.name):
                    path = Path(temp) / f"{fmt.name}.plist"
                    path.write_bytes(plistlib.dumps(pair, fmt=fmt))

                    preview = build_source_preview("run-1", path)

                    self.assertTrue(preview["redacted"])
                    self.assertNotIn("000044", json.dumps(preview))

    def test_jsonl_preview_keeps_physical_line_numbers_and_discloses_invalid_records(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "events.jsonl"
            path.write_text('{"event":"ok\u2028still one line"}\nnot-json\n\n{"duration":3}\n', encoding="utf-8")

            preview = build_source_preview("run-1", path)

        self.assertEqual(preview["json"]["line_info"], {
            "records": [{"line": 1, "keys": ["event"]}, {"line": 4, "keys": ["duration"]}],
            "invalid_count": 1,
            "invalid_lines": [2],
        })

    def test_redacted_jsonl_preview_stays_structured_without_source_line_numbers(self) -> None:
        # WHY: Masking a multiline PEM block shifts JSONL line numbers away from those of the source records.
        pem = "-----BEGIN RSA PRIVATE KEY-----\n" + "QUJD" * 20 + "\n-----END RSA PRIVATE KEY-----"
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "events.jsonl"
            path.write_text(f'{{"event":"ok"}}\n{pem}\nnot-json\n{{"duration":3}}\n', encoding="utf-8")

            preview = build_source_preview("run-1", path)

        self.assertEqual(preview["preview_type"], "json")
        self.assertTrue(preview["redacted"])
        self.assertEqual(preview["viewer_metadata"]["strategy"], "redacted-jsonl-text")
        self.assertNotIn("QUJD" * 20, json.dumps(preview))
        self.assertEqual(preview["json"]["line_info"], {"invalid_count": preview["json"]["summary"]["error_count"]})
        summary = preview["json"]["summary"]
        self.assertTrue(summary["rows"])
        self.assertTrue(all(set(item) == {"value"} for item in summary["rows"]))
        self.assertTrue(all("line" not in item for item in summary["errors"]))

    def test_source_preview_opens_zip_entry_locator_without_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "evidence"
            run_dir = Path(temp) / "run"
            export_dir = root / "Users" / "alice" / "Documents"
            export_dir.mkdir(parents=True)
            run_dir.mkdir()
            archive_path = export_dir / "ChatGPT-export.zip"
            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(
                    "conversations.json",
                    json.dumps(
                        [
                            {
                                "title": "Forensic review",
                                "mapping": {
                                    "1": {"message": {"author": {"role": "user"}, "content": {"parts": ["find evtx"]}}},
                                    "2": {
                                        "message": {
                                            "author": {"role": "assistant"},
                                            "content": {"parts": ["open source viewer"]},
                                        }
                                    },
                                },
                            }
                        ],
                        ensure_ascii=False,
                    ),
                )
            summary_path = run_dir / "rapidtriage-run-summary.json"
            summary_path.write_text(
                json.dumps(
                    {
                        "profile_version": "rapidtriage-run-summary-v1",
                        "mode": "fraud",
                        "root": str(root),
                        "output_dir": str(run_dir),
                        "source": {"type": "folder", "source_path": str(root), "analysis_root": str(root)},
                        "outputs": {"summary": str(summary_path)},
                    }
                ),
                encoding="utf-8",
            )
            store = RunJobStore()
            job = store.import_completed_run(run_dir)
            client = api_test_client(store)

            response = client.get(
                f"/api/runs/{job.run_id}/source-preview",
                params={"path": "Users/alice/Documents/ChatGPT-export.zip::conversations.json"},
            )
            self.assertEqual(response.status_code, 200, response.text)
            payload = response.json()
            self.assertEqual(payload["preview_type"], "json")
            self.assertEqual(payload["archive_entry"]["archive_entry_name"], "conversations.json")
            self.assertEqual(payload["viewer_metadata"]["container_type"], "zip")
            self.assertEqual(payload["viewer_metadata"]["parser"], "rapidtriage.source-viewer.zip-entry-json")
            self.assertEqual(payload["zip_entry"]["core_accuracy_gates"]["component"], "source-read-zip-entry-locator")
            self.assertEqual(payload["source_locator"]["locator_type"], "zip-entry-text-preview")
            self.assertIn("find evtx", payload["text"])
            self.assertIn("hash=true", payload["metadata_url"])
            self.assertIn("source-search", payload["search_url"])
            download_query = parse_qs(urlparse(payload["download_url"]).query)
            self.assertEqual(Path(download_query["path"][0]).resolve(), archive_path.resolve())
            self.assertIn("Archive completeness", " ".join(payload["viewer_limitations"]))
            self.assertEqual(
                {action["id"] for action in payload["viewer_actions"]},
                {"download-container", "hash-container", "search-current-entry", "pin-compare", "save-review"},
            )
            search_response = client.get(
                f"/api/runs/{job.run_id}/source-search",
                params={"path": "Users/alice/Documents/ChatGPT-export.zip::conversations.json", "keyword": "evtx"},
            )
            self.assertEqual(search_response.status_code, 200, search_response.text)
            search_payload = search_response.json()
            self.assertTrue(search_payload["path"].endswith("ChatGPT-export.zip::conversations.json"))
            self.assertEqual(search_payload["summary"]["zip_entry_search"], True)
            self.assertEqual(search_payload["summary"]["match_count"], 1)
            self.assertEqual(search_payload["matches"][0]["source_name"], "conversations.json")
            self.assertEqual(search_payload["matches"][0]["archive_entry"]["archive_entry_name"], "conversations.json")
            self.assertIn("ChatGPT-export.zip::conversations.json", search_payload["matches"][0]["citation"])

            traversal_response = client.get(
                f"/api/runs/{job.run_id}/source-preview",
                params={"path": "Users/alice/Documents/ChatGPT-export.zip::../secret.json"},
            )
            self.assertEqual(traversal_response.status_code, 400)
            self.assertIn("must not contain parent traversal", traversal_response.json()["detail"])

    def test_source_search_large_file_emits_resume_token_and_continues(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            log_path = Path(temp) / "huge.log"
            log_path.write_bytes(b"header\n" + (b"x" * 44) + b"needle-after-window\n")

            payload = build_source_search(log_path, ["needle"], limit=10, context=10, max_plain_text_bytes=32)
            resume_token = payload["summary"]["file_resume_token"]
            resumed = build_source_search(
                log_path,
                ["needle"],
                limit=10,
                context=10,
                max_plain_text_bytes=32,
                file_resume_token=resume_token,
            )

        self.assertEqual(payload["summary"]["match_count"], 0)
        self.assertEqual(payload["summary"]["file_resume_state"]["reason"], "byte-scan-limit")
        self.assertTrue(payload["summary"]["file_resume_token"])
        self.assertEqual(len(payload["summary"]["file_resume_token_hash"]), 64)
        self.assertTrue(payload["truncated"])
        self.assertEqual(resumed["summary"]["match_count"], 1)
        self.assertTrue(resumed["summary"]["file_resume_requested"])
        self.assertEqual(resumed["matches"][0]["offset_hex"], "0x00000033")
        self.assertIn("needle-after", resumed["matches"][0]["snippet"])

    def test_source_search_file_resume_token_requires_next_offset_state(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            log_path = Path(temp) / "huge.log"
            log_path.write_bytes(b"header\nneedle\n")
            token = encode_source_search_file_resume_token(
                source_path=log_path,
                keywords=["needle"],
                state={"reason": "bad-test-token"},
            )

            with self.assertRaises(Exception) as raised:
                build_source_search(log_path, ["needle"], max_plain_text_bytes=4, file_resume_token=token)

        self.assertEqual(getattr(raised.exception, "status_code", None), 400)
        self.assertEqual(getattr(raised.exception, "detail", ""), "file_resume_token is missing resume state")

    def test_source_preview_mbox_discloses_bounded_parse_window(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            mbox_path = Path(temp) / "mailbox.mbox"
            first = (
                b"From first@example.test Mon Jan 01 00:00:00 2026\n"
                b"From: first@example.test\n"
                b"To: analyst@example.test\n"
                b"Subject: First bounded message\n"
                b"\n"
                b"needle in first body\n"
            )
            second = (
                b"From second@example.test Mon Jan 01 00:01:00 2026\n"
                b"From: second@example.test\n"
                b"To: analyst@example.test\n"
                b"Subject: Second outside cap\n"
                b"\n"
                + (b"x" * 256)
            )
            mbox_path.write_bytes(first + second)

            with patch("rapidtriage.api.app.email.messages.EMAIL_PREVIEW_MAX_BYTES", len(first) + 16):
                payload = build_source_preview("run-1", mbox_path)

        self.assertEqual(payload["preview_type"], "email")
        self.assertTrue(payload["truncated"])
        self.assertIn("partial", payload["message"])
        diagnostics = payload["email"]["parse_diagnostics"]
        self.assertEqual(diagnostics["parse_mode"], "bounded-mbox")
        self.assertTrue(diagnostics["source_truncated"])
        self.assertLessEqual(diagnostics["bytes_read"], len(first) + 16)
        self.assertGreaterEqual(payload["email"]["message_count"], 1)
        self.assertEqual(payload["email"]["messages"][0]["subject"], "First bounded message")

    def test_source_preview_large_eml_limits_message_parse_size(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            eml_path = Path(temp) / "large.eml"
            eml_path.write_bytes(
                b"From: sender@example.test\n"
                b"To: analyst@example.test\n"
                b"Subject: Large bounded EML\n"
                b"\n"
                + (b"body " * 128)
            )

            with (
                patch("rapidtriage.api.app.email.messages.EMAIL_PREVIEW_MAX_BYTES", 256),
                patch("rapidtriage.api.app.email.messages.EMAIL_PREVIEW_MESSAGE_MAX_BYTES", 128),
            ):
                payload = build_source_preview("run-1", eml_path)

        self.assertEqual(payload["preview_type"], "email")
        self.assertTrue(payload["truncated"])
        diagnostics = payload["email"]["parse_diagnostics"]
        self.assertEqual(diagnostics["parse_mode"], "bounded-eml")
        self.assertTrue(diagnostics["source_truncated"])
        self.assertEqual(diagnostics["message_size_truncated_count"], 1)
        self.assertEqual(payload["email"]["messages"][0]["subject"], "Large bounded EML")

    def test_source_preview_sqlite_discloses_sidecar_review_state(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            db_path = Path(temp) / "chat.db"
            connection = sqlite3.connect(db_path)
            try:
                connection.execute("CREATE TABLE messages(id INTEGER PRIMARY KEY, body TEXT)")
                connection.execute("INSERT INTO messages(body) VALUES ('sidecar visible')")
                connection.commit()
            finally:
                connection.close()
            db_path.with_name(db_path.name + "-shm").write_bytes(b"rapidtriage-shm-present")

            payload = build_source_preview("run-1", db_path)

        self.assertEqual(payload["preview_type"], "sqlite")
        profile = payload["sqlite"]["sidecar_state_profile"]
        self.assertTrue(profile["shm_detected"])
        self.assertTrue(profile["requires_wal_review"])
        self.assertFalse(profile["wal_detected"])
        self.assertIn("sqlite-wal-preview", profile["recommended_cli"])
        self.assertIn("sidecar", profile["source_viewer_warning"].lower())
        self.assertEqual(
            payload["sqlite"]["sqlite_preview_manifest"]["database"]["sidecar_state_profile_hash"],
            profile["profile_hash"],
        )
        self.assertIn("wal-shm-journal-sidecar-status", payload["sqlite"]["review_features"])
        controls = payload["sqlite"]["commercial_uplift_evidence"]["reportability_decision"]["control_snapshot"]
        self.assertTrue(controls["sqlite_sidecar_review_required"])

    def test_source_sqlite_viewer_cuts_unbounded_view_with_time_budget(self) -> None:
        from rapidtriage.api.app import sqlite as sqlite_viewer

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            normal_path = root / "notes.db"
            loop_path = root / "loop.db"
            stall_path = root / "stall.db"
            for db_path in (normal_path, loop_path, stall_path):
                connection = sqlite3.connect(db_path)
                try:
                    connection.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)")
                    connection.execute("INSERT INTO notes(body) VALUES ('bounded view')")
                    connection.execute("CREATE VIEW note_bodies AS SELECT body FROM notes")
                    if db_path == loop_path:
                        connection.execute(
                            "CREATE VIEW zz AS WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT x FROM c"
                        )
                    if db_path == stall_path:
                        connection.execute(
                            "CREATE VIEW stall AS WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) "
                            "SELECT x FROM c WHERE x < 0"
                        )
                    connection.commit()
                finally:
                    connection.close()
            run_dir = root / "run"
            run_dir.mkdir()
            summary_path = run_dir / "rapidtriage-run-summary.json"
            summary_path.write_text(
                json.dumps(
                    {
                        "profile_version": "rapidtriage-run-summary-v1",
                        "mode": "fraud",
                        "root": str(root),
                        "output_dir": str(run_dir),
                        "outputs": {"summary": str(summary_path)},
                    }
                ),
                encoding="utf-8",
            )
            store = RunJobStore()
            job = store.import_completed_run(run_dir)
            client = api_test_client(store)

            def bounded_get(route: str, params: dict[str, str]):
                result = {}
                worker = threading.Thread(
                    target=lambda: result.update(response=client.get(f"/api/runs/{job.run_id}/{route}", params=params)),
                    daemon=True,
                )
                worker.start()
                worker.join(10)
                self.assertFalse(worker.is_alive(), f"{route} still running after 10s")
                return result["response"]

            with (
                patch.object(sqlite_viewer.viewer_snapshot, "SQLITE_VIEWER_BUDGET_SECONDS", 1.0),
                patch.object(sqlite_viewer.preview, "SQLITE_VIEWER_COUNT_SECONDS", 0.2),
                patch.object(sqlite_viewer.keyword_search, "SQLITE_SEARCH_TABLE_SECONDS", 0.2),
            ):
                for route, params in (
                    ("source-sqlite-table", {"path": str(loop_path), "table": "zz"}),
                    ("source-preview", {"path": str(stall_path)}),
                ):
                    response = bounded_get(route, params)
                    self.assertEqual(response.status_code, 422, f"{route}: {response.text}")
                    self.assertIn("시간 예산", response.json()["detail"])
                search = bounded_get("source-search", {"path": str(stall_path), "keyword": "bounded"})
                loop_preview = bounded_get("source-preview", {"path": str(loop_path)})
                preview = bounded_get("source-preview", {"path": str(normal_path)})
                page = bounded_get("source-sqlite-table", {"path": str(normal_path), "table": "note_bodies"})

        search_summary = search.json()["summary"]
        self.assertEqual(search.status_code, 200, search.text)
        self.assertEqual({match["table"] for match in search.json()["matches"]}, {"notes", "note_bodies"})
        self.assertTrue(search.json()["truncated"])
        self.assertFalse(search_summary["sqlite_time_budget_exceeded"])
        self.assertFalse(search_summary["sqlite_full_cursor_scan"])
        self.assertEqual(
            [(item["table"], item["reason"]) for item in search_summary["sqlite_skipped_tables"]],
            [("stall", "sqlite-table-time-budget")],
        )
        self.assertIsNone(search_summary["sqlite_resume_state"])

        self.assertEqual(loop_preview.status_code, 200, loop_preview.text)
        loop_tables = {table["name"]: table for table in loop_preview.json()["sqlite"]["tables"]}
        self.assertIsNone(loop_tables["zz"]["row_count"])
        self.assertEqual(loop_tables["zz"]["row_count_status"], "time-budget-exceeded")
        self.assertEqual(len(loop_tables["zz"]["rows"]), 10)
        self.assertEqual(loop_tables["notes"]["row_count"], 1)
        self.assertEqual(loop_tables["notes"]["row_count_status"], "counted")
        loop_fts = loop_preview.json()["sqlite"]["large_sqlite_fts_optimization"]
        self.assertIsNone(loop_fts["preview_row_count"])
        self.assertEqual(loop_fts["uncounted_table_count"], 1)
        self.assertEqual(loop_fts["sqlite_fts_optimization_manifest"]["uncounted_table_count"], 1)
        self.assertIsNone(loop_fts["large_sqlite_fts_report_grade_validation_plan"]["preview_row_count"])
        self.assertEqual(loop_fts["large_sqlite_fts_report_grade_validation_plan"]["uncounted_table_count"], 1)
        self.assertIsNone(loop_fts["functional_priority_profile"]["controls"]["preview_row_count"])
        loop_plans = {plan["table"]: plan for plan in loop_fts["query_plan_profile"]["plans"]}
        self.assertIsNone(loop_plans["zz"]["row_count"])
        self.assertEqual(loop_plans["notes"]["row_count"], 1)
        self.assertIn("preview_row_count:None", loop_fts["core_accuracy_gates"][0]["evidence_refs"])
        self.assertIsNone(sqlite_viewer.large_sqlite_fts_diff_value(loop_fts)["preview_row_count"])
        self.assertEqual(preview.status_code, 200, preview.text)
        tables = {table["name"]: table for table in preview.json()["sqlite"]["tables"]}
        self.assertEqual(set(tables), {"notes", "note_bodies"})
        self.assertEqual(tables["note_bodies"]["object_type"], "view")
        self.assertEqual(tables["note_bodies"]["row_count"], 1)
        fts = preview.json()["sqlite"]["large_sqlite_fts_optimization"]
        self.assertEqual(fts["preview_row_count"], 2)
        self.assertEqual(fts["uncounted_table_count"], 0)
        self.assertEqual(sqlite_viewer.large_sqlite_fts_diff_value(fts)["preview_row_count"], 2)
        self.assertEqual(page.status_code, 200, page.text)
        self.assertEqual(page.json()["pagination"]["returned"], 1)

    def test_source_search_skips_stalled_view_and_reaches_later_table(self) -> None:
        from rapidtriage.api.app import sqlite as sqlite_viewer

        with tempfile.TemporaryDirectory() as temp:
            db_path = Path(temp) / "stall.db"
            connection = sqlite3.connect(db_path)
            try:
                connection.execute(
                    "CREATE VIEW a_stall AS WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) "
                    "SELECT CAST(x AS TEXT) AS body FROM c WHERE x < 0"
                )
                connection.execute("CREATE TABLE z_messages(id INTEGER PRIMARY KEY, body TEXT)")
                connection.execute("INSERT INTO z_messages(body) VALUES ('secret wire transfer')")
                connection.commit()
            finally:
                connection.close()

            # WHY: one runaway evidence SQLite VIEW is cut by the per-table limit; the same request reaches z_messages.
            with (
                patch.object(sqlite_viewer.viewer_snapshot, "SQLITE_VIEWER_BUDGET_SECONDS", 5.0),
                patch.object(sqlite_viewer.keyword_search, "SQLITE_SEARCH_TABLE_SECONDS", 0.2),
            ):
                matches, truncated, diagnostics = sqlite_viewer.search_sqlite_file(
                    db_path, ["secret"], limit=10, context=20
                )
            self.assertEqual([match["table"] for match in matches], ["z_messages"])
            self.assertTrue(truncated)
            self.assertFalse(diagnostics["sqlite_time_budget_exceeded"])
            self.assertEqual(
                [(item["table"], item["reason"]) for item in diagnostics["sqlite_skipped_tables"]],
                [("a_stall", "sqlite-table-time-budget")],
            )
            self.assertIsNone(diagnostics["sqlite_resume_state"])

            # WHY: the request budget expires first; resume moves past the evidence SQLite VIEW that yielded no row.
            with (
                patch.object(sqlite_viewer.viewer_snapshot, "SQLITE_VIEWER_BUDGET_SECONDS", 0.3),
                patch.object(sqlite_viewer.keyword_search, "SQLITE_SEARCH_TABLE_SECONDS", 5.0),
            ):
                matches, truncated, diagnostics = sqlite_viewer.search_sqlite_file(
                    db_path, ["secret"], limit=10, context=20
                )
                self.assertEqual(matches, [])
                self.assertTrue(diagnostics["sqlite_time_budget_exceeded"])
                resume_state = diagnostics["sqlite_resume_state"]
                self.assertEqual(
                    {key: resume_state[key] for key in ("table", "next_row_number", "reason")},
                    {"table": "z_messages", "next_row_number": 1, "reason": "sqlite-time-budget"},
                )
                self.assertEqual(
                    [(item["table"], item["reason"]) for item in diagnostics["sqlite_skipped_tables"]],
                    [("a_stall", "sqlite-time-budget")],
                )
                resumed, _, resumed_diagnostics = sqlite_viewer.search_sqlite_file(
                    db_path, ["secret"], limit=10, context=20, resume_state=resume_state
                )
            self.assertEqual([match["table"] for match in resumed], ["z_messages"])
            self.assertFalse(resumed_diagnostics["sqlite_time_budget_exceeded"])
            self.assertIsNone(resumed_diagnostics["sqlite_resume_state"])

    def test_source_search_time_budget_keeps_most_advanced_resume_point(self) -> None:
        from rapidtriage.api.app import sqlite as sqlite_viewer

        with tempfile.TemporaryDirectory() as temp:
            db_path = Path(temp) / "mixed.db"
            connection = sqlite3.connect(db_path)
            try:
                connection.execute("CREATE TABLE a_rows(id INTEGER PRIMARY KEY, body TEXT)")
                connection.executemany("INSERT INTO a_rows(body) VALUES (?)", [("one",), ("two",), ("three",)])
                connection.execute(
                    "CREATE VIEW b_stall AS WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) "
                    "SELECT CAST(x AS TEXT) AS body FROM c WHERE x < 0"
                )
                connection.execute("CREATE TABLE c_messages(id INTEGER PRIMARY KEY, body TEXT)")
                connection.execute("INSERT INTO c_messages(body) VALUES ('secret wire transfer')")
                connection.commit()
            finally:
                connection.close()
            with (
                patch.object(sqlite_viewer.viewer_snapshot, "SQLITE_VIEWER_BUDGET_SECONDS", 0.3),
                patch.object(sqlite_viewer.keyword_search, "SQLITE_SEARCH_TABLE_SECONDS", 5.0),
            ):
                _, _, diagnostics = sqlite_viewer.search_sqlite_file(
                    db_path, ["secret"], limit=10, context=20, row_scan_limit=1
                )
        self.assertTrue(diagnostics["sqlite_time_budget_exceeded"])
        self.assertEqual(
            {key: diagnostics["sqlite_resume_state"][key] for key in ("table", "next_row_number")},
            {"table": "c_messages", "next_row_number": 1},
        )

    def test_source_search_resumes_a_table_cut_mid_scan_without_dropping_rows(self) -> None:
        from rapidtriage.api.app import sqlite as sqlite_viewer

        with tempfile.TemporaryDirectory() as temp:
            db_path = Path(temp) / "big.db"
            connection = sqlite3.connect(db_path)
            try:
                connection.execute("CREATE TABLE a_big(id INTEGER PRIMARY KEY, body TEXT)")
                connection.executemany(
                    "INSERT INTO a_big(body) VALUES (?)",
                    (("secret wire" if index % 997 == 0 else f"row {index}",) for index in range(1, 200_001)),
                )
                connection.execute("CREATE TABLE z_tail(id INTEGER PRIMARY KEY, body TEXT)")
                connection.execute("INSERT INTO z_tail(body) VALUES ('secret tail')")
                connection.commit()
            finally:
                connection.close()
            expected = [("a_big", index) for index in range(997, 200_001, 997)] + [("z_tail", 1)]
            found: list[tuple[str, int]] = []
            reasons: list[str] = []
            resume_state = None
            with patch.object(sqlite_viewer.keyword_search, "SQLITE_SEARCH_TABLE_SECONDS", 0.05):
                for _ in range(2000):
                    matches, _, diagnostics = sqlite_viewer.search_sqlite_file(
                        db_path, ["secret"], limit=10_000, context=10, resume_state=resume_state
                    )
                    found.extend((match["table"], match["row_number"]) for match in matches)
                    self.assertEqual(diagnostics["sqlite_skipped_tables"], [])
                    resume_state = diagnostics["sqlite_resume_state"]
                    if resume_state is None:
                        break
                    reasons.append(resume_state["reason"])
        self.assertIsNone(resume_state)
        self.assertIn("sqlite-table-time-budget", reasons)
        self.assertEqual(found, expected)

    def test_source_sqlite_viewer_reads_fts5_views_of_evidence_schema(self) -> None:
        from rapidtriage.api.app.sqlite import build_sqlite_preview, search_sqlite_file

        with tempfile.TemporaryDirectory() as temp:
            db_path = Path(temp) / "chat.db"
            connection = sqlite3.connect(db_path)
            try:
                connection.execute("CREATE VIRTUAL TABLE messages_fts USING fts5(body)")
                connection.execute("INSERT INTO messages_fts(body) VALUES ('secret meeting at noon')")
                connection.execute(
                    "CREATE VIEW hits AS SELECT rowid AS hit_id, body, snippet(messages_fts, 0, '[', ']', '..', 4) AS snip, "
                    "highlight(messages_fts, 0, '<', '>') AS marked, bm25(messages_fts) AS score "
                    "FROM messages_fts WHERE messages_fts MATCH 'secret'"
                )
                connection.commit()
            finally:
                connection.close()

            preview = build_sqlite_preview(db_path)
            matches, _, _ = search_sqlite_file(db_path, ["secret"], limit=10, context=20)

        self.assertEqual(preview["preview_type"], "sqlite", preview.get("message"))
        tables = {table["name"]: table for table in preview["sqlite"]["tables"]}
        self.assertEqual(tables["hits"]["row_count"], 1)
        self.assertEqual(tables["hits"]["rows"][0]["values"]["marked"], "<secret> meeting at noon")
        self.assertIn("hits", {match["table"] for match in matches})

    def test_sqlite_interrupt_detection_without_python_311_error_codes(self) -> None:
        from rapidtriage.api.app import sqlite as sqlite_viewer

        with patch.dict(sqlite3.__dict__):
            sqlite3.__dict__.pop("SQLITE_INTERRUPT", None)
            self.assertTrue(sqlite_viewer._sqlite_interrupted(sqlite3.OperationalError("interrupted")))
            self.assertFalse(sqlite_viewer._sqlite_interrupted(sqlite3.OperationalError("no such column: rowid")))

    def test_source_sqlite_wal_preview_endpoint_links_sidecar_review_to_gui(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            db_path = root / "chat.db"
            connection = sqlite3.connect(db_path)
            try:
                connection.execute("CREATE TABLE messages(id INTEGER PRIMARY KEY, body TEXT)")
                connection.execute("INSERT INTO messages(body) VALUES ('wal endpoint')")
                connection.commit()
            finally:
                connection.close()
            db_path.with_name(db_path.name + "-wal").write_bytes(
                struct.pack(">IIIIIIII", 0x377F0683, 3007000, 1024, 7, 1, 2, 3, 4)
                + struct.pack(">IIIIII", 1, 1, 1, 2, 3, 4)
                + (b"\0" * 1024)
            )
            run_dir = root / "run"
            run_dir.mkdir()
            summary_path = run_dir / "rapidtriage-run-summary.json"
            summary_path.write_text(
                json.dumps(
                    {
                        "profile_version": "rapidtriage-run-summary-v1",
                        "mode": "fraud",
                        "root": str(root),
                        "output_dir": str(run_dir),
                        "outputs": {"summary": str(summary_path)},
                    }
                ),
                encoding="utf-8",
            )
            store = RunJobStore()
            job = store.import_completed_run(run_dir)
            client = api_test_client(store)

            response = client.get(
                f"/api/runs/{job.run_id}/source-sqlite-wal-preview",
                params={"path": str(db_path), "max_frames": 5},
            )

        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertEqual(payload["command"], "sqlite-wal-preview")
        self.assertEqual(payload["api_profile"]["profile_version"], "source-sqlite-wal-preview-api-v1")
        self.assertEqual(payload["api_profile"]["gui_binding"], "sqlite-sidecar-preview")
        self.assertTrue(payload["recovery_scope"]["wal_detected"])
        self.assertEqual(payload["recovery_scope"]["frame_preview_count"], 1)
        self.assertEqual(payload["wal"]["frames"][0]["page_number"], 1)
        self.assertIn("trusted SQLite recovery tool", payload["api_profile"]["reportability_warning"])

    def test_sqlite_wal_sidecar_header_profile_counts_frames(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            wal_path = Path(temp) / "chat.db-wal"
            wal_path.write_bytes(
                struct.pack(">IIIIIIII", 0x377F0683, 3007000, 1024, 7, 1, 2, 3, 4)
                + struct.pack(">IIIIII", 1, 0, 1, 2, 3, 4)
                + (b"\0" * 1024)
            )

            info = sqlite_wal_sidecar_info(wal_path)

        self.assertTrue(info["exists"])
        self.assertEqual(info["header"]["status"], "parsed")
        self.assertEqual(info["header"]["magic_hex"], "0x377f0683")
        self.assertEqual(info["header"]["page_size"], 1024)
        self.assertEqual(info["header"]["estimated_frame_count"], 1)

    def test_source_search_rejects_oversized_docx_member_before_expanding(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            docx_path = Path(temp) / "oversized.docx"
            with zipfile.ZipFile(docx_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("word/document.xml", "<w:t>" + ("A" * 2048) + "</w:t>")

            payload = build_source_search(docx_path, ["needle"], max_plain_text_bytes=1024)

        self.assertFalse(payload["searchable"])
        self.assertEqual(payload["summary"]["match_count"], 0)
        self.assertIn("size limit", payload["message"])
        limits = payload["source_search_profile"]["large_data_controls"]["document_extraction_limits"]
        self.assertEqual(limits["max_archive_member_bytes"], 1024)
        self.assertEqual(limits["max_archive_total_bytes"], 1024)
        self.assertTrue(limits["limits_visible_to_gui"])

    def test_source_search_rejects_pdf_stream_that_expands_past_limit(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            pdf_path = Path(temp) / "compressed-stream.pdf"
            expanded = b"(" + (b"A" * 2048) + b"needle" + b")"
            compressed = zlib.compress(expanded)
            pdf_path.write_bytes(
                b"%PDF-1.4\n"
                + b"1 0 obj << /Length "
                + str(len(compressed)).encode("ascii")
                + b" /Filter /FlateDecode >> stream\n"
                + compressed
                + b"\nendstream endobj\n%%EOF\n"
            )

            payload = build_source_search(pdf_path, ["needle"], max_plain_text_bytes=1024)

        self.assertFalse(payload["searchable"])
        self.assertEqual(payload["summary"]["match_count"], 0)
        self.assertIn("pdf stream expands beyond text extraction size limit", payload["message"])

    def test_large_case_resilience_contract_covers_items_56_to_60(self) -> None:
        contract = build_large_case_resilience_contract(requested_cap_bytes=512 * 1024 * 1024)

        self.assertEqual(contract["qc_prep_item_numbers"], [56, 57, 58, 59, 60])
        self.assertEqual(contract["source_search_full_cursor_contract"]["qc_prep_item_number"], 56)
        self.assertTrue(
            contract["source_search_full_cursor_contract"]["result_limit_policy"]["must_emit_resume_state_when_limit_reached"]
        )
        self.assertEqual(contract["hash_cache_persistence_contract"]["qc_prep_item_number"], 57)
        self.assertTrue(contract["hash_cache_persistence_contract"]["required_behaviors"]["invalidate_on_mtime_change"])
        self.assertEqual(contract["duplicate_grouping_contract"]["qc_prep_item_number"], 58)
        self.assertIn("perceptual-image-hash", contract["duplicate_grouping_contract"]["grouping_modes"])
        self.assertEqual(contract["parser_isolation_contract"]["qc_prep_item_number"], 59)
        self.assertTrue(contract["parser_isolation_contract"]["required_behaviors"]["partial_output_quarantine"])
        self.assertEqual(contract["memory_cap_contract"]["qc_prep_item_number"], 60)
        self.assertEqual(contract["memory_cap_contract"]["requested_cap_bytes"], 512 * 1024 * 1024)

    def test_web_entrypoint_parser_supports_direct_launch_options(self) -> None:
        args = build_web_parser().parse_args(["--host", "0.0.0.0", "--port", "9000"])

        self.assertEqual(args.host, "0.0.0.0")
        self.assertEqual(args.port, 9000)
        self.assertEqual(args.reload, False)
        self.assertIsNone(args.crash_log_dir)

    def test_fastapi_native_telemetry_is_off_even_when_the_environment_asks(self) -> None:
        """RAPID-RS-7: no spans, metrics, exception logs or OTLP auto-export from FastAPI itself."""
        with patch.dict(os.environ, {"FASTAPI_OTEL_AUTO_CONFIGURE": "true"}):
            app = create_app(RunJobStore(), auth_token=TEST_API_TOKEN)
        config = getattr(app, "_telemetry", None)
        if config is None:
            self.skipTest("installed FastAPI has no native telemetry")
        for key in ("tracing", "metrics", "logs", "operation_spans", "auto_configure"):
            self.assertIs(config[key], False, key)
        self.assertFalse(app._native_telemetry.enabled())

    def test_health_and_index_are_available(self) -> None:
        client = api_test_client(RunJobStore())

        self.assertEqual(client.get("/api/health").json(), {"status": "ok"})
        self.assertFalse(client.get("/api/enterprise/policy").json()["telemetry"]["enabled"])
        keyword_packs = client.get("/api/keyword-packs").json()
        library_assessment = keyword_packs["keyword_pack_library_assessment"]
        self.assertIn("#62", library_assessment["commercial_gap_ids"])
        self.assertEqual(library_assessment["core_accuracy_gates"][0]["gap_id"], "#62")
        library_manifest = library_assessment["keyword_pack_library_manifest"]
        self.assertEqual(library_manifest["manifest_version"], "keyword-pack-library-manifest-v1")

        self.assertEqual(
            library_assessment["keyword_pack_library_manifest_hash"],
            library_manifest["manifest_hash"],
        )
        self.assertGreaterEqual(library_manifest["keyword_row_hash_count"], 1)
        library_plan = library_assessment["keyword_pack_report_grade_validation_plan"]
        self.assertEqual(library_plan["profile_version"], "keyword-pack-report-grade-validation-plan-v1")
        self.assertEqual(library_plan["item_number"], 62)
        self.assertEqual(library_plan["gap_id"], "#62")
        self.assertEqual(library_plan["keyword_pack_manifest_sha256"], library_manifest["manifest_hash"])
        self.assertEqual(library_plan["validation_plan_sha256"], library_assessment["keyword_pack_report_grade_validation_plan_hash"])
        self.assertEqual(library_assessment["report_grade_ready_slot_count"], 6)
        self.assertEqual(library_assessment["report_grade_blocking_slot_count"], 6)
        self.assertEqual(library_plan["ready_slot_count"], 6)
        self.assertEqual(library_plan["blocking_slot_count"], 6)
        self.assertEqual(library_plan["validation_status"], "report-validation-blocked")
        self.assertIn("signed-versioned-keyword-pack-library-required", library_plan["blockers"])
        self.assertIn("trusted-keyword-pack-expansion-diff-required", library_plan["blockers"])
        self.assertIn(
            "keyword-pack manifest hash",
            library_assessment["core_accuracy_gates"][0]["satisfied_checks"],
        )
        self.assertIn(
            "keyword row hashes",
            library_assessment["core_accuracy_gates"][0]["satisfied_checks"],
        )
        self.assertIn(
            "keyword-pack report-grade validation plan",
            library_assessment["core_accuracy_gates"][0]["satisfied_checks"],
        )
        self.assertIn(
            "keyword-pack report-grade ready slots",
            library_assessment["core_accuracy_gates"][0]["satisfied_checks"],
        )
        self.assertEqual(library_assessment["commercial_uplift_evidence"]["item_numbers"], [62])
        self.assertEqual(
            library_assessment["commercial_uplift_evidence"]["large_data_controls"]["keyword_pack_manifest_hash"],
            library_manifest["manifest_hash"],
        )
        self.assertEqual(
            library_assessment["commercial_uplift_evidence"]["large_data_controls"]["keyword_pack_report_grade_validation_plan_hash"],
            library_plan["validation_plan_sha256"],
        )
        self.assertEqual(library_assessment["commercial_uplift_evidence"]["large_data_controls"]["keyword_pack_report_grade_ready_slot_count"], 6)
        self.assertEqual(library_assessment["commercial_uplift_evidence"]["large_data_controls"]["keyword_pack_report_grade_blocking_slot_count"], 6)
        self.assertEqual(
            library_assessment["commercial_uplift_evidence"]["reportability_decision"]["allowed_use"],
            "keyword-pack-expansion-triage-pivot",
        )
        self.assertEqual(
            library_assessment["commercial_uplift_evidence"]["reportability_decision"]["keyword_pack_report_grade_validation_plan_hash"],
            library_plan["validation_plan_sha256"],
        )
        self.assertIn(
            "trusted-keyword-pack-expansion-diff-missing",
            library_assessment["commercial_uplift_evidence"]["failed_validation_check_ids"],
        )
        self.assertIn("#62", keyword_packs["packs"][0]["commercial_gap_ids"])
        self.assertEqual(keyword_packs["packs"][0]["core_accuracy_gates"][0]["gap_id"], "#62")
        self.assertEqual(
            keyword_packs["packs"][0]["keyword_pack_manifest"]["manifest_version"],
            "keyword-pack-manifest-v1",
        )
        self.assertEqual(
            keyword_packs["packs"][0]["keyword_pack_manifest_hash"],
            keyword_packs["packs"][0]["keyword_pack_manifest"]["manifest_hash"],
        )
        self.assertGreaterEqual(keyword_packs["packs"][0]["keyword_pack_manifest"]["keyword_row_hash_count"], 1)
        self.assertEqual(
            keyword_packs["packs"][0]["keyword_pack_report_grade_validation_plan"]["validation_plan_sha256"],
            keyword_packs["packs"][0]["keyword_pack_report_grade_validation_plan_hash"],
        )
        self.assertEqual(keyword_packs["packs"][0]["commercial_uplift_evidence"]["batch_id"], "commercial-uplift-061-065")
        trusted_pack = build_keyword_pack_trusted_diff(["Password", "token"], ["password", "TOKEN"])
        pack_gates = keyword_pack_core_accuracy_gates(
            pack_count=1,
            keyword_count=2,
            custom_file_count=1,
            provenance_refs=["unit-pack"],
            trusted_diff=trusted_pack,
        )
        self.assertEqual(trusted_pack["status"], "pass")
        self.assertIn("trusted keyword-pack expansion diff pass", pack_gates[0]["satisfied_checks"])
        index_response = client.get("/")

        self.assertEqual(index_response.status_code, 200)
        # The v2 console bundle is served at "/" by default (2026-10-12).
        self.assertIn('<div id="root"></div>', index_response.text)
        self.assertIn("<title>Rapid</title>", index_response.text)
        favicon_response = client.get("/favicon.ico")
        self.assertEqual(favicon_response.status_code, 200)
        self.assertEqual(favicon_response.headers["content-type"].split(";")[0], "image/svg+xml")

    def test_visible_forensic_capabilities_api_exposes_hidden_feature_status_and_run_signals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            run_dir = Path(tmp_dir) / "run-out"
            run_dir.mkdir()
            artifacts_path = run_dir / "artifacts_browser.json"
            artifacts_path.write_text(
                json.dumps(
                    {
                        "artifacts": [
                            {
                                "artifact_type": "browser-history",
                                "url": "https://chatgpt.com/c/example",
                                "provider": "Chrome",
                            },
                            {
                                "artifact_type": "kakaotalk-message",
                                "path": "users/123/chatLogs_1.edb",
                                "details": {"service": "KakaoTalk"},
                            },
                            {
                                "artifact_type": "remote-control-log",
                                "path": "ProgramData/AnyDesk/service.trace",
                                "details": {"tool": "AnyDesk", "remote_id": "redacted"},
                            },
                            {
                                "artifact_type": "usb-device",
                                "path": "Windows/inf/setupapi.dev.log",
                                "details": {"registry": "USBSTOR", "serial": "redacted"},
                            },
                            {
                                "artifact_type": "print-spooler",
                                "path": "Windows/System32/spool/PRINTERS/job.SHD",
                                "details": {"printer": "Office Printer"},
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            summary_path = run_dir / "rapidtriage-run-summary.json"
            summary_path.write_text(
                json.dumps(
                    {
                        "profile_version": "rapidtriage-run-summary-v1",
                        "mode": "fraud",
                        "root": str(run_dir),
                        "output_dir": str(run_dir),
                        "summary": {"browser_history_count": 1},
                        "outputs": {
                            "summary": str(summary_path),
                            "artifacts_browser": str(artifacts_path),
                        },
                    }
                ),
                encoding="utf-8",
            )
            store = RunJobStore()
            job = store.import_completed_run(run_dir)
            client = api_test_client(store)

            static_response = client.get("/api/forensic-capabilities")
            run_response = client.get(f"/api/runs/{job.run_id}/capabilities")

        self.assertEqual(static_response.status_code, 200, static_response.text)
        static_payload = static_response.json()
        self.assertEqual(static_payload["profile_version"], "visible-forensic-capabilities-v1")
        self.assertIn("validation-required", static_payload["status_labels"])
        self.assertGreaterEqual(static_payload["summary"]["capability_count"], 80)
        self.assertTrue(static_payload["summary"]["gui_contract_pass"])
        self.assertEqual(static_payload["gui_contract"]["issue_count"], 0)
        first_capability = static_payload["groups"][0]["capabilities"][0]
        self.assertIn("tab", first_capability)
        self.assertIn("viewer", first_capability)
        self.assertIn("artifact_types", first_capability)
        self.assertIn("workflow_stage", first_capability)
        self.assertIn("next_action", first_capability)
        self.assertIn("gui_surfaces", first_capability)

        self.assertEqual(run_response.status_code, 200, run_response.text)
        run_payload = run_response.json()
        self.assertTrue(run_payload["summary"]["gui_contract_pass"])
        capabilities = {
            capability["id"]: capability
            for group in run_payload["groups"]
            for capability in group["capabilities"]
        }
        self.assertGreater(capabilities["browser-ai-usage"]["signal_count"], 0)
        self.assertGreater(capabilities["kakaotalk-windows-app-database"]["signal_count"], 0)
        self.assertGreater(capabilities["remote-control-anydesk-teamviewer-rustdesk"]["signal_count"], 0)
        self.assertGreater(capabilities["usb-external-device-history"]["signal_count"], 0)
        self.assertGreater(capabilities["print-spooler-spl-shd"]["signal_count"], 0)
        self.assertIn("windows-copilot-recall", capabilities)
        self.assertIn("super-timeline-plaso-style", capabilities)
        self.assertIn("yara-ioc-scanner", capabilities)
        self.assertTrue(capabilities["browser-ai-usage"]["has_signals"])
        self.assertTrue(run_payload["summary"]["run_bound"])

    def test_commercial_readiness_api_returns_compact_gui_gate(self) -> None:
        client = api_test_client(RunJobStore())

        response = client.get("/api/commercial-readiness?next_gate=validated&limit=3")

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["command"], "commercial-readiness")
        self.assertEqual(payload["api_profile"]["profile_version"], "commercial-readiness-gui-gate-v1")
        self.assertEqual(payload["api_profile"]["gui_binding"], "commercial-readiness-gate")
        self.assertFalse(payload["commercial_claim_allowed"])
        self.assertIn("validated", payload["gate_counts"])
        self.assertIn("commercial_grade", payload["gate_counts"])
        self.assertLessEqual(len(payload["focused_items"]), 3)
        self.assertTrue(payload["focused_items"])
        self.assertEqual(payload["focused_next_gate"], "validated")
        self.assertIn("workbench_actions", payload)
        self.assertFalse(payload["validation_package"]["attached"])

    def test_commercial_readiness_api_can_attach_internal_validation_package(self) -> None:
        client = api_test_client(RunJobStore())

        response = client.get(
            "/api/commercial-readiness?next_gate=commercial_grade&limit=4&include_internal_validation=true"
        )

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertFalse(payload["commercial_claim_allowed"])
        self.assertEqual(payload["api_profile"]["validation_package_mode"], "internal-known-answer")
        self.assertTrue(payload["validation_package"]["attached"])
        self.assertEqual(payload["validation_package"]["mode"], "internal-known-answer")
        self.assertEqual(payload["validation_evidence_summary"]["items_with_passed_validation_evidence"], 120)
        self.assertEqual(payload["gate_counts"]["validated"]["passed"], 120)
        self.assertEqual(payload["gate_counts"]["commercial_grade"]["passed"], 0)
        self.assertEqual(payload["focused_next_gate"], "commercial_grade")
        self.assertTrue(payload["focused_items"])

    def test_commercial_readiness_api_can_attach_mac_first_evidence(self) -> None:
        client = api_test_client(RunJobStore())
        with tempfile.TemporaryDirectory() as tmp_dir:
            evidence_path = Path(tmp_dir) / "macos-live-smoke.json"
            evidence_path.write_text(
                json.dumps(
                    {
                        "command": "macos-live-smoke",
                        "profile_version": "macos-live-smoke-v1",
                        "summary": {
                            "local_smoke_score": 85.71,
                            "passed_count": 6,
                            "failed_count": 1,
                            "failed_check_ids": ["forensic-cross-tool-ready"],
                        },
                        "commercial_grade_blockers": ["trusted-forensic-cross-tool-output-missing"],
                        "outputs": {"json": str(evidence_path)},
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            response = client.get(f"/api/commercial-readiness?mac_first_evidence={evidence_path}")

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        mac_first = payload["mac_first_evidence_summary"]
        self.assertTrue(mac_first["attached"])
        self.assertEqual(mac_first["evidence_count"], 1)
        self.assertFalse(payload["commercial_claim_allowed"])
        self.assertEqual(payload["gate_counts"]["commercial_grade"]["passed"], 0)

    def test_commercial_readiness_api_reports_bad_mac_first_evidence_as_operator_input_error(self) -> None:
        client = api_test_client(RunJobStore())
        with tempfile.TemporaryDirectory() as tmp_dir:
            missing_path = Path(tmp_dir) / "missing-qc"

            response = client.get(f"/api/commercial-readiness?mac_first_evidence={missing_path}")

        self.assertEqual(response.status_code, 400)
        self.assertIn("Mac-first evidence path not found", response.json()["detail"])

    def test_crash_report_api_lists_details_and_exports_local_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            with patch.dict("os.environ", {"RAPIDTRIAGE_CRASH_LOG_DIR": tmp_dir}, clear=False):
                report = write_crash_report(
                    RuntimeError("api boom"),
                    context={
                        "component": "unit-test",
                        "path": "/api/example",
                        "auth_token": "secret-token",
                    },
                )
                client = api_test_client(RunJobStore())

                listing_response = client.get("/api/crash-reports")
                self.assertEqual(listing_response.status_code, 200)
                listing = listing_response.json()
                self.assertEqual(listing["command"], "crash-reports")
                self.assertIn("#105", listing["commercial_gap_ids"])
                self.assertTrue(listing["local_only"])
                self.assertFalse(listing["upload_enabled"])
                self.assertEqual(listing["summary"]["report_count"], 1)
                self.assertEqual(listing["crash_trend_dashboard"]["report_count"], 1)
                self.assertTrue(listing["crash_trend_dashboard"]["export_ui_available"])
                self.assertEqual(listing["reports"][0]["crash_id"], report["crash_id"])
                self.assertGreaterEqual(listing["reports"][0]["redacted_key_count"], 1)
                self.assertEqual(len(listing["reports"][0]["crash_report_grade_validation_plan_hash"]), 64)
                self.assertGreaterEqual(listing["crash_trend_dashboard"]["redacted_key_total"], 1)

                detail_response = client.get(f"/api/crash-reports/{report['crash_id']}")
                self.assertEqual(detail_response.status_code, 200)
                detail = detail_response.json()
                self.assertEqual(detail["summary"]["crash_id"], report["crash_id"])
                self.assertEqual(detail["payload"]["crash_id"], report["crash_id"])
                self.assertNotIn("secret-token", json.dumps(detail, ensure_ascii=False))

                export_response = client.post(f"/api/crash-reports/{report['crash_id']}/export")
                self.assertEqual(export_response.status_code, 200)
                exported = export_response.json()
                self.assertEqual(exported["profile_version"], "crash-export-ui-bundle-manifest-v1")
                self.assertTrue(exported["local_only"])
                self.assertFalse(exported["automatic_upload_enabled"])
                self.assertEqual(
                    exported["crash_report_grade_validation_plan_hash"],
                    detail["payload"]["crash_report_grade_validation_plan_hash"],
                )
                bundle_path = Path(exported["bundle_path"])
                self.assertTrue(bundle_path.exists())
                self.assertEqual(hash_file(bundle_path, "sha256"), exported["bundle_sha256"])
                with zipfile.ZipFile(bundle_path) as bundle:
                    names = set(bundle.namelist())
                    self.assertIn("crash-export-manifest.json", names)
                    self.assertIn(f"{report['crash_id']}.json", names)

    def test_workbench_smoke_contract_exposes_browser_test_flow(self) -> None:
        client = api_test_client(RunJobStore())

        response = client.get("/api/workbench/smoke-contract")

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["profile_version"], "single-case-workbench-smoke-v1")
        self.assertEqual(payload["qc_prep_item"], 5)
        self.assertEqual(len(payload["manifest_sha256"]), 64)
        self.assertEqual(payload["immediate_queue_item"], 7)
        self.assertTrue(payload["browser_test_ready"])
        self.assertFalse(payload["commercial_grade_ready"])
        self.assertIn("fresh_gui_launch_evidence", payload)
        self.assertEqual(payload["fresh_gui_launch_evidence"]["required_platforms"], ["windows", "macos"])
        self.assertTrue(payload["implemented_controls"]["platform_smoke_scripts"])
        self.assertEqual(payload["functional_priority_profile"]["queue_item_number"], 7)
        self.assertIn("playwright-browser-smoke-log-not-attached", payload["functional_priority_profile"]["failed_validation_check_ids"])
        self.assertIn("fresh-macos-browser-run-not-attached", payload["functional_priority_profile"]["failed_validation_check_ids"])
        platforms = {row["platform"]: row for row in payload["platform_evidence"]}
        self.assertIn("windows", platforms)
        self.assertIn("macos", platforms)
        self.assertIn("smoke-test-rapidtriage.ps1", platforms["windows"]["script"])
        self.assertIn("smoke-test-rapidtriage.sh", platforms["macos"]["script"])
        self.assertIn("source_viewer", payload["selectors"])
        self.assertIn("viewer_review", payload["selectors"])
        self.assertIn("case_report", payload["api_routes"])
        step_ids = {step["id"] for step in payload["required_steps"]}
        self.assertEqual(
            step_ids,
            {
                "open-workbench",
                "create-or-import-run",
                "select-run",
                "search-case",
                "open-source-viewer",
                "mark-evidence",
                "export-report",
            },
        )

    def test_workbench_large_result_evidence_profiles_100k_ui_windowing(self) -> None:
        client = api_test_client(RunJobStore())

        response = client.get("/api/workbench/large-result-evidence", params={"record_count": 100_000})

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["profile_version"], "large-result-ui-evidence-v1")
        self.assertEqual(payload["immediate_queue_item"], 8)
        self.assertEqual(payload["record_count"], 100_000)
        self.assertLessEqual(payload["visible_rows"], 300)
        self.assertTrue(payload["dom_budget"]["dom_budget_pass"])
        self.assertGreaterEqual(payload["window_count"], 2)
        self.assertTrue(all(len(item["manifest"]["manifest_hash"]) == 64 for item in payload["window_manifests"]))
        self.assertEqual(payload["performance_contract"]["profile_version"], "browser-e2e-performance-contract-v1")
        self.assertEqual(payload["performance_contract"]["item_number"], 25)
        self.assertEqual(len(payload["performance_contract"]["contract_hash"]), 64)
        self.assertIn("virtual_window_card", payload["performance_contract"]["selectors"])
        self.assertGreaterEqual(len(payload["performance_contract"]["required_steps"]), 6)
        self.assertIn("playwright-trace.zip", payload["performance_contract"]["required_artifacts"])
        self.assertEqual(payload["performance_contract"]["performance_budgets"]["dom_node_budget"], payload["dom_budget"]["dom_node_budget"])
        self.assertEqual(payload["evidence_manifest"]["profile_version"], "large-result-ui-evidence-manifest-v1")
        self.assertEqual(payload["evidence_manifest"]["performance_contract_hash"], payload["performance_contract"]["contract_hash"])
        self.assertEqual(len(payload["evidence_manifest_hash"]), 64)
        self.assertEqual(payload["evidence_manifest_hash"], payload["evidence_manifest"]["manifest_hash"])
        self.assertEqual(payload["functional_priority_profile"]["queue_item_number"], 8)
        self.assertEqual(
            payload["functional_priority_profile"]["controls"]["performance_contract_hash"],
            payload["performance_contract"]["contract_hash"],
        )
        self.assertEqual(
            payload["functional_priority_profile"]["controls"]["evidence_manifest_hash"],
            payload["evidence_manifest_hash"],
        )
        self.assertIn("playwright-100k-browser-trace-not-attached", payload["functional_priority_profile"]["failed_validation_check_ids"])
        self.assertFalse(payload["commercial_grade_ready"])

    def test_sample_case_api_creates_and_imports_practice_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            client = api_test_client(RunJobStore())
            response = client.post(
                "/api/sample-case/run",
                json={
                    "output_dir": str(Path(tmp_dir) / "sample"),
                    "mode": "fraud",
                    "overwrite": True,
                    "read_only": True,
                },
            )

            self.assertEqual(response.status_code, 201, response.text)
            payload = response.json()
            self.assertEqual(payload["command"], "sample-case.run")
            self.assertEqual(payload["run"]["status"], "completed")
            self.assertEqual(payload["run"]["origin"], "imported")
            self.assertTrue((Path(tmp_dir) / "sample" / "run-output" / "rapidtriage-run-summary.json").is_file())

    def test_run_validation_package_exports_hashes_review_status_and_blockers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            client = api_test_client(RunJobStore())
            response = client.post(
                "/api/sample-case/run",
                json={
                    "output_dir": str(Path(tmp_dir) / "sample"),
                    "mode": "fraud",
                    "overwrite": True,
                    "read_only": True,
                },
            )
            self.assertEqual(response.status_code, 201, response.text)
            run_payload = response.json()["run"]
            run_id = run_payload["run_id"]
            output_dir = Path(run_payload["summary"]["output_dir"])

            bookmark_response = client.post(
                f"/api/runs/{run_id}/bookmarks",
                json={
                    "source": "files",
                    "pointer": "/candidates/0",
                    "tag": "validation",
                    "note": "Include this source in validation-package review status.",
                    "review_status": "relevant",
                    "include_in_report": True,
                },
            )
            self.assertEqual(bookmark_response.status_code, 200, bookmark_response.text)

            package_response = client.get(f"/api/runs/{run_id}/validation-package")

            self.assertEqual(package_response.status_code, 200, package_response.text)
            package = package_response.json()
            self.assertEqual(package["command"], "run.validation-package")
            self.assertEqual(package["profile_version"], "run-validation-package-v1")
            self.assertEqual(package["immediate_queue_item"], 9)
            self.assertEqual(package["functional_priority_profile"]["queue_item_number"], 9)
            self.assertFalse(package["commercial_grade_ready"])
            self.assertIn("trusted-tool-diffs-not-attached", package["commercial_grade_blockers"])
            self.assertEqual(package["review_status"]["bookmark_count"], 1)
            self.assertEqual(package["review_status"]["report_item_count"], 1)
            self.assertEqual(package["review_status"]["review_status_counts"]["relevant"], 1)
            self.assertGreater(package["output_hashes"]["item_count"], 0)
            self.assertTrue(all(len(item["hashes"]["sha256"]) == 64 for item in package["output_hashes"]["items"]))
            self.assertEqual(len(package["package_manifest_hash"]), 64)
            self.assertTrue((output_dir / "rapidforensic-run-validation-package.json").is_file())
            self.assertTrue((output_dir / "rapidforensic-run-validation-package.audit.json").is_file())
            self.assertTrue(any(item["area"] == "trusted-diff" for item in package["limitation_inventory"]))

            file_response = client.get(f"/api/runs/{run_id}/validation-package/file")
            self.assertEqual(file_response.status_code, 200)
            self.assertIn("run.validation-package", file_response.text)

    def test_validation_package_download_reuses_the_package_without_rehashing_the_source(self) -> None:
        # WHY: the console fetches the package and then its file; for an E01 source each fresh SHA-256
        # pass reads the whole evidence image, so one click must hash it once.
        from rapidtriage.api.app import viewer_core

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            source = root / "disk.E01"
            source.write_bytes(b"synthetic evidence image " * 4096)
            run_dir = root / "run"
            run_dir.mkdir()
            summary_path = run_dir / "rapidtriage-run-summary.json"
            summary_path.write_text(
                json.dumps({
                    "profile_version": "rapidtriage-run-summary-v1", "mode": "fraud", "root": str(source),
                    "output_dir": str(run_dir), "outputs": {"summary": str(summary_path)},
                }),
                encoding="utf-8",
            )
            store = RunJobStore()
            job = store.import_completed_run(run_dir)
            client = api_test_client(store)
            hashed: list[Path] = []
            fresh = viewer_core.compute_hashes_fresh

            def counting(path: Path, *args: object, **kwargs: object) -> dict[str, str]:
                hashed.append(Path(path))
                return fresh(path, *args, **kwargs)

            with patch.object(viewer_core.run_validation, "compute_hashes_fresh", counting):
                package = client.get(f"/api/runs/{job.run_id}/validation-package")
                download = client.get(f"/api/runs/{job.run_id}/validation-package/file")
                written = (run_dir / "rapidforensic-run-validation-package.json").read_bytes()
                hashed_per_click = hashed.count(source)
                (run_dir / "rapidforensic-run-validation-package.json").unlink()
                rebuilt = client.get(f"/api/runs/{job.run_id}/validation-package/file")

        self.assertEqual(package.status_code, 200, package.text)
        self.assertEqual(download.status_code, 200, download.text)
        self.assertEqual(hashed_per_click, 1)
        self.assertEqual(rebuilt.status_code, 200, rebuilt.text)
        self.assertEqual(json.loads(rebuilt.content)["source_integrity"], package.json()["source_integrity"])
        self.assertEqual(hashed.count(source), 2)
        self.assertEqual(download.content, written)
        self.assertEqual(json.loads(download.content), package.json())
        self.assertIn('filename="rapidforensic-run-validation-package.json"', download.headers["content-disposition"])
        self.assertEqual(
            package.json()["source_integrity"]["hashes"]["sha256"],
            hashlib.sha256(b"synthetic evidence image " * 4096).hexdigest(),
        )

    def test_run_validation_diff_inventory_summarizes_usn_state_replay_cross_tool_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            cross_tool = root / "usn-state-replay-cross-tool.json"
            cross_tool.write_text(
                json.dumps(
                    {
                        "command": "cross-tool-validate",
                        "status": "pass",
                        "comparisons": [
                            {
                                "reference_name": "known-answer-state-replay",
                                "status": "pass",
                                "usn_state_replay_field_comparison": {
                                    "mode": "usn-state-replay-field-diff",
                                    "common_record_count": 1,
                                    "mismatch_count": 0,
                                    "missing_common_field_count": 0,
                                    "field_match_ratio": 1.0,
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            inventory = build_run_validation_diff_inventory(
                {"outputs": {"usn_state_replay_cross_tool": str(cross_tool)}}
            )

            self.assertTrue(inventory["attached"])
            self.assertEqual(inventory["cross_tool_output_count"], 1)
            self.assertTrue(inventory["usn_state_replay_diff_attached"])
            self.assertEqual(inventory["usn_state_replay_diff_pass_count"], 1)
            summary = inventory["outputs"][0]["diff_summary"]
            self.assertEqual(summary["command"], "cross-tool-validate")
            self.assertEqual(summary["usn_state_replay_status"], "pass")
            self.assertEqual(summary["usn_state_replay_common_record_count"], 1)
            self.assertIn("usn-state-replay-field-diff", summary["field_diff_modes"])

    def test_run_validation_package_uses_attached_trusted_diff_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            run_dir = root / "run"
            run_dir.mkdir()
            cross_tool = run_dir / "validation-diffs" / "usn-state-replay-cross-tool.json"
            cross_tool.parent.mkdir()
            cross_tool.write_text(
                json.dumps(
                    {
                        "command": "cross-tool-validate",
                        "status": "pass",
                        "comparisons": [
                            {
                                "reference_name": "known-answer-state-replay",
                                "status": "pass",
                                "usn_state_replay_field_comparison": {
                                    "mode": "usn-state-replay-field-diff",
                                    "common_record_count": 3,
                                    "mismatch_count": 0,
                                    "missing_common_field_count": 0,
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            summary_path = run_dir / "rapidtriage-run-summary.json"
            summary_path.write_text(
                json.dumps(
                    {
                        "profile_version": "rapidtriage-run-summary-v1",
                        "mode": "fraud",
                        "root": str(root / "evidence.E01"),
                        "output_dir": str(run_dir),
                        "outputs": {
                            "summary": str(summary_path),
                            "validation_diff_usn_state": str(cross_tool),
                        },
                    }
                ),
                encoding="utf-8",
            )
            store = RunJobStore()
            job = store.import_completed_run(run_dir)

            package = build_run_validation_package(store, job.run_id)

            profile = package["functional_priority_profile"]
            self.assertIn("trusted-tool-diff-output-attached", profile["passed_validation_check_ids"])
            self.assertIn("trusted-tool-diff-pass-recorded", profile["passed_validation_check_ids"])
            self.assertNotIn("trusted-tool-diffs-not-attached", profile["failed_validation_check_ids"])
            self.assertNotIn("trusted-tool-diffs-not-attached", package["commercial_grade_blockers"])
            self.assertIn("independent-review-not-attached", package["commercial_grade_blockers"])
            self.assertTrue(package["implemented_controls"]["trusted_diff_attached"])
            self.assertTrue(package["implemented_controls"]["trusted_diff_pass_recorded"])
            self.assertEqual(package["diff_inventory"]["usn_state_replay_diff_pass_count"], 1)

    def test_evidence_identify_api_reports_extended_container_support(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            source = Path(tmp_dir) / "phone-export.ad1"
            source.write_bytes(b"fixture")
            client = api_test_client(RunJobStore())

            response = client.post("/api/evidence/identify", json={"path": str(source)})

            self.assertEqual(response.status_code, 200, response.text)
            payload = response.json()
            self.assertEqual(payload["command"], "evidence.identify")
            self.assertEqual(payload["result"]["adapter"], "forensic-container")
            self.assertEqual(payload["result"]["detected_format"], "ad1")
            self.assertEqual(payload["result"]["supported"], True)
            self.assertEqual(payload["result"]["can_extract"], False)
            self.assertTrue(any(".ad1" in item["suffixes"] for item in payload["formats"]))

    def test_evidence_identify_api_marks_budget_cut_snapshot_scan_unknown(self) -> None:
        from rapidtriage.core import evidence as evidence_module

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            for index in range(20):
                (root / f"dir-{index:02d}").mkdir()
            (root / "zzz" / "Volume Shadow Copies").mkdir(parents=True)
            client = api_test_client(RunJobStore())

            with patch.object(evidence_module.recovery_unlock, "SNAPSHOT_SCAN_ENTRY_BUDGET", 5):
                response = client.post("/api/evidence/identify", json={"path": str(root)})

            self.assertEqual(response.status_code, 200, response.text)
            result = response.json()["result"]
            workflow = result["recovery_unlock_profile"]["snapshot_workflow"]
            self.assertEqual(workflow["status"], "unknown-scan-limit")
            self.assertTrue(workflow["scan_truncated"])
            self.assertTrue(any("탐색 제한" in warning for warning in result["warnings"]))

    def test_run_evidence_check_does_not_identify_folders(self) -> None:
        # Folders always run; identifying one walked up to 5,000 entries and threw the result away.
        from rapidtriage.api.app.helpers import validate_run_evidence_source

        with tempfile.TemporaryDirectory() as tmp_dir:
            with patch("rapidtriage.api.app.helpers.identify_evidence") as identify:
                validate_run_evidence_source(tmp_dir)

        identify.assert_not_called()

    def test_collect_plan_api_previews_profile_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            build_windows_artifact_fixture(root)
            client = api_test_client(RunJobStore())

            profiles_response = client.get("/api/collect/profiles")
            plan_response = client.post(
                "/api/collect/plan",
                json={"root": str(root), "profile": "intrusion", "input_kind": "mounted-image"},
            )

            self.assertEqual(profiles_response.status_code, 200)
            self.assertIn("intrusion", profiles_response.json()["profiles"])
            self.assertEqual(plan_response.status_code, 200, plan_response.text)
            payload = plan_response.json()
            self.assertEqual(payload["command"], "collect-plan")
            self.assertEqual(payload["profile"], "intrusion")
            self.assertGreater(payload["summary"]["present_count"], 0)
            self.assertIn("EventLogs", payload["summary"]["category_counts"])

    def test_xml_preview_rejects_dtd_entities(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            xml_path = Path(tmp_dir) / "malicious.xml"
            xml_path.write_text(
                "<!DOCTYPE root [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><root>&xxe;</root>",
                encoding="utf-8",
            )

            payload = build_xml_preview(xml_path)

        self.assertEqual(payload["preview_type"], "text")
        self.assertIn("DTD/entity declarations are disabled", payload["message"])

    def test_create_run_waits_and_exposes_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            sqlite_path = root / "viewer.sqlite"
            connection = sqlite3.connect(sqlite_path)
            try:
                connection.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
                connection.execute("INSERT INTO notes (body) VALUES (?)", ("password in sqlite viewer",))
                connection.commit()
            finally:
                connection.close()
            json_path = root / "structured.json"
            json_path.write_text(json.dumps({"case": "CASE-001", "hit": {"keyword": "password"}}), encoding="utf-8")
            xml_path = root / "structured.xml"
            xml_path.write_text("<root><event id='1'>password xml hit</event></root>", encoding="utf-8")
            eml_path = root / "message.eml"
            eml_path.write_text(
                "From: alice@example.com\n"
                "To: bob@example.com\n"
                "Subject: Password review\n"
                "Date: Mon, 27 Apr 2026 12:00:00 +0900\n"
                "MIME-Version: 1.0\n"
                "Content-Type: multipart/mixed; boundary=\"rapid-boundary\"\n"
                "\n"
                "--rapid-boundary\n"
                "Content-Type: text/plain; charset=\"utf-8\"\n"
                "\n"
                "password email body\n"
                "--rapid-boundary\n"
                "Content-Type: text/plain; name=\"note.txt\"\n"
                "Content-Disposition: attachment; filename=\"note.txt\"\n"
                "\n"
                "attached password note\n"
                "--rapid-boundary--\n",
                encoding="utf-8",
            )
            binary_path = root / "binary.bin"
            binary_path.write_bytes(b"\x00\x01RapidTriage\xff" * 300)
            image_path = root / "screen.png"
            from PIL import Image

            Image.new("RGB", (16, 12), "white").save(image_path)
            similar_image_path = root / "screen-copy.png"
            Image.new("RGB", (16, 12), "white").save(similar_image_path)
            image_path.with_name("screen.ocr.txt").write_text("이미지 OCR password", encoding="utf-8")
            image_path.with_name("screen.translation.txt").write_text("translated OCR password", encoding="utf-8")
            media_path = root / "call.wav"
            with wave.open(str(media_path), "wb") as wav_file:
                wav_file.setnchannels(1)
                wav_file.setsampwidth(2)
                wav_file.setframerate(8000)
                wav_file.writeframes(b"\x00\x00" * 8000)
            media_path.with_suffix(".wav.srt").write_text("1\n00:00:00,000 --> 00:00:01,000\npassword spoken\n", encoding="utf-8")
            client = api_test_client(RunJobStore())

            response = client.post(
                "/api/runs",
                json={
                    "root": str(root),
                    "mode": "fraud",
                    "output_dir": str(output_dir),
                    "read_only": True,
                    "wait": True,
                },
            )

            self.assertEqual(response.status_code, 202, response.text)
            run_payload = response.json()
            self.assertEqual(run_payload["status"], "completed")
            self.assertEqual(run_payload["summary"]["mode"], "fraud")

            run_id = run_payload["run_id"]
            summary_response = client.get(f"/api/runs/{run_id}/summary")
            files_response = client.get(f"/api/runs/{run_id}/files")
            timeline_response = client.get(f"/api/runs/{run_id}/timeline")
            indicators_response = client.get(f"/api/runs/{run_id}/indicators", params={"offset": 0, "limit": 5})
            search_response = client.get(
                f"/api/runs/{run_id}/search",
                params={"keyword": "password", "ocr": "false", "keyword_pack": "credentials"},
            )
            docs_index_search_response = client.get(
                f"/api/runs/{run_id}/docs-index-search",
                params={"keyword": "password", "limit": 5},
            )

            self.assertEqual(summary_response.status_code, 200)
            self.assertEqual(files_response.status_code, 200)
            self.assertEqual(timeline_response.status_code, 200)
            self.assertEqual(indicators_response.status_code, 200)
            self.assertEqual(search_response.status_code, 200)
            self.assertEqual(docs_index_search_response.status_code, 200, docs_index_search_response.text)
            docs_index_payload = docs_index_search_response.json()
            self.assertEqual(docs_index_payload["command"], "docs-index-search")
            self.assertEqual(docs_index_payload["api_profile"]["gui_binding"], "docs-index-sidecar-search")
            self.assertGreaterEqual(docs_index_payload["summary"]["matched_document_count"], 1)
            self.assertFalse(docs_index_payload["summary"]["stores_full_text"])
            self.assertIn("source_viewer_url", docs_index_payload["results"][0])
            self.assertIn("keyword=password", docs_index_payload["results"][0]["source_search_url"])
            self.assertEqual(docs_index_payload["results"][0]["source"], "docs-index")
            self.assertTrue(docs_index_payload["results"][0]["pointer"].startswith("docs-index://document/"))
            self.assertEqual(
                docs_index_payload["results"][0]["source_viewer_action_profile"]["profile_version"],
                "search-result-source-viewer-actions-v1",
            )
            self.assertEqual(
                docs_index_payload["results"][0]["review_note_citation"]["profile_version"],
                "docs-index-review-note-citation-v1",
            )
            self.assertIn("Docs-index hit:", docs_index_payload["results"][0]["review_note_citation"]["text"])
            self.assertIn("Result hash:", docs_index_payload["results"][0]["review_note_citation"]["text"])
            docs_index_actions = {
                action["id"]: action
                for action in docs_index_payload["results"][0]["source_viewer_action_profile"]["actions"]
            }
            self.assertIn("keyword=password", docs_index_actions["search-inside-source"]["url"])
            self.assertEqual(docs_index_actions["search-inside-source"]["keywords"], ["password"])
            self.assertFalse(docs_index_actions["save-review"]["enabled"])
            self.assertIn(
                "bookmark-source-mapping-required",
                docs_index_payload["results"][0]["source_viewer_action_profile"]["blockers"],
            )
            output_preview_response = client.get(f"/api/runs/{run_id}/outputs/report/preview")
            self.assertEqual(output_preview_response.status_code, 200, output_preview_response.text)
            output_preview = output_preview_response.json()
            self.assertEqual(output_preview["command"], "run-output-preview")
            self.assertEqual(output_preview["output_name"], "report")
            self.assertEqual(output_preview["preview_type"], "text")
            self.assertIn("rapidtriage-run-report", output_preview["path"])
            self.assertIn("/outputs/report/file", output_preview["download_url"])
            self.assertEqual(output_preview["output_preview_profile"]["profile_version"], "run-output-preview-v1")
            self.assertTrue(output_preview["output_preview_profile"]["bounded"])
            self.assertEqual(
                output_preview["output_preview_profile"]["reportability_decision"]["allowed_use"],
                "analyst-output-verification-and-workflow-handoff",
            )
            self.assertEqual(files_response.json()["command"], "files")
            self.assertEqual(timeline_response.json()["command"], "timeline")
            self.assertEqual(indicators_response.json()["command"], "indicators")
            self.assertEqual(indicators_response.json()["pagination"]["collection"], "indicators")
            self.assertGreaterEqual(indicators_response.json()["summary"]["indicator_count"], 1)
            ti_feed_path = Path(tmp_dir) / "local-ti-feed.json"
            ti_feed_path.write_text(
                json.dumps(
                    {
                        "plugin": {"name": "api-local-feed", "version": "2026.05"},
                        "indicators": [
                            {
                                "type": "domain",
                                "value": "download.example",
                                "severity": "medium",
                                "source": "api-fixture",
                                "note": "Known download pivot for API review.",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            ti_response = client.get(
                f"/api/runs/{run_id}/indicators/ti-enrichment",
                params={"ti_feed": str(ti_feed_path), "limit": 10},
            )
            self.assertEqual(ti_response.status_code, 200, ti_response.text)
            ti_payload = ti_response.json()
            self.assertEqual(ti_payload["command"], "indicator-ti-enrichment")
            self.assertEqual(ti_payload["profile_version"], "ioc-ti-enrichment-review-package-v1")
            self.assertTrue(ti_payload["local_only"])
            self.assertTrue(ti_payload["no_external_calls"])
            self.assertEqual(ti_payload["summary"]["ti_feed_count"], 1)
            self.assertGreaterEqual(ti_payload["summary"]["matched_indicator_count"], 1)
            self.assertEqual(ti_payload["ti_feed_sources"][0]["name"], "api-local-feed")
            self.assertEqual(ti_payload["ti_feed_sources"][0]["version"], "2026.05")
            self.assertEqual(len(ti_payload["ti_feed_sources"][0]["sha256"]), 64)
            self.assertEqual(ti_payload["core_accuracy_gates"][0]["gap_id"], "#63")
            self.assertIn("offline feed provenance", ti_payload["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("ioc-ti enrichment manifest", ti_payload["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertEqual(
                ti_payload["ioc_ti_enrichment_manifest_hash"],
                ti_payload["ioc_ti_enrichment_manifest"]["manifest_hash"],
            )
            self.assertGreaterEqual(ti_payload["ioc_ti_enrichment_manifest"]["indicator_row_hash_count"], 1)
            self.assertEqual(
                ti_payload["ti_feed_sources"][0]["ti_feed_manifest_hash"],
                ti_payload["ti_feed_sources"][0]["ti_feed_manifest"]["manifest_hash"],
            )
            self.assertEqual(
                ti_payload["reportability_decision"]["allowed_use"],
                "offline-ioc-ti-triage-pivot",
            )
            self.assertTrue(any(item.get("ti_review_status") == "feed-match-review-required" for item in ti_payload["indicators"]))
            indicator_bookmark_response = client.post(
                f"/api/runs/{run_id}/bookmarks",
                json={
                    "source": "indicators",
                    "pointer": "/indicators/0",
                    "tag": "ioc",
                    "review_status": "needs-review",
                },
            )
            self.assertEqual(indicator_bookmark_response.status_code, 200, indicator_bookmark_response.text)
            self.assertEqual(
                indicator_bookmark_response.json()["case"]["bookmarks"][0]["reference"]["command"],
                "indicators",
            )
            self.assertEqual(search_response.json()["command"], "search")
            self.assertGreaterEqual(search_response.json()["summary"]["match_count"], 1)
            self.assertEqual(
                search_response.json()["keyword_pack_selection_profile"]["profile_version"],
                "keyword-pack-selection-profile-v1",
            )
            self.assertIn("credentials", search_response.json()["keyword_pack_selection_profile"]["selected_pack_names"])
            self.assertIn("#62", search_response.json()["keyword_pack_selection_profile"]["commercial_gap_ids"])
            selection_manifest = search_response.json()["keyword_pack_selection_profile"]["keyword_pack_selection_manifest"]
            self.assertEqual(selection_manifest["manifest_version"], "keyword-pack-selection-manifest-v1")
            self.assertEqual(
                search_response.json()["keyword_pack_selection_profile"]["keyword_pack_selection_manifest_hash"],
                selection_manifest["manifest_hash"],
            )
            selection_plan = search_response.json()["keyword_pack_selection_profile"]["keyword_pack_report_grade_validation_plan"]
            self.assertEqual(selection_plan["profile_version"], "keyword-pack-report-grade-validation-plan-v1")
            self.assertEqual(selection_plan["plan_context"], "selection")
            self.assertEqual(selection_plan["keyword_pack_manifest_sha256"], selection_manifest["manifest_hash"])
            self.assertEqual(
                search_response.json()["keyword_pack_selection_profile"]["keyword_pack_report_grade_validation_plan_hash"],
                selection_plan["validation_plan_sha256"],
            )
            self.assertEqual(search_response.json()["keyword_pack_selection_profile"]["report_grade_ready_slot_count"], 6)
            self.assertEqual(search_response.json()["keyword_pack_selection_profile"]["report_grade_blocking_slot_count"], 6)
            self.assertIn("per-case-pack-editor-audit-required", selection_plan["blockers"])
            self.assertIn("language-domain-pack-corpus-required", selection_plan["blockers"])
            self.assertGreaterEqual(selection_manifest["keyword_row_hash_count"], 1)
            self.assertGreaterEqual(len(selection_manifest["keyword_rows"]), 1)
            self.assertIn(
                "keyword row hashes",
                search_response.json()["keyword_pack_selection_profile"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertIn(
                "keyword-pack report-grade validation plan",
                search_response.json()["keyword_pack_selection_profile"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertEqual(
                search_response.json()["keyword_pack_selection_profile"]["commercial_uplift_evidence"]["item_numbers"],
                [62],
            )
            self.assertEqual(
                search_response.json()["keyword_pack_selection_profile"]["commercial_uplift_evidence"]["large_data_controls"]["keyword_pack_manifest_hash"],
                selection_manifest["manifest_hash"],
            )
            self.assertEqual(
                search_response.json()["keyword_pack_selection_profile"]["commercial_uplift_evidence"]["large_data_controls"]["keyword_pack_report_grade_validation_plan_hash"],
                selection_plan["validation_plan_sha256"],
            )
            self.assertEqual(search_response.json()["workbench_search_profile"]["item_number"], 16)
            self.assertIn("documents", search_response.json()["workbench_search_profile"]["target_sources"])
            self.assertEqual(
                search_response.json()["workbench_search_profile"]["reportability_decision"]["allowed_use"],
                "case-wide-triage-and-review-routing",
            )
            document_match = next(
                item
                for item in search_response.json()["matches"]
                if item["source"] == "documents" and item["path"].endswith(".txt")
            )
            self.assertIn("metadata", document_match)
            self.assertEqual(document_match["source_verification_profile"]["profile_version"], "unified-search-source-verification-v1")
            self.assertTrue(document_match["source_verification_profile"]["viewer_supported"])
            self.assertEqual(
                search_response.json()["search_result_source_action_profile"]["profile_version"],
                "search-result-source-viewer-actions-summary-v1",
            )
            self.assertEqual(search_response.json()["search_result_source_action_profile"]["qc_prep_item"], 6)
            self.assertGreaterEqual(search_response.json()["search_result_source_action_profile"]["actionable_viewer_count"], 1)
            action_profile = document_match["source_viewer_action_profile"]
            self.assertEqual(action_profile["profile_version"], "search-result-source-viewer-actions-v1")
            self.assertEqual(action_profile["qc_prep_item"], 6)
            self.assertTrue(action_profile["viewer_supported"])
            self.assertEqual(action_profile["review_context"]["source"], "docs")
            self.assertEqual(
                {action["id"] for action in action_profile["actions"]},
                {"open-source-viewer", "open-source-file", "search-inside-source", "pin-compare", "save-review"},
            )
            self.assertIn("/source-preview", next(action["url"] for action in action_profile["actions"] if action["id"] == "open-source-viewer"))
            self.assertEqual(
                search_response.json()["workbench_search_profile"]["source_verification_summary"]["profile_version"],
                "unified-search-source-verification-summary-v1",
            )
            source_response = client.get(f"/api/runs/{run_id}/source-file", params={"path": document_match["path"]})
            self.assertEqual(source_response.status_code, 200)
            self.assertIn("password", source_response.text)
            preview_response = client.get(f"/api/runs/{run_id}/source-preview", params={"path": document_match["path"]})
            self.assertEqual(preview_response.status_code, 200)
            preview_payload = preview_response.json()
            self.assertEqual(preview_payload["preview_type"], "text")
            self.assertIn("password", preview_payload["text"])
            self.assertEqual(preview_payload["viewer_metadata"]["parser_version"], "2")
            self.assertIn("source-search", preview_payload["search_url"])
            self.assertIn("Preview is read-only", preview_payload["viewer_limitations"][0])
            self.assertEqual(
                preview_payload["source_viewer_specialization_profile"]["profile_version"],
                "source-viewer-specialization-v1",
            )
            self.assertEqual(preview_payload["source_viewer_specialization_profile"]["item_number"], 18)
            self.assertEqual(
                preview_payload["source_viewer_specialization_profile"]["viewer_family"],
                "document-text-preview",
            )
            self.assertTrue(
                preview_payload["source_viewer_specialization_profile"]["default_layout"]["metadata_collapsed_by_default"]
            )
            self.assertTrue(
                preview_payload["source_viewer_specialization_profile"]["supported_viewer_features"]["text_preview"]
            )
            self.assertIn(
                "source-search",
                preview_payload["source_viewer_specialization_profile"]["citation_contract"]["search_inside_file_url"],
            )
            self.assertEqual(
                preview_payload["review_evidence_tray_profile"]["profile_version"],
                "review-evidence-tray-profile-v1",
            )
            self.assertEqual(preview_payload["review_evidence_tray_profile"]["item_number"], 19)
            self.assertTrue(preview_payload["review_evidence_tray_profile"]["tray_item_contract"]["include_in_report"])
            self.assertIn("relevant", preview_payload["review_evidence_tray_profile"]["default_review_states"])
            self.assertIn(
                "hash=true",
                preview_payload["review_evidence_tray_profile"]["source_actions"]["hash_source"],
            )
            self.assertIn("#73", preview_payload["viewer_sandbox"]["commercial_gap_ids"])
            self.assertFalse(preview_payload["viewer_sandbox"]["executes_content"])
            self.assertEqual(
                preview_payload["viewer_sandbox"]["preview_sandbox_policy_profile"]["profile_version"],
                "preview-sandbox-policy-profile-v1",
            )
            self.assertEqual(
                preview_payload["viewer_sandbox"]["preview_sandbox_policy_profile"]["renderer_strategy"],
                "escaped-bounded-data-rendering",
            )
            self.assertFalse(preview_payload["viewer_sandbox"]["preview_sandbox_policy_profile"]["external_network_access"])
            source_sandbox_manifest = preview_payload["viewer_sandbox"]["source_preview_sandbox_manifest"]
            self.assertEqual(source_sandbox_manifest["profile_version"], "source-preview-sandbox-manifest-v1")
            self.assertEqual(source_sandbox_manifest["item_number"], 73)
            self.assertRegex(source_sandbox_manifest["source_policy_row"]["row_hash"], r"^[0-9a-f]{64}$")
            self.assertRegex(source_sandbox_manifest["row_head_hash"], r"^[0-9a-f]{64}$")
            self.assertEqual(
                preview_payload["viewer_sandbox"]["source_preview_sandbox_manifest_hash"],
                source_sandbox_manifest["manifest_hash"],
            )
            preview_validation_plan = preview_payload["viewer_sandbox"][
                "preview_sandbox_report_grade_validation_plan"
            ]
            self.assertEqual(
                preview_validation_plan["profile_version"],
                "preview-sandbox-report-grade-validation-plan-v1",
            )
            self.assertEqual(
                preview_payload["viewer_sandbox"]["preview_sandbox_report_grade_validation_plan_hash"],
                preview_validation_plan["validation_plan_sha256"],
            )
            self.assertEqual(preview_validation_plan["ready_slot_count"], 6)
            self.assertEqual(preview_validation_plan["blocking_slot_count"], 6)
            self.assertEqual(preview_validation_plan["source_preview_sandbox_manifest_hash"], source_sandbox_manifest["manifest_hash"])
            self.assertIn(
                "active-content-blocking",
                {slot["slot_id"] for slot in preview_validation_plan["ready_slots"]},
            )
            self.assertIn(
                "os-level-renderer-sandbox",
                {slot["slot_id"] for slot in preview_validation_plan["blocking_slots"]},
            )
            self.assertEqual(preview_payload["viewer_sandbox"]["core_accuracy_gates"][0]["gap_id"], "#73")
            self.assertIn("read-only bounded preview", preview_payload["viewer_sandbox"]["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn(
                "preview sandbox policy profile emitted",
                preview_payload["viewer_sandbox"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertIn(
                "preview policy row hashes emitted",
                preview_payload["viewer_sandbox"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertIn(
                "preview sandbox report-grade validation plan emitted",
                preview_payload["viewer_sandbox"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            active_html = root / "Users" / "alice" / "Desktop" / "active.html"
            active_html.write_text("<script>fetch('https://example.invalid')</script>", encoding="utf-8")
            html_preview = build_source_preview("run-1", active_html)
            self.assertTrue(html_preview["viewer_sandbox"]["active_content_blocked"])
            self.assertFalse(html_preview["viewer_sandbox"]["executes_content"])
            self.assertFalse(html_preview["viewer_sandbox"]["external_network_access"])
            self.assertTrue(
                html_preview["viewer_sandbox"]["source_preview_sandbox_manifest"][
                    "active_content_blocking_required"
                ]
            )
            self.assertEqual(preview_payload["viewer_sandbox"]["trusted_preview_sandbox_diff"]["status"], "missing")
            sandbox_diff = build_preview_sandbox_trusted_diff(
                preview_payload["viewer_sandbox"],
                preview_payload["viewer_sandbox"],
            )
            sandbox_gates = preview_sandbox_core_accuracy_gates(
                source_path=Path(document_match["path"]),
                active_content_blocked=preview_payload["viewer_sandbox"]["active_content_blocked"],
                max_chars=preview_payload["viewer_sandbox"]["max_inline_text_chars"],
                policy_profile=preview_payload["viewer_sandbox"]["preview_sandbox_policy_profile"],
                trusted_diff=sandbox_diff,
            )
            self.assertEqual(sandbox_diff["status"], "pass")
            self.assertIn("trusted preview sandbox/no-exec diff pass", sandbox_gates[0]["satisfied_checks"])
            self.assertIn("#51", preview_payload["review_workflow"]["commercial_gap_ids"])
            self.assertIn("#52", preview_payload["compare_workflow"]["commercial_gap_ids"])
            self.assertEqual(preview_payload["analyst_workbench_profile"]["commercial_batch_id"], "commercial-uplift-051-060")
            self.assertEqual(preview_payload["analyst_workbench_profile"]["item_numbers"], list(range(51, 61)))
            self.assertTrue(
                preview_payload["analyst_workbench_profile"]["workflow_contract"]["current_file_search"]["implemented"]
            )
            self.assertEqual(
                preview_payload["analyst_workbench_profile"]["workflow_contract"]["specialized_viewer"]["viewer_family"],
                "document-text-preview",
            )
            self.assertEqual(
                preview_payload["analyst_workbench_profile"]["workflow_contract"]["specialized_viewer"][
                    "specialization_profile"
                ],
                "source-viewer-specialization-v1",
            )
            stage10_matrix = preview_payload["analyst_workbench_profile"]["stage10_capability_matrix"]
            self.assertEqual(stage10_matrix["profile_version"], "stage10-review-viewer-capability-matrix-v1")
            self.assertEqual(stage10_matrix["implemented_count"], 10)
            self.assertEqual(stage10_matrix["capability_count"], 10)
            self.assertEqual(len(preview_payload["analyst_workbench_profile"]["stage10_capability_matrix_hash"]), 64)
            by_item = {entry["item_number"]: entry for entry in stage10_matrix["entries"]}
            self.assertTrue(by_item[51]["implemented"])
            self.assertTrue(by_item[52]["implemented"])
            self.assertTrue(by_item[53]["implemented"])
            self.assertTrue(by_item[54]["implemented"])
            self.assertTrue(by_item[55]["implemented"])
            self.assertTrue(by_item[56]["implemented"])
            self.assertTrue(by_item[57]["implemented"])
            self.assertTrue(by_item[58]["implemented"])
            self.assertTrue(by_item[59]["implemented"])
            self.assertTrue(by_item[60]["implemented"])
            self.assertIn("trusted-duplicate-manifest-required", by_item[60]["commercial_blockers"])
            self.assertEqual(
                stage10_matrix["reportability_decision"]["decision"],
                "do-not-claim-stage10-commercial-grade-without-trusted-viewer-corpora",
            )
            self.assertEqual(preview_payload["review_workflow"]["core_accuracy_gates"][0]["gap_id"], "#51")
            self.assertEqual(preview_payload["compare_workflow"]["core_accuracy_gates"][0]["gap_id"], "#52")
            self.assertEqual(preview_payload["review_workflow"]["commercial_uplift_evidence"]["item_numbers"], [51])
            self.assertIn(
                "review status fields persisted",
                preview_payload["review_workflow"]["commercial_uplift_evidence"]["passed_validation_check_ids"],
            )
            self.assertEqual(
                preview_payload["review_workflow"]["commercial_uplift_evidence"]["reportability_decision"]["allowed_use"],
                "single-user-review-status-triage-pivot",
            )
            self.assertEqual(preview_payload["compare_workflow"]["commercial_uplift_evidence"]["item_numbers"], [52])
            self.assertEqual(
                preview_payload["compare_workflow"]["commercial_uplift_evidence"]["reportability_decision"]["decision"],
                "do-not-report-compare-output-as-semantic-diff-complete",
            )
            self.assertEqual(preview_payload["compare_pin_profile"]["profile_version"], "source-compare-pin-profile-v1")
            self.assertEqual(preview_payload["compare_pin_profile"]["item_number"], 20)
            self.assertEqual(preview_payload["compare_pin_profile"]["max_pinned_items"], 3)
            self.assertIn("bounded-text-diff", preview_payload["compare_pin_profile"]["supported_comparison_modes"])
            self.assertIn(
                "persistent-compare-notes-not-yet-implemented",
                preview_payload["compare_pin_profile"]["commercial_grade_blockers"],
            )
            self.assertEqual(
                {action["id"] for action in preview_payload["viewer_actions"]},
                {"download", "hash", "search-current-file", "pin-compare", "save-review"},
            )
            compare_action = next(action for action in preview_payload["viewer_actions"] if action["id"] == "pin-compare")
            review_action = next(action for action in preview_payload["viewer_actions"] if action["id"] == "save-review")
            self.assertEqual(compare_action["max_pinned_items"], 3)
            self.assertIn("#51", review_action["commercial_gap_ids"])
            metadata_response = client.get(
                f"/api/runs/{run_id}/source-metadata",
                params={"path": document_match["path"], "hash": "true"},
            )
            self.assertEqual(metadata_response.status_code, 200)
            metadata_payload = metadata_response.json()
            self.assertEqual(metadata_payload["command"], "source-metadata")
            self.assertEqual(metadata_payload["hash_status"], "computed")
            self.assertEqual(metadata_payload["hashes"]["sha256"], hash_file(Path(document_match["path"]), "sha256"))
            self.assertIn("#76", metadata_payload["hash_cache_assessment"]["commercial_gap_ids"])
            self.assertEqual(metadata_payload["hash_cache_assessment"]["core_accuracy_gates"][0]["gap_id"], "#76")
            file_search_response = client.get(
                f"/api/runs/{run_id}/source-search",
                params={"path": document_match["path"], "keyword": "password"},
            )
            self.assertEqual(file_search_response.status_code, 200)
            file_search_payload = file_search_response.json()
            self.assertEqual(file_search_payload["command"], "source-search")
            self.assertEqual(file_search_payload["summary"]["match_count"], 1)
            self.assertEqual(file_search_payload["source_search_profile"]["item_number"], 17)
            self.assertEqual(
                file_search_payload["source_search_profile"]["reportability_decision"]["allowed_use"],
                "current-file-verification-pivot",
            )
            self.assertEqual(file_search_payload["matches"][0]["keyword"], "password")
            self.assertEqual(
                file_search_payload["matches"][0]["citation_profile"]["profile_version"],
                "current-file-search-citation-v1",
            )
            self.assertEqual(file_search_payload["matches"][0]["citation_profile"]["locator_type"], "text-line-offset")
            self.assertTrue(file_search_payload["matches"][0]["citation_profile"]["ready_for_review_note"])
            self.assertEqual(
                file_search_payload["matches"][0]["citation_profile"]["report_draft_profile"]["profile_version"],
                "current-file-search-report-draft-profile-v1",
            )
            self.assertEqual(file_search_payload["matches"][0]["citation_profile"]["report_draft_profile"]["qc_prep_item"], 14)
            self.assertTrue(file_search_payload["matches"][0]["citation_profile"]["report_draft_profile"]["ready_for_report_draft"])
            self.assertIn("password", file_search_payload["matches"][0]["snippet"].lower())
            self.assertEqual(len(file_search_payload["matches"][0]["match_id"]), 16)
            self.assertEqual(file_search_payload["matches"][0]["pointer"], "source-search:/matches/0")
            self.assertIn("line", file_search_payload["matches"][0]["citation"])
            self.assertEqual(file_search_payload["matches"][0]["locator"]["keyword"], "password")
            self.assertIn("verify source hashes", file_search_payload["matches"][0]["review_hint"])
            sqlite_preview_response = client.get(f"/api/runs/{run_id}/source-preview", params={"path": str(sqlite_path)})
            self.assertEqual(sqlite_preview_response.status_code, 200, sqlite_preview_response.text)
            sqlite_preview = sqlite_preview_response.json()
            self.assertEqual(sqlite_preview["preview_type"], "sqlite")
            self.assertEqual(sqlite_preview["sqlite"]["tables"][0]["name"], "notes")
            self.assertEqual(sqlite_preview["sqlite"]["tables"][0]["rows"][0]["values"]["body"], "password in sqlite viewer")
            preview_row = sqlite_preview["sqlite"]["tables"][0]["rows"][0]
            self.assertEqual(preview_row["source_viewer_locator"]["profile_version"], "sqlite-row-source-viewer-locator-v1")
            self.assertEqual(preview_row["source_viewer_locator"]["qc_prep_item"], 11)
            self.assertEqual(preview_row["source_viewer_locator"]["viewer"], "source-sqlite-table")
            self.assertEqual(preview_row["source_viewer_locator"]["table"], "notes")
            self.assertEqual(preview_row["source_viewer_locator"]["rowid"], 1)
            self.assertEqual(preview_row["source_viewer_locator"]["primary_key_values"], {"id": 1})
            self.assertTrue(preview_row["source_viewer_locator"]["review_note_ready"])
            self.assertEqual(preview_row["review_note_citation"]["profile_version"], "sqlite-row-review-note-citation-v1")
            self.assertIn("locator=", preview_row["review_note_citation"]["text"])
            self.assertIn("database_metadata", sqlite_preview["sqlite"])
            self.assertTrue(
                any(column["name"] == "body" for column in sqlite_preview["sqlite"]["tables"][0]["column_details"])
            )
            self.assertIn("CREATE TABLE notes", sqlite_preview["sqlite"]["tables"][0]["schema_sql"])
            self.assertIn("schema-sql", sqlite_preview["sqlite"]["review_features"])
            self.assertIn("#54", sqlite_preview["sqlite"]["sqlite_viewer_assessment"]["commercial_gap_ids"])
            self.assertEqual(sqlite_preview["sqlite"]["core_accuracy_gates"][0]["gap_id"], "#54")
            sqlite_uplift = sqlite_preview["sqlite"]["commercial_uplift_evidence"]
            self.assertEqual(sqlite_uplift["item_numbers"], [54])
            self.assertIn("read-only SQLite open", sqlite_uplift["passed_validation_check_ids"])
            self.assertIn("SQLite viewer report-grade validation plan", sqlite_uplift["passed_validation_check_ids"])
            self.assertFalse(sqlite_uplift["large_data_controls"]["deleted_row_recovery"])
            self.assertTrue(sqlite_uplift["large_data_controls"]["table_pagination_api"])
            self.assertTrue(sqlite_uplift["large_data_controls"]["where_builder_api"])
            self.assertTrue(sqlite_uplift["large_data_controls"]["sqlite_viewer_report_grade_validation_plan_present"])
            self.assertEqual(sqlite_uplift["large_data_controls"]["sqlite_viewer_report_grade_ready_slot_count"], 6)
            self.assertEqual(sqlite_uplift["large_data_controls"]["sqlite_viewer_report_grade_blocking_slot_count"], 6)
            self.assertEqual(sqlite_preview["sqlite"]["table_page_profile"]["profile_version"], "sqlite-table-page-profile-v1")
            self.assertTrue(sqlite_preview["sqlite"]["table_page_profile"]["supports_offset_pagination"])
            self.assertFalse(sqlite_preview["sqlite"]["table_page_profile"]["executes_arbitrary_sql"])
            self.assertIn("source-sqlite-table", sqlite_preview["sqlite"]["table_page_profile"]["table_links"][0]["first_page_url"])
            self.assertEqual(
                sqlite_preview["sqlite"]["sqlite_preview_manifest"]["manifest_version"],
                "sqlite-preview-source-manifest-v1",
            )
            self.assertEqual(sqlite_preview["sqlite"]["sqlite_preview_manifest_hash"], sqlite_preview["sqlite"]["sqlite_preview_manifest"]["manifest_hash"])
            self.assertEqual(sqlite_preview["sqlite"]["sqlite_preview_manifest"]["source_viewer_locator"]["viewer"], "source-sqlite")
            self.assertGreaterEqual(sqlite_preview["sqlite"]["sqlite_preview_manifest"]["table_hash_count"], 1)
            self.assertGreaterEqual(sqlite_preview["sqlite"]["sqlite_preview_manifest"]["row_hash_count"], 1)
            sqlite_plan = sqlite_preview["sqlite"]["sqlite_viewer_report_grade_validation_plan"]
            self.assertEqual(sqlite_plan["profile_version"], "sqlite-viewer-report-grade-validation-plan-v1")
            self.assertEqual(sqlite_plan["item_number"], 54)
            self.assertEqual(sqlite_plan["gap_id"], "#54")
            self.assertEqual(sqlite_preview["sqlite"]["sqlite_viewer_report_grade_validation_plan_hash"], sqlite_plan["validation_plan_sha256"])
            self.assertEqual(sqlite_plan["ready_slot_count"], 6)
            self.assertEqual(sqlite_plan["blocking_slot_count"], 6)
            self.assertIn("sqlite-deleted-row-and-wal-recovery-required", sqlite_plan["blockers"])
            manifest_row = sqlite_preview["sqlite"]["sqlite_preview_manifest"]["tables"][0]["row_hashes"][0]
            self.assertEqual(manifest_row["source_viewer_locator"]["profile_version"], "sqlite-row-source-viewer-locator-v1")
            self.assertEqual(manifest_row["review_note_citation"]["qc_prep_item"], 11)
            self.assertIn(
                "SQLite preview source manifest",
                sqlite_preview["sqlite"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertIn("SQLite row hashes", sqlite_preview["sqlite"]["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn(
                "SQLite viewer report-grade validation plan",
                sqlite_preview["sqlite"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertEqual(
                sqlite_uplift["reportability_decision"]["allowed_use"],
                "read-only-sqlite-preview-triage-pivot",
            )
            self.assertIn(
                "deleted-row-and-wal-recovery-not-implemented-in-viewer",
                sqlite_uplift["reportability_decision"]["blockers"],
            )
            self.assertEqual(sqlite_preview["sqlite"]["trusted_sqlite_viewer_diff"]["status"], "missing")
            self.assertIn(
                "sqlite-viewer-trusted-query-schema-diff-required",
                sqlite_uplift["reportability_decision"]["blockers"],
            )
            self.assertIn("read-only SQLite open", sqlite_preview["sqlite"]["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("#74", sqlite_preview["sqlite"]["sqlite_fts_optimization_assessment"]["commercial_gap_ids"])
            self.assertIn("#74", sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["commercial_gap_ids"])
            self.assertEqual(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["functional_priority_profile"]["item_number"],
                32,
            )
            self.assertTrue(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["functional_priority_profile"]["controls"]["bounded_row_preview"]
            )
            self.assertEqual(sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["core_accuracy_gates"][0]["gap_id"], "#74")
            self.assertGreaterEqual(sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["searchable_text_column_count"], 1)
            self.assertEqual(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["query_plan_profile"]["profile_version"],
                "sqlite-preview-query-plan-profile-v1",
            )
            self.assertEqual(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["sqlite_fts_optimization_manifest"]["profile_version"],
                "sqlite-fts-optimization-manifest-v1",
            )
            self.assertEqual(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["sqlite_fts_optimization_manifest"]["item_number"],
                32,
            )
            self.assertEqual(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["sqlite_fts_optimization_manifest"]["gap_id"],
                "#32",
            )
            self.assertRegex(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["query_plan_profile"]["plan_hash"],
                r"^[0-9a-f]{64}$",
            )
            self.assertGreaterEqual(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["query_plan_profile"]["plan_row_hash_count"],
                1,
            )
            self.assertRegex(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["query_plan_profile"]["plan_row_head_hash"],
                r"^[0-9a-f]{64}$",
            )
            self.assertRegex(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["query_plan_profile"]["plans"][0]["row_hash"],
                r"^[0-9a-f]{64}$",
            )
            self.assertRegex(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["sqlite_fts_optimization_manifest"]["manifest_hash"],
                r"^[0-9a-f]{64}$",
            )
            self.assertEqual(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["sqlite_fts_optimization_manifest"][
                    "query_plan_row_head_hash"
                ],
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["query_plan_profile"][
                    "plan_row_head_hash"
                ],
            )
            self.assertEqual(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["sqlite_fts_optimization_manifest_hash"],
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["sqlite_fts_optimization_manifest"]["manifest_hash"],
            )
            self.assertEqual(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["functional_priority_profile"]["controls"]["optimization_manifest_hash"],
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["sqlite_fts_optimization_manifest"]["manifest_hash"],
            )
            large_sqlite_plan = sqlite_preview["sqlite"]["large_sqlite_fts_optimization"][
                "large_sqlite_fts_report_grade_validation_plan"
            ]
            self.assertEqual(
                large_sqlite_plan["profile_version"],
                "large-sqlite-fts-report-grade-validation-plan-v1",
            )
            self.assertEqual(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"][
                    "large_sqlite_fts_report_grade_validation_plan_hash"
                ],
                large_sqlite_plan["validation_plan_sha256"],
            )
            self.assertEqual(large_sqlite_plan["ready_slot_count"], 6)
            self.assertEqual(large_sqlite_plan["blocking_slot_count"], 6)
            self.assertEqual(
                large_sqlite_plan["sqlite_fts_optimization_manifest_hash"],
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["sqlite_fts_optimization_manifest"][
                    "manifest_hash"
                ],
            )
            self.assertIn(
                "query-plan-row-hashes",
                {slot["slot_id"] for slot in large_sqlite_plan["ready_slots"]},
            )
            self.assertIn(
                "10m-row-query-plan-regression",
                {slot["slot_id"] for slot in large_sqlite_plan["blocking_slots"]},
            )
            self.assertIn(
                "bounded query plan profile emitted",
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertIn(
                "SQLite/FTS optimization manifest hash emitted",
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertIn(
                "query plan row hashes emitted",
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertIn(
                "large SQLite/FTS report-grade validation plan emitted",
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertEqual(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["trusted_large_sqlite_fts_diff"]["status"],
                "missing",
            )
            fts_diff = build_large_sqlite_fts_trusted_diff(
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"],
                sqlite_preview["sqlite"]["large_sqlite_fts_optimization"],
            )
            fts_gates = large_sqlite_fts_core_accuracy_gates(
                database_metadata=sqlite_preview["sqlite"]["database_metadata"],
                previews=sqlite_preview["sqlite"]["tables"],
                searchable_text_column_count=sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["searchable_text_column_count"],
                preview_row_count=sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["preview_row_count"],
                query_plan_profile=sqlite_preview["sqlite"]["large_sqlite_fts_optimization"]["query_plan_profile"],
                trusted_diff=fts_diff,
            )
            self.assertEqual(fts_diff["status"], "pass")
            self.assertIn("trusted large SQLite/FTS query-plan diff pass", fts_gates[0]["satisfied_checks"])
            self.assertEqual(sqlite_preview["sqlite"]["table_profiles"][0]["name"], "notes")
            self.assertGreaterEqual(sqlite_preview["sqlite"]["table_profiles"][0]["searchable_text_column_count"], 1)
            self.assertTrue(any("SQLite previews show bounded" in item for item in sqlite_preview["viewer_limitations"]))
            sqlite_search_response = client.get(
                f"/api/runs/{run_id}/source-search",
                params={"path": str(sqlite_path), "keyword": "password"},
            )
            self.assertEqual(sqlite_search_response.status_code, 200, sqlite_search_response.text)
            sqlite_search = sqlite_search_response.json()
            self.assertEqual(sqlite_search["summary"]["match_count"], 1)
            self.assertEqual(sqlite_search["matches"][0]["table"], "notes")
            self.assertEqual(sqlite_search["matches"][0]["locator"]["table"], "notes")
            self.assertEqual(
                sqlite_search["matches"][0]["source_viewer_locator"]["profile_version"],
                "sqlite-row-source-viewer-locator-v1",
            )
            self.assertEqual(sqlite_search["matches"][0]["source_viewer_locator"]["column"], "body")
            self.assertEqual(sqlite_search["matches"][0]["source_viewer_locator"]["primary_key_values"], {"id": 1})
            self.assertEqual(
                sqlite_search["matches"][0]["citation_profile"]["review_note_citation"]["profile_version"],
                "sqlite-row-review-note-citation-v1",
            )
            self.assertEqual(sqlite_search["matches"][0]["citation_profile"]["qc_prep_item"], 11)
            self.assertIn("table notes", sqlite_search["matches"][0]["citation"])
            sqlite_page_response = client.get(
                f"/api/runs/{run_id}/source-sqlite-table",
                params={
                    "path": str(sqlite_path),
                    "table": "notes",
                    "offset": 0,
                    "limit": 2,
                    "where_column": "body",
                    "where_contains": "password",
                    "order_by": "id",
                },
            )
            self.assertEqual(sqlite_page_response.status_code, 200, sqlite_page_response.text)
            sqlite_page = sqlite_page_response.json()
            self.assertEqual(sqlite_page["command"], "source-sqlite-table")
            self.assertEqual(sqlite_page["profile_version"], "sqlite-table-page-v1")
            self.assertEqual(sqlite_page["table"], "notes")
            self.assertEqual(sqlite_page["pagination"]["returned"], 1)
            self.assertEqual(sqlite_page["where"]["mode"], "contains")
            self.assertFalse(sqlite_page["where"]["arbitrary_sql_allowed"])
            self.assertEqual(
                sqlite_page["sqlite_table_page_manifest"]["manifest_version"],
                "sqlite-table-page-proof-manifest-v1",
            )
            self.assertEqual(sqlite_page["sqlite_table_page_manifest_hash"], sqlite_page["sqlite_table_page_manifest"]["manifest_hash"])
            self.assertEqual(sqlite_page["sqlite_table_page_manifest"]["source_viewer_locator"]["viewer"], "source-sqlite-table")
            self.assertGreaterEqual(sqlite_page["sqlite_table_page_manifest"]["row_hash_count"], 1)
            self.assertEqual(
                sqlite_page["sqlite_viewer_report_grade_validation_plan_hash"],
                sqlite_page["sqlite_viewer_report_grade_validation_plan"]["validation_plan_sha256"],
            )
            self.assertEqual(sqlite_page["sqlite_viewer_report_grade_validation_plan"]["ready_slot_count"], 6)
            self.assertEqual(sqlite_page["sqlite_viewer_report_grade_validation_plan"]["blocking_slot_count"], 6)
            self.assertEqual(sqlite_page["rows"][0]["source_viewer_locator"]["profile_version"], "sqlite-row-source-viewer-locator-v1")
            self.assertEqual(sqlite_page["rows"][0]["source_viewer_locator"]["query_hash"], sqlite_page["sqlite_table_page_manifest"]["query_hash"])
            self.assertEqual(sqlite_page["rows"][0]["review_note_citation"]["qc_prep_item"], 11)
            self.assertEqual(
                sqlite_page["sqlite_table_page_manifest"]["rows"][0]["source_viewer_locator"]["locator_sha256"],
                sqlite_page["rows"][0]["source_viewer_locator"]["locator_sha256"],
            )
            self.assertIn("SQLite table page proof manifest", sqlite_page["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("SQLite viewer report-grade validation plan", sqlite_page["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("password", sqlite_page["rows"][0]["values"]["body"])
            self.assertIn("sqlite_table=notes", sqlite_page["copy_safe_citation"]["text"])
            json_preview_response = client.get(f"/api/runs/{run_id}/source-preview", params={"path": str(json_path)})
            self.assertEqual(json_preview_response.status_code, 200, json_preview_response.text)
            json_preview = json_preview_response.json()
            self.assertEqual(json_preview["preview_type"], "json")
            self.assertEqual(json_preview["viewer_metadata"]["strategy"], "bounded-json-parse")
            self.assertEqual(json_preview["json"]["summary"]["type"], "object")
            xml_preview_response = client.get(f"/api/runs/{run_id}/source-preview", params={"path": str(xml_path)})
            self.assertEqual(xml_preview_response.status_code, 200, xml_preview_response.text)
            xml_preview = xml_preview_response.json()
            self.assertEqual(xml_preview["preview_type"], "xml")
            self.assertEqual(xml_preview["xml"]["root_tag"], "root")
            self.assertTrue(any(node["tag"] == "event" for node in xml_preview["xml"]["nodes"]))
            eml_preview_response = client.get(f"/api/runs/{run_id}/source-preview", params={"path": str(eml_path)})
            self.assertEqual(eml_preview_response.status_code, 200, eml_preview_response.text)
            eml_preview = eml_preview_response.json()
            self.assertEqual(eml_preview["preview_type"], "email")
            self.assertEqual(eml_preview["email"]["messages"][0]["subject"], "Password review")
            self.assertIn("password email body", eml_preview["email"]["messages"][0]["body_preview"])
            self.assertEqual(eml_preview["email"]["thread_count"], 1)
            self.assertEqual(eml_preview["email"]["threads"][0]["message_count"], 1)
            self.assertEqual(eml_preview["email"]["messages"][0]["attachment_count"], 1)
            self.assertEqual(eml_preview["email"]["messages"][0]["attachments"][0]["filename"], "note.txt")
            self.assertEqual(len(eml_preview["email"]["messages"][0]["attachments"][0]["sha256"]), 64)
            self.assertEqual(
                eml_preview["email"]["attachment_package_profile"]["profile_version"],
                "email-attachment-package-profile-v1",
            )
            self.assertEqual(eml_preview["email"]["attachment_package_profile"]["attachment_count"], 1)
            self.assertIn(
                "source-email-attachment",
                eml_preview["email"]["attachment_package_profile"]["links"][0]["package_url"],
            )
            self.assertEqual(
                eml_preview["email"]["email_conversation_manifest"]["manifest_version"],
                "email-conversation-source-manifest-v1",
            )
            self.assertEqual(
                eml_preview["email"]["email_conversation_manifest_hash"],
                eml_preview["email"]["email_conversation_manifest"]["manifest_hash"],
            )
            email_plan = eml_preview["email"]["email_viewer_report_grade_validation_plan"]
            self.assertEqual(email_plan["profile_version"], "email-viewer-report-grade-validation-plan-v1")
            self.assertEqual(email_plan["item_number"], 55)
            self.assertEqual(email_plan["gap_id"], "#55")
            self.assertEqual(
                eml_preview["email"]["email_viewer_report_grade_validation_plan_hash"],
                email_plan["validation_plan_sha256"],
            )
            self.assertEqual(email_plan["ready_slot_count"], 6)
            self.assertEqual(email_plan["blocking_slot_count"], 6)
            self.assertIn("native-pst-ost-msg-conversation-view-required", email_plan["blockers"])
            self.assertEqual(
                eml_preview["email"]["email_conversation_manifest"]["source_viewer_locator"]["viewer"],
                "source-email-conversation",
            )
            self.assertGreaterEqual(eml_preview["email"]["email_conversation_manifest"]["message_hash_count"], 1)
            self.assertGreaterEqual(eml_preview["email"]["email_conversation_manifest"]["thread_hash_count"], 1)
            self.assertIn("#55", eml_preview["email"]["email_conversation_viewer_assessment"]["commercial_gap_ids"])
            self.assertEqual(eml_preview["email"]["core_accuracy_gates"][0]["gap_id"], "#55")
            self.assertIn(
                "email conversation source manifest",
                eml_preview["email"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertIn("email message hashes", eml_preview["email"]["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("email thread hashes", eml_preview["email"]["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn(
                "email viewer report-grade validation plan",
                eml_preview["email"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            eml_uplift = eml_preview["email"]["commercial_uplift_evidence"]
            self.assertEqual(eml_uplift["item_numbers"], [55])
            self.assertIn("thread grouping", eml_uplift["passed_validation_check_ids"])
            self.assertIn("email viewer report-grade validation plan", eml_uplift["passed_validation_check_ids"])
            self.assertFalse(eml_uplift["large_data_controls"]["native_pst_ost_msg"])
            self.assertTrue(eml_uplift["large_data_controls"]["attachment_package_endpoint"])
            self.assertTrue(eml_uplift["large_data_controls"]["email_viewer_report_grade_validation_plan_present"])
            self.assertEqual(eml_uplift["large_data_controls"]["email_viewer_report_grade_ready_slot_count"], 6)
            self.assertEqual(eml_uplift["large_data_controls"]["email_viewer_report_grade_blocking_slot_count"], 6)
            self.assertEqual(
                eml_uplift["reportability_decision"]["decision"],
                "do-not-report-email-preview-as-native-mailbox-thread-complete",
            )
            self.assertIn(
                "native-pst-ost-msg-conversation-view-not-implemented",
                eml_uplift["reportability_decision"]["blockers"],
            )
            self.assertEqual(eml_preview["email"]["trusted_email_conversation_diff"]["status"], "missing")
            self.assertIn(
                "email-viewer-trusted-thread-export-required",
                eml_uplift["reportability_decision"]["blockers"],
            )
            self.assertEqual(eml_preview["email"]["conversation_view"]["thread_count"], 1)
            self.assertEqual(
                eml_preview["email"]["conversation_view"]["threads"][0]["message_order"][0]["subject"],
                "Password review",
            )
            attachment_response = client.get(
                f"/api/runs/{run_id}/source-email-attachment",
                params={"path": str(eml_path), "message_index": 1, "attachment_index": 1, "include_content": "true"},
            )
            self.assertEqual(attachment_response.status_code, 200, attachment_response.text)
            attachment_payload = attachment_response.json()
            self.assertEqual(attachment_payload["command"], "source-email-attachment")
            self.assertEqual(attachment_payload["filename"], "note.txt")
            self.assertEqual(attachment_payload["content_status"], "included-base64")
            self.assertEqual(
                attachment_payload["email_attachment_proof_manifest"]["manifest_version"],
                "email-attachment-proof-manifest-v1",
            )
            self.assertEqual(
                attachment_payload["email_attachment_proof_manifest_hash"],
                attachment_payload["email_attachment_proof_manifest"]["manifest_hash"],
            )
            self.assertEqual(
                attachment_payload["email_viewer_report_grade_validation_plan_hash"],
                attachment_payload["email_viewer_report_grade_validation_plan"]["validation_plan_sha256"],
            )
            self.assertEqual(attachment_payload["email_viewer_report_grade_validation_plan"]["ready_slot_count"], 6)
            self.assertEqual(attachment_payload["email_viewer_report_grade_validation_plan"]["blocking_slot_count"], 6)
            self.assertEqual(
                attachment_payload["email_attachment_proof_manifest"]["source_viewer_locator"]["viewer"],
                "source-email-attachment",
            )
            self.assertIn("sha256", attachment_payload["copy_safe_citation"]["text"])
            self.assertIn("email attachment proof manifest", attachment_payload["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("email viewer report-grade validation plan", attachment_payload["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertEqual(attachment_payload["reportability_decision"]["allowed_use"], "bounded-email-conversation-triage-pivot")
            binary_preview_response = client.get(f"/api/runs/{run_id}/source-preview", params={"path": str(binary_path)})
            self.assertEqual(binary_preview_response.status_code, 200, binary_preview_response.text)
            binary_preview = binary_preview_response.json()
            self.assertEqual(binary_preview["preview_type"], "hex")
            self.assertEqual(binary_preview["hex"]["rows"][0]["offset_hex"], "0x00000000")
            self.assertIn("52 61 70 69 64", binary_preview["hex"]["rows"][0]["hex"])
            self.assertTrue(binary_preview["hex"]["truncated"])
            self.assertEqual(len(binary_preview["hex"]["preview_sha256"]), 64)
            self.assertIn("#53", binary_preview["hex"]["hex_viewer_assessment"]["commercial_gap_ids"])
            self.assertEqual(binary_preview["hex"]["core_accuracy_gates"][0]["gap_id"], "#53")
            hex_uplift = binary_preview["hex"]["commercial_uplift_evidence"]
            self.assertEqual(hex_uplift["item_numbers"], [53])
            self.assertIn("bounded hex rows", hex_uplift["passed_validation_check_ids"])
            self.assertIn("hex viewer report-grade validation plan", hex_uplift["passed_validation_check_ids"])
            self.assertTrue(hex_uplift["large_data_controls"]["export_range_citation"])
            self.assertTrue(hex_uplift["large_data_controls"]["hex_viewer_report_grade_validation_plan_present"])
            self.assertEqual(hex_uplift["large_data_controls"]["hex_viewer_report_grade_ready_slot_count"], 6)
            self.assertEqual(hex_uplift["large_data_controls"]["hex_viewer_report_grade_blocking_slot_count"], 6)
            self.assertEqual(
                hex_uplift["reportability_decision"]["allowed_use"],
                "bounded-hex-preview-triage-pivot",
            )
            self.assertIn(
                "export-range-citation-package-needs-trusted-offset-validation",
                hex_uplift["reportability_decision"]["blockers"],
            )
            self.assertEqual(binary_preview["hex"]["trusted_hex_viewer_diff"]["status"], "missing")
            self.assertIn(
                "hex-viewer-trusted-offset-manifest-required",
                hex_uplift["reportability_decision"]["blockers"],
            )
            self.assertTrue(binary_preview["hex"]["offset_navigation"]["supports_keyword_byte_hits"])
            self.assertTrue(binary_preview["hex"]["offset_navigation"]["supports_range_citation_export"])
            hex_plan = binary_preview["hex"]["hex_viewer_report_grade_validation_plan"]
            self.assertEqual(hex_plan["profile_version"], "hex-viewer-report-grade-validation-plan-v1")
            self.assertEqual(hex_plan["item_number"], 53)
            self.assertEqual(hex_plan["gap_id"], "#53")
            self.assertEqual(
                binary_preview["hex"]["hex_viewer_report_grade_validation_plan_hash"],
                hex_plan["validation_plan_sha256"],
            )
            self.assertEqual(hex_plan["ready_slot_count"], 6)
            self.assertEqual(hex_plan["blocking_slot_count"], 6)
            self.assertIn("interactive-jump-to-offset-ui-not-implemented", hex_plan["blockers"])
            self.assertEqual(binary_preview["hex"]["range_citation_profile"]["profile_version"], "hex-range-citation-v1")
            self.assertEqual(binary_preview["hex"]["range_citation_profile"]["qc_prep_item"], 12)
            self.assertTrue(binary_preview["hex"]["range_citation_profile"]["supports_report_candidate_payload"])
            self.assertTrue(binary_preview["hex"]["range_citation_profile"]["supports_compare_pin_payload"])
            self.assertEqual(binary_preview["hex"]["range_citation_profile"]["default_offset_hex"], "0x00000000")
            self.assertIn("source-hex-range", binary_preview["hex"]["range_citation_profile"]["default_export_url"])
            self.assertEqual(
                binary_preview["hex"]["hex_preview_manifest"]["manifest_version"],
                "hex-preview-source-locator-manifest-v1",
            )
            self.assertEqual(binary_preview["hex"]["hex_preview_manifest"]["source_viewer_locator"]["viewer"], "source-hex")
            self.assertTrue(binary_preview["hex"]["hex_preview_manifest"]["manifest_hash"])
            self.assertGreaterEqual(binary_preview["hex"]["hex_preview_manifest"]["row_hash_count"], 1)
            self.assertIn(
                "hex preview source locator manifest",
                binary_preview["hex"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertIn(
                "hex viewer report-grade validation plan",
                binary_preview["hex"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            hex_range_response = client.get(
                f"/api/runs/{run_id}/source-hex-range",
                params={"path": str(binary_path), "offset": 2, "length": 12, "include_hashes": "true"},
            )
            self.assertEqual(hex_range_response.status_code, 200, hex_range_response.text)
            hex_range = hex_range_response.json()
            self.assertEqual(hex_range["command"], "source-hex-range")
            self.assertEqual(hex_range["profile_version"], "hex-range-citation-package-v1")
            self.assertEqual(hex_range["qc_prep_item"], 12)
            self.assertEqual(hex_range["offset_hex"], "0x00000002")
            self.assertEqual(hex_range["length_returned"], 12)
            self.assertEqual(len(hex_range["range_hashes"]["sha256"]), 64)
            self.assertEqual(hex_range["source_hash_status"], "computed")
            self.assertEqual(
                hex_range["hex_range_review_link_profile"]["profile_version"],
                "hex-range-review-link-profile-v1",
            )
            self.assertEqual(hex_range["review_note_citation"]["profile_version"], "hex-range-review-note-citation-v1")
            self.assertTrue(hex_range["report_candidate_payload"]["ready_for_report_draft"])
            self.assertEqual(hex_range["compare_pin_payload"]["source"], "hex-range")
            self.assertEqual(hex_range["hex_range_proof_manifest"]["manifest_version"], "hex-range-proof-manifest-v1")
            self.assertEqual(hex_range["hex_range_proof_manifest"]["source_viewer_locator"]["viewer"], "source-hex-range")
            self.assertEqual(hex_range["hex_range_proof_manifest_hash"], hex_range["hex_range_proof_manifest"]["manifest_hash"])
            self.assertEqual(
                hex_range["hex_viewer_report_grade_validation_plan_hash"],
                hex_range["hex_viewer_report_grade_validation_plan"]["validation_plan_sha256"],
            )
            self.assertEqual(hex_range["hex_viewer_report_grade_validation_plan"]["ready_slot_count"], 6)
            self.assertEqual(hex_range["hex_viewer_report_grade_validation_plan"]["blocking_slot_count"], 6)
            self.assertGreaterEqual(hex_range["hex_range_proof_manifest"]["row_hash_count"], 1)
            self.assertIn("RapidTriage", hex_range["rows"][0]["ascii"])
            self.assertIn("range_sha256", hex_range["copy_safe_citation"]["text"])
            self.assertEqual(hex_range["core_accuracy_gates"][0]["gap_id"], "#53")
            self.assertIn("bounded hex rows", hex_range["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("hex range proof manifest", hex_range["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("hex viewer report-grade validation plan", hex_range["core_accuracy_gates"][0]["satisfied_checks"])
            binary_search_response = client.get(
                f"/api/runs/{run_id}/source-search",
                params={"path": str(binary_path), "keyword": "RapidTriage"},
            )
            self.assertEqual(binary_search_response.status_code, 200, binary_search_response.text)
            binary_search = binary_search_response.json()
            self.assertEqual(binary_search["message"], "Binary/hex byte search completed.")
            self.assertEqual(binary_search["matches"][0]["offset_hex"], "0x00000002")
            self.assertIn("byte offset", binary_search["matches"][0]["citation"])
            image_preview_response = client.get(f"/api/runs/{run_id}/source-preview", params={"path": str(image_path)})
            self.assertEqual(image_preview_response.status_code, 200, image_preview_response.text)
            image_preview = image_preview_response.json()
            self.assertEqual(image_preview["preview_type"], "image")
            self.assertEqual(
                image_preview["review_evidence_tray_profile"]["sidecar_viewer_contract"]["profile_version"],
                "evidence-tray-sidecar-viewer-contract-v1",
            )
            self.assertEqual(image_preview["review_evidence_tray_profile"]["sidecar_viewer_contract"]["qc_prep_item"], 13)
            self.assertGreaterEqual(
                image_preview["review_evidence_tray_profile"]["sidecar_viewer_contract"]["sidecar_link_count"],
                3,
            )
            self.assertTrue(image_preview["review_evidence_tray_profile"]["sidecar_viewer_contract_hash"])
            self.assertEqual(image_preview["image"]["width"], 16)
            self.assertEqual(len(image_preview["image"]["perceptual_hash"]), 16)
            self.assertIn("#56", image_preview["image"]["gallery_review"]["commercial_gap_ids"])
            self.assertIn("#56", image_preview["image"]["gallery_review_assessment"]["commercial_gap_ids"])
            self.assertEqual(image_preview["image"]["core_accuracy_gates"][0]["gap_id"], "#56")
            self.assertEqual(
                image_preview["image"]["image_gallery_manifest"]["manifest_version"],
                "image-gallery-source-manifest-v1",
            )
            self.assertEqual(
                image_preview["image"]["image_gallery_manifest_hash"],
                image_preview["image"]["image_gallery_manifest"]["manifest_hash"],
            )
            self.assertEqual(
                image_preview["image"]["image_gallery_manifest"]["source_viewer_locator"]["viewer"],
                "source-image-gallery",
            )
            self.assertTrue(image_preview["image"]["image_gallery_manifest"]["image_row_hash"])
            image_plan = image_preview["image"]["image_gallery_report_grade_validation_plan"]
            self.assertEqual(image_plan["profile_version"], "image-gallery-report-grade-validation-plan-v1")
            self.assertEqual(image_plan["item_number"], 56)
            self.assertEqual(image_plan["gap_id"], "#56")
            self.assertEqual(
                image_preview["image"]["image_gallery_report_grade_validation_plan_hash"],
                image_plan["validation_plan_sha256"],
            )
            self.assertEqual(image_plan["ready_slot_count"], 6)
            self.assertEqual(image_plan["blocking_slot_count"], 6)
            self.assertIn("ml-visual-similarity-clustering-required", image_plan["blockers"])
            self.assertIn("image gallery source manifest", image_preview["image"]["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn(
                "image gallery report-grade validation plan",
                image_preview["image"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            image_uplift = image_preview["image"]["commercial_uplift_evidence"]
            self.assertEqual(image_uplift["item_numbers"], [56])
            self.assertIn("perceptual similarity bucket", image_uplift["passed_validation_check_ids"])
            self.assertIn("image gallery report-grade validation plan", image_uplift["passed_validation_check_ids"])
            self.assertFalse(image_uplift["large_data_controls"]["dedicated_virtualized_gallery"])
            self.assertTrue(image_uplift["large_data_controls"]["image_gallery_report_grade_validation_plan_present"])
            self.assertEqual(image_uplift["large_data_controls"]["image_gallery_report_grade_ready_slot_count"], 6)
            self.assertEqual(
                image_uplift["reportability_decision"]["allowed_use"],
                "image-gallery-metadata-triage-pivot",
            )
            self.assertIn("#58", image_preview["image"]["ocr_queue_assessment"]["commercial_gap_ids"])
            self.assertIn("#59", image_preview["image"]["korean_ocr_translation_workflow"]["commercial_gap_ids"])
            self.assertIn("similarity-bucketed", image_preview["image"]["gallery_review"]["tag_suggestions"])
            self.assertEqual(image_preview["image"]["ocr_queue_profile"]["profile_version"], "source-ocr-queue-profile-v1")
            self.assertIn("source-ocr-queue", image_preview["image"]["ocr_queue_profile"]["default_queue_url"])
            self.assertFalse(image_preview["image"]["ocr_queue_profile"]["native_ocr_execution"])
            self.assertEqual(
                image_preview["image"]["korean_ocr_translation_profile"]["profile_version"],
                "source-ocr-translation-profile-v1",
            )
            self.assertIn(
                "source-ocr-translation",
                image_preview["image"]["korean_ocr_translation_profile"]["default_review_url"],
            )
            self.assertTrue(image_preview["image"]["korean_ocr_translation_profile"]["supports_side_by_side_review"])
            self.assertFalse(image_preview["image"]["korean_ocr_translation_profile"]["certified_translation"])
            self.assertEqual(image_preview["image"]["gallery_page_profile"]["profile_version"], "image-gallery-page-profile-v1")
            self.assertTrue(image_preview["image"]["gallery_page_profile"]["supports_folder_gallery_page"])
            self.assertIn("source-image-gallery", image_preview["image"]["gallery_page_profile"]["default_page_url"])
            self.assertTrue(image_uplift["large_data_controls"]["bounded_gallery_page"])
            self.assertEqual(
                image_preview["image"]["korean_ocr_translation_report_grade_validation_plan_hash"],
                image_preview["image"]["korean_ocr_translation_report_grade_validation_plan"]["validation_plan_sha256"],
            )
            self.assertEqual(image_preview["image"]["korean_ocr_translation_report_grade_validation_plan"]["ready_slot_count"], 6)
            self.assertEqual(image_preview["image"]["ocr_plan"]["status"], "sidecar-imported")
            self.assertEqual(image_preview["image"]["translation_plan"]["status"], "sidecar-imported")
            self.assertTrue(image_preview["image"]["korean_ocr_translation_workflow"]["korean_detected_or_expected"])
            self.assertIn("translated OCR", image_preview["image"]["translation_sidecar"]["text"])
            image_gallery_response = client.get(
                f"/api/runs/{run_id}/source-image-gallery",
                params={"path": str(image_path), "limit": 10},
            )
            self.assertEqual(image_gallery_response.status_code, 200, image_gallery_response.text)
            image_gallery = image_gallery_response.json()
            self.assertEqual(image_gallery["command"], "source-image-gallery")
            self.assertEqual(image_gallery["profile_version"], "image-gallery-page-v1")
            self.assertGreaterEqual(image_gallery["total"], 2)
            self.assertTrue(any(item["is_anchor"] for item in image_gallery["items"]))
            self.assertTrue(all(len(item["sha256"]) == 64 for item in image_gallery["items"]))
            self.assertEqual(
                image_gallery["image_gallery_page_manifest"]["manifest_version"],
                "image-gallery-page-manifest-v1",
            )
            self.assertEqual(
                image_gallery["image_gallery_page_manifest_hash"],
                image_gallery["image_gallery_page_manifest"]["manifest_hash"],
            )
            self.assertEqual(
                image_gallery["image_gallery_page_manifest"]["source_viewer_locator"]["viewer"],
                "source-image-gallery-page",
            )
            self.assertEqual(
                image_gallery["image_gallery_report_grade_validation_plan_hash"],
                image_gallery["image_gallery_report_grade_validation_plan"]["validation_plan_sha256"],
            )
            self.assertEqual(image_gallery["image_gallery_report_grade_validation_plan"]["ready_slot_count"], 6)
            self.assertEqual(image_gallery["image_gallery_report_grade_validation_plan"]["blocking_slot_count"], 6)
            self.assertGreaterEqual(image_gallery["image_gallery_page_manifest"]["image_row_hash_count"], 1)
            self.assertIn("image gallery report-grade validation plan", image_gallery["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("keyboard_triage", image_gallery)
            self.assertFalse(image_gallery["large_data_controls"]["persistent_tags"])
            self.assertEqual(image_gallery["large_data_controls"]["image_gallery_report_grade_ready_slot_count"], 6)
            self.assertEqual(image_gallery["reportability_decision"]["allowed_use"], "image-gallery-metadata-triage-pivot")
            ocr_queue_response = client.get(
                f"/api/runs/{run_id}/source-ocr-queue",
                params={"path": str(image_path), "max_items": 10},
            )
            self.assertEqual(ocr_queue_response.status_code, 200, ocr_queue_response.text)
            ocr_queue = ocr_queue_response.json()
            self.assertEqual(ocr_queue["command"], "ocr-queue")
            self.assertEqual(ocr_queue["profile_version"], "source-ocr-queue-page-v1")
            self.assertEqual(ocr_queue["anchor_name"], "screen.png")
            self.assertIn("viewer_context", ocr_queue)
            self.assertFalse(ocr_queue["viewer_context"]["native_ocr_execution"])
            self.assertGreaterEqual(ocr_queue["summary"]["candidate_count"], 2)
            self.assertIn("#58", ocr_queue["summary"]["commercial_gap_ids"])
            self.assertEqual(ocr_queue["ocr_queue_manifest"]["manifest_version"], "ocr-queue-source-manifest-v1")
            self.assertEqual(ocr_queue["ocr_queue_manifest_hash"], ocr_queue["ocr_queue_manifest"]["manifest_hash"])
            self.assertEqual(
                ocr_queue["source_ocr_queue_page_manifest"]["manifest_version"],
                "source-ocr-queue-page-manifest-v1",
            )
            self.assertEqual(
                ocr_queue["source_ocr_queue_page_manifest_hash"],
                ocr_queue["source_ocr_queue_page_manifest"]["manifest_hash"],
            )
            self.assertEqual(
                ocr_queue["source_ocr_queue_page_manifest"]["source_viewer_locator"]["viewer"],
                "source-ocr-queue-page",
            )
            self.assertGreaterEqual(ocr_queue["source_ocr_queue_page_manifest"]["page_row_hash_count"], 1)
            self.assertEqual(
                ocr_queue["ocr_queue_report_grade_validation_plan"]["profile_version"],
                "ocr-queue-report-grade-validation-plan-v1",
            )
            self.assertEqual(
                ocr_queue["ocr_queue_report_grade_validation_plan_hash"],
                ocr_queue["ocr_queue_report_grade_validation_plan"]["validation_plan_sha256"],
            )
            self.assertEqual(ocr_queue["ocr_queue_report_grade_validation_plan"]["ready_slot_count"], 6)
            self.assertEqual(ocr_queue["ocr_queue_report_grade_validation_plan"]["blocking_slot_count"], 6)
            self.assertEqual(
                ocr_queue["source_ocr_queue_report_grade_validation_plan_hash"],
                ocr_queue["source_ocr_queue_report_grade_validation_plan"]["validation_plan_sha256"],
            )
            self.assertEqual(ocr_queue["source_ocr_queue_report_grade_validation_plan"]["ready_slot_count"], 6)
            self.assertIn("OCR queue report-grade validation plan", ocr_queue["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertEqual(
                ocr_queue["commercial_uplift_evidence"]["large_data_controls"]["source_ocr_queue_report_grade_ready_slot_count"],
                6,
            )
            self.assertIn("sidecar_imported", json.dumps(ocr_queue, ensure_ascii=False).replace("-", "_"))
            self.assertIn("anchor_queue_id", ocr_queue["copy_safe_citation"]["text"])
            translation_response = client.get(
                f"/api/runs/{run_id}/source-ocr-translation",
                params={"path": str(image_path), "include_text": "true"},
            )
            self.assertEqual(translation_response.status_code, 200, translation_response.text)
            translation_review = translation_response.json()
            self.assertEqual(translation_review["command"], "source-ocr-translation")
            self.assertEqual(translation_review["profile_version"], "source-ocr-translation-review-v1")
            self.assertTrue(translation_review["summary"]["ocr_sidecar_present"])
            self.assertTrue(translation_review["summary"]["translation_sidecar_present"])
            self.assertTrue(translation_review["summary"]["korean_detected_or_expected"])
            self.assertEqual(translation_review["side_by_side_review"][0]["role"], "ocr-source")
            self.assertIn("이미지 OCR", translation_review["side_by_side_review"][0]["text"])
            self.assertEqual(translation_review["side_by_side_review"][1]["role"], "translation-target")
            self.assertIn("translated OCR", translation_review["side_by_side_review"][1]["text"])
            self.assertEqual(translation_review["core_accuracy_gates"][0]["gap_id"], "#59")
            self.assertIn("translation sidecar import", translation_review["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("OCR/translation review manifest", translation_review["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("side-by-side review row hashes", translation_review["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn(
                "Korean OCR/translation report-grade validation plan",
                translation_review["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertIn("Korean OCR/translation ready slots", translation_review["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertEqual(
                translation_review["source_ocr_translation_review_manifest"]["manifest_version"],
                "source-ocr-translation-review-manifest-v1",
            )
            self.assertEqual(
                translation_review["source_ocr_translation_review_manifest_hash"],
                translation_review["source_ocr_translation_review_manifest"]["manifest_hash"],
            )
            self.assertEqual(
                translation_review["source_ocr_translation_review_manifest"]["source_viewer_locator"]["viewer"],
                "source-ocr-translation-review",
            )
            self.assertEqual(translation_review["source_ocr_translation_review_manifest"]["review_side_hash_count"], 2)
            self.assertEqual(
                translation_review["source_ocr_translation_report_grade_validation_plan_hash"],
                translation_review["source_ocr_translation_report_grade_validation_plan"]["validation_plan_sha256"],
            )
            self.assertEqual(translation_review["source_ocr_translation_report_grade_validation_plan"]["ready_slot_count"], 6)
            self.assertEqual(translation_review["source_ocr_translation_report_grade_validation_plan"]["blocking_slot_count"], 6)
            self.assertTrue(translation_review["review_profile"]["supports_side_by_side_review"])
            self.assertFalse(translation_review["review_profile"]["certified_translation"])
            self.assertEqual(
                translation_review["review_profile"]["report_grade_validation_plan_hash"],
                translation_review["source_ocr_translation_report_grade_validation_plan_hash"],
            )
            self.assertEqual(
                translation_review["reportability_decision"]["control_snapshot"]["review_manifest_hash"],
                translation_review["source_ocr_translation_review_manifest_hash"],
            )
            self.assertEqual(
                translation_review["reportability_decision"]["control_snapshot"]["report_grade_ready_slot_count"],
                6,
            )
            self.assertIn("ocr_sha256", translation_review["copy_safe_citation"]["text"])
            media_preview_response = client.get(f"/api/runs/{run_id}/source-preview", params={"path": str(media_path)})
            self.assertEqual(media_preview_response.status_code, 200, media_preview_response.text)
            media_preview = media_preview_response.json()
            self.assertEqual(media_preview["preview_type"], "media")
            self.assertEqual(
                media_preview["review_evidence_tray_profile"]["sidecar_viewer_contract"]["sidecar_links"][0]["viewer"],
                "source-media-cue",
            )
            self.assertEqual(len(media_preview["media"]["source_hashes"]["sha256"]), 64)
            self.assertEqual(media_preview["media"]["review"]["transcript_alignment"], "sidecar-cue-based")
            self.assertIn("#57", media_preview["media"]["review"]["commercial_gap_ids"])
            self.assertTrue(media_preview["media"]["review"]["cue_navigation_available"])
            self.assertIn("#57", media_preview["media"]["media_transcript_assessment"]["commercial_gap_ids"])
            self.assertEqual(media_preview["media"]["core_accuracy_gates"][0]["gap_id"], "#57")
            self.assertIn("media transcript source manifest", media_preview["media"]["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("transcript cue hashes", media_preview["media"]["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertEqual(
                media_preview["media"]["media_transcript_manifest"]["manifest_version"],
                "media-transcript-source-manifest-v1",
            )
            self.assertEqual(
                media_preview["media"]["media_transcript_manifest_hash"],
                media_preview["media"]["media_transcript_manifest"]["manifest_hash"],
            )
            self.assertEqual(
                media_preview["media"]["media_transcript_manifest"]["source_viewer_locator"]["viewer"],
                "source-media-transcript",
            )
            self.assertEqual(media_preview["media"]["media_transcript_manifest"]["cue_hash_count"], 1)
            media_plan = media_preview["media"]["media_transcript_report_grade_validation_plan"]
            self.assertEqual(media_plan["profile_version"], "media-transcript-report-grade-validation-plan-v1")
            self.assertEqual(media_plan["item_number"], 57)
            self.assertEqual(media_plan["gap_id"], "#57")
            self.assertEqual(
                media_preview["media"]["media_transcript_report_grade_validation_plan_hash"],
                media_plan["validation_plan_sha256"],
            )
            self.assertEqual(media_plan["ready_slot_count"], 6)
            self.assertEqual(media_plan["blocking_slot_count"], 6)
            self.assertIn("media-transcript-trusted-cue-diff-required", media_plan["blockers"])
            self.assertEqual(
                len(media_preview["media"]["media_transcript_manifest"]["sidecars"][0]["sidecar_row_hash"]),
                64,
            )
            media_uplift = media_preview["media"]["commercial_uplift_evidence"]
            self.assertEqual(media_uplift["item_numbers"], [57])
            self.assertIn("transcript sidecars imported", media_uplift["passed_validation_check_ids"])
            self.assertIn("media transcript report-grade validation plan", media_uplift["passed_validation_check_ids"])
            self.assertFalse(media_uplift["large_data_controls"]["playback_executed_inline"])
            self.assertEqual(
                media_uplift["large_data_controls"]["media_transcript_manifest_hash"],
                media_preview["media"]["media_transcript_manifest_hash"],
            )
            self.assertTrue(media_uplift["large_data_controls"]["media_transcript_report_grade_validation_plan_present"])
            self.assertEqual(media_uplift["large_data_controls"]["media_transcript_report_grade_ready_slot_count"], 6)
            self.assertEqual(media_uplift["large_data_controls"]["transcript_cue_hash_count"], 1)
            self.assertEqual(media_preview["media"]["trusted_media_transcript_diff"]["status"], "missing")
            self.assertIn(
                "media-transcript-trusted-cue-diff-required",
                media_uplift["reportability_decision"]["blockers"],
            )
            self.assertEqual(
                media_uplift["reportability_decision"]["decision"],
                "do-not-report-media-preview-as-playback-or-asr-validated",
            )
            self.assertEqual(media_preview["media"]["cue_package_profile"]["profile_version"], "media-cue-package-profile-v1")
            self.assertEqual(media_preview["media"]["cue_package_profile"]["cue_count"], 1)
            self.assertIn("source-media-cue", media_preview["media"]["cue_package_profile"]["links"][0]["package_url"])
            self.assertTrue(media_uplift["large_data_controls"]["selected_cue_export"])
            self.assertEqual(media_preview["media"]["media_transcript_assessment"]["cue_count"], 1)
            self.assertEqual(media_preview["media"]["transcript_sidecars"][0]["cues"][0]["start"], "00:00:00,000")
            self.assertEqual(len(media_preview["media"]["transcript_sidecars"][0]["cues"][0]["cue_hash"]), 64)
            self.assertIn("#57", media_preview["media"]["transcript_sidecars"][0]["commercial_gap_ids"])
            self.assertEqual(media_preview["media"]["transcript_sidecars"][0]["cue_count"], 1)
            self.assertEqual(media_preview["media"]["transcript_sidecars"][0]["validation_status"], "sidecar-review-required")
            self.assertEqual(media_preview["media"]["metadata"]["duration_seconds"], 1.0)
            self.assertEqual(media_preview["media"]["transcript_sidecar_count"], 1)
            self.assertIn("password spoken", media_preview["media"]["transcript_sidecars"][0]["preview"])
            media_cue_response = client.get(
                f"/api/runs/{run_id}/source-media-cue",
                params={"path": str(media_path), "sidecar_index": 1, "cue_index": 1, "include_source_hashes": "true"},
            )
            self.assertEqual(media_cue_response.status_code, 200, media_cue_response.text)
            media_cue = media_cue_response.json()
            self.assertEqual(media_cue["command"], "source-media-cue")
            self.assertEqual(media_cue["profile_version"], "media-cue-citation-package-v1")
            self.assertEqual(media_cue["start"], "00:00:00,000")
            self.assertIn("password spoken", media_cue["text"])
            self.assertEqual(len(media_cue["text_sha256"]), 64)
            self.assertEqual(len(media_cue["source_hashes"]["sha256"]), 64)
            self.assertEqual(media_cue["media_cue_proof_manifest"]["manifest_version"], "media-cue-proof-manifest-v1")
            self.assertEqual(
                media_cue["media_cue_proof_manifest_hash"],
                media_cue["media_cue_proof_manifest"]["manifest_hash"],
            )
            self.assertEqual(media_cue["media_cue_proof_manifest"]["source_viewer_locator"]["viewer"], "source-media-cue")
            self.assertEqual(media_cue["media_cue_proof_manifest"]["cue"]["cue_index"], 1)
            self.assertEqual(len(media_cue["media_cue_proof_manifest"]["cue"]["cue_hash"]), 64)
            self.assertEqual(
                media_cue["media_transcript_report_grade_validation_plan_hash"],
                media_cue["media_transcript_report_grade_validation_plan"]["validation_plan_sha256"],
            )
            self.assertEqual(media_cue["media_transcript_report_grade_validation_plan"]["ready_slot_count"], 6)
            self.assertEqual(media_cue["media_transcript_report_grade_validation_plan"]["blocking_slot_count"], 6)
            self.assertIn("media transcript report-grade validation plan", media_cue["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("text_sha256", media_cue["copy_safe_citation"]["text"])
            viewer_validation_response = client.get(f"/api/runs/{run_id}/viewer-workflow-validation")
            self.assertEqual(viewer_validation_response.status_code, 200, viewer_validation_response.text)
            viewer_validation = viewer_validation_response.json()
            self.assertEqual(viewer_validation["command"], "viewer-workflow-validation")
            self.assertEqual(viewer_validation["profile_version"], "run-viewer-workflow-validation-v1")
            self.assertEqual(viewer_validation["item_numbers"], list(range(51, 61)))
            self.assertRegex(viewer_validation["manifest_hash"], r"^[0-9a-f]{64}$")
            self.assertGreaterEqual(viewer_validation["candidate_summary"]["total_candidate_count"], 6)
            route_coverage = viewer_validation["route_coverage_by_id"]
            for route_id in (
                "source-preview",
                "source-hex-range",
                "source-sqlite-table",
                "source-email-attachment",
                "source-image-gallery",
                "source-media-cue",
                "source-ocr-queue",
                "source-ocr-translation",
            ):
                self.assertIn(route_id, route_coverage)
                self.assertTrue(route_coverage[route_id]["implemented"])
                self.assertGreaterEqual(route_coverage[route_id]["candidate_count"], 1)
            self.assertTrue(route_coverage["source-sqlite-table"]["sample_ready"])
            self.assertTrue(route_coverage["source-email-attachment"]["sample_ready"])
            self.assertTrue(route_coverage["source-media-cue"]["sample_ready"])
            self.assertIn(
                "browser-e2e-viewer-route-run-required",
                viewer_validation["commercial_grade_blockers"],
            )
            self.assertFalse(viewer_validation["commercial_grade_ready"])
            self.assertTrue(viewer_validation["large_data_controls"]["source_candidate_collection_bounded"])
            self.assertFalse(viewer_validation["browser_e2e_contract"]["workbench_smoke_contract_hash"] == "")
            item_coverage = {row["item_number"]: row for row in viewer_validation["item_coverage"]}
            for item_number in range(51, 61):
                self.assertTrue(item_coverage[item_number]["implemented"])
            self.assertTrue(item_coverage[54]["validated_in_this_run"])
            self.assertTrue(item_coverage[57]["validated_in_this_run"])
            self.assertIn(
                "source locator validation emitted",
                viewer_validation["core_accuracy_gates"][0]["satisfied_checks"],
            )
            filtered_search_response = client.get(
                f"/api/runs/{run_id}/search",
                params={
                    "keyword": "password",
                    "ocr": "false",
                    "source": "documents",
                    "extension": ".txt",
                    "path_contains": "case-root",
                },
            )
            self.assertEqual(filtered_search_response.status_code, 200)
            filtered_search_payload = filtered_search_response.json()
            self.assertGreaterEqual(filtered_search_payload["summary"]["match_count"], 1)
            self.assertEqual(filtered_search_payload["options"]["sources"], ["documents"])
            self.assertEqual(filtered_search_payload["options"]["extensions"], [".txt"])
            self.assertTrue(all(item["source"] == "documents" for item in filtered_search_payload["matches"]))
            self.assertTrue(all(Path(item["path"]).suffix == ".txt" for item in filtered_search_payload["matches"]))
            paged_files_response = client.get(f"/api/runs/{run_id}/files", params={"offset": 1, "limit": 2})
            self.assertEqual(paged_files_response.status_code, 200)
            paged_files = paged_files_response.json()
            self.assertEqual(paged_files["pagination"]["collection"], "candidates")
            self.assertEqual(paged_files["pagination"]["offset"], 1)
            self.assertEqual(paged_files["pagination"]["limit"], 2)
            self.assertEqual(len(paged_files["candidates"]), 2)
            self.assertGreaterEqual(paged_files["pagination"]["total"], 2)
            self.assertIn("next_cursor", paged_files["pagination"])
            self.assertEqual(paged_files["pagination"]["pagination_manifest"]["profile"], "pagination-cursor-manifest-v1")
            self.assertEqual(
                paged_files["pagination"]["pagination_manifest"]["profile_version"],
                "pagination-cursor-manifest-v1",
            )
            self.assertEqual(paged_files["pagination"]["pagination_manifest"]["item_number"], 78)
            self.assertRegex(paged_files["pagination"]["pagination_manifest"]["endpoint_id"], r"^[0-9a-f]{64}$")
            self.assertRegex(
                paged_files["pagination"]["pagination_manifest"]["cursor_token_hashes"]["cursor"],
                r"^[0-9a-f]{64}$",
            )
            self.assertEqual(
                paged_files["pagination"]["cursor_endpoint_coverage_manifest"]["profile"],
                "cursor-api-coverage-manifest-v1",
            )
            self.assertEqual(paged_files["pagination"]["cursor_endpoint_coverage_manifest"]["item_number"], 31)
            self.assertEqual(paged_files["pagination"]["cursor_endpoint_coverage_manifest"]["gap_id"], "#31")
            self.assertEqual(
                paged_files["pagination"]["cursor_endpoint_coverage_manifest"]["pagination_manifest_hash"],
                paged_files["pagination"]["pagination_manifest"]["manifest_hash"],
            )
            self.assertEqual(len(paged_files["pagination"]["cursor_endpoint_coverage_manifest"]["manifest_hash"]), 64)
            self.assertEqual(
                paged_files["pagination"]["pagination_cursor_report_grade_validation_plan"]["profile_version"],
                "pagination-cursor-report-grade-validation-plan-v1",
            )
            self.assertEqual(
                paged_files["pagination"]["pagination_cursor_report_grade_validation_plan_hash"],
                paged_files["pagination"]["pagination_cursor_report_grade_validation_plan"]["validation_plan_sha256"],
            )
            self.assertEqual(paged_files["pagination"]["report_grade_ready_slot_count"], 6)
            self.assertEqual(paged_files["pagination"]["report_grade_blocking_slot_count"], 6)
            self.assertEqual(
                paged_files["pagination"]["pagination_cursor_report_grade_validation_plan"]["pagination_manifest_hash"],
                paged_files["pagination"]["pagination_manifest"]["manifest_hash"],
            )
            manual_pagination_plan = build_pagination_cursor_report_grade_validation_plan(
                collection_name="candidates",
                total=paged_files["pagination"]["total"],
                returned=paged_files["pagination"]["returned"],
                has_more=paged_files["pagination"]["has_more"],
                pagination_manifest=paged_files["pagination"]["pagination_manifest"],
                coverage_manifest=paged_files["pagination"]["cursor_endpoint_coverage_manifest"],
            )
            self.assertEqual(
                manual_pagination_plan["validation_plan_sha256"],
                paged_files["pagination"]["pagination_cursor_report_grade_validation_plan_hash"],
            )
            self.assertEqual(
                paged_files["pagination"]["page_window_id"],
                paged_files["pagination"]["pagination_manifest"]["page_window_id"],
            )
            self.assertEqual(len(paged_files["pagination"]["pagination_manifest"]["manifest_hash"]), 64)
            self.assertFalse(paged_files["pagination"]["snapshot_policy"]["snapshot_isolated"])
            self.assertIn("#78", paged_files["pagination"]["commercial_gap_ids"])
            self.assertEqual(paged_files["pagination"]["functional_priority_profile"]["item_number"], 31)
            self.assertEqual(paged_files["pagination"]["functional_priority_profile"]["batch_id"], "commercial-uplift-031-035")
            self.assertTrue(paged_files["pagination"]["functional_priority_profile"]["controls"]["cursor_tokens"])
            self.assertFalse(paged_files["pagination"]["functional_priority_profile"]["controls"]["snapshot_isolation"])
            self.assertEqual(
                paged_files["pagination"]["functional_priority_profile"]["controls"]["coverage_manifest_hash"],
                paged_files["pagination"]["cursor_endpoint_coverage_manifest"]["manifest_hash"],
            )
            self.assertIn(
                "case-db-review-candidates",
                paged_files["pagination"]["functional_priority_profile"]["controls"]["missing_endpoint_families"],
            )
            self.assertIn("#78", paged_files["pagination"]["pagination_assessment"]["commercial_gap_ids"])
            self.assertEqual(
                paged_files["pagination"]["pagination_assessment"]["pagination_manifest"]["manifest_hash"],
                paged_files["pagination"]["pagination_manifest"]["manifest_hash"],
            )
            self.assertEqual(
                paged_files["pagination"]["pagination_assessment"]["has_more"],
                paged_files["pagination"]["has_more"],
            )
            self.assertEqual(paged_files["pagination"]["core_accuracy_gates"][0]["gap_id"], "#78")
            self.assertIn(
                "pagination cursor manifest hash emitted",
                paged_files["pagination"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertIn(
                "pagination cursor report-grade validation plan emitted",
                paged_files["pagination"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertIn(
                "pagination cursor report-grade ready slots emitted",
                paged_files["pagination"]["pagination_assessment"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertEqual(
                paged_files["pagination"]["pagination_assessment"][
                    "pagination_cursor_report_grade_validation_plan_hash"
                ],
                paged_files["pagination"]["pagination_cursor_report_grade_validation_plan_hash"],
            )
            self.assertEqual(paged_files["pagination"]["core_accuracy_gates"][1]["gap_id"], "#79")
            self.assertEqual(paged_files["pagination"]["ui_virtualization"]["core_accuracy_gates"][0]["gap_id"], "#79")
            self.assertEqual(
                paged_files["pagination"]["ui_virtualization"]["row_window_manifest"]["profile"],
                "ui-virtualization-manifest-v1",
            )
            self.assertEqual(
                paged_files["pagination"]["ui_virtualization"]["row_window_manifest"]["profile_version"],
                "ui-virtualization-manifest-v1",
            )
            self.assertEqual(paged_files["pagination"]["ui_virtualization"]["row_window_manifest"]["item_number"], 79)
            self.assertTrue(
                paged_files["pagination"]["ui_virtualization"]["row_window_manifest"]["viewport_state_policy"][
                    "keyboard_navigation"
                ]
            )
            self.assertFalse(
                paged_files["pagination"]["ui_virtualization"]["row_window_manifest"]["viewport_state_policy"][
                    "persisted_viewport_restoration"
                ]
            )
            self.assertEqual(
                paged_files["pagination"]["ui_virtualization"]["row_window_id"],
                paged_files["pagination"]["ui_virtualization"]["row_window_manifest"]["row_window_id"],
            )
            self.assertEqual(
                paged_files["pagination"]["ui_virtualization"]["manifest_hash"],
                paged_files["pagination"]["ui_virtualization"]["row_window_manifest"]["manifest_hash"],
            )
            self.assertEqual(len(paged_files["pagination"]["ui_virtualization"]["row_window_manifest"]["manifest_hash"]), 64)
            self.assertIn(
                "UI row-window manifest hash emitted",
                paged_files["pagination"]["ui_virtualization"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertIn(
                "UI virtualization report-grade validation plan emitted",
                paged_files["pagination"]["ui_virtualization"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertIn(
                "UI virtualization report-grade ready slots emitted",
                paged_files["pagination"]["ui_virtualization"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            self.assertEqual(
                paged_files["pagination"]["ui_virtualization"]["ui_virtualization_report_grade_validation_plan"][
                    "profile"
                ],
                "ui-virtualization-report-grade-validation-plan-v1",
            )
            self.assertEqual(
                paged_files["pagination"]["ui_virtualization"]["ui_virtualization_report_grade_validation_plan_hash"],
                paged_files["pagination"]["ui_virtualization"]["ui_virtualization_report_grade_validation_plan"][
                    "validation_plan_sha256"
                ],
            )
            self.assertEqual(
                paged_files["pagination"]["ui_virtualization"]["ui_virtualization_report_grade_validation_plan"][
                    "row_window_manifest_hash"
                ],
                paged_files["pagination"]["ui_virtualization"]["row_window_manifest"]["manifest_hash"],
            )
            self.assertEqual(paged_files["pagination"]["ui_virtualization"]["report_grade_ready_slot_count"], 6)
            self.assertEqual(paged_files["pagination"]["ui_virtualization"]["report_grade_blocking_slot_count"], 6)
            self.assertEqual(
                paged_files["pagination"]["ui_virtualization"]["functional_priority_profile"]["item_number"],
                25,
            )
            self.assertEqual(
                paged_files["pagination"]["ui_virtualization"]["functional_priority_profile"]["batch_id"],
                "commercial-uplift-021-025",
            )
            self.assertTrue(
                paged_files["pagination"]["ui_virtualization"]["functional_priority_profile"]["controls"]["api_pagination"]
            )
            self.assertIn(
                "browser-e2e-100k-record-run-not-attached",
                paged_files["pagination"]["ui_virtualization"]["functional_priority_profile"]["blockers"],
            )
            self.assertEqual(
                paged_files["pagination"]["pagination_assessment"]["trusted_pagination_diff"]["status"],
                "missing",
            )
            self.assertEqual(
                paged_files["pagination"]["ui_virtualization"]["trusted_ui_virtualization_diff"]["status"],
                "missing",
            )
            pagination_diff = build_pagination_trusted_diff(paged_files["pagination"], paged_files["pagination"])
            pagination_gates = pagination_core_accuracy_gates(
                "candidates",
                total=paged_files["pagination"]["total"],
                returned=paged_files["pagination"]["returned"],
                has_more=paged_files["pagination"]["has_more"],
                trusted_diff=pagination_diff,
            )
            ui_diff = build_ui_virtualization_trusted_diff(
                paged_files["pagination"]["ui_virtualization"],
                paged_files["pagination"]["ui_virtualization"],
            )
            ui_gates = ui_virtualization_core_accuracy_gates(
                label="candidates",
                total=paged_files["pagination"]["ui_virtualization"]["total_rows"],
                visible=paged_files["pagination"]["ui_virtualization"]["visible_rows"],
                api_pagination=True,
                row_window_manifest=paged_files["pagination"]["ui_virtualization"]["row_window_manifest"],
                trusted_diff=ui_diff,
                validation_plan=paged_files["pagination"]["ui_virtualization"][
                    "ui_virtualization_report_grade_validation_plan"
                ],
            )
            manual_ui_manifest = build_ui_virtualization_manifest(
                label="candidates",
                total=paged_files["pagination"]["ui_virtualization"]["total_rows"],
                visible=paged_files["pagination"]["ui_virtualization"]["visible_rows"],
                api_pagination=True,
            )
            manual_ui_validation_plan = build_ui_virtualization_report_grade_validation_plan(
                label="candidates",
                total=paged_files["pagination"]["ui_virtualization"]["total_rows"],
                visible=paged_files["pagination"]["ui_virtualization"]["visible_rows"],
                api_pagination=True,
                row_window_manifest=paged_files["pagination"]["ui_virtualization"]["row_window_manifest"],
                trusted_diff=paged_files["pagination"]["ui_virtualization"]["trusted_ui_virtualization_diff"],
                performance_profile=paged_files["pagination"]["ui_virtualization"]["functional_priority_profile"],
            )
            self.assertEqual(
                manual_ui_manifest["manifest_hash"],
                paged_files["pagination"]["ui_virtualization"]["row_window_manifest"]["manifest_hash"],
            )
            self.assertEqual(
                manual_ui_validation_plan["validation_plan_sha256"],
                paged_files["pagination"]["ui_virtualization"]["ui_virtualization_report_grade_validation_plan_hash"],
            )
            self.assertEqual(pagination_diff["status"], "pass")
            self.assertIn("trusted pagination cursor manifest diff pass", pagination_gates[0]["satisfied_checks"])
            self.assertEqual(ui_diff["status"], "pass")
            self.assertIn("trusted UI virtualization manifest diff pass", ui_gates[0]["satisfied_checks"])
            self.assertIn("UI virtualization report-grade validation plan emitted", ui_gates[0]["satisfied_checks"])
            cursor_files_response = client.get(
                f"/api/runs/{run_id}/files",
                params={"cursor": paged_files["pagination"]["cursor"], "limit": 2},
            )
            self.assertEqual(cursor_files_response.status_code, 200)
            self.assertEqual(cursor_files_response.json()["pagination"]["offset"], 1)
            last_page_offset = max(0, paged_files["pagination"]["total"] - 1)
            last_page_response = client.get(
                f"/api/runs/{run_id}/files",
                params={"offset": last_page_offset, "limit": 1},
            )
            self.assertEqual(last_page_response.status_code, 200)
            last_page = last_page_response.json()
            self.assertFalse(last_page["pagination"]["has_more"])
            self.assertFalse(last_page["pagination"]["pagination_assessment"]["has_more"])
            manual_manifest = build_pagination_cursor_manifest(
                collection_name="candidates",
                offset=last_page_offset,
                limit=1,
                returned=last_page["pagination"]["returned"],
                total=last_page["pagination"]["total"],
                cursor=last_page["pagination"]["cursor"],
                next_cursor=last_page["pagination"]["next_cursor"],
                previous_cursor=last_page["pagination"]["previous_cursor"],
                has_more=False,
            )
            self.assertEqual(manual_manifest["manifest_hash"], last_page["pagination"]["pagination_manifest"]["manifest_hash"])
            paged_docs_response = client.get(f"/api/runs/{run_id}/docs", params={"offset": 0, "limit": 1})
            self.assertEqual(paged_docs_response.status_code, 200)
            paged_docs = paged_docs_response.json()
            self.assertEqual(paged_docs["pagination"]["collection"], "results")
            self.assertLessEqual(len(paged_docs["results"]), 1)
            self.assertIn("candidates", paged_docs["omitted_fields"])
            self.assertIn("candidate_count", paged_docs)
            self.assertIn("matched_count", paged_docs)
            needs_all = client.get(f"/api/runs/{run_id}/docs", params={"offset": 0, "limit": 1, "matched": 0})
            self.assertEqual(needs_all.status_code, 400)
            self.assertIn("all=1이 필요합니다", needs_all.json()["detail"])
            all_unmatched = client.get(f"/api/runs/{run_id}/docs", params={"limit": 5, "all": 1, "matched": 0})
            self.assertEqual(all_unmatched.status_code, 200)
            self.assertEqual(all_unmatched.json()["pagination"]["collection"], "candidates")
            self.assertTrue((output_dir / "rapidtriage-run-summary.json").is_file())

            persisted = json.loads((output_dir / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
            self.assertEqual(persisted["mode"], "fraud")

            report_response = client.get(f"/api/runs/{run_id}/report")
            artifacts_response = client.get(f"/api/runs/{run_id}/artifacts")
            paged_artifacts_response = client.get(f"/api/runs/{run_id}/artifacts", params={"offset": 0, "limit": 1})

            self.assertEqual(report_response.status_code, 200)
            self.assertIn("rapidtriage run report", report_response.text)
            self.assertEqual(artifacts_response.status_code, 200)
            self.assertIn("artifacts", artifacts_response.json())
            self.assertEqual(paged_artifacts_response.status_code, 200)
            paged_artifacts = paged_artifacts_response.json()["artifacts"]
            first_artifact_group = next(iter(paged_artifacts.values()))
            self.assertEqual(first_artifact_group["pagination"]["collection"], "artifacts")
            self.assertLessEqual(len(first_artifact_group["artifacts"]), 1)

    def test_viewer_trusted_diffs_control_core_accuracy_gates(self) -> None:
        hex_rows = [{"offset": 0, "offset_hex": "0x00000000", "hex": "52 61 70 69 64", "ascii": "Rapid"}]
        hex_diff = build_hex_viewer_trusted_diff(hex_rows, list(hex_rows), trusted_tool="known-byte-offset-manifest")
        self.assertEqual(hex_diff["status"], "pass")
        hex_gate = hex_viewer_core_accuracy_gates(
            source_path=Path("fixture.bin"),
            rows=hex_rows,
            preview_hashes={"sha256": "preview-hash"},
            truncated=False,
            trusted_diff=hex_diff,
        )[0]
        self.assertIn("trusted hex offset manifest diff pass", hex_gate["satisfied_checks"])

        sqlite_tables = [
            {
                "name": "notes",
                "columns": ["id", "body"],
                "row_count": 1,
                "schema_sql": "CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)",
                "rows": [{"row_number": 1, "values": {"id": 1, "body": "password"}}],
            }
        ]
        sqlite_diff = build_sqlite_viewer_trusted_diff(sqlite_tables, list(sqlite_tables), trusted_tool="sqlite3-cli-oracle")
        self.assertEqual(sqlite_diff["status"], "pass")
        sqlite_gate = sqlite_viewer_core_accuracy_gates(
            source_path=Path("fixture.sqlite"),
            database_metadata={"page_size": 4096, "page_count": 1},
            tables=sqlite_tables,
            trusted_diff=sqlite_diff,
        )[0]
        self.assertIn("trusted sqlite query/schema diff pass", sqlite_gate["satisfied_checks"])

        email_threads = [
            {
                "thread_id": "thread-1",
                "subject": "Password review",
                "message_count": 1,
                "participants": ["alice@example.test", "bob@example.test"],
                "attachment_count": 1,
                "message_order": [{"index": 1, "message_id": "<m1@example.test>"}],
            }
        ]
        email_diff = build_email_conversation_trusted_diff(email_threads, list(email_threads), trusted_tool="mail-client-thread-export")
        self.assertEqual(email_diff["status"], "pass")
        email_gate = email_viewer_core_accuracy_gates(
            source_path=Path("fixture.eml"),
            messages=[{"from": "alice@example.test", "subject": "Password review", "attachment_count": 1}],
            conversation={"threads": email_threads},
            trusted_diff=email_diff,
        )[0]
        self.assertIn("trusted email thread/export diff pass", email_gate["satisfied_checks"])

        mismatch = build_hex_viewer_trusted_diff(
            hex_rows,
            [{**hex_rows[0], "ascii": "Wrong"}],
            trusted_tool="known-byte-offset-manifest",
        )
        self.assertEqual(mismatch["status"], "fail")
        self.assertEqual(mismatch["blocker_id"], "hex-viewer-trusted-offset-manifest-required")

        sidecars = [
            {
                "path": "/case/audio.wav.srt",
                "sha256": "sidecar-hash",
                "cue_count": 1,
                "preview": "password spoken",
                "cues": [{"start": "00:00:00,000", "end": "00:00:01,000", "text": "password spoken"}],
            }
        ]
        media_diff = build_media_transcript_trusted_diff(sidecars, list(sidecars), trusted_tool="transcript-cue-manifest")
        self.assertEqual(media_diff["status"], "pass")
        media_gate = media_viewer_core_accuracy_gates(
            source_path=Path("/case/audio.wav"),
            metadata={"duration_seconds": 1.0},
            sidecars=sidecars,
            trusted_diff=media_diff,
        )[0]
        self.assertIn("trusted transcript cue/alignment diff pass", media_gate["satisfied_checks"])

        pagination_manifest = build_pagination_cursor_manifest(
            collection_name="candidates",
            offset=0,
            limit=2,
            returned=2,
            total=5,
            cursor="MA==",
            next_cursor="Mg==",
            previous_cursor=None,
            has_more=True,
        )
        pagination_plan = build_pagination_cursor_report_grade_validation_plan(
            collection_name="candidates",
            total=5,
            returned=2,
            has_more=True,
            pagination_manifest=pagination_manifest,
        )
        self.assertEqual(pagination_plan["profile_version"], "pagination-cursor-report-grade-validation-plan-v1")
        self.assertEqual(pagination_plan["ready_slot_count"], 6)
        self.assertEqual(pagination_plan["blocking_slot_count"], 6)
        pagination_gate = pagination_core_accuracy_gates(
            "candidates",
            total=5,
            returned=2,
            has_more=True,
            pagination_manifest=pagination_manifest,
            validation_plan=pagination_plan,
        )[0]
        self.assertIn("pagination cursor report-grade validation plan emitted", pagination_gate["satisfied_checks"])
        self.assertIn("pagination cursor report-grade ready slots emitted", pagination_gate["satisfied_checks"])

    def test_create_run_rejects_detected_image_that_cannot_be_scanned_directly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            source = Path(tmp_dir) / "case.ad1"
            source.write_bytes(b"fixture")
            client = api_test_client(RunJobStore())

            response = client.post(
                "/api/runs",
                json={
                    "root": str(source),
                    "mode": "fraud",
                    "read_only": True,
                    "wait": True,
                },
            )

            self.assertEqual(response.status_code, 400)
            self.assertIn("Mount or export the evidence first", response.json()["detail"])

    def test_create_run_rejects_a_missing_root_before_queueing(self) -> None:
        # A typo in the remote console used to queue a run that died inside the engine with
        # "[Errno 13] Permission denied" on the folder that simply is not there.
        with tempfile.TemporaryDirectory() as tmp_dir:
            client = api_test_client(RunJobStore())

            response = client.post(
                "/api/runs",
                json={
                    "root": str(Path(tmp_dir) / "no-such-folder"),
                    "mode": "seizure",
                    "read_only": True,
                    "wait": False,
                },
            )

            self.assertEqual(response.status_code, 400)
            self.assertIn("경로가 없습니다", response.json()["detail"])

    def test_create_run_rejects_a_windows_path_on_a_posix_server(self) -> None:
        if os.sep != "/":
            self.skipTest("POSIX-only message")
        client = api_test_client(RunJobStore())

        response = client.post(
            "/api/runs",
            json={"root": "D:\\evidence\\case001", "mode": "seizure", "read_only": True, "wait": False},
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("윈도우 경로입니다", response.json()["detail"])

    def test_create_run_answers_400_when_the_evidence_folder_cannot_be_read(self) -> None:
        # A folder the service account cannot traverse: Path.exists() raises EACCES there, so the
        # existence check has to stay inside the OSError guard or the analyst gets a 500.
        if os.name == "nt" or os.geteuid() == 0:
            self.skipTest("POSIX permissions needed, and root bypasses them")
        with tempfile.TemporaryDirectory() as tmp_dir:
            closed = Path(tmp_dir) / "closed"
            (closed / "evidence").mkdir(parents=True)
            closed.chmod(0o000)
            try:
                client = api_test_client(RunJobStore())
                response = client.post(
                    "/api/runs",
                    json={
                        "root": str(closed / "evidence"),
                        "mode": "seizure",
                        "read_only": True,
                        "wait": False,
                    },
                )
            finally:
                closed.chmod(0o700)

            self.assertEqual(response.status_code, 400, response.text)
            self.assertIn("Permission denied", response.json()["detail"])

    def test_bookmark_api_writes_run_case_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            client = api_test_client(RunJobStore())

            run_response = client.post(
                "/api/runs",
                json={
                    "root": str(root),
                    "mode": "fraud",
                    "output_dir": str(output_dir),
                    "read_only": True,
                    "wait": True,
                },
            )
            run_id = run_response.json()["run_id"]

            bookmark_response = client.post(
                f"/api/runs/{run_id}/bookmarks",
                json={
                    "source": "files",
                    "pointer": "/candidates/0",
                    "tag": "review",
                    "tags": ["credential", "report"],
                    "note": (
                        "Check this file.\n\n"
                        "Current-file hit: credentials.txt line 3 offset 12 keyword password\n"
                        "Structured citation: SQLite row citation: viewer.sqlite table=notes row=1 rowid=1 locator=abc123\n"
                        "Source locator: abc123\n"
                        "Snippet: admin password found\n"
                        "Review hint: verify source hashes before report inclusion\n\n"
                        "Docs-index hit: docs-index://document/7 path=/evidence/docs/report.txt\n"
                        "Matched terms: password:2, admin:1\n"
                        "Result hash: deadbeef1234\n"
                        "Review hint: open source viewer and current-file source-search before report inclusion"
                    ),
                    "review_status": "relevant",
                    "include_in_report": True,
                },
            )

            self.assertEqual(bookmark_response.status_code, 200, bookmark_response.text)
            indicator_bookmark_response = client.post(
                f"/api/runs/{run_id}/bookmarks",
                json={
                    "source": "indicators",
                    "pointer": "/indicators/0",
                    "tag": "ioc",
                    "note": "Review this indicator pivot.",
                    "review_status": "needs-review",
                    "include_in_report": False,
                },
            )
            self.assertEqual(indicator_bookmark_response.status_code, 200, indicator_bookmark_response.text)
            case_path = output_dir / "rapidtriage-case.json"
            self.assertTrue(case_path.is_file())

            case_response = client.get(f"/api/runs/{run_id}/case")
            self.assertEqual(case_response.status_code, 200)
            payload = case_response.json()
            self.assertEqual(payload["exists"], True)
            self.assertEqual(payload["case"]["summary"]["bookmark_count"], 2)
            self.assertEqual(payload["case"]["summary"]["report_item_count"], 1)
            self.assertEqual(payload["case"]["summary"]["review_status_counts"]["relevant"], 1)
            self.assertEqual(payload["case"]["summary"]["review_status_counts"]["needs-review"], 1)
            self.assertEqual(payload["case"]["summary"]["review_revision_count"], 2)
            self.assertEqual(payload["case"]["bookmarks"][0]["tags"], ["review", "credential", "report"])
            self.assertEqual(payload["case"]["bookmarks"][0]["review"]["status"], "relevant")
            self.assertEqual(payload["case"]["bookmarks"][0]["review"]["include_in_report"], True)
            self.assertEqual(payload["case"]["bookmarks"][0]["review_history"][0]["action"], "created")

            counted_response = client.get(f"/api/runs/{run_id}/review-counts")
            self.assertEqual(counted_response.status_code, 200, counted_response.text)
            counted = counted_response.json()
            self.assertEqual(counted["case_json"], {"bookmarks": 2, "include_in_report": 1})
            self.assertEqual(counted["include_in_report"], 0)  # case-DB marks are a separate store
            self.assertEqual(counted["report_candidates"], 1)

            manifest_response = client.get(f"/api/runs/{run_id}/submission-manifest")
            self.assertEqual(manifest_response.status_code, 200, manifest_response.text)
            manifest = manifest_response.json()
            self.assertEqual(manifest["command"], "submission-manifest")
            validate(
                manifest,
                json.loads((REPO_ROOT / "rapidtriage" / "schemas" / "submission-manifest.schema.json").read_text(encoding="utf-8")),
            )
            self.assertEqual(counted["report_candidates"], manifest["summary"]["report_candidate_count"])
            self.assertEqual(manifest["summary"]["hashed_item_count"], 1)
            self.assertEqual(manifest["hash_algorithms"], ["md5", "sha1", "sha256"])
            evidence = manifest["items"][0]["evidence"]
            evidence_path = Path(evidence["path"])
            self.assertEqual(evidence["hashes"]["md5"], hash_file(evidence_path, "md5"))
            self.assertEqual(evidence["hashes"]["sha1"], hash_file(evidence_path, "sha1"))
            self.assertEqual(evidence["hashes"]["sha256"], hash_file(evidence_path, "sha256"))
            self.assertTrue((output_dir / "rapidtriage-submission-manifest.json").is_file())
            self.assertTrue((output_dir / "rapidtriage-submission-manifest.audit.json").is_file())

            manifest_file_response = client.get(f"/api/runs/{run_id}/submission-manifest/file")
            self.assertEqual(manifest_file_response.status_code, 200)
            self.assertIn("submission-manifest", manifest_file_response.text)

            report_response = client.post(
                f"/api/runs/{run_id}/case-report",
                json={
                    "template": "technical-appendix",
                    "title": "Incident report",
                    "case_number": "CASE-001",
                    "investigator": "Analyst A",
                    "organization": "Forensic Lab",
                    "requester": "Legal Team",
                    "scope": "Review report-candidate evidence and hashes.",
                    "conclusion": "The listed evidence was reviewed and hashed.",
                },
            )
            self.assertEqual(report_response.status_code, 200, report_response.text)
            report_payload = report_response.json()
            self.assertIn("디지털 포렌식 분석 보고서", report_payload["markdown"])
            self.assertIn("Report template: `technical-appendix`", report_payload["markdown"])
            self.assertIn("Noise policy:", report_payload["markdown"])
            self.assertIn("Technical appendix", report_payload["markdown"])
            self.assertIn("Max extract bytes", report_payload["markdown"])
            self.assertIn("Source path", report_payload["markdown"])
            self.assertIn("IOC/Indicator review pivots", report_payload["markdown"])
            self.assertIn("Review this indicator pivot.", report_payload["markdown"])
            self.assertIn("Source-search cited hits", report_payload["markdown"])
            self.assertIn("credentials.txt line 3 offset 12 keyword password", report_payload["markdown"])
            self.assertIn("Source type: `source-search`", report_payload["markdown"])
            self.assertIn("Structured citation: SQLite row citation", report_payload["markdown"])
            self.assertIn("Source locator: `abc123`", report_payload["markdown"])
            self.assertIn("Snippet: admin password found", report_payload["markdown"])
            self.assertIn("Review hint: verify source hashes before report inclusion", report_payload["markdown"])
            self.assertIn("docs-index://document/7", report_payload["markdown"])
            self.assertIn("Source type: `docs-index`", report_payload["markdown"])
            self.assertIn("Matched terms: password:2, admin:1", report_payload["markdown"])
            self.assertIn("Result hash: `deadbeef1234`", report_payload["markdown"])
            self.assertIn("CASE-001", report_payload["markdown"])
            self.assertIn(evidence["hashes"]["sha256"], report_payload["markdown"])
            self.assertIn("html", report_payload["exports"])
            self.assertIn("docx", report_payload["exports"])
            self.assertIn("pdf", report_payload["exports"])
            self.assertIn("manifest", report_payload["exports"])
            self.assertTrue((output_dir / "rapidtriage-case-report.md").is_file())
            self.assertTrue((output_dir / "rapidtriage-case-report.html").is_file())
            self.assertTrue((output_dir / "rapidtriage-case-report.docx").is_file())
            self.assertTrue((output_dir / "rapidtriage-case-report.pdf").is_file())
            self.assertTrue((output_dir / "rapidtriage-case-report.exports.json").is_file())
            self.assertTrue((output_dir / "rapidtriage-case-report.audit.md").is_file())
            self.assertIn("case-report-docx", (output_dir / "rapidtriage-case-report.audit.md").read_text(encoding="utf-8"))
            self.assertIn("case-report-pdf", (output_dir / "rapidtriage-case-report.audit.md").read_text(encoding="utf-8"))
            export_manifest = json.loads((output_dir / "rapidtriage-case-report.exports.json").read_text(encoding="utf-8"))
            self.assertIn("sha256", export_manifest["files"]["pdf"])
            self.assertEqual(export_manifest["files"]["pdf"]["filename"], "rapidtriage-case-report.pdf")
            with zipfile.ZipFile(output_dir / "rapidtriage-case-report.docx") as report_docx:
                self.assertIn("word/document.xml", report_docx.namelist())
            self.assertEqual((output_dir / "rapidtriage-case-report.pdf").read_bytes()[:5], b"%PDF-")

            report_file_response = client.get(f"/api/runs/{run_id}/case-report/file")
            self.assertEqual(report_file_response.status_code, 200)
            self.assertIn("디지털 포렌식 분석 보고서", report_file_response.text)
            # The download must serve the report written by the POST above —
            # regenerating with a default request would clobber the chosen
            # template (previously this endpoint rebuilt with legal-handoff).
            self.assertIn("Report template: `technical-appendix`", report_file_response.text)
            html_report_response = client.get(f"/api/runs/{run_id}/case-report/file/html")
            self.assertEqual(html_report_response.status_code, 200)
            self.assertIn("<h1>디지털 포렌식 분석 보고서</h1>", html_report_response.text)
            docx_report_response = client.get(f"/api/runs/{run_id}/case-report/file/docx")
            self.assertEqual(docx_report_response.status_code, 200)
            self.assertGreater(len(docx_report_response.content), 500)
            pdf_report_response = client.get(f"/api/runs/{run_id}/case-report/file/pdf")
            self.assertEqual(pdf_report_response.status_code, 200)
            self.assertEqual(pdf_report_response.content[:5], b"%PDF-")
            export_manifest_response = client.get(f"/api/runs/{run_id}/case-report/file/manifest")
            self.assertEqual(export_manifest_response.status_code, 200)
            self.assertIn("case-report.exports", export_manifest_response.text)

            bundle_response = client.post(
                f"/api/runs/{run_id}/reviewer-bundle",
                json={"title": "Reviewer handoff", "max_items": 50},
            )
            self.assertEqual(bundle_response.status_code, 200, bundle_response.text)
            bundle_payload = bundle_response.json()
            self.assertEqual(bundle_payload["command"], "bundle")
            self.assertTrue((output_dir / "rapidtriage-reviewer-bundle" / "rapidtriage-reviewer.html").is_file())
            self.assertTrue((output_dir / "rapidtriage-reviewer-bundle.zip").is_file())
            self.assertIn("sha256", bundle_payload["archive_hashes"])
            with zipfile.ZipFile(output_dir / "rapidtriage-reviewer-bundle.zip") as reviewer_zip:
                self.assertIn("rapidtriage-reviewer.html", reviewer_zip.namelist())
                self.assertIn("rapidtriage-selected-evidence.json", reviewer_zip.namelist())
                self.assertIn("rapidtriage-bundle-manifest.json", reviewer_zip.namelist())
                packaged_manifest = json.loads(
                    reviewer_zip.read("rapidtriage-bundle-manifest.json").decode("utf-8")
                )
                self.assertEqual(packaged_manifest["command"], "bundle-member-manifest")
                self.assertEqual(packaged_manifest["manifest_role"], "in-archive-member")
                self.assertEqual(packaged_manifest["archive_hash_policy"], "detached-external-manifest-only")
                self.assertEqual(
                    packaged_manifest["archive_hashes_status"],
                    "omitted-from-zip-to-avoid-self-referential-hash",
                )
                self.assertEqual(packaged_manifest["archive_hashes"], {})

            bundle_file_response = client.get(f"/api/runs/{run_id}/reviewer-bundle/file")
            self.assertEqual(bundle_file_response.status_code, 200)
            self.assertEqual(bundle_file_response.content[:2], b"PK")

    def test_get_run_includes_live_progress_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            root = tmp_path / "case-root"
            output_dir = tmp_path / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)

            client = api_test_client(RunJobStore(state_path=tmp_path / "state" / "runs.json"))
            run_response = client.post(
                "/api/runs",
                json={"root": str(root), "mode": "fraud", "output_dir": str(output_dir), "wait": True},
            )
            run_id = run_response.json()["run_id"]

            response = client.get(f"/api/runs/{run_id}")
            self.assertEqual(response.status_code, 200)
            payload = response.json()
            self.assertIn("progress", payload)
            progress = payload["progress"]
            self.assertEqual(progress["command"], "run-progress")
            self.assertEqual(progress["status"], "completed")
            self.assertEqual(progress["completed_count"], progress["total_count"])
            self.assertGreater(progress["total_count"], 0)
            self.assertTrue(
                all(item["status"] in {"completed", "reused"} for item in progress["providers"].values())
            )
            # Existing response keys are unchanged.
            self.assertEqual(payload["status"], "completed")
            self.assertIn("summary", payload)

            (output_dir / "rapidtriage-run-progress.json").unlink()
            self.assertIsNone(client.get(f"/api/runs/{run_id}").json()["progress"])

    def test_run_catalog_persists_and_imports_existing_output_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            root = tmp_path / "case-root"
            output_dir = tmp_path / "run-out"
            state_path = tmp_path / "state" / "runs.json"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)

            store = RunJobStore(state_path=state_path)
            client = api_test_client(store)
            run_response = client.post(
                "/api/runs",
                json={
                    "root": str(root),
                    "mode": "fraud",
                    "output_dir": str(output_dir),
                    "read_only": True,
                    "wait": True,
                },
            )
            run_id = run_response.json()["run_id"]

            restored_client = api_test_client(RunJobStore(state_path=state_path))
            restored_response = restored_client.get(f"/api/runs/{run_id}")

            self.assertEqual(restored_response.status_code, 200)
            self.assertEqual(restored_response.json()["status"], "completed")
            job_profile = restored_response.json()["job_queue_assessment"]["functional_priority_profile"]
            self.assertEqual(job_profile["batch_id"], "commercial-uplift-026-030")
            self.assertEqual(job_profile["item_number"], 27)
            self.assertEqual(job_profile["component"], "persistent-job-queue")
            self.assertTrue(job_profile["controls"]["state_file_persistence"])
            self.assertEqual(len(job_profile["controls"]["persistence_manifest_hash"]), 64)
            self.assertEqual(len(job_profile["controls"]["execution_manifest_hash"]), 64)
            self.assertRegex(job_profile["controls"]["execution_transition_head_hash"], r"^[0-9a-f]{64}$")
            self.assertRegex(job_profile["controls"]["execution_step_head_hash"], r"^[0-9a-f]{64}$")
            self.assertRegex(
                job_profile["controls"]["job_queue_report_grade_validation_plan_hash"],
                r"^[0-9a-f]{64}$",
            )
            self.assertEqual(job_profile["controls"]["report_grade_ready_slot_count"], 6)
            self.assertEqual(job_profile["controls"]["report_grade_blocking_slot_count"], 6)
            self.assertGreaterEqual(job_profile["controls"]["progress_percent"], 0)
            self.assertGreaterEqual(job_profile["controls"]["completed_step_count"], 1)
            self.assertFalse(job_profile["ready_for_commercial_claim"])

            import_response = restored_client.post("/api/runs/import", json={"output_dir": str(output_dir)})
            self.assertEqual(import_response.status_code, 201, import_response.text)
            self.assertEqual(import_response.json()["status"], "completed")
            self.assertEqual(import_response.json()["origin"], "imported")

            output_files_response = restored_client.get(f"/api/runs/{run_id}/output-files")
            self.assertEqual(output_files_response.status_code, 200)
            names = {item["name"] for item in output_files_response.json()["files"]}
            self.assertIn("report", names)
            self.assertIn("summary", names)

            report_download = restored_client.get(f"/api/runs/{run_id}/outputs/report/file")
            self.assertEqual(report_download.status_code, 200)
            self.assertIn("rapidtriage run report", report_download.text)

            delete_response = restored_client.delete(f"/api/runs/{run_id}")
            self.assertEqual(delete_response.status_code, 204)
            self.assertEqual(restored_client.get(f"/api/runs/{run_id}").status_code, 404)

    def test_imported_image_run_is_named_after_the_image(self) -> None:
        # An image run analyses its extraction (<output>/_e01/fs) and records the image as its source:
        # the imported request -- the console's case name and the tree label -- must be the image.
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            output_dir = tmp_path / "run-out"
            analysis_root = output_dir / "_e01" / "fs"
            analysis_root.mkdir(parents=True)
            image = tmp_path / "evidence" / "PC1(SSD).E01"
            summary_path = output_dir / "rapidtriage-run-summary.json"
            summary_path.write_text(
                json.dumps(
                    {
                        "mode": "fraud",
                        "root": str(analysis_root),
                        "output_dir": str(output_dir),
                        "outputs": {"summary": str(summary_path)},
                        "source": {
                            "type": "e01",
                            "source_path": str(image),
                            "analysis_root": str(analysis_root),
                            "stage_dir": str(output_dir / "_e01"),
                        },
                    }
                ),
                encoding="utf-8",
            )
            state_path = tmp_path / "state" / "runs.json"
            client = api_test_client(RunJobStore(state_path=state_path))

            imported = client.post("/api/runs/import", json={"output_dir": str(output_dir)})

            self.assertEqual(imported.status_code, 201, imported.text)
            run_id = imported.json()["run_id"]
            self.assertEqual(imported.json()["request"]["root"], str(image))
            listed = client.get("/api/runs").json()["runs"]
            self.assertEqual([run["request"]["root"] for run in listed], [str(image)])
            self.assertEqual(client.get(f"/api/runs/{run_id}/tree").json()["root"]["label"], image.name)

            # A catalog saved before this fix holds the extraction folder; it is read back as the image.
            state = json.loads(state_path.read_text(encoding="utf-8"))
            state["runs"][0]["request"]["root"] = str(analysis_root)
            state_path.write_text(json.dumps(state), encoding="utf-8")
            restored = api_test_client(RunJobStore(state_path=state_path))
            self.assertEqual(restored.get(f"/api/runs/{run_id}").json()["request"]["root"], str(image))

    def test_run_api_passes_file_triage_controls_to_gui_files_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            known_good = root / "known-good-note.txt"
            known_good.write_text("standard operating system help text\n", encoding="utf-8")
            suspicious = root / "suspicious-note.txt"
            suspicious.write_text("needle exfil staging note\n", encoding="utf-8")
            disguised = root / "holiday.jpg"
            disguised.write_bytes(b"MZ\x90\x00not actually a jpeg")
            # The feed lies in the case folder: a run only reads rule/feed files from its own
            # root or output folder (or a server root) -- see checked_run_inputs.
            feed = root / "known-good.csv"
            feed.write_text(hashlib.sha256(known_good.read_bytes()).hexdigest() + "\n", encoding="utf-8")
            client = api_test_client(RunJobStore())

            run_response = client.post(
                "/api/runs",
                json={
                    "root": str(root),
                    "mode": "fraud",
                    "output_dir": str(output_dir),
                    "read_only": True,
                    "known_good_hash_feeds": [str(feed)],
                    "hide_known_good": True,
                    "known_good_max_hash_bytes": 1024 * 1024,
                    "wait": True,
                },
            )
            self.assertEqual(run_response.status_code, 202, run_response.text)
            run_id = run_response.json()["run_id"]

            files_response = client.get(f"/api/runs/{run_id}/files")
            self.assertEqual(files_response.status_code, 200)
            payload = files_response.json()

        self.assertEqual(payload["filters"]["known_good_hash_feeds"], [str(feed.resolve())])
        self.assertTrue(payload["filters"]["hide_known_good"])
        self.assertEqual(payload["filters"]["known_good_max_hash_bytes"], 1024 * 1024)
        self.assertEqual(payload["summary"]["known_good_suppressed_count"], 1)
        self.assertEqual(payload["known_good_suppressed_candidates"][0]["name"], "known-good-note.txt")
        self.assertNotIn("known-good-note.txt", {item["name"] for item in payload["candidates"]})
        self.assertEqual(payload["summary"]["signature_mismatch_count"], 1)
        self.assertEqual(payload["signature_mismatch_candidates"][0]["name"], "holiday.jpg")

    def test_case_db_api_imports_searches_and_marks_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            db_path = Path(tmp_dir) / "case.db"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            client = api_test_client(RunJobStore(), case_db_roots=[tmp_dir])

            run_response = client.post(
                "/api/runs",
                json={
                    "root": str(root),
                    "mode": "fraud",
                    "output_dir": str(output_dir),
                    "read_only": True,
                    "wait": True,
                },
            )
            self.assertEqual(run_response.status_code, 202, run_response.text)

            import_response = client.post(
                "/api/case-db/import-run",
                json={
                    "database": str(db_path),
                    "run_output": str(output_dir),
                    "case_id": "CASE-API-DB",
                    "name": "API Case DB",
                },
            )
            self.assertEqual(import_response.status_code, 200, import_response.text)
            self.assertGreaterEqual(import_response.json()["summary"]["indexed_document_count"], 1)

            search_response = client.post(
                "/api/case-db/search",
                json={
                    "database": str(db_path),
                    "case_id": "CASE-API-DB",
                    "keywords": ["password"],
                    "sources": ["documents"],
                    "save_as": "Password review",
                },
            )
            self.assertEqual(search_response.status_code, 200, search_response.text)
            search_payload = search_response.json()
            self.assertGreaterEqual(search_payload["summary"]["match_count"], 1)
            self.assertEqual(search_payload["saved_search"]["name"], "Password review")
            self.assertIn("#51", search_payload["review_workflow_summary"]["commercial_gap_ids"])
            self.assertEqual(
                search_payload["review_workflow_summary"]["profile_version"],
                "case-search-review-workflow-summary-v1",
            )
            self.assertGreaterEqual(search_payload["review_workflow_summary"]["review_queue_count"], 1)
            self.assertIn(
                "assignment queue metadata emitted",
                search_payload["review_workflow_summary"]["core_accuracy_gates"][0]["satisfied_checks"],
            )
            first_page_response = client.post(
                "/api/case-db/search",
                json={
                    "database": str(db_path),
                    "case_id": "CASE-API-DB",
                    "keywords": ["password"],
                    "sources": ["documents"],
                    "limit": 1,
                },
            )
            self.assertEqual(first_page_response.status_code, 200, first_page_response.text)
            first_page = first_page_response.json()
            self.assertEqual(first_page["summary"]["returned_count"], 1)
            self.assertTrue(first_page["summary"]["has_more"])
            first_manifest = first_page["case_search_result_window_manifest"]
            self.assertEqual(first_manifest["profile_version"], "case-search-result-window-manifest-v1")
            self.assertEqual(first_manifest["cursor"]["offset"], 0)
            self.assertEqual(first_manifest["cursor"]["page_size"], 1)
            self.assertEqual(first_manifest["counts"]["returned_count"], 1)
            self.assertEqual(first_manifest["query_scope_hash"], first_page["summary"]["cursor_api"]["scope_hash"])
            self.assertEqual(
                first_page["summary"]["case_search_result_window_manifest_hash"],
                first_manifest["manifest_hash"],
            )
            self.assertEqual(len(first_manifest["manifest_hash"]), 64)
            self.assertEqual(len(first_manifest["page_window_hash"]), 64)
            self.assertGreaterEqual(len(first_manifest["match_rows"]), 1)
            self.assertEqual(first_manifest["match_rows"][0]["window_position"], 1)
            self.assertEqual(first_manifest["match_rows"][0]["source_viewer_locator"]["viewer"], "case-review-source")
            second_page_response = client.post(
                "/api/case-db/search",
                json={
                    "database": str(db_path),
                    "case_id": "CASE-API-DB",
                    "keywords": ["password"],
                    "sources": ["documents"],
                    "limit": 1,
                    "cursor": first_page["summary"]["next_cursor"],
                },
            )
            self.assertEqual(second_page_response.status_code, 200, second_page_response.text)
            second_page = second_page_response.json()
            self.assertEqual(second_page["summary"]["cursor_api"]["offset"], 1)
            self.assertEqual(second_page["summary"]["returned_count"], 1)
            second_manifest = second_page["case_search_result_window_manifest"]
            self.assertEqual(second_manifest["cursor"]["offset"], 1)
            self.assertEqual(second_manifest["query_scope_hash"], first_manifest["query_scope_hash"])
            self.assertNotEqual(second_manifest["page_window_hash"], first_manifest["page_window_hash"])
            self.assertEqual(second_manifest["match_rows"][0]["window_position"], 2)
            self.assertNotEqual(
                first_page["matches"][0]["citation_id"],
                second_page["matches"][0]["citation_id"],
            )
            target = search_payload["matches"][0]
            metadata_filter = "fixture_marker=api-roundtrip"

            metadata_search_response = client.post(
                "/api/case-db/search",
                json={
                    "database": str(db_path),
                    "case_id": "CASE-API-DB",
                    "keywords": ["password"],
                    "sources": ["documents"],
                    "metadata_filters": [metadata_filter],
                    "save_as": "Password metadata review",
                },
            )
            self.assertEqual(metadata_search_response.status_code, 200, metadata_search_response.text)
            metadata_payload = metadata_search_response.json()
            filter_key, filter_value = metadata_filter.split("=", 1)
            self.assertEqual(metadata_payload["options"]["metadata"], {filter_key: filter_value})
            self.assertEqual(metadata_payload["saved_search"]["filters"]["metadata"], {filter_key: filter_value})
            self.assertEqual(metadata_payload["case_search_result_window_manifest"]["filters"]["metadata"], {filter_key: filter_value})
            self.assertTrue(metadata_payload["case_search_result_window_manifest"]["filters"]["post_retrieval_filtering"])

            review_response = client.post(
                "/api/case-db/review",
                json={
                    "database": str(db_path),
                    "case_id": "CASE-API-DB",
                    "target_type": target["target_type"],
                    "target_id": target["target_id"],
                    "status": "relevant",
                    "verification_status": "source_opened",
                    "tags": ["credential"],
                    "note": "Opened in viewer.",
                    "reviewer": "api-test",
                    "assignee": "analyst-a",
                    "priority": "high",
                    "due_at": "2026-04-30T09:00:00+09:00",
                    "include_in_report": True,
                },
            )
            self.assertEqual(review_response.status_code, 200, review_response.text)
            self.assertEqual(review_response.json()["verification_status"], "source_opened")
            self.assertEqual(review_response.json()["assignee"], "analyst-a")
            self.assertEqual(review_response.json()["priority"], "high")
            self.assertEqual(review_response.json()["due_at"], "2026-04-30T09:00:00+09:00")
            self.assertIn("#51", review_response.json()["review_workflow"]["commercial_gap_ids"])

            saved_searches_response = client.post(
                "/api/case-db/saved-searches/list",
                json={
                    "database": str(db_path),
                    "case_id": "CASE-API-DB",
                },
            )
            self.assertEqual(saved_searches_response.status_code, 200, saved_searches_response.text)
            saved_by_name = {item["name"]: item for item in saved_searches_response.json()["saved_searches"]}
            self.assertIn("Password review", saved_by_name)
            self.assertIn("Password metadata review", saved_by_name)
            self.assertEqual(saved_by_name["Password metadata review"]["filters"]["metadata"], {filter_key: filter_value})

            batch_response = client.post(
                "/api/case-db/review-batch",
                json={
                    "database": str(db_path),
                    "case_id": "CASE-API-DB",
                    "targets": [
                        {
                            "target_type": target["target_type"],
                            "target_id": target["target_id"],
                        }
                    ],
                    "status": "relevant",
                    "verification_status": "verified",
                    "tags": ["credential", "batch"],
                    "note": "Batch verified.",
                    "reviewer": "api-test",
                    "assignee": "lead-reviewer",
                    "priority": "urgent",
                    "include_in_report": True,
                },
            )
            self.assertEqual(batch_response.status_code, 200, batch_response.text)
            self.assertEqual(batch_response.json()["updated_count"], 1)
            self.assertEqual(batch_response.json()["marks"][0]["assignee"], "lead-reviewer")
            self.assertEqual(batch_response.json()["marks"][0]["priority"], "urgent")
            self.assertTrue(batch_response.json()["marks"][0]["review_workflow"]["assignment_present"])

            export_response = client.post(
                "/api/case-db/report-export",
                json={
                    "database": str(db_path),
                    "case_id": "CASE-API-DB",
                },
            )
            self.assertEqual(export_response.status_code, 200, export_response.text)
            export_payload = export_response.json()
            self.assertEqual(export_payload["command"], "case-db-report-export")
            self.assertGreaterEqual(export_payload["summary"]["exported_item_count"], 1)
            self.assertEqual(export_payload["items"][0]["review"]["include_in_report"], True)
            self.assertIn("target_citation_id", export_payload["items"][0])
            self.assertTrue(all(item.get("copy_safe_citation") for item in export_payload["citation_index"]))
            self.assertEqual(
                export_payload["report_citation_manager"]["coverage_profile"]["profile_version"],
                "report-citation-coverage-profile-v1",
            )
            self.assertGreaterEqual(
                export_payload["report_citation_manager"]["coverage_profile"]["citation_count"],
                1,
            )
            self.assertEqual(
                export_payload["evidence_selection_version_history"]["integrity_profile"]["profile_version"],
                "evidence-selection-history-integrity-profile-v1",
            )
            self.assertEqual(
                len(export_payload["evidence_selection_version_history"]["integrity_profile"]["head_hash"]),
                64,
            )

            filtered_response = client.post(
                "/api/case-db/search",
                json={
                    "database": str(db_path),
                    "case_id": "CASE-API-DB",
                    "keywords": ["password"],
                    "sources": ["documents"],
                    "review_status": "relevant",
                    "verification_status": "verified",
                },
            )
            self.assertEqual(filtered_response.status_code, 200, filtered_response.text)
            filtered_payload = filtered_response.json()
            self.assertGreaterEqual(filtered_payload["summary"]["match_count"], 1)
            self.assertEqual(filtered_payload["matches"][0]["review"]["status"], "relevant")

    def test_run_case_db_ensure_imports_once_for_default_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            db_path = Path(tmp_dir) / "case-default.db"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            client = api_test_client(RunJobStore(), case_db_roots=[tmp_dir])

            run_response = client.post(
                "/api/runs",
                json={
                    "root": str(root),
                    "mode": "fraud",
                    "output_dir": str(output_dir),
                    "read_only": True,
                    "wait": True,
                },
            )
            self.assertEqual(run_response.status_code, 202, run_response.text)
            run_id = run_response.json()["run_id"]

            first_ensure = client.post(
                f"/api/runs/{run_id}/case-db/ensure",
                json={
                    "database": str(db_path),
                    "case_id": "CASE-DEFAULT-WORKFLOW",
                    "name": "Default Case DB Workflow",
                },
            )
            self.assertEqual(first_ensure.status_code, 200, first_ensure.text)
            first_payload = first_ensure.json()
            self.assertEqual(first_payload["command"], "case-db.ensure-run")
            self.assertEqual(first_payload["case_id"], "CASE-DEFAULT-WORKFLOW")
            self.assertEqual(first_payload["database"], str(db_path.resolve()))
            self.assertEqual(first_payload["imported"], True)
            self.assertGreaterEqual(first_payload["storage"]["summary"]["indexed_document_count"], 1)

            second_ensure = client.post(
                f"/api/runs/{run_id}/case-db/ensure",
                json={
                    "database": str(db_path),
                    "case_id": "CASE-DEFAULT-WORKFLOW",
                },
            )
            self.assertEqual(second_ensure.status_code, 200, second_ensure.text)
            second_payload = second_ensure.json()
            self.assertEqual(second_payload["imported"], False)
            self.assertEqual(
                second_payload["storage"]["summary"]["indexed_document_count"],
                first_payload["storage"]["summary"]["indexed_document_count"],
            )

            search_response = client.post(
                "/api/case-db/search",
                json={
                    "database": second_payload["database"],
                    "case_id": second_payload["case_id"],
                    "keywords": ["password"],
                    "sources": ["documents"],
                },
            )
            self.assertEqual(search_response.status_code, 200, search_response.text)
            self.assertGreaterEqual(search_response.json()["summary"]["match_count"], 1)

    def test_imported_summary_cannot_expose_files_outside_output_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            output_dir = tmp_path / "run-out"
            output_dir.mkdir()
            outside_file = tmp_path / "outside.txt"
            outside_file.write_text("do not expose", encoding="utf-8")
            summary_path = output_dir / "rapidtriage-run-summary.json"
            summary_path.write_text(
                json.dumps(
                    {
                        "mode": "fraud",
                        "root": str(tmp_path / "case-root"),
                        "output_dir": str(output_dir),
                        "input_kind": "folder",
                        "summary": {},
                        "outputs": {
                            "summary": str(summary_path),
                            "report": str(outside_file),
                        },
                    }
                ),
                encoding="utf-8",
            )

            client = api_test_client(RunJobStore())
            import_response = client.post("/api/runs/import", json={"output_dir": str(output_dir)})
            self.assertEqual(import_response.status_code, 201, import_response.text)
            run_id = import_response.json()["run_id"]

            report_response = client.get(f"/api/runs/{run_id}/outputs/report/file")
            self.assertEqual(report_response.status_code, 403)

    def test_e01_smoke_stage_status_output_is_served_through_run_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            output_dir = tmp_path / "smoke-run"
            output_dir.mkdir()
            stage_status_path = output_dir / "rapidforensic-e01-smoke-stage-status.json"
            stage_status_payload = {
                "schema": "rapidforensic-e01-workflow-stage-status-v1",
                "profile_version": "windows11-e01-stage-status-v1",
                "status": "blocked",
                "stages": [
                    {"id": "source-validation", "name": "E01/Ex01 source image validation", "status": "blocked"}
                ],
            }
            stage_status_path.write_text(json.dumps(stage_status_payload), encoding="utf-8")
            summary_path = output_dir / "rapidtriage-run-summary.json"
            summary_path.write_text(
                json.dumps(
                    {
                        "mode": "hacking",
                        "root": str(tmp_path / "case.E01"),
                        "output_dir": str(output_dir),
                        "input_kind": "e01-derived",
                        "summary": {},
                        "outputs": {
                            "summary": str(summary_path),
                            "e01_smoke_stage_status": str(stage_status_path),
                        },
                    }
                ),
                encoding="utf-8",
            )

            client = api_test_client(RunJobStore())
            import_response = client.post("/api/runs/import", json={"output_dir": str(output_dir)})
            self.assertEqual(import_response.status_code, 201, import_response.text)
            run_id = import_response.json()["run_id"]

            status_response = client.get(f"/api/runs/{run_id}/outputs/e01_smoke_stage_status")
            self.assertEqual(status_response.status_code, 200, status_response.text)
            served = status_response.json()
            self.assertEqual(served["schema"], "rapidforensic-e01-workflow-stage-status-v1")
            self.assertEqual(served["status"], "blocked")

            files_response = client.get(f"/api/runs/{run_id}/output-files")
            self.assertEqual(files_response.status_code, 200, files_response.text)
            output_names = {row["name"] for row in files_response.json().get("files", [])}
            self.assertIn("e01_smoke_stage_status", output_names)

    def test_columnar_artifacts_endpoint_serves_sidecar_with_pagination(self) -> None:
        from rapidtriage.core.columnar_store import columnar_capabilities

        if not columnar_capabilities().get("duckdb_query_available"):
            self.skipTest("duckdb from the columnar extra is not installed")
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-output"
            build_run_fixture(root)
            run_triage_mode(
                root,
                mode="hacking",
                output_dir=output_dir,
                read_only=True,
                overwrite=True,
                columnar_store=True,
            )
            store = RunJobStore()
            job = store.import_completed_run(output_dir)
            client = api_test_client(store)

            response = client.get(f"/api/runs/{job.run_id}/columnar-artifacts", params={"limit": 2})
            self.assertEqual(response.status_code, 200, response.text)
            payload = response.json()
            self.assertEqual(payload["profile_version"], "columnar-artifacts-query-v1")
            self.assertEqual(payload["status"], "queried")
            self.assertEqual(payload["engine"], "duckdb")
            self.assertGreater(payload["total_count"], 0)
            self.assertLessEqual(payload["returned_count"], 2)
            self.assertTrue(payload["has_more"])
            self.assertEqual(payload["next_offset"], 2)
            self.assertIn("reportability_warning", payload)

            next_response = client.get(
                f"/api/runs/{job.run_id}/columnar-artifacts",
                params={"limit": 2, "offset": payload["next_offset"]},
            )
            self.assertEqual(next_response.status_code, 200, next_response.text)
            next_payload = next_response.json()
            self.assertEqual(next_payload["offset"], 2)

            family_response = client.get(
                f"/api/runs/{job.run_id}/columnar-artifacts",
                params={"artifact_family": "generic-documents", "keyword": "wire"},
            )
            self.assertEqual(family_response.status_code, 200, family_response.text)
            family_payload = family_response.json()
            self.assertEqual(family_payload["status"], "queried")
            self.assertGreaterEqual(family_payload["total_count"], 0)

    def test_columnar_artifacts_endpoint_404s_without_sidecar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-output"
            build_run_fixture(root)
            run_triage_mode(
                root,
                mode="hacking",
                output_dir=output_dir,
                read_only=True,
                overwrite=True,
            )
            store = RunJobStore()
            job = store.import_completed_run(output_dir)
            client = api_test_client(store)

            response = client.get(f"/api/runs/{job.run_id}/columnar-artifacts")
            self.assertEqual(response.status_code, 404, response.text)
            self.assertIn("columnar_artifacts", response.json()["detail"])

    def test_browse_lists_roots_and_directories(self) -> None:
        client = api_test_client()

        roots = client.get("/api/browse")
        self.assertEqual(roots.status_code, 200, roots.text)
        roots_payload = roots.json()
        self.assertEqual(roots_payload["path"], str(Path.home()))
        self.assertGreaterEqual(len(roots_payload["roots"]), 1)
        self.assertGreaterEqual(len(roots_payload["entries"]), 1)
        self.assertTrue(all(entry["kind"] in ("directory", "file") for entry in roots_payload["entries"]))

        with tempfile.TemporaryDirectory() as tmp_dir:
            base = Path(tmp_dir)
            (base / "subdir").mkdir()
            (base / "evidence.E01").write_bytes(b"E01")
            (base / ".hidden").mkdir()

            listing = client.get("/api/browse", params={"path": str(base)})
            self.assertEqual(listing.status_code, 200, listing.text)
            payload = listing.json()
            self.assertEqual(payload["path"], str(base.resolve()))
            names = [entry["name"] for entry in payload["entries"]]
            self.assertIn("subdir", names)
            self.assertIn("evidence.E01", names)
            self.assertNotIn(".hidden", names)
            # directories sort before files
            self.assertLess(names.index("subdir"), names.index("evidence.E01"))
            file_entry = next(e for e in payload["entries"] if e["name"] == "evidence.E01")
            self.assertEqual(file_entry["kind"], "file")
            self.assertTrue(file_entry["evidence_candidate"])
            self.assertEqual(file_entry["size_bytes"], 3)

    def test_browse_missing_path_and_file_target(self) -> None:
        client = api_test_client()
        missing = client.get("/api/browse", params={"path": str(Path(tempfile.gettempdir()) / "rt-browse-missing-xyz")})
        self.assertEqual(missing.status_code, 400)

        with tempfile.TemporaryDirectory() as tmp_dir:
            target = Path(tmp_dir) / "single.txt"
            target.write_text("x", encoding="utf-8")
            response = client.get("/api/browse", params={"path": str(target)})
            self.assertEqual(response.status_code, 200, response.text)
            payload = response.json()
            # A file seed opens its parent directory for selection.
            self.assertEqual(payload["path"], str(Path(tmp_dir).resolve()))
            names = [entry["name"] for entry in payload["entries"]]
            self.assertIn("single.txt", names)
            entry = next(e for e in payload["entries"] if e["name"] == "single.txt")
            self.assertEqual(entry["path"], str(target.resolve()))
            self.assertEqual(entry["kind"], "file")

    def test_browse_requires_auth_token(self) -> None:
        client = TestClient(create_app(RunJobStore(), auth_token=TEST_API_TOKEN))
        response = client.get("/api/browse")
        self.assertEqual(response.status_code, 401)


    def test_run_review_counts_reads_default_case_db_without_creating_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            client = api_test_client(RunJobStore(), case_db_roots=[tmp_dir])
            run_response = client.post(
                "/api/runs",
                json={"root": str(root), "mode": "fraud", "output_dir": str(output_dir), "read_only": True, "wait": True},
            )
            self.assertEqual(run_response.status_code, 202, run_response.text)
            run_id = run_response.json()["run_id"]

            before = client.get(f"/api/runs/{run_id}/review-counts")
            self.assertEqual(before.status_code, 200, before.text)
            self.assertEqual(before.json()["by_status"], {})
            self.assertEqual(before.json()["report_candidates"], 0)
            # The persist step's run case DB is canonical (case id from the output dir name).
            self.assertEqual(before.json()["case_id"], "run-out")

            ensure = client.post(f"/api/runs/{run_id}/case-db/ensure", json={})
            self.assertEqual(ensure.status_code, 200, ensure.text)
            self.assertEqual(ensure.json()["case_id"], "run-out")
            self.assertFalse(ensure.json()["imported"])  # no second import of the same run
            database = ensure.json()["database"]
            for target_id, status, include in (("x/0", "relevant", True), ("x/1", "relevant", False), ("x/2", "excluded", False)):
                marked = client.post(
                    "/api/case-db/review",
                    json={
                        "database": database,
                        "case_id": "run-out",
                        "target_type": "analysis_row",
                        "target_id": target_id,
                        "status": status,
                        "include_in_report": include,
                    },
                )
                self.assertEqual(marked.status_code, 200, marked.text)

            after = client.get(f"/api/runs/{run_id}/review-counts").json()
            self.assertTrue(after["exists"])
            self.assertEqual(after["by_status"], {"relevant": 2, "excluded": 1})
            self.assertEqual(after["include_in_report"], 1)
            self.assertEqual(after["report_candidates"], 1)
            self.assertEqual(client.get("/api/runs/missing/review-counts").status_code, 404)

    def test_review_batch_resolves_run_locators_and_review_map_round_trips(self) -> None:
        from rapidtriage.core.case_db.run_locator import RunLocatorIndex

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            client = api_test_client(RunJobStore(), case_db_roots=[tmp_dir])
            run_response = client.post(
                "/api/runs",
                json={"root": str(root), "mode": "fraud", "output_dir": str(output_dir), "read_only": True, "wait": True},
            )
            self.assertEqual(run_response.status_code, 202, run_response.text)
            run_id = run_response.json()["run_id"]
            empty_map = client.get(f"/api/runs/{run_id}/review-map").json()
            self.assertEqual(empty_map["marks"], [])
            handle = client.post(f"/api/runs/{run_id}/case-db/ensure", json={}).json()

            files = client.get(f"/api/runs/{run_id}/files?offset=0&limit=3").json()["candidates"]
            docs = client.get(f"/api/runs/{run_id}/docs?offset=0&limit=3").json()["results"]
            # ``all=1`` pages every candidate (parser-quality r1); its locators are /candidates/<n>.
            doc_candidates = client.get(f"/api/runs/{run_id}/docs?offset=0&limit=1000&all=1").json()["candidates"]
            doc_candidate_index = next(row["record_index"] for row in doc_candidates if row["path"] == docs[1]["path"])
            events = client.get(f"/api/runs/{run_id}/timeline?offset=0&limit=3").json()["events"]
            located = [
                {"collection": "files", "locator": "/candidates/1"},
                {"collection": "docs", "locator": f"/candidates/{doc_candidate_index}"},
                {"collection": "timeline", "locator": "/events/2"},
                {"collection": "indicators", "locator": "/indicators/1"},
                {"collection": "artifacts", "kind": "browser", "locator": "/artifacts/0"},
                {"collection": "artifacts", "kind": "eventlog", "locator": "/artifacts/1"},
            ]

            def batch(targets, **mark):
                return client.post(
                    "/api/case-db/review-batch",
                    json={"database": handle["database"], "case_id": handle["case_id"], "run_id": run_id, "targets": targets, **mark},
                )

            marked = batch(located, status="relevant")
            self.assertEqual(marked.status_code, 200, marked.text)
            resolved = marked.json()["targets"]
            self.assertEqual(
                [target["target_type"] for target in resolved],
                ["file_record", "indexed_document", "event", "artifact", "artifact", "artifact"],
            )
            connection = sqlite3.connect(handle["database"])
            try:
                ids = [int(target["target_id"]) for target in resolved]
                self.assertEqual(connection.execute("SELECT path FROM file_record WHERE id = ?", (ids[0],)).fetchone()[0], files[1]["path"])
                self.assertEqual(
                    connection.execute("SELECT title FROM indexed_document WHERE id = ?", (ids[1],)).fetchone()[0],
                    Path(docs[1]["path"]).name,
                )
                self.assertEqual(
                    connection.execute("SELECT target, description FROM event WHERE id = ?", (ids[2],)).fetchone(),
                    (events[2]["path"], events[2]["summary"]),
                )
                indicator = json.loads(connection.execute("SELECT data_json FROM artifact WHERE id = ?", (ids[3],)).fetchone()[0])
                self.assertEqual(indicator["details"]["source_index"], 1)
                for row_id, kind, row_index in ((ids[4], "browser", 0), (ids[5], "eventlog", 1)):
                    stored = json.loads(connection.execute("SELECT data_json FROM artifact WHERE id = ?", (row_id,)).fetchone()[0])
                    self.assertEqual(stored["source_locator"], {"output_name": f"artifacts_{kind}", "row_index": row_index})
                # The bisection resolves every per-kind artifact row back to itself.
                connection.row_factory = sqlite3.Row
                index = RunLocatorIndex(connection, handle["case_id"], {})
                rows = connection.execute(
                    "SELECT id, json_extract(data_json, '$.source_locator.output_name') AS name, "
                    "json_extract(data_json, '$.source_locator.row_index') AS row_index FROM artifact "
                    "WHERE json_extract(data_json, '$.source_locator.output_name') IS NOT NULL"
                ).fetchall()
                self.assertGreater(len(rows), 10)
                for row in rows:
                    kind = str(row["name"]).removeprefix("artifacts_")
                    self.assertEqual(
                        index.resolve("artifacts", f"/artifacts/{row['row_index']}", kind), ("artifact", str(row["id"]))
                    )
                    self.assertEqual(
                        index.locate("artifact", str(row["id"])),
                        {"collection": "artifacts", "kind": kind, "locator": f"/artifacts/{row['row_index']}"},
                    )
            finally:
                connection.close()

            counts = client.get(f"/api/runs/{run_id}/review-counts").json()
            self.assertEqual(counts["by_status"], {"relevant": 6})

            # add_tags merges and keeps the status; a later status change keeps the tags.
            self.assertEqual(batch(located[:1], add_tags=["북마크"]).status_code, 200)
            self.assertEqual(batch(located[:1], status="needs-review").status_code, 200)
            review_map_response = client.get(f"/api/runs/{run_id}/review-map")
            self.assertEqual(review_map_response.status_code, 200, review_map_response.text)
            review_map = review_map_response.json()
            self.assertEqual(review_map["case_id"], handle["case_id"])
            by_locator = {(m["collection"], m["kind"], m["locator"]): m for m in review_map["marks"]}
            self.assertEqual(
                set(by_locator),
                {(t["collection"], t.get("kind", ""), t["locator"]) for t in located},
            )
            files_mark = by_locator[("files", "", "/candidates/1")]
            self.assertEqual((files_mark["status"], files_mark["tags"]), ("needs-review", ["북마크"]))
            self.assertEqual(files_mark["path"], files[1]["path"])
            # Docs marks map back to /candidates/<n> and, for keyword hits, also name the
            # /results/<n> locator; a legacy /results/<n> target resolves to the same row.
            docs_mark = by_locator[("docs", "", f"/candidates/{doc_candidate_index}")]
            self.assertEqual(docs_mark["results_locator"], "/results/1")
            legacy_docs = batch([{"collection": "docs", "locator": "/results/1"}], status="relevant")
            self.assertEqual(legacy_docs.status_code, 200, legacy_docs.text)
            self.assertEqual(legacy_docs.json()["targets"][0]["target_id"], resolved[1]["target_id"])
            beyond = batch([{"collection": "docs", "locator": f"/candidates/{len(doc_candidates)}"}], status="relevant")
            self.assertEqual(beyond.status_code, 400)

            unresolved = batch([{"collection": "files", "locator": "/candidates/999999"}], status="relevant")
            self.assertEqual(unresolved.status_code, 400)
            self.assertIn("/candidates/999999", unresolved.text)
            no_run = client.post(
                "/api/case-db/review-batch",
                json={"database": handle["database"], "case_id": handle["case_id"], "targets": located[:1], "status": "relevant"},
            )
            self.assertEqual(no_run.status_code, 400)
            self.assertEqual(client.get("/api/runs/missing/review-map").status_code, 404)

    def test_review_counts_requires_auth_token(self) -> None:
        client = TestClient(create_app(RunJobStore(), auth_token=TEST_API_TOKEN))
        self.assertEqual(client.get("/api/runs/x/review-counts").status_code, 401)

    def _artifact_run_fixture(self, temp: str):
        root = Path(temp) / "evidence"
        run_dir = Path(temp) / "run"
        root.mkdir()
        run_dir.mkdir()
        rows = [
            {"artifact_type": "evtx", "path": str(root / ("windir" if index % 2 == 0 else "userdir") / f"f{index}.evtx")}
            for index in range(10)
        ]
        rows[3]["path"] = str(root / "userdir" / "한글.EVTX")
        records = run_dir / "records_eventlog.jsonl"
        records.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
        outputs = {}
        for kind, payload in (
            ("eventlog", {"records_path": str(records), "record_count": 10, "artifacts": rows[:2]}),
            ("browser", {"artifacts": [{"artifact_type": "history", "path": str(root / "b.sqlite")}]}),
        ):
            path = run_dir / f"artifacts_{kind}.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            outputs[f"artifacts_{kind}"] = str(path)
        summary_path = run_dir / "rapidtriage-run-summary.json"
        outputs["summary"] = str(summary_path)
        summary_path.write_text(
            json.dumps(
                {
                    "profile_version": "rapidtriage-run-summary-v1",
                    "mode": "fraud",
                    "root": str(root),
                    "output_dir": str(run_dir),
                    "outputs": outputs,
                }
            ),
            encoding="utf-8",
        )
        store = RunJobStore()
        job = store.import_completed_run(run_dir)
        return root, run_dir, job.run_id, api_test_client(store)

    def test_artifacts_kind_filter_and_path_contains_paging(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            _root, _run_dir, run_id, client = self._artifact_run_fixture(temp)
            only = client.get(f"/api/runs/{run_id}/artifacts", params={"limit": 4, "kind": "eventlog"}).json()
            self.assertEqual(list(only["artifacts"]), ["eventlog"])
            self.assertEqual(only["artifacts"]["eventlog"]["pagination"]["total"], 10)
            self.assertEqual(len(only["artifacts"]["eventlog"]["artifacts"]), 4)

            both = client.get(f"/api/runs/{run_id}/artifacts", params={"limit": 4}).json()
            self.assertEqual(sorted(both["artifacts"]), ["browser", "eventlog"])

            page = client.get(
                f"/api/runs/{run_id}/artifacts",
                params={"limit": 2, "kind": "eventlog", "path_contains": "userdir"},
            ).json()["artifacts"]["eventlog"]
            self.assertEqual(len(page["artifacts"]), 2)
            self.assertTrue(page["pagination"]["has_more"])
            self.assertTrue(page["pagination"]["filtered"])
            self.assertIsNone(page["pagination"]["total"])
            nxt = client.get(
                f"/api/runs/{run_id}/artifacts",
                params={"limit": 10, "offset": 2, "kind": "eventlog", "path_contains": "USERDIR"},
            ).json()["artifacts"]["eventlog"]
            self.assertEqual(len(nxt["artifacts"]), 3)
            self.assertEqual(nxt["pagination"]["total"], 5)
            self.assertFalse(nxt["pagination"]["truncated"])
            self.assertTrue(any("한글" in row["path"] for row in nxt["artifacts"] + page["artifacts"]))

            self.assertEqual([row["record_index"] for row in only["artifacts"]["eventlog"]["artifacts"]], [0, 1, 2, 3])
            self.assertTrue(all("record_index" in row for row in nxt["artifacts"]))

            unscoped = client.get(f"/api/runs/{run_id}/artifacts", params={"limit": 1, "sort": "timestamp:desc"})
            self.assertEqual(unscoped.status_code, 400)
            self.assertEqual(unscoped.json(), {"detail": "sort requires exactly one kind"})
            inline = client.get(
                f"/api/runs/{run_id}/artifacts", params={"limit": 1, "kind": "browser", "sort": "timestamp"}
            ).json()
            self.assertEqual(inline["sort_supported"], False)
            self.assertEqual(inline["artifacts"]["browser"]["sort"]["status"], "unsupported")
            self.assertEqual(inline["artifacts"]["browser"]["artifacts"][0]["record_index"], 0)

    def test_source_thumbnail_is_generated_cached_and_confined(self) -> None:
        try:
            from PIL import Image
        except ModuleNotFoundError:
            self.skipTest("Pillow is required for thumbnail tests")
        with tempfile.TemporaryDirectory() as temp:
            root, run_dir, run_id, client = self._artifact_run_fixture(temp)
            photo = root / "photo.jpg"
            Image.new("RGB", (640, 320), (200, 40, 40)).save(photo, format="JPEG")

            response = client.get(f"/api/runs/{run_id}/source-thumbnail", params={"path": str(photo), "size": 128})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.headers["content-type"], "image/jpeg")
            self.assertEqual(response.headers["cache-control"], "private, no-cache")
            self.assertTrue(response.headers["etag"].startswith('"'))
            thumb_path = Path(temp) / "thumb.jpg"
            thumb_path.write_bytes(response.content)
            with Image.open(thumb_path) as thumb:
                self.assertEqual(thumb.format, "JPEG")
                self.assertEqual(max(thumb.size), 128)

            digest = hashlib.sha256(str(photo.resolve()).encode("utf-8")).hexdigest()
            cached_files = list((run_dir / "thumbs").glob(f"{digest}-*-128.jpg"))
            self.assertEqual(len(cached_files), 1)
            cached = cached_files[0]
            self.assertEqual(cached.read_bytes(), response.content)

            # A second request is served from the cache file (marker bytes prove reuse).
            cached.write_bytes(b"cached-thumbnail")
            again = client.get(f"/api/runs/{run_id}/source-thumbnail", params={"path": str(photo), "size": 128})
            self.assertEqual(again.status_code, 200)
            self.assertEqual(again.content, b"cached-thumbnail")

            default = client.get(f"/api/runs/{run_id}/source-thumbnail", params={"path": str(photo)})
            self.assertEqual(default.status_code, 200)
            self.assertEqual(len(list((run_dir / "thumbs").glob(f"{digest}-*-160.jpg"))), 1)

            outside = Path(temp) / "outside.jpg"
            Image.new("RGB", (8, 8)).save(outside, format="JPEG")
            # Traversal out of the evidence roots is refused (an absolute Windows path is
            # re-mapped into the roots instead, which then 404s — never served either way).
            denied = client.get(f"/api/runs/{run_id}/source-thumbnail", params={"path": "../outside.jpg"})
            self.assertEqual(denied.status_code, 403)
            absolute = client.get(f"/api/runs/{run_id}/source-thumbnail", params={"path": str(outside)})
            self.assertIn(absolute.status_code, {403, 404})
            self.assertEqual(len(list((run_dir / "thumbs").glob("*.jpg"))), 2)

            text_file = root / "notes.txt"
            text_file.write_text("not an image", encoding="utf-8")
            not_image = client.get(f"/api/runs/{run_id}/source-thumbnail", params={"path": str(text_file)})
            self.assertEqual(not_image.status_code, 415)
            broken = root / "broken.png"
            broken.write_bytes(b"not really a png")
            undecodable = client.get(f"/api/runs/{run_id}/source-thumbnail", params={"path": str(broken)})
            self.assertEqual(undecodable.status_code, 415)

            too_big = client.get(f"/api/runs/{run_id}/source-thumbnail", params={"path": str(photo), "size": 513})
            self.assertEqual(too_big.status_code, 422)
            with patch("rapidtriage.api.app.thumbnail.THUMBNAIL_MAX_SOURCE_BYTES", 10):
                oversized = client.get(
                    f"/api/runs/{run_id}/source-thumbnail", params={"path": str(photo), "size": 64}
                )
            self.assertEqual(oversized.status_code, 413)

    def test_source_thumbnail_follows_a_replaced_source_with_restored_mtime(self) -> None:
        try:
            from PIL import Image
        except ModuleNotFoundError:
            self.skipTest("Pillow is required for thumbnail tests")
        with tempfile.TemporaryDirectory() as temp:
            root, _run_dir, run_id, client = self._artifact_run_fixture(temp)
            photo = root / "photo.png"
            Image.new("RGB", (64, 64), (255, 0, 0)).save(photo, format="PNG")
            params = {"path": str(photo), "size": 32}

            first = client.get(f"/api/runs/{run_id}/source-thumbnail", params=params)
            self.assertEqual(first.status_code, 200, first.text)
            etag = first.headers["etag"]
            self.assertIn("no-cache", first.headers["cache-control"])
            revalidated = client.get(f"/api/runs/{run_id}/source-thumbnail", params=params, headers={"If-None-Match": etag})
            self.assertEqual(revalidated.status_code, 304)
            self.assertEqual(revalidated.headers["etag"], etag)

            stat_result = photo.stat()
            replacement = root / "replacement.png"
            Image.new("RGB", (64, 64), (0, 0, 255)).save(replacement, format="PNG")
            os.replace(replacement, photo)
            os.utime(photo, ns=(stat_result.st_atime_ns, stat_result.st_mtime_ns))

            second = client.get(f"/api/runs/{run_id}/source-thumbnail", params=params, headers={"If-None-Match": etag})
            self.assertEqual(second.status_code, 200, second.text)
            self.assertNotEqual(second.headers["etag"], etag)
            with Image.open(io.BytesIO(second.content)) as thumb:
                red, _green, blue = thumb.convert("RGB").getpixel((16, 16))
            self.assertGreater(blue, 200)
            self.assertLess(red, 60)

    def test_video_poster_rejects_an_archive_member_before_decoding(self) -> None:
        from fastapi import HTTPException

        from rapidtriage.api.app.thumbnail import render_video_poster_jpeg
        from rapidtriage.core.archive_entry import ArchiveEntry

        entry = ArchiveEntry(Path("synthetic.zip"), "clip.mp4", 10, 10, "")
        with self.assertRaises(HTTPException) as error:
            render_video_poster_jpeg(entry, 160)
        self.assertEqual(error.exception.status_code, 415)
        self.assertIn("inside an archive", error.exception.detail)

    def test_source_thumbnail_posters_a_video_and_says_so_without_opencv(self) -> None:
        """The 썸네일 격자 shows films too: the route renders one frame, cached like an image's."""
        try:
            from PIL import Image
        except ModuleNotFoundError:
            self.skipTest("Pillow is required for thumbnail tests")
        import sys
        import types

        with tempfile.TemporaryDirectory() as temp:
            root, run_dir, run_id, client = self._artifact_run_fixture(temp)
            clip = root / "clip.mp4"
            clip.write_bytes(b"\x00" * 64)  # the bytes never reach Pillow: OpenCV reads the frame

            # Without OpenCV the route says what is missing instead of pretending there is no preview.
            with patch.dict(sys.modules, {"cv2": None}):
                missing = client.get(f"/api/runs/{run_id}/source-thumbnail", params={"path": str(clip)})
            self.assertEqual(missing.status_code, 503)
            self.assertIn("OpenCV", missing.json()["detail"])

            # With it, one frame three seconds in becomes the JPEG, and it is cached like an image's.
            # The stand-in is OpenCV's own shape: a BGR frame, and cvtColor to swap it (so this
            # module never needs numpy — neither in the server nor here).
            width, height = 32, 16
            bgr = bytes([40, 60, 200]) * (width * height)  # blue 40, green 60, red 200
            seeks: list[tuple[int, float]] = []

            class FakeFrame:
                def __init__(self, data: bytes) -> None:
                    self._data = data
                    self.shape = (height, width, 3)

                def tobytes(self) -> bytes:
                    return self._data

            class FakeCapture:
                def __init__(self, _path: str, *_options: object) -> None:
                    pass

                def get(self, prop: int) -> float:
                    return {3: width, 4: height}.get(prop, 0)

                def isOpened(self) -> bool:
                    return True

                def set(self, prop: int, value: float) -> None:
                    seeks.append((prop, value))

                def read(self):
                    return True, FakeFrame(bgr)

                def release(self) -> None:
                    return None

            def fake_cvt(frame, code):
                assert code == 4, "the frame is converted from BGR to RGB"
                raw = frame.tobytes()
                return FakeFrame(bytes(b for i in range(0, len(raw), 3) for b in raw[i : i + 3][::-1]))

            fake_cv2 = types.SimpleNamespace(
                VideoCapture=FakeCapture,
                CAP_FFMPEG=1900,
                CAP_PROP_POS_MSEC=0,
                CAP_PROP_POS_FRAMES=1,
                CAP_PROP_FRAME_WIDTH=3,
                CAP_PROP_FRAME_HEIGHT=4,
                CAP_PROP_OPEN_TIMEOUT_MSEC=53,
                CAP_PROP_READ_TIMEOUT_MSEC=54,
                CAP_PROP_N_THREADS=70,
                COLOR_BGR2RGB=4,
                cvtColor=fake_cvt,
            )
            with patch.dict(sys.modules, {"cv2": fake_cv2}):
                response = client.get(
                    f"/api/runs/{run_id}/source-thumbnail", params={"path": str(clip), "size": 128}
                )
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.headers["content-type"], "image/jpeg")
            with Image.open(io.BytesIO(response.content)) as poster:
                self.assertEqual(poster.format, "JPEG")
                self.assertLessEqual(max(poster.size), 128)
                # BGR became RGB: the frame is red, not blue.
                red, green, blue = poster.convert("RGB").getpixel((2, 2))
                self.assertGreater(red, blue)
                self.assertGreater(red, green)
            # The poster is taken a few seconds in, not at frame 0.
            self.assertEqual(seeks[0], (0, 3000.0))

            digest = hashlib.sha256(str(clip.resolve()).encode("utf-8")).hexdigest()
            self.assertEqual(len(list((run_dir / "thumbs").glob(f"{digest}-*-128.jpg"))), 1)

    def test_video_poster_bounds_pixels_memory_time_and_parallel_decodes(self) -> None:
        """An 8K clip is shrunk before any copy, a bigger frame is refused, a stuck read times out,
        and only VIDEO_POSTER_CONCURRENCY frames are decoded at once."""
        try:
            from PIL import Image
        except ModuleNotFoundError:
            self.skipTest("Pillow is required for thumbnail tests")
        import sys
        import threading
        import time
        import types

        from fastapi import HTTPException

        from rapidtriage.api.app import thumbnail

        class FakeFrame:
            def __init__(self, width: int, height: int) -> None:
                self.shape = (height, width, 3)

            def tobytes(self) -> bytes:
                height, width = self.shape[:2]
                return bytes([40, 60, 200]) * (width * height)

        events: list[tuple] = []
        state = {"width": 7680, "height": 4320, "stated": True, "read": "ok", "running": 0, "peak": 0}
        counter = threading.Lock()
        release_reads = threading.Event()
        release_reads.set()

        class FakeCapture:
            def __init__(self, path: str, api: int = -1, params: list[int] | None = None) -> None:
                events.append(("open", api, tuple(params or ())))

            def isOpened(self) -> bool:
                return True

            def get(self, prop: int) -> float:
                if not state["stated"]:
                    return 0
                return {3: state["width"], 4: state["height"]}.get(prop, 0)

            def set(self, prop: int, value: float) -> None:
                return None

            def read(self):
                with counter:
                    state["running"] += 1
                    state["peak"] = max(state["peak"], state["running"])
                release_reads.wait(5)
                with counter:
                    state["running"] -= 1
                events.append(("read",))
                if state["read"] == "stall":
                    time.sleep(0.05)
                    return False, None
                return True, FakeFrame(state["width"], state["height"])

            def release(self) -> None:
                return None

        def fake_resize(frame, dsize, interpolation):
            events.append(("resize", frame.shape[1], frame.shape[0], dsize, interpolation))
            return FakeFrame(*dsize)

        def fake_cvt(frame, code):
            # Every copy after the decoder's own frame is tile-sized.
            events.append(("cvt", frame.shape[1], frame.shape[0]))
            return frame

        fake_cv2 = types.SimpleNamespace(
            VideoCapture=FakeCapture,
            CAP_FFMPEG=1900,
            CAP_PROP_POS_MSEC=0,
            CAP_PROP_POS_FRAMES=1,
            CAP_PROP_FRAME_WIDTH=3,
            CAP_PROP_FRAME_HEIGHT=4,
            CAP_PROP_OPEN_TIMEOUT_MSEC=53,
            CAP_PROP_READ_TIMEOUT_MSEC=54,
            CAP_PROP_N_THREADS=70,
            COLOR_BGR2RGB=4,
            INTER_AREA=3,
            resize=fake_resize,
            cvtColor=fake_cvt,
        )
        with tempfile.TemporaryDirectory() as temp, patch.dict(sys.modules, {"cv2": fake_cv2}):
            clip = Path(temp) / "clip.mp4"
            clip.write_bytes(b"\x00" * 64)

            # 8K: shrunk to the tile with INTER_AREA before the colour swap, the bytes and Pillow.
            data = thumbnail.render_video_poster_jpeg(clip, 160)
            with Image.open(io.BytesIO(data)) as poster:
                self.assertEqual(poster.size, (160, 90))
            self.assertIn(("resize", 7680, 4320, (160, 90), 3), events)
            self.assertIn(("cvt", 160, 90), events)
            # The open and read budgets go to the FFmpeg backend, with one decoder thread (frame
            # threading holds a full-size frame per thread).
            timeout_ms = int(thumbnail.VIDEO_POSTER_TIMEOUT_SECONDS * 1000)
            self.assertEqual(events[0], ("open", 1900, (53, timeout_ms, 54, timeout_ms, 70, 1)))

            # A frame larger than 8K is refused before a single frame is decoded.
            events.clear()
            state.update(width=15360, height=8640)
            with self.assertRaises(HTTPException) as too_big:
                thumbnail.render_video_poster_jpeg(clip, 160)
            self.assertEqual(too_big.exception.status_code, 413)
            self.assertNotIn(("read",), events)
            # ... and after it when the container does not state its frame size.
            state.update(stated=False)
            with self.assertRaises(HTTPException) as unstated:
                thumbnail.render_video_poster_jpeg(clip, 160)
            self.assertEqual(unstated.exception.status_code, 413)
            state.update(width=640, height=360, stated=True)

            # A read that outlasts the budget is a timeout, not "no readable frame".
            state.update(read="stall")
            with patch.object(thumbnail, "VIDEO_POSTER_TIMEOUT_SECONDS", 0.01):
                with self.assertRaises(HTTPException) as stalled:
                    thumbnail.render_video_poster_jpeg(clip, 160)
            self.assertEqual(stalled.exception.status_code, 504)
            state.update(read="ok")

            # Six tiles at once: at most VIDEO_POSTER_CONCURRENCY frames are decoded together.
            release_reads.clear()
            state.update(peak=0)
            workers = [
                threading.Thread(target=thumbnail.render_video_poster_jpeg, args=(clip, 160)) for _ in range(6)
            ]
            for worker in workers:
                worker.start()
            time.sleep(0.2)
            release_reads.set()
            for worker in workers:
                worker.join(10)
            self.assertEqual(state["peak"], thumbnail.VIDEO_POSTER_CONCURRENCY)

    def test_artifacts_path_filter_reports_scan_truncation(self) -> None:
        from rapidtriage.api.app.artifact_filter import filter_artifact_page

        with tempfile.TemporaryDirectory() as temp:
            _root, run_dir, _run_id, _client = self._artifact_run_fixture(temp)
            payload = json.loads((run_dir / "artifacts_eventlog.json").read_text(encoding="utf-8"))
            page = filter_artifact_page(
                payload,
                payload_path=run_dir / "artifacts_eventlog.json",
                path_contains="zzz-none",
                offset=0,
                limit=5,
                scan_cap=4,
            )
            self.assertTrue(page["pagination"]["truncated"])
            self.assertEqual(page["pagination"]["scanned"], 4)
            self.assertIsNone(page["pagination"]["total"])

    def test_tagged_profile_must_match_the_indexed_row_digest(self) -> None:
        from rapidtriage.api.app.run_review import _tag_report
        from rapidtriage.core.compare import stable_payload_sha256

        compact = {"artifact_type": "media-image", "profile_ref": "media-image", "path": "/synthetic/img.png",
                   "details": {"entry_name": "img.png"}}
        profile = {"media-image": {"details": {"width": 641, "height": 480, "private_key": "not-in-report"}}}
        full = {"artifact_type": "media-image", "path": compact["path"],
                "details": {**compact["details"], **profile["media-image"]["details"]}}
        compact["indexed_row_sha256"] = stable_payload_sha256(full)
        details = _tag_report(compact, profile)["details"]
        self.assertEqual(details["width"], 641)
        self.assertNotIn("private_key", details)
        profile["media-image"]["details"]["width"] = 999
        self.assertNotIn("width", _tag_report(compact, profile)["details"])
        for flag in ("recovered", "is_deleted", "deleted_state"):
            row = {"artifact_type": "chat-message", "details": {flag: True, "message_text_preview": "private"}}
            self.assertNotIn("message_text_preview", _tag_report(row, {})["details"])

    def test_tagged_report_is_explicit_scoped_and_does_not_dump_unrelated_details(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case-root"
            root.mkdir()
            build_run_fixture(root)
            client = api_test_client(RunJobStore(), case_db_roots=[tmp])
            body = {"root": str(root), "mode": "fraud", "output_dir": str(Path(tmp) / "out"), "read_only": True, "wait": True}
            run_id = client.post("/api/runs", json=body).json()["run_id"]
            url = f"/api/runs/{run_id}"
            handle = client.post(url + "/case-db/ensure", json={}).json()
            targets = [{"collection": "artifacts", "kind": "browser", "locator": "/artifacts/0"},
                       {"collection": "files", "locator": "/candidates/0"}]
            mark = {"database": handle["database"], "case_id": handle["case_id"], "run_id": run_id, "targets": targets}
            self.assertEqual(client.post("/api/case-db/review-batch", json={**mark, "tags": ["orange"]}).status_code, 200)
            self.assertFalse(any("report" in m for m in client.get(url + "/review-map").json()["marks"]))
            marks = client.get(url + "/review-map?report=1").json()["marks"]
            self.assertEqual(len(marks), 2)
            report = {m["collection"]: m["report"] for m in marks}
            self.assertIsInstance(report["files"]["size"], int)
            self.assertIn("details", report["artifacts"])
            self.assertNotIn("artifact_record", report["artifacts"])
            self.assertEqual(client.post("/api/case-db/review-batch", json={**mark, "tags": [], "status": "relevant"}).status_code, 200)
            self.assertFalse(any("report" in m for m in client.get(url + "/review-map?report=1").json()["marks"]))

    def test_tagged_zip_preserves_whole_originals_and_client_record_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, _, run, client = self._artifact_run_fixture(tmp)
            rows = []
            for i in (1, 2):
                path = root / str(i) / "same.db"
                path.parent.mkdir()
                path.write_bytes(f"synthetic-{i}\x00".encode())
                refs = [{"item_id": f"review:case-db:artifact:{i}-{n}", "source": "artifacts:browser",
                         "locator": f"/artifacts/{n}"} for n in (0, 1)]
                rows.append({"path": str(path), "requested_records": refs})
            result = client.post(f"/api/runs/{run}/extract", json={"rows": rows}).json()
            with zipfile.ZipFile(io.BytesIO(client.get(result["download_url"]).content)) as archive:
                manifest = json.loads(archive.read("rapidtriage-extract-manifest.json"))
                self.assertEqual(manifest["run_id"], run)
                self.assertEqual(len(set(archive.namelist())), 3)
                for item, expected in zip(manifest["entries"], rows, strict=True):
                    self.assertEqual(item["requested_records"], expected["requested_records"])
                    data = archive.read(item["relative_path"])
                    self.assertEqual(data, Path(expected["path"]).read_bytes())
                    self.assertEqual(hashlib.sha256(data).hexdigest(), item["sha256"])

    def test_run_extract_hash_describes_copied_bytes_when_source_is_updated(self) -> None:
        import shutil

        with tempfile.TemporaryDirectory() as temp:
            root, _, run_id, client = self._artifact_run_fixture(temp)
            source = root / "sample.txt"
            source.write_bytes(b"synthetic original")
            copy2 = shutil.copy2

            def copy_and_update(src: Path, dst: Path) -> None:
                copy2(src, dst)
                source.write_bytes(b"synthetic updated revision")

            with patch("rapidtriage.core.extract.shutil.copy2", side_effect=copy_and_update):
                response = client.post(f"/api/runs/{run_id}/extract", json={"rows": [{"path": str(source)}]})
            self.assertEqual(response.status_code, 200, response.text)
            entry = response.json()["entries"][0]
            content = Path(entry["extracted_path"]).read_bytes()
            self.assertEqual(content, b"synthetic original")
            self.assertEqual(entry["sha256"], hashlib.sha256(content).hexdigest())
            self.assertEqual(entry["size"], len(content))

    def test_run_extract_zip_is_published_only_after_a_complete_write(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root, run_dir, run_id, client = self._artifact_run_fixture(temp)
            source = root / "sample.txt"
            source.write_bytes(b"synthetic original")
            response = client.post(f"/api/runs/{run_id}/extract", json={"rows": [{"path": str(source)}]})
            self.assertEqual(response.status_code, 200, response.text)
            manifest = response.json()
            archive = run_dir / "extract" / f"{manifest['name']}.zip"

            with patch("rapidtriage.core.extract_zip.zipfile.ZipFile.open", side_effect=OSError("synthetic interruption")):
                failed = client.get(manifest["download_url"])
            self.assertEqual(failed.status_code, 500)
            self.assertFalse(archive.exists())
            self.assertEqual(list(archive.parent.rglob("*.zip")), [])
            self.assertEqual(list(archive.parent.rglob("*.tmp")), [])
            retried = client.get(manifest["download_url"])
            self.assertEqual(retried.status_code, 200)
            with zipfile.ZipFile(io.BytesIO(retried.content)) as zip_bundle:
                self.assertIsNone(zip_bundle.testzip())
                self.assertTrue(any(name.endswith("sample.txt") for name in zip_bundle.namelist()))

    def test_export_rebuilds_legacy_zip_with_exact_recorded_members(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root, run_dir, run_id, client = self._artifact_run_fixture(temp)
            source = root / "sample.txt"
            source.write_bytes(b"synthetic original")
            created = client.post(f"/api/runs/{run_id}/extract", json={"rows": [{"path": str(source)}]})
            self.assertEqual(created.status_code, 200, created.text)
            manifest = created.json()
            legacy = run_dir / "extract" / f"{manifest['name']}.zip"
            with zipfile.ZipFile(legacy, "w") as archive:
                archive.writestr("unrelated-stale.txt", b"synthetic")
            old_bytes = legacy.read_bytes()
            Path(manifest["output_dir"], "unlisted.txt").write_bytes(b"synthetic unlisted sidecar")

            downloaded = client.get(manifest["download_url"])
            self.assertEqual(downloaded.status_code, 200, downloaded.text)
            self.assertEqual(legacy.read_bytes(), old_bytes)
            entry = manifest["entries"][0]
            with zipfile.ZipFile(io.BytesIO(downloaded.content)) as archive:
                self.assertCountEqual(archive.namelist(), ["rapidtriage-extract-manifest.json", entry["relative_path"]])
                actual = archive.read(entry["relative_path"])
                self.assertEqual(actual, source.read_bytes())
                self.assertEqual(hashlib.sha256(actual).hexdigest(), entry["sha256"])

    def test_export_rebuilds_a_damaged_current_cache(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root, run_dir, run_id, client = self._artifact_run_fixture(temp)
            source = root / "sample.txt"
            source.write_bytes(b"synthetic original")
            created = client.post(f"/api/runs/{run_id}/extract", json={"rows": [{"path": str(source)}]})
            self.assertEqual(created.status_code, 200, created.text)
            export = created.json()
            first = client.get(export["download_url"])
            self.assertEqual(first.status_code, 200)
            (cache,) = (run_dir / "extract").glob("*.zip")
            cache.write_bytes(b"ordinary damaged cache")
            rebuilt = client.get(export["download_url"])
            self.assertEqual(rebuilt.status_code, 200)
            with zipfile.ZipFile(io.BytesIO(rebuilt.content)) as archive:
                entry = export["entries"][0]
                self.assertCountEqual(archive.namelist(), ["rapidtriage-extract-manifest.json", entry["relative_path"]])
                self.assertEqual(hashlib.sha256(archive.read(entry["relative_path"])).hexdigest(), entry["sha256"])

    def test_export_refuses_changed_copy_without_publishing_a_zip(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root, run_dir, run_id, client = self._artifact_run_fixture(temp)
            source = root / "sample.txt"
            source.write_bytes(b"first")
            created = client.post(f"/api/runs/{run_id}/extract", json={"rows": [{"path": str(source)}]})
            self.assertEqual(created.status_code, 200, created.text)
            manifest = created.json()
            Path(manifest["entries"][0]["extracted_path"]).write_bytes(b"other")
            download = client.get(manifest["download_url"])
            self.assertEqual(download.status_code, 409)
            self.assertEqual(list((run_dir / "extract").rglob("*.zip")), [])
            self.assertEqual(list((run_dir / "extract").rglob("*.tmp")), [])

    def test_run_extract_copies_rows_builds_zip_and_rejects_outside_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root, run_dir, run_id, client = self._artifact_run_fixture(temp)
            (root / "Users").mkdir()
            target = root / "Users" / "a.txt"
            target.write_text("hello", encoding="utf-8")
            outside = Path(temp) / "secret.txt"
            outside.write_text("nope", encoding="utf-8")

            response = client.post(
                f"/api/runs/{run_id}/extract",
                json={"rows": [{"path": str(target), "locator": "/candidates/1"}], "output_name": "sel"},
            )
            self.assertEqual(response.status_code, 200, response.text)
            manifest = response.json()
            self.assertEqual(manifest["summary"]["extracted_count"], 1)
            entry = manifest["entries"][0]
            self.assertEqual(entry["sha256"], hashlib.sha256(b"hello").hexdigest())
            self.assertTrue(Path(entry["extracted_path"]).is_file())
            self.assertTrue(Path(entry["extracted_path"]).resolve().is_relative_to((run_dir / "extract").resolve()))
            self.assertTrue(manifest["name"].startswith("sel-"))
            self.assertEqual(manifest["download_url"], f"/api/runs/{run_id}/extract/{manifest['name']}/file")

            download = client.get(manifest["download_url"])
            self.assertEqual(download.status_code, 200)
            self.assertEqual(download.headers["content-type"], "application/zip")
            archive = Path(temp) / "dl.zip"
            archive.write_bytes(download.content)
            with zipfile.ZipFile(archive) as bundle:
                names = bundle.namelist()
            self.assertIn("rapidtriage-extract-manifest.json", names)
            self.assertTrue(any(name.endswith("a.txt") for name in names))

            denied = client.post(f"/api/runs/{run_id}/extract", json={"rows": [{"path": str(outside)}]})
            self.assertEqual(denied.status_code, 403)
            self.assertEqual(client.post(f"/api/runs/{run_id}/extract", json={"rows": []}).status_code, 422)
            too_many = [{"path": str(target)}] * 501
            self.assertEqual(client.post(f"/api/runs/{run_id}/extract", json={"rows": too_many}).status_code, 422)
            bad_name = client.post(
                f"/api/runs/{run_id}/extract", json={"rows": [{"path": str(target)}], "output_name": "../x"}
            )
            self.assertEqual(bad_name.status_code, 400)
            self.assertEqual(client.get(f"/api/runs/{run_id}/extract/nope/file").status_code, 404)

    def _dashboard_run_fixture(self, temp: str):
        root = Path(temp) / "evidence"
        run_dir = Path(temp) / "run"
        root.mkdir()
        run_dir.mkdir()
        image = root / "case1.E01"
        image.write_bytes(b"EVF" + bytes(61))
        e01_path = run_dir / "rapidtriage-e01.json"
        e01_path.write_text(
            json.dumps(
                {
                    "command": "e01-extract",
                    "source_path": str(image),
                    "partition_start_sector": 2048,
                    "source_integrity": {"path": str(image), "size": 123456789},
                    "partition_selection": {
                        "selected_start_sector": 2048,
                        "partition_browser_rows": [
                            {"partition_number": 1, "start_sector": 63, "size_bytes": 104857600,
                             "filesystem_guess": "fat32", "description": "Win95 FAT32",
                             "selected_for_recovery": False, "recommended_for_recovery": False},
                            {"partition_number": 2, "start_sector": 2048, "size_bytes": 999511627776,
                             "filesystem_guess": "ntfs", "description": "NTFS / exFAT",
                             "selected_for_recovery": True, "recommended_for_recovery": True},
                        ],
                    },
                }
            ),
            encoding="utf-8",
        )
        summary_path = run_dir / "rapidtriage-run-summary.json"
        summary_path.write_text(
            json.dumps(
                {
                    "profile_version": "rapidtriage-run-summary-v1",
                    "mode": "fraud",
                    "root": str(image),
                    "output_dir": str(run_dir),
                    "outputs": {"e01": str(e01_path), "summary": str(summary_path)},
                }
            ),
            encoding="utf-8",
        )
        store = RunJobStore()
        job = store.import_completed_run(run_dir)
        return run_dir, job.run_id, api_test_client(store)

    def test_run_stopped_before_any_output_has_a_partial_tree(self) -> None:
        for stored, expected in (("running", "interrupted"), ("cancelled", "cancelled")):
            with self.subTest(status=stored), tempfile.TemporaryDirectory() as temp:
                root = Path(temp) / "synthetic-evidence"
                root.mkdir()
                state = Path(temp) / "runs.json"
                request = {"root": str(root), "mode": "fraud", "read_only": True}
                state.write_text(
                    json.dumps({"runs": [{"run_id": "stopped", "status": stored, "request": request}]}),
                    encoding="utf-8",
                )
                with api_test_client(RunJobStore(state_path=state)) as client:
                    response = client.get("/api/runs/stopped/tree")
                    self.assertEqual(response.status_code, 200, response.text)
                    tree = response.json()
                    self.assertEqual(tree["live"]["run_status"], expected)
                    self.assertTrue(tree["live"]["partial"])
                    self.assertEqual(tree["live"]["available_kinds"], [])
                    files = next(node for node in tree["nodes"] if node["id"] == "files")
                    self.assertTrue(files["disabled"])
                    self.assertEqual(client.get("/api/runs/stopped/summary").status_code, 409)

    def test_run_dashboard_reports_profile_evidence_source_and_exports(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run_dir, run_id, client = self._dashboard_run_fixture(temp)
            empty = client.get(f"/api/runs/{run_id}/dashboard")
            self.assertEqual(empty.status_code, 200, empty.text)
            payload = empty.json()
            self.assertTrue(payload["completed"])
            self.assertEqual(payload["profile"]["mode"], "fraud")
            self.assertIn("invoice", payload["profile"]["keywords"])
            source = payload["evidence_source"]
            self.assertEqual(source["name"], "case1.E01")
            self.assertEqual(source["kind"], "image")
            self.assertEqual(source["size_bytes"], 123456789)
            self.assertEqual([p["number"] for p in source["partitions"]], [1, 2])
            # A 0-based native table (EFI = 0, MSR = 1, ...) still numbers 1, 2, 3 without duplicates.
            e01_path = run_dir / "rapidtriage-e01.json"
            e01 = json.loads(e01_path.read_text(encoding="utf-8"))
            rows = e01["partition_selection"]["partition_browser_rows"]
            for zero_based, row in enumerate(rows):
                row["partition_number"] = zero_based
            rows.append(dict(rows[0], partition_number=len(rows), start_sector=9_999_999))
            e01_path.write_text(json.dumps(e01), encoding="utf-8")
            renumbered = client.get(f"/api/runs/{run_id}/dashboard").json()["evidence_source"]["partitions"]
            self.assertEqual([p["number"] for p in renumbered], [1, 2, 3])
            self.assertEqual(source["partitions"][1]["filesystem"], "ntfs")
            self.assertTrue(source["partitions"][1]["selected"])
            self.assertFalse(source["partitions"][0]["selected"])
            self.assertEqual(source["selected_partition"], 2)
            self.assertEqual(payload["exports"], [])

            (run_dir / "rapidtriage-case-report.md").write_text("# r", encoding="utf-8")
            (run_dir / "rapidtriage-case-report.pdf").write_bytes(b"%PDF")
            extract = run_dir / "extract" / "sel-20261011T000000000000"
            extract.mkdir(parents=True)
            (extract / "rapidtriage-extract-manifest.json").write_text(
                json.dumps({"summary": {"extracted_count": 3}}), encoding="utf-8"
            )
            exports = client.get(f"/api/runs/{run_id}/dashboard").json()["exports"]
            by_type = {(entry["type"], entry["name"]) for entry in exports}
            self.assertIn(("case-report", "rapidtriage-case-report.md"), by_type)
            self.assertIn(("case-report", "rapidtriage-case-report.pdf"), by_type)
            extract_entry = next(entry for entry in exports if entry["type"] == "extract")
            self.assertEqual(extract_entry["item_count"], 3)
            self.assertEqual(extract_entry["status"], "zip 미생성")
            self.assertEqual(
                extract_entry["download_url"], f"/api/runs/{run_id}/extract/sel-20261011T000000000000/file"
            )
            pdf = next(entry for entry in exports if entry["name"].endswith(".pdf"))
            self.assertEqual(pdf["download_url"], f"/api/runs/{run_id}/case-report/file/pdf")
            self.assertEqual(client.get("/api/runs/missing/dashboard").status_code, 404)

    def test_run_case_notes_round_trip_and_feed_the_case_report(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run_dir, run_id, client = self._dashboard_run_fixture(temp)
            initial = client.get(f"/api/runs/{run_id}/case-notes")
            self.assertEqual(initial.status_code, 200, initial.text)
            self.assertEqual(initial.json()["examiner"], "")
            self.assertFalse(initial.json()["exists"])

            saved = client.put(
                f"/api/runs/{run_id}/case-notes",
                json={"examiner": "  홍길동 ", "summary": "법인 계좌 이체 경위 확인"},
            )
            self.assertEqual(saved.status_code, 200, saved.text)
            self.assertEqual(saved.json()["examiner"], "홍길동")
            stored = json.loads((run_dir / "rapidtriage-case-notes.json").read_text(encoding="utf-8"))
            self.assertEqual(stored["summary"], "법인 계좌 이체 경위 확인")
            again = client.get(f"/api/runs/{run_id}/case-notes").json()
            self.assertTrue(again["exists"])
            self.assertEqual(again["examiner"], "홍길동")
            self.assertTrue(again["updated_at"])

            report = client.post(f"/api/runs/{run_id}/case-report", json={})
            self.assertEqual(report.status_code, 200, report.text)
            self.assertIn("분석자: 홍길동", report.json()["markdown"])
            self.assertIn("법인 계좌 이체 경위 확인", report.json()["markdown"])
            explicit = client.post(f"/api/runs/{run_id}/case-report", json={"investigator": "김분석"})
            self.assertIn("분석자: 김분석", explicit.json()["markdown"])

            too_long = client.put(f"/api/runs/{run_id}/case-notes", json={"examiner": "x" * 201})
            self.assertEqual(too_long.status_code, 422)
            self.assertEqual(client.get("/api/runs/missing/case-notes").status_code, 404)

    def test_concurrent_case_notes_writes_never_fail_or_show_readers_a_broken_file(self) -> None:
        from rapidtriage.api.app.dashboard import read_case_notes, write_case_notes

        with tempfile.TemporaryDirectory() as temp:
            output_dir = Path(temp)
            write_case_notes(output_dir, examiner="seed", summary="seed", updated_by=None)
            writers = 16
            barrier = threading.Barrier(writers + 4)
            errors: list[str] = []
            done = threading.Event()

            def write(index: int) -> None:
                barrier.wait()
                try:
                    for round_index in range(10):
                        write_case_notes(
                            output_dir, examiner=f"w{index}", summary=f"합성 {round_index}", updated_by=None
                        )
                except Exception as exc:
                    errors.append(f"writer {index}: {exc!r}")

            def read() -> None:
                barrier.wait()
                try:
                    # WHY: a bounded, pausing reader keeps writers' Windows replace retries (open evidence file) from starving.
                    for _ in range(400):
                        if done.is_set():
                            break
                        notes = read_case_notes(output_dir)
                        if not notes["exists"] or not notes["examiner"]:
                            errors.append(f"reader saw {notes!r}")
                            return
                        done.wait(0.001)
                except Exception as exc:
                    errors.append(f"reader: {exc!r}")

            readers = [threading.Thread(target=read) for _ in range(4)]
            threads = [threading.Thread(target=write, args=(index,)) for index in range(writers)]
            for thread in readers + threads:
                thread.start()
            for thread in threads:
                thread.join()
            done.set()
            for thread in readers:
                thread.join()

            self.assertEqual(errors, [])
            stored = json.loads((output_dir / "rapidtriage-case-notes.json").read_text(encoding="utf-8"))
            self.assertTrue(stored["examiner"].startswith("w"))
            self.assertEqual(sorted(path.name for path in output_dir.iterdir()), ["rapidtriage-case-notes.json"])

    def test_corrupt_case_notes_are_reported_instead_of_shown_as_no_notes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run_dir, run_id, client = self._dashboard_run_fixture(temp)
            (run_dir / "rapidtriage-case-notes.json").write_text('{"examiner": "홍길', encoding="utf-8")
            response = client.get(f"/api/runs/{run_id}/case-notes")
            self.assertEqual(response.status_code, 500, response.text)
            self.assertIn("rapidtriage-case-notes.json", response.json()["detail"])
            (run_dir / "rapidtriage-case-notes.json").write_text("[]", encoding="utf-8")
            self.assertEqual(client.get(f"/api/runs/{run_id}/case-notes").status_code, 500)

    def test_case_notes_and_dashboard_require_auth_token(self) -> None:
        client = TestClient(create_app(RunJobStore(), auth_token=TEST_API_TOKEN))
        self.assertEqual(client.get("/api/runs/x/case-notes").status_code, 401)
        self.assertEqual(client.put("/api/runs/x/case-notes", json={}).status_code, 401)
        self.assertEqual(client.get("/api/runs/x/dashboard").status_code, 401)


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class SubmissionFileItemCapTests(unittest.TestCase):
    """The downloaded manifest / reviewer bundle carries more than 500 report items (up to the cap)."""

    def test_manifest_file_and_bundle_fallback_carry_more_than_500_items(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True)
            build_run_fixture(root)
            client = api_test_client(RunJobStore())
            created = client.post(
                "/api/runs",
                json={"root": str(root), "mode": "fraud", "output_dir": str(output_dir), "read_only": True, "wait": True},
            )
            self.assertIn(created.status_code, (200, 202), created.text)
            run_id = created.json()["run_id"]
            marked = client.post(
                f"/api/runs/{run_id}/bookmarks",
                json={"source": "files", "pointer": "/candidates/0", "review_status": "relevant", "include_in_report": True},
            )
            self.assertEqual(marked.status_code, 200, marked.text)
            case_path = output_dir / "rapidtriage-case.json"
            case = json.loads(case_path.read_text(encoding="utf-8"))
            first = case["bookmarks"][0]
            case["bookmarks"] = [{**first, "bookmark_id": f"{first['bookmark_id']}-{index}"} for index in range(501)]
            case_path.write_text(json.dumps(case, ensure_ascii=False), encoding="utf-8")

            manifest_file = client.get(f"/api/runs/{run_id}/submission-manifest/file")
            self.assertEqual(manifest_file.status_code, 200, manifest_file.text)
            manifest = manifest_file.json()
            self.assertEqual(manifest["summary"]["hashed_item_count"], 501)
            self.assertEqual(manifest["skipped"], [])
            self.assertEqual(manifest["options"]["max_items"], 5000)
            capped = client.get(f"/api/runs/{run_id}/submission-manifest/file?max_items=600").json()
            self.assertEqual(capped["options"]["max_items"], 600)
            self.assertEqual(client.get(f"/api/runs/{run_id}/submission-manifest/file?max_items=5001").status_code, 422)

            bundle_file = client.get(f"/api/runs/{run_id}/reviewer-bundle/file")
            self.assertEqual(bundle_file.status_code, 200, bundle_file.text)
            with zipfile.ZipFile(io.BytesIO(bundle_file.content)) as archive:
                name = next(item for item in archive.namelist() if item.endswith("rapidtriage-submission-manifest.json"))
                bundled = json.loads(archive.read(name))
            self.assertEqual(bundled["summary"]["hashed_item_count"], 501)

            # WHY: an API caller omitting max_items gets the evidence item cap of the downloads and the console.
            default_manifest = client.get(f"/api/runs/{run_id}/submission-manifest")
            self.assertEqual(default_manifest.status_code, 200, default_manifest.text)
            self.assertEqual(default_manifest.json()["options"]["max_items"], 5000)
            self.assertEqual(default_manifest.json()["summary"]["hashed_item_count"], 501)
            report = client.post(f"/api/runs/{run_id}/case-report", json={})
            self.assertEqual(report.status_code, 200, report.text)
            bundle = client.post(f"/api/runs/{run_id}/reviewer-bundle", json={})
            self.assertEqual(bundle.status_code, 200, bundle.text)
        self.assertEqual(CaseDbReportExportRequest(database="case.db", case_id="c").max_items, REPORT_MAX_ITEMS)


if __name__ == "__main__":
    unittest.main()

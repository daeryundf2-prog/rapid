"""Defects the 2026-12-24 grading of the opus56 review branch named, on synthetic data."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from fastapi import HTTPException
from fastapi.testclient import TestClient

from rapidtriage.api.app import archive_entries, create_app
from rapidtriage.api.app.runops import build_source_search, resume_tokens
from rapidtriage.core import hash_cache
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.submission import processing_comparison
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "rapidtriage-test-token"


class TempFolderTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()


class HashCacheScopeTests(TempFolderTest):
    def setUp(self) -> None:
        super().setUp()
        hash_cache.reset_hash_cache()
        self.addCleanup(hash_cache.reset_hash_cache)

    def test_a_scan_of_one_case_says_nothing_about_another(self) -> None:
        for case, name in (("case-a", "비밀 고객 명단.txt"), ("case-b", "own.txt")):
            (self.root / case).mkdir()
            (self.root / case / name).write_text(f"{case} evidence", encoding="utf-8")
        secret = self.root / "case-a" / "비밀 고객 명단.txt"
        digest = hash_cache.compute_hashes_cached(secret)["sha256"]
        for _ in range(3):
            hash_cache.compute_hashes_cached(secret)

        payload = run_files_scan(self.root / "case-b")

        text = json.dumps(payload, ensure_ascii=False, default=str)
        self.assertNotIn(secret.name, text)
        self.assertNotIn(digest, text)
        self.assertEqual(payload["hash_cache_manifest"]["stats"], hash_cache.build_hash_cache_manifest(scope=self.root / "case-b")["stats"])
        self.assertLessEqual({entry["name"] for entry in payload["hash_cache_manifest"]["entries"]}, {"own.txt"})
        other = hash_cache.hash_cache_assessment(scope=self.root / "case-a")
        self.assertEqual((other["hit_count"], other["miss_count"], other["invalidation_count"]), (3, 1, 0))

    def test_an_unscoped_manifest_or_assessment_is_refused(self) -> None:
        with self.assertRaises(TypeError):
            hash_cache.build_hash_cache_manifest()
        with self.assertRaises(ValueError):
            hash_cache.hash_cache_assessment()


class ResumeTokenTests(TempFolderTest):
    def setUp(self) -> None:
        super().setUp()
        self.path = self.root / "big.log"
        self.path.write_text("needle " * 50, encoding="utf-8")

    def search(self, token: str | None) -> dict[str, object]:
        return build_source_search(self.path, ["needle"], limit=2, max_plain_text_bytes=40, file_resume_token=token)

    def test_a_changed_offset_is_refused_and_the_issued_token_continues(self) -> None:
        token = str(self.search(None)["summary"]["file_resume_token"])
        self.assertTrue(self.search(token)["matches"])
        body, _, signature = token.partition(".")
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        payload["state"]["next_offset"] = self.path.stat().st_size
        forged = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
        for bad in (forged, f"{forged}.{signature}", f"{body}.", "가.나"):
            with self.subTest(token=bad[:12]):
                with self.assertRaises(HTTPException) as refused:
                    self.search(bad)
                self.assertEqual(refused.exception.status_code, 400)
                self.assertIn("처음부터 다시", str(refused.exception.detail))

    def test_a_token_of_an_earlier_server_says_to_search_again(self) -> None:
        token = str(self.search(None)["summary"]["file_resume_token"])
        with mock.patch.object(resume_tokens, "_SIGNING_KEY", b"the next server"), self.assertRaises(HTTPException) as refused:
            self.search(token)
        self.assertIn("서버를 다시 시작", str(refused.exception.detail))

    def test_more_offsets_than_keywords_are_refused(self) -> None:
        token = resume_tokens.encode_source_search_file_resume_token(
            source_path=self.path, keywords=["needle"], state={"next_offset": 1, "keyword_next_offsets": [0] * 100_000}
        )
        with self.assertRaises(HTTPException):
            self.search(token)


class ArchiveEntryCrcTests(TempFolderTest):
    def setUp(self) -> None:
        super().setUp()
        self.archive = self.root / "case" / "bundle.zip"
        self.archive.parent.mkdir()
        self.body = random.Random(56).randbytes(1_500_000)
        with zipfile.ZipFile(self.archive, "w", zipfile.ZIP_STORED) as archive:
            archive.writestr("good.bin", self.body)
            archive.writestr("late.bin", self.body[::-1])
        data = bytearray(self.archive.read_bytes())
        # WHY: the last stored byte of the second ZIP member; everything before it still reads.
        data[data.find(b"PK\x01\x02") - 1] ^= 0xFF
        self.archive.write_bytes(data)
        run_dir = self.root / "run"
        run_dir.mkdir()
        summary_path = run_dir / "rapidtriage-run-summary.json"
        summary = {
            "profile_version": "rapidtriage-run-summary-v1",
            "mode": "fraud",
            "root": str(self.archive.parent),
            "output_dir": str(run_dir),
            "source": {"type": "folder", "source_path": str(self.archive.parent), "analysis_root": str(self.archive.parent)},
            "outputs": {"summary": str(summary_path)},
        }
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        store = RunJobStore()
        self.run_id = store.import_completed_run(run_dir).run_id
        app = create_app(store, auth_token=TOKEN)
        self.client = TestClient(app, headers={"X-RapidTriage-Token": TOKEN}, raise_server_exceptions=False)

    def get(self, name: str, byte_range: str | None = None):
        headers = {"Range": byte_range} if byte_range else {}
        return self.client.get(
            f"/api/runs/{self.run_id}/source-file", params={"path": f"{self.archive}::{name}"}, headers=headers
        )

    def test_a_member_damaged_at_its_end_is_refused_not_cut(self) -> None:
        for buffered in (archive_entries.ENTRY_BUFFER_MAX_BYTES, 1024):
            with self.subTest(buffered=buffered), mock.patch.object(archive_entries, "ENTRY_BUFFER_MAX_BYTES", buffered):
                for byte_range in (None, "bytes=0-99"):
                    damaged = self.get("late.bin", byte_range)
                    self.assertEqual(damaged.status_code, 422, damaged.headers)
                    self.assertIn("손상", damaged.json()["detail"])
                whole = self.get("good.bin")
                self.assertEqual((whole.status_code, hashlib.sha256(whole.content).digest()), (200, hashlib.sha256(self.body).digest()))
                part = self.get("good.bin", "bytes=1000000-1000099")
                self.assertEqual((part.status_code, part.content), (206, self.body[1_000_000:1_000_100]))

    def test_ranges_of_a_large_member_check_it_once_per_archive_state(self) -> None:
        archive_entries._check_entry.cache_clear()
        with mock.patch.object(archive_entries, "ENTRY_BUFFER_MAX_BYTES", 1024):
            for start in (0, 5000, 90_000):
                self.assertEqual(self.get("good.bin", f"bytes={start}-{start + 9}").status_code, 206)
            self.assertEqual(archive_entries._check_entry.cache_info().misses, 1)
            os.utime(self.archive, ns=(0, 1_700_000_000_000_000_000))
            self.assertEqual(self.get("good.bin", "bytes=0-9").status_code, 206)
            self.assertEqual(archive_entries._check_entry.cache_info().misses, 2)


class RecordedTimeTests(TempFolderTest):
    def test_a_time_without_a_zone_is_not_reported_as_compared(self) -> None:
        path = self.root / "a.txt"
        path.write_bytes(b"12345")
        os.utime(path, ns=(0, 1_700_000_000_000_000_000))
        for recorded in ("2001-01-01T00:00:00", "not a time"):
            with self.subTest(recorded=recorded):
                row = {"size": 5, "modified_at": recorded, "time_origin": "acquisition-copy"}
                comparison = processing_comparison(row, path.stat(), {})
                self.assertEqual(comparison["basis"], "size")
                self.assertIn("비교하지 못함", str(comparison["recorded"]))
                self.assertEqual(processing_comparison({**row, "size": 6}, path.stat(), {})["status"], "changed")


if __name__ == "__main__":
    unittest.main()

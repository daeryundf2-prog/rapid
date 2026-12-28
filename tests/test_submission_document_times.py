"""A marked document row carries the times and the deletion the files output recorded for the same file."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.bundle.reviewer_html import render_reviewer_html
from rapidtriage.core.case import source_row_sha256
from rapidtriage.core.case_report import TEMPLATES, build_case_report_markdown
from rapidtriage.core.review_carryover.resume_bookmarks import _put_on_row
from rapidtriage.core.submission import build_submission_manifest, recorded_file_times

ORIGINAL = "2020-11-16T11:36:23.1238044+00:00"


class DocumentTimeTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.path = self.root / "보고.docx"
        self.path.write_bytes(b"PK")

    def test_verified_row_and_file_identity_are_independent(self) -> None:
        row = {"path": str(self.path), "preview": "PAY 9000", "size": 2}
        source = self.root / "rapidtriage-docs.json"
        source.write_text(json.dumps({"command": "docs", "results": [row]}), encoding="utf-8")
        saved = hashlib.sha256(self.path.read_bytes()).hexdigest()
        snapshot = {"path": str(self.path), "hash": saved}
        case = {"bookmarks": [{
            "snapshot": snapshot, "review": {"include_in_report": True},
            "reference": {"command": "docs", "file": str(source), "pointer": "/results/0", "row_sha256": source_row_sha256(row)},
        }]}

        def manifest():
            result = build_submission_manifest(case, allowed_roots=[self.root])
            self.assertEqual(result["skipped"], [])
            self.assertEqual(result["items"][0]["reference"]["row_verification"]["status"], "verified")
            return result

        self.assertEqual(manifest()["items"][0]["reference"]["file_verification"]["status"], "matched")
        self.path.write_bytes(b"XX")
        current = hashlib.sha256(b"XX").hexdigest()
        changed = manifest()
        for template in TEMPLATES:
            text = build_case_report_markdown(run_summary={}, case_payload=case, submission_manifest=changed, metadata={"template": template})
            self.assertIn("파일이 바뀌었습니다", text)
            self.assertIn(saved, text)
            self.assertIn(current, text)
            if template == "legal-handoff":
                self.assertLess(text.index("파일이 바뀌었습니다"), text.index("PAY 9000"))
        self.assertIn("파일이 바뀌었습니다", render_reviewer_html(changed, {}))
        snapshot.pop("hash")
        unknown = manifest()
        self.assertEqual(unknown["items"][0]["reference"]["file_verification"]["status"], "unknown")
        text = build_case_report_markdown(run_summary={}, case_payload=case, submission_manifest=unknown, metadata={"template": "legal-handoff"})
        self.assertNotIn("파일 대조", text)
        self.assertEqual(text.count("파일 1건은 처리하거나 검토할 때 계산한 해시가 없어"), 1)
        self.path.write_bytes(b"CANCELLED")
        self.assertEqual(manifest()["items"][0]["reference"]["file_verification"]["status"], "changed")
        files = {"candidates": [{"path": str(self.path), "hashes": {"sha256": saved}}]}
        (self.root / "rapidtriage-files.json").write_text(json.dumps(files), encoding="utf-8")
        self.assertEqual(manifest()["items"][0]["reference"]["file_verification"]["reviewed"], saved)

    def test_a_file_only_touched_after_the_review_is_said_to_have_the_reviewed_content(self) -> None:
        row = {"path": str(self.path), "size": 2, "source_file_mtime": ORIGINAL}
        source = self.root / "rapidtriage-files.json"
        source.write_text(json.dumps({"command": "files", "candidates": [row]}), encoding="utf-8")
        case = {"bookmarks": [{
            "snapshot": {"path": str(self.path), "hash": hashlib.sha256(b"PK").hexdigest()}, "review": {"include_in_report": True},
            "reference": {"command": "files", "file": str(source), "pointer": "/candidates/0", "row_sha256": source_row_sha256(row)},
        }]}
        manifest = build_submission_manifest(case, allowed_roots=[self.root])
        text = build_case_report_markdown(run_summary={}, case_payload=case, submission_manifest=manifest, metadata={"template": "legal-handoff"})
        self.assertIn("내용은 검토할 때 계산한 해시와 같습니다", text)

    def test_the_digest_of_the_review_stays_when_a_resumed_run_moves_the_bookmark(self) -> None:
        row = {"path": str(self.path), "size": 2}
        payload = {"command": "docs", "candidates": [row]}
        bookmark = {"reference": {"command": "docs"}, "snapshot": {"path": str(self.path), "hash": "a" * 64}, "review": {}}
        _put_on_row(bookmark, self.root / "rapidtriage-docs.json", payload, "/candidates/0", actor="run --resume")
        self.assertEqual((bookmark["reference"]["pointer"], bookmark["snapshot"]["hash"]), ("/candidates/0", "a" * 64))

    def test_an_indicator_for_the_report_is_submitted_with_a_file_it_was_found_in(self) -> None:
        row = {"type": "url", "value": "http://a.example", "count": 2, "sources": [
            {"output": "docs"}, {"source_path": str(self.root / "gone.txt")},
            {"output_path": "D:\\other\\rapidtriage-docs.json", "pointer": "/candidates/0/preview"}]}
        (self.root / "rapidtriage-docs.json").write_text(json.dumps({"command": "docs", "candidates": [{"path": str(self.path)}]}), encoding="utf-8")
        source = self.root / "rapidtriage-indicators.json"
        source.write_text(json.dumps({"command": "indicators", "indicators": [row]}), encoding="utf-8")
        case = {"bookmarks": [{
            "summary": "url: http://a.example", "note": "IocNote", "snapshot": {}, "review": {"include_in_report": True},
            "reference": {"command": "indicators", "file": str(source), "pointer": "/indicators/0", "row_sha256": source_row_sha256(row)},
        }]}
        manifest = build_submission_manifest(case, allowed_roots=[self.root])
        self.assertEqual((manifest["skipped"], manifest["items"][0]["evidence"]["path"]), ([], str(self.path)))
        text = build_case_report_markdown(run_summary={}, case_payload=case, submission_manifest=manifest, metadata={"template": "legal-handoff"})
        self.assertIn("IocNote", text.split("### 검토한 지표와 파일 비교")[1])

    def test_a_file_changed_before_the_review_is_not_shown_as_two_equal_hashes(self) -> None:
        row = {"path": str(self.path), "preview": "PAY 9000", "size": 54}
        source = self.root / "rapidtriage-docs.json"
        source.write_text(json.dumps({"command": "docs", "results": [row]}), encoding="utf-8")
        digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
        case = {"bookmarks": [{
            "snapshot": {"path": str(self.path), "hash": digest}, "review": {"include_in_report": True},
            "reference": {"command": "docs", "file": str(source), "pointer": "/results/0", "row_sha256": source_row_sha256(row)},
        }]}
        manifest = build_submission_manifest(case, allowed_roots=[self.root])
        self.assertEqual(manifest["items"][0]["reference"]["file_verification"]["status"], "changed")
        text = build_case_report_markdown(run_summary={}, case_payload=case, submission_manifest=manifest, metadata={"template": "legal-handoff"})
        warning = next(line for line in text.splitlines() if "파일 대조" in line)
        self.assertIn("처리할 때 54바이트, 현재 2바이트", warning)
        self.assertNotIn(digest, warning)

    def times(self, files: dict[str, object] | None) -> dict[str, object]:
        docs = {"command": "docs", "candidates": [{"path": str(self.path), "kind": "docx", "modified_at_origin": "acquisition-copy"}]}
        (self.root / "rapidtriage-docs.json").write_text(json.dumps(docs), encoding="utf-8")
        if files is not None:
            (self.root / "rapidtriage-files.json").write_text(json.dumps(files), encoding="utf-8")
        reference = {
            "file": str(self.root / "rapidtriage-docs.json"), "command": "docs", "pointer": "/candidates/0",
            "row_verification": {"status": "verified"},
        }
        return recorded_file_times(reference, self.path, {})

    def test_times_and_deletion_come_from_the_file_row_of_the_same_path(self) -> None:
        row = {
            "path": str(self.path), "time_origin": "acquisition-copy", "fs_modified_at": ORIGINAL, "is_deleted": True,
            "recovery": {"original_relative_path": "Users/kim/보고.docx", "limitations": ["덮어썼을 수 있음"]},
        }
        times = self.times({"command": "files", "candidates": [{"path": "other"}, row]})
        self.assertEqual((times["original_modified_at"], times["original_modified_at_origin"]), (ORIGINAL, "listing"))
        self.assertEqual(times["deleted_file"], {"original_path": "Users/kim/보고.docx", "limits": ["덮어썼을 수 있음"]})

    def test_without_a_file_row_the_time_stays_that_of_the_copy(self) -> None:
        for files in (None, {"command": "files", "candidates": [{"path": "other"}]}):
            times = self.times(files)
            self.assertEqual((times["original_modified_at"], times["modified_at_subject"]), (None, "acquisition-copy"))

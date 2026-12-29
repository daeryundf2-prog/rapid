"""A mail, an archive member or a named stream is submitted by the file on disk that holds it."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows.eventlog import constants as eventlog_constants
from rapidtriage.core.case import source_row_sha256
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.hash_cache import hash_stream
from rapidtriage.core.report_number_check import check_report_numbers
from rapidtriage.core.run_summary_file import recorded_path_here
from rapidtriage.core.schema_validation import load_schema, validate
from rapidtriage.core.silent_failure import (
    ARTIFACT_TARGET_RULES,
    _may_match,
    matches_any,
)
from rapidtriage.core.submission import (
    build_submission_manifest,
    missing_submission_message,
)


class HeldItemTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def manifest(self, path: str, row: dict[str, object]) -> dict[str, object]:
        source = self.root / "rapidtriage-artifacts-email.json"
        source.write_text(json.dumps({"command": "artifacts", "kind": "email", "artifacts": [row]}), encoding="utf-8")
        bookmark = {
            "bookmark_id": "B-1", "snapshot": {"path": path}, "review": {"status": "relevant", "include_in_report": True},
            "reference": {"command": "artifacts", "file": str(source), "pointer": "/artifacts/0"},
        }
        return build_submission_manifest({"bookmarks": [bookmark]}, allowed_roots=[self.root])

    @unittest.skipIf(os.name == "nt", "colons denote streams on Windows")
    def test_literal_separator_keeps_the_reviewed_file_digest(self) -> None:
        file = self.root / "memo::draft.txt"
        source = self.root / "rapidtriage-files.json"
        prefix = self.root / "memo"
        current = hashlib.sha256(b"bbb").hexdigest()
        file.write_bytes(b"bbb")
        rows = [{"path": str(file), "size": 3}, {"path": str(prefix), "sha256": current}]
        source.write_text(json.dumps({"command": "files", "candidates": rows}), encoding="utf-8")
        bookmark = {
            "snapshot": {"path": str(file), "hash": hashlib.sha256(b"aaa").hexdigest()},
            "review": {"include_in_report": True},
            "reference": {"command": "files", "file": str(source), "pointer": "/candidates/0"},
        }
        prefix.write_bytes(b"bbb")
        manifest = build_submission_manifest({"bookmarks": [bookmark]}, allowed_roots=[self.root])
        self.assertEqual(manifest["items"][0]["reference"]["file_verification"]["status"], "changed")

    def test_a_mail_of_a_mailbox_carries_the_hash_of_the_mailbox(self) -> None:
        mailbox = self.root / "kim.pst"
        mailbox.write_bytes(b"synthetic mailbox")
        path = f"{mailbox}::받은 편지함/0x8044"
        row = {"artifact_type": "email-message", "path": path, "details": {"subject": "단가표 송부"}}
        manifest = self.manifest(path, row)
        self.assertEqual(manifest["skipped"], [])
        (item,) = manifest["items"]
        self.assertEqual(item["evidence"]["hashes"]["sha256"], hashlib.sha256(b"synthetic mailbox").hexdigest())
        self.assertEqual(item["evidence"]["item_path"], path)
        report = build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest=manifest)
        self.assertIn("2.1 단가표 송부", report)
        self.assertIn("이 기록이 들어 있는 파일 `kim.pst`의 해시", report)

    def test_a_named_stream_carries_the_hash_of_the_extracted_stream(self) -> None:
        stream = self.root / "34-128-9.bin"
        stream.write_bytes(b"[ZoneTransfer]")
        path = str(self.root / "원격지원.exe:Zone.Identifier")
        manifest = self.manifest(path, {"artifact_type": "zone-identifier", "path": path, "details": {"source_path": str(stream)}})
        (item,) = manifest["items"]
        self.assertEqual(item["evidence"]["hashes"]["sha256"], hashlib.sha256(b"[ZoneTransfer]").hexdigest())

    def test_a_document_in_a_zip_labels_the_archive_hash_and_keeps_the_member_time(self) -> None:
        archive = self.root / "box.zip"
        with zipfile.ZipFile(archive, "w") as file:
            file.writestr(zipfile.ZipInfo("memo.txt", (2020, 2, 3, 4, 5, 6)), b"note")
        path = f"{archive}::memo.txt"
        row = {"path": path, "size": 4, "modified_at": "2020-02-03T04:05:06", "modified_at_origin": "zip-entry-local-time"}
        source = self.root / "docs.json"
        source.write_text(json.dumps({"command": "docs", "candidates": [row]}), encoding="utf-8")
        bookmark = {
            "bookmark_id": "B-1", "snapshot": {"path": path}, "review": {"include_in_report": True},
            "reference": {"command": "docs", "file": str(source), "pointer": "/candidates/0"},
        }
        manifest = build_submission_manifest({"bookmarks": [bookmark]}, allowed_roots=[self.root])
        report = build_case_report_markdown(run_summary={"root": str(self.root)}, case_payload={}, submission_manifest=manifest)
        finding = report.split("### 2.1 memo.txt", 1)[1].split("## 3.", 1)[0]
        self.assertIn(hashlib.sha256(archive.read_bytes()).hexdigest(), finding)
        self.assertIn("이 기록이 들어 있는 파일 `box.zip`의 해시", finding)
        self.assertNotIn(f"{archive.stat().st_size}바이트", finding)
        self.assertIn("2020-02-03 04:05:06 (증거에 적힌 현지 시각, 시간대 미확정)", finding)
        self.assertNotIn("분석한 사본의 수정 시각", finding)
        without_root = build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest=manifest)
        self.assertIn("### 2.1 memo.txt", without_root)

    def test_a_folder_record_is_carried_without_a_hash_and_the_other_items_stay(self) -> None:
        folder = self.root / "Contoso.App_8wekyb3d8bbwe"
        folder.mkdir()
        for kind, shown in (("folder-modified", "2018-03-27"), (None, "분석한 사본의 수정 시각")):
            with self.subTest(kind=kind):
                details = {"modified_at": "2018-03-27T09:36:09+00:00", "timestamp": "2018-03-27T09:36:09+00:00",
                           "package_name": folder.name, "source_path": str(folder), **({"timestamp_kind": kind} if kind else {})}
                manifest = self.manifest(str(folder), {"artifact_type": "uwp-package", "path": str(folder), "details": details})
                validate(manifest, load_schema("submission-manifest.schema.json"))
                self.assertIsNone(missing_submission_message(manifest))
                self.assertEqual((manifest["items"][0]["evidence"]["hashes"], manifest["summary"]["hashed_item_count"]), ({}, 0))
                report = build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest=manifest)
                self.assertIn("폴더 기록이라 해시를 계산할 내용이 없음", report)
                self.assertIn(shown, report)
                self.assertEqual("복사할 때 바뀌었을 수 있어" in report, kind is None)
                self.assertNotIn(f"{dt.datetime.now(dt.timezone.utc):%Y-%m-%d}T", report)

    def test_unreadable_bookmark_does_not_hide_fresh_hashes_of_its_neighbors(self) -> None:
        paths = [self.root / name for name in ("a.txt", "b.txt", "c.txt")]
        for path in paths:
            path.write_bytes(path.name.encode())
        bookmarks = [{"bookmark_id": p.name, "snapshot": {"path": str(p)}} for p in paths]
        original_open = Path.open

        def open_file(path, *args, **kwargs):
            if path == paths[1]:
                raise PermissionError("denied")
            return original_open(path, *args, **kwargs)

        with patch.object(Path, "open", open_file):
            manifest = build_submission_manifest({"bookmarks": bookmarks}, allowed_roots=[self.root], include_all=True)
        self.assertEqual([i["bookmark_id"] for i in manifest["items"]], [p.name for p in paths])
        self.assertEqual([(i["bookmark_id"], i["evidence"]["hashes"]["sha256"]) for i in manifest["items"] if i["evidence"]["hashes"]],
                         [(p.name, hashlib.sha256(p.read_bytes()).hexdigest()) for p in (paths[0], paths[2])])
        refused = manifest["items"][1]["evidence"]
        self.assertEqual((refused["path"], refused["unhashed_reason"], refused["hashes"]), (str(paths[1]), "cannot-be-opened", {}))
        self.assertEqual(manifest["skipped"], [])
        self.assertIsNone(missing_submission_message(manifest))

    def test_denied_source_stat_keeps_the_remaining_bookmarks(self) -> None:
        blocked, readable = self.root / "blocked.txt", self.root / "ok.txt"
        readable.write_bytes(b"visible")
        bookmarks = [{"snapshot": {"path": str(path)}} for path in (blocked, readable)]
        stat_path = Path.stat

        def deny_stat(path, *args, **kwargs):
            if path == blocked:
                raise PermissionError("directory denied")
            return stat_path(path, *args, **kwargs)

        with patch.object(Path, "stat", deny_stat):
            result = build_submission_manifest({"bookmarks": bookmarks}, allowed_roots=[self.root], include_all=True)
        self.assertEqual([row["reason"] for row in result["skipped"]], ["source-unreadable"])
        self.assertEqual([row["evidence"]["path"] for row in result["items"]], [str(readable)])

    def file_manifest(self, name: str, **row: object) -> dict[str, object]:
        path = self.root / name
        source = self.root / "files.json"
        source.write_text(json.dumps({"command": "files", "candidates": [{"path": str(path), "name": name, **row}]}), encoding="utf-8")
        bookmark = {
            "bookmark_id": "B-1", "snapshot": {"path": str(path)}, "review": {"include_in_report": True},
            "reference": {"command": "files", "file": str(source), "pointer": "/candidates/0"},
        }
        case = {"bookmarks": [bookmark]}
        bookmark["reference"]["row_sha256"] = source_row_sha256(json.loads(source.read_text(encoding="utf-8"))["candidates"][0])
        return build_submission_manifest(case, allowed_roots=[self.root])

    def test_copy_that_is_not_whole_says_so_beside_its_size_and_hash(self) -> None:
        (self.root / "note.txt").write_bytes(b"abc")
        recovery = {"deletion_state": "allocated", "listing_size": 10, "content_status": "content-short"}
        manifest = self.file_manifest("note.txt", is_deleted=False, recovery=recovery)
        validate(manifest, load_schema("submission-manifest.schema.json"))
        evidence = manifest["items"][0]["evidence"]
        self.assertEqual((evidence["size"], evidence["incomplete_copy"]), (3, {"original_size": 10, "reason": "content-short"}))
        report = build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest=manifest)
        self.assertIn("10바이트. 내용을 끝까지 꺼내지 못해", report)
        whole = self.file_manifest("note.txt", is_deleted=False, recovery={"deletion_state": "allocated"})
        self.assertNotIn("incomplete_copy", whole["items"][0]["evidence"])

    def test_every_report_says_beside_the_hash_that_the_copy_is_not_whole(self) -> None:
        cut = self.root / "Security.evtx"
        cut.write_bytes(b"ElfFile")
        archive = self.root / "set.zip"
        with zipfile.ZipFile(archive, "w") as packed:
            packed.writestr("memo.txt", b"memo")
        recovery = {"listing_size": 69632, "content_status": "size-mismatch"}
        listed = [{"path": str(path), "name": path.name, "recovery": recovery} for path in (cut, archive)]
        (self.root / "rapidtriage-files.json").write_text(json.dumps({"command": "files", "candidates": listed}), encoding="utf-8")
        record = {"artifact_type": "eventlog-event", "path": str(cut), "details": {"source_path": str(cut), "event_id": "4624"}}
        member = {"path": f"{archive}::memo.txt", "size": 4}
        for command, key, path, row in (
            ("files", "candidates", str(cut), listed[0]),
            ("artifacts", "artifacts", str(cut), record),
            ("docs", "candidates", member["path"], member),
        ):
            source = self.root / f"cited-{command}.json"
            source.write_text(json.dumps({"command": command, "kind": "eventlog", key: [row]}), encoding="utf-8")
            reference = {"command": command, "file": str(source), "pointer": f"/{key}/0", "row_sha256": source_row_sha256(row)}
            bookmark = {"bookmark_id": "B-1", "snapshot": {"path": path}, "review": {"include_in_report": True}, "reference": reference}
            manifest = build_submission_manifest({"bookmarks": [bookmark]}, allowed_roots=[self.root])
            for template in ("hash-only", "executive-summary", "legal-handoff"):
                with self.subTest(command=command, template=template):
                    report = build_case_report_markdown(
                        run_summary={}, case_payload={}, submission_manifest=manifest, metadata={"template": template}
                    )
                    warned = [line for line in report.splitlines() if "원본 목록 크기" in line and "69,632바이트" in line]
                    self.assertEqual(len(warned), 1 if template == "hash-only" else 2)
                    self.assertIn("SHA-256", warned[-1])
                    self.assertIn("1건은 증거에서 끝까지 꺼내지 못한 파일의 것입니다", report)
                    self.assertNotEqual(check_report_numbers(report, {"manifest": manifest, "case": {}, "run_summary": {}})["verdict"], "failed")

    def record_report(self, artifact_type: str, **details: object) -> str:
        path = self.root / "source.bin"
        path.write_bytes(b"x")
        manifest = self.manifest(str(path), {"artifact_type": artifact_type, "path": str(path), "details": {"source_path": str(path), **details}})
        return build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest=manifest)

    def test_a_prefetch_slot_without_a_time_is_named_in_its_place(self) -> None:
        report = self.record_report(
            "prefetch-file", executable_hint="A.EXE", last_run_at="", last_run_times=["", "2025-01-02T03:04:05+00:00", ""],
            last_run_time_slot_status=["unreadable", "decoded", "empty"],
        )
        (cell,) = [line for line in report.splitlines() if line.startswith("| 실행 시각 목록")]
        self.assertRegex(cell, r"\| \(읽지 못한 실행 시각\)<br>2025-01-02 12:04:05 [^<]*<br>\(빈 칸\) \|$")

    def test_session_and_record_states_are_korean(self) -> None:
        source = Path(__file__).parents[1] / "rapidtriage" / "artifacts" / "windows" / "eventlog"
        states = set(re.findall(r'"((?:activity-unknown|recovery-candidates|open-or|logoff-without)[a-z-]*)"', (source / "logon_sessions.py").read_text(encoding="utf-8")))
        self.assertEqual(len(states), 4)
        for state in (*states, "closed"):
            with self.subTest(state=state):
                report = self.record_report("eventlog-logon-session", session_status=state, user_name="kim")
                self.assertIn("| 세션 상태 |", report)
                self.assertNotIn(state, report)
        for state in (value for name, value in vars(eventlog_constants).items() if name.startswith("EVTX_RECORD_STATE_")):
            with self.subTest(state=state):
                report = self.record_report("eventlog-record-candidate", evtx_record_state=state, record_id="7")
                self.assertIn("| 레코드 상태 |", report)
                self.assertNotIn(f"| {state} |", report)

    def test_file_that_grows_while_it_is_hashed_is_not_submitted(self) -> None:
        path = self.root / "live.log"
        path.write_bytes(b"A")

        def grow(handle, *args):
            with path.open("ab") as writer:
                writer.write(b"B")
            return hash_stream(handle, *args)

        with patch("rapidtriage.core.submission.hash_stream", grow):
            manifest = self.file_manifest("live.log")
        self.assertEqual((manifest["items"], manifest["skipped"][0]["reason"]), ([], "changed-while-read"))
        self.assertIn("파일 크기가 바뀜", missing_submission_message(manifest))

    def test_folder_in_the_place_of_a_marked_file_is_not_submitted(self) -> None:
        (self.root / "a.txt").mkdir()
        manifest = self.file_manifest("a.txt")
        self.assertEqual((manifest["items"], manifest["skipped"][0]["reason"]), ([], "file-became-folder"))
        self.assertIn("같은 이름의 폴더", missing_submission_message(manifest))

    def test_a_missing_mailbox_is_skipped_with_its_reason(self) -> None:
        path = f"{self.root / 'gone.pst'}::받은 편지함/1"
        manifest = self.manifest(path, {"artifact_type": "email-message", "path": path, "details": {}})
        self.assertEqual((manifest["items"], manifest["skipped"][0]["reason"]), ([], "missing-or-not-file"))

    def test_an_appraisal_of_only_a_folder_never_claims_it_lists_a_file_digest(self) -> None:
        folder = self.root / "Sample.App"
        folder.mkdir()
        manifest = self.manifest(str(folder), {"artifact_type": "uwp-package", "path": str(folder), "details": {}})
        self.assertEqual(manifest["summary"]["folder_item_count"], 1)
        report = build_case_report_markdown(
            run_summary={}, case_payload={}, submission_manifest=manifest, metadata={"template": "korean-expert"}
        )
        self.assertIn("폴더 기록이라 해시를 계산할 내용이 없음", report)
        self.assertNotIn("제출 파일의 SHA-256을 부록 4에 적었습니다", report)
        self.assertNotIn("해시는 보고서를 만들 때 분석 사본을 다시 읽어 계산했습니다", report)
        self.assertIn("동일성을 확인할 수 없습니다", report)


class MovedRunTests(unittest.TestCase):
    def test_a_named_stream_moves_with_the_run_folder(self) -> None:
        summary = {"recorded_output_dir": "D:\\old\\run", "output_dir": str(Path("moved"))}
        here = recorded_path_here(summary, "D:\\old\\run\\_disk_image\\a.exe:Zone.Identifier")
        self.assertEqual(Path(here), Path("moved") / "_disk_image" / "a.exe:Zone.Identifier")
        for refused in ("D:\\old\\run\\C:\\x", "D:\\old\\run\\C:x", "D:\\old\\run\\a:b\\c"):
            self.assertEqual(recorded_path_here(summary, refused), refused)


class MissingOutputTargetTests(unittest.TestCase):
    def test_a_pattern_names_a_whole_path_part_and_not_a_piece_of_one(self) -> None:
        self.assertTrue(matches_any("windows/system32/config/system", ("SYSTEM",)))
        self.assertTrue(matches_any("windows/prefetch/a.pf", ("*.pf",)))
        self.assertFalse(matches_any("_disk_image/filesystem/users/kim/a.docx", ("SYSTEM",)))

    def test_folders_of_other_systems_are_no_registry_hives(self) -> None:
        for path in ("system/library/coreservices/systemversion.plist", "etc/security/limits.conf",
                     "windows/softwaredistribution/datastore/datastore.edb"):
            self.assertFalse(any(matches_any(path, rule.patterns, rule.folders) for rule in ARTIFACT_TARGET_RULES), path)
        store = "users/kim/appdata/local/google/chrome/user data/default/local storage/leveldb/000003.log"
        self.assertTrue(any(matches_any(store, rule.patterns, rule.folders) for rule in ARTIFACT_TARGET_RULES))
        self.assertTrue(_may_match(store))

    def test_every_pattern_passes_the_quick_check(self) -> None:
        for rule in ARTIFACT_TARGET_RULES:
            for pattern in rule.patterns:
                path = "c/" + pattern.lower().replace("*", "x")
                with self.subTest(path=path):
                    self.assertTrue(matches_any(path, rule.patterns) and _may_match(path))
        self.assertFalse(_may_match("users/kim/a.docx"))


if __name__ == "__main__":
    unittest.main()

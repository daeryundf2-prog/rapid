"""``rapidtriage verify``: tampered, missing, added files and broken chains, hostile ZIPs, moved folders."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest import mock

from rapidtriage.cli import main
from rapidtriage.core import deliverable_files
from rapidtriage.core.audit import write_audit_record
from rapidtriage.core.bundle import build_submission_bundle
from rapidtriage.core.deliverable_verify import verify_deliverable

MANIFEST = "rapidtriage-bundle-manifest.json"
CHAIN = "rapidtriage-tamper-evident-audit-bundle.json"
REPORT = "rapidtriage-case-report.md"


def statuses(result: dict) -> dict[str, str]:
    return {item["name"]: item["status"] for item in result["items"] if item["status"] != "pass"}


class _Sandbox(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()


class BundleVerifyTests(_Sandbox):
    def setUp(self) -> None:
        super().setUp()
        evidence = self.root / "evidence"
        evidence.mkdir()
        (evidence / "메모.txt").write_text("synthetic", encoding="utf-8")
        payload = {
            "case_id": "synthetic",
            "bookmarks": [
                {"bookmark_id": "b1", "summary": "메모", "review": {"include_in_report": True},
                 "snapshot": {"path": str(evidence / "메모.txt")}}
            ],
        }
        self.payload = build_submission_bundle(
            case_json=self.root / "case.json", case_payload=payload, output_dir=self.root / "work" / "bundle", allowed_roots=[evidence]
        )
        self.folder = self.root / "work" / "bundle"
        self.archive = self.root / "work" / "bundle.zip"

    def rewritten(self, change) -> Path:
        """A received copy of the archive after ``change(members)``, without the evidence or the .sha256."""
        with zipfile.ZipFile(self.archive) as source:
            members = {name: source.read(name) for name in source.namelist()}
        change(members)
        target = self.root / "received" / "bundle.zip"
        target.parent.mkdir(exist_ok=True)
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        return target

    def test_untouched_archive_and_folder_pass(self) -> None:
        shutil.rmtree(self.root / "evidence")
        for target in (self.archive, self.folder):
            result = verify_deliverable(target)
            self.assertEqual(result["verdict"], "passed", statuses(result))
        self.assertEqual(result["kind"], "bundle-folder")
        zipped = verify_deliverable(self.archive)
        self.assertEqual(zipped["archive_sha256"], hashlib.sha256(self.archive.read_bytes()).hexdigest())
        self.assertIn("진위", zipped["scope"])

    def test_changed_missing_and_added_members_are_named(self) -> None:
        def change(members: dict[str, bytes]) -> None:
            members[REPORT] = members[REPORT].replace("메모".encode(), "제모".encode())
            del members["rapidtriage-case-report.pdf"]
            members["extra\x1b[2J.txt"] = b"added"

        target = self.rewritten(change)
        result = verify_deliverable(target)
        self.assertEqual(
            statuses(result), {REPORT: "changed", "rapidtriage-case-report.pdf": "missing", "extra\x1b[2J.txt": "unsafe"}
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["verify", str(target)]), 1)
        text = output.getvalue()
        self.assertIn(f"[변경됨] {REPORT}", text)
        self.assertIn("[없음] rapidtriage-case-report.pdf", text)
        self.assertNotIn("\x1b", text)
        self.assertIn("결과: 실패", text)

    def test_a_rebuild_that_fails_part_way_leaves_the_earlier_bundle(self) -> None:
        def snapshot() -> dict[str, bytes]:
            return {path.relative_to(self.root).as_posix(): path.read_bytes() for path in (self.root / "work").rglob("*") if path.is_file()}

        before = snapshot()
        options = {
            "case_json": self.root / "case.json", "output_dir": self.folder, "allowed_roots": [self.root / "evidence"],
            "case_payload": {"case_id": "synthetic", "bookmarks": [
                {"bookmark_id": "b2", "summary": "다른 메모", "review": {"include_in_report": True},
                 "snapshot": {"path": str(self.root / "evidence" / "메모.txt")}}
            ]},
        }
        full_disk = OSError(errno.ENOSPC, "No space left on device")
        with mock.patch("rapidtriage.core.bundle.builder.write_case_report_exports", side_effect=full_disk):
            with self.assertRaises(OSError):
                build_submission_bundle(**options)
        self.assertEqual(snapshot(), before)
        self.assertEqual(verify_deliverable(self.folder)["verdict"], "passed")
        build_submission_bundle(**options)
        self.assertEqual(verify_deliverable(self.folder)["verdict"], "passed")
        self.assertEqual(sorted(snapshot()), sorted(before))

    def test_a_rebuild_that_cannot_move_a_member_aside_leaves_the_earlier_bundle(self) -> None:
        def snapshot() -> dict[str, bytes]:
            return {path.relative_to(self.root).as_posix(): path.read_bytes() for path in (self.root / "work").rglob("*") if path.is_file()}

        before = snapshot()
        replace = os.replace

        def held_open(source: os.PathLike[str], target: os.PathLike[str]) -> None:
            # WHY: a PDF that a viewer holds open on Windows cannot be moved.
            if Path(source).name == "rapidtriage-case-report.pdf" and Path(target).name.endswith(".previous"):
                raise PermissionError(errno.EACCES, "The process cannot access the file", str(source))
            replace(source, target)

        with mock.patch("rapidtriage.core.bundle.builder.os.replace", side_effect=held_open):
            with self.assertRaises(PermissionError):
                build_submission_bundle(
                    case_json=self.root / "case.json", output_dir=self.folder, allowed_roots=[self.root / "evidence"],
                    case_payload={"case_id": "synthetic", "bookmarks": []},
                )
        self.assertIn("bundle/rapidtriage-case-report.pdf", {name.removeprefix("work/") for name in before})
        self.assertEqual(snapshot(), before)
        self.assertEqual(verify_deliverable(self.folder)["verdict"], "passed")

    def test_an_added_plain_file_is_extra(self) -> None:
        result = verify_deliverable(self.rewritten(lambda members: members.update({"added.txt": b"x"})))
        self.assertEqual((result["verdict"], statuses(result)), ("failed", {"added.txt": "extra"}))

    def test_a_removed_chain_entry_breaks_the_chain_even_with_new_file_hashes(self) -> None:
        def change(members: dict[str, bytes]) -> None:
            chain = json.loads(members[CHAIN])
            del chain["entries"][3]
            members[CHAIN] = json.dumps(chain).encode()
            manifest = json.loads(members[MANIFEST])
            manifest["member_hashes"][CHAIN] = {
                "sha256": hashlib.sha256(members[CHAIN]).hexdigest(), "size": len(members[CHAIN])
            }
            members[MANIFEST] = json.dumps(manifest).encode()

        result = verify_deliverable(self.rewritten(change))
        self.assertEqual(statuses(result), {f"{CHAIN} (해시 체인)": "broken"})

    def test_a_shortened_chain_is_broken(self) -> None:
        chain = json.loads((self.folder / CHAIN).read_text(encoding="utf-8"))
        chain["entries"].pop()
        (self.folder / CHAIN).write_text(json.dumps(chain), encoding="utf-8")
        self.assertEqual(statuses(verify_deliverable(self.folder / CHAIN)), {f"{CHAIN} (해시 체인)": "broken"})

    def test_a_bundle_without_member_hashes_is_not_reported_as_passed(self) -> None:
        def change(members: dict[str, bytes]) -> None:
            manifest = json.loads(members[MANIFEST])
            del manifest["member_hashes"]
            members[MANIFEST] = json.dumps(manifest).encode()

        result = verify_deliverable(self.rewritten(change))
        self.assertEqual(result["verdict"], "incomplete")
        self.assertEqual(set(statuses(result).values()), {"unverified"})

    def test_an_archive_that_differs_from_its_sha256_file_fails(self) -> None:
        self.archive.with_name("bundle.zip.sha256").write_text("0" * 64 + "  bundle.zip\n", encoding="utf-8")
        self.assertEqual(statuses(verify_deliverable(self.archive)), {"bundle.zip": "changed"})

    def test_bundle_texts_say_no_evidence_file_is_inside(self) -> None:
        page = (self.folder / "rapidtriage-reviewer.html").read_text(encoding="utf-8")
        report = (self.folder / REPORT).read_text(encoding="utf-8")
        with zipfile.ZipFile(self.archive) as archive:
            names = archive.namelist()
        for text in (page, report):
            self.assertIn("증거 파일은 들어 있지 않습니다", text)
            for name in names:
                self.assertIn(name, text)
        self.assertNotIn("rapidtriage-run-report.md", report)


class HostileZipTests(_Sandbox):
    def archive(self, members: list[tuple[str, bytes]]) -> Path:
        target = self.root / "in" / "hostile.zip"
        target.parent.mkdir()
        with warnings.catch_warnings(), zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
            warnings.simplefilter("ignore")
            for name, data in members:
                archive.writestr(name, data)
        return target

    def verify(self, target: Path) -> dict:
        before = sorted(self.root.rglob("*"))
        result = verify_deliverable(target)
        self.assertEqual(sorted(self.root.rglob("*")), before)
        self.assertEqual(result["verdict"], "failed")
        return result

    def test_paths_that_leave_the_folder_are_refused(self) -> None:
        names = ["../evil.txt", "/abs.txt", "C:/drive.txt", "a/../../b.txt"]
        found = statuses(self.verify(self.archive([(name, b"x") for name in names])))
        self.assertEqual({found[name] for name in names}, {"unsafe"})

    def test_duplicate_names_are_refused_even_in_another_case(self) -> None:
        for second in (MANIFEST, MANIFEST.upper()):
            with self.subTest(second=second):
                result = self.verify(self.archive([(MANIFEST, b"{}"), (second, b"{}")]))
                self.assertIn("unsafe", statuses(result).values())
                shutil.rmtree(self.root / "in")

    def test_oversized_archives_are_refused_before_reading(self) -> None:
        target = self.archive([(MANIFEST, b"0" * 4096), ("b", b"0" * 4096)])
        for limit, value in (("MAX_UNPACKED_BYTES", 8000), ("MAX_MEMBERS", 1), ("MAX_ARCHIVE_BYTES", 10)):
            with self.subTest(limit=limit), mock.patch.object(deliverable_files, limit, value), mock.patch.object(
                zipfile.ZipFile, "open", side_effect=AssertionError("read")
            ):
                self.assertEqual(self.verify(target)["counts"]["unreadable"], 1)

    def test_a_member_whose_declared_size_is_false_is_not_a_pass(self) -> None:
        target = self.archive([(MANIFEST, b"0" * 50_000)])
        data = target.read_bytes().replace((50_000).to_bytes(4, "little"), (10).to_bytes(4, "little"))
        target.write_bytes(data)
        self.assertIn("unreadable", statuses(self.verify(target)).values())

    def test_broken_input_ends_with_exit_1_and_json(self) -> None:
        for content in (b"PK\x03\x04 cut", b"not json", b"[]", b'{"command": "files"}', b"[" * 100_000):
            target = self.root / "broken"
            target.write_bytes(content)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["verify", str(target), "--json"]), 1)
            self.assertEqual(json.loads(output.getvalue())["verdict"], "failed")
        self.assertEqual(verify_deliverable(self.root / "none")["verdict"], "failed")


class RunFolderVerifyTests(_Sandbox):
    def setUp(self) -> None:
        super().setUp()
        run = self.root / "analysis-pc" / "run"
        (run / "artifacts").mkdir(parents=True)
        (run / "rapidtriage-files.json").write_text("{}", encoding="utf-8")
        (run / "artifacts" / "rows.jsonl").write_text("row\n", encoding="utf-8")
        image = self.root / "pc.E01"
        image.write_bytes(b"synthetic image")
        self.audit = write_audit_record(
            run / "rapidtriage-run-audit.json", command="run", options={"output_dir": str(run)},
            input_files=[("image-source", image)],
            output_files=[("files", run / "rapidtriage-files.json"), ("rows", run / "artifacts" / "rows.jsonl")],
        )
        self.run = self.root / "other-pc" / "받은 폴더"
        self.run.parent.mkdir()
        shutil.move(run, self.run)
        image.unlink()

    def test_a_moved_folder_passes_without_the_evidence(self) -> None:
        result = verify_deliverable(self.run)
        self.assertEqual((result["verdict"], result["kind"], result["counts"]["pass"]), ("passed", "run-folder", 2), result)
        self.assertTrue(any("입력 파일 1개" in note for note in result["notes"]))

    def test_changed_missing_and_added_files(self) -> None:
        (self.run / "rapidtriage-files.json").write_text("[]", encoding="utf-8")
        (self.run / "artifacts" / "rows.jsonl").unlink()
        (self.run / "artifacts" / "new.audit.json").write_text("{}", encoding="utf-8")
        self.assertEqual(
            statuses(verify_deliverable(self.run)),
            {"rapidtriage-files.json": "changed", "artifacts/rows.jsonl": "missing", "artifacts/new.audit.json": "extra"},
        )

    def test_marks_after_the_run_are_no_failure_and_hide_no_change(self) -> None:
        database = self.run / "rapidtriage-case.db"
        database.write_bytes(b"after the run")
        write_audit_record(self.run / "rapidtriage-case.audit.json", command="persist", output_files=[("case-db", database)])
        database.write_bytes(b"with a mark")
        (self.run / "rapidtriage-case.db-wal").write_bytes(b"log")
        result = verify_deliverable(self.run)
        self.assertEqual(result["verdict"], "incomplete", result)
        self.assertEqual(
            {name: status for name, status in statuses(result).items() if status != "pass"},
            {"rapidtriage-case.db": "unverified", "rapidtriage-case.db-wal": "unverified"},
        )
        (self.run / "rapidtriage-files.json").write_text("[]", encoding="utf-8")
        self.assertEqual(verify_deliverable(self.run)["verdict"], "failed")

    def test_what_the_console_makes_after_the_run_is_unverified_not_a_failure(self) -> None:
        (self.run / "rapidtriage-search.db").write_bytes(b"index")
        (self.run / "search").mkdir()
        (self.run / "search" / "history.sqlite").write_bytes(b"searches")
        (self.run / "analyses" / "a1").mkdir(parents=True)
        (self.run / "analyses" / "a1" / "state.json").write_text("{}", encoding="utf-8")
        result = verify_deliverable(self.run)
        self.assertEqual(
            (result["verdict"], statuses(result)),
            ("incomplete", {"rapidtriage-search.db": "unverified", "search/history.sqlite": "unverified", "analyses/a1/state.json": "unverified"}),
        )
        (self.run / "analyses" / "added.txt").write_text("x", encoding="utf-8")
        result = verify_deliverable(self.run)
        self.assertEqual((result["verdict"], statuses(result)["analyses/added.txt"]), ("failed", "extra"))

    def test_a_file_written_again_is_checked_against_its_later_audit(self) -> None:
        target = self.run / "rapidtriage-files.json"
        target.write_text("[1]", encoding="utf-8")
        write_audit_record(self.run / "rapidtriage-files.audit.json", command="files", output_files=[("files", target)])
        self.assertEqual(verify_deliverable(self.run)["verdict"], "passed")
        target.write_text("[2]", encoding="utf-8")
        self.assertEqual(statuses(verify_deliverable(self.run)), {"rapidtriage-files.json": "changed"})

    def test_a_recorded_path_outside_the_folder_is_never_opened(self) -> None:
        secret = self.root / "secret.txt"
        secret.write_text("x", encoding="utf-8")
        output_dir = self.audit["provenance"]["options"]["output_dir"]
        for outside in (str(secret), os.path.join(output_dir, "..", "..", "secret.txt")):
            entry = {"label": "x", "path": outside, "sha256": hashlib.sha256(b"x").hexdigest(), "size": 1}
            audit = json.loads(json.dumps(self.audit))
            audit["integrity"]["generated_outputs"].append(entry)
            (self.run / "rapidtriage-run-audit.json").write_text(json.dumps(audit), encoding="utf-8")
            result = verify_deliverable(self.run)
            self.assertEqual((result["verdict"], statuses(result)), ("incomplete", {outside: "unverified"}))

    @unittest.skipUnless(os.name == "nt", "directory junctions are a Windows feature")
    def test_a_junction_is_reported_and_not_followed(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "private.txt").write_text("x", encoding="utf-8")
        subprocess.run(["cmd", "/c", "mklink", "/J", str(self.run / "link"), str(outside)], check=True, capture_output=True)
        self.assertEqual(statuses(verify_deliverable(self.run)), {"link": "unsafe"})


if __name__ == "__main__":
    unittest.main()

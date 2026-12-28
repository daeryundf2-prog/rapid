"""A verdict is stored on the record the screen shows, also when the output files of a run folder were replaced."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from collections.abc import Callable, Sequence
from contextlib import closing
from pathlib import Path
from unittest import mock

from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db import output_contents as output_contents_module
from rapidtriage.core.case_db.database.run_import import RunImports
from rapidtriage.core.case_db.earlier_decisions import UNFINISHED
from rapidtriage.core.case_db.output_contents import (
    WHOLE_BYTES,
    built_from_present_outputs,
    marks_whole_files,
    output_contents,
    outputs_id,
    same_contents,
)
from rapidtriage.core.case_db.run_locator import ShownFile
from rapidtriage.core.case_db.run_search_rows import confirm_imported_rows
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.search import load_run_summary
from tests.test_moved_run_case_db import WORD, MovedRunCase

DATABASE = "rapidtriage-case.db"
LAST_STEP_FILES = (DATABASE, "rapidtriage-run-summary.json", "rapidtriage-run-audit.json")


class ImportIdentityTests(MovedRunCase):
    def process_again_without_the_last_step(self, *, resume: bool = False) -> None:
        """The folder as a process that ends before the case DB step leaves it: new outputs, the earlier last files."""
        self.checkpoint()
        kept = self.base / "kept"
        kept.mkdir()
        for name in LAST_STEP_FILES:
            shutil.copy2(self.output / name, kept / name)
        run_triage_mode(self.source, mode="fraud", output_dir=self.output, resume=resume, overwrite=not resume)
        self.checkpoint()
        for name in LAST_STEP_FILES:
            shutil.copy2(kept / name, self.output / name)

    def checkpoint(self) -> None:
        with closing(sqlite3.connect(self.output / DATABASE)) as connection:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def ensure(self, url: str) -> dict:
        answer = self.client.post(f"{url}/case-db/ensure", json={})
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()

    def shown(self, url: str) -> list[str]:
        return [Path(row["path"]).name for row in self.client.get(f"{url}/files", params={"limit": 50}).json()["candidates"]]

    def judge(self, url: str, position: int, handle: dict, **more: object) -> int:
        return self.client.post(
            "/api/case-db/review-batch",
            json={
                "database": handle["database"], "case_id": handle["case_id"], "run_id": url.rpartition("/")[2], "status": "relevant",
                "targets": [{"collection": "files", "locator": f"/candidates/{position}"}], **more,
            },
        ).status_code

    def judged(self, url: str) -> dict[str, str]:
        """``{file name the screen shows at the mark's place: file name of the case DB row}``."""
        shown = self.shown(url)
        marks = self.client.get(f"{url}/review-map").json()["marks"]
        return {shown[int(mark["locator"].rsplit("/", 1)[1])]: Path(mark["path"]).name for mark in marks if mark["locator"]}

    def forget_contents(self) -> None:
        """The import record as versions wrote it that did not note what the output files held."""
        with closing(sqlite3.connect(self.output / DATABASE)) as connection, connection:
            guards = connection.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_event'").fetchall()
            for name, _sql in guards:
                connection.execute(f"DROP TRIGGER {name}")
            for row_id, params in connection.execute("SELECT id, params_json FROM audit_event WHERE action LIKE 'run.%'").fetchall():
                kept = {key: value for key, value in json.loads(params).items() if key != "output_contents"}
                connection.execute("UPDATE audit_event SET params_json = ? WHERE id = ?", (json.dumps(kept), row_id))
            for _name, sql in guards:
                connection.execute(sql)

    def add_evidence(self) -> None:
        (self.source / "added.txt").write_text("new", encoding="utf-8")

    def test_a_folder_processed_again_without_its_case_db(self) -> None:
        for resume in (False, True):
            with self.subTest(resume=resume):
                self.setUp()
                url = self.open(self.output)
                self.assertEqual(self.judge(url, 0, self.ensure(url)), 200)
                first = self.shown(url)[0]
                self.add_evidence()
                self.process_again_without_the_last_step(resume=resume)

                url = self.open(self.output)
                handle = self.ensure(url)
                self.assertTrue(handle["imported"])
                # WHY: evidence: the run did not end, so nothing says that its rows come from the evidence of the earlier verdict.
                marks = handle["import_result"]["review_marks"]
                self.assertEqual((marks["linked"], [item["reason"] for item in marks["not_linked"]]), (0, [UNFINISHED]))
                added = self.shown(url).index("added.txt")
                self.assertEqual(self.judge(url, added, handle, outputs_id=handle["outputs_id"]), 200)
                self.assertEqual(self.judged(url), {"added.txt": "added.txt"})
                (waiting,) = self.client.get(f"{url}/earlier-decisions").json()["entries"]
                self.assertEqual(waiting["title"], first)
                self.assertFalse(self.ensure(url)["imported"])
                self.assertEqual(self.sources(self.output), 2)

    def test_a_verdict_on_replaced_files_is_not_stored(self) -> None:
        url = self.open(self.output)
        handle = self.ensure(url)
        self.add_evidence()
        self.process_again_without_the_last_step()
        self.assertEqual(self.judge(url, 0, handle), 409)
        self.assertEqual(self.client.get(f"{url}/review-map").json()["marks"], [])
        # WHY: provenance: another window brought the case DB up to date: this one still shows the rows of the earlier files.
        self.assertTrue(self.ensure(url)["imported"])
        self.assertEqual(self.judge(url, 0, handle, outputs_id=handle["outputs_id"]), 409)
        self.assertEqual(self.client.get(f"{url}/review-map").json()["marks"], [])
        self.assertEqual(self.judge(url, 0, handle, outputs_id=self.ensure(url)["outputs_id"]), 200)

    def test_a_whole_resume_and_a_moved_folder_are_not_imported_again(self) -> None:
        url = self.open(self.output)
        self.assertEqual(self.judge(url, 1, self.ensure(url)), 200)
        run_triage_mode(self.source, mode="fraud", output_dir=self.output, resume=True)
        self.checkpoint()
        moved = self.base / "elsewhere" / "renamed"
        shutil.copytree(self.output, moved)
        for folder in (self.output, moved):
            with self.subTest(folder=folder.name):
                url = self.open(folder)
                handle = self.ensure(url)
                self.assertFalse(handle["imported"])
                self.assertEqual(self.sources(folder), 1)
                self.assertEqual(self.judge(url, 2, handle, outputs_id=handle["outputs_id"]), 200)
                self.assertTrue(all(shown == stored for shown, stored in self.judged(url).items()))

    def test_an_earlier_import_counts_only_when_the_run_records_prove_it(self) -> None:
        for proof in (True, False):
            with self.subTest(proof=proof):
                self.setUp()
                url = self.open(self.output)
                self.assertEqual(self.judge(url, 1, self.ensure(url)), 200)
                self.forget_contents()
                if not proof:
                    (self.output / "rapidtriage-run-audit.json").unlink()
                url = self.open(self.output)
                handle = {"database": str(self.output / DATABASE), "case_id": "run-case-7"}
                self.assertEqual(self.judge(url, 2, handle), 200 if proof else 409)
                self.assertFalse(self.ensure(url)["imported"])
                self.assertEqual(self.sources(self.output), 1)
                self.assertEqual(self.judge(url, 2, handle), 200)
                self.assertEqual(len(self.judged(url)), 2)
                self.assertTrue(all(shown == stored for shown, stored in self.judged(url).items()))

    def test_an_earlier_version_never_cites_another_file(self) -> None:
        for change in ("added", "same place"):
            with self.subTest(change=change):
                self.setUp()
                url = self.open(self.output)
                self.assertEqual(self.judge(url, 0, self.ensure(url), include_in_report=True), 200)
                judged = self.shown(url)[0]
                if change == "added":
                    self.add_evidence()
                else:
                    (self.source / judged).write_text("other content of another length", encoding="utf-8")
                self.process_again_without_the_last_step()
                self.forget_contents()
                url = self.open(self.output)
                review = self.client.get(f"{url}/review-map").json()
                self.assertFalse(review["outputs_confirmed"])
                shown = self.shown(url)
                for mark in review["marks"]:
                    if mark["locator"]:
                        self.assertEqual((change, shown[int(mark["locator"].rsplit("/", 1)[1])]), ("added", judged))
                changed = self.source / ("added.txt" if change == "added" else judged)
                digest = hashlib.sha256(changed.read_bytes()).hexdigest()
                manifest = self.client.get(f"{url}/submission-manifest")
                self.assertNotIn(digest, manifest.text)

    def test_a_moved_folder_processed_again_keeps_its_case(self) -> None:
        url = self.open(self.output)
        self.assertEqual(self.judge(url, 0, self.ensure(url)), 200)
        judged = self.shown(url)[0]
        self.checkpoint()
        moved = self.base / "moved"
        shutil.copytree(self.output, moved)
        self.output = moved
        self.add_evidence()
        self.process_again_without_the_last_step()
        url = self.open(moved)
        self.assertEqual([self.ensure(url)["imported"] for _ in range(2)], [True, False])
        self.assertEqual((self.sources(moved), self.judged(url)), (2, {}))
        self.assertEqual([entry["title"] for entry in self.client.get(f"{url}/earlier-decisions").json()["entries"]], [judged])

    def test_a_failed_case_db_step_and_an_import_beside_it_leave_the_run_judgeable(self) -> None:
        url = self.open(self.output)
        self.assertEqual(self.judge(url, 0, self.ensure(url)), 200)
        with mock.patch.object(CaseDatabase, "atomic_run_import", side_effect=OSError("synthetic: disk full")):
            run_triage_mode(self.source, mode="fraud", output_dir=self.output, overwrite=True)
        url = self.open(self.output)
        handle = self.ensure(url)
        self.assertEqual(self.judge(url, 1, handle), 200)
        records = self.base / "worker.jsonl"
        records.write_text("", encoding="utf-8")
        CaseDatabase(Path(handle["database"])).import_worker_jsonl(records, case_id=handle["case_id"])
        self.assertEqual(self.judge(url, 2, self.ensure(url)), 200)
        self.assertEqual(sorted(self.judged(url)), sorted(self.shown(url)))

    def test_an_agent_marks_what_its_preview_named(self) -> None:
        url = self.open(self.output)
        self.ensure(url)
        body = {
            "selection": {"rows": [{"collection": "files", "locator": "/candidates/0"}]}, "mark": {"status": "needs-review"},
            "actor": {"kind": "agent", "name": "helper"},
        }
        preview = self.client.post(f"{url}/actions/mark", json=body)
        self.assertEqual(preview.status_code, 200, preview.text)
        seen = preview.json()["outputs_id"]
        note = {"entries": [{"kind": "fact", "text": "note", "sources": body["selection"]["rows"]}], "actor": body["actor"]}
        self.add_evidence()
        self.process_again_without_the_last_step()
        for window in ("only this", "another window imported"):
            with self.subTest(window):
                self.assertEqual(self.client.post(f"{url}/actions/mark", json={**body, "dry_run": False, "outputs_id": seen}).status_code, 409)
                self.assertEqual(self.client.post(f"{url}/memory", json={**note, "outputs_id": seen}).status_code, 409)
                self.ensure(url)
        self.assertEqual(self.client.post(f"{url}/actions/mark", json={**body, "dry_run": False}).status_code, 200)
        first = self.shown(url)[0]
        self.assertEqual(self.judged(url), {first: first})

    def test_an_agent_can_mark_new_files_before_anyone_imported_them(self) -> None:
        url = self.open(self.output)
        self.ensure(url)
        self.add_evidence()
        self.process_again_without_the_last_step()
        place = self.shown(url).index("added.txt")
        body = {
            "selection": {"rows": [{"collection": "files", "locator": f"/candidates/{place}"}]}, "mark": {"status": "relevant"},
            "actor": {"kind": "agent", "name": "helper"}, "dry_run": False,
        }
        answer = self.client.post(f"{url}/actions/mark", json=body)
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertEqual(self.judged(url), {"added.txt": "added.txt"})

    def test_a_tag_reaches_the_copies_the_lists_show(self) -> None:
        (self.source / "copy.txt").write_bytes((self.source / "memo0.txt").read_bytes())
        run_triage_mode(self.source, mode="fraud", output_dir=self.output, overwrite=True)
        url = self.open(self.output)
        shown = self.shown(url)
        self.assertEqual(self.judge(url, shown.index("memo0.txt"), self.ensure(url)), 200)
        self.add_evidence()
        self.process_again_without_the_last_step()
        url = self.open(self.output)
        handle = self.ensure(url)
        tag = self.client.post(f"/api/cases/{handle['case_id']}/tags", params={"database": handle["database"]}, json={"name": "사본"})
        self.assertEqual(tag.status_code, 201, tag.text)
        place = self.shown(url).index("memo0.txt")
        answer = self.client.post("/api/case-db/review-batch", json={
            "database": handle["database"], "case_id": handle["case_id"], "run_id": url.rpartition("/")[2], "propagate_by_hash": True,
            "tag_ids": [tag.json()["tag"]["id"]], "targets": [{"collection": "files", "locator": f"/candidates/{place}"}],
        })
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertEqual(self.judged(url), {"memo0.txt": "memo0.txt", "copy.txt": "copy.txt"})
        self.assertEqual(len(self.client.get(f"{url}/review-map").json()["marks"]), 2)

    def test_the_earlier_files_put_back_show_their_verdicts(self) -> None:
        url = self.open(self.output)
        self.assertEqual(self.judge(url, 1, self.ensure(url)), 200)
        before = self.judged(url)
        earlier = self.base / "files.json"
        names = [path.name for path in self.output.glob("rapidtriage-*.json")]
        earlier.mkdir()
        for name in names:
            shutil.copy2(self.output / name, earlier / name)
        artifacts = self.base / "artifacts"
        shutil.copytree(self.output / "artifacts", artifacts)
        self.add_evidence()
        self.process_again_without_the_last_step()
        self.assertTrue(self.ensure(self.open(self.output))["imported"])
        for name in names:
            shutil.copy2(earlier / name, self.output / name)
        shutil.copytree(artifacts, self.output / "artifacts", dirs_exist_ok=True)
        url = self.open(self.output)
        self.assertFalse(self.ensure(url)["imported"])
        self.assertEqual(self.judged(url), before)

    def test_the_index_of_replaced_files_is_not_searched(self) -> None:
        url = self.open(self.output)
        self.assertEqual(self.search(url)[:2], ("fts", 3))
        (self.source / "added.txt").write_text(WORD, encoding="utf-8")
        self.process_again_without_the_last_step()
        for forget in (False, True):
            with self.subTest(forget=forget):
                if forget:
                    self.forget_contents()
                self.assertEqual(self.search(self.open(self.output))[:2], ("scan", 4))
        self.ensure(url)
        self.assertEqual(self.search(self.open(self.output))[:2], ("fts", 4))

    def test_files_that_change_while_they_are_read_are_not_imported(self) -> None:
        url = self.open(self.output)
        self.add_evidence()
        self.process_again_without_the_last_step()
        read = RunImports._import_docs

        def replaced_meanwhile(importer: RunImports, *args: object, **options: object) -> int:
            files = self.output / "rapidtriage-files.json"
            files.write_text(files.read_text(encoding="utf-8").replace("added.txt", "other.txt"), encoding="utf-8")
            return read(importer, *args, **options)

        with mock.patch.object(RunImports, "_import_docs", replaced_meanwhile):
            answer = self.client.post(f"{url}/case-db/ensure", json={})
        self.assertEqual(answer.status_code, 400, answer.text)
        self.assertEqual(self.sources(self.output), 1)

    def test_run_records_of_another_import_prove_nothing(self) -> None:
        summary = load_run_summary(self.output)
        built = summary["case_db"]
        receipt = {"counts": built["counts"]}
        for change, proved in (
            ({}, True), ({"case_id": "other"}, False), ({"status": "failed"}, False), ({"completed_at": built["started_at"]}, False),
            ({"counts": {**built["counts"], "file_record_count": 99}}, False), ({"completed_at": built["started_at"], "reused": True}, True),
        ):
            with self.subTest(change=change):
                there = {**summary, "case_db": {**built, **change}}
                self.assertEqual(built_from_present_outputs(there, built["case_id"], receipt, built["completed_at"]), proved)

    def test_an_unchanged_import_of_an_earlier_version_keeps_its_rows(self) -> None:
        url = self.open(self.output)
        self.assertEqual(self.judge(url, 1, self.ensure(url)), 200)
        before = self.judged(url)
        self.forget_contents()
        (self.output / "rapidtriage-run-audit.json").unlink()
        self.assertFalse(self.ensure(self.open(self.output))["imported"])
        self.assertEqual(self.sources(self.output), 1)
        self.assertEqual(self.judged(self.open(self.output)), before)

    def test_the_rows_of_an_import_are_compared_with_the_files(self) -> None:
        def changed(name: str, change: Callable[[dict], None]) -> bool:
            path = Path(outputs[name])
            kept = path.read_text(encoding="utf-8")
            payload = json.loads(kept)
            change(payload)
            path.write_text(json.dumps(payload), encoding="utf-8")
            try:
                with CaseDatabase(self.output / DATABASE).write_transaction() as connection:
                    return confirm_imported_rows(connection, 1, outputs, imported_at)
            finally:
                path.write_text(kept, encoding="utf-8")

        def bare(payload: dict, written: str) -> None:
            for name in ("fs_modified_at", "fs_created_at", "hashes"):
                payload["candidates"][0].pop(name, None)
            payload["candidates"][0]["source_file_mtime"] = written

        summary = load_run_summary(self.output)
        outputs, imported_at = summary["outputs"], summary["case_db"]["completed_at"]
        self.assertTrue(changed("files", lambda payload: payload.update(generated_at="later")))
        self.assertTrue(changed("files", lambda payload: bare(payload, "2020-01-01T00:00:00+00:00")))
        self.assertFalse(changed("files", lambda payload: bare(payload, "2999-01-01T00:00:00+00:00")))
        for name, change in {
            "files": lambda payload: payload["candidates"].reverse(),
            "files size": lambda payload: payload["candidates"][0].update(size=1),
            "files digest": lambda payload: payload["candidates"][0].update(hashes={"sha256": "0" * 64}),
            "docs": lambda payload: payload["candidates"].reverse(),
            "timeline": lambda payload: payload["events"].append({"timestamp": "2026-01-01T00:00:00+00:00", "event_type": "x", "path": "x"}),
            "indicators": lambda payload: payload.setdefault("indicators", []).append({"type": "ip", "value": "192.0.2.1"}),
        }.items():
            with self.subTest(name):
                self.assertFalse(changed(name.split()[0], change))

    def test_a_file_that_only_has_a_size_is_not_taken_for_the_same(self) -> None:
        shown = ShownFile.of({"name": "a", "path": "/e/a", "size": 5, "fs_modified_at": "2026-01-01T00:00:00Z", "hashes": {"md5": "m"}})
        record = {"normalized_path": "/e/a", "size_bytes": 5, "created_at": None, "modified_at": "2026-01-01T00:00:00Z", "hash_md5": "m"}
        self.assertTrue(shown.is_record(record))
        for change in ({"modified_at": "2026-01-02T00:00:00Z"}, {"hash_md5": "n"}, {"size_bytes": 6}, {"normalized_path": "/e/b"}):
            self.assertFalse(shown.is_record({**record, **change}), change)
        bare = ShownFile.of({"name": "a", "path": "/e/a", "size": 5})
        self.assertFalse(bare.is_record({**record, "modified_at": None, "hash_md5": None}))

    def test_a_moved_folder_with_its_earlier_files_back_keeps_its_case(self) -> None:
        url = self.open(self.output)
        self.assertEqual(self.judge(url, 0, self.ensure(url)), 200)
        self.checkpoint()
        moved = self.base / "moved"
        shutil.copytree(self.output, moved)
        first, self.output = self.output, moved
        self.add_evidence()
        self.process_again_without_the_last_step()
        self.assertTrue(self.ensure(self.open(moved))["imported"])
        for path in first.rglob("rapidtriage-*.json*"):
            shutil.copy2(path, moved / path.relative_to(first))
        url = self.open(moved)
        self.assertFalse(self.ensure(url)["imported"])
        self.assertEqual(len(self.judged(url)), 1)

    def test_a_first_verdict_names_the_files_it_was_read_from(self) -> None:
        for path in self.output.glob(f"{DATABASE}*"):
            path.unlink()
        url = self.open(self.output)
        review = self.client.get(f"{url}/review-map").json()
        self.assertFalse(review["exists"])
        files = self.output / "rapidtriage-files.json"
        payload = json.loads(files.read_text(encoding="utf-8"))
        payload["candidates"].reverse()
        files.write_text(json.dumps(payload), encoding="utf-8")
        handle = self.ensure(url)
        self.assertTrue(handle["imported"])
        self.assertEqual(self.judge(url, 0, handle, outputs_id=review["outputs_id"]), 409)
        self.assertEqual(self.client.get(f"{url}/review-map").json()["marks"], [])
        self.assertEqual(self.judge(url, 0, handle, outputs_id=handle["outputs_id"]), 200)

    def test_a_changed_record_does_not_take_the_earlier_verdict(self) -> None:
        url = self.open(self.output)
        self.assertEqual(self.judge(url, 1, self.ensure(url)), 200)
        name = self.shown(url)[1]
        (self.source / name).write_text("other content of another length", encoding="utf-8")
        self.process_again_without_the_last_step()
        self.forget_contents()
        url = self.open(self.output)
        marks = self.ensure(url)["import_result"]["review_marks"]
        self.assertEqual((marks["linked"], len(marks["not_linked"])), (0, 1))
        self.assertNotIn(name, self.judged(url))


def test_a_mark_changes_with_the_content_of_either_file(tmp_path: Path) -> None:
    payload, rows = tmp_path / "events.json", tmp_path / "events.jsonl"
    payload.write_text("{}", encoding="utf-8")
    outputs = {"artifacts_eventlog": str(payload), "report": str(tmp_path / "report.md")}
    big = 3 << 20
    seen = []
    for content in (b"a" * 10, b"b" * 10, b"a" * big, b"a" * (big - 1) + b"b", b"a" * (big // 2) + b"b" * (big - big // 2)):
        rows.write_bytes(content)
        seen.append(output_contents(outputs))
    assert all(len(marks) == 1 for marks in seen)
    assert len({marks["artifacts_eventlog"] for marks in seen}) == len(seen)
    payload.unlink()
    assert not same_contents(seen[-1], output_contents(outputs))
    rows.unlink()
    assert same_contents(seen[-1], output_contents(outputs))


class LargeOutputMarkTests(unittest.TestCase):
    """Marks of an output above the size that earlier versions read whole."""

    names = tuple(f"f{number:05d}" for number in range(9000))

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.output = Path(folder.name) / "rapidtriage-files.json"

    def mark_of(self, names: Sequence[str]) -> dict[str, str]:
        rows = [{"path": f"C:/evidence/{name}.txt", "note": "x" * 100} for name in names]
        self.output.write_text(json.dumps({"candidates": rows}), encoding="utf-8")
        self.assertGreater(self.output.stat().st_size, WHOLE_BYTES)
        return output_contents({"files": str(self.output)})

    def test_two_rows_that_change_places_change_the_mark(self) -> None:
        before = self.mark_of(self.names)
        for place in range(500, 8500, 1000):
            with self.subTest(place=place):
                swapped = [*self.names]
                swapped[place], swapped[place + 1] = swapped[place + 1], swapped[place]
                after = self.mark_of(swapped)
                self.assertFalse(same_contents(before, after))
                self.assertNotEqual(outputs_id(before), outputs_id(after))

    def test_an_unchanged_output_is_read_once(self) -> None:
        first = self.mark_of(self.names)
        os.utime(self.output, (1_700_000_000, 1_700_000_000))
        now = time.time_ns()
        with mock.patch.object(output_contents_module.time, "time_ns", return_value=now + 10**10), mock.patch.object(hashlib, "file_digest", wraps=hashlib.file_digest) as read:
            for _ in range(3):
                self.assertEqual(output_contents({"files": str(self.output)}), first)
            self.assertEqual(read.call_count, 1)
            self.assertNotEqual(self.mark_of(self.names[::-1]), first)

    def test_an_output_written_a_moment_ago_is_read_every_time(self) -> None:
        self.mark_of(self.names)
        os.utime(self.output, None)
        with mock.patch.object(hashlib, "file_digest", wraps=hashlib.file_digest) as read:
            for _ in range(2):
                output_contents({"files": str(self.output)})
        self.assertEqual(read.call_count, 2)

    @unittest.skipIf(os.name == "nt" and sys.version_info < (3, 12), "Python 3.11 on Windows gives the creation time")
    def test_an_output_with_an_old_file_time_is_read_until_its_change_time_is_old_too(self) -> None:
        self.mark_of(self.names)
        os.utime(self.output, (1_700_000_000, 1_700_000_000))
        with mock.patch.object(hashlib, "file_digest", wraps=hashlib.file_digest) as read:
            for _ in range(2):
                output_contents({"files": str(self.output)})
        self.assertEqual(read.call_count, 2)

    def test_a_mark_over_parts_of_the_output_proves_nothing(self) -> None:
        whole = self.mark_of(self.names)
        size, _whole, digest = whole["files"].split("-")
        self.assertTrue(marks_whole_files({**whole, "docs": "12-0123456789abcdef", "timeline": "missing-0123456789abcdef"}))
        self.assertFalse(marks_whole_files({"docs": "12-0123456789abcdef", "files": f"{size}-{digest}"}))

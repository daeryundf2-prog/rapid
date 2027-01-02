"""Decisions on a disk image that was processed again: attached only when nothing wrote to the image in between."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from rapidtriage.cli.runops import carry_replay_review_decisions
from rapidtriage.core import evidence_state as states
from rapidtriage.core.bookmark_state import OUTPUT_REPLACED
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.case_memory import (
    MemoryDraft,
    MemorySource,
    write_entries,
)
from rapidtriage.core.case_db.earlier_decisions import (
    EVIDENCE_CHANGED,
    METHOD_CHANGED,
    NO_SINGLE_ROW,
    UNFINISHED,
    why_not_same,
)
from rapidtriage.core.evidence_state import (
    NO_STATE,
    EvidenceState,
    evidence_state,
    stable_state,
)
from rapidtriage.core.review_carryover.carry import REPLAY_ROW_NOT_FOUND
from tests.earlier_decision_support import (
    GONE,
    IMAGE_TIME,
    LIVE,
    TEXTS,
    ProcessedStickCase,
)


class EarlierDecisionTests(ProcessedStickCase):
    def test_an_untouched_image_keeps_every_decision(self) -> None:
        self.write()
        self.process()
        notes = self.decide()
        client, run, _case = self.open()
        listed_files = json.loads((self.folder / "rapidtriage-files.json").read_text(encoding="utf-8"))["inventory"]
        for source, pointer in (("files", f"/inventory/{len(listed_files) - 1}"), ("docs", "/results/0")):
            answer = client.post(f"/api/runs/{run}/bookmarks", json={"source": source, "pointer": pointer, "bookmark_id": pointer})
            self.assertEqual(answer.status_code, 200, answer.text)
        # WHY: evidence: a run without the keywords has no row for a keyword hit; the decisions come back with the row.
        hits = {f"timeline {number}" for number, row in enumerate(self.rows("timeline")) if row["event_type"] == "document-keyword-hit"}
        self.assertTrue(hits)
        for options, gone, listed_count in (({"resume": True}, set(), 0), ({"resume": True, "mode": "hacking"}, hits, 2 * len(hits) + 1), ({"overwrite": True}, set(), 0)):
            with self.subTest(options=options):
                self.process(**options)
                marks, submitted, listed = self.shown()
                self.assertEqual((marks, submitted), (notes - gone, notes - gone))
                self.assertEqual({entry["reason"] for entry in listed["entries"]}, {NO_SINGLE_ROW} if gone else set())
                self.assertEqual(len(listed["entries"]), listed_count, listed["entries"])

    def test_legacy_mac_decisions_and_bookmarks_follow_unchanged_content(self) -> None:
        self.write()
        with mock.patch.object(states, "FILES_METHOD", ""), mock.patch.object(states, "_CHANGE_TIME_SYSTEMS", frozenset()):
            self.process()
            notes = self.decide()
        with (
            mock.patch.object(states, "FILES_METHOD", "darwin-v2"),
            mock.patch.object(states, "_file_change", return_value=(self.image.stat().st_size, (1, 2))),
            mock.patch.object(states, "_content", wraps=states._content) as content,
        ):
            for options in ({"resume": True}, {"overwrite": True}):
                content.reset_mock()
                self.process(**options)
                self.assertLessEqual(content.call_count, 1)
                marks, submitted, listed = self.shown()
                self.assertEqual((marks, submitted, listed["entries"]), (notes, notes, []))

    def test_legacy_mac_decisions_name_changed_evidence_only_when_the_old_comparison_proves_it(self) -> None:
        for compared, reason in ((True, EVIDENCE_CHANGED), (False, METHOD_CHANGED)):
            with self.subTest(compared=compared):
                shutil.rmtree(self.folder, ignore_errors=True)
                self.legacy_evidence_written_to(compared, reason)

    def legacy_evidence_written_to(self, compared: bool, reason: str) -> None:
        self.write()
        with mock.patch.object(states, "FILES_METHOD", ""), mock.patch.object(states, "_CHANGE_TIME_SYSTEMS", frozenset()):
            self.process()
            notes = self.decide()
        self.assertEqual(why_not_same(EvidenceState("same"), EvidenceState("same", files_method="darwin-v2")), "")
        self.write(LIVE)
        with (
            mock.patch.object(states, "FILES_METHOD", "darwin-v2"),
            mock.patch.object(states, "_file_change", return_value=(self.image.stat().st_size, (1, 2))),
            mock.patch.object(states, "HASHED_BYTES_MAX", states.HASHED_BYTES_MAX if compared else 1),
            mock.patch.object(states, "_content", wraps=states._content) as content,
        ):
            for options, reads in (({"resume": True}, int(compared)), ({"resume": True}, 0), ({"overwrite": True}, 0)):
                content.reset_mock()
                self.process(**options)
                self.assertEqual(content.call_count, reads)
                marks, submitted, listed = self.shown()
                self.assertFalse(marks or submitted)
                self.assertEqual(len(listed["entries"]), 2 * len(notes))
                self.assertEqual({entry["reason"] for entry in listed["entries"]}, {reason})

    def test_a_resume_reads_an_image_from_the_start_when_only_its_state_changed(self) -> None:
        self.write()
        self.process()
        self.decide()
        for written, reused in ((False, True), (True, False)):
            if written:
                self.write()
            self.process(resume=True)
            summary = json.loads((self.folder / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
            self.assertIs(summary["safety"]["resume_effective"], reused)
        marks, submitted, listed = self.shown()
        self.assertEqual((marks, submitted, {entry["reason"] for entry in listed["entries"]}), (set(), set(), {EVIDENCE_CHANGED}))

    def test_a_bookmark_of_an_older_version_is_on_a_row_only_when_the_output_was_not_written_since(self) -> None:
        self.write()
        self.process()
        self.decide()
        path = self.folder / "rapidtriage-case.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        for bookmark in payload["bookmarks"]:
            del bookmark["reference"]["output_content"]
        path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        self.assertEqual(self.shown()[2]["entries"], [])
        output = Path(payload["bookmarks"][0]["reference"]["file"])
        os.utime(output, (output.stat().st_atime, output.stat().st_mtime + 3600))
        old = [bookmark["note"] for bookmark in payload["bookmarks"] if bookmark["reference"]["file"] == str(output)]
        self.assertEqual([(entry["note"], entry["reason"]) for entry in self.shown()[2]["entries"]], [(note, NO_STATE.reason) for note in old])

    def test_a_stopped_run_in_between_does_not_part_decisions_from_an_untouched_image(self) -> None:
        self.write()
        self.process()
        notes = self.decide()
        with mock.patch("rapidtriage.core.run.stages.build_run_case_db", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.process(overwrite=True)
        self.assertEqual(self.shown()[:2], (set(), set()))
        self.process(resume=True)
        marks, submitted, listed = self.shown()
        self.assertEqual((marks, submitted, listed["entries"]), (notes, notes, []))

    def test_an_image_that_was_written_to_attaches_nothing_and_lists_everything(self) -> None:
        for changed, options in ((GONE, {"resume": True, "stop": True}), (GONE, {"resume": True}), (LIVE, {"overwrite": True}), ("", {"resume": True}), (GONE, {"resume": True, "between": True})):
            with self.subTest(changed=changed, options=options):
                shutil.rmtree(self.folder, ignore_errors=True)
                self.write()
                self.process()
                notes = self.decide()
                self.write(changed)
                if options.pop("between", False):
                    self.process(resume=True, case_db=False)
                if options.pop("stop", False):
                    # WHY: evidence: a run stopped before its summary leaves the old summary beside the new outputs, and the console imports them.
                    with mock.patch("rapidtriage.core.run.stages.build_run_case_db", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                        self.process(resume=True)
                    marks, _submitted, listed = self.shown()
                    self.assertEqual((marks, {entry["reason"] for entry in listed["entries"]} - {OUTPUT_REPLACED}), (set(), {UNFINISHED}))
                self.process(**options)
                marks, submitted, listed = self.shown()
                self.assertEqual((marks, submitted), (set(), set()))
                for source in ("mark", "bookmark"):
                    self.assertEqual({entry["note"] for entry in listed["entries"] if entry["source"] == source}, notes)
                # WHY: evidence: the image keeps its size and time; the files taken out of it must be those of the image as it is now.
                stale = [name for name in TEXTS for path in (self.folder / "_disk_image").rglob(f"*{name}") if name == changed and path.read_bytes() == TEXTS[name]]
                self.assertEqual(stale, [])
                self.assertEqual(listed["by_reason"], [{"reason": EVIDENCE_CHANGED, "count": 2 * len(notes)}])

    def test_evidence_that_changed_while_it_was_read_is_named_in_the_problem_list_and_the_report(self) -> None:
        self.write()
        with mock.patch("rapidtriage.core.run.stages.stable_state", return_value=EvidenceState("", states.CHANGED_DURING_RUN)):
            self.process()
        client, run, _case = self.open()
        problems = json.dumps(client.get(f"/api/runs/{run}/problems").json(), ensure_ascii=False)
        self.assertIn(states.CHANGED_DURING_RUN, problems)
        self.assertIn(states.CHANGED_DURING_RUN, client.post(f"/api/runs/{run}/case-report", json={}).json()["markdown"])

    def test_the_examiner_confirms_or_sets_aside_and_the_report_counts_the_rest(self) -> None:
        self.write()
        self.process()
        notes = self.decide()
        self.write(LIVE)
        self.process(resume=True)
        client, run, case = self.open()
        url = f"/api/runs/{run}/earlier-decisions"
        listed = client.get(url).json()
        by_note = {(entry["source"], entry["note"]): entry for entry in listed["entries"]}
        self.assertEqual({entry["row_now"]["locator"] for entry in by_note.values() if entry["note"] == "files 0"}, {"/candidates/0"})

        def answer(kind: str, *ids: str, outputs_id: str = listed["outputs_id"]) -> object:
            response = client.post(url, json={"answer": kind, "ids": ids, "outputs_id": outputs_id})
            return response.json() if response.status_code == 200 else response.status_code

        self.assertEqual(answer("confirm", by_note["mark", "files 0"]["id"], outputs_id="other"), 409)
        confirmed = answer("confirm", by_note["mark", "files 0"]["id"], by_note["bookmark", "files 0"]["id"])
        aside = answer("set-aside", by_note["mark", "docs 0"]["id"], by_note["bookmark", "docs 0"]["id"])
        self.assertEqual([(item["answered"], item["refused"]) for item in (confirmed, aside)], [(2, []), (2, [])])  # type: ignore[index]

        # WHY: evidence: a bookmark on a present row is a new one; the waiting one of the same row keeps its own note.
        self.assertEqual(client.post(f"/api/runs/{run}/bookmarks", json={"source": "files", "pointer": "/candidates/1", "note": "new"}).status_code, 200)
        self.assertEqual({item["note"] for item in client.get(f"/api/runs/{run}/case").json()["case"]["bookmarks"]}, {"files 0", "new"})

        marks, submitted, left = self.shown()
        self.assertEqual((marks, submitted), ({"files 0"}, {"files 0"}))
        self.assertEqual({entry["note"] for entry in left["entries"]}, notes - {"files 0", "docs 0"})
        report = client.post(f"/api/runs/{run}/case-report", json={}).json()["markdown"]
        self.assertIn(f"{left['total']}건", report)
        problems = client.get(f"/api/runs/{run}/problems").json()["groups"]
        self.assertEqual([group["count"] for group in problems if group["reason_id"] == "earlier-decisions"], [left["total"]])
        export = client.post("/api/case-db/report-export", json={"database": case["database"], "case_id": case["case_id"]}).json()
        self.assertEqual((export["summary"]["selected_item_count"], export["summary"]["earlier_decision_count"]), (1, len(notes) - 2))
        with closing(sqlite3.connect(self.folder / "rapidtriage-case.db")) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM review_mark").fetchone()[0], len(notes) + 1)

    def test_a_replay_of_changed_evidence_lists_the_decisions_and_carries_none(self) -> None:
        for changed in ("", LIVE):
            with self.subTest(changed=changed):
                for folder in (self.base / "out", self.base / "replay"):
                    shutil.rmtree(folder, ignore_errors=True)
                self.folder = self.base / "out"
                self.write()
                self.process()
                notes = self.decide()
                original, self.folder = self.folder, self.base / "replay"
                if changed:
                    self.write(changed)
                self.process()
                summary = json.loads((self.folder / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
                root = json.loads((original / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))["scan_scope_root"]
                line, _complete = carry_replay_review_decisions(
                    {"output_dir": str(original), "recorded_output_dir": str(original), "recorded_scan_scope_root": root}, self.folder, summary
                )
                marks, submitted, listed = self.shown()
                reasons = {(entry["source"], entry["reason"]) for entry in listed["entries"]}
                if changed:
                    self.assertEqual((marks, submitted, reasons), (set(), set(), {("original", EVIDENCE_CHANGED)}), line)
                    self.assertEqual(listed["total"], 2 * len(notes))
                else:
                    # WHY: evidence: the Sleuth Kit copy of a file has the time of the copy in its row, which is another one in the replay.
                    self.assertTrue(marks and marks <= notes)
                    self.assertLessEqual(reasons, {("original", REPLAY_ROW_NOT_FOUND)}, line)

    def test_a_note_on_an_earlier_row_waits_with_it(self) -> None:
        self.write()
        self.process()
        client, run, case = self.open()
        mark = {"database": case["database"], "case_id": case["case_id"], "run_id": run, "status": "relevant", "targets": [{"collection": "files", "locator": "/candidates/0"}]}
        self.assertEqual(client.post("/api/case-db/review-batch", json=mark).status_code, 200)
        database = CaseDatabase(self.folder / "rapidtriage-case.db")
        with database.write_transaction() as connection:
            row = connection.execute("SELECT target_type, target_id FROM review_mark").fetchone()
            source = MemorySource("files", "", "/candidates/0", str(row[0]), str(row[1]), "0" * 64)
            write_entries(connection, case["case_id"], [MemoryDraft("fact", "근거가 있는 메모", sources=[source]), MemoryDraft("decision", "행이 없는 메모")], author="kim")
        self.write(LIVE)
        self.process(resume=True)
        client, run, _case = self.open()
        report = client.post(f"/api/runs/{run}/case-report", json={"include_case_memory": True}).json()["markdown"]
        self.assertEqual(("근거가 있는 메모" in report, "행이 없는 메모" in report, "메모 1건은 같은 증거라는 것이" in report), (False, True, True))
        (entry,) = client.get(f"/api/runs/{run}/earlier-decisions").json()["entries"]
        self.assertEqual((entry["source"], entry["memos"]), ("mark", ["근거가 있는 메모"]))

    def test_decisions_of_an_import_without_a_recorded_state_are_listed(self) -> None:
        self.write()
        with mock.patch("rapidtriage.core.run.pipeline.evidence_state", return_value=NO_STATE):
            self.process()
        notes = self.decide()
        self.process(resume=True)
        marks, submitted, listed = self.shown()
        self.assertEqual((marks, submitted), (set(), set()))
        self.assertEqual(listed["by_reason"], [{"reason": NO_STATE.reason, "count": 2 * len(notes)}])
        self.assertEqual([entry["id"] for entry in listed["entries"] if entry["row_now"] is None], [])


class EvidenceStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_every_write_changes_the_state_even_with_the_old_file_time(self) -> None:
        for hashed in (False, True):
            with self.subTest(hashed=hashed), mock.patch.object(states, "_CHANGE_TIME_SYSTEMS", frozenset() if hashed else states._CHANGE_TIME_SYSTEMS):
                folder = self.base / f"evidence-{hashed}"
                folder.mkdir()
                paths = [folder / name for name in ("a.bin", "b.bin")]
                for path, content in zip(paths, (b"one", b"two"), strict=True):
                    path.write_bytes(content)
                    os.utime(path, ns=(IMAGE_TIME, IMAGE_TIME))
                before = evidence_state(folder)
                self.assertTrue(before.digest)
                self.assertEqual(stable_state(before, folder), before)
                a, b = paths
                a.rename(folder / "x")
                b.rename(a)
                (folder / "x").rename(b)
                self.assertEqual((a.read_bytes(), a.stat().st_mtime_ns), (b"two", IMAGE_TIME))
                self.assertEqual(stable_state(before, folder), EvidenceState("", states.CHANGED_DURING_RUN))

    def test_legacy_mac_report_uses_the_recorded_content_digest(self) -> None:
        image = self.base / "disk.dd"
        image.write_bytes(b"abc")
        with mock.patch.object(states, "_CHANGE_TIME_SYSTEMS", frozenset()):
            recorded = {"files": evidence_state(image).digest}
        summary = {"source": {"source_path": str(image)}, "evidence_state": recorded}
        with mock.patch.object(states.sys, "platform", "darwin"), mock.patch.object(states, "_volume_type", return_value="APFS"):
            self.assertFalse(states.changed_since(summary))
            image.write_bytes(b"ABC")
            self.assertTrue(states.changed_since(summary))
        with mock.patch.object(states, "evidence_state") as read:
            self.assertFalse(states.changed_since({"evidence_state": recorded}))
            read.assert_not_called()

    def test_a_volume_without_change_times_has_no_state_above_the_limit(self) -> None:
        path = self.base / "disk.dd"
        path.write_bytes(b"12345")
        with mock.patch.object(states, "_CHANGE_TIME_SYSTEMS", frozenset()):
            self.assertTrue(evidence_state(path).digest)
            with mock.patch.object(states, "HASHED_BYTES_MAX", 4):
                state = evidence_state(path)
        self.assertEqual((state.digest, "해시를 계산하지 않았습니다" in state.reason), ("", True))

    def test_a_write_to_evidence_that_is_too_much_to_hash_is_told(self) -> None:
        mixed = EvidenceState("", states.CHANGED_DURING_RUN)
        writes = {
            "size": lambda path: path.write_bytes(b"123456"),
            "time": lambda path: os.utime(path, ns=(IMAGE_TIME, IMAGE_TIME + 4 * 10**9)),
            "removed": lambda path: path.unlink(),
        }
        for limit in ({"HASHED_BYTES_MAX": 4}, {"FILES_MAX": 1}):
            for name, write in writes.items():
                with (
                    self.subTest(limit=limit, write=name),
                    tempfile.TemporaryDirectory() as folder,
                    mock.patch.multiple(states, _CHANGE_TIME_SYSTEMS=frozenset(), **limit),
                ):
                    paths = [Path(folder) / name for name in ("a.dd", "b.dd")]
                    for path in paths:
                        path.write_bytes(b"12345")
                        os.utime(path, ns=(IMAGE_TIME, IMAGE_TIME))
                    before = evidence_state(Path(folder))
                    self.assertEqual((before.digest, stable_state(before, Path(folder))), ("", before))
                    self.assertEqual(set(before.record()), {"digest", "reason"})
                    write(paths[0])
                    self.assertEqual(stable_state(before, Path(folder)), mixed)

    def test_evidence_that_grows_beyond_the_limit_is_told(self) -> None:
        path = self.base / "disk.dd"
        path.write_bytes(b"1234")
        with mock.patch.multiple(states, _CHANGE_TIME_SYSTEMS=frozenset(), HASHED_BYTES_MAX=4):
            before = evidence_state(path)
            path.write_bytes(b"12345")
            self.assertEqual(stable_state(before, path), EvidenceState("", states.CHANGED_DURING_RUN))


if __name__ == "__main__":
    unittest.main()

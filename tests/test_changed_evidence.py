"""Verdicts, notes and bookmarks after evidence changed: they stay with the file they were made on, or are kept and reported."""

from __future__ import annotations

import itertools
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from collections.abc import Iterator, Mapping
from contextlib import closing, contextmanager
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.case_db import import_evidence
from rapidtriage.core.case_db.decision_proofs import (
    keep_decision_proofs,
    read_before_import,
)
from rapidtriage.core.case_db.run_attribution import RUN_CASE_DB_NAME
from rapidtriage.core.case_db.run_locator import RunLocatorIndex
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.incremental_indexing.fingerprint import (
    build_run_input_fingerprint,
)
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

SKIPPED = ["messaging", "mobile", "media-docs", "cross-platform", "memory"]
TOKEN = "synthetic-token"
HEADERS = {"X-RapidTriage-Token": TOKEN}
KEPT, TARGET = "kept.txt", "target.txt"
FIRST = b"first content 1\n"
CHANGES = {"same": None, "same size": b"other content 1\n", "other size": b"other content of another length\n"}


@contextmanager
def no_recorded_hashes() -> Iterator[None]:
    """Files whose hash no output holds, like most files of a real folder."""
    imports = "rapidtriage.core.case_db.database.run_import"
    with mock.patch(f"{imports}.recorded_candidate_hashes", return_value={}), mock.patch(f"{imports}.EvidenceReader.hashes", return_value={}):
        yield


class ChangedEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.evidence, self.folder, self.pristine = (self.base / name for name in ("evidence", "case", "pristine"))
        self.evidence.mkdir()
        for name in (KEPT, TARGET):
            (self.evidence / name).write_bytes(FIRST)
            os.utime(self.evidence / name, ns=(1_700_000_000_000_000_000,) * 2)

    def run_folder(self, **options: object) -> dict[str, object]:
        return run_triage_mode(self.evidence, mode="fraud", output_dir=self.folder, skip_groups=SKIPPED, **options)

    def open(self) -> tuple[TestClient, str]:
        store = RunJobStore()
        self.addCleanup(store._executor.shutdown)
        client = TestClient(create_app(store, auth_token=TOKEN), headers=HEADERS)
        self.addCleanup(client.close)
        imported = client.post("/api/runs/import", json={"output_dir": str(self.folder)})
        self.assertEqual(imported.status_code, 201, imported.text)
        return client, f"/api/runs/{imported.json()['run_id']}"

    def rows(self, name: str) -> list[dict[str, object]]:
        return json.loads((self.folder / f"rapidtriage-{name}.json").read_text(encoding="utf-8"))["candidates"]

    def decide(self) -> None:
        """A verdict, a note and a bookmark on both files and on their documents, all marked for the report."""
        client, run = self.open()
        case = client.post(f"{run}/case-db/ensure", json={}).json()
        for name in ("files", "docs"):
            for number, row in enumerate(self.rows(name)):
                place = {"collection": name, "locator": f"/candidates/{number}"}
                label = f"{name} {Path(str(row['path'])).name}"
                answers = [
                    client.post("/api/case-db/review-batch", json={
                        "database": case["database"], "case_id": case["case_id"], "run_id": run.rsplit("/", 1)[1], "status": "relevant", "note": label,
                        "include_in_report": True, "targets": [place],
                    }),
                    client.post(f"{run}/memory", json={
                        "entries": [{"kind": "fact", "text": label, "claim_level": "observed", "sources": [{**place, "kind": ""}]}],
                        "actor": {"kind": "human", "name": "examiner"},
                    }),
                    client.post(f"{run}/bookmarks", json={
                        "source": name, "pointer": place["locator"], "bookmark_id": label, "note": label, "review_status": "relevant", "include_in_report": True,
                    }),
                ]
                self.assertEqual([answer.status_code for answer in answers], [200, 200, 200], [answer.text[:300] for answer in answers])

    def change(self, how: str) -> None:
        content = FIRST if how == "first" else CHANGES[how]
        if content is not None:
            path = self.evidence / TARGET
            path.write_bytes(content)
            if how != "other size":
                # WHY: evidence: a file copied over another one can bring the same size and time with it.
                os.utime(path, ns=(1_700_000_000_000_000_000,) * 2)

    def shown(self) -> dict[str, dict[str, str | None]]:
        """For every decision, by its text: the file it is shown on, ``None`` when it is on none, and no entry when its text is lost."""
        client, run = self.open()
        summary = json.loads((self.folder / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
        review = client.get(f"{run}/review-map").json()
        found: dict[str, dict[str, str | None]] = {"verdict": {}, "note": {}, "bookmark": {}}

        def name_at(place: Mapping[str, object] | None) -> str | None:
            if not place or not place.get("locator"):
                return None
            return Path(str(self.rows(str(place["collection"]))[int(str(place["locator"]).rsplit("/", 1)[1])]["path"])).name

        for mark in review["marks"]:
            found["verdict"][mark["note"]] = name_at(mark)
        with closing(sqlite3.connect(self.folder / RUN_CASE_DB_NAME)) as connection:
            connection.row_factory = sqlite3.Row
            index = RunLocatorIndex(connection, review["case_id"], summary["outputs"], output_dir=self.folder)
            for text, table, row_id in connection.execute(
                "SELECT e.text, s.target_type, s.target_id FROM case_memory_entry e JOIN case_memory_source s ON s.entry_id = e.id"
            ).fetchall():
                found["note"][text] = name_at(index.locate(table, row_id))
        for bookmark in client.get(f"{run}/case").json()["case"]["bookmarks"]:
            reference = bookmark["reference"]
            place = {"collection": reference["command"], "locator": "" if reference.get("not_followed") else reference["pointer"]}
            found["bookmark"][bookmark["note"]] = name_at(place)
        return found

    def restore(self) -> None:
        for place, source in ((self.folder, self.pristine / "case"), (self.evidence, self.pristine / "evidence")):
            shutil.rmtree(place)
            shutil.copytree(source, place)

    def test_every_decision_stays_on_its_file_or_is_reported(self) -> None:
        self.run_folder()
        self.decide()
        for place in (self.folder, self.evidence):
            shutil.copytree(place, self.pristine / place.name)
        everywhere = {f"{name} {file}": file for name in ("files", "docs") for file in (KEPT, TARGET)}
        between_runs = ("no run", "a run that ended before its case DB", "a run whose case DB step failed", "a run without a case DB")
        for change, between, last in itertools.product(CHANGES, between_runs, ("resume", "overwrite", "ensure")):
            with self.subTest(change=change, between=between, last=last):
                self.restore()
                self.change(change)
                if between == between_runs[1]:
                    with mock.patch("rapidtriage.core.run.stages.build_run_case_db", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                        self.run_folder(resume=True)
                elif between == between_runs[2]:
                    with mock.patch("rapidtriage.core.run.persist.ImportEvidence", side_effect=OSError("disk full")):
                        self.assertEqual(self.run_folder(resume=True)["case_db"]["status"], "failed")  # type: ignore[index]
                elif between == between_runs[3]:
                    self.run_folder(resume=True, case_db=False)
                if last == "ensure":
                    client, run = self.open()
                    result = client.post(f"{run}/case-db/ensure", json={}).json()["import_result"] or {}
                    messages = result.get("messages", [])
                else:
                    summary = self.run_folder(resume=last == "resume")
                    result = summary["case_db"]
                    messages = next(step for step in summary["steps"] if step["name"] == "persist").get("warning_messages", [])  # type: ignore[union-attr, index]
                expected = dict(everywhere)
                # WHY: provenance: ensure imports the outputs as they are, so without a run in between it shows what it showed before.
                if change != "same" and (last, between) != ("ensure", "no run"):
                    expected.update({f"files {TARGET}": None, f"docs {TARGET}": None})
                shown = self.shown()
                self.assertEqual(shown, dict.fromkeys(("verdict", "note", "bookmark"), expected))
                lost = [text for text, file in expected.items() if file is None]
                marks, bookmarks = (result.get(name) or {} for name in ("review_marks", "bookmarks"))
                self.assertEqual((len(marks.get("not_linked", [])), len(bookmarks.get("not_moved", []))), (len(lost), len(lost)))
                self.assertEqual(len(messages), 2 if lost else 0, messages)
                if lost:
                    self.assertTrue(all(TARGET in message for message in messages), messages)
                    self.assertEqual(sum(entry.get("evidence") == "changed" for entry in marks["not_linked"]), 2)

    def forget_proofs(self) -> None:
        """The case as an earlier version left it: with its fingerprint, without anything about the single files."""
        path = self.folder / "rapidtriage-case.json"
        case = json.loads(path.read_text(encoding="utf-8"))
        for bookmark in case["bookmarks"]:
            bookmark["reference"].pop("file_sha256", None)
        path.write_text(json.dumps(case, ensure_ascii=False), encoding="utf-8")
        with closing(sqlite3.connect(self.folder / RUN_CASE_DB_NAME)) as connection, connection:
            connection.execute(f"DROP TABLE {import_evidence.FILE_PROOF_TABLE}")
            connection.execute("UPDATE file_record SET hash_md5 = NULL, hash_sha1 = NULL, hash_sha256 = NULL")

    def test_a_file_nothing_recorded_is_told_apart_by_one_rule(self) -> None:
        self.run_folder()
        self.decide()
        self.change("same size")
        self.run_folder(resume=True, case_db=False)
        self.forget_proofs()
        for place in (self.folder, self.evidence):
            shutil.copytree(place, self.pristine / place.name)
        for carried in (False, True):
            with self.subTest(carried=carried), mock.patch.object(import_evidence, "CARRY_UNPROVEN", carried):
                self.restore()
                marks = self.run_folder(resume=True)["case_db"]["review_marks"]  # type: ignore[index]
                unproven = [entry["title"] for entry in marks["unproven" if carried else "not_linked"] if entry["evidence"] == "unproven"]
                self.assertEqual(sorted(unproven), [KEPT, KEPT, TARGET])
                self.assertEqual([(entry["target_type"], entry["title"]) for entry in marks["not_linked"] if entry["evidence"] == "changed"], [("indexed_document", TARGET)])
                client, run = self.open()
                listed = {mark["note"]: (mark.get("evidence_unproven"), bool(mark["locator"])) for mark in client.get(f"{run}/review-map").json()["marks"]}
                self.assertEqual(listed[f"files {TARGET}"], (import_evidence.UNPROVEN_TEXT, True) if carried else (None, False))
                manifest = client.get(f"{run}/submission-manifest").json()
                self.assertEqual(manifest["items"], [])
                self.assertIn("review-mark-evidence-unproven" if carried else "review-mark-row-not-found", {item["reason"] for item in manifest["skipped"]})
                self.run_folder(resume=True)
                self.assertEqual(self.shown()["verdict"][f"files {TARGET}"], TARGET if carried else None)
                if carried:
                    client, run = self.open()
                    self.write_marks(client, run, {"add_tags": ["later"]})
                    self.assertEqual(client.get(f"{run}/submission-manifest").json()["items"], [])
                    case = client.post(f"{run}/case-db/ensure", json={}).json()
                    again = [{"collection": name, "locator": f"/candidates/{number}"} for name in ("files", "docs") for number in range(2)]
                    client.post("/api/case-db/review-batch", json={
                        "database": case["database"], "case_id": case["case_id"], "run_id": run.rsplit("/", 1)[1], "status": "relevant", "targets": again,
                    })
                    self.assertFalse(any("evidence_unproven" in mark for mark in client.get(f"{run}/review-map").json()["marks"]))

    def test_files_past_the_limits_of_the_fingerprint_keep_their_decisions(self) -> None:
        # WHY: evidence: a fingerprint lists 5,000 files and has the digest of files up to 16 MB; lower limits stand for a larger folder.
        for limit in ({"max_files": 1}, {"max_content_hash_bytes": 4}):
            with (
                no_recorded_hashes(),
                mock.patch.dict(build_run_input_fingerprint.__kwdefaults__, limit),
                mock.patch.object(import_evidence, "FINGERPRINT_FILE_LIMIT", limit.get("max_files", 5000)),
            ):
                shutil.rmtree(self.folder, ignore_errors=True)
                shutil.rmtree(self.pristine, ignore_errors=True)
                self.change("first")
                self.run_folder()
                self.decide()
                for place in (self.folder, self.evidence):
                    shutil.copytree(place, self.pristine / place.name)
                for change in CHANGES:
                    with self.subTest(limit=limit, change=change):
                        self.restore()
                        self.change(change)
                        for _ in range(2):
                            self.run_folder(resume=True)
                        file = TARGET if change == "same" else None
                        expected = {f"{name} {each}": each for name in ("files", "docs") for each in (KEPT, TARGET)}
                        expected.update({f"files {TARGET}": file, f"docs {TARGET}": file})
                        self.assertEqual(self.shown(), dict.fromkeys(("verdict", "note", "bookmark"), expected))

    def write_marks(self, client: TestClient, run: str, change: Mapping[str, object]) -> None:
        with closing(sqlite3.connect(self.folder / RUN_CASE_DB_NAME)) as connection:
            case_id = connection.execute("SELECT case_id FROM case_record").fetchone()[0]
            targets = [{"target_type": row[0], "target_id": row[1]} for row in connection.execute("SELECT target_type, target_id FROM review_mark ORDER BY id")]
        answer = client.post("/api/case-db/review-batch", json={
            "database": str(self.folder / RUN_CASE_DB_NAME), "case_id": case_id, "run_id": run.rsplit("/", 1)[1], "targets": targets, **change,
        })
        self.assertEqual(answer.status_code, 200, answer.text[:300])

    def test_a_file_read_before_a_run_proves_only_the_evidence_of_the_last_run(self) -> None:
        self.run_folder()
        self.decide()
        self.forget_proofs()
        summary_path, print_path = (self.folder / f"rapidtriage-{name}.json" for name in ("run-summary", "run-fingerprint"))
        last = json.loads(print_path.read_text(encoding="utf-8"))
        for record in last["files"]:
            record["sha256"] = None

        def digests(fingerprint: str) -> list[bool]:
            """Which decided files get a digest when the last run that finished read evidence of this ``fingerprint``."""
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            summary["safety"]["input_fingerprint"] = {**last, "fingerprint": fingerprint}
            summary_path.write_text(json.dumps(summary), encoding="utf-8")
            print_path.write_text(json.dumps({**last, "fingerprint": fingerprint}), encoding="utf-8")
            other_writer = sqlite3.connect(self.folder / RUN_CASE_DB_NAME, timeout=0)
            reads = []

            def written_while_reading(_files: object) -> None:
                reads.append(True)
                with other_writer:
                    other_writer.execute("UPDATE review_mark SET updated_at = updated_at")

            files = import_evidence.EvidenceFiles()
            with closing(other_writer), mock.patch.object(import_evidence.EvidenceFiles, "_tick", written_while_reading):
                for _ in range(2):
                    self.assertEqual(keep_decision_proofs(self.folder, import_evidence.evidence_before_run(self.folder), files), "")
                read_before_import(self.folder, None, files)
                found = other_writer.execute("SELECT sha256 IS NOT NULL FROM file_record_proof ORDER BY file_record_id").fetchall()
            # WHY: evidence: a file of 50 GB takes minutes to read, so a run reads each file once.
            self.assertEqual(len(reads), sum(row[0] for row in found))
            return [bool(row[0]) for row in found]

        self.assertEqual(digests("of a run without a case DB"), [False, False])
        self.assertEqual(digests(last["fingerprint"]), [True, True])

    def ensure_without_reading(self) -> dict[str, object]:
        """``case-db/ensure`` with every decided file above the bytes one request may read."""
        with mock.patch("rapidtriage.core.case_db.database.run_import.DECISION_HASH_BYTES", 4):
            client, run = self.open()
            return client.post(f"{run}/case-db/ensure", json={}).json()["import_result"]

    def test_a_file_too_large_for_one_request_is_compared_by_the_next_run(self) -> None:
        everywhere = {f"{name} {file}": file for name in ("files", "docs") for file in (KEPT, TARGET)}
        # WHY: evidence: the fingerprint has no digest of a large file; a limit of 4 bytes makes these files large.
        with no_recorded_hashes(), mock.patch.dict(build_run_input_fingerprint.__kwdefaults__, {"max_content_hash_bytes": 4}):
            for other_file in (False, True):
                with self.subTest(evidence_changed=other_file):
                    shutil.rmtree(self.folder, ignore_errors=True)
                    self.change("first")
                    self.run_folder()
                    self.decide()
                    if other_file:
                        (self.evidence / "added.exe").write_bytes(b"MZ added")
                    self.run_folder(resume=True, case_db=False)
                    result = self.ensure_without_reading()
                    shown = self.shown()
                    self.assertEqual({Path(path).name for path in result["unread_files"]}, {KEPT, TARGET})
                    self.assertTrue(any(TARGET in message and "비교하지 않았습니다" in message for message in result["messages"]), result["messages"])
                    if other_file:
                        # WHY: evidence: with another file in the folder, only the digests tell whether these two are unchanged.
                        entries = [*result["review_marks"]["not_linked"], *result["bookmarks"]["not_moved"]]
                        self.assertEqual([entry["reason"] for entry in entries], [import_evidence.UNREAD_REASON] * 8)
                        self.assertEqual(shown, dict.fromkeys(("verdict", "note", "bookmark"), dict.fromkeys(everywhere)))
                        client, run = self.open()
                        manifest = client.get(f"{run}/submission-manifest").json()
                        self.assertEqual((manifest["items"], {item["reason"] for item in manifest["skipped"]}), ([], {"review-mark-evidence-unread", "reference-not-followed"}))
                        self.run_folder(resume=True)
                        shown = self.shown()
                    self.assertEqual(shown, dict.fromkeys(("verdict", "note", "bookmark"), everywhere))
                    self.change("same size")
                    self.run_folder(resume=True)
                    changed = {**everywhere, f"files {TARGET}": None, f"docs {TARGET}": None}
                    self.assertEqual(self.shown(), dict.fromkeys(("verdict", "note", "bookmark"), changed))

    def test_a_wrong_link_of_an_earlier_version_waits_until_its_file_is_read(self) -> None:
        for change in ("same size", "same"):
            with (
                self.subTest(change=change), no_recorded_hashes(),
                mock.patch.dict(build_run_input_fingerprint.__kwdefaults__, {"max_content_hash_bytes": 4}),
            ):
                shutil.rmtree(self.folder, ignore_errors=True)
                self.change("first")
                self.run_folder()
                self.decide()
                self.change(change)
                (self.evidence / "added.exe").write_bytes(change.encode())
                with mock.patch.object(import_evidence, "compare_files", return_value="same"), mock.patch.object(import_evidence.ImportEvidence, "same", return_value=True):
                    self.run_folder(resume=True)
                with closing(sqlite3.connect(self.folder / RUN_CASE_DB_NAME)) as connection, connection:
                    connection.execute("UPDATE evidence_row_link SET checked_at = NULL, unproven_at = NULL")
                    # WHY: provenance: the earlier version kept no digest with its import; the first one is of the file the verdict is on.
                    connection.execute("DELETE FROM file_record_proof WHERE file_record_id IN (SELECT id FROM file_record WHERE evidence_source_id > 1)")
                (self.evidence / "added.exe").write_bytes(b"another " + change.encode())
                self.run_folder(resume=True, case_db=False)
                marks = self.ensure_without_reading()["review_marks"]
                self.assertIn(("target.txt", "unread"), {(entry["title"], entry["evidence"]) for entry in marks["not_linked"]})
                self.assertIsNone(self.shown()["verdict"][f"files {TARGET}"])
                self.run_folder(resume=True)
                shown = self.shown()["verdict"]
                self.assertEqual((shown[f"files {KEPT}"], shown[f"files {TARGET}"]), (KEPT, TARGET if change == "same" else None))

    def test_rows_that_an_earlier_version_linked_to_another_content_are_undone(self) -> None:
        self.run_folder()
        self.decide()
        self.change("same size")
        with mock.patch.object(import_evidence.ImportEvidence, "same", return_value=True):
            self.run_folder(resume=True)
        with closing(sqlite3.connect(self.folder / RUN_CASE_DB_NAME)) as connection, connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM evidence_row_link").fetchone()[0], 4)
            for column in ("checked_at", "unproven_at"):
                connection.execute(f"ALTER TABLE evidence_row_link DROP COLUMN {column}")
        for place in (self.folder, self.evidence):
            shutil.copytree(place, self.pristine / place.name)
        for last, listed in itertools.product(("resume", "ensure", "tagged", "judged again"), (True, False)):
            with self.subTest(last=last, listed=listed):
                self.restore()
                # WHY: provenance: older versions recorded no fingerprint with an import.
                receipt = None if listed else lambda *_: None
                with mock.patch.object(import_evidence, "import_receipt", wraps=import_evidence.import_receipt, side_effect=receipt):
                    if last == "resume":
                        marks = self.run_folder(resume=True)["case_db"]["review_marks"]  # type: ignore[index]
                    else:
                        client, run = self.open()
                        if last in ("tagged", "judged again"):
                            # WHY: evidence: only a verdict is about the content of the row shown; a tag set later is not.
                            self.write_marks(client, run, {"add_tags": ["later"]} if last == "tagged" else {"status": "excluded"})
                        marks = (client.post(f"{run}/case-db/ensure", json={}).json()["import_result"] or {}).get("review_marks", {})
                lost = [] if last == "judged again" else [TARGET, TARGET]
                self.assertEqual([(entry["title"], entry["evidence"]) for entry in marks.get("not_linked", [])], [(name, "changed") for name in lost])
                shown = self.shown()["verdict"]
                self.assertEqual((shown[f"files {KEPT}"], shown[f"files {TARGET}"]), (KEPT, None if lost else TARGET))
        self.restore()
        self.run_folder(resume=True)
        summary = self.run_folder(resume=True)
        behind = summary["case_db"]["review_marks"]["still_not_linked"]  # type: ignore[index]
        self.assertEqual([entry["title"] for entry in behind], [TARGET, TARGET])
        client, run = self.open()
        case = client.post(f"{run}/case-db/ensure", json={}).json()
        self.assertEqual(client.post(f"{run}/case-report", json={}).status_code, 409)
        answer = client.post("/api/case-db/review-batch", json={
            "database": case["database"], "case_id": case["case_id"], "run_id": run.rsplit("/", 1)[1], "include_in_report": False,
            "targets": [{name: entry[name] for name in ("target_type", "target_id")} for entry in behind],
        })
        self.assertEqual(answer.status_code, 200, answer.text[:300])
        manifest = client.get(f"{run}/submission-manifest").json()
        self.assertNotIn("review-mark-row-not-found", {item["reason"] for item in manifest["skipped"]})

    def test_a_digest_counts_only_for_the_record_it_was_read_from(self) -> None:
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute(
                "CREATE TABLE file_record (id INTEGER PRIMARY KEY, case_id, evidence_source_id, path, normalized_path, size_bytes, hash_sha256, hash_sha1, hash_md5, "
                "modified_at, is_deleted)"
            )
            paths = ("C:/e/a.txt", "C:/e/a.zip::b.txt")
            evidence = [
                import_evidence.RunEvidence("d", files={import_evidence.normalize_path_for_db(path.partition("::")[0]): import_evidence._ListedFile(9, 7, digest) for path in paths})
                for digest in ("a" * 64, "b" * 64, "a" * 64)
            ]
            for source, listed in enumerate(evidence):
                for place, (path, own, deleted) in enumerate(((paths[0], None, 0), (paths[0], None, 1), (paths[1], None, 0), (paths[1], "c" * 64, 0))):
                    connection.execute(
                        "INSERT INTO file_record (id, evidence_source_id, path, normalized_path, size_bytes, hash_sha256, is_deleted) VALUES (?, ?, ?, ?, 9, ?, ?)",
                        (source * 10 + place, source, path, import_evidence.normalize_path_for_db(path), own, deleted),
                    )
                import_evidence.keep_file_proofs(connection, source, listed)
            for new, states in ((10, ["changed", "unproven", "unproven", "same"]), (20, ["same", "unproven", "same", "same"])):
                self.assertEqual([import_evidence.compare_files(connection, place, new + place) for place in range(4)], states)

    def test_a_bookmark_saved_after_a_run_without_a_case_db_stays(self) -> None:
        self.run_folder()
        self.change("other size")
        self.run_folder(resume=True, case_db=False)
        client, run = self.open()
        for name in ("files", "docs"):
            answer = client.post(f"{run}/bookmarks", json={"source": name, "pointer": "/candidates/1", "note": f"{name} {TARGET}"})
            self.assertEqual(answer.status_code, 200, answer.text[:300])
        everywhere = {f"{name} {TARGET}": TARGET for name in ("files", "docs")}
        for _ in range(3):
            self.run_folder(resume=True)
            self.assertEqual(self.shown()["bookmark"], everywhere)
        self.change("same size")
        self.run_folder(resume=True)
        self.assertEqual(self.shown()["bookmark"], dict.fromkeys(everywhere))

    def test_a_changed_file_does_not_reach_the_report_under_the_old_verdict(self) -> None:
        self.run_folder()
        self.decide()
        self.change("same size")
        self.run_folder(resume=True, case_db=False)
        self.run_folder(resume=True)
        client, run = self.open()
        manifest = client.get(f"{run}/submission-manifest").json()
        self.assertEqual({Path(item["evidence"]["path"]).name for item in manifest["items"]}, {KEPT})
        self.assertEqual({item["reason"] for item in manifest["skipped"] if item["note"].endswith(TARGET)}, {"review-mark-row-not-found", "reference-not-followed"})
        for deliverable in ("case-report", "reviewer-bundle"):
            answer = client.post(f"{run}/{deliverable}", json={})
            self.assertEqual(answer.status_code, 409, answer.text[:300])
            self.assertIn(f"files {TARGET}", answer.text)


if __name__ == "__main__":
    unittest.main()

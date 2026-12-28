"""A run folder that was copied, moved or renamed is still searched through its own case DB."""

from __future__ import annotations

import gc
import json
import os
import shutil
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.case_db import CaseDatabase, open_case_database
from rapidtriage.core.case_db.schema import DOCUMENT_TRIGRAM_TABLE
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run_summary_file import RUN_SUMMARY_NAME
from rapidtriage.core.search import load_run_summary, run_unified_search
from tests import no_browser  # noqa: F401

WORD = "계약서"


def remove_tree(folder: Path) -> None:
    """``rmtree`` that waits while Windows still counts a file as open."""
    deadline = time.monotonic() + 10
    while True:
        try:
            return shutil.rmtree(folder)
        except PermissionError:
            if time.monotonic() > deadline:
                raise
            gc.collect()
            time.sleep(0.1)


class MovedRunCase(unittest.TestCase):
    def setUp(self) -> None:
        # WHY: Windows counts the index of the evidence as open for a moment after the answer that read it.
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.source = self.base / "evidence"
        self.source.mkdir()
        for index in range(3):
            (self.source / f"memo{index}.txt").write_text(f"{WORD} {index}", encoding="utf-8")
        self.output = self.base / "made" / "case-7"
        run_triage_mode(self.source, mode="fraud", output_dir=self.output)
        self.store = RunJobStore()
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_DISABLE_AUTH": "1"}):
            self.client = TestClient(create_app(self.store), base_url="http://127.0.0.1:8765")
        self.addCleanup(self.client.close)

    def open(self, folder: Path) -> str:
        answer = self.client.post("/api/runs/import", json={"output_dir": str(folder)})
        self.assertEqual(answer.status_code, 201, answer.text)
        return f"/api/runs/{answer.json()['run_id']}"

    def search(self, url: str) -> tuple[str, int, list[str]]:
        found = self.client.get(f"{url}/search", params={"keyword": WORD, "source": "documents"}).json()
        return found["backend"], found["summary"]["match_count"], found["warnings"]

    def mark(self, url: str) -> None:
        handle = self.client.post(f"{url}/case-db/ensure", json={}).json()
        answer = self.client.post(
            "/api/case-db/review-batch",
            json={
                "database": handle["database"], "case_id": handle["case_id"], "run_id": url.rpartition("/")[2], "note": "판정 메모",
                "targets": [{"collection": "files", "locator": "/candidates/1"}], "status": "relevant", "include_in_report": True,
            },
        )
        self.assertEqual(answer.status_code, 200, answer.text)

    def sources(self, folder: Path) -> int:
        with closing(sqlite3.connect(folder / "rapidtriage-case.db")) as connection:
            return connection.execute("SELECT COUNT(*) FROM evidence_source").fetchone()[0]


class MovedRunSearchTests(MovedRunCase):
    def test_copies_moves_and_new_names_without_the_evidence(self) -> None:
        self.mark(self.open(self.output))
        with closing(sqlite3.connect(self.output / "rapidtriage-case.db")) as connection:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        same_name, renamed = self.base / "elsewhere" / "case-7", self.base / "elsewhere" / "다른 이름"
        shutil.copytree(self.output, same_name)
        shutil.copytree(self.output, renamed)
        moved_twice = self.base / "again" / "third"
        shutil.copytree(renamed, moved_twice)
        shutil.rmtree(self.source)
        shutil.rmtree(self.output)

        for folder in (same_name, renamed, moved_twice):
            with self.subTest(folder=folder.name):
                url = self.open(folder)
                self.assertEqual(self.search(url), ("fts", 3, []))
                self.assertEqual(run_unified_search(folder, [WORD], sources=["documents"])["backend"], "fts")
                self.assertFalse(self.client.post(f"{url}/case-db/ensure", json={}).json()["imported"])
                self.assertEqual(self.sources(folder), 1)
                marks = self.client.get(f"{url}/review-map").json()["marks"]
                self.assertEqual([(mark["locator"], mark["note"]) for mark in marks], [("/candidates/1", "판정 메모")])

    def test_a_folder_made_on_windows(self) -> None:
        folder = self.base / "from-windows"
        shutil.copytree(self.output, folder)
        old, new = "D:\\분석\\case-7", str(self.output)

        def windows(value: object) -> object:
            if isinstance(value, dict):
                return {key: windows(item) for key, item in value.items()}
            if isinstance(value, str) and value.startswith(new):
                return old + value[len(new):].replace("/", "\\")
            return value

        summary = json.loads((folder / RUN_SUMMARY_NAME).read_text(encoding="utf-8"))
        summary.update(output_dir=old, outputs=windows(summary["outputs"]))
        (folder / RUN_SUMMARY_NAME).write_text(json.dumps(summary), encoding="utf-8")
        with closing(sqlite3.connect(folder / "rapidtriage-case.db")) as connection:
            connection.execute("DROP TRIGGER IF EXISTS audit_event_no_update")
            for (name,) in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_event'"
            ).fetchall():
                connection.execute(f'DROP TRIGGER "{name}"')
            row_id, params = connection.execute("SELECT id, params_json FROM audit_event WHERE action = 'run.imported'").fetchone()
            connection.execute("UPDATE audit_event SET params_json = ? WHERE id = ?", (json.dumps(windows(json.loads(params))), row_id))
            connection.commit()
        shutil.rmtree(self.source)

        self.assertEqual(self.search(self.open(folder)), ("fts", 3, []))

    def test_a_resume_in_a_moved_folder_keeps_the_verdicts(self) -> None:
        self.mark(self.open(self.output))
        folder = self.base / "renamed"
        self.output.rename(folder)

        summary = run_triage_mode(self.source, mode="fraud", output_dir=folder, resume=True)

        self.assertEqual(summary["case_db"]["status"], "completed", summary["case_db"])
        url = self.open(folder)
        self.assertEqual(self.search(url), ("fts", 3, []))
        self.assertEqual([mark["locator"] for mark in self.client.get(f"{url}/review-map").json()["marks"]], ["/candidates/1"])

    def test_a_resume_that_did_not_write_the_case_db_of_a_moved_folder_leaves_the_way_to_the_verdicts(self) -> None:
        self.mark(self.open(self.output))
        folder = self.base / "renamed"
        self.output.rename(folder)

        with mock.patch.object(CaseDatabase, "atomic_run_import", side_effect=OSError("synthetic: disk full")):
            failed = run_triage_mode(self.source, mode="fraud", output_dir=folder, resume=True)
        self.assertEqual(failed["case_db"]["status"], "failed")
        run_triage_mode(self.source, mode="fraud", output_dir=folder, resume=True, case_db=False)
        for finish in (False, True):
            if finish:
                run_triage_mode(self.source, mode="fraud", output_dir=folder, resume=True)
            url = self.open(folder)
            # WHY: evidence: the outputs are not the imported ones, so the verdict gets its place with the import of these.
            self.assertEqual(self.client.post(f"{url}/case-db/ensure", json={}).status_code, 200)
            marks = self.client.get(f"{url}/review-map").json()["marks"]
            self.assertEqual([mark["locator"] for mark in marks], ["/candidates/1"], finish)

    def test_a_case_id_with_a_space_is_imported_once(self) -> None:
        url = self.open(self.output)
        answers = [self.client.post(f"{url}/case-db/ensure", json={"case_id": "CASE 01"}).json() for _ in range(2)]
        self.assertEqual([(answer["case_id"], answer["imported"]) for answer in answers], [("CASE-01", True), ("CASE-01", False)])

    def test_a_case_id_stored_like_that_of_another_case_is_refused(self) -> None:
        url = self.open(self.output)
        self.client.post(f"{url}/case-db/ensure", json={"case_id": "CASE 01"})

        refused = self.client.post(f"{url}/case-db/ensure", json={"case_id": "CASE#01"})

        self.assertEqual(refused.status_code, 400, refused.text)
        self.assertIn("이미 있는 사건 'CASE 01'", refused.json()["detail"])
        self.assertFalse(self.client.post(f"{url}/case-db/ensure", json={"case_id": "CASE-01"}).json()["imported"])

    def test_a_search_without_index_and_evidence_says_what_it_did_not_read(self) -> None:
        for path in self.output.glob("rapidtriage-case.db*"):
            path.unlink()
        url = self.open(self.output)
        self.assertEqual(self.search(url), ("scan", 3, []))
        shutil.rmtree(self.source)

        backend, count, warnings = self.search(url)

        self.assertEqual((backend, count), ("scan", 0))
        self.assertIn("문서 3건은 원본을 읽지 못해", " ".join(warnings))


class OneRunInTwoImportsTests(MovedRunCase):
    """Earlier versions imported a moved run again, and a resume whose outputs changed is imported next to the first."""

    def locators(self, url: str) -> list[str]:
        return [mark["locator"] for mark in self.client.get(f"{url}/review-map").json()["marks"]]

    def renamed_and_opened_by_an_earlier_version(self) -> tuple[Path, str]:
        """The marked run under a new name, with the empty case an earlier version made for that name."""
        self.mark(self.open(self.output))
        folder = self.base / "renamed"
        self.output.rename(folder)
        url = self.open(folder)
        empty = f"run-{url.rpartition('/')[2]}"
        open_case_database(folder / "rapidtriage-case.db").import_run_output(load_run_summary(folder), case_id=empty, hash_files=False)
        return folder, url

    def test_the_case_with_the_verdicts_comes_before_an_empty_one(self) -> None:
        folder, url = self.renamed_and_opened_by_an_earlier_version()

        self.assertEqual(self.locators(url), ["/candidates/1"])
        self.assertFalse(self.client.post(f"{url}/case-db/ensure", json={}).json()["imported"])
        self.assertEqual(self.sources(folder), 2)
        self.mark(url)
        self.assertIn("판정 메모", self.client.post(f"{url}/case-report", json={}).json()["markdown"])

        run_triage_mode(self.source, mode="fraud", output_dir=folder, resume=True)

        self.assertEqual(self.locators(self.open(folder)), ["/candidates/1"])

    def test_verdicts_made_in_the_second_case_are_not_hidden(self) -> None:
        folder = self.base / "renamed"
        self.output.rename(folder)
        url = self.open(folder)
        second = f"run-{url.rpartition('/')[2]}"
        database = open_case_database(folder / "rapidtriage-case.db")
        database.import_run_output(load_run_summary(folder), case_id=second, hash_files=False)
        row = 3 + 2
        database.mark_review(case_id=second, target_type="file_record", target_id=str(row), status="relevant")

        self.assertEqual(self.locators(url), ["/candidates/1"])

    def resume_with_other_rows(self, folder: Path) -> tuple[CaseDatabase, str]:
        with mock.patch("rapidtriage.core.run.persist._same_indexed_rows", return_value=False):
            record = run_triage_mode(self.source, mode="fraud", output_dir=folder, resume=True)["case_db"]
        self.assertEqual((record["status"], self.sources(folder)), ("completed", 2), record)
        return open_case_database(folder / "rapidtriage-case.db"), str(record["case_id"])

    def found(self, database: CaseDatabase, case_id: str, **conditions: object) -> list[tuple[str, str]]:
        matches = database.search_case(case_id=case_id, keywords=[WORD, "memo"], **conditions)["matches"]
        return sorted((str(match["source"]), str(match["review"]["status"])) for match in matches)

    def test_a_resume_with_other_rows_shows_each_row_once(self) -> None:
        self.mark(self.open(self.output))
        before = self.found(open_case_database(self.output / "rapidtriage-case.db"), "run-case-7")
        folder = self.base / "renamed"
        self.output.rename(folder)

        database, case_id = self.resume_with_other_rows(folder)

        self.assertEqual(self.found(database, case_id), before)
        self.assertEqual(self.found(database, case_id, review_status="relevant"), [("files", "relevant")])
        with closing(sqlite3.connect(database.path)) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM file_record").fetchone()[0], 6)
            connection.execute("DELETE FROM proven_row_link")
            connection.commit()
        # WHY: evidence: without the proven link the verdict is one on earlier results; the search says so and the list holds it.
        answer = database.search_case(case_id=case_id, keywords=[WORD, "memo"], review_status="relevant")
        self.assertEqual(answer["matches"], [])
        self.assertTrue(any("판정 1건" in warning for warning in answer["warnings"]), answer["warnings"])
        url = self.open(folder)
        self.assertEqual([entry["source"] for entry in self.client.get(f"{url}/earlier-decisions").json()["entries"]], ["mark"])

    def test_a_text_the_later_import_lost_is_still_found(self) -> None:
        def lose_a_text(connection: sqlite3.Connection, _previous: int, current: int) -> bool:
            connection.execute(
                "UPDATE indexed_document SET body = '' WHERE id = (SELECT MAX(id) FROM indexed_document WHERE evidence_source_id = ?)",
                (current,),
            )
            for table in ("indexed_document_fts", DOCUMENT_TRIGRAM_TABLE):
                connection.execute(f"INSERT INTO {table}({table}) VALUES ('rebuild')")
            return False

        with mock.patch("rapidtriage.core.run.persist._same_indexed_rows", side_effect=lose_a_text):
            record = run_triage_mode(self.source, mode="fraud", output_dir=self.output, resume=True)["case_db"]
        self.assertEqual((record["status"], self.sources(self.output)), ("completed", 2), record)
        database, case_id = open_case_database(self.output / "rapidtriage-case.db"), str(record["case_id"])

        texts = database.search_case(case_id=case_id, keywords=[WORD], sources=["documents"])["matches"]
        self.assertEqual(sorted(match["title"] for match in texts), ["memo0.txt", "memo1.txt", "memo2.txt"])
        found = [source for source, _status in self.found(database, case_id)]
        self.assertEqual((found.count("documents"), found.count("files")), (4, 3))


class MovedSearchIndexTests(MovedRunCase):
    def status(self, url: str) -> tuple[str, object]:
        answer = self.client.get(f"{url}/search/index").json()
        return answer["status"], answer.get("stale_reasons")

    def test_the_index_of_a_copy_is_not_called_outdated_until_an_output_changes(self) -> None:
        url = self.open(self.output)
        self.assertEqual(self.client.post(f"{url}/search/index/build", json={}).status_code, 202)
        deadline = time.monotonic() + 60
        while self.status(url)[0] in {"none", "building"} and time.monotonic() < deadline:
            time.sleep(0.1)
        built = self.status(url)
        self.assertEqual(built[0], "ready")
        folder = self.base / "elsewhere" / "copy"
        shutil.copytree(self.output, folder)
        remove_tree(self.output)
        shutil.rmtree(self.source)
        copy = self.open(folder)
        self.assertEqual(self.status(copy), built)
        self.assertEqual(self.client.post(f"{copy}/search/query", json={"q": WORD}).json()["page"]["total"], 3)

        docs = folder / "rapidtriage-docs.json"
        docs.write_text(docs.read_text(encoding="utf-8") + "\n", encoding="utf-8")

        self.assertEqual(self.status(copy)[0], "stale")


class OtherRunsStayApartTests(MovedRunCase):
    """The same relative file names are no proof: every run has them."""

    def second_run(self, source: Path) -> dict[str, object]:
        return run_triage_mode(source, mode="fraud", output_dir=self.base / "other" / "case-7")

    def test_a_run_of_other_evidence_in_the_same_database_is_not_taken_for_the_moved_one(self) -> None:
        other = self.base / "evidence-2"
        other.mkdir()
        (other / "x.txt").write_text("견적서", encoding="utf-8")
        for source in (other, self.source):
            with self.subTest(source=source.name):
                summary = self.second_run(source)
                open_case_database(self.output / "rapidtriage-case.db").import_run_output(summary, case_id="other", hash_files=False)
                folder = self.base / f"copy-{source.name}"
                shutil.copytree(self.output, folder)
                self.assertEqual(self.search(self.open(folder)), ("fts", 3, []))
                shutil.rmtree(self.base / "other")

    def test_an_import_into_another_case_is_not_the_import_of_this_one(self) -> None:
        other = self.second_run(self.source)
        shared = self.base / "made" / "shared.db"
        database = CaseDatabase(shared)
        database.import_run_output(json.loads((self.output / RUN_SUMMARY_NAME).read_text(encoding="utf-8")), case_id="a", hash_files=False)
        database.import_run_output(other, case_id="b", hash_files=False)
        url = self.open(self.output)
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_CASE_DB_ROOTS": str(self.base)}):
            for case_id, imported in (("a", False), ("b", True), ("b", False)):
                answer = self.client.post(f"{url}/case-db/ensure", json={"database": str(shared), "case_id": case_id})
                self.assertEqual((answer.status_code, answer.json().get("imported")), (200, imported), (case_id, answer.text))
            moved = self.base / "moved"
            shutil.copytree(self.output, moved)
            answer = self.client.post(f"{self.open(moved)}/case-db/ensure", json={"database": str(shared), "case_id": "a"})
            self.assertIs(answer.json()["imported"], False)


if __name__ == "__main__":
    unittest.main()

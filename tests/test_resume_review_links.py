"""An older case DB is brought up to date, and a resumed run writes its outputs anew: no review decision may lose its row."""

from __future__ import annotations

import itertools
import json
import shlex
import shutil
import tempfile
import time
import unittest
import zlib
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from unittest import mock

from rapidtriage.cli import main as cli_main
from rapidtriage.core import case
from rapidtriage.core.artifact_profiles import expand_profile, hoist_constant_blocks
from rapidtriage.core.case_db import CaseDatabase, row_links, run_search_rows
from rapidtriage.core.case_db.audit_trail.audit_chain import build_audit_integrity_chain
from rapidtriage.core.case_db.helpers import SHARED_DETAILS_KEY
from rapidtriage.core.case_db.import_evidence import RunEvidence, _ListedFile
from rapidtriage.core.case_db.run_locator import RunLocatorIndex
from rapidtriage.core.case_db.schema import encode_artifact_data
from rapidtriage.core.evidence_text import json_text, path_key
from rapidtriage.core.review_carryover import carry_review_decisions, resume_bookmarks
from rapidtriage.core.run.persist import (
    CASE_DB_FILE_NAME,
    _relink_bookmarks,
    build_run_case_db,
    run_case_id,
)
from rapidtriage.core.run.steps import apply_case_db_warnings
from rapidtriage.core.search import run_unified_search
from rapidtriage.core.submission import verify_reference_row
from rapidtriage.core.timeline.artifact_events import iter_artifact_events
from rapidtriage.core.timeline.builder import TimelineBuilder
from rapidtriage.core.timeline.stats import TimelineStats
from tests.test_invalid_unicode_names import DOCX, NAMES, PAIR

_real_output_rows = run_search_rows._output_rows
_real_relink = _relink_bookmarks


def stopped_in_the_timeline(outputs: Mapping[str, object], name: str, member: str) -> Iterator[Mapping[str, object]]:
    for position, row in enumerate(_real_output_rows(outputs, name, member)):
        if name == "timeline" and position == 1:
            raise KeyboardInterrupt
        yield row


class ResumeReviewLinkTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.output_dir = Path(folder.name).resolve() / "run"
        self.output_dir.mkdir()
        self.outputs = {
            "files": str(self.output_dir / "files.json"),
            "timeline": str(self.output_dir / "timeline.json"),
            "artifacts_browser": str(self.output_dir / "browser.json"),
        }
        self.files = [{"path": f"C:/{name}.txt", "name": f"{name}.txt", "size": 5} for name in "abcd"]
        self.events = [
            {"timestamp": f"2024-05-0{day}T00:00:00Z", "event_type": "login", "path": "C:/x", "summary": f"day {day}", "details": {"account": f"user{day}"}}
            for day in (1, 2, 3)
        ]
        self.visits = [
            {"artifact_type": "browser-history", "path": "C:/History", "details": {"title": "공유제목단어", "url": f"https://e.test/{n}"}} for n in range(3)
        ]
        self.more: dict[str, dict[str, object]] = {}
        self.last_run: RunEvidence | None = None
        self.database = CaseDatabase(self.output_dir / CASE_DB_FILE_NAME)
        self.case_id = run_case_id(self.output_dir)

    def persist(self, **options: object) -> dict[str, object]:
        with mock.patch.object(resume_bookmarks, "load_source_payload", read_rows):
            options.setdefault("saved_bookmarks", resume_bookmarks.bookmarks_before_run(self.output_dir))
            # WHY: evidence: the size stands for the content of these files.
            listed = {path_key(str(row["path"])): _ListedFile(row["size"], None, case.source_row_sha256(row["size"])) for row in self.files}  # type: ignore[union-attr, arg-type]
            options["evidence"] = RunEvidence("same" if options.pop("same_evidence", True) else f"other {time.time_ns()}", files=listed)
            options.setdefault("evidence_before", (self.last_run,) * 2 if self.last_run is not None else ())
            self.last_run = options["evidence"]  # type: ignore[assignment]
            return self._persist(**options)

    def _persist(self, **options: object) -> dict[str, object]:
        rows, profiles = hoist_constant_blocks(json.loads(json.dumps(self.visits)))
        for name, payload in (
            ("files", {"command": "files", "candidates": self.files}),
            ("timeline", {"command": "timeline", "events": self.events}),
            ("artifacts_browser", {"command": "artifacts", "artifacts": rows, "artifact_type_profiles": profiles}),
            *self.more.items(),
        ):
            Path(self.outputs[name]).write_text(json.dumps(payload), encoding="utf-8")
        record = build_run_case_db(self.output_dir, self.outputs, root="C:/", **options)
        summary = {"root": "C:/", "output_dir": str(self.output_dir), "outputs": self.outputs, "case_db": record}
        (self.output_dir / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
        self.assertEqual(record["status"], "completed", record.get("error"))
        return record

    def make_old_import(self, *, row_digests: bool = True) -> None:
        """The case DB as a version before import revisions wrote it; still older ones kept no digest of a whole row."""
        with self.database.connect() as connection:
            connection.execute("DELETE FROM schema_info WHERE key LIKE 'import_revision:%' OR key LIKE 'run_rows_sha256:%'")
            for table in ("file_row_index_1", "event_row_index_1", "event_row_chunk_1"):
                connection.execute(f"DROP TABLE {table}")
            for row_id, stored, _compressed in list(run_search_rows._stored_artifacts(connection, 1)):
                self.assertTrue(stored.pop(SHARED_DETAILS_KEY))
                if not row_digests:
                    self.assertTrue(stored.pop("indexed_row_sha256"))
                stub, blob, codec = encode_artifact_data(json_text(stored, sort_keys=True), locator=stored["source_locator"])
                connection.execute("UPDATE artifact SET data_json = ?, data_blob = ?, data_codec = ? WHERE id = ?", (stub, blob, codec, row_id))

    def mark(self, collection: str, locator: str, kind: str = "") -> tuple[str, str]:
        with self.database.connect() as connection:
            target = RunLocatorIndex(connection, self.case_id, self.outputs).resolve(collection, locator, kind)
        assert target is not None
        for status in ("needs-review", "relevant"):
            self.database.mark_review(
                case_id=self.case_id, target_type=target[0], target_id=target[1], status=status, note="메모", tags=["t"], include_in_report=True
            )
        return target

    def row_of(self, target: tuple[str, str]) -> object:
        """The output row the console shows a mark on."""
        with self.database.connect() as connection:
            index = RunLocatorIndex(connection, self.case_id, self.outputs)
            location = index.locate(*target)
            if location is None:
                return None
            self.assertEqual(index.resolve(location["collection"], location["locator"], location["kind"]), target)
        rows = {"files": self.files, "timeline": self.events, "artifacts": self.visits}[location["collection"]]
        return rows[int(location["locator"].rsplit("/", 1)[1])]

    def decisions(self) -> list[object]:
        with self.database.connect() as connection:
            tables = ("review_mark", "review_mark_history")
            return [[tuple(row) for row in connection.execute(f"SELECT * FROM {table} ORDER BY id")] for table in tables]

    def audit_chain(self) -> list[str]:
        with self.database.connect() as connection:
            return [event["event_hash"] for event in build_audit_integrity_chain(connection, self.case_id)["events"]]

    def found(self, keyword: str) -> int:
        summary = {"root": "C:/", "outputs": {**self.outputs, "case_db": str(self.database.path)}}
        result = run_unified_search(summary, [keyword], include_ocr=False)
        self.assertEqual(result["backend"], "fts")
        return len(result["matches"])

    def test_an_old_import_is_upgraded_in_place(self) -> None:
        for how in ("rebuild", "resume"):
            with self.subTest(how=how):
                self.setUp()
                self.persist()
                self.make_old_import()
                targets = [self.mark("files", "/candidates/2"), self.mark("timeline", "/events/1"), self.mark("artifacts", "/artifacts/1", "browser")]
                rows, decisions, chain = [self.row_of(target) for target in targets], self.decisions(), self.audit_chain()
                self.assertEqual(rows, [self.files[2], self.events[1], self.visits[1]])

                def upgrade(how: str = how) -> None:
                    if how == "rebuild":
                        self.assertEqual(self.database.rebuild_search_indexes(self.case_id)["status"], "rebuilt")
                    else:
                        self.assertTrue(self.persist()["reused"])

                with mock.patch.object(run_search_rows, "_output_rows", stopped_in_the_timeline), self.assertRaises(KeyboardInterrupt):
                    upgrade()
                self.assertEqual(self.found("day"), 3)
                for _ in range(2):
                    upgrade()
                    self.assertEqual(self.found("공유제목단어"), 3)
                    self.assertEqual([self.row_of(target) for target in targets], rows)
                    self.assertEqual(self.decisions(), decisions)
                    self.assertEqual(self.audit_chain()[: len(chain)], chain)
                    with self.database.connect() as connection:
                        self.assertEqual(connection.execute("SELECT COUNT(*) FROM evidence_source").fetchone()[0], 1)

    def test_an_undo_does_not_confirm_a_verdict_on_other_evidence(self) -> None:
        def write(status: str | None, undo: int | None = None, **fields: object) -> int:
            place = {"target_type": target[0], "target_id": target[1], **({"undo_of_version": undo} if undo else {})}
            with mock.patch("rapidtriage.core.case_db.database.review_marks.now_iso", return_value=f"2999-01-01T00:00:{next(clock):02d}+00:00"):
                return self.database.mark_reviews_batch(case_id=self.case_id, targets=[place], status=status, reviewer="kim", keep_tags=True, **fields)["marks"][0]["version"]  # type: ignore[arg-type, index]

        def confirmed() -> bool:
            with self.database.connect() as connection:
                unproven = row_links.RowLinks(connection).unproven(self.case_id, *target)
                # WHY: provenance: the check of an earlier link asks for the import the verdict was given on, by the same time.
                self.assertEqual(row_links._import_decided_on(connection, self.case_id, *target, 1) == 1, unproven)
                return not unproven

        for first in ("relevant", "excluded"):
            with self.subTest(first=first):
                self.setUp()
                clock = itertools.count(1)
                self.persist()
                target = self.mark("files", "/candidates/0")
                write(first)
                self.files = self.files[::-1]
                self.persist(same_evidence=False)
                with self.database.connect() as connection:
                    # WHY: provenance: carried over at a time between the verdict and what the examiner does next.
                    connection.execute("UPDATE evidence_row_link SET unproven_at = '2999-01-01T00:00:10+00:00'")
                    connection.execute("UPDATE evidence_source SET added_at = '2999-01-01T00:00:10+00:00' WHERE id > 1")
                clock = itertools.count(11)
                self.assertFalse(confirmed())
                write(None, tags=["later"])
                self.assertFalse(confirmed())
                other = write("needs-review")
                self.assertTrue(confirmed())
                write(first, undo=other)
                self.assertFalse(confirmed())
                repeated = write(first)
                self.assertTrue(confirmed())
                write(first, undo=repeated)
                self.assertFalse(confirmed())

    def test_the_number_of_a_copy_is_not_evidence(self) -> None:
        """Evidence copied to its place again keeps its verdicts and bookmarks; another content of the same size does not."""
        parts = ("", "/details", "/details/source_profile", "/details/sqlite_snapshot_provenance")

        def database(copy: int, content: str) -> dict[str, object]:
            file = {"path": "C:/msgstore.db", "sha256": content * 64, "st_size": 4096, "st_mtime_ns": 17, "st_dev": copy, "st_ino": copy, "st_ctime_ns": copy}
            details = {"source_hashes": {"sha256": content * 64}, "source_profile": {"user": "kim"}, "sqlite_snapshot_provenance": {"files": [file]}}
            return {"artifact_type": "mobile-chat-database", "path": "C:/msgstore.db", "details": details, "artifact_record": {"artifact_id": f"artifact-{copy}"}}

        for changed, same_evidence in ((False, True), (False, False), (True, False)):
            with self.subTest(changed=changed, same_evidence=same_evidence):
                self.setUp()
                self.files = [{"path": "C:/msgstore.db", "name": "msgstore.db", "size": 5}]
                self.visits = [database(1, "a")]
                self.persist()
                target = self.mark("artifacts", "/artifacts/0", "browser")
                self.bookmark(*(("artifacts_browser", f"/artifacts/0{part}") for part in parts))
                self.visits = [database(2, "b" if changed else "a")]
                if changed:
                    self.files = [{**self.files[0], "size": 6}]
                with mock.patch.object(resume_bookmarks, "load_source_payload", read_rows):
                    record = self.persist(same_evidence=same_evidence)
                self.assertEqual(self.row_of(target), None if changed else self.visits[0])
                self.assertEqual(len(record["bookmarks"]["not_moved"]), len(parts) if changed else 0)  # type: ignore[index]

    def test_a_row_about_a_folder_follows_while_every_file_below_it_is_unchanged(self) -> None:
        for added, followed in (("C:/other.txt", True), ("C:/Users/kim/new.txt", False)):
            with self.subTest(added=added):
                self.setUp()
                self.files = [{"path": f"C:/Users/kim/{name}.txt", "name": f"{name}.txt", "size": 5} for name in "ab"]
                self.visits = [{"artifact_type": "windows-user-profile", "path": "C:/Users/kim", "details": {"sid": "S-1-5-21-7"}}]
                self.persist()
                target = self.mark("artifacts", "/artifacts/0", "browser")
                self.files = [*self.files, {"path": added, "name": "new.txt", "size": 5}]
                # WHY: evidence: a newer version of the program records one more value of the same folder.
                self.visits = [{**self.visits[0], "details": {"sid": "S-1-5-21-7", "state": 0}}]
                self.persist(same_evidence=False)
                self.assertEqual(self.row_of(target), self.visits[0] if followed else None)

    def test_an_upgrade_refuses_outputs_that_are_not_the_imported_ones(self) -> None:
        self.persist()
        self.make_old_import()
        self.events.reverse()
        Path(self.outputs["timeline"]).write_text(json.dumps({"events": self.events}), encoding="utf-8")
        rebuilt = self.database.rebuild_search_indexes(self.case_id)
        self.assertEqual(rebuilt["status"], "partial")
        search = self.database.search_case(case_id=self.case_id, keywords=["공유제목단어"])
        self.assertIn("--rebuild-search-indexes", search["warnings"][0])
        self.assertFalse(search["reportability_decision"]["ready_for_absence_claim"])
        self.assertIn("timeline", rebuilt["actions"][-1]["error"])
        with self.database.connect() as connection:
            self.assertEqual(run_search_rows.import_revision(connection, 1), 1)

    def test_marks_and_bookmarks_follow_rows_a_resume_moved(self) -> None:
        self.persist()
        targets = [self.mark("files", "/candidates/2"), self.mark("timeline", "/events/1"), self.mark("artifacts", "/artifacts/1", "browser")]
        case_json = self.output_dir / "rapidtriage-case.json"
        with mock.patch.object(case, "load_source_payload", lambda path: json.loads(path.read_text(encoding="utf-8"))):
            for name, pointer in (("files", "/candidates/3"), ("timeline", "/events/2")):
                case.save_case_payload(
                    case_json,
                    case.create_or_update_case_payload(
                        case_json, source_path=Path(self.outputs[name]), source_pointer=pointer, note="북마크", review_status="relevant", include_in_report=True
                    ),
                )
        before = json.loads(case_json.read_text(encoding="utf-8"))["bookmarks"]
        decisions, chain = self.decisions(), self.audit_chain()
        self.files = [{**row, "size": 6} for row in self.files[1:]]
        self.events = [
            {"timestamp": "2023-01-01T00:00:00Z", "event_type": "login", "path": "C:/x", "summary": "new", "details": {}},
            *({**row, "summary": f"로그온 {row['summary']}"} for row in self.events),
        ]
        with mock.patch("rapidtriage.core.review_carryover.resume_bookmarks.load_source_payload", lambda path: json.loads(path.read_text(encoding="utf-8"))):
            record = self.persist()
        self.assertEqual(record["review_marks"], {"linked": 3, "not_linked": []})
        self.assertEqual([self.row_of(target) for target in targets], [self.files[1], self.events[2], self.visits[1]])
        self.assertEqual(self.decisions(), decisions)
        self.assertEqual(self.audit_chain()[: len(chain)], chain)
        after = json.loads(case_json.read_text(encoding="utf-8"))["bookmarks"]
        self.assertEqual([item["reference"]["pointer"] for item in after], ["/candidates/2", "/events/3"])
        self.assertEqual([self.files[2]["path"], self.events[3]["details"]["account"]], ["C:/d.txt", "user3"])
        for old, new in zip(before, after, strict=True):
            kept = ("bookmark_id", "created_at", "updated_at", "review", "tags", "note")
            self.assertEqual([new[key] for key in kept], [old[key] for key in kept])
            self.assertEqual(new["review_history"][:-1], old["review_history"])

        found = self.database.search_case(case_id=self.case_id, keywords=["로그온 day 2"])["matches"]
        self.assertEqual([(match["target_id"], match["review"]["status"]) for match in found], [(targets[1][1], "relevant")])
        self.assertEqual(self.found("user2"), 1)
        self.persist()
        self.assertEqual([self.row_of(target) for target in targets], [self.files[1], self.events[2], self.visits[1]])

    def reread(self, urls: list[int]) -> None:
        """The visits as a later parser version writes them: with one more field."""
        self.visits = [
            {"artifact_type": "browser-history", "path": "C:/History", "details": {"title": "공유제목단어", "url": f"https://e.test/{n}", "visit_order": n + 1}}
            for n in urls
        ]

    def test_marks_follow_rows_a_later_parser_reads_differently(self) -> None:
        self.persist()
        target = self.mark("artifacts", "/artifacts/1", "browser")
        self.reread([0, 1, 2])
        self.assertEqual(self.persist()["review_marks"], {"linked": 1, "not_linked": []})
        self.assertEqual(self.row_of(target), self.visits[1])

    def bookmark(self, *places: tuple[str, str]) -> None:
        case_json = self.output_dir / "rapidtriage-case.json"
        with mock.patch.object(case, "load_source_payload", read_rows):
            for name, pointer in places:
                case.save_case_payload(case_json, case.create_or_update_case_payload(case_json, source_path=Path(self.outputs[name]), source_pointer=pointer, note="n"))

    def resumed_bookmarks(self) -> tuple[list[str], dict[str, str]]:
        """Where the bookmarks stand after a resume, and why the others were not followed."""
        with mock.patch("rapidtriage.core.review_carryover.resume_bookmarks.load_source_payload", read_rows):
            record = self.persist()
        reasons = {entry["from"]: entry["reason"] for entry in record.get("bookmarks", {}).get("not_moved", [])}
        return [item["reference"]["pointer"] for item in read_json(self.output_dir / "rapidtriage-case.json")["bookmarks"]], reasons

    def use_earlier_result(self) -> None:
        """Visits that share one nested payload, read by one of the two decoding engines."""
        for number, visit in enumerate(self.visits):
            visit["details"].update({"native_evtx_engine": "python", "source_profile": {"user": "kim"}, "visit": {"order": number}})
        self.persist()

    def written_now(self, visits: list[dict[str, object]]) -> list[dict[str, object]]:
        """The same evidence values from the other engine."""
        return [{**row, "details": {**row["details"], "native_evtx_engine": "rust"}} for row in visits]  # type: ignore[dict-item]

    def test_a_bookmark_inside_a_row_follows_its_row(self) -> None:
        parts = ("", "/visit", "/source_profile")
        for how in ("equal", "other engine", "moved", "other engine and moved"):
            with self.subTest(how):
                self.setUp()
                self.use_earlier_result()
                self.bookmark(*(("artifacts_browser", f"/artifacts/1/details{below}") for below in parts))
                if "other engine" in how:
                    self.visits = self.written_now(self.visits)
                if "moved" in how:
                    self.visits = [self.visits[2], self.visits[0], self.visits[1]]
                place = 2 if "moved" in how else 1
                expected = [f"/artifacts/{place}/details{below}" for below in parts]
                self.assertEqual(self.resumed_bookmarks(), (expected, {}))
                self.assertEqual(self.resumed_bookmarks(), (expected, {}))
                # WHY: provenance: a value a later parser adds to the row leaves the object below it as it was reviewed.
                self.visits = [{**row, "details": {**row["details"], "typed_count": 4}} for row in self.visits]  # type: ignore[dict-item]
                pointers, reasons = self.resumed_bookmarks()
                self.assertEqual((pointers, reasons), (expected, {expected[0]: resume_bookmarks._NESTED_CHANGED}))

    def test_a_bookmark_inside_a_row_stays_when_its_content_is_not_there(self) -> None:
        self.use_earlier_result()
        places = ["/artifacts/0/details", "/artifacts/1/details/visit", "/artifacts/2/details/source_profile"]
        self.bookmark(*(("artifacts_browser", place) for place in places))
        self.visits = self.written_now(self.visits)
        self.visits[0]["details"]["typed_count"] = 4  # type: ignore[index]
        del self.visits[1]["details"]["visit"]  # type: ignore[union-attr]
        pointers, reasons = self.resumed_bookmarks()
        self.assertEqual(pointers, places)
        self.assertEqual(reasons, {places[0]: resume_bookmarks._NESTED_CHANGED, places[1]: resume_bookmarks._NESTED_GONE})
        # WHY: provenance: the row now at this position was never reviewed, so a later resume must not start from it.
        self.visits.reverse()
        pointers, reasons = self.resumed_bookmarks()
        self.assertEqual(pointers, [*places[:2], "/artifacts/0/details/source_profile"])
        self.assertEqual(set(reasons.values()), {resume_bookmarks._NO_ROW})

    def test_marks_on_files_documents_and_events_follow_resume_and_replay(self) -> None:
        for how in ("resume", "replay"):
            with self.subTest(how):
                self.setUp()
                texts = self.output_dir.parent / "evidence"
                texts.mkdir()
                for name in "abc":
                    (texts / f"{name}.txt").write_text(f"text of {name}", encoding="utf-8")
                documents = [{"path": str(texts / f"{name}.txt"), "kind": "text", "size": 9} for name in "abc"]

                def run(folder: Path, turned: bool, documents: list[dict[str, object]] = documents) -> dict[str, object]:
                    folder.mkdir(exist_ok=True)
                    outputs = {}
                    for name, member, rows in (("files", "candidates", self.files), ("docs", "candidates", documents), ("timeline", "events", self.events)):
                        outputs[name] = str(folder / f"{name}.json")
                        Path(outputs[name]).write_text(json.dumps({"command": name, member: rows[::-1] if turned else rows}), encoding="utf-8")
                    summary = {"root": "C:/", "output_dir": str(folder), "outputs": outputs}
                    (folder / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
                    record = build_run_case_db(folder, outputs, root="C:/", evidence=RunEvidence("same"))
                    self.assertEqual(record["status"], "completed", record.get("error"))
                    return {**summary, "record": record}

                self.outputs = run(self.output_dir, False)["outputs"]  # type: ignore[assignment]
                places = (("files", "/candidates/0"), ("docs", "/candidates/0"), ("timeline", "/events/0"))
                targets = [self.mark(*place) for place in places]
                if how == "resume":
                    record = run(self.output_dir, True)["record"]
                    self.assertEqual(record["review_marks"], {"linked": 3, "not_linked": []})  # type: ignore[index]
                    with self.database.connect() as connection:
                        index = RunLocatorIndex(connection, self.case_id, self.outputs)
                        found = [index.locate(*target)["locator"] for target in targets]  # type: ignore[index]
                else:
                    folder = self.output_dir.with_name("replay")
                    summary = run(folder, True)
                    with mock.patch("rapidtriage.core.review_carryover.rows.load_source_payload", read_json):
                        carried = carry_review_decisions(
                            original_output=self.output_dir, recorded_output_dir=str(self.output_dir), recorded_root="C:/", replay_output=folder, replay_summary=summary
                        )
                    self.assertEqual([entry.get("reason") for entry in carried["case_db_marks"]], [None] * 3)
                    found = [entry["replay_locator"] for entry in carried["case_db_marks"]]
                self.assertEqual(found, ["/candidates/3", "/candidates/2", "/events/2"])

    def test_a_part_stays_on_a_row_whose_other_values_a_later_parser_reads_differently(self) -> None:
        places = ["/artifacts/1/details/ocr_plan", "/artifacts/1/details/source_hashes"]
        for how in ("same position", "another position", "another record", "another row fits as well"):
            for row_digests in (True, False):
                with self.subTest(how=how, row_digests=row_digests):
                    self.setUp()
                    for number, visit in enumerate(self.visits):
                        visit["details"].update(  # type: ignore[union-attr]
                            ocr_plan={"engine": "tesseract", "pages": number}, row_candidate_count=number, source_hashes={"sha256": "of the file"},
                        )
                        if how == "another row fits as well":
                            visit["details"]["url"] = "https://e.test/"  # type: ignore[index]
                    self.persist()
                    self.make_old_import(row_digests=row_digests)
                    self.bookmark(*(("artifacts_browser", place) for place in places))
                    self.visits[1]["details"]["row_candidate_count"] = 2 if how == "another row fits as well" else 26  # type: ignore[index]
                    if how == "another position":
                        self.visits.append(self.visits.pop(0))
                    elif how == "another record":
                        self.visits[1]["details"]["url"] = "https://other.test/"  # type: ignore[index]
                    elif how == "another row fits as well":
                        self.visits[1]["details"]["ocr_plan"]["pages"] = 2  # type: ignore[index]
                    reasons = {} if how == "same position" else dict.fromkeys(places, resume_bookmarks._NO_ROW)
                    self.assertEqual(self.resumed_bookmarks(), (places, reasons))

    def test_a_bookmark_on_a_part_does_not_go_to_another_record_elsewhere(self) -> None:
        for name, own, other in (("deleted", True, False), ("offsets", [10], [20]), ("confidence", 0.1, 0.7), ("risk_score", 1, 7)):
            with self.subTest(name):
                self.setUp()
                self.visits = [
                    {"artifact_type": "browser-history", "path": path, "details": {"title": "공유제목단어", "data": {"cmd": path[3]}, name: own}} for path in ("C:/a", "C:/b")
                ]
                self.persist()
                place = "/artifacts/0/details/data"
                self.bookmark(("artifacts_browser", place))
                self.visits[0]["details"][name] = other  # type: ignore[index]
                self.visits.reverse()
                self.assertEqual(self.resumed_bookmarks(), ([place], {place: resume_bookmarks._NO_ROW}))

    def test_a_part_every_row_shares_is_compared_too(self) -> None:
        for old in (None, True, False):
            with self.subTest(old=old):
                self.setUp()
                for visit in self.visits:
                    visit["details"]["translation_plan"] = {"target_language": "en"}  # type: ignore[index]
                self.persist()
                if old is not None:
                    self.make_old_import(row_digests=old)
                place = "/artifacts/1/details/translation_plan"
                self.bookmark(("artifacts_browser", place))
                for visit in self.visits:
                    visit["details"]["translation_plan"] = {"target_language": "ko"}  # type: ignore[index]
                self.assertEqual(self.resumed_bookmarks(), ([place], {place: resume_bookmarks._NESTED_CHANGED}))

    def test_a_fault_while_bookmarks_are_checked_does_not_stop_the_run(self) -> None:
        for fault in (MemoryError("no memory"), zlib.error("damaged row")):
            with self.subTest(fault):
                self.setUp()
                self.use_earlier_result()
                places = ["/artifacts/0/details/visit", "/artifacts/1/details/source_profile"]
                self.bookmark(*(("artifacts_browser", place) for place in places))
                self.as_an_older_version_saved_it(1)
                self.visits = self.visits[::-1]
                with mock.patch.object(resume_bookmarks, "import_of_present_outputs", side_effect=fault), mock.patch.object(
                    resume_bookmarks, "load_source_payload", read_rows
                ):
                    record = self.persist()
                self.assertEqual(record["bookmarks_unchecked"], [f"{type(fault).__name__}: {fault}"])
                self.assertEqual([entry["to"] for entry in record["bookmarks"]["moved"]], ["/artifacts/2/details/visit"])
                self.assertEqual([entry["reason"] for entry in record["bookmarks"]["not_moved"]], [resume_bookmarks._NOT_SHOWN] * (len(places) - 1))
                self.assertNotIn("not_followed", read_json(self.output_dir / "rapidtriage-case.json")["bookmarks"][1]["reference"])  # type: ignore[index]
                step: dict[str, object] = {"name": "persist"}
                apply_case_db_warnings([step], record)
                self.assertIn(str(fault), str(step["warning_messages"]))

    def test_an_unreadable_output_costs_only_its_own_bookmarks(self) -> None:
        for damaged in ("before the run", "refused by the reader"):
            with self.subTest(damaged):
                self.setUp()
                other = self.output_dir / "registry.json"
                self.outputs["artifacts_registry"] = str(other)
                rows = [{"artifact_type": "registry-value", "path": "C:/r", "details": {"title": f"v{number}", "data": {"n": number}}} for number in range(3)]
                other.write_text(json.dumps({"command": "artifacts", "artifacts": rows}), encoding="utf-8")
                self.use_earlier_result()
                self.bookmark(("artifacts_browser", "/artifacts/1/details/source_profile"), ("artifacts_registry", "/artifacts/1/details/data"))
                self.as_an_older_version_saved_it(0)
                if damaged == "before the run":
                    other.write_text('{"command": "artifacts", "artifacts": [', encoding="utf-8")

                def read(path: Path, other: Path = other, read_rows: Callable[[Path], dict[str, object]] = read_rows) -> dict[str, object]:
                    if path.name == other.name:
                        raise case.CaseBookmarkError("unexpected property")
                    return read_rows(path)

                self.visits = self.visits[::-1][:2]
                with mock.patch(f"{__name__}.read_rows", read):
                    pointers, reasons = self.resumed_bookmarks()
                self.assertEqual(pointers, ["/artifacts/1/details/source_profile", "/artifacts/1/details/data"])
                self.assertEqual(list(reasons), ["/artifacts/1/details/data"])
                self.assertIn(str(other), reasons["/artifacts/1/details/data"])

    def test_the_rows_of_a_row_file_are_read_in_one_pass(self) -> None:
        def with_row_file(path: Path, read_rows: Callable[[Path], dict[str, object]] = read_rows) -> dict[str, object]:
            payload = read_rows(path)
            records = path.with_suffix(".rows")
            records.write_text("".join(json.dumps(row) + "\n" for row in payload["artifacts"]), encoding="utf-8")  # type: ignore[union-attr]
            return {"command": "artifacts", "artifacts": [], "records_path": str(records)}

        for count in (1, 3):
            with self.subTest(count):
                self.setUp()
                self.use_earlier_result()
                self.bookmark(*(("artifacts_browser", f"/artifacts/{number}/details/{part}") for number in range(count) for part in ("visit", "source_profile")))
                self.visits = self.written_now(self.visits[::-1])
                with mock.patch(f"{__name__}.read_rows", with_row_file), mock.patch.object(
                    resume_bookmarks, "read_payload_records", side_effect=resume_bookmarks.read_payload_records
                ) as passes, mock.patch.object(case, "read_payload_record", side_effect=AssertionError("one lookup from the start of the file")):
                    pointers, reasons = self.resumed_bookmarks()
                self.assertEqual((pointers, reasons), ([f"/artifacts/{2 - number}/details/{part}" for number in range(count) for part in ("visit", "source_profile")], {}))
                # WHY: provenance: the outputs before the run, the new ones at the old positions and at the new positions.
                self.assertLessEqual(passes.call_count, 3)

    def test_a_bookmark_follows_from_a_case_the_console_made_later(self) -> None:
        self.use_earlier_result()
        self.database.path.unlink()
        summary_file = self.output_dir / "rapidtriage-run-summary.json"
        summary = {**read_json(summary_file), "case_db": {"status": "skipped", "reason": "disabled by --no-case-db"}}
        summary_file.write_text(json.dumps(summary), encoding="utf-8")
        self.database.import_run_output(summary, case_id="run-served-by-the-console", hash_files=False, evidence=RunEvidence("same"))
        self.bookmark(("artifacts_browser", "/artifacts/1/details/source_profile"))
        self.as_an_older_version_saved_it()
        self.visits = self.written_now([self.visits[2], self.visits[0], self.visits[1]])
        self.assertEqual(self.resumed_bookmarks(), (["/artifacts/2/details/source_profile"], {}))

    def test_many_bookmarks_read_each_import_once(self) -> None:
        reads = []
        for count in (1, 3):
            self.setUp()
            self.use_earlier_result()
            self.bookmark(*(("artifacts_browser", f"/artifacts/{number}/details/{part}") for number in range(count) for part in ("visit", "source_profile")))
            self.visits = self.written_now(self.visits[::-1])
            with mock.patch.object(row_links, "_rows", side_effect=row_links._rows) as scanned:
                self.assertEqual(self.resumed_bookmarks()[1], {})
            reads.append(scanned.call_count)
        self.assertEqual(reads[0], reads[1])

    def use_events(self, *numbers: int, **changed: object) -> None:
        """Events of one log as the output holds them now; ``changed`` values go into every one."""
        self.visits = [
            {"artifact_type": "eventlog-event", "path": "C:/Log.evtx", "details": {"title": "공유제목단어", "record_id": number, "data": {"cmd": f"c{number}"}, **changed}}
            for number in numbers
        ]

    def bookmarked_record(self) -> int:
        reference = read_json(self.output_dir / "rapidtriage-case.json")["bookmarks"][0]["reference"]  # type: ignore[index]
        return self.visits[int(reference["pointer"].split("/")[2])]["details"]["record_id"]  # type: ignore[index]

    def bookmarked(self) -> dict[str, object]:
        return read_json(self.output_dir / "rapidtriage-case.json")["bookmarks"][0]  # type: ignore[index]

    def bookmarked_pointer(self) -> str:
        return str(self.bookmarked()["reference"]["pointer"])  # type: ignore[index]

    def as_an_older_version_saved_it(self, position: int = 0, *, updated_at: str | None = None) -> None:
        case_json = self.output_dir / "rapidtriage-case.json"
        payload = read_json(case_json)
        payload["bookmarks"][position]["reference"].pop("artifact_row_sha256", None)  # type: ignore[index]
        if updated_at is not None:
            payload["bookmarks"][position]["updated_at"] = updated_at  # type: ignore[index]
        case_json.write_text(json.dumps(payload), encoding="utf-8")

    def use_rows(self, kind: str, numbers: list[int], alike: bool) -> None:
        """Rows of one kind, one for each number; ``alike`` rows show the same and differ in what a bookmark does not show."""
        self.use_events(*numbers, **({"data": {"cmd": "same"}} if alike else {}))
        self.files = [{"path": f"C:/{number}.txt", "name": f"{number}.txt", "size": 5} for number in numbers if kind == "files"]
        logons = [
            {"artifact_type": "eventlog-event", "path": "C:/Log.evtx", "provider": "evtx",
             "details": {"record_id": number, "event_id": 4624, "timestamp": f"2024-05-0{1 if alike else number}T00:00:00Z", "user_name": "kim"}}
            for number in numbers if kind == "timeline"
        ]
        # WHY: provenance: the real events name the row they come from by its position in the artifact output, which every row before it shifts.
        built = TimelineBuilder(TimelineStats())
        built.extend(iter_artifact_events({"kind": "browser", "artifacts": logons}, Path(self.outputs["artifacts_browser"])))
        self.events = built.events()
        for visit in self.visits:
            # WHY: evidence: another event (record 5) with the EventData of record 2 stands at its position.
            if visit["details"]["record_id"] == 5 and not alike:  # type: ignore[index]
                visit["details"]["data"] = {"cmd": "c2"}  # type: ignore[index]
        texts = self.output_dir.parent / "evidence"
        texts.mkdir(exist_ok=True)
        documents = []
        for number in numbers if kind == "docs" else ():
            (texts / f"{number}.txt").write_text(f"text of {number}", encoding="utf-8")
            documents.append({"path": str(texts / f"{number}.txt"), "kind": "text", "size": 9})
            self.files.append({"path": str(texts / f"{number}.txt"), "name": f"{number}.txt", "size": 9})
        self.more = {
            "docs": {"command": "docs", "candidates": documents},
            "indicators": {"command": "indicators", "indicators": [{"type": "ip", "value": f"10.0.0.{number}", "count": 1} for number in numbers]},
        }
        self.outputs.update({name: str(self.output_dir / f"{name}.json") for name in self.more})

    def test_every_state_of_a_bookmark(self) -> None:
        """A bookmark is on its row, or reported and marked until that row is there again: whatever it is on, and whenever it was saved."""
        kinds = (
            ("part with digest", "artifacts_browser", "/artifacts/{}/details/data", (True,)),
            ("part without digest", "artifacts_browser", "/artifacts/{}/details/data", (False, True)),
            ("artifact row", "artifacts_browser", "/artifacts/{}", (True,)),
            ("files", "files", "/candidates/{}", (False,)),
            ("docs", "docs", "/candidates/{}", (False,)),
            ("timeline", "timeline", "/events/{}", (True,)),
            ("indicators", "indicators", "/indicators/{}", (False,)),
        )
        relink = "rapidtriage.core.run.persist._relink_bookmarks"
        saved = ("on imported outputs", "before a failed import", "after a failed import", "before an older version resumed", "after a failed import, then an older version resumed")
        subjects = [(*kind[:3], alike) for kind in kinds for alike in kind[3]]
        for (kind, name, pointer, alike), when, row in itertools.product(subjects, saved, ("same place", "moved", "gone", "replaced")):
            for same_evidence in (True, False) if when == "on imported outputs" else (True,):
                with self.subTest(kind=kind, alike=alike, when=when, row=row, same_evidence=same_evidence):
                    self.setUp()
                    numbers = [1, 2, 3]
                    self.use_rows(kind, numbers, alike)
                    self.persist()
                    later_rows = when != "on imported outputs"
                    if not when.startswith("after"):
                        self.bookmark((name, pointer.format(1)))
                        time.sleep(0.02)
                    if later_rows:
                        numbers = [4, 1, 2, 3]
                        self.use_rows(kind, numbers, alike)
                        if when == "before an older version resumed":
                            with mock.patch(relink, return_value={}):
                                self.persist()
                        else:
                            with mock.patch(relink, side_effect=OSError("disk full")), self.assertRaises(AssertionError):
                                self.persist()
                    if when.startswith("after"):
                        self.bookmark((name, pointer.format(2)))
                    if kind == "part without digest":
                        self.as_an_older_version_saved_it()
                    if when.endswith("then an older version resumed"):
                        time.sleep(0.02)
                        numbers = [*numbers, 6]
                        self.use_rows(kind, numbers, alike)
                        with mock.patch(relink, return_value={}):
                            self.persist()
                    before = self.bookmarked_pointer()
                    numbers = {
                        "same place": [*numbers, 9], "moved": [8, *numbers], "gone": [number for number in numbers if number != 2],
                        "replaced": [5 if number == 2 else number for number in numbers],
                    }[row]
                    lost = row in ("gone", "replaced")
                    # WHY: evidence: the last import before the bookmark holds an equal part in every row, or another record at this position.
                    unknown = kind == "part without digest" and ("then" in when or (alike and when.startswith("before")))
                    for step in ([], [], [6, 2] if lost else [6]):
                        numbers = [*step, *numbers]
                        self.use_rows(kind, numbers, alike)
                        record = self.persist(same_evidence=same_evidence)
                        now, marked = self.bookmarked_pointer(), "not_followed" in self.bookmarked()["reference"]  # type: ignore[operator]
                        reported = len(record.get("bookmarks", {}).get("not_moved", []))  # type: ignore[attr-defined]
                        if unknown or (lost and 2 not in step):
                            self.assertEqual((now, marked, reported), (before, True, 1))
                        else:
                            self.assertEqual((numbers[int(now.split("/")[2])], marked, reported), (2, False, 0))

    def test_a_bookmark_on_an_unknown_row_is_marked_until_it_is_set_again(self) -> None:
        self.use_events(1, 2, 3, data={"cmd": "same"})
        self.persist()
        place = ("artifacts_browser", "/artifacts/0/details/data")
        self.bookmark(place)
        self.as_an_older_version_saved_it(updated_at="2020-01-01T00:00:00+00:00")
        for numbers in ((2, 3), (2, 3), (1, 2, 3)):
            self.use_events(*numbers, data={"cmd": "same"})
            self.assertEqual(self.resumed_bookmarks(), ([place[1]], {place[1]: resume_bookmarks._NOT_SHOWN}))
        output = Path(self.outputs["artifacts_browser"])
        output.write_text(json.dumps(read_rows(output)), encoding="utf-8")
        old = self.bookmarked()
        self.assertEqual(verify_reference_row(dict(old["reference"]), {}), "reference-not-followed")  # type: ignore[call-overload]
        replay = self.output_dir.with_name("replay")
        replay.mkdir()
        (replay / output.name).write_bytes(output.read_bytes())
        summary = {"root": "C:/", "output_dir": str(replay), "outputs": {"artifacts_browser": str(replay / output.name)}}
        with mock.patch("rapidtriage.core.review_carryover.rows.load_source_payload", read_rows):
            carried = carry_review_decisions(
                original_output=self.output_dir, recorded_output_dir=str(self.output_dir), recorded_root="C:/", replay_output=replay, replay_summary=summary
            )
        self.assertEqual([entry.get("reason") for entry in carried["case_bookmarks"]], ["original-bookmark-not-followed"])
        case_json = self.output_dir / "rapidtriage-case.json"
        with mock.patch.object(case, "load_source_payload", read_rows):
            payload = case.create_or_update_case_payload(case_json, source_path=output, source_pointer=place[1], note="new", review_status="excluded")
        kept, added = payload["bookmarks"]  # type: ignore[misc]
        self.assertEqual((kept, added["note"], "not_followed" in added["reference"]), (old, "new", False))
        self.assertNotEqual(added["bookmark_id"], old["bookmark_id"])

    def test_the_decision_on_a_marked_bookmark_can_be_changed_by_its_id(self) -> None:
        for name, pointer, gone in (("artifacts_browser", "/artifacts/2", [1, 2]), ("timeline", "/events/1", [1, 3])):
            with self.subTest(name):
                self.setUp()
                self.use_rows(name, [1, 2, 3], False)
                self.persist()
                self.bookmark((name, pointer))
                self.use_rows(name, gone, False)
                self.persist()
                old, case_json = self.bookmarked(), self.output_dir / "rapidtriage-case.json"
                for include in (True, False):
                    with mock.patch.object(case, "load_source_payload", read_rows):
                        payload = case.create_or_update_case_payload(
                            case_json, source_path=Path(self.outputs[name]), source_pointer=pointer, bookmark_id=str(old["bookmark_id"]),
                            review_status="excluded", include_in_report=include,
                        )
                    case.save_case_payload(case_json, payload)
                    (now,) = payload["bookmarks"]  # type: ignore[misc]
                    self.assertEqual((now["review"]["status"], now["review"]["include_in_report"], now["note"]), ("excluded", include, "n"))
                    self.assertEqual((now["reference"], now["snapshot"]), (old["reference"], old["snapshot"]))

    def test_a_mark_stays_when_an_older_version_moved_the_bookmark_to_another_row(self) -> None:
        self.persist()
        self.bookmark(("timeline", "/events/1"))
        first, second, third = self.events
        self.events = [first, third]
        self.persist()
        case_json = self.output_dir / "rapidtriage-case.json"
        payload = read_json(case_json)
        # WHY: format: an older version keeps the mark it does not know when it moves a bookmark.
        payload["bookmarks"][0]["reference"].update(  # type: ignore[index]
            row_sha256=case.source_row_sha256(third), content_sha256=case.source_row_sha256(case.event_content(third))
        )
        case_json.write_text(json.dumps(payload), encoding="utf-8")
        self.persist()
        self.assertEqual(verify_reference_row(dict(self.bookmarked()["reference"]), {}), "reference-not-followed")  # type: ignore[call-overload]
        self.events = [first, third, second]
        self.persist()
        reference = self.bookmarked()["reference"]
        self.assertEqual((reference["pointer"], "not_followed" in reference), ("/events/2", False))  # type: ignore[index, operator]
        self.assertEqual(reference["row_sha256"], case.source_row_sha256(second))  # type: ignore[index]

    def test_a_row_now_at_the_position_that_shows_the_saved_part_too_leaves_the_bookmark_unknown(self) -> None:
        shared = {"data": {"cmd": "same"}}
        relink = "rapidtriage.core.run.persist._relink_bookmarks"

        def use(*numbers: int) -> None:
            self.use_events(*numbers, **shared)
            self.visits[0]["details"]["data"] = {"cmd": "own"}  # type: ignore[index]

        use(1, 3)
        self.persist()
        use(1, 2, 3)
        with mock.patch(relink, side_effect=OSError("disk full")), self.assertRaises(AssertionError):
            self.persist()
        self.bookmark(("artifacts_browser", "/artifacts/1/details/data"))
        self.as_an_older_version_saved_it()
        time.sleep(0.02)
        use(1, 2, 3, 9)
        with mock.patch(relink, return_value={}):
            self.persist()
        self.assertEqual(self.resumed_bookmarks(), (["/artifacts/1/details/data"], {"/artifacts/1/details/data": resume_bookmarks._NOT_SHOWN}))

    def test_the_run_names_the_bookmarks_it_reports_and_what_to_do(self) -> None:
        self.use_rows("files", [1, 2, 3, 4, 5], False)
        self.persist()
        self.bookmark(*(("files", f"/candidates/{position}") for position in range(5)))
        self.use_rows("files", [5], False)
        record = self.persist()
        entry = record["bookmarks"]["not_moved"][0]  # type: ignore[index]
        self.assertEqual((entry["title"], entry["reason"]), (self.bookmarked()["summary"], resume_bookmarks._NO_ROW))
        self.assertIn(f'--pointer "/candidates/0" --bookmark-id "{entry["bookmark_id"]}" --exclude-from-report', entry["action"])
        step: dict[str, object] = {"name": "persist"}
        apply_case_db_warnings([step], record)
        (message,) = step["warning_messages"]  # type: ignore[misc]
        self.assertIn("북마크 4건", message)
        self.assertIn(f"'{entry['title']}'({entry['reason']})", message)
        self.assertIn(" 외 1건", message)

    def test_bookmarks_follow_in_a_run_folder_that_was_renamed_moved_or_copied(self) -> None:
        for how in ("renamed", "moved", "copied"):
            with self.subTest(how):
                self.setUp()
                self.use_events(1, 2, 3)
                self.persist()
                part, file, lost = ("artifacts_browser", "/artifacts/1/details/data"), ("files", "/candidates/2"), ("files", "/candidates/0")
                self.bookmark(part, file, lost)
                self.as_an_older_version_saved_it()
                old = self.output_dir
                self.output_dir = old.with_name("run 2") if how == "renamed" else old.parent / "elsewhere" / old.name
                shutil.copytree(old, self.output_dir)
                if how == "copied":
                    # WHY: provenance: the first folder is processed further on its own, so its files say nothing about the copy.
                    for name in ("files.json", "browser.json"):
                        (old / name).write_text("{}", encoding="utf-8")
                else:
                    shutil.rmtree(old)
                self.outputs = {name: str(self.output_dir / Path(path).name) for name, path in self.outputs.items()}
                self.database = CaseDatabase(self.output_dir / CASE_DB_FILE_NAME)
                self.use_events(0, 1, 2, 3)
                self.files = [{**row, "read_later": 1} for row in self.files[1:]]
                record = self.persist()
                self.assertNotIn("bookmarks_unchecked", record)
                (entry,) = record["bookmarks"]["not_moved"]  # type: ignore[index]
                bookmarks = read_json(self.output_dir / "rapidtriage-case.json")["bookmarks"]
                pointers = [item["reference"]["pointer"] for item in bookmarks]  # type: ignore[union-attr]
                self.assertEqual((pointers, entry["from"]), (["/artifacts/2/details/data", "/candidates/1", lost[1]], lost[1]))
                command = shlex.split(entry["action"].split("다음을 실행하세요: ")[1].replace("\\", "/"))
                self.assertEqual(Path(command[command.index("--source") + 1]), Path(self.outputs["files"]))
                with mock.patch.object(case, "load_source_payload", read_rows), mock.patch("builtins.print"):
                    self.assertEqual(cli_main(command[1:]), 0)

    def test_import_times_that_do_not_rise_show_no_row(self) -> None:
        self.use_events(1, 2, 3)
        self.persist()
        self.bookmark(("artifacts_browser", "/artifacts/1/details/data"))
        self.as_an_older_version_saved_it()
        self.use_events(0, 1, 2, 3)
        with mock.patch("rapidtriage.core.run.persist._relink_bookmarks", return_value={}):
            self.persist()
        with self.database.connect() as connection:
            connection.execute("UPDATE evidence_source SET added_at = '2020-01-01T00:00:00+00:00' WHERE id = 2")
        self.assertEqual(self.resumed_bookmarks(), (["/artifacts/1/details/data"], {"/artifacts/1/details/data": resume_bookmarks._NOT_SHOWN}))

    def test_a_row_read_differently_after_a_failed_import_is_found_in_the_import_before(self) -> None:
        self.use_events(1, 2, 3)
        self.persist()
        self.use_events(0, 1, 2, 3)
        with mock.patch("rapidtriage.core.run.persist._relink_bookmarks", side_effect=OSError("disk full")), self.assertRaises(AssertionError):
            self.persist()
        self.bookmark(("artifacts_browser", "/artifacts/2"), ("artifacts_browser", "/artifacts/2/details/data"))
        self.use_events(8, 0, 1, 2, 3, typed_count=4)
        self.assertEqual(self.resumed_bookmarks(), (["/artifacts/3", "/artifacts/3/details/data"], {}))

    def test_a_bookmark_inside_a_row_survives_a_resume_that_did_not_finish(self) -> None:
        relink = "rapidtriage.core.run.persist._relink_bookmarks"
        for how in ("moved, then the import failed", "the case JSON was locked", "an older version resumed"):
            for data in ({}, {"data": {"cmd": "same"}}):
                for older in (False, True):
                    with self.subTest(how=how, data=data, older=older):
                        self.setUp()
                        self.use_events(1, 2, 3, **data)
                        self.persist()
                        self.bookmark(("artifacts_browser", "/artifacts/1/details/data"))
                        if older:
                            self.as_an_older_version_saved_it()
                        self.use_events(0, 1, 2, 3, **data)
                        if how == "moved, then the import failed":
                            fails = mock.Mock(side_effect=lambda *args, **options: [_real_relink(*args, **options), 1 / 0])
                            with mock.patch(relink, fails), self.assertRaises(AssertionError):
                                self.resumed_bookmarks()
                        elif how == "the case JSON was locked":
                            with mock.patch.object(resume_bookmarks, "load_case_payload", side_effect=OSError("locked")):
                                self.persist()
                        else:
                            with mock.patch(relink, mock.Mock(return_value={})):
                                self.resumed_bookmarks()
                        for numbers in ((0, 1, 2, 3), (0, 1, 2, 3, 9)):
                            self.use_events(*numbers, **data)
                            _pointers, reasons = self.resumed_bookmarks()
                            self.assertTrue(reasons or self.bookmarked_record() == 2)

    def test_a_pointer_that_names_no_row_costs_only_its_own_bookmark(self) -> None:
        for odd in ("/artifacts", "x"):
            with self.subTest(odd):
                self.setUp()
                self.use_earlier_result()
                self.bookmark(("artifacts_browser", "/artifacts/0"), ("artifacts_browser", "/artifacts/1/details/source_profile"))
                self.as_an_older_version_saved_it(1)
                case_json = self.output_dir / "rapidtriage-case.json"
                payload = read_json(case_json)
                payload["bookmarks"][0]["reference"]["pointer"] = odd  # type: ignore[index]
                case_json.write_text(json.dumps(payload), encoding="utf-8")
                self.visits = [self.visits[1], self.visits[2], self.visits[0]]
                self.assertEqual(self.resumed_bookmarks(), ([odd, "/artifacts/0/details/source_profile"], {odd: resume_bookmarks._NOT_SHOWN}))

    def test_two_rows_with_an_equal_part_keep_two_bookmarks(self) -> None:
        self.use_events(1, 2, 3, data={"cmd": "same"})
        self.persist()
        self.bookmark(("artifacts_browser", "/artifacts/0/details/data"))
        self.as_an_older_version_saved_it()
        self.bookmark(*(("artifacts_browser", f"/artifacts/{number}/details/data") for number in (0, 1, 0)))
        references = [item["reference"] for item in read_json(self.output_dir / "rapidtriage-case.json")["bookmarks"]]  # type: ignore[index, union-attr]
        self.assertEqual([reference["pointer"] for reference in references], ["/artifacts/0/details/data", "/artifacts/1/details/data"])
        output = Path(self.outputs["artifacts_browser"])
        for numbers in ((2, 3), (3, 2)):
            self.use_events(*numbers, data={"cmd": "same"})
            self.persist()
            output.write_text(json.dumps(read_rows(output)), encoding="utf-8")
            gone, found = (dict(reference) for reference in references)
            self.assertEqual([verify_reference_row(reference, {}) for reference in (gone, found)], ["reference-row-not-found", None])
            self.assertEqual(found["pointer"], f"/artifacts/{numbers.index(2)}/details/data")

    def test_a_bookmark_inside_a_row_does_not_go_to_a_row_that_took_over_its_part(self) -> None:
        for name in ("event_record_id", "sha256", "user", "key_path", "offset", "hostname"):
            for own_row in ("gone", "changed"):
                with self.subTest(name=name, own_row=own_row):
                    self.setUp()
                    self.use_events(1, 2, 3)
                    for number, visit in enumerate(self.visits):
                        visit["details"][name] = f"value {number}"  # type: ignore[index]
                        del visit["details"]["record_id"]  # type: ignore[union-attr]
                    self.persist()
                    place = "/artifacts/0/details/data"
                    self.bookmark(("artifacts_browser", place))
                    self.visits[1]["details"]["data"] = self.visits[0]["details"]["data"]  # type: ignore[index]
                    self.visits[0]["details"]["data"] = {"cmd": "read again"}  # type: ignore[index]
                    self.visits = self.visits[own_row == "gone":]
                    self.assertEqual(self.resumed_bookmarks(), ([place], {place: resume_bookmarks._NO_ROW}))

    def test_a_bookmark_follows_from_an_import_without_row_digests(self) -> None:
        places = ["/artifacts/1", "/artifacts/1/details", "/artifacts/1/details/visit"]
        for imported in (True, False):
            with self.subTest(imported=imported):
                self.setUp()
                self.use_earlier_result()
                self.make_old_import(row_digests=False)
                self.bookmark(*(("artifacts_browser", place) for place in places))
                if not imported:
                    # WHY: provenance: a run without a case DB wrote other rows; path, summary and time do not tell events of one log apart.
                    output = read_json(Path(self.outputs["artifacts_browser"]))
                    output["artifacts"].reverse()  # type: ignore[union-attr]
                    Path(self.outputs["artifacts_browser"]).write_text(json.dumps(output), encoding="utf-8")
                self.visits = self.written_now([self.visits[2], self.visits[0], self.visits[1]])
                pointers, reasons = self.resumed_bookmarks()
                self.assertEqual(pointers, [place.replace("/1", "/2", 1) for place in places] if imported else places)
                self.assertEqual(reasons, {} if imported else dict.fromkeys(places, resume_bookmarks._NO_ROW))

    def test_a_mark_never_moves_to_the_row_that_took_the_place_of_its_own(self) -> None:
        self.persist()
        gone, moved = self.mark("artifacts", "/artifacts/0", "browser"), self.mark("artifacts", "/artifacts/1", "browser")
        self.reread([1, 2, 9])
        record = self.persist()
        self.assertEqual(record["review_marks"]["linked"], 1)
        self.assertEqual([(item["target_type"], item["target_id"]) for item in record["review_marks"]["not_linked"]], [gone])
        self.assertEqual([self.row_of(gone), self.row_of(moved)], [None, self.visits[0]])

    def test_a_mark_whose_row_is_gone_or_ambiguous_is_reported_not_moved(self) -> None:
        self.persist()
        gone, copied = self.mark("files", "/candidates/0"), self.mark("timeline", "/events/1")
        self.files = self.files[1:]
        self.events.append(dict(self.events[1]))
        record = self.persist()
        self.assertEqual(record["review_marks"]["linked"], 0)
        self.assertEqual({(item["target_type"], item["target_id"]) for item in record["review_marks"]["not_linked"]}, {gone, copied})
        self.assertEqual([self.row_of(gone), self.row_of(copied)], [None, None])

    def test_changed_evidence_does_not_pass_a_verdict_to_new_content(self) -> None:
        self.persist()
        changed, same = self.mark("files", "/candidates/1"), self.mark("files", "/candidates/2")
        self.files[1] = {**self.files[1], "size": 999}
        record = self.persist(same_evidence=False)
        self.assertEqual([(item["target_type"], item["target_id"]) for item in record["review_marks"]["not_linked"]], [changed])
        self.assertEqual(self.row_of(same), self.files[2])

    def use_names_that_are_not_valid_unicode(self) -> None:
        names = [*NAMES, DOCX]
        self.files = [{"path": f"C:\\ev\\{name}", "name": name, "size": 5} for name in names]
        self.events = [
            {"timestamp": "2024-05-01T00:00:00Z", "event_type": "file-modified", "path": row["path"], "summary": "changed", "details": {"account": row["name"]}}
            for row in self.files
        ]
        self.visits = [{"artifact_type": "browser-history", "path": row["path"], "details": {"title": "공유\ud800값", "url": row["name"]}} for row in self.files]

    def test_names_that_are_not_valid_unicode_survive_upgrade_and_resume(self) -> None:
        self.use_names_that_are_not_valid_unicode()
        self.assertNotIn("search_index_error", self.persist())
        self.make_old_import()
        targets = [self.mark(*place) for number in range(3) for place in (("files", f"/candidates/{number}"), ("timeline", f"/events/{number}"), ("artifacts", f"/artifacts/{number}", "browser"))]
        rows = [self.row_of(target) for target in targets]
        self.assertEqual(self.database.rebuild_search_indexes(self.case_id)["status"], "rebuilt")
        self.assertEqual([self.row_of(target) for target in targets], rows)
        for keyword in ("공유%ud800값", "공유\ud800값"):
            self.assertEqual(self.found(keyword), 5)
        hits = self.database.search_case(case_id=self.case_id, keywords=["doc\ud800"], sources=["files"])["matches"]
        self.assertEqual({hit["path"] for hit in hits}, {f"C:\\ev\\{name}" for name in PAIR})

        case_json = self.output_dir / "rapidtriage-case.json"
        with mock.patch.object(case, "load_source_payload", read_json):
            for name, pointer in (("files", "/candidates/0"), ("timeline", "/events/2")):
                payload = case.create_or_update_case_payload(case_json, source_path=Path(self.outputs[name]), source_pointer=pointer, note="북마크")
                case.save_case_payload(case_json, payload)
        # WHY: doc\ud800.txt and doc%ud800.txt have the same plain text, so exchanging them tests that a verdict keeps its own file.
        for name in ("files", "events", "visits"):
            setattr(self, name, [{**row, "note": "new"} if name != "visits" else row for row in reversed(getattr(self, name))])
        with mock.patch("rapidtriage.core.review_carryover.resume_bookmarks.load_source_payload", read_json):
            record = self.persist()
        self.assertEqual(record["review_marks"], {"linked": 9, "not_linked": []})
        self.assertEqual(record["bookmarks"]["not_moved"], [])
        self.assertEqual([row["path"] for row in map(self.row_of, targets)], [row["path"] for row in rows])
        pointers = [item["reference"]["pointer"] for item in read_json(case_json)["bookmarks"]]
        self.assertEqual(pointers, ["/candidates/4", "/events/2"])


def read_json(path: Path) -> dict[str, object]:
    return json.loads(path.read_text(encoding="utf-8"))


def read_rows(path: Path) -> dict[str, object]:
    """An output as the bookmark reader gives it: every row with the values its type shares."""
    payload = read_json(path)
    if payload.get("artifact_type_profiles"):
        payload["artifacts"] = [expand_profile(row, payload["artifact_type_profiles"]) for row in payload["artifacts"]]  # type: ignore[union-attr, arg-type]
    return payload


if __name__ == "__main__":
    unittest.main()

"""An older case DB is brought up to date, and a resumed run writes its outputs anew: no review decision may lose its row."""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Iterator, Mapping
from pathlib import Path
from unittest import mock

from rapidtriage.core import case
from rapidtriage.core.artifact_profiles import expand_profile, hoist_constant_blocks
from rapidtriage.core.case_db import CaseDatabase, run_search_rows
from rapidtriage.core.case_db.audit_trail.audit_chain import build_audit_integrity_chain
from rapidtriage.core.case_db.helpers import SHARED_DETAILS_KEY
from rapidtriage.core.case_db.run_locator import RunLocatorIndex
from rapidtriage.core.case_db.schema import encode_artifact_data
from rapidtriage.core.evidence_text import json_text
from rapidtriage.core.review_carryover import carry_review_decisions, resume_bookmarks
from rapidtriage.core.run.persist import (
    CASE_DB_FILE_NAME,
    build_run_case_db,
    run_case_id,
)
from rapidtriage.core.search import run_unified_search
from tests.test_invalid_unicode_names import DOCX, NAMES, PAIR

_real_output_rows = run_search_rows._output_rows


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
        self.database = CaseDatabase(self.output_dir / CASE_DB_FILE_NAME)
        self.case_id = run_case_id(self.output_dir)

    def persist(self, **options: object) -> dict[str, object]:
        rows, profiles = hoist_constant_blocks(json.loads(json.dumps(self.visits)))
        for name, payload in (
            ("files", {"command": "files", "candidates": self.files}),
            ("timeline", {"command": "timeline", "events": self.events}),
            ("artifacts_browser", {"command": "artifacts", "artifacts": rows, "artifact_type_profiles": profiles}),
        ):
            Path(self.outputs[name]).write_text(json.dumps(payload), encoding="utf-8")
        record = build_run_case_db(self.output_dir, self.outputs, root="C:/", input_fingerprint="same", **options)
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
        """Visits that share one nested payload and carry the blocks an earlier release wrote."""
        for number, visit in enumerate(self.visits):
            visit["details"].update(
                {"parser_version": "v1", "core_accuracy_gates": [{"gap_id": "#1", "row": number}], "source_profile": {"user": "kim"}, "visit": {"order": number}}
            )
        self.persist()

    def written_now(self, visits: list[dict[str, object]]) -> list[dict[str, object]]:
        return [{**row, "details": {**{key: value for key, value in row["details"].items() if key != "core_accuracy_gates"}, "parser_version": "v2"}} for row in visits]

    def test_a_bookmark_inside_a_row_follows_its_row(self) -> None:
        for how in ("equal", "stripped", "moved", "stripped and moved"):
            with self.subTest(how):
                self.setUp()
                self.use_earlier_result()
                self.bookmark(*(("artifacts_browser", f"/artifacts/1/details{below}") for below in ("", "/visit", "/source_profile")))
                if "stripped" in how:
                    self.visits = self.written_now(self.visits)
                if "moved" in how:
                    self.visits = [self.visits[2], self.visits[0], self.visits[1]]
                place = 2 if "moved" in how else 1
                expected = [f"/artifacts/{place}/details{below}" for below in ("", "/visit", "/source_profile")]
                self.assertEqual(self.resumed_bookmarks(), (expected, {}))
                self.assertEqual(self.resumed_bookmarks(), (expected, {}))
                # WHY: provenance: a value a later parser adds to the row leaves the object below it as it was reviewed.
                self.visits = [{**row, "details": {**row["details"], "typed_count": 4}} for row in self.visits]  # type: ignore[dict-item]
                pointers, reasons = self.resumed_bookmarks()
                self.assertEqual((pointers, reasons), (expected, {expected[0]: resume_bookmarks._NESTED_CHANGED}))

    def test_a_bookmark_inside_a_row_stays_when_its_content_is_not_there(self) -> None:
        self.use_earlier_result()
        places = ["/artifacts/0/details", "/artifacts/1/details/visit", "/artifacts/2/details/core_accuracy_gates/0", "/artifacts/2/details/source_profile"]
        self.bookmark(*(("artifacts_browser", place) for place in places))
        self.visits = self.written_now(self.visits)
        self.visits[0]["details"]["typed_count"] = 4  # type: ignore[index]
        del self.visits[1]["details"]["visit"]  # type: ignore[union-attr]
        pointers, reasons = self.resumed_bookmarks()
        self.assertEqual(pointers, places)
        self.assertEqual(
            reasons,
            {places[0]: resume_bookmarks._NESTED_CHANGED, places[1]: resume_bookmarks._NESTED_GONE, places[2]: resume_bookmarks._RETIRED_BLOCK},
        )
        # WHY: provenance: the row now at this position was never reviewed, so a later resume must not start from it.
        self.visits.reverse()
        pointers, reasons = self.resumed_bookmarks()
        self.assertEqual(pointers, [*places[:3], "/artifacts/0/details/source_profile"])
        self.assertEqual(set(reasons.values()), {resume_bookmarks._LEFT_BEHIND})

    def test_a_bookmark_does_not_stay_on_another_row_with_the_same_nested_object(self) -> None:
        self.use_earlier_result()
        self.bookmark(("artifacts_browser", "/artifacts/1/details/source_profile"))
        self.visits = [self.visits[0], self.visits[2]]
        pointers, reasons = self.resumed_bookmarks()
        self.assertEqual((pointers, reasons), (["/artifacts/1/details/source_profile"], {"/artifacts/1/details/source_profile": resume_bookmarks._NO_ROW}))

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
                    record = build_run_case_db(folder, outputs, root="C:/", input_fingerprint="same")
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

    def test_a_mark_in_an_older_import_follows_a_row_that_records_no_name(self) -> None:
        for number, visit in enumerate(self.visits):
            visit["details"] = {"title": "공유제목단어", "bytes_sent": number, "core_accuracy_gates": [{"gap_id": "#1", "row": number}]}
        self.persist()
        self.make_old_import()
        targets = [self.mark("artifacts", f"/artifacts/{number}", "browser") for number in (0, 2)]
        self.visits = self.written_now(self.visits)
        self.assertEqual(self.persist()["review_marks"], {"linked": 2, "not_linked": []})
        self.assertEqual([self.row_of(target) for target in targets], [self.visits[0], self.visits[2]])

    def test_a_bookmark_follows_from_an_import_without_row_digests(self) -> None:
        places = ["/artifacts/1", "/artifacts/1/details", "/artifacts/1/details/visit"]
        for how in ("saved after the import", "saved before the import", "shows another row"):
            with self.subTest(how):
                self.setUp()
                self.use_earlier_result()
                self.make_old_import(row_digests=False)
                self.bookmark(*(("artifacts_browser", place) for place in places))
                case_json = self.output_dir / "rapidtriage-case.json"
                payload = read_json(case_json)
                for bookmark in payload["bookmarks"]:  # type: ignore[union-attr]
                    if how == "saved before the import":
                        bookmark["updated_at"] = "2024-01-01T00:00:00+00:00"
                    elif how == "shows another row":
                        bookmark["snapshot"]["path"] = "C:/Other"
                case_json.write_text(json.dumps(payload), encoding="utf-8")
                self.visits = self.written_now([self.visits[2], self.visits[0], self.visits[1]])
                # WHY: the last one is on an unchanged object, whose own digest the new row still has.
                stay = {"saved after the import": 0, "saved before the import": 3, "shows another row": 2}[how]
                pointers, reasons = self.resumed_bookmarks()
                self.assertEqual(pointers, [*places[:stay], *(place.replace("/1", "/2", 1) for place in places[stay:])])
                self.assertEqual(set(reasons), set(places[:stay]))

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

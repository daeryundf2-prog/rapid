"""An older case DB is brought up to date, and a resumed run writes its outputs anew: no review decision may lose its row."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from collections.abc import Iterator, Mapping
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.prefetch import WindowsPrefetchProvider
from rapidtriage.core import case
from rapidtriage.core.artifact_profiles import hoist_constant_blocks
from rapidtriage.core.case_db import CaseDatabase, run_search_rows
from rapidtriage.core.case_db.audit_trail.audit_chain import build_audit_integrity_chain
from rapidtriage.core.case_db.earlier_decisions import EVIDENCE_CHANGED
from rapidtriage.core.case_db.helpers import SHARED_DETAILS_KEY
from rapidtriage.core.case_db.run_locator import RunLocatorIndex, RunOutputRows
from rapidtriage.core.case_db.schema import encode_artifact_data
from rapidtriage.core.docs import run_docs_search
from rapidtriage.core.evidence_state import (
    CHANGED_DURING_RUN,
    NO_STATE,
    EvidenceState,
)
from rapidtriage.core.evidence_text import json_text
from rapidtriage.core.run.persist import (
    CASE_DB_FILE_NAME,
    build_run_case_db,
    run_case_id,
)
from rapidtriage.core.search import run_unified_search
from tests.test_invalid_unicode_names import DOCX, NAMES, PAIR
from tests.test_r3_prefetch_decoding import BURST, build_pf, tool_paths, two_volumes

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
        options.setdefault("evidence", EvidenceState("unchanged"))
        record = build_run_case_db(self.output_dir, self.outputs, root="C:/", input_fingerprint="same", **options)
        self.assertEqual(record["status"], "completed", record.get("error"))
        return record

    def test_same_named_members_are_marked_by_candidate_position(self) -> None:
        with zipfile.ZipFile(self.output_dir / "archive.zip", "w") as archive:
            archive.writestr("memo.txt", "spring")
            with self.assertWarns(UserWarning):
                archive.writestr("memo.txt", "autumn")
        docs = self.output_dir / "docs.json"
        self.outputs["docs"] = str(docs)
        payload = run_docs_search(self.output_dir, ["autumn"], manifest={})
        docs.write_text(json.dumps(payload), encoding="utf-8")
        self.persist()
        target = self.mark("docs", "/results/0")
        self.assertEqual(target, ("indexed_document", "2"))
        with self.database.connect() as connection:
            index = RunLocatorIndex(connection, self.case_id, self.outputs)
            self.assertEqual(index.locate(*target)["locator"], "/candidates/1")
            self.assertNotIn("results_locator", index.locate("indexed_document", "1"))
            del payload["results"][0]["candidate_index"]
            for both in (False, True):
                payload["candidates"][0]["matched"] = both
                docs.write_text(json.dumps(payload), encoding="utf-8")
                self.assertEqual(RunOutputRows(self.outputs).exists("docs", "/results/0"), not both)

    def test_legacy_document_positions_do_not_duplicate_the_import(self) -> None:
        docs = self.output_dir / "docs.json"
        self.outputs["docs"] = str(docs)
        rows = [{"path": item["path"], "kind": "txt"} for item in self.files]
        docs.write_text(json.dumps({"command": "docs", "candidates": rows}), encoding="utf-8")
        self.persist()
        target = self.mark("docs", "/candidates/0")
        with self.database.connect() as connection:
            connection.execute("UPDATE indexed_document SET candidate_locator = NULL")
        self.assertTrue(self.persist()["reused"])
        with self.database.connect() as connection:
            index = RunLocatorIndex(connection, self.case_id, self.outputs)
            self.assertEqual(index.resolve("docs", "/candidates/0"), target)
        docs.write_text(json.dumps({"command": "docs", "candidates": rows[::-1]}), encoding="utf-8")
        self.persist()
        with self.database.connect() as connection:
            index = RunLocatorIndex(connection, self.case_id, self.outputs)
            self.assertEqual(index.resolve("docs", "/candidates/3"), target)
        with self.database.connect() as connection:
            count = connection.execute("SELECT COUNT(*) FROM superseded_row WHERE target_type='indexed_document'").fetchone()[0]
            self.assertEqual(count, len(rows))

    def make_old_import(self) -> None:
        """The case DB as a version before import revisions wrote it."""
        with self.database.connect() as connection:
            connection.execute("DELETE FROM schema_info WHERE key LIKE 'import_revision:%' OR key LIKE 'run_rows_sha256:%'")
            for table in ("file_row_index_1", "event_row_index_1", "event_row_chunk_1"):
                connection.execute(f"DROP TABLE {table}")
            for row_id, stored, _compressed in list(run_search_rows._stored_artifacts(connection, 1)):
                self.assertTrue(stored.pop(SHARED_DETAILS_KEY))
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
            # WHY: evidence: a newer reader states the 100 ns digit that the earlier one dropped.
            *({**row, "timestamp": str(row["timestamp"]).replace("Z", ".0000004Z"), "summary": f"로그온 {row['summary']}"} for row in self.events),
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

    def test_mobile_marks_follow_the_same_export_rows_after_time_and_category_corrections(self) -> None:
        source = {"parser": "mobile-export", "source_hashes": {"sha256": "ab" * 32}}
        self.visits = [
            {"artifact_type": "mobile-message", "path": "sms.csv", "details": {
                **source, "source_index": 0, "raw": {"text": "MINT", "sender": "A"}, "timestamp": "2025-02-01",
            }},
            {"artifact_type": "mobile-file", "path": "contacts.csv", "details": {
                **source, "source_index": 1, "raw": {"mobile": "123456", "filename": ""},
            }},
        ]
        self.persist()
        targets = [self.mark("artifacts", f"/artifacts/{n}", "browser") for n in (0, 1)]
        self.visits[0]["details"]["timestamp"] = "2025-02-01T10:00:00+00:00"
        self.visits[1]["artifact_type"] = "mobile-contact"
        self.visits.reverse()
        self.assertEqual(self.persist()["review_marks"], {"linked": 2, "not_linked": []})
        self.assertEqual([self.row_of(target) for target in targets], self.visits[::-1])

    def test_a_mark_follows_a_message_whose_time_is_now_known_as_that_of_sending(self) -> None:
        def event(kind: str, time: str) -> dict[str, object]:
            return {
                "timestamp": time, "event_type": f"artifact-mobile-message-{kind}", "timestamp_kind": kind, "source": "artifacts",
                "path": "C:/sms.csv", "summary": "Artifact event: mobile-message sms.csv", "details": {},
            }

        self.events = [event("recorded-message-time", "2024-05-01T00:00:00Z"), event("recorded-message-time", "2024-05-02T00:00:00Z")]
        self.persist()
        targets = [self.mark("timeline", f"/events/{n}") for n in (0, 1)]
        self.events = [event("sent", "2024-05-03T00:00:00Z"), event("sent", "2024-05-02T00:00:00Z")]
        marks = self.persist()["review_marks"]
        self.assertEqual((marks["linked"], len(marks["not_linked"])), (1, 1))
        self.assertEqual(self.row_of(targets[1]), self.events[1])

    def test_mobile_marks_follow_rows_moved_by_messages_found_before_them(self) -> None:
        def message(index: int, text: str) -> dict[str, object]:
            return {"artifact_type": "mobile-message", "path": "sms.csv", "details": {
                "parser": "mobile-export", "source_hashes": {"sha256": "ab" * 32}, "source_index": index,
                "raw": {"text": text, "sender": "A"}, "message_text": text,
            }}

        self.visits = [message(0, "MINT"), message(1, "TAIL")]
        self.persist()
        target = self.mark("artifacts", "/artifacts/1", "browser")
        self.visits = [message(0, "MINT"), message(1, "FOUND"), message(2, "TAIL")]
        self.assertEqual(self.persist()["review_marks"], {"linked": 1, "not_linked": []})
        self.assertEqual(self.row_of(target), self.visits[2])

    def test_mobile_marks_follow_the_same_source_cells_across_type_corrections(self) -> None:
        cells = [
            {number: "555", media: "clip.aac", "Type": "incoming"}
            for number in ("Phone", "Phone Number", "Number", "Mobile Phone", "전화번호", "상대 번호")
            for media in ("MediaPath", "Media Filename", "Media Path", "미디어 경로", "メディアパス")
        ]
        source = {"parser": "mobile-export", "source_hashes": {"sha256": "a" * 64}}
        self.visits = [
            {"artifact_type": "mobile-media", "path": "C:/calls.csv", "details": {**source, "source_format": "csv", "raw": raw}}
            for raw in [*cells, {"Phone": "777"}]
        ]
        self.persist()
        targets = [self.mark("artifacts", f"/artifacts/{i}", "browser") for i in range(len(self.visits))]
        self.visits = [
            {"artifact_type": "mobile-call", "path": "C:/calls.csv", "details": {**source, "phone_number": "555", "raw": raw}}
            for raw in reversed(cells)
        ]
        marks = self.persist()["review_marks"]
        self.assertEqual(marks["linked"], len(cells))
        self.assertEqual(len(marks["not_linked"]), 1)
        for target, expected in zip(targets[:-1], reversed(self.visits), strict=True):
            self.assertEqual(self.row_of(target), expected)

    def prefetch_rows(self, *names: str) -> list[dict[str, object]]:
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder, "Windows/Prefetch")
            directory.mkdir(parents=True)
            for name in names:
                (directory / f"{name}-1A2B3C4D.pf").write_bytes(
                    build_pf(version=30, executable=name, paths=tool_paths(name), run_times=BURST[:2], run_count=2, volumes=two_volumes())
                )
            rows = [row.to_dict() for row in WindowsPrefetchProvider().collect(Path(folder))]
        rows = [row for row in rows if row["artifact_type"] == "prefetch-file"]
        return [json.loads(json.dumps(row).replace(str(directory.resolve()), "C:/Windows/Prefetch")) for row in rows]

    def test_marks_on_a_prefetch_file_follow_the_fields_a_later_parser_adds(self) -> None:
        new = self.prefetch_rows("CMD.EXE", "ANYDESK.EXE")
        self.visits = json.loads(json.dumps(new))
        for row in self.visits:  # WHY: the artifact row as prefetch-inventory-v12 wrote it
            details = row["details"]
            details["parser_version"] = "prefetch-inventory-v12"
            for name in ("prefetch_hash_source", "filename_prefetch_hash_hint"):
                del details[name]
            for item in details["referenced_files"]:
                del item["load_order_index"]
        self.persist()
        targets = [self.mark("artifacts", f"/artifacts/{number}", "browser") for number in range(2)]
        decisions = self.decisions()
        self.visits = new[::-1]
        self.assertEqual(self.persist()["review_marks"], {"linked": 2, "not_linked": []})
        self.assertEqual([self.row_of(target) for target in targets], new)
        self.assertEqual(self.decisions(), decisions)

    def test_a_mark_on_a_file_row_follows_a_corrected_value_and_says_so(self) -> None:
        def row(kind: str, path: str, **details: object) -> dict[str, object]:
            return {"artifact_type": kind, "path": path, "details": details}

        self.visits = [
            row("registry-hive", "C:/NTUSER.DAT", status="complete", key_count=5),
            row("browser-parse-error", "C:/NTUSER.DAT", status="complete", key_count=5),
        ]
        self.persist()
        hive, other = self.mark("artifacts", "/artifacts/0", "browser"), self.mark("artifacts", "/artifacts/1", "browser")
        self.visits = [{**item, "details": {**item["details"], "status": "incomplete"}} for item in self.visits]
        marks = self.persist()["review_marks"]
        self.assertEqual((marks["linked"], marks["values_changed"]), (1, [{"target_type": hive[0], "target_id": hive[1]}]))
        self.assertEqual([item["target_id"] for item in marks["not_linked"]], [other[1]])
        self.assertEqual([self.row_of(hive), self.row_of(other)], [self.visits[0], None])

    def test_the_time_a_summary_was_written_does_not_hold_back_its_mark(self) -> None:
        summary = {"artifact_type": "kakaotalk-macos-summary", "path": "C:/kakao", "details": {"account_count": 2}}
        self.visits = [{**summary, "details": {"account_count": 2, "generated_at": "2026-01-01T00:00:00+00:00"}}]
        self.persist()
        target = self.mark("artifacts", "/artifacts/0", "browser")
        self.visits = [summary]
        self.assertEqual(self.persist()["review_marks"], {"linked": 1, "not_linked": []})
        self.assertEqual(self.row_of(target), summary)

    def test_a_second_file_row_of_the_same_path_is_not_guessed(self) -> None:
        hive = {"artifact_type": "registry-hive", "path": "C:/NTUSER.DAT", "details": {"key_count": 5}}
        self.visits = [hive]
        self.persist()
        target = self.mark("artifacts", "/artifacts/0", "browser")
        self.visits = [{**hive, "details": {"key_count": number}} for number in (6, 7)]
        self.assertEqual(self.persist()["review_marks"]["linked"], 0)
        self.assertIsNone(self.row_of(target))
    def test_a_mark_follows_the_row_of_a_file_whose_time_was_that_of_the_copy(self) -> None:
        own, copied = "2014-12-16T12:10:26", "2014-12-16T03:10:26+00:00"

        def archive(name: str, time: str, **values: object) -> dict[str, object]:
            return {"artifact_type": "archive-file-inventory", "path": f"C:/{name}.txt", "details": {"size": 5, "source_file_mtime": time, **values}}

        for row in self.files:
            row["modified_at"] = own
        self.visits = [archive("a", copied), archive("b", copied, entries=2), archive("c", copied), archive("d", copied)]
        self.persist()
        targets = [self.mark("artifacts", f"/artifacts/{index}", "browser") for index in range(4)]
        # WHY: evidence: b differs in another value too; c: the new time is not that of the file; d: two rows now
        self.visits = [archive("a", own), archive("b", own, entries=3), archive("c", "2020-01-01T00:00:00"), archive("d", own), archive("d", own)]
        self.assertEqual(self.persist()["review_marks"]["linked"], 1)  # type: ignore[index]
        self.assertEqual([self.row_of(target) for target in targets], [self.visits[0], None, None, None])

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

    def test_new_parser_does_not_carry_an_equal_table_to_different_evidence(self) -> None:
        def tables(version: str) -> list[dict[str, object]]:
            return [{"artifact_type": "srum-table", "path": "C:/SRUDB.dat",
                     "details": {"table_family": family, "source_offsets": [64, 128], "parser_version": version}}
                    for family in ("network-usage", "energy-usage", "push")]

        self.visits = tables("v1")
        self.persist()
        targets = [self.mark("artifacts", f"/artifacts/{index}", "browser") for index in range(3)]
        self.visits = tables("v2")[::-1]
        marks = self.persist(evidence=EvidenceState("other"))["review_marks"]
        self.assertEqual(marks["linked"], 0)
        self.assertEqual([row["reason"] for row in marks["not_linked"]], [EVIDENCE_CHANGED] * 3)
        self.assertEqual([self.row_of(target) for target in targets], [None] * 3)

    def test_no_verdict_or_bookmark_goes_along_without_proof_of_the_same_evidence(self) -> None:
        same = EvidenceState("unchanged")
        cases = (
            (same, EvidenceState("other"), EVIDENCE_CHANGED), (NO_STATE, same, NO_STATE.reason),
            (same, EvidenceState("", CHANGED_DURING_RUN), CHANGED_DURING_RUN), (NO_STATE, NO_STATE, NO_STATE.reason),
        )
        for before, now, reason in cases:
            with self.subTest(before=before, now=now):
                self.setUp()
                self.persist(evidence=before)
                targets = [self.mark("files", "/candidates/1"), self.mark("timeline", "/events/1")]
                case_json = self.output_dir / "rapidtriage-case.json"
                with mock.patch.object(case, "load_source_payload", read_json):
                    case.save_case_payload(case_json, case.create_or_update_case_payload(case_json, source_path=Path(self.outputs["files"]), source_pointer="/candidates/3"))
                decisions = self.decisions()
                # WHY: evidence: the outputs are the same byte for byte, so nothing but the state tells the evidence apart.
                record = self.persist(evidence=now)
                self.assertNotIn("reused", record)
                self.assertEqual(
                    sorted((item["target_type"], item["target_id"], item["reason"]) for item in record["review_marks"]["not_linked"]),
                    sorted((*target, reason) for target in targets),
                )
                self.assertEqual([self.row_of(target) for target in targets], [None, None])
                self.assertEqual(self.decisions(), decisions)
                self.assertEqual([item["reason"] for item in record["bookmarks"]["not_moved"]], [reason])
                (bookmark,) = read_json(case_json)["bookmarks"]
                self.assertEqual(bookmark["earlier"]["reason"], reason)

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


if __name__ == "__main__":
    unittest.main()

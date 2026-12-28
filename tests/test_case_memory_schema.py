"""Case-memory tables of the case DB (``core.case_db.case_memory``).

An older case DB gains the tables on its next writable open (twice is harmless, its data stays),
entries are append-only except their state, sources and events cannot change at all, the text
search finds Korean words with particles by trigram and 1-2 character terms by substring, text
is stored NFC, a mark's decision cites at most ``SOURCES_MAX`` rows, and a replay re-links a
note's rows by content (``source-relinked``) or leaves them ``unresolved``.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unicodedata
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.core import review_carryover
from rapidtriage.core.case import source_row_sha256
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.case_memory import (
    SOURCES_MAX,
    UNRESOLVED_TARGET,
    CaseMemoryError,
    MarkMemory,
    MemoryDraft,
    MemorySource,
    close_entry,
    get_entry,
    integrity_warnings,
    list_entries,
    mark_memory_scope,
    memory_tables_present,
    search_entries,
    write_entries,
    write_pending_mark_memory,
)
from rapidtriage.core.case_db.run_locator import RunLocatorIndex
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME, run_case_id

MEMORY_OBJECTS = ("case_memory_entry", "case_memory_source", "case_memory_event", "case_memory_fts")


def _source(locator: str = "/events/0", target_id: str = "1") -> MemorySource:
    return MemorySource(collection="timeline", kind="", locator=locator, target_type="event", target_id=target_id, row_sha256="a" * 64)


class CaseMemorySchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.path = Path(self._temp.name) / "case.db"
        self.database = CaseDatabase(self.path)
        self.database.initialize()
        self.database.create_case(case_id="c1", name="memory")

    def tearDown(self) -> None:
        self._temp.cleanup()

    def write(self, *drafts: MemoryDraft, author: str = "kim") -> list[dict[str, object]]:
        with self.database.write_transaction() as connection:
            return write_entries(connection, "c1", list(drafts), author=author)

    def test_an_older_case_db_gains_the_tables_twice_safely_and_keeps_its_data(self) -> None:
        self.database.mark_review(case_id="c1", target_type="analysis_row", target_id="a1/0", status="relevant", reviewer="kim")
        with closing(sqlite3.connect(self.path)) as connection:
            # WHY: the DB as it was before this schema extension existed.
            for name in ("case_memory_fts", "case_memory_event", "case_memory_source", "case_memory_entry"):
                connection.execute(f"DROP TABLE {name}")
            connection.commit()
            self.assertFalse(memory_tables_present(connection))
        for _ in range(2):
            self.database.initialize()
        with closing(sqlite3.connect(self.path)) as connection:
            names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
            self.assertGreaterEqual(names, set(MEMORY_OBJECTS))
            self.assertEqual(connection.execute("SELECT status FROM review_mark").fetchone()[0], "relevant")
        (entry,) = self.write(MemoryDraft(kind="fact", text="옛 DB에 쓴 사실", claim_level="observed", sources=[_source()]))
        self.assertRegex(str(entry["citation_id"]), r"^C1-MEM-0*1$")

    def test_a_read_only_older_db_still_reads_without_the_tables(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            for name in ("case_memory_fts", "case_memory_event", "case_memory_source", "case_memory_entry"):
                connection.execute(f"DROP TABLE {name}")
            connection.commit()
        with closing(sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual(list_entries(connection, "c1"), [])
            self.assertEqual(search_entries(connection, "c1", query="반출")[0], [])

    def test_db_export_warns_about_an_unresolved_replay_source(self) -> None:
        source = MemorySource("files", "", "/candidates/2", UNRESOLVED_TARGET, "", "a" * 64)
        (entry,) = self.write(MemoryDraft("fact", "missing in replay", sources=[source]), author="operator")
        report = self.database.export_reviewed_items(case_id="c1", include_case_memory=True)["case_memory"]

        self.assertFalse(report["rows_rechecked"])
        self.assertEqual(report["warnings"], [
            {"citation_id": entry["citation_id"], "locator": source.locator, "type": "unresolved"},
        ])
        source_line = next(line for line in report["markdown"].splitlines() if line.startswith("  - 근거:"))
        self.assertIn("미연결", source_line)
        self.assertNotIn("판정 unreviewed", source_line)

    def test_report_fact_heading_covers_heuristic_claims(self) -> None:
        self.write(MemoryDraft("fact", "inferred association", claim_level="heuristic", sources=[_source()]),
                   author="operator")
        report = self.database.export_reviewed_items(case_id="c1", include_case_memory=True)["case_memory"]
        heading = next(line for line in report["markdown"].splitlines() if line.startswith("### A."))
        self.assertIn("메모상 사실", heading)
        self.assertNotIn("관찰 기록", heading)
        self.assertIn("추정(heuristic)", report["markdown"])

    def test_entries_are_append_only_except_their_state(self) -> None:
        (entry,) = self.write(MemoryDraft(kind="open_item", text="남은 일", claim_level="analyst-judgement"))
        with closing(sqlite3.connect(self.path)) as connection:
            for sql in (
                "UPDATE case_memory_entry SET text = 'changed'",
                "UPDATE case_memory_entry SET kind = 'fact'",
                "UPDATE case_memory_entry SET author = 'lee'",
                "DELETE FROM case_memory_entry",
            ):
                with self.subTest(sql=sql), self.assertRaisesRegex(sqlite3.IntegrityError, "append-only"):
                    connection.execute(sql)
            connection.execute("UPDATE case_memory_entry SET state = 'done', closed_at = 'now', closed_by = 'kim'")
            connection.execute("UPDATE case_memory_entry SET state = 'withdrawn'")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "closed"):
                connection.execute("UPDATE case_memory_entry SET state = 'active'")
            connection.commit()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(list_entries(connection, "c1")[0]["citation_id"], entry["citation_id"])

    def test_sources_and_events_cannot_change(self) -> None:
        self.write(MemoryDraft(kind="fact", text="근거 있는 사실", claim_level="observed", sources=[_source()]))
        with closing(sqlite3.connect(self.path)) as connection:
            for table in ("case_memory_source", "case_memory_event"):
                for sql in (f"UPDATE {table} SET entry_id = 99", f"DELETE FROM {table}"):
                    with self.subTest(sql=sql), self.assertRaisesRegex(sqlite3.IntegrityError, "append-only"):
                        connection.execute(sql)

    def test_replacing_inserts_late_sources_and_closed_edits_are_refused(self) -> None:
        (entry,) = self.write(MemoryDraft(kind="fact", text="근거 있는 사실", claim_level="observed", sources=[_source()]))
        with closing(sqlite3.connect(self.path)) as connection:
            entry_id = connection.execute("SELECT id FROM case_memory_entry").fetchone()[0]
            for sql, args in (
                ("INSERT OR REPLACE INTO case_memory_entry (id, case_id, citation_id, kind, text, author, author_kind,"
                 " created_at) SELECT id, case_id, citation_id, kind, 'rewritten', author, author_kind, created_at"
                 " FROM case_memory_entry", ()),
                ("INSERT OR REPLACE INTO case_memory_source (entry_id, ordinal, collection, locator, target_type,"
                 " target_id, row_sha256) VALUES (?, 0, 'timeline', '/events/9', 'event', '9', ?)", (entry_id, "b" * 64)),
                ("INSERT INTO case_memory_source (entry_id, ordinal, collection, locator, target_type, target_id,"
                 " row_sha256) VALUES (?, 1, 'timeline', '/events/9', 'event', '9', ?)", (entry_id, "b" * 64)),
                ("INSERT OR REPLACE INTO case_memory_event (id, entry_id, case_id, action, actor, at)"
                 " SELECT id, entry_id, case_id, action, 'lee', at FROM case_memory_event", ()),
                ("INSERT OR REPLACE INTO audit_event (id, citation_id, case_id, actor, action, timestamp, params_json)"
                 " SELECT id, citation_id, case_id, 'lee', action, timestamp, '{}' FROM audit_event"
                 " WHERE action = 'memory.created'", ()),
            ):
                with self.subTest(sql=sql), self.assertRaisesRegex(sqlite3.IntegrityError, "append-only"):
                    connection.execute(sql, args)
            connection.execute("UPDATE case_memory_entry SET state = 'withdrawn', close_reason = 'wrong row'")
            for sql in ("UPDATE case_memory_entry SET close_reason = 'other'", "UPDATE case_memory_entry SET closed_by = 'lee'"):
                with self.subTest(sql=sql), self.assertRaisesRegex(sqlite3.IntegrityError, "closed"):
                    connection.execute(sql)
        with closing(sqlite3.connect(self.path)) as connection:
            (stored,) = list_entries(connection, "c1")
        self.assertEqual(stored["citation_id"], entry["citation_id"])
        self.assertEqual(stored["text"], "근거 있는 사실")
        self.assertEqual([source["row_sha256"] for source in stored["sources"]], ["a" * 64])

    def test_trigram_finds_words_with_particles_and_short_terms_scan_the_text(self) -> None:
        self.write(
            MemoryDraft(kind="decision", text="E: 드라이브로 설계도면을 반출함", claim_level="analyst-judgement"),
            MemoryDraft(kind="decision", text="Logitech 수신기는 표시하지 않음", claim_level="analyst-judgement"),
        )
        with closing(sqlite3.connect(self.path)) as connection:
            found, mode = search_entries(connection, "c1", query="설계도면")
            self.assertEqual((mode, [entry["text"] for entry in found]), ("trigram", ["E: 드라이브로 설계도면을 반출함"]))
            found, mode = search_entries(connection, "c1", query="도면을")
            self.assertEqual(len(found), 1)
            found, mode = search_entries(connection, "c1", query="반출")
            self.assertEqual((mode, len(found)), ("substring", 1))
            found, mode = search_entries(connection, "c1", query="수신")
            self.assertEqual((mode, len(found)), ("substring", 1))

    def test_text_is_stored_nfc_and_an_nfd_query_finds_it(self) -> None:
        nfd = unicodedata.normalize("NFD", "고객명단 파일 반출")
        (entry,) = self.write(MemoryDraft(kind="hypothesis", text=nfd, claim_level="heuristic"))
        self.assertEqual(entry["text"], unicodedata.normalize("NFC", nfd))
        with closing(sqlite3.connect(self.path)) as connection:
            stored = connection.execute("SELECT text FROM case_memory_entry").fetchone()[0]
            self.assertTrue(unicodedata.is_normalized("NFC", stored))
            audited = json.loads(connection.execute("SELECT params_json FROM audit_event WHERE action = 'memory.created'").fetchone()[0])
            self.assertEqual((audited["text"], audited["text_sha256"]), (stored, hashlib.sha256(stored.encode()).hexdigest()))
            found, _ = search_entries(connection, "c1", query=unicodedata.normalize("NFD", "고객명단"), states=())
            self.assertEqual(len(found), 1)

    def test_the_writer_refuses_drafts_the_api_would_refuse(self) -> None:
        for draft, detail in (
            (MemoryDraft("fact", "근거 없는 사실"), "근거 행이 하나 이상"),
            (MemoryDraft("fact", "해석", claim_level="analyst-judgement", sources=[_source()]), "observed 또는 heuristic"),
            (MemoryDraft("verdict", "종류 없음"), "kind는"),
        ):
            with self.subTest(draft=draft), self.assertRaisesRegex(CaseMemoryError, detail):
                self.write(draft)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM case_memory_entry").fetchone()[0], 0)

    def test_a_direct_edit_of_the_db_file_shows_in_the_report(self) -> None:
        fact, decision, cited_late, backdated = (
            self.write(MemoryDraft("fact", "kim original", sources=[_source()]))[0],
            self.write(MemoryDraft("decision", "보류"))[0],
            self.write(MemoryDraft("open_item", "남은 일"))[0],
            self.write(MemoryDraft("hypothesis", "반출 의심"))[0],
        )
        with closing(sqlite3.connect(self.path)) as connection:
            # WHY: whoever can write the SQLite file can drop the append-only triggers first.
            connection.execute("DROP TRIGGER case_memory_entry_immutable")
            connection.execute("UPDATE case_memory_entry SET text = 'lee FORGED' WHERE citation_id = ?", (fact["citation_id"],))
            connection.execute("UPDATE case_memory_entry SET state = 'withdrawn' WHERE citation_id = ?", (decision["citation_id"],))
            connection.execute("UPDATE case_memory_entry SET created_at = '2020-01-01T00:00:00Z' WHERE citation_id = ?",
                               (backdated["citation_id"],))
            connection.execute("DROP TRIGGER case_memory_source_no_replace")
            entry_id = connection.execute("SELECT id FROM case_memory_entry WHERE citation_id = ?", (cited_late["citation_id"],)).fetchone()[0]
            connection.execute(
                "INSERT INTO case_memory_source (entry_id, ordinal, collection, locator, target_type, target_id, row_sha256)"
                " VALUES (?, 0, 'timeline', '/events/9', 'event', '9', ?)", (entry_id, "b" * 64),
            )
            connection.commit()
            warnings = integrity_warnings(connection, "c1")
            self.assertEqual(integrity_warnings(connection, "c1", str(fact["citation_id"])),
                             [{"citation_id": fact["citation_id"], "type": "audit-mismatch"}])
        expected = [
            {"citation_id": fact["citation_id"], "type": "audit-mismatch"},
            {"citation_id": decision["citation_id"], "type": "state-unrecorded"},
            {"citation_id": cited_late["citation_id"], "type": "audit-mismatch"},
            {"citation_id": backdated["citation_id"], "type": "audit-mismatch"},
        ]
        self.assertEqual(warnings, expected)
        report = self.database.export_reviewed_items(case_id="c1", include_case_memory=True)["case_memory"]
        self.assertEqual(report["warnings"], expected)
        self.assertIn("감사 기록과 다름", report["markdown"])
        self.assertIn("변경 이력과 맞지 않음", report["markdown"])

    def test_a_note_dropped_with_its_table_is_reported_missing(self) -> None:
        (entry,) = self.write(MemoryDraft("decision", "보류"))
        with closing(sqlite3.connect(self.path)) as connection:
            for name in ("case_memory_fts", "case_memory_event", "case_memory_source", "case_memory_entry"):
                connection.execute(f"DROP TABLE {name}")
            connection.commit()
        self.database.initialize()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(integrity_warnings(connection, "c1"), [{"citation_id": entry["citation_id"], "type": "entry-missing"}])

    def test_close_rules_and_history(self) -> None:
        (item,) = self.write(MemoryDraft(kind="open_item", text="확인할 것", claim_level="analyst-judgement"))
        with self.database.write_transaction() as connection:
            close_entry(connection, "c1", str(item["citation_id"]), action="done", actor="kim")
            close_entry(connection, "c1", str(item["citation_id"]), action="reopen", actor="kim")
            close_entry(connection, "c1", str(item["citation_id"]), action="withdraw", actor="kim", reason="중복")
            got = get_entry(connection, "c1", str(item["citation_id"]))
        self.assertEqual([event["action"] for event in got["events"]], ["created", "done", "reopened", "withdrawn"])
        with closing(sqlite3.connect(self.path)) as connection:
            audits = [row[0] for row in connection.execute("SELECT action FROM audit_event WHERE action LIKE 'memory.%' ORDER BY id")]
        self.assertEqual(audits, ["memory.created", "memory.done", "memory.reopened", "memory.withdrawn"])

    def test_a_mark_decision_cites_at_most_the_source_limit_and_keeps_the_selection(self) -> None:
        targets = [
            {"collection": "timeline", "kind": "", "locator": f"/events/{n}", "target_type": "event", "target_id": str(n + 1)}
            for n in range(SOURCES_MAX + 50)
        ]
        memory = MarkMemory(
            text="전부 검토 필요",
            claim_level="analyst-judgement",
            author="agent:bot",
            sources={("timeline", "", str(t["locator"])): _source(str(t["locator"])) for t in targets},
            payload={"selection": {"timeline": {"from": "2026-04-20"}}, "selected_count": len(targets), "sources_truncated": True},
        )
        with mark_memory_scope(memory), self.database.write_transaction() as connection:
            write_pending_mark_memory(connection, "c1", targets)
        written = memory.written
        assert written is not None
        self.assertEqual(written["source_count"], SOURCES_MAX)
        with closing(sqlite3.connect(self.path)) as connection:
            payload = json.loads(connection.execute("SELECT payload_json FROM case_memory_event").fetchone()[0])
        self.assertEqual((payload["selected_count"], payload["sources_truncated"]), (SOURCES_MAX + 50, True))
        self.assertEqual(payload["selection"], {"timeline": {"from": "2026-04-20"}})


class CaseMemoryReplayTests(unittest.TestCase):
    def test_replay_relinks_moved_rows_and_lists_a_note_with_a_missing_one(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            selection = base / "selection"
            selection.mkdir()
            for name in ("a.txt", "b.txt", "c.txt"):
                (selection / name).write_text(f"synthetic {name}", encoding="utf-8")
            files = run_files_scan(selection, inventory_all_files=True)
            names = [Path(str(row["path"])).name for row in files["candidates"]]
            self.assertEqual(sorted(names), ["a.txt", "b.txt", "c.txt"])

            def make_run(output: Path, candidates: list[dict]) -> tuple[CaseDatabase, dict[str, object]]:
                output.mkdir()
                files_path = output / "rapidtriage-files.json"
                files_path.write_text(json.dumps({**files, "candidates": candidates}), encoding="utf-8")
                summary_path = output / "rapidtriage-run-summary.json"
                summary = {"root": str(selection), "outputs": {"files": str(files_path), "summary": str(summary_path)}}
                summary_path.write_text(json.dumps(summary), encoding="utf-8")
                database = CaseDatabase(output / CASE_DB_FILE_NAME)
                database.import_run_output(summary, case_id=run_case_id(output), hash_files=False)
                return database, summary

            original = base / "original"
            source_db, summary = make_run(original, files["candidates"])
            case_id = run_case_id(original)
            first, last = 0, len(names) - 1
            with source_db.write_transaction() as connection:
                index = RunLocatorIndex(connection, case_id, summary["outputs"], output_dir=original)
                sources = []
                for ordinal in (first, last):
                    locator = f"/candidates/{ordinal}"
                    target = index.resolve("files", locator)
                    assert target is not None
                    sources.append(MemorySource(collection="files", kind="", locator=locator, target_type=target[0],
                                                target_id=target[1], row_sha256=source_row_sha256(files["candidates"][ordinal])))
                both, note = write_entries(
                    connection, case_id,
                    [
                        MemoryDraft(kind="fact", text="두 파일", claim_level="observed", sources=sources),
                        MemoryDraft(kind="fact", text="한 파일", claim_level="observed", sources=sources[1:]),
                    ],
                    author="agent:bot@kim",
                )
                write_entries(connection, case_id, [MemoryDraft(kind="hypothesis", text="철회될 가설", claim_level="heuristic")],
                              author="kim")
                withdrawn = list_entries(connection, case_id, kinds=("hypothesis",))[0]
                close_entry(connection, case_id, str(withdrawn["citation_id"]), action="withdraw", actor="kim", reason="x")
            moved = list(reversed(files["candidates"]))[:-1]
            replay = base / "replay"
            target_db, replay_summary = make_run(replay, moved)
            record = review_carryover.carry_review_decisions(
                original_output=original, recorded_output_dir=str(original), recorded_root=str(selection),
                replay_output=replay, replay_summary=replay_summary,
            )
            self.assertEqual(record["summary"]["case_memory"], {"found": 2, "carried": 1, "not_carried": 1})
            left, carried = record["case_memory"]
            self.assertEqual((left["citation_id"], left["note"], left["reason"]), (both["citation_id"], "두 파일", "row-changed"))
            self.assertEqual(carried["citation_id"], note["citation_id"])
            with target_db.connect() as connection:
                (entry,) = list_entries(connection, run_case_id(replay))
                got = get_entry(connection, run_case_id(replay), str(entry["citation_id"]))
            self.assertEqual((got["author"], got["text"], got["kind"]), ("agent:bot@kim", "한 파일", "fact"))
            (relinked,) = got["sources"]
            self.assertEqual(relinked["locator"], "/candidates/0")
            self.assertEqual(relinked["row_sha256"], source_row_sha256(moved[0]))
            actions = [event["action"] for event in got["events"]]
            self.assertEqual(actions, ["created", "source-relinked"])
            statuses = {item["status"] for item in got["events"][1]["payload"]["sources"]}
            self.assertEqual(statuses, {"relinked"})
            self.assertEqual(got["events"][0]["payload"]["carried_from"]["citation_id"], note["citation_id"])


if __name__ == "__main__":
    unittest.main()

"""The case search leaves an earlier import's row out only when a later import holds the very same row."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_export import build_case_uco_document
from rapidtriage.core.cross_case import correlate_case_databases
from rapidtriage.core.rules import load_rule_set
from rapidtriage.core.run import run_triage_mode
from tests import no_browser  # noqa: F401

RULES = {
    "yara": ("a.yar", 'rule {name} {{ strings: $a = "{value}" condition: any of them }}'),
    "yaml": ("a.yaml", 'rules:\n  - name: {name}\n    keywords: ["{value}"]\n'),
    "indicators": ("a.json", '{{"rules": [{{"name": "{name}", "domains": ["{value}"]}}, {{"name": "{name}-file", "hashes": ["{digest}"]}}]}}'),
}
KEYWORDS = ("AlphaCase", "BetaCase", "site3.example", "site4.example", "memo", "계약서", "a0@site3.example", "2024")


class SameRowsOfTwoImportsTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.source = self.base / "evidence"
        self.source.mkdir()
        for index, site in enumerate(("site3.example", "site4.example")):
            (self.source / f"memo{index}.txt").write_text(f"계약서 https://{site}/page", encoding="utf-8")
            (self.source / f"mail{index}.eml").write_text(
                f"From: a{index}@{site}\nTo: b@y.example\nSubject: memo\nDate: Mon, 01 Jan 2024 00:00:0{index} +0000\n\nhttps://{site}/x\n",
                encoding="utf-8",
            )
        history = self.source / "Users/kim/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"
        history.parent.mkdir(parents=True)
        history.write_text("Invoke-WebRequest https://site3.example/tool.ps1\n", encoding="utf-8")
        self.output = self.base / "out"

    def run_with(self, **options: object) -> dict[str, object]:
        options = {"mode": "fraud", **options}
        record = run_triage_mode(self.source, output_dir=self.output, resume=True, **options)["case_db"]
        self.assertEqual(record["status"], "completed", record)
        return record

    def rule_set(self, kind: str, name: str, value: str) -> object:
        file_name, text = RULES[kind]
        path = self.base / name / file_name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text.format(name=name, value=value, digest=("a" if name == "AlphaCase" else "b") * 64), encoding="utf-8")
        return load_rule_set(path)

    def imports(self) -> int:
        with closing(sqlite3.connect(self.output / "rapidtriage-case.db")) as connection:
            return connection.execute("SELECT COUNT(*) FROM evidence_source").fetchone()[0]

    def shown(self, *keywords: str) -> list[str]:
        """What the search shows of every hit, without the numbers that only name the import."""
        database = CaseDatabase(self.output / "rapidtriage-case.db")
        (case,) = database.list_cases()
        found = []
        for keyword in keywords:
            for match in database.search_case(case_id=case.case_id, keywords=[keyword], limit=0)["matches"]:
                metadata = {key: value for key, value in dict(match.get("metadata") or {}).items() if key != "source_locator"}
                values = [match.get(key) for key in ("source", "kind", "title", "path", "timestamp", "preview")]
                found.append(json.dumps([keyword, *values, metadata], ensure_ascii=False, sort_keys=True, default=str))
        return sorted(found)

    def assert_nothing_is_missing(self) -> None:
        """Every hit is still shown when the record of the left-out rows is dropped, and none is new then."""
        shown = self.shown(*KEYWORDS)
        with closing(sqlite3.connect(self.output / "rapidtriage-case.db")) as connection:
            connection.execute("DROP TABLE IF EXISTS superseded_row")
            connection.commit()
        everything = self.shown(*KEYWORDS)
        self.assertEqual(set(shown), set(everything))
        self.assertLess(len(shown), len(everything))

    def test_other_rules(self) -> None:
        for kind in RULES:
            with self.subTest(kind=kind):
                self.output = self.base / f"out-{kind}"
                self.run_with(rule_set=self.rule_set(kind, "AlphaCase", "site3.example"))
                alpha = self.shown("AlphaCase")
                self.assertTrue(alpha)
                record = self.run_with(rule_set=self.rule_set(kind, "BetaCase", "site4.example"))
                self.assertEqual(self.imports(), 2)
                self.assertEqual(self.shown("AlphaCase"), alpha)
                self.assertTrue(self.shown("BetaCase"))
                self.assertGreater(record["same_rows_of_earlier_imports"], 0)
                self.assert_nothing_is_missing()

    def test_another_mode(self) -> None:
        self.run_with()
        fraud = set(self.shown(*KEYWORDS))
        self.run_with(mode="recovery")
        self.assertEqual(self.imports(), 2)
        self.assertLessEqual(fraud, set(self.shown(*KEYWORDS)))
        self.assert_nothing_is_missing()

    def test_a_mode_whose_file_list_leaves_out_the_source_of_a_record(self) -> None:
        export = self.source / "mobile-export"
        export.mkdir()
        (export / "contacts.csv").write_text(
            "display_name,phone_number,email,address\nKim Alpha,010-1234-5678,,\nLee Alpha,010-****-5678,,\n", encoding="utf-8"
        )
        (export / "export-metadata.json").write_text('{"vendor_tool": "Cellebrite Physical Analyzer"}', encoding="utf-8")
        self.run_with(mode="hacking")
        once = self.shown("Alpha")
        self.assertTrue(once)
        self.run_with(mode="hacking", max_file_count=1)
        with closing(sqlite3.connect(self.output / "rapidtriage-case.db")) as connection:
            links = connection.execute(
                "SELECT evidence_source_id, COUNT(file_record_id) FROM artifact WHERE artifact_type = 'mobile-contact' GROUP BY 1"
            ).fetchall()
        self.assertEqual(links, [(1, 2), (2, 0)])
        self.assertEqual(self.shown("Alpha"), once)

        other = self.base / "other.db"
        CaseDatabase(other).create_case(case_id="OTHER")
        with closing(sqlite3.connect(other)) as connection, connection:
            connection.execute(
                "INSERT INTO artifact (citation_id, case_id, artifact_type, parser_name, data_json, created_at)"
                " VALUES ('O-1', 'OTHER', 'mobile-contact', 'fixture', ?, '')",
                (json.dumps({"details": {"phone_number": "01012345678"}}),),
            )
        report = correlate_case_databases([self.output / "rapidtriage-case.db", other])
        self.assertEqual([entry["occurrence_count"] for entry in report["shared_contacts"]], [2])
        masked = {row["scope"]: row["masked_value_count"] for row in report["shared_contacts_coverage"]["scopes"]}
        self.assertEqual(sorted(masked.values()), [0, 1])

    def test_the_first_rules_again(self) -> None:
        for name, value in (("AlphaCase", "site3.example"), ("BetaCase", "site4.example"), ("AlphaCase", "site3.example")):
            self.run_with(rule_set=self.rule_set("yara", name, value))
        self.assertEqual(self.imports(), 3)
        self.assert_nothing_is_missing()

    def test_another_program_version(self) -> None:
        self.run_with()
        changed = "UPDATE artifact SET parser_version = 'next' WHERE evidence_source_id = ? AND artifact_type LIKE 'email%'"

        def next_version(connection: sqlite3.Connection, _previous: int, current: int) -> bool:
            connection.execute(changed, (current,))
            connection.execute("UPDATE event SET description = description || ' (UTC)' WHERE evidence_source_id = ?", (current,))
            return False

        with mock.patch("rapidtriage.core.run.persist._same_indexed_rows", side_effect=next_version):
            self.run_with()
        self.assertEqual(self.imports(), 2)
        self.assert_nothing_is_missing()

    def test_a_new_reader_shows_an_unchanged_row_once_and_a_changed_one_twice(self) -> None:
        self.run_with()
        path = self.output / "rapidtriage-case.db"
        before = self.shown("memo", "site3.example", "site4.example")

        def next_version(connection: sqlite3.Connection, _previous: int, current: int) -> bool:
            rows = connection.execute(
                "SELECT id, data_json FROM artifact WHERE evidence_source_id = ? AND artifact_type LIKE 'email%' AND data_json <> ''", (current,)
            ).fetchall()
            self.assertEqual(len(rows), 2)
            for row_id, text in rows:
                data = json.loads(text)
                data.update(indexed_row_sha256="0" * 64, new_field="added")
                connection.execute("UPDATE artifact SET parser_version = 'next', data_json = ? WHERE id = ?", (json.dumps(data), row_id))
            connection.execute("UPDATE file_record SET size_bytes = size_bytes + 1 WHERE evidence_source_id = ? AND path LIKE '%memo0.txt'", (current,))
            return False

        with mock.patch("rapidtriage.core.run.persist._same_indexed_rows", side_effect=next_version):
            self.run_with()
        with closing(sqlite3.connect(path)) as connection:
            hidden = dict(connection.execute("SELECT target_type, COUNT(*) FROM superseded_row GROUP BY 1"))
            held = {
                table: connection.execute(f"SELECT COUNT(*) FROM {table} WHERE evidence_source_id = 1").fetchone()[0] for table in hidden
            }
        self.assertEqual({table: held[table] - count for table, count in hidden.items() if held[table] != count}, {"file_record": 1})
        self.assertEqual(len(self.shown("memo", "site3.example", "site4.example")), len(before) + 1)
        database = CaseDatabase(path)
        with database.connect() as connection:
            document = build_case_uco_document(connection, database.list_cases()[0].case_id)
        files = [node for node in document["@graph"] if "uco-observable:File" in node.get("@type", ())]
        self.assertEqual(len(files), held["file_record"] + 1)
        left_out = document["rapidtriage:exportSummary"]["same_rows_of_earlier_imports"]
        self.assertEqual([left_out[table] for table in ("file_record", "artifact", "event")], [hidden[table] for table in ("file_record", "artifact", "event")])

    def test_the_answer_says_how_many_rows_are_left_out(self) -> None:
        self.run_with()
        database = CaseDatabase(self.output / "rapidtriage-case.db")
        (case,) = database.list_cases()

        def left_out() -> int:
            return database.search_case(case_id=case.case_id, keywords=["memo"])["summary"]["same_row_in_later_import_count"]

        self.assertEqual(left_out(), 0)
        with mock.patch("rapidtriage.core.run.persist._same_indexed_rows", return_value=False):
            record = self.run_with()
        self.assertEqual(left_out(), record["same_rows_of_earlier_imports"])
        self.assertGreater(left_out(), 0)

    def test_a_row_the_earlier_import_held_twice_is_left_out_once(self) -> None:
        self.run_with()
        with closing(sqlite3.connect(self.output / "rapidtriage-case.db")) as connection:
            columns = "case_id, evidence_source_id, path, normalized_path, extension, mime_type, size_bytes, hash_sha256, modified_at"
            connection.execute(
                f"INSERT INTO file_record (citation_id, {columns}) SELECT 'TWICE-1', {columns} FROM file_record WHERE path LIKE '%memo0.txt'"
            )
            connection.commit()
        twice = len(self.shown("memo0"))
        with mock.patch("rapidtriage.core.run.persist._same_indexed_rows", return_value=False):
            self.run_with()
        self.assertEqual(len(self.shown("memo0")), twice)


if __name__ == "__main__":
    unittest.main()

"""A mark follows its row to a newer parser's import only when the recorded evidence values say that it is the same record."""

from __future__ import annotations

import json
import random
import sqlite3
import unittest
from collections.abc import Callable
from unittest import mock

from rapidtriage.core.case_db import row_links
from rapidtriage.core.case_db.helpers import artifact_title
from rapidtriage.core.evidence_text import json_text, plain_text

Rows = list[dict[str, object]]


def follow(old: Rows, new: Rows, *, kind: str = "shimcache-entry") -> dict[int, int]:
    """``{place in old: place in new}`` of the rows a mark is carried over for; every row of ``old`` is marked."""
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute("CREATE TABLE artifact (id INTEGER PRIMARY KEY, evidence_source_id, artifact_type, parser_name, title, data_json)")
    connection.execute("CREATE TABLE file_record (evidence_source_id, normalized_path, modified_at)")
    for source, base, rows in ((1, 0, old), (2, 1000, new)):
        for place, details in enumerate(rows):
            data = {"path": "C:/Windows/SYSTEM", "details": details, "source_locator": {"output_name": "artifacts_x", "row_index": place}}
            title = artifact_title({"artifact_type": kind, "details": details})
            connection.execute("INSERT INTO artifact VALUES (?, ?, ?, 'p', ?, ?)", (base + place, source, kind, title, json.dumps(data)))
    found = row_links.follow_rows(connection, "artifact", range(len(old)), 1, 2)
    connection.close()
    return {place: row_id - 1000 for place, row_id in found.items()}


def followed_by_path(rows: list[tuple[int, str, str, int]], targets: set[int], write: Callable[[object], str]) -> list[tuple[int, int]]:
    """What is followed between two imports that hold the same ``(id, path, name, order)``, in the order of the answer."""
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute("CREATE TABLE artifact (id INTEGER PRIMARY KEY, evidence_source_id, artifact_type, parser_name, title, data_json)")
    connection.execute("CREATE TABLE file_record (evidence_source_id, normalized_path, modified_at)")
    for source in (1, 2):
        for row_id, path, name, order in rows:
            # WHY: provenance: the second import names another parser version in the rows whose order is 1, so they are found by a later comparison.
            more = {"parser_version": "v2"} if order == 1 and source == 2 else {}
            data = {"path": path, "details": {"entry_name": name, "cache_order": order, **more}, "source_locator": {"output_name": "artifacts_x"}}
            connection.execute("INSERT INTO artifact VALUES (?, ?, 'shimcache-entry', 'p', ?, ?)", (row_id + 1000 * source, source, plain_text(name), write(data)))
    found = row_links.follow_rows(connection, "artifact", {1000 + row_id for row_id in targets}, 1, 2)
    connection.close()
    return [(old - 1000, new - 2000) for old, new in found.items()]


def entry(name: str, order: int, **more: object) -> dict[str, object]:
    return {"entry_name": name, "last_modified_at": f"2024-01-{1 + len(name):02d}T00:00:00+00:00", "cache_order": order, "parser_version": "v1", **more}


class RereadRowTests(unittest.TestCase):
    def test_entries_that_shift_by_one_keep_their_own_mark(self) -> None:
        old = [entry("wiper.exe", 0), entry("notepad.exe", 1)]
        new = [entry("psexec64.exe", 0, exec_flag=1), entry("wiper.exe", 1, exec_flag=1), entry("notepad.exe", 2, exec_flag=1)]
        self.assertEqual(follow(old, new), {0: 1, 1: 2})
        self.assertEqual(follow(old, new[:2]), {0: 1})

    def test_names_decoded_and_then_sorted_do_not_swap_marks(self) -> None:
        old = [{"entry_name": "\ufffd\ufffd.hwp", "cache_order": 0}, {"entry_name": "\ufffd\ufffd\ufffd.hwp", "cache_order": 1}]
        new = [{"entry_name": "가격.hwp", "cache_order": 0}, {"entry_name": "계약서.hwp", "cache_order": 1}]
        self.assertEqual(follow(old, new), {})
        # WHY: the record number still says which record of the evidence file it is, once its name is decoded.
        for rows in (old, new):
            for row in rows:
                row["record_id"] = 7 if row["entry_name"] in ("\ufffd\ufffd.hwp", "계약서.hwp") else 8
        self.assertEqual(follow(old, new), {0: 1, 1: 0})

    def test_a_record_that_is_gone_leaves_no_mark_on_the_one_found_instead(self) -> None:
        self.assertEqual(follow([entry("wiper.exe", 0)], [entry("psexec.exe", 0, exec_flag=1)]), {})
        # WHY: the same name with another recorded timestamp is another record.
        later = {**entry("wiper.exe", 0, exec_flag=1), "last_modified_at": "2024-02-01T00:00:00+00:00"}
        self.assertEqual(follow([entry("wiper.exe", 0)], [later]), {})
        # WHY: the time stands under another field name; both rows record a timestamp and none is shared.
        renamed = {"entry_name": "wiper.exe", "run_at": "2024-02-01T00:00:00+00:00"}
        self.assertEqual(follow([entry("wiper.exe", 0)], [renamed]), {})
        self.assertEqual(follow([entry("wiper.exe", 0)], [{**renamed, "run_at": "2024-01-10T00:00:00+00:00"}]), {0: 0})

    def test_a_row_without_a_name_is_followed_only_with_the_same_evidence_fields(self) -> None:
        old = {"string_samples": ["a"], "size": 5}
        self.assertEqual(follow([old], [{**old, "parser_version": "v2"}]), {0: 0})
        for other in ({**old, "size": 6}, {**old, "scan_bytes": 5}, {"size": 5, "found_text": ["b"]}):
            self.assertEqual(follow([old], [other]), {}, other)
        self.assertEqual(follow([old, {**old, "size": 7}], [{**old, "x": 1}, {**old, "size": 7, "x": 1}]), {})

    def test_a_field_the_program_does_not_derive_tells_two_records_apart(self) -> None:
        times = {"timestamp": "2024-01-01T00:00:00+00:00", "display_name": "First user"}
        for field, one, other in (
            ("bundle_id", "com.evil.wiper", "com.apple.Notes"), ("profile", "Default", "Profile 1"), ("source_row_id", 4, 5),
            ("http_status", 200, 404), ("exit_status", 0, 1), ("password_status", "set", "empty"), ("sequence", 2, 3),
            ("mru_position", 0, 1), ("field_nobody_knows", "a", "b"),
        ):
            with self.subTest(field):
                self.assertEqual(follow([{**times, field: one}], [{**times, field: other, "added": 1}]), {})
                self.assertEqual(follow([{**times, field: one}], [{**times, field: one, "added": 1}]), {0: 0})

    def test_only_a_mapping_is_a_statement_of_the_program(self) -> None:
        row = {"entry_name": "a.exe"}
        block = [{**row, "validation_plan": {"slots": count}} for count in (1, 2)]
        self.assertEqual(follow(block[:1], block[1:]), {0: 0})
        self.assertEqual(follow([{**row, "validation_plan": "A"}], [{**row, "validation_plan": "B"}]), {})
        self.assertEqual(follow([{**row, "start": 2, "start_label": "a"}], [{**row, "start": 2, "start_label": "b"}]), {0: 0})
        self.assertEqual(follow([{**row, "start_label": "a"}], [{**row, "start_label": "b"}]), {})

    def test_the_key_or_store_of_a_record_is_not_its_name(self) -> None:
        for container in ("key_path", "store_path"):
            shared = {container: "HKU/S-1/RecentDocs", "last_modified_at": "2024-01-01T00:00:00+00:00"}
            undecoded, decoded = {**shared, "value_name": "\ufffd\ufffd.hwp"}, {**shared, "value_name": "가격.hwp"}
            self.assertEqual(follow([undecoded], [decoded]), {})
            self.assertEqual(follow([{**undecoded, "cell_offset": 64}], [{**decoded, "cell_offset": 64}]), {0: 0})
            self.assertEqual(follow([{**shared, "data_text": "a"}], [{**shared, "decoded_text": "b"}]), {})

    def test_a_path_that_is_not_valid_unicode_is_followed_as_the_case_database_writes_it(self) -> None:
        rows = [(1, "C:/x/doc\ud800가.txt", "doc\ud800가.txt", 0), (2, 'C:/x/a "q"\\b.txt', "가격.hwp", 0), (3, "C:/x/other.txt", "other.txt", 0)]
        for write in (json.dumps, json_text):
            for few in (0, 16):
                with self.subTest(few=few), mock.patch.object(row_links, "_FEW_PATHS", few):
                    self.assertEqual(followed_by_path(rows, {1, 2}, write), [(1, 1), (2, 2)])

    def test_indicators_and_rows_of_one_type_do_not_hide_each_other(self) -> None:
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        connection.execute("CREATE TABLE artifact (id INTEGER PRIMARY KEY, evidence_source_id, artifact_type, parser_name, title, data_json)")
        raw = json.dumps({"details": {"raw": {"type": "url", "value": "http://x"}}})
        for row_id, source, parser, title, data in (
            (1, 1, "rapidtriage-indicators", "old title", raw), (2, 1, "p", "a.exe", json.dumps({"path": "C:/a", "details": {"entry_name": "a.exe"}})),
            (11, 2, "rapidtriage-indicators", "new title", raw), (12, 2, "p", "a.exe", json.dumps({"path": "C:/a", "details": {"entry_name": "a.exe"}})),
        ):
            connection.execute("INSERT INTO artifact VALUES (?, ?, 'url', ?, ?, ?)", (row_id, source, parser, title, data))
        self.assertEqual(row_links.follow_rows(connection, "artifact", {1, 2}, 1, 2), {1: 11, 2: 12})
        connection.close()

    def test_followed_rows_come_in_the_order_of_the_rows(self) -> None:
        rows = [(1, "C:/a", "a.exe", 1), (2, "C:/b", "b.exe", 0), (3, "C:/c", "c.exe", 0)]
        self.assertEqual(followed_by_path(rows, {3, 1, 2}, json.dumps), [(1, 1), (2, 2), (3, 3)])

    def test_reordered_rows_and_copies(self) -> None:
        names = ["a.exe", "bb.exe", "ccc.exe"]
        old = [entry(name, order) for order, name in enumerate(names)]
        new = [entry(name, order, exec_flag=1) for order, name in enumerate(reversed(names))]
        self.assertEqual(follow(old, new), {0: 2, 1: 1, 2: 0})
        self.assertEqual(follow([old[0], {**old[0], "cache_order": 9}, old[1]], [{**new[2], "cache_order": 1}, new[2], new[1]]), {2: 2})
        self.assertEqual(follow(old[:1], [new[2], {**new[2], "cache_order": 9}]), {})

    def test_a_corrected_evidence_value_is_not_followed(self) -> None:
        self.assertEqual(follow([entry("a.exe", 0, process_id=4)], [entry("a.exe", 0, process_id=856)]), {})

    def test_a_file_with_too_many_rows_is_reported_not_searched(self) -> None:
        old, new = [entry("a.exe", 0), entry("bb.exe", 1)], [entry("a.exe", 0, x=1), entry("bb.exe", 1, x=1)]
        with mock.patch.object(row_links, "REREAD_GROUP_ROWS_MAX", 1):
            self.assertEqual(follow(old, new), {})
        self.assertEqual(follow(old, new), {0: 0, 1: 1})

    def test_random_parser_changes_move_no_mark_to_another_record(self) -> None:
        chance = random.Random(20261225)
        followed = 0
        for _round in range(300):
            records = [
                (f"{chance.choice('abc')}{chance.choice(['.exe', '.dll'])}", f"2024-01-0{chance.randint(1, 3)}T00:00:00+00:00", chance.choice([None, 1, 2]))
                for _ in range(chance.randint(1, 6))
            ]
            kept = [number for number in range(len(records)) if chance.random() > 0.2]
            if chance.random() < 0.4:
                kept.append(len(records))
                records.append(("new.exe", "2024-01-09T00:00:00+00:00", 3))
            if chance.random() < 0.5:
                chance.shuffle(kept)
            lost_names = chance.random() < 0.3
            old = [
                {"entry_name": "\ufffd" if lost_names else name, "last_modified_at": at, "exec_flag": flag, "cache_order": place}
                for place, (name, at, flag) in enumerate(records[: len(records) - (len(records) - 1 in kept and records[-1][0] == "new.exe")])
            ]
            new = [
                {"entry_name": records[number][0], "last_modified_at": records[number][1], "exec_flag": records[number][2], "cache_order": place, "added": 1}
                for place, number in enumerate(kept)
            ]
            for place, other in follow(old, new).items():
                followed += 1
                self.assertEqual(records[place], records[kept[other]], (old, new))
        self.assertGreater(followed, 200)


if __name__ == "__main__":
    unittest.main()

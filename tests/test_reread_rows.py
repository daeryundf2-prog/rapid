"""A mark follows its row to a newer parser's import only when the recorded evidence values say that it is the same record."""

from __future__ import annotations

import json
import random
import sqlite3
import unittest
from unittest import mock

from rapidtriage.core.case_db import row_links
from rapidtriage.core.case_db.helpers import artifact_title

Rows = list[dict[str, object]]


def follow(old: Rows, new: Rows, *, kind: str = "shimcache-entry", same_evidence: bool = True) -> dict[int, int]:
    """``{place in old: place in new}`` of the rows a mark is carried over for; every row of ``old`` is marked."""
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute("CREATE TABLE artifact (id INTEGER PRIMARY KEY, evidence_source_id, artifact_type, parser_name, title, data_json)")
    for source, base, rows in ((1, 0, old), (2, 1000, new)):
        for place, details in enumerate(rows):
            data = {"path": "C:/Windows/SYSTEM", "details": details, "source_locator": {"output_name": "artifacts_x", "row_index": place}}
            title = artifact_title({"artifact_type": kind, "details": details})
            connection.execute("INSERT INTO artifact VALUES (?, ?, ?, 'p', ?, ?)", (base + place, source, kind, title, json.dumps(data)))
    found = row_links.follow_rows(connection, "artifact", range(len(old)), 1, 2, same_evidence=same_evidence)
    connection.close()
    return {place: row_id - 1000 for place, row_id in found.items()}


def entry(name: str, order: int, **more: object) -> dict[str, object]:
    return {"entry_name": name, "last_modified_at": f"2024-01-{1 + len(name):02d}T00:00:00+00:00", "cache_order": order, "parser_version": "v1", **more}


class RereadRowTests(unittest.TestCase):
    def test_entries_that_shift_by_one_keep_their_own_mark(self) -> None:
        old = [entry("wiper.exe", 0), entry("notepad.exe", 1)]
        new = [entry("psexec64.exe", 0, exec_flag=1), entry("wiper.exe", 1, exec_flag=1), entry("notepad.exe", 2, exec_flag=1)]
        self.assertEqual(follow(old, new), {0: 1, 1: 2})
        self.assertEqual(follow(old, new[:2]), {0: 1})

    def test_names_decoded_and_then_sorted_do_not_swap_marks(self) -> None:
        old = [{"entry_name": "\ufffd\ufffd.hwp", "mru_position": 0}, {"entry_name": "\ufffd\ufffd\ufffd.hwp", "mru_position": 1}]
        new = [{"entry_name": "가격.hwp", "mru_position": 0}, {"entry_name": "계약서.hwp", "mru_position": 1}]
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

    def test_a_row_without_a_name_is_followed_only_as_the_one_row_of_its_file(self) -> None:
        old, new = {"string_samples": ["a"], "size": 5}, {"string_samples": ["a"], "size": 5, "scan_bytes": 5}
        self.assertEqual(follow([old], [new]), {0: 0})
        self.assertEqual(follow([old], [{**new, "size": 6}]), {})
        self.assertEqual(follow([old, {**old, "size": 7}], [new, {**new, "size": 7}]), {})

    def test_reordered_rows_and_copies(self) -> None:
        names = ["a.exe", "bb.exe", "ccc.exe"]
        old = [entry(name, order) for order, name in enumerate(names)]
        new = [entry(name, order, exec_flag=1) for order, name in enumerate(reversed(names))]
        self.assertEqual(follow(old, new), {0: 2, 1: 1, 2: 0})
        self.assertEqual(follow([old[0], {**old[0], "cache_order": 9}, old[1]], [{**new[2], "cache_order": 1}, new[2], new[1]]), {2: 2})
        self.assertEqual(follow(old[:1], [new[2], {**new[2], "cache_order": 9}]), {})

    def test_a_corrected_evidence_value_is_not_followed(self) -> None:
        self.assertEqual(follow([entry("a.exe", 0, process_id=4)], [entry("a.exe", 0, process_id=856)]), {})
        self.assertEqual(follow([entry("a.exe", 0)], [entry("a.exe", 0, x=1)], same_evidence=False), {})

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

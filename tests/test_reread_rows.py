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

    def test_a_row_without_a_name_is_followed_only_to_one_that_holds_its_every_value(self) -> None:
        old = {"string_samples": ["a"], "size": 5, "hint": ""}
        self.assertEqual(follow([old], [{**old, "parser_version": "v2"}]), {0: 0})
        self.assertEqual(follow([old], [{**old, "scan_bytes": 5, "hint": "b"}]), {0: 0})
        for other in ({**old, "size": 6}, {"size": 5, "found_text": ["b"]}, {**old, "size": ""}):
            self.assertEqual(follow([old], [other]), {}, other)
        self.assertEqual(follow([{"hint": ""}], [{"hint": "", "size": 5}]), {})
        # WHY: a list of source records is compared like the row: without the versions the program writes, and with every other field.
        listed = {"stores": [{"name": "a.db", "parser_version": "v1"}]}
        self.assertEqual(follow([listed], [{"stores": [{"name": "a.db", "parser_version": "v2"}]}]), {0: 0})
        self.assertEqual(follow([listed], [{"stores": [{"name": "b.db"}]}]), {})
        self.assertEqual(follow([old, {**old, "size": 7}], [{**old, "size": 7, "x": 1}, {**old, "x": 1}]), {0: 1, 1: 0})

    def test_processes_and_keys_keep_their_mark_when_the_parser_adds_fields(self) -> None:
        def process(pid: str, name: str, **more: object) -> dict[str, object]:
            return {"pid": pid, "process_name": name, "process_key": f"{pid}:{name}", "raw": {"PID": int(pid)}, **more}

        old = [process("4", "System"), process("44", "evil.exe")]
        new = [process("44", "evil.exe", created_at="2024-03-01T09:16:00+00:00"), process("4", "System", created_at="2024-03-01T09:15:00+00:00")]
        self.assertEqual(follow(old, new, kind="memory-process"), {0: 1, 1: 0})
        key = {"user": "alice", "key_type": "ssh-rsa", "fingerprint_sha256": "SHA256:x", "key_sha256": "", "source_offset": 1}
        self.assertEqual(follow([key], [{**key, "key_sha256": "06"}], kind="linux-ssh-authorized-key"), {0: 0})

    def test_a_row_without_a_name_stays_lost_when_another_record_could_be_meant(self) -> None:
        seen = {"pid": "4", "state": "running"}
        # WHY: two new rows hold the old values, so no recorded evidence says which process the mark was made on.
        self.assertEqual(follow([seen, {"pid": "9"}], [{**seen, "thread": 1}, {**seen, "thread": 2}]), {})
        self.assertEqual(follow([seen, seen], [{**seen, "thread": 1}, {**seen, "thread": 2}]), {})
        # WHY: a source record is gone; the row that is left may be another process with the same few values.
        self.assertEqual(follow([seen, {"pid": "9", "state": "exited"}], [{**seen, "thread": 1}]), {})
        corrected = [{"pid": "44", "local_address": "::1:5357"}], [{"pid": "44", "local_address": "[::1]:5357", "created_at": "x"}]
        self.assertEqual(follow(*corrected, kind="memory-network"), {})

    def test_random_added_fields_move_no_mark_of_a_nameless_row(self) -> None:
        chance = random.Random(20261228)
        followed = 0
        for _round in range(300):
            records = [{"pid": chance.randint(1, 4), "state": chance.choice("ab"), "place": number} for number in range(chance.randint(1, 5))]
            kept = [number for number in range(len(records)) if chance.random() > 0.15]
            chance.shuffle(kept)
            known = [name for name in ("pid", "state") if chance.random() > 0.3]
            old = [{name: record[name] for name in known} for record in records]
            for place, other in follow(old, [records[number] for number in kept]).items():
                followed += 1
                self.assertEqual(place, kept[other], (old, records, kept))
        self.assertGreater(followed, 50)

    def test_equal_records_without_a_name_are_followed_when_only_the_parser_version_is_new(self) -> None:
        """An SRUM table candidate names no record; its manifest hash changes with every parser version."""
        def table(family: str, version: str, **more: object) -> dict[str, object]:
            manifest = {"manifest_sha256": f"{family}-{version}", "parser_version": version}
            return {
                "table_family": family, "source_offsets": [64, 128], "parser_version": version,
                "srum_report_citation_manifest": manifest, "srum_report_citation_manifest_hash": manifest["manifest_sha256"], **more,
            }

        old = [table(family, "v1") for family in ("network-usage", "energy-usage", "push")]
        new = [table(family, "v2") for family in ("push", "network-usage", "energy-usage")]
        self.assertEqual(follow(old, new), {0: 1, 1: 2, 2: 0})
        # WHY: another byte offset in the file or a copy more is no equal record; a field more leaves every old value in place.
        self.assertEqual(follow(old[:2], [table("network-usage", "v2", source_offsets=[64]), table("energy-usage", "v2", rows=3)]), {1: 1})
        self.assertEqual(follow(old[:2], [new[1], new[1], new[2]]), {1: 2})
        self.assertEqual(follow([old[0], old[0]], [new[1], new[1]]), {0: 0, 1: 1})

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

    def test_a_count_or_open_check_of_the_program_is_no_evidence_value(self) -> None:
        row = {"entry_name": "a.exe", "timestamp": "2024-01-01T00:00:00+00:00"}
        for field, one, other in (("source_scope_blockers", ["a"], ["a", "b"]), ("normalized_key_count", 4, 5)):
            with self.subTest(field):
                self.assertEqual(follow([{**row, field: one}], [{**row, field: other}]), {0: 0})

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

    def test_reordered_rows_and_copies(self) -> None:
        names = ["a.exe", "bb.exe", "ccc.exe"]
        old = [entry(name, order) for order, name in enumerate(names)]
        new = [entry(name, order, exec_flag=1) for order, name in enumerate(reversed(names))]
        self.assertEqual(follow(old, new), {0: 2, 1: 1, 2: 0})
        self.assertEqual(follow([old[0], {**old[0], "cache_order": 9}, old[1]], [{**new[2], "cache_order": 1}, new[2], new[1]]), {2: 2})
        self.assertEqual(follow(old[:1], [new[2], {**new[2], "cache_order": 9}]), {})

    def test_a_corrected_evidence_value_is_not_followed(self) -> None:
        self.assertEqual(follow([entry("a.exe", 0, process_id=4)], [entry("a.exe", 0, process_id=856)]), {})

    def test_the_row_of_a_web_log_keeps_its_mark_when_its_shared_values_move(self) -> None:
        """An import stores the values that all rows of a type share apart from them, so a second log takes them out of the first row."""
        shared = {"parser": "p", "source_format": "web-server-log"}
        old, new = {"timestamp": "2024-01-01T00:00:00+00:00", "line_count_sampled": 3}, {"line_count_sampled": 3}
        self.assertEqual(follow([{**old, **shared}], [{**old, **new}], kind="web-server-log"), {0: 0})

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

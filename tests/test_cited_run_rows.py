"""Rows a note, graph or comparison cites are the rows of the run output, and a changed or missing row says so.

Expected rows are the literal records of ``tests.search_index_fixture`` or bytes written here; locators follow
RFC 6901 pointers (``/artifacts/2`` = third record) and the numbering rule in ``rapidtriage/api/app/jsonl_records.py``.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

try:
    from fastapi import FastAPI, HTTPException
    from fastapi.testclient import TestClient

    from rapidtriage.api.app import json_rows
    from rapidtriage.api.app.derived_graph import read_sample_rows
    from rapidtriage.api.app.jsonl_records import iter_artifact_records
    from rapidtriage.api.app.memory_sources import RunRows, check_source, memory_sources
    from rapidtriage.api.app.routes_ioc import build_ioc_router
    from rapidtriage.api.app.routes_review_tools.row_context import (
        files_with_same_content,
    )
    from rapidtriage.core.case import CaseBookmarkError, resolve_case_source_row
    from rapidtriage.core.jobs import RunJobStore
    from tests.search_index_fixture import build_fixture_run

    HAS_FASTAPI = True
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False

CARVE = "20251013T000000-aaaaaaaa"


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for API tests")
class _RunCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.fixture = build_fixture_run(self.base)
        self.dir = self.fixture["run_dir"]
        self.store = RunJobStore()
        self.run_id = self.store.import_completed_run(self.dir).run_id


class CitedRowTests(_RunCase):
    def rows(self) -> RunRows:
        return RunRows(self.store, self.run_id, self.dir)

    def test_each_locator_reads_its_own_row(self) -> None:
        cited = {
            ("artifacts", "eventlog", "/artifacts/2"): lambda row: row["details"]["event_id"] == "7045",
            ("artifacts", "windows-registry", "/artifacts/0"): lambda row: row["details"]["name"] == "AnyDeskSvc",
            ("files", "", "/candidates/2"): lambda row: row["name"] == "old.docx",
            ("files", "", "/inventory/0"): lambda row: row["name"] == "Security.evtx",
            ("timeline", "", "/events/3"): lambda row: row["timestamp"] == "2025-05-20T01:00:00+00:00",
            ("indicators", "", "/indicators/1"): lambda row: row["type"] == "url",
            ("analysis", CARVE, "/rows/1"): lambda row: row["details"]["offset"] == 900,
        }
        for path in (self.dir / "rapidtriage-files.json", self.dir / "rapidtriage-timeline.json"):
            path.write_text(json.dumps(json.loads(path.read_text(encoding="utf-8")), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        for name, limit in (("whole file", 1 << 60), ("row index", 0)):
            with mock.patch.object(json_rows, "OUTPUT_JSON_CACHE_MAX_BYTES", limit):
                reader = self.rows()
                for key, is_expected in cited.items():
                    with self.subTest(reader=name, cited=key):
                        row = reader.read(*key)
                        self.assertIsNotNone(row)
                        self.assertTrue(is_expected(row), row)

    def test_profile_values_belong_to_the_cited_row(self) -> None:
        """A row stored as ``profile_ref`` is hashed with its shared values, as the grid shows it."""
        row = self.rows().read("artifacts", "eventlog", "/artifacts/0")
        self.assertEqual(row["details"]["provider_name"], "Microsoft-Windows-Security-Auditing")
        self.assertEqual(self.rows().read("artifacts", "eventlog", "/artifacts/2")["details"]["provider_name"], "Service Control Manager")

    def test_a_locator_that_names_no_row_reads_nothing(self) -> None:
        for collection, kind, locator in (
            ("timeline", "", "/events/7"),
            ("timeline", "", "/events/-1"),
            ("timeline", "", "/events/²"),
            ("timeline", "", "/events/1/details"),
            ("timeline", "", "/events"),
            ("timeline", "", "events/1"),
            ("timeline", "", "/command/0"),
            ("artifacts", "eventlog", "/artifacts/4"),
            ("artifacts", "eventlog", "/artifacts/-1"),
            ("artifacts", "nope", "/artifacts/0"),
            ("artifacts", "", "/artifacts/0"),
            ("analysis", CARVE, "/rows/2"),
            ("analysis", CARVE, "/rows/-1"),
            ("analysis", "../run/analyses", "/rows/0"),
            ("somewhere", "", "/events/1"),
        ):
            with self.subTest(collection=collection, kind=kind, locator=locator):
                self.assertIsNone(self.rows().read(collection, kind, locator))
        self.assertIsNone(RunRows(self.store, self.run_id, None).read("analysis", CARVE, "/rows/0"))

    def test_a_damaged_record_keeps_the_rows_behind_it_in_place(self) -> None:
        records = self.dir / "artifacts" / "rapidtriage-artifacts-windows-registry.jsonl"
        lines = records.read_bytes().splitlines(keepends=True)
        records.write_bytes(lines[0] + lines[1][:40] + b"\n" + lines[2])
        self.assertIsNone(self.rows().read("artifacts", "windows-registry", "/artifacts/1"))
        self.assertEqual(self.rows().read("artifacts", "windows-registry", "/artifacts/2")["details"]["vendor"], "SanDisk")

    def test_notes_and_bookmarks_number_rows_like_the_grid(self) -> None:
        """Numbering rule of ``jsonl_records``: only ``{`` lines take an index, whatever else the file holds."""
        records = self.dir / "artifacts" / "rapidtriage-artifacts-windows-registry.jsonl"
        output = records.with_suffix(".json")
        payload = json.loads(output.read_text(encoding="utf-8"))
        first, *rest = records.read_bytes().splitlines(keepends=True)
        for name, damage in (
            ("line fragment", b'"x": 1}\n'),
            ("other JSON", b"[1, 2]\n\n3\n"),
            ("record that is not UTF-8", b'{"path": "\xff"}\n'),
            ("cut record", b'{"path": "a\n'),
        ):
            records.write_bytes(first + damage + b"".join(rest))
            grid = list(iter_artifact_records(payload, payload_path=output))
            self.assertEqual(len(grid), 3)
            for index, row in grid:
                with self.subTest(name, index=index):
                    locator = f"/artifacts/{index}"
                    self.assertEqual(self.rows().read("artifacts", "windows-registry", locator), row)
                    self.assertEqual(resolve_case_source_row(payload, source_command="artifacts", source_pointer=locator), row)
        self.assertIsNone(self.rows().read("artifacts", "windows-registry", "/artifacts/1"))
        with self.assertRaises(CaseBookmarkError):
            resolve_case_source_row(payload, source_command="artifacts", source_pointer="/artifacts/1")

    def test_rows_a_running_analysis_has_not_flushed_are_not_citable(self) -> None:
        state_path = self.dir / "analyses" / CARVE / "analysis.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state_path.write_text(json.dumps({**state, "row_count": 1}), encoding="utf-8")
        self.assertIsNotNone(self.rows().read("analysis", CARVE, "/rows/0"))
        self.assertIsNone(self.rows().read("analysis", CARVE, "/rows/1"))

    def test_note_source_verifies_until_its_row_changes_or_goes(self) -> None:
        target = {"collection": "timeline", "kind": "", "locator": "/events/2", "target_type": "timeline_event", "target_id": "9"}
        (source,) = memory_sources(self.rows(), [target])
        path = self.dir / "rapidtriage-timeline.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        # WHY: canonical JSON digest (sorted keys, compact) of the row, computed here from the file.
        text = json.dumps(payload["events"][2], ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        self.assertEqual(source.row_sha256, hashlib.sha256(text.encode()).hexdigest())
        self.assertEqual((source.row_time, source.target_id), ("2025-05-28T11:05:00+00:00", "9"))
        cited = {**target, "row_sha256": source.row_sha256}

        self.assertEqual(check_source(self.rows(), cited)["status"], "ok")
        payload["events"][3]["timestamp"] = "2030-01-01T00:00:00+00:00"
        path.write_text(json.dumps(payload), encoding="utf-8")
        self.assertEqual(check_source(self.rows(), cited)["status"], "ok")
        payload["events"][2]["timestamp"] = "2025-05-28T11:05:01+00:00"
        path.write_text(json.dumps(payload), encoding="utf-8")
        changed = check_source(self.rows(), cited)
        self.assertEqual((changed["status"], changed["row_sha256_matches"]), ("hash-mismatch", False))
        self.assertEqual(changed["current"]["row_time"], "2025-05-28T11:05:01+00:00")
        path.write_text(json.dumps({**payload, "events": payload["events"][:2]}), encoding="utf-8")
        self.assertEqual(check_source(self.rows(), cited), {"status": "row-missing", "row_sha256_matches": False})
        path.write_bytes(path.read_bytes()[:50])
        self.assertEqual(check_source(self.rows(), cited)["status"], "row-missing")
        self.assertEqual(check_source(self.rows(), {**cited, "target_type": "unresolved"})["status"], "unresolved")
        with self.assertRaises(HTTPException) as raised:
            memory_sources(self.rows(), [target])
        self.assertEqual(raised.exception.status_code, 400)
        self.assertIn("/events/2", raised.exception.detail)


class SampleRowTests(_RunCase):
    """The graph's second hop reads the sampled rows, never a neighbour's."""

    def read(self, *samples: tuple[object, object], artifacts=None, files=None) -> dict:
        def read_artifacts(kind: str, indices):
            return [(index, {"kind": kind, "n": index}) for index in indices]

        return read_sample_rows(
            [{"kind": kind, "record_index": index} for kind, index in samples],
            read_artifacts=artifacts or read_artifacts,
            files_payload=files or (lambda: json.loads((self.dir / "rapidtriage-files.json").read_text(encoding="utf-8"))),
            output_dir=self.dir,
        )

    def test_rows_of_every_source_keep_their_index(self) -> None:
        found = self.read(
            ("files:candidates", 2), ("files:inventory", 0), (f"analysis:{CARVE}", 1), (f"analysis:{CARVE}", 0), ("eventlog", 3), ("eventlog", 1),
        )
        self.assertEqual(found[("files:candidates", 2)]["name"], "old.docx")
        self.assertEqual(found[("files:inventory", 0)]["name"], "Security.evtx")
        self.assertEqual([found[(f"analysis:{CARVE}", n)]["details"]["offset"] for n in (0, 1)], [100, 900])
        self.assertEqual([found[("eventlog", n)]["n"] for n in (1, 3)], [1, 3])
        self.assertEqual(len(found), 6)

    def test_indices_outside_the_source_add_no_row(self) -> None:
        self.assertEqual(self.read(("files:candidates", 4), ("files:candidates", -1), ("files:candidates", True), ("files:candidates", "1"),
                                   ("files:nothing", 0), (f"analysis:{CARVE}", 2), ("", 0)), {})

    def test_damaged_analysis_record_does_not_shift_or_hide_the_next(self) -> None:
        rows = self.dir / "analyses" / CARVE / "rows.jsonl"
        first, second = rows.read_bytes().splitlines(keepends=True)
        rows.write_bytes(first[:30] + b"\n" + second)
        found = self.read((f"analysis:{CARVE}", 0), (f"analysis:{CARVE}", 1))
        self.assertEqual({key[1]: row["details"]["offset"] for key, row in found.items()}, {1: 900})

    def test_analysis_id_cannot_leave_the_run(self) -> None:
        outside = self.base / "secret"
        outside.mkdir()
        (outside / "rows.jsonl").write_text('{"secret": 1}\n', encoding="utf-8")
        for name in ("../../secret", str(outside), "..", ""):
            with self.subTest(name):
                self.assertEqual(self.read((f"analysis:{name}", 0)), {})

    def test_one_unreadable_source_keeps_the_rows_of_the_others(self) -> None:
        def damaged() -> dict:
            raise ValueError("truncated JSON")

        def missing(kind: str, indices):
            raise HTTPException(status_code=404)

        found = self.read(("files:candidates", 0), ("eventlog", 0), ("analysis:absent", 0), (f"analysis:{CARVE}", 0), files=damaged, artifacts=missing)
        self.assertEqual(list(found), [(f"analysis:{CARVE}", 0)])


class SameContentTests(_RunCase):
    """Same content = same hash; the asked file is never counted as its own copy."""

    def test_duplicate_groups_answer_without_a_case_database(self) -> None:
        path = self.dir / "rapidtriage-files.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["duplicate_content_groups"] = [
            {"sha256": "1" * 64, "paths": ["C:\\a\\other.txt", "C:\\a\\else.txt"], "file_count": 2},
            {"sha256": "2" * 64, "paths": ["C:\\a\\Photo.JPG", "D:\\b\\copy.jpg", "D:\\c\\copy2.jpg"], "file_count": 40},
        ]
        path.write_text(json.dumps(payload), encoding="utf-8")
        found = files_with_same_content(self.store, self.run_id, "c:/A/photo.jpg")
        self.assertEqual((found["source"], found["hash"]), ("duplicate_content_groups", "2" * 64))
        self.assertEqual((found["count"], found["paths"]), (39, ["D:\\b\\copy.jpg", "D:\\c\\copy2.jpg"]))
        nothing = files_with_same_content(self.store, self.run_id, "C:\\a\\unique.txt")
        self.assertEqual((nothing["source"], nothing["count"], nothing["paths"]), ("none", 0, []))

    def test_case_database_compares_the_strongest_recorded_hash(self) -> None:
        case_id = f"run-{self.run_id}"
        with closing(sqlite3.connect(self.dir / "rapidtriage-case.db")) as connection:
            connection.executescript(
                "CREATE TABLE case_record (case_id TEXT);"
                "CREATE TABLE file_record (id INTEGER PRIMARY KEY, case_id TEXT, path TEXT, normalized_path TEXT, hash_md5 TEXT, hash_sha256 TEXT);"
            )
            connection.execute("INSERT INTO case_record VALUES (?)", (case_id,))
            for owner, name, md5, sha256 in (
                (case_id, "C:\\a.bin", "m1", "AB"),
                (case_id, "C:\\same.bin", "m9", "ab"),
                (case_id, "C:\\md5-only-collision.bin", "m1", "cd"),
                (case_id, "C:\\old.bin", "M7", ""),
                (case_id, "C:\\old-copy.bin", "m7", None),
                (case_id, "C:\\nohash.bin", "", None),
                (case_id, "C:\\nohash2.bin", "", None),
                ("another-case", "C:\\foreign.bin", "m1", "ab"),
            ):
                connection.execute("INSERT INTO file_record (case_id, path, normalized_path, hash_md5, hash_sha256) VALUES (?, ?, ?, ?, ?)",
                                   (owner, name, name.replace("\\", "/").lower(), md5, sha256))
            connection.commit()
        for asked, algorithm, others in (
            ("C:\\A.BIN", "sha256", ["C:\\same.bin"]),
            ("c:/old.bin", "md5", ["C:\\old-copy.bin"]),
        ):
            with self.subTest(asked):
                found = files_with_same_content(self.store, self.run_id, asked)
                self.assertEqual((found["source"], found["hash_algorithm"], found["paths"], found["count"]), ("case-db", algorithm, others, 1))
        self.assertEqual(files_with_same_content(self.store, self.run_id, "C:\\nohash.bin")["source"], "none")


class CrossDeviceRouteTests(_RunCase):
    def setUp(self) -> None:
        super().setUp()
        self.ids = [self.run_id]
        for name, value in (("laptop", None), ("usb", "different.example")):
            run = build_fixture_run(self.base, name)
            if value is not None:
                path = run["run_dir"] / "rapidtriage-indicators.json"
                path.write_text(json.dumps({"indicators": [{"type": "domain", "value": value, "count": 1}]}), encoding="utf-8")
            self.ids.append(self.store.import_completed_run(run["run_dir"]).run_id)
        app = FastAPI()
        app.include_router(build_ioc_router(self.store))
        self.client = TestClient(app)
        self.addCleanup(self.client.close)

    def compare(self, **params: object) -> dict:
        response = self.client.get("/api/ioc/cross-device", params=params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_shared_values_name_the_runs_they_were_seen_in(self) -> None:
        package = self.compare()
        shared = {item["value"]: sorted(s["run_id"] for s in item["sightings"]) for item in package["shared_iocs"]}
        both = sorted(self.ids[:2])
        self.assertEqual(shared, {self.fixture["exe_hashes"]["sha256"]: both, "https://download.anydesk.com/anydesk.exe": both})
        unique = {device["run_id"]: device["unique_count"] for device in package["devices"]}
        self.assertEqual(unique, dict(zip(self.ids, (0, 0, 1))))
        self.assertEqual({d["run_id"]: Path(d["device_root"]).name for d in package["devices"]},
                         dict(zip(self.ids, ("run-evidence", "laptop-evidence", "usb-evidence"))))

    def test_a_run_whose_indicators_cannot_be_read_is_named_and_the_others_are_compared(self) -> None:
        shared = {item["value"] for item in self.compare()["shared_iocs"]}
        usb = self.base / "usb" / "rapidtriage-indicators.json"
        for name, content, status in (
            ("no indicators", b'{"indicators": []}', "read"),
            ("cut file", b'{"indicators": [', "unreadable"),
            ("not UTF-8", b'{"indicators": ["\xff"]}', "unreadable"),
            ("no list", b'{"indicators": null}', "unreadable"),
            ("other JSON", b"[]", "unreadable"),
            ("no file", None, "missing"),
        ):
            with self.subTest(name):
                usb.unlink() if content is None else usb.write_bytes(content)
                package = self.compare()
                self.assertEqual({item["value"] for item in package["shared_iocs"]}, shared)
                devices = {device["run_id"]: (device["indicators_status"], device["indicator_count"]) for device in package["devices"]}
                self.assertEqual(devices, dict(zip(self.ids, (("read", 2), ("read", 2), (status, 0)))))

    def test_only_the_requested_runs_are_compared(self) -> None:
        package = self.compare(run_ids=f" {self.ids[0]} ,{self.ids[2]}")
        self.assertEqual({device["run_id"] for device in package["devices"]}, {self.ids[0], self.ids[2]})
        self.assertEqual(package["shared_iocs"], [])
        self.assertEqual(self.compare(min_runs=3)["shared_iocs"], [])
        for blank in ("", " , "):
            with self.subTest(run_ids=blank):
                self.assertEqual(self.client.get("/api/ioc/cross-device", params={"run_ids": blank}).status_code, 422)


if __name__ == "__main__":
    unittest.main()

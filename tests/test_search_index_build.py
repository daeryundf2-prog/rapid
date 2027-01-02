"""Search index build (plan search-2026-10-13 §3.0): documents, domains, times, incremental, stale."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from contextlib import closing, suppress
from pathlib import Path
from unittest import mock

from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.search_index.build import (
    BuildHooks,
    build_search_index,
    index_meta,
    stale_reasons,
    ts_family,
)
from rapidtriage.core.search_index.engine import (
    Budget,
    QueryRequest,
    SearchOptions,
    run_count,
    run_query,
)
from rapidtriage.core.search_index.query import QueryError
from rapidtriage.core.search_index.schema import (
    BUILDING_SUFFIX,
    INDEX_FILE_NAME,
    detect_tokenizer,
)
from rapidtriage.core.timeline import run_timeline
from tests.search_index_fixture import (
    EXPECTED_DOCS,
    build_fixture_run,
    write_analysis,
    write_kind,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TrackedConnection(sqlite3.Connection):
    """A connection that records whether ``close`` ran."""

    closed = False

    def close(self) -> None:
        super().close()
        self.closed = True


class TimelineSourcesTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.db = self.folder / INDEX_FILE_NAME

    def build(self, kinds):
        paths = {f"artifacts_{kind}": str(write_kind(self.folder, kind, rows)) for kind, rows in kinds.items()}
        timeline = run_timeline(root=self.folder, artifacts_inputs=[Path(path) for path in paths.values()])
        output = self.folder / "timeline.json"
        output.write_text(json.dumps(timeline), encoding="utf-8")
        build_search_index(self.folder, {"outputs": {**paths, "timeline": str(output)}})
        return timeline["events"]

    def dated(self, kind, day):
        request = QueryRequest(f"type:{kind} time:2025-01-{day:02}")
        page = run_query(self.db, index_meta(self.db), request, budget=Budget(5))
        self.assertTrue(page["page"]["total_exact"])
        return sorted(int(row["locator"].split("/")[-1]) for row in page["rows"])

    def test_date_reaches_all_rows_of_a_merged_event(self) -> None:
        stamp = "2025-01-15T05:00:00Z"
        self.build({
            "eventlog": [dict(artifact_type="eventlog-" + k, path="System.evtx", details=dict(record_id=14, event_id=7045, timestamp=stamp))
                         for k in ("event", "detection")],
            "windows-registry": [dict(artifact_type="execution-feature-usage", path="NTUSER.DAT",
                                      details=dict(application=v, key_path="FeatureUsage", key_last_written_at=stamp)) for v in ("alpha", "beta")],
            "browser": [dict(artifact_type="browser-bookmark", path="Bookmarks",
                             details=dict(url="https://example.org", folder=v, timestamp=stamp, timestamp_kind="added")) for v in ("one", "two")],
        })
        self.assertEqual(self.dated("eventlog-event", 15), [0])
        self.assertEqual(self.dated("eventlog-detection", 15), [1])
        self.assertEqual(self.dated("execution-feature-usage", 15), [0, 1])
        self.assertEqual(self.dated("browser-bookmark", 15), [0, 1])

    def test_inventory_cites_a_key_at_the_dominant_second_but_indexes_each_key(self) -> None:
        kind = "amcache-driver-binary"
        keys = [
            dict(artifact_type=kind, path="Amcache.hve", details=dict(
                source_path="Amcache.hve", section="InventoryDriverBinary", key_name=name,
                key_last_written_at=f"2025-01-{day:02}T03:00:00.{fraction}Z",
            ))
            for name, day, fraction in (("A", 1, 1), ("B", 2, 2), ("C", 2, 3))
        ]
        event, = self.build({"windows-execution": keys})
        self.assertTrue(event["timestamp"].startswith("2025-01-02T03:00:00.2"))
        self.assertEqual(event["details"]["source_record"]["row_index"], 1)
        self.assertEqual(self.dated(kind, 1), [0])
        self.assertEqual(self.dated(kind, 2), [1, 2])

    def test_a_key_with_more_rows_than_the_timeline_lists_is_dated_whole(self) -> None:
        stamp = "2025-01-20T13:00:00Z"
        self.build({"windows-execution": [
            dict(artifact_type="shimcache-schema-entry", path="SYSTEM", details=dict(
                executable_path=f"C:\\p{index}.exe", record_id=index, key_path="AppCompatCache", key_last_written_at=stamp))
            for index in range(1024)
        ]})
        page = run_query(self.db, index_meta(self.db), QueryRequest("type:shimcache-schema-entry time:2025-01-20"), budget=Budget(20))["page"]
        self.assertEqual((page["total"], page["total_exact"]), (1024, True))

    def test_a_date_reaches_the_rows_that_a_merged_event_does_not_list(self) -> None:
        stamp = "2025-01-21T05:00:00Z"
        event, = self.build({"recent-files": [
            dict(artifact_type="jumplist-entry", path="a.automaticDestinations-ms", details=dict(
                target_path="C:\\work.txt", entry_number=index, timestamp=stamp, timestamp_kind="target-created"))
            for index in range(12)
        ]})
        self.assertTrue(event["details"]["also_in_truncated"])
        self.assertEqual(self.dated("jumplist-entry", 21), list(range(12)))

    def test_legacy_index_does_not_claim_exact_date_counts(self) -> None:
        self.build({"browser": []})
        meta = index_meta(self.db)
        meta["summary"].pop("merged_timeline_sources")
        for query in ("other NOT time:2025-01-15", "(time:2025-01-15 OR other)", "time:2025-01-15"):
            page = run_query(self.db, meta, QueryRequest(query), budget=Budget(5))
            self.assertFalse(page["page"]["total_exact"], query)
            self.assertIn("다시", " ".join(page["query"]["parsed"]["warnings"]))
        count = run_count(self.db, meta, [{"q": query}], SearchOptions(), offset=0, budget=Budget(5))
        self.assertFalse(count["items"][0]["count_exact"])


class SearchIndexBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.temp.name)
        cls.fixture = build_fixture_run(cls.base)
        cls.run_dir = cls.fixture["run_dir"]
        cls.summary = cls.fixture["summary"]
        cls.progress: list[str] = []
        cls.totals: list[int] = []
        cls.result = build_search_index(
            cls.run_dir,
            cls.summary,
            run_id="fixture",
            hooks=BuildHooks(set_total=cls.totals.append, advance=cls.progress.append),
        )
        cls.index = cls.run_dir / INDEX_FILE_NAME

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def query(self, sql: str, params: tuple[object, ...] = ()) -> list[tuple[object, ...]]:
        connection = sqlite3.connect(self.index)
        try:
            return connection.execute(sql, params).fetchall()
        finally:
            connection.close()

    def test_doc_counts_and_domains(self) -> None:
        self.assertEqual(self.result["doc_count"], EXPECTED_DOCS)
        self.assertEqual(sum(self.result["by_domain"].values()), EXPECTED_DOCS)
        self.assertEqual(self.result["by_domain"]["eventlog"], 4)
        self.assertEqual(self.result["by_domain"]["devices"], 1)  # USB device routed like the tree
        self.assertEqual(self.result["tokenizer"], detect_tokenizer())
        self.assertGreater(self.result["db_bytes"], 0)
        primaries = self.query("SELECT COUNT(*) FROM search_doc WHERE doc_id = group_id")[0][0]
        self.assertEqual(primaries, EXPECTED_DOCS)
        collections = dict(self.query("SELECT collection, COUNT(*) FROM search_doc WHERE doc_id = group_id GROUP BY 1"))
        self.assertEqual(collections, {"docs": 1, "files": 5, "artifacts": 9, "indicators": 2, "analysis": 2})

    def test_progress_units_and_atomic_replace(self) -> None:
        # timeline + docs + files + 4 kinds + indicators + 1 analysis
        self.assertEqual(self.totals, [9])
        self.assertEqual(len(self.progress), 9)
        self.assertFalse(self.index.with_name(self.index.name + BUILDING_SUFFIX).exists())

    def test_locators_follow_the_review_map(self) -> None:
        rows = set(self.query("SELECT collection, kind, locator FROM search_doc"))
        for expected in (
            ("docs", "", "/candidates/0"),
            ("files", "", "/candidates/1"),
            ("files", "", "/inventory/0"),
            ("artifacts", "eventlog", "/artifacts/2"),
            ("artifacts", "windows-shellbags", "/artifacts/0"),
            ("indicators", "", "/indicators/0"),
            ("analysis", "20251013T000000-aaaaaaaa", "/rows/1"),
        ):
            self.assertIn(expected, rows)

    def test_eventlog_text_has_event_data_pairs_and_fields(self) -> None:
        text = self.query("SELECT text FROM search_doc WHERE kind = 'eventlog' AND locator = '/artifacts/0'")[0][0]
        self.assertIn("LogonType=10", text)
        self.assertIn("IpAddress=10.1.2.3", text)
        self.assertNotIn("WorkstationName=-", text)  # empty values are not indexed
        # The profile-hoisted provider is restored by expand_profile.
        self.assertIn("Microsoft-Windows-Security-Auditing", text)
        fields = dict(self.query("SELECT name, value_fold FROM search_field WHERE doc_id = (SELECT doc_id FROM search_doc WHERE kind='eventlog' AND locator='/artifacts/0')"))
        self.assertEqual(fields["eventid"], "4624")
        self.assertEqual(fields["channel"], "security")

    def test_timestamps_duplicate_rows_with_same_locator(self) -> None:
        rows = self.query(
            "SELECT doc_id, group_id, ts_kind, text IS NULL FROM search_doc WHERE kind = 'windows-shellbags' ORDER BY ts"
        )
        self.assertEqual(len(rows), 2)
        self.assertEqual([row[2] for row in rows], ["item-created", "item-accessed"])
        self.assertEqual(rows[0][1], rows[1][1])  # same group
        self.assertEqual([row[3] for row in rows], [0, 1])  # text only on the primary row
        labels = self.query("SELECT ts_kind, ts_labels, ts_family FROM search_doc WHERE artifact_type = 'windows-usb-device'")[0]
        self.assertEqual(labels, ("last-arrival", "last-written", "other"))
        self.assertEqual(ts_family("last-written"), "last_written")
        self.assertEqual(ts_family("run-3"), "run")

    def test_documents_carry_body_and_metadata(self) -> None:
        text = self.query("SELECT text FROM search_doc WHERE collection = 'docs'")[0][0]
        self.assertIn("공제 내역", text)  # body (re-extracted: no case DB in the fixture)
        self.assertIn("김경리", text)
        names = {row[0] for row in self.query("SELECT name FROM search_field WHERE doc_id = 1")}
        self.assertEqual(names, {"author", "last_saved_by", "template"})

    def test_hashes_from_files_documents_indicators_and_analysis_rows(self) -> None:
        exe = self.fixture["exe_hashes"]
        owners = self.query("SELECT d.collection FROM search_hash h JOIN search_doc d ON d.doc_id = h.doc_id WHERE h.value = ?", (exe["sha256"],))
        self.assertEqual(sorted(row[0] for row in owners), ["files", "indicators"])
        carve = self.query("SELECT d.collection FROM search_hash h JOIN search_doc d ON d.doc_id = h.doc_id WHERE h.value = ?", (self.fixture["carve_hash"],))
        self.assertEqual(carve, [("analysis",)])
        doc_md5 = self.query("SELECT COUNT(*) FROM search_hash WHERE algorithm = 'md5' AND value = ?", (self.fixture["doc_hashes"]["md5"],))
        self.assertEqual(doc_md5[0][0], 2)  # the file and the generic-documents row (its own subject file)
        # Container rows (EVTX events) never carry the container's hash.
        self.assertEqual(self.query("SELECT COUNT(*) FROM search_hash h JOIN search_doc d ON d.doc_id = h.doc_id WHERE d.kind = 'eventlog'")[0][0], 0)

    def test_evidence_paths_and_flags(self) -> None:
        path, fold, ext = self.query("SELECT path, path_fold, ext FROM search_doc WHERE collection='files' AND locator='/candidates/1'")[0]
        # The run-root strip keeps the rest of the path byte-for-byte; the fixture stages files with
        # the host separator (backslash on Windows, slash on POSIX), so compare separator-blind.
        self.assertEqual(path.replace("/", "\\"), "\\Users\\bsh\\Downloads\\AnyDesk.exe")
        self.assertEqual(fold, "/users/bsh/downloads/anydesk.exe")
        self.assertEqual(ext, "exe")
        flags = {row[0]: (row[1], row[2]) for row in self.query("SELECT locator, deleted, sig_mismatch FROM search_doc WHERE collection='files'")}
        self.assertEqual(flags["/candidates/2"], (1, 0))
        self.assertEqual(flags["/candidates/3"], (0, 1))

    def test_meta_tz_and_status(self) -> None:
        meta = index_meta(self.index)
        assert meta is not None
        self.assertEqual(meta["tz"], "+09:00")
        self.assertEqual(meta["tz_source"], "registry")
        self.assertEqual(meta["run_id"], "fixture")
        self.assertEqual([item["analysis_id"] for item in meta["analyses_indexed"]], ["20251013T000000-aaaaaaaa"])
        self.assertEqual(stale_reasons(meta, self.summary, self.run_dir), [])


class SearchIndexMutationTests(unittest.TestCase):
    """Builds that change the fixture: each test gets its own run."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.track_connections()
        self.fixture = build_fixture_run(Path(self.temp.name))
        self.run_dir = self.fixture["run_dir"]
        self.summary = self.fixture["summary"]
        self.index = self.run_dir / INDEX_FILE_NAME

    def track_connections(self) -> None:
        """Fail a test that leaves any SQLite connection open, whether the build or the test opened it.

        WHY: Windows cannot delete the run directory while a handle is open (WinError 32), and an
        unclosed connection lives until the cyclic collector runs, so a leak passes on POSIX only.
        """
        connections: list[tuple[TrackedConnection, object]] = []
        connect = sqlite3.connect

        def tracked(*args: object, **kwargs: object) -> sqlite3.Connection:
            opened = kwargs.pop("factory", sqlite3.Connection)
            factory = type("TrackedConnection", (TrackedConnection, opened), {})
            connection = connect(*args, factory=factory, **kwargs)  # type: ignore[call-overload]
            connections.append((connection, args[0] if args else kwargs.get("database")))
            return connection

        def assert_closed() -> None:
            leaked = [(connection, name) for connection, name in connections if not connection.closed]
            for connection, _name in leaked:
                # WHY: SQLite refuses close() from another thread; such a connection is still reported.
                with suppress(sqlite3.ProgrammingError):
                    connection.close()
            self.assertEqual([str(name) for _connection, name in leaked], [], "SQLite connections left open")

        patcher = mock.patch("sqlite3.connect", tracked)
        patcher.start()
        self.addCleanup(assert_closed)
        self.addCleanup(patcher.stop)

    def count(self, sql: str, params: tuple[object, ...] = ()) -> int:
        connection = sqlite3.connect(self.index)
        try:
            return int(connection.execute(sql, params).fetchone()[0])
        finally:
            connection.close()

    def test_incremental_adds_and_replaces_analysis_rows(self) -> None:
        build_search_index(self.run_dir, self.summary)
        build_id = index_meta(self.index)["build_id"]
        write_analysis(self.run_dir, "20251014T000000-bbbbbbbb", "ntfs-meta", [
            {"artifact_type": "ntfs-meta-row", "path": "C:\\x\\gone.txt", "details": {"path": "\\x\\gone.txt", "in_use": False, "created_at": "2025-05-01T00:00:00+00:00"}},
        ])
        meta = index_meta(self.index)
        self.assertIn("색인에 없는 분석 결과가 있습니다(1개)", stale_reasons(meta, self.summary, self.run_dir))
        result = build_search_index(self.run_dir, self.summary, mode="incremental", analysis_ids=["20251014T000000-bbbbbbbb"])
        self.assertEqual(result["mode"], "incremental")
        self.assertEqual(result["doc_count"], EXPECTED_DOCS + 1)
        meta = index_meta(self.index)
        self.assertEqual(meta["build_id"], build_id)  # same build, rows appended
        self.assertEqual(stale_reasons(meta, self.summary, self.run_dir), [])
        self.assertEqual(self.count("SELECT COUNT(*) FROM search_doc WHERE analysis_id = ? AND deleted = 1", ("20251014T000000-bbbbbbbb",)), 1)
        # FTS sees the new row; re-running replaces instead of duplicating.
        self.assertEqual(self.count("SELECT COUNT(*) FROM search_text WHERE text LIKE '%gone.txt%'"), 1)
        build_search_index(self.run_dir, self.summary, mode="incremental", analysis_ids=["20251014T000000-bbbbbbbb"])
        self.assertEqual(self.count("SELECT COUNT(*) FROM search_doc WHERE analysis_id = ?", ("20251014T000000-bbbbbbbb",)), 1)
        self.assertEqual(self.count("SELECT COUNT(*) FROM search_text WHERE text LIKE '%gone.txt%'"), 1)

    def test_incremental_commit_refuses_cursors_of_the_rows_it_replaced(self) -> None:
        build_search_index(self.run_dir, self.summary)
        q = "in:(files, docs, artifacts, indicators, analysis)"
        first = run_query(self.index, index_meta(self.index), QueryRequest(q=q, limit=3), budget=Budget(15))
        self.assertEqual(first["index"]["generation"], "")
        analysis_id = "20251014T000000-bbbbbbbb"
        write_analysis(self.run_dir, analysis_id, "ntfs-meta", [
            {"artifact_type": "ntfs-meta-row", "path": "C:\\x\\gone.txt", "details": {"path": "\\x\\gone.txt", "in_use": False}},
        ])
        generations = []
        for _ in range(2):
            result = build_search_index(self.run_dir, self.summary, mode="incremental", analysis_ids=[analysis_id])
            later = run_query(self.index, index_meta(self.index), QueryRequest(q=q, limit=3), budget=Budget(15))
            self.assertEqual(later["index"]["build_id"], first["index"]["build_id"])
            self.assertEqual(later["index"]["generation"], result["generation"])
            generations.append(result["generation"])
        self.assertTrue(all(generations))
        self.assertNotEqual(generations[0], generations[1])
        with self.assertRaises(QueryError) as caught:
            run_query(self.index, index_meta(self.index), QueryRequest(q=q, limit=3, cursor=first["page"]["next_cursor"]), budget=Budget(15))
        self.assertEqual(caught.exception.detail, "커서가 이 질의에 맞지 않습니다")
        counted = run_count(self.index, index_meta(self.index), [{"q": "gone.txt"}], SearchOptions(), offset=0, budget=Budget(15))
        self.assertEqual(counted["index"], {"build_id": first["index"]["build_id"], "generation": generations[1]})

    def test_incremental_refresh_keeps_indexed_rows_if_terminal_checkpoint_is_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            fixture = build_fixture_run(Path(work))
            run_dir = fixture["run_dir"]
            analysis_id = "20251013T000000-aaaaaaaa"
            build_search_index(run_dir, fixture["summary"])
            checkpoint = run_dir / "analyses" / analysis_id / "analysis.json"
            saved = json.loads(checkpoint.read_text(encoding="utf-8"))
            checkpoint.write_text(json.dumps({**saved, "status": "running", "row_count": 1}), encoding="utf-8")
            result = build_search_index(run_dir, fixture["summary"], mode="incremental", analysis_ids=[analysis_id])
            with closing(sqlite3.connect(run_dir / INDEX_FILE_NAME)) as connection:
                rows = connection.execute("SELECT locator FROM search_doc WHERE analysis_id = ? ORDER BY locator", (analysis_id,)).fetchall()
            self.assertEqual(rows, [("/rows/0",), ("/rows/1",)])
            self.assertEqual(result["analysis_ids"], [])
            self.assertEqual(result["unrefreshed_analysis_ids"], [analysis_id])

    def test_incremental_refresh_counts_analyses_the_way_the_full_build_and_stale_check_do(self) -> None:
        # WHY: a server restart serves a running analysis as failed with its flushed evidence rows; review,
        # scan search and the full build use them, so an incremental refresh must clear the stale warning too.
        from rapidtriage.api.app.analyses import ANALYSIS_RUNNER
        from rapidtriage.core.run.plan import boot_id

        with tempfile.TemporaryDirectory() as work:
            fixture = build_fixture_run(Path(work))
            run_dir, summary = fixture["run_dir"], fixture["summary"]
            build_search_index(run_dir, summary, load_state=ANALYSIS_RUNNER.load_state)
            row = {"artifact_type": "carve-row", "path": "C:\\synthetic\\partial.bin", "details": {"signature_kind": "zip"}}
            owners = {
                "20251015T000000-cccccccc": {"pid": 0, "boot_id": 0, "heartbeat_at": 0},
                "20251015T000001-dddddddd": {"pid": os.getppid(), "boot_id": boot_id(), "heartbeat_at": time.time()},
            }
            for analysis_id, owner in owners.items():
                directory = write_analysis(run_dir, analysis_id, "carve", [row], status="running")
                state = json.loads((directory / "analysis.json").read_text(encoding="utf-8"))
                (directory / "analysis.json").write_text(json.dumps({**state, "_owner": owner}), encoding="utf-8")
            orphan, live = owners
            self.assertEqual(ANALYSIS_RUNNER.load_state(run_dir, orphan)["status"], "failed")
            self.assertEqual(ANALYSIS_RUNNER.load_state(run_dir, live)["status"], "running")

            result = build_search_index(
                run_dir, summary, mode="incremental", analysis_ids=[orphan, live], load_state=ANALYSIS_RUNNER.load_state,
            )
            stale = stale_reasons(index_meta(run_dir / INDEX_FILE_NAME), summary, run_dir, ANALYSIS_RUNNER.load_state)
            with closing(sqlite3.connect(run_dir / INDEX_FILE_NAME)) as connection:
                indexed = connection.execute(
                    "SELECT analysis_id FROM search_doc WHERE analysis_id IN (?, ?)", (orphan, live),
                ).fetchall()
        self.assertEqual(result["analysis_ids"], [orphan])
        self.assertEqual(result["unrefreshed_analysis_ids"], [live])
        self.assertEqual(indexed, [(orphan,)])
        self.assertEqual(stale, [])

    def test_targeted_incremental_refresh_isolated_from_a_damaged_unrelated_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            fixture = build_fixture_run(Path(work))
            run_dir = fixture["run_dir"]
            build_search_index(run_dir, fixture["summary"])
            target = "20251014T000000-eeeeeeee"
            write_analysis(run_dir, target, "carve", [
                {"artifact_type": "carve-row", "path": "C:\\synthetic\\recovered.bin", "details": {"signature_kind": "zip"}},
            ])
            unrelated = write_analysis(run_dir, "20251014T000001-ffffffff", "carve", [])
            (unrelated / "analysis.json").write_text(
                json.dumps({"kind": "carve", "status": "completed", "row_count": "damaged"}), encoding="utf-8",
            )

            result = build_search_index(run_dir, fixture["summary"], mode="incremental", analysis_ids=[target])
            with closing(sqlite3.connect(run_dir / INDEX_FILE_NAME)) as connection:
                locators = connection.execute(
                    "SELECT locator FROM search_doc WHERE analysis_id = ?", (target,),
                ).fetchall()
            self.assertEqual(locators, [("/rows/0",)])
            self.assertEqual(result["analysis_ids"], [target])
            self.assertEqual(result["unrefreshed_analysis_ids"], [])

    def test_targeted_refresh_does_not_index_a_wrong_case_alias(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            fixture = build_fixture_run(Path(work))
            run_dir = fixture["run_dir"]
            build_search_index(run_dir, fixture["summary"])
            original = "20251013T000000-aaaaaaaa"
            alias = original.upper()
            indexed = build_search_index(run_dir, fixture["summary"], mode="incremental", analysis_ids=[alias])
            with closing(sqlite3.connect(run_dir / INDEX_FILE_NAME)) as connection:
                rows = connection.execute(
                    "SELECT analysis_id, locator FROM search_doc WHERE collection = 'analysis' ORDER BY analysis_id, locator",
                ).fetchall()
            self.assertEqual(rows, [(original, "/rows/0"), (original, "/rows/1")])
            self.assertEqual(indexed["analysis_ids"], [])
            self.assertEqual(indexed["unrefreshed_analysis_ids"], [alias])

    def test_incremental_without_index_builds_everything(self) -> None:
        result = build_search_index(self.run_dir, self.summary, mode="incremental", analysis_ids=["x"])
        self.assertEqual(result["mode"], "full")
        self.assertEqual(result["doc_count"], EXPECTED_DOCS)

    def test_equal_row_count_cannot_hide_replaced_or_missing_analysis_results(self) -> None:
        analysis_id = "20251013T000000-aaaaaaaa"
        directory = self.run_dir / "analyses" / analysis_id
        build_search_index(self.run_dir, self.summary)
        rows = directory / "rows.jsonl"
        rows.write_text(rows.read_text(encoding="utf-8").replace("jpeg", "updated"), encoding="utf-8")
        self.assertTrue(stale_reasons(index_meta(self.index), self.summary, self.run_dir))
        build_search_index(self.run_dir, self.summary, mode="incremental", analysis_ids=[analysis_id])
        meta = index_meta(self.index)
        self.assertEqual(stale_reasons(meta, self.summary, self.run_dir), [])
        self.assertEqual(self.count("SELECT COUNT(*) FROM search_doc WHERE text LIKE '%updated%'"), 1)
        rows.unlink()
        self.assertTrue(stale_reasons(meta, self.summary, self.run_dir))
        directory.rename(self.run_dir / "removed")
        self.assertTrue(stale_reasons(meta, self.summary, self.run_dir))

    def test_stale_when_an_output_changes(self) -> None:
        build_search_index(self.run_dir, self.summary)
        meta = index_meta(self.index)
        target = Path(self.summary["outputs"]["files"])
        stamp = time.time() + 5
        os.utime(target, (stamp, stamp))
        reasons = stale_reasons(meta, self.summary, self.run_dir)
        self.assertEqual(reasons, ["색인한 뒤 바뀐 출력 파일이 있습니다(1개)"])
        changed = {**self.summary, "outputs": {**self.summary["outputs"], "extra": "x"}}
        self.assertIn("처리 작업 출력 목록이 바뀌었습니다", stale_reasons(meta, changed, self.run_dir))

    def test_missing_body_cannot_prove_a_negative_text_match(self) -> None:
        output = Path(self.summary["outputs"]["docs"])
        docs = json.loads(output.read_text(encoding="utf-8"))
        docs["candidates"].append(dict(path="missing.txt", kind="txt", text_status="ok"))
        output.write_text(json.dumps(docs), encoding="utf-8")
        build_search_index(self.run_dir, self.summary)
        meta = index_meta(self.index)
        terms = ["in:docs 미확인", "in:docs NOT 미확인", "in:docs", "in:files 미확인"]
        counts = run_count(self.index, meta, [{"q": q} for q in terms], SearchOptions(), offset=0, budget=Budget(15))
        for item, expected in zip(counts["items"], [(0, False), (2, False), (2, True), (0, True)], strict=True):
            page = run_query(self.index, meta, QueryRequest(item["q"]), budget=Budget(15))["page"]
            self.assertEqual((page["total"], page["total_exact"]), expected)
            self.assertEqual((item["count"], item["count_exact"]), expected)

    def test_unread_document_status_is_distinct_from_confirmed_empty_text(self) -> None:
        output = Path(self.summary["outputs"]["docs"])
        statuses = ["error", "cancelled", "too-large", "encrypted", "binary-rejected", "unsupported", "no-text", "empty"]
        docs = [dict(path=f"{status}.txt", kind="txt", text_status=status) for status in statuses]
        output.write_text(json.dumps({"candidates": docs}), encoding="utf-8")
        build_search_index(self.run_dir, self.summary)
        meta = index_meta(self.index)
        q = "in:docs NOT missingword"
        result = run_query(self.index, meta, QueryRequest(q), budget=Budget(15))
        self.assertEqual(len(result["rows"]), len(statuses))
        confirmed = [row["path"] for row in result["rows"] if not row["flags"]["exclusion_unverified"]]
        self.assertEqual(confirmed, ["no-text.txt", "empty.txt"])
        self.assertFalse(result["page"]["total_exact"])
        terms = [{"q": q}, {"q": "in:docs path:*.txt"}, {"q": "in:docs path:empty.txt NOT missingword"}]
        counts = run_count(self.index, meta, terms, SearchOptions(), offset=0, budget=Budget(15))
        self.assertEqual([(item["count"], item["count_exact"]) for item in counts["items"]], [(8, False), (8, True), (1, True)])

    def test_stored_document_text_survives_leading_and_embedded_nuls(self) -> None:
        output = Path(self.summary["outputs"]["docs"])
        rows = [dict(path=f"note{i}.txt", kind="txt", text_status="ok") for i in range(2)]
        output.write_text(json.dumps({"candidates": rows}), encoding="utf-8")
        texts = ["처음\0수정표시", "\0수정표시"]
        db_path = self.run_dir / "rapidtriage-case.db"
        CaseDatabase(db_path).import_run_output(
            self.summary, case_id="text", hash_files=False,
            document_texts=[(row["path"], text, None) for row, text in zip(rows, texts, strict=True)],
        )
        build_search_index(self.run_dir, self.summary)
        result = run_query(self.index, index_meta(self.index), QueryRequest("수정표시"), budget=Budget(5))
        self.assertEqual([row["path"] for row in result["rows"]], ["note0.txt", "note1.txt"])
        with closing(sqlite3.connect(db_path)) as db:
            self.assertEqual([row[0] for row in db.execute("SELECT body FROM indexed_document WHERE source_type='document' ORDER BY id")], texts)

    def test_incremental_rebuilds_rows_from_older_flattening_rules(self) -> None:
        build_search_index(self.run_dir, self.summary)
        for version in ("old", "flatten-v10"):
            with self.subTest(version=version):
                with closing(sqlite3.connect(self.index)) as db, db:
                    db.execute("UPDATE search_meta SET value=? WHERE key='flatten_version'", (version,))
                    db.execute("UPDATE search_doc SET deleted=0")
                self.assertTrue(stale_reasons(index_meta(self.index), self.summary, self.run_dir))
                result = build_search_index(self.run_dir, self.summary, mode="incremental")
                self.assertEqual(result["mode"], "full")
                self.assertEqual(self.count("SELECT COUNT(*) FROM search_doc WHERE deleted=1"), 1)
                self.assertEqual(stale_reasons(index_meta(self.index), self.summary, self.run_dir), [])

    def test_legacy_office_body_requires_a_full_rebuild_under_current_extractor(self) -> None:
        source = self.fixture["evidence"] / "revisions.docx"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr(
                "word/document.xml",
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                '<w:body><w:p><w:r><w:t>Current</w:t></w:r><w:r><w:t>Needle</w:t></w:r></w:p></w:body>'
                '</w:document>',
            )
        outputs = self.summary["outputs"]
        docs_path, files_path = Path(outputs["docs"]), Path(outputs["files"])
        docs = json.loads(docs_path.read_text(encoding="utf-8"))
        docs["candidates"].append({"path": str(source), "kind": "docx", "text_status": "ok"})
        docs_path.write_text(json.dumps(docs), encoding="utf-8")
        files = json.loads(files_path.read_text(encoding="utf-8"))
        files["candidates"].append({"path": str(source), "extension": ".docx"})
        files_path.write_text(json.dumps(files), encoding="utf-8")
        db_path = self.run_dir / "rapidtriage-case.db"
        CaseDatabase(db_path).import_run_output(
            self.summary, case_id="legacy", hash_files=False,
            document_texts=[(docs["candidates"][0]["path"], "Trusted text cache", None), (str(source), "Current Needle", None)],
        )
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("DELETE FROM schema_info WHERE key LIKE 'office_text_revision:%'")
        build_search_index(self.run_dir, self.summary)
        self.assertEqual(self.count(
            "SELECT COUNT(*) FROM search_doc WHERE collection='docs' AND text LIKE '%CurrentNeedle%'",
        ), 1)
        self.assertEqual(self.count(
            "SELECT COUNT(*) FROM search_doc WHERE collection='docs' AND text LIKE '%Trusted text cache%'",
        ), 1)
        with closing(sqlite3.connect(db_path)) as db:
            self.assertEqual(db.execute(
                "SELECT body FROM indexed_document WHERE field_name = 'docx'",
            ).fetchone(), ("Current Needle",))
        with closing(sqlite3.connect(self.index)) as db, db:
            db.execute("DELETE FROM search_meta WHERE key='office_text_revision'")
        self.assertTrue(stale_reasons(index_meta(self.index), self.summary, self.run_dir))
        self.assertEqual(build_search_index(self.run_dir, self.summary, mode="incremental")["mode"], "full")

    def test_documents_and_outputs_outside_the_allowed_roots_are_not_read_and_are_disclosed(self) -> None:
        base = Path(self.temp.name)
        outside = base / "server"
        outside.mkdir()
        secret = outside / "secret.txt"
        secret.write_text("OUTSIDE7731", encoding="utf-8")
        note = self.fixture["evidence"] / "allowed-note.txt"
        note.write_text("INSIDE7731", encoding="utf-8")
        docs = json.loads(Path(self.summary["outputs"]["docs"]).read_text(encoding="utf-8"))
        docs["candidates"] = [{"path": str(path), "kind": "txt", "text_status": "ok"} for path in (secret, note)]
        docs_path = self.run_dir / "planted-docs.json"
        docs_path.write_text(json.dumps(docs), encoding="utf-8")
        stream = outside / "records.jsonl"
        stream.write_text('{"artifact_type": "planted", "path": "OUTSIDE7731", "details": {}}\n', encoding="utf-8")
        head = self.run_dir / "planted-artifacts.json"
        head.write_text(json.dumps({"command": "artifacts", "kind": "planted", "records_path": str(stream), "artifacts": []}), encoding="utf-8")
        whole = outside / "files.json"
        whole.write_text(json.dumps({"command": "files", "candidates": [{"path": "OUTSIDE7731"}]}), encoding="utf-8")
        summary = {**self.summary, "outputs": {"docs": str(docs_path), "artifacts_planted": str(head), "files": str(whole)}}
        index = base / "confined.db"
        allowed_roots = (self.run_dir.resolve(), self.fixture["evidence"].resolve())

        def allowed(raw: str) -> bool:
            return any(Path(raw).resolve().is_relative_to(root) for root in allowed_roots)

        result = build_search_index(
            self.run_dir, summary, index_path=index, case_db=base / "absent.db", source_allowed=allowed
        )
        with closing(sqlite3.connect(index)) as db:
            def hits(text: str) -> int:
                return db.execute("SELECT COUNT(*) FROM search_doc WHERE text LIKE ?", (f"%{text}%",)).fetchone()[0]
            self.assertEqual((hits("OUTSIDE7731"), hits("INSIDE7731")), (0, 1))
        self.assertEqual(result["skipped"].get("doc-outside-allowed-roots"), 1)
        self.assertEqual(result["skipped"].get("output-outside-allowed-roots"), 2)
        reasons = stale_reasons(index_meta(index), summary, self.run_dir)
        self.assertTrue(any("증거 루트 밖에 있는 문서 1개" in reason for reason in reasons), reasons)
        self.assertTrue(any("출력 루트 밖에 있는 처리 작업 출력 2개" in reason for reason in reasons), reasons)
        with self.assertRaisesRegex(ValueError, "폴더 밖에"):
            build_search_index(self.run_dir, summary, index_path=index, case_db=base / "absent.db")
        del summary["outputs"]["files"]
        result = build_search_index(self.run_dir, summary, index_path=index, case_db=base / "absent.db")
        self.assertEqual(result["skipped"].get("output-outside-allowed-roots"), 1)
        with closing(sqlite3.connect(index)) as db:
            found = [row[0] for row in db.execute("SELECT collection FROM search_doc WHERE text LIKE '%OUTSIDE7731%'")]
        self.assertEqual(found, ["docs"])

    def add_legacy_docx(self, name: str, text: str, legacy_body: str, *, padding: int = 0) -> Path:
        """A DOCX row whose case-DB body was stored before the current Office text revision."""
        source = self.fixture["evidence"] / name
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr(
                "word/document.xml",
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                f"<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>",
            )
            if padding:
                archive.writestr("word/media/padding.bin", bytes(padding))
        outputs = self.summary["outputs"]
        docs_path, files_path = Path(outputs["docs"]), Path(outputs["files"])
        docs = json.loads(docs_path.read_text(encoding="utf-8"))
        docs["candidates"].append({"path": str(source), "kind": "docx", "text_status": "ok"})
        docs_path.write_text(json.dumps(docs), encoding="utf-8")
        files = json.loads(files_path.read_text(encoding="utf-8"))
        files["candidates"].append({"path": str(source), "extension": ".docx"})
        files_path.write_text(json.dumps(files), encoding="utf-8")
        db_path = self.run_dir / "rapidtriage-case.db"
        CaseDatabase(db_path).import_run_output(
            self.summary, case_id="legacy", hash_files=False,
            document_texts=[(docs["candidates"][0]["path"], "Trusted text cache", None), (str(source), legacy_body, None)],
        )
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("DELETE FROM schema_info WHERE key LIKE 'office_text_revision:%'")
        return source

    def test_rebuild_replaces_old_rtf_amounts_and_recovers_an_empty_open_document(self) -> None:
        root = self.fixture["evidence"]
        amount, notice = root / "amount.rtf", root / "notice.odt"
        amount.write_bytes(rb"{\rtf1 Amount {\deleted 9}1000}")
        with zipfile.ZipFile(notice, "w") as archive:
            archive.writestr("content.xml", "<text><p><span/>긴급통지</p></text>")
        docs = self.run_dir / "docs.json"
        docs.write_text(json.dumps({"candidates": [
            {"path": str(amount), "kind": "rtf", "text_status": "ok"},
            {"path": str(notice), "kind": "odt", "text_status": "no-text"},
        ]}), encoding="utf-8")
        summary = {"root": str(root), "outputs": {"docs": str(docs)}}
        db_path = self.run_dir / "rapidtriage-case.db"
        CaseDatabase(db_path).import_run_output(
            summary, case_id="legacy", hash_files=False, document_texts=[(str(amount), "Amount 91000", None), (str(notice), "", None)],
        )
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("UPDATE schema_info SET value='shared-values-and-revision-fields-v4' WHERE key LIKE 'office_text_revision:%'")
        build_search_index(self.run_dir, summary)
        self.assertEqual(self.count("SELECT count(*) FROM search_doc WHERE text LIKE '%Amount 1000%' OR text LIKE '%긴급통지%'"), 2)
        self.assertEqual(self.count("SELECT count(*) FROM search_doc WHERE text LIKE '%91000%'"), 0)

    def test_rebuild_retries_old_xml_and_manifest_failures_only_in_the_allowed_root(self) -> None:
        root = self.fixture["evidence"]
        book, slides, notice = root / "a.xlsx", root / "b.pptx", root / "c.hwpx"
        with zipfile.ZipFile(book, "w") as archive:
            archive.writestr("xl/worksheets/sheet1.xml", '<worksheet><sheetData><row><c t="inlineStr"><is><t>이월내역</t></is></c></row></sheetData></worksheet>')
            archive.writestr("xl/worksheets/sheet2.xml", "<worksheet")
        with zipfile.ZipFile(slides, "w") as archive:
            archive.writestr("ppt/slides/slide1.xml", "<sld><p><r><t>이월내역</t></r></p></sld>")
            archive.writestr("ppt/slides/slide2.xml", "<sld")
        with zipfile.ZipFile(notice, "w") as archive:
            archive.writestr("META-INF/manifest.xml", '<manifest><file-entry full-path="BinData/image.png"><encryption-data/></file-entry></manifest>')
            archive.writestr("Contents/section0.xml", '<s xmlns="urn:example"><p><run><t>이월내역</t></run></p></s>')
        changed, outside = root / "changed.xlsx", self.run_dir / "outside.xlsx"
        for copy in (changed, outside):
            copy.write_bytes(book.read_bytes())
        docs = self.run_dir / "docs.json"
        rows = [{"path": str(path), "kind": path.suffix[1:], "text_status": "error", "text_reason": "ParseError: unclosed token"}
                for path in (book, slides, outside, changed)]
        rows[-1]["text_reason"] = "ChangedDuringCollectionError: changed"
        rows.append({"path": str(notice), "kind": "hwpx", "text_status": "encrypted", "text_reason": "암호화된 HWPX(manifest encryption-data)"})
        docs.write_text(json.dumps({"candidates": rows}), encoding="utf-8")
        build_search_index(self.run_dir, {"root": str(root), "outputs": {"docs": str(docs)}})
        with closing(sqlite3.connect(self.index)) as db:
            hits = db.execute("SELECT path FROM search_doc WHERE text LIKE '%이월내역%'")
            self.assertEqual({Path(path).name for path, in hits}, {book.name, slides.name, notice.name})

        # The surviving sheet and slide prove a hit, but cannot prove a word absent.
        result = run_query(self.index, index_meta(self.index), QueryRequest("in:docs 이월내역 NOT 미확인"), budget=Budget(15))
        self.assertEqual({Path(row["path"]).name for row in result["rows"]}, {book.name, slides.name, notice.name})
        unverified = {Path(row["path"]).name for row in result["rows"] if row["flags"]["exclusion_unverified"]}
        self.assertEqual(unverified, {book.name, slides.name})
        self.assertFalse(result["page"]["total_exact"])

    def test_v5_body_is_read_again_for_previously_silent_header_damage(self) -> None:
        from tests.test_documents_found_by_their_words import docx

        path = docx(self.fixture["evidence"] / "word.docx", "Remaining", header1="</broken>")
        row = dict(path=str(path), kind="docx", text_status="ok")
        Path(self.summary["outputs"]["docs"]).write_text(json.dumps({"candidates": [row]}), encoding="utf-8")
        case = self.run_dir / "rapidtriage-case.db"
        CaseDatabase(case).import_run_output(self.summary, case_id="v5", hash_files=False, document_texts=[(str(path), "Remaining", None)])
        with closing(sqlite3.connect(case)) as db, db:
            db.execute("UPDATE schema_info SET value='shared-values-and-revision-fields-v5' WHERE key LIKE 'office_text_revision:%'")
        build_search_index(self.run_dir, self.summary)
        self.assertEqual(self.count("SELECT count(*) FROM search_doc WHERE text LIKE '%Remaining%' AND truncated=1"), 1)

    def test_readable_fragments_do_not_prove_absence_in_a_rebuilt_or_cached_body(self) -> None:
        from rapidtriage.core.docs import extract_document_text
        from tests.test_documents_found_by_their_words import docx
        from tests.test_office_binary_text_decoding import hwp
        from tests.test_pdf_cid_fonts import build_pdf

        root = self.fixture["evidence"]
        word = docx(root / "letter.docx", "Surviving", header1="</broken>")
        preview = root / "preview.hwp"
        preview.write_bytes(hwp({}, flags=2, preview="Surviving"))
        page = root / "page.pdf"
        page.write_bytes(build_pdf(b"BT (Surviving) Tj ET", {}, fonts=b"").replace(b"/Contents 4 0 R", b"/Contents [4 0 R 99 0 R]"))
        intact = docx(root / "complete.docx", "Surviving")
        rows, texts = [], []
        for source in (word, preview, page, intact):
            kind = source.suffix[1:]
            result = extract_document_text(source, kind)
            self.assertIn("Surviving", result.text)
            rows.append(dict(path=str(source), kind=kind, text_status=result.status, text_reason=result.reason))
            texts.append((str(source), result.text, result.not_indexed))
        Path(self.summary["outputs"]["docs"]).write_text(json.dumps({"candidates": rows}), encoding="utf-8")
        case = self.run_dir / "rapidtriage-case.db"
        CaseDatabase(case).import_run_output(self.summary, case_id="mixed", hash_files=False, document_texts=texts)
        for mode in ("cached", "legacy"):
            if mode == "legacy":
                with closing(sqlite3.connect(case)) as db, db:
                    db.execute("DELETE FROM schema_info WHERE key LIKE 'office_text_revision:%'")
            build_search_index(self.run_dir, self.summary)
            meta = index_meta(self.index)
            with self.subTest(mode=mode):
                expected = {word, preview, page, intact}
                for suffix in (" NOT MissingWord", ""):
                    q = "in:docs Surviving" + suffix
                    result = run_query(self.index, meta, QueryRequest(q), budget=Budget(15))
                    self.assertEqual({Path(row["path"]).name for row in result["rows"]}, {path.name for path in expected})
                    self.assertEqual(result["page"]["total_exact"], not suffix)
                    unverified = {Path(row["path"]).name for row in result["rows"] if row["flags"]["exclusion_unverified"]}
                    self.assertEqual(unverified, {word.name, preview.name, page.name} if suffix else set())
                    item, = run_count(self.index, meta, [{"q": q}], SearchOptions(), offset=0, budget=Budget(15))["items"]
                    self.assertEqual((item["count"], item["count_exact"]), (len(expected), not suffix))

    def test_failed_legacy_hwp_refresh_keeps_the_recorded_body_and_discloses_it(self) -> None:
        path = self.fixture["evidence"] / "letter.hwp"
        path.write_bytes(b"broken")
        row = dict(path=str(path), kind="hwp", text_status="ok")
        Path(self.summary["outputs"]["docs"]).write_text(json.dumps({"candidates": [row]}), encoding="utf-8")
        case = self.run_dir / "rapidtriage-case.db"
        CaseDatabase(case).import_run_output(self.summary, case_id="legacy", hash_files=False, document_texts=[(str(path), "SavedBody", None)])
        with closing(sqlite3.connect(case)) as db, db:
            db.execute("DELETE FROM schema_info WHERE key LIKE 'office_text_revision:%'")
        summary = build_search_index(self.run_dir, self.summary)
        self.assertEqual(self.count("SELECT count(*) FROM search_doc WHERE text LIKE '%SavedBody%' AND truncated=1"), 1)
        self.assertEqual(summary["skipped"].get("doc-body-legacy-office-text-unextracted"), 1)

    def test_partial_sheet_in_the_case_database_cannot_prove_a_negative_match(self) -> None:
        path = self.fixture["evidence"] / "ledger.xlsx"
        docs = Path(self.summary["outputs"]["docs"])
        row = {"path": str(path), "kind": "xlsx", "text_status": "ok", "text_reason": "읽지 못한 문서 부분 1개"}
        docs.write_text(json.dumps({"candidates": [row]}), encoding="utf-8")
        db = self.run_dir / "rapidtriage-case.db"
        CaseDatabase(db).import_run_output(
            self.summary, case_id="partial", hash_files=False, document_texts=[(str(path), "이월내역", None)],
        )
        build_search_index(self.run_dir, self.summary)
        for q, exact in (("이월내역", True), ("이월내역 NOT 미확인", False)):
            result = run_query(self.index, index_meta(self.index), QueryRequest("in:docs " + q), budget=Budget(15))
            self.assertEqual(len(result["rows"]), 1)
            self.assertEqual(result["rows"][0]["flags"]["exclusion_unverified"], not exact)
            self.assertEqual(result["page"]["total_exact"], exact)

    def test_legacy_office_body_falls_back_to_case_db_when_source_is_gone(self) -> None:
        source = self.add_legacy_docx("ledger.docx", "Wire to account ZEBRA9931", "Wire to account ZEBRA9931")
        source.unlink()
        result = build_search_index(self.run_dir, self.summary)
        self.assertEqual(self.count(
            "SELECT COUNT(*) FROM search_doc WHERE collection='docs' AND text LIKE '%ZEBRA9931%'",
        ), 1)
        self.assertNotIn("doc-body-unavailable", result["skipped"])
        self.assertEqual(result["skipped"].get("doc-body-legacy-office-text"), 1)
        legacy_reason = "원본을 찾지 못한 Office 문서 1개는 이전 형식 본문(추적 삭제·공유 문자열 구분 없음)으로 색인했습니다. 원본을 다시 연결한 뒤 색인을 다시 만드세요"
        self.assertEqual(stale_reasons(index_meta(self.index), self.summary, self.run_dir), [legacy_reason])
        write_analysis(self.run_dir, "20251014T000000-bbbbbbbb", "ntfs-meta", [
            {"artifact_type": "ntfs-meta-row", "path": "C:\\x\\gone.txt", "details": {"path": "\\x\\gone.txt", "in_use": False}},
        ])
        self.assertEqual(build_search_index(self.run_dir, self.summary, mode="incremental")["mode"], "incremental")
        self.assertEqual(stale_reasons(index_meta(self.index), self.summary, self.run_dir), [legacy_reason])

    def test_legacy_office_body_is_re_extracted_up_to_the_docs_stage_size_limit(self) -> None:
        self.add_legacy_docx("large.docx", "Current ZEBRA9931", "Legacy ZEBRA9931", padding=40_000_000)
        result = build_search_index(self.run_dir, self.summary)
        self.assertEqual(self.count("SELECT COUNT(*) FROM search_doc WHERE collection='docs' AND text LIKE '%Current ZEBRA9931%'"), 1)
        self.assertEqual(self.count("SELECT COUNT(*) FROM search_doc WHERE collection='docs' AND text LIKE '%Legacy ZEBRA9931%'"), 0)
        self.assertNotIn("doc-body-legacy-office-text", result["skipped"])
        self.assertEqual(stale_reasons(index_meta(self.index), self.summary, self.run_dir), [])

    def test_legacy_office_body_of_an_unreadable_source_is_disclosed_as_not_re_extracted(self) -> None:
        source = self.add_legacy_docx("broken.docx", "Current ZEBRA9931", "Legacy ZEBRA9931")
        source.write_bytes(b"not a zip archive")
        result = build_search_index(self.run_dir, self.summary)
        self.assertEqual(self.count("SELECT COUNT(*) FROM search_doc WHERE collection='docs' AND text LIKE '%Legacy ZEBRA9931%'"), 1)
        self.assertEqual(result["skipped"].get("doc-body-legacy-office-text-unextracted"), 1)
        self.assertNotIn("doc-body-legacy-office-text", result["skipped"])
        self.assertEqual(stale_reasons(index_meta(self.index), self.summary, self.run_dir), [
            "원본에서 다시 추출하지 못한 Office 문서 1개는 이전 형식 본문(추적 삭제·공유 문자열 구분 없음)으로 색인했습니다(원본이 손상되었거나 처리 작업 뒤에 바뀌었을 수 있음)",
        ])

    def test_cancel_removes_building_file_and_keeps_old_index(self) -> None:
        build_search_index(self.run_dir, self.summary)
        old_build = index_meta(self.index)["build_id"]
        calls = {"n": 0}

        class BuildCancelled(Exception):
            pass

        def cancel() -> None:
            calls["n"] += 1
            if calls["n"] > 3:
                raise BuildCancelled()

        with self.assertRaises(BuildCancelled):
            build_search_index(self.run_dir, self.summary, hooks=BuildHooks(check_cancel=cancel))
        self.assertFalse(self.index.with_name(self.index.name + BUILDING_SUFFIX).exists())
        self.assertEqual(index_meta(self.index)["build_id"], old_build)

    def test_old_index_readable_during_build(self) -> None:
        build_search_index(self.run_dir, self.summary)
        seen: list[int] = []

        def peek(_message: str) -> None:
            connection = sqlite3.connect(f"{self.index.resolve().as_uri()}?mode=ro", uri=True)
            try:
                seen.append(int(connection.execute("SELECT COUNT(*) FROM search_doc").fetchone()[0]))
            finally:
                connection.close()

        build_search_index(self.run_dir, self.summary, hooks=BuildHooks(advance=peek))
        self.assertTrue(seen)
        self.assertTrue(all(count == 20 for count in seen))

    def test_cli_search_index_command(self) -> None:
        output = Path(self.temp.name) / "cli-index.db"
        completed = subprocess.run(
            [sys.executable, "-m", "rapidtriage", "search-index", str(self.run_dir), "--output", str(output), "--json"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=600,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["doc_count"], EXPECTED_DOCS)
        self.assertTrue(output.is_file())
        self.assertFalse(self.index.exists())


if __name__ == "__main__":
    unittest.main()

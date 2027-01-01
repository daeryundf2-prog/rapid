"""Whole-kind match indices, ordinals and pages from both JSONL scanners."""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

from rapidtriage.api.app import artifact_filter
from rapidtriage.api.app.row_conditions import parse_row_conditions
from rapidtriage.core import native_engines
from rapidtriage.core.filetime import FILETIME_EPOCH
from rapidtriage.core.native_accel import extension
from rapidtriage.core.run import run_tool_build_identity
from tests.test_console_api_review import (
    HAS_FASTAPI,
    KIND,
    ReviewRun,
    replace_keeping_size_and_mtime,
)
from tests.test_viewer_sort_scan import _PROFILES, fuzz_lines


class FilterRetryTests(unittest.TestCase):
    @unittest.skipUnless(HAS_FASTAPI, "fastapi is required for the artifacts route")
    def test_old_wheel_filter_api_serves_python_rows_and_audits_fallback(self):
        opened = []

        class LegacyFilterScan:
            def __init__(self, path, needle, time_keys, specs):
                opened.append(path)

            def next_batch(self):
                return True, []

        legacy = ModuleType("rapidcore_native")
        legacy.SortKeyScan = object
        legacy.FilterScan = LegacyFilterScan
        self.addCleanup(native_engines.warn_fallback_notice.cache_clear)
        with (
            tempfile.TemporaryDirectory() as temp,
            patch("rapidtriage.core.native_accel._EXTENSION", legacy),
            # WHY: Installed wheels carry no checkout sources to compare with the build digest.
            patch.object(native_engines, "checkout_source_digest", return_value=None),
        ):
            run = ReviewRun(Path(temp), timeline=b'{"events":[]}', files=b"{}", jsonl=b'{"path":"x"}\n{"path":"y"}\n')
            self.addCleanup(run.client.close)
            for requested in ("auto", "rust"):
                with (
                    self.subTest(requested=requested),
                    patch.dict(os.environ, RAPIDTRIAGE_VIEWER_SCAN_ENGINE=requested),
                    patch.dict(artifact_filter._KIND_MATCHES, clear=True),
                ):
                    native_engines.warn_fallback_notice.cache_clear()
                    with self.assertLogs(native_engines.LOGGER, level="WARNING") as notices:
                        for index, needle in enumerate(("x", "y")):
                            status, body = run.get("artifacts", f"kind={KIND}&path_contains={needle}&limit=1")
                            self.assertEqual(status, 200)
                            rows = body["artifacts"][KIND]["artifacts"]
                            self.assertEqual([(r["record_index"], r["path"]) for r in rows], [(index, needle)])
                    self.assertEqual([match.engine for match in artifact_filter._KIND_MATCHES.values()], ["python"] * 2)
                    engines = run_tool_build_identity()["native_engines"]
                    audit = next(e for e in engines if e["engine"] == "evtx")["viewer_filter"]
                    self.assertEqual((audit["requested"], audit["selected"]), (requested, "python"))
                    self.assertIn("FilterScan", audit["fallback_reason"])
                    self.assertEqual(len(notices.records), 1)
                    self.assertIn(audit["fallback_reason"], notices.records[0].getMessage())
        self.assertEqual(opened, [])

    def test_cached_engine_reflects_rows_delivered_before_read_error(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "rows.jsonl"
            path.write_bytes(b'{"path":"x"}\n{"path":"y"}\n{"path":"x"}\n')
            matcher = artifact_filter.row_matcher("x", None)
            for first_batches, engine in [
                ([], "python"),
                ([(False, [])], "python"),
                ([(False, [(0, 1, True)])], "mixed"),
            ]:
                with self.subTest(first_batches=first_batches), patch.dict(artifact_filter._KIND_MATCHES, clear=True):
                    with patch("rapidtriage.api.app.viewer_scan.native_scanner") as load:
                        scan = load.return_value.FilterScan.return_value
                        scan.next_batch.side_effect = [*first_batches, OSError("read interrupted")]
                        result = artifact_filter.kind_matches(("retry",), path, None, matcher, 3)
                    self.assertIs(result, artifact_filter.kind_matches(("retry",), path, None, matcher, 3))
                    self.assertEqual(list(result.records), [0, 2])
                    self.assertEqual(list(result.ordinals), [1, 3])
                    self.assertEqual(list(result.offsets), [0, 26])
                    self.assertEqual(result.scanned, 3)
                    self.assertEqual(result.engine, engine)

    def test_a_kept_warning_does_not_keep_the_rows_file_open(self):
        opened = []

        def tracked_open(*args, **kwargs):
            opened.append(open(*args, **kwargs))
            return opened[-1]

        with tempfile.TemporaryDirectory() as temp, patch.dict(artifact_filter._KIND_MATCHES, clear=True):
            path = Path(temp) / "rows.jsonl"
            path.write_bytes(b'{broken}\n' + b'{"path":"a"}\n' * 6)
            with (
                patch("rapidtriage.api.app.jsonl_records.open", tracked_open, create=True),
                self.assertLogs("rapidtriage.api.app.jsonl_records", level="WARNING") as kept,
            ):
                page = artifact_filter.filter_artifact_page(
                    {"records_path": str(path)}, payload_path=path, path_contains="a", offset=0, limit=1, scan_cap=5,
                    row_filter=lambda row: True, match_cache_key=("kept",),
                )
                still_open = [handle for handle in opened if not handle.closed]
            for handle in still_open:
                handle.close()
        self.assertTrue(page["pagination"]["has_more"])
        self.assertIn("line 1 of", kept.records[0].getMessage())
        self.assertEqual(len(opened), 2)
        self.assertEqual(still_open, [])

    def test_time_conditions_are_never_decided_by_the_native_scan(self):
        rows = [
            {"path": "wall", "details": {"timestamp": "2025-03-01T10:00:00", "timestamp_timezone": "local-unknown"}},
            {"path": "instant", "details": {"timestamp": "2025-03-01T10:00:00Z"}},
        ]
        lines = [json.dumps(row).encode() for row in rows]
        opened = []

        class UtcMicrosScan:
            """Decides each row's time like rowscan/filter.rs utc_micros: offset-free text read as UTC."""

            def __init__(self, path, needle, time_keys, specs):
                self.time_keys = tuple(time_keys)
                opened.append((needle, self.time_keys))

            def next_batch(self, budget):
                if not self.time_keys:
                    return True, [(0, 1, True), (len(lines[0]) + 1, 2, False)]
                micros = (dt.datetime(2025, 3, 1, 10, tzinfo=dt.timezone.utc) - FILETIME_EPOCH) // dt.timedelta(microseconds=1)
                return True, [(0, 1, micros), (len(lines[0]) + 1, 2, micros)]

        predicate = parse_row_conditions(time_from="2025-03-01T00:00:00Z", time_to="2025-03-01T23:59:59Z").predicate(
            "artifacts"
        )
        with tempfile.TemporaryDirectory() as temp, patch.dict(artifact_filter._KIND_MATCHES, clear=True):
            path = Path(temp) / "rows.jsonl"
            path.write_bytes(b"\n".join(lines) + b"\n")
            with patch("rapidtriage.api.app.viewer_scan.native_scanner") as load:
                load.return_value.FilterScan = UtcMicrosScan
                result = artifact_filter.kind_matches(
                    ("wall",), path, None, artifact_filter.row_matcher("", None, row_filter=predicate), 10
                )
                self.assertEqual(list(result.records), [1])
                self.assertEqual(result.engine, "python")
                self.assertEqual(opened, [])
                path_only = artifact_filter.kind_matches(("path",), path, None, artifact_filter.row_matcher("wall", None), 10)
        self.assertEqual(opened, [("wall", ())])
        self.assertEqual(path_only.engine, "rust")


class NativeFilterParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not hasattr(extension(), "FilterScan"):
            if os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1":
                raise AssertionError("rapidcore_native is missing the viewer filter scan")
            raise unittest.SkipTest("build rapidcore_native for the native viewer filter comparisons")

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "rows.jsonl"
        cache = patch.dict(artifact_filter._KIND_MATCHES, clear=True)
        cache.start()
        self.addCleanup(cache.stop)

    def index(self, engine, *, needle="", predicate=None, profiles=None, cap=100_000):
        matches = artifact_filter.row_matcher(needle, None, row_filter=predicate)
        with patch.dict(os.environ, RAPIDTRIAGE_VIEWER_SCAN_ENGINE=engine):
            return artifact_filter.kind_matches(
                (self.path, engine, needle, id(predicate), cap), self.path, profiles, matches, cap,
            )

    def assert_indices_equal(self, expected_engine="rust", **kwargs):
        expected = self.index("python", **kwargs)
        actual = self.index("rust", **kwargs)
        self.assertIsNotNone(expected)
        self.assertIsNotNone(actual)
        self.assertEqual(actual.engine, expected_engine)
        self.assertEqual(actual.scanned, expected.scanned)
        for field in ("records", "offsets", "ordinals"):
            self.assertEqual(getattr(actual, field).tobytes(), getattr(expected, field).tobytes())

    def test_match_indices_on_seeded_sort_mutations(self):
        predicate = parse_row_conditions(time_from="2020-01-01", offhours=True, tz="+09:00").predicate("artifacts")
        for rows, containers, seed in [(40_000, False, 20261201), (20_000, True, 20261202)]:
            self.path.write_bytes(b"".join(fuzz_lines(rows, seed, containers)))
            with self.subTest(containers=containers), patch.object(logging.getLogger("rapidtriage.api.app.jsonl_records"), "disabled", True):
                self.assert_indices_equal(needle="a.evtx", profiles=_PROFILES)
                self.assert_indices_equal("python", predicate=predicate, profiles=_PROFILES)
                self.assert_indices_equal("python", needle="b.evtx", predicate=predicate, profiles=_PROFILES)

    def test_unicode_path_profile_time_and_pagination(self):
        stamp = "2024-01-01T00:00:00.0000011Z"
        profiles = {"kind": {"details": {"timestamp": stamp}}}
        rows = [
            {"source_path": "STRASSE", "profile_ref": "kind", "details": {}},
            {"path": "Straße", "details": {"timestamp": stamp}},
            {"path": "", "source_path": "strasse-3", "details": {"timestamp": "bad", "created_at": stamp}},
            {"path": False, "source_path": "strasse-4", "details": {"timestamp": "2024-01-01T01:00:00.000001+01:00"}},
            {"path": ["strasse"], "details": {"timestamp": 1704067201}},
            {"path": "strasse", "details": {"timestamp": "9999-12-31T23:59:59.9999999Z"}},
        ]
        header = b'\n[42]\n{broken}\n'
        self.path.write_bytes(header + b'\r\n'.join(json.dumps(r).encode() for r in rows))
        payload = {"records_path": str(self.path), "artifact_type_profiles": profiles}
        conditions = parse_row_conditions(time_from="2024-01-01T00:00:00.000001Z")
        pred = conditions.predicate("artifacts")
        self.assert_indices_equal("python", needle="strasse", predicate=pred, profiles=profiles)
        for cap, offset in [(100, 0), (len(rows), 2), (len(rows) - 1, 4)]:
            args = dict(payload_path=self.path, path_contains="STRASSE", row_filter=pred, offset=offset,
                        limit=2, scan_cap=cap)
            expected = artifact_filter.filter_artifact_page(payload, **args)
            with self.subTest(cap=cap, offset=offset), patch.dict(os.environ, RAPIDTRIAGE_VIEWER_SCAN_ENGINE="rust"):
                actual = artifact_filter.filter_artifact_page(payload, match_cache_key=(self.path, cap), **args)
                self.assertEqual(actual, expected)

    def test_native_scan_stops_at_first_valid_row_over_cap(self):
        native = extension().FilterScan
        projected = []

        class TracedScan:
            def __init__(self, *args):
                self.scan = native(*args)

            def next_batch(self, *args):
                done, batch = self.scan.next_batch(*args)
                projected.extend(number for _, number, _ in batch)
                return done, batch

        self.path.write_bytes(
            b'\n{"path":"x"}\n{broken\n[]\n{"path":"x"}\n'
            + b'{"path":"x","payload":"' + b'a' * (1024 * 1024) + b'"}\n'
        )
        with patch("rapidtriage.api.app.viewer_scan.native_scanner") as load:
            load.return_value.FilterScan = TracedScan
            self.assertIsNone(self.index("rust", needle="x", cap=1))
        self.assertEqual(projected, [2, 3, 5])

    def test_a_code_without_a_label_does_not_end_the_scan(self):
        rows = [{"profile_ref": "kind", "details": {"code": code}, "path": path} for code in (9, -1, 0, 2**70) for path in ("here", "never")]
        self.path.write_bytes(b"\n".join(json.dumps(row).encode() for row in rows))
        profiles = {"kind": {"codes": {"code": ["one"]}}}
        self.assert_indices_equal(needle="here", profiles=profiles)
        self.assertEqual(list(self.index("rust", needle="here", profiles=profiles).records), [0, 2, 4, 6])

    def test_unreadable_records_preserve_reference_io_error(self):
        self.path.mkdir()
        with self.assertRaises(OSError) as expected:
            self.index("python", needle="entry")
        with self.assertRaises(type(expected.exception)) as actual:
            self.index("rust", needle="entry")
        self.assertEqual(str(actual.exception), str(expected.exception))
        self.assertEqual(actual.exception.errno, expected.exception.errno)
        self.assertEqual(actual.exception.filename, expected.exception.filename)

    def test_read_retry_preserves_offsets_after_completed_batches(self):
        self.path.write_bytes(b'\n{"path":"x"}\n{broken\n{"path":"xx"}\n')
        with patch("rapidtriage.api.app.viewer_scan.native_scanner") as scanner:
            batches = scanner.return_value.FilterScan.return_value.next_batch
            batches.side_effect = [(False, [(1, 2, True)]), OSError("read interrupted")]
            actual = self.index("rust", needle="x")
        expected = self.index("python", needle="x")
        self.assertEqual(actual.scanned, expected.scanned)
        for field in ("records", "offsets", "ordinals"):
            self.assertEqual(getattr(actual, field), getattr(expected, field))

    @unittest.skipUnless(HAS_FASTAPI, "fastapi is required for the artifacts route")
    def test_artifacts_route_cache_engine_pages_and_replacement(self):
        data = b"".join(
            json.dumps({"path": path, "details": {"timestamp": "2024-03-14T20:00:00Z"}}).encode() + b"\n"
            for path in ("one.log", "TWO.LOG", "one.log")
        )
        run = ReviewRun(self.path.parent, timeline=b'{"events":[]}', files=b"{}", jsonl=data)
        self.addCleanup(run.client.close)
        query = f"kind={KIND}&path_contains=one&limit=1"

        def get(offset):
            status, body = run.get("artifacts", f"{query}&offset={offset}")
            self.assertEqual(status, 200)
            return body["artifacts"][KIND]

        with patch.dict(os.environ, RAPIDTRIAGE_VIEWER_SCAN_ENGINE="python"):
            reference = [get(offset) for offset in range(3)]
            self.assertEqual([m.engine for m in artifact_filter._KIND_MATCHES.values()], ["python"])
        artifact_filter._KIND_MATCHES.clear()
        with patch.dict(os.environ, RAPIDTRIAGE_VIEWER_SCAN_ENGINE="rust"):
            self.assertEqual([get(offset) for offset in range(3)], reference)
            found, = artifact_filter._KIND_MATCHES.values()
            self.assertEqual(found.engine, "rust")
            self.assertEqual(list(found.records), [0, 2])
            # At the same size and mtime, a different inode must invalidate the index.
            replace_keeping_size_and_mtime(run.records, data.replace(b"one.log", b"two.log").replace(b"TWO.LOG", b"ONE.LOG"))
            self.assertIsNone(found.read(run.records, range(1)))
            self.assertEqual([row["record_index"] for row in get(0)["artifacts"]], [1])

    def test_time_from_context_or_code_and_submicrosecond_bound(self):
        stamp = "2024-03-14T00:00:00.0000017Z"
        profiles = {"kind": {"codes": {"created_at": [stamp]}, "contexts": {"ctx": {"details": {"created_at": stamp}}}}}
        rows = [
            {"profile_ref": "kind", "path": "ctx", "context_ref": True, "details": {}},
            {"profile_ref": "kind", "details": {"created_at": 0}},
            {"profile_ref": "kind", "details": {"created_at": -1}},
            {"details": {"created_at": "2024-03-14T00:00:00.0000009Z"}},
            {"details": {"timestamp": {"bad": True}, "created_at": stamp}},
        ]
        self.path.write_bytes(b"\n".join(json.dumps(row).encode() for row in rows))
        pred = parse_row_conditions(time_from="2024-03-14T00:00:00.000001Z").predicate("artifacts")
        self.assert_indices_equal("python", predicate=pred, profiles=profiles)
        self.assertEqual(list(self.index("rust", predicate=pred, profiles=profiles).records), [0, 1, 4])

    def test_arbitrary_predicate_and_composite_conditions_use_python(self):
        self.path.write_bytes(b'{"path":"a","details":{}}\n')
        for pred in (lambda row: row["path"] == "a", parse_row_conditions(partial=True, offhours=True).predicate("artifacts")):
            with self.subTest(predicate=pred):
                actual = self.index("rust", predicate=pred)
                self.assertEqual(actual.engine, "python")
                self.assertEqual(actual.records, self.index("python", predicate=pred).records)

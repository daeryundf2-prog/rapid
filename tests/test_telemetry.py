"""Local telemetry: recorder envelope/ids, the privacy guard, run hooks, metrics and funnels."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import telemetry
from rapidtriage.core.e01_extract_engine import e01_extract_finished_props
from rapidtriage.core.run.progress import RunProgress
from rapidtriage.core.search_index.query import parse_query
from rapidtriage.core.telemetry.derive import query_shape
from rapidtriage.core.telemetry.export import TelemetryExportError, export_bundle
from rapidtriage.core.telemetry.funnels import build_report
from rapidtriage.core.telemetry.recorder import (
    ACTIVE_ENV,
    DIR_ENV,
    DISABLE_ENV,
    hid,
    privacy_violations,
)
from rapidtriage.core.telemetry.schema import (
    EVENTS,
    FORBIDDEN_NAME_WORDS,
    clean_props,
    latency_bucket,
)

PATH_VALUE = "C:\\Users\\analyst\\evidence\\secret-report.docx"


class TelemetryCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name) / "telemetry"
        env = mock.patch.dict(os.environ, {DIR_ENV: str(self.dir), ACTIVE_ENV: "1"})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(DISABLE_ENV, None)

    def lines(self) -> list[dict[str, object]]:
        return list(telemetry.iter_events(self.dir))

    def raw_log(self) -> str:
        return "".join(path.read_text(encoding="utf-8") for path in sorted(self.dir.glob("events-*.jsonl")))


class RecorderTests(TelemetryCase):
    def test_record_writes_envelope_with_salted_ids_and_whitelisted_props(self) -> None:
        self.assertTrue(
            telemetry.record("run_finished", {"status": "completed", "duration_ms": 1200.7, "extra": 1}, run_id="abc123", case_id="case-1")
        )
        [line] = self.lines()
        self.assertEqual(line["event"], "run_finished")
        self.assertEqual(line["props"], {"status": "completed", "duration_ms": 1200})
        self.assertEqual(line["run_hid"], hid("run", "abc123", self.dir))
        self.assertEqual(line["case_hid"], hid("case", "case-1", self.dir))
        self.assertNotIn("abc123", self.raw_log())
        self.assertNotIn("case-1", self.raw_log())

    def test_nothing_is_recorded_without_activation_or_when_turned_off(self) -> None:
        with mock.patch.dict(os.environ, {ACTIVE_ENV: "0"}):
            self.assertFalse(telemetry.record("crash_reported", {"component": "api"}))
        with mock.patch.dict(os.environ, {DISABLE_ENV: "off"}):
            self.assertFalse(telemetry.record("crash_reported", {"component": "api"}))
        telemetry.write_settings(enabled=False, directory=self.dir)
        self.assertFalse(telemetry.record("crash_reported", {"component": "api"}))
        self.assertEqual(self.lines(), [])

    def test_invalid_settings_keep_recording_off_until_repaired(self) -> None:
        self.dir.mkdir()
        for raw in ('{"enabled":"false"}', '[]', '{}', '{"enabled":0}', '{"enabled":false,"enabled":true}'):
            with self.subTest(raw=raw):
                (self.dir / "settings.json").write_text(raw, encoding="utf-8")
                self.assertFalse(telemetry.record("crash_reported", {"component": "api"}))
        self.assertEqual(self.lines(), [])
        telemetry.write_settings(enabled=True, directory=self.dir)
        self.assertTrue(telemetry.record("crash_reported", {"component": "api"}))

    def test_a_damaged_line_does_not_hide_other_events_or_break_metrics(self) -> None:
        telemetry.record("run_started", {}, run_id="one")
        path, = self.dir.glob("events-*.jsonl")
        with path.open("ab") as log:
            log.write(b'\xff\n{}\n{"ts":"bad","event":"run_started"}\n{"ts":"2025-01-01","event":"run_started"}\n')
            log.write(b'{"ts":"2025-01-01T10:00Z","event":"run_started","run_hid":[]}\n')
        telemetry.record("run_finished", {"status": "completed"}, run_id="one")
        with self.assertLogs("rapidtriage.core.telemetry.recorder", level="WARNING") as warnings:
            report = build_report(self.lines())
        self.assertEqual(report["event_count"], 2)
        self.assertEqual(report["metrics"]["ttr"]["n"], 1)
        self.assertEqual(len(warnings.output), 5)
        self.assertIn("line 2", warnings.output[0])

    def test_bad_offsets_and_unusable_numbers_do_not_break_metrics(self) -> None:
        telemetry.record("grid_loaded", {"latency_ms": 9})
        row, = self.lines()
        log, = self.dir.glob("events-*.jsonl")
        for edit in ({"ts": "2025-01-01T12:00:00+09:67"}, {"ts": "2025-01-01/12:00:00+00:00"},
                     {"props": {"latency_ms": 10**400}}, {"props": {"latency_ms": 1.0}}):
            with self.subTest(edit=edit):
                log.write_text(json.dumps(row | edit) + "\n" + json.dumps(row), encoding="utf-8")
                with self.assertLogs("rapidtriage.core.telemetry.recorder", level="WARNING"):
                    self.assertEqual(build_report(self.lines())["event_count"], 1)
                with self.assertRaises(TelemetryExportError):
                    export_bundle(self.dir.parent / "bundle", source_dir=self.dir)

    def test_linked_run_events_carry_the_case(self) -> None:
        telemetry.link_run_case("run-linked", "case-9")
        telemetry.record("run_started", {"actor": "web"}, run_id="run-linked")
        self.assertEqual(self.lines()[0]["case_hid"], hid("case", "case-9", self.dir))


class PrivacyGuardTests(TelemetryCase):
    def test_no_whitelisted_property_names_a_forbidden_data_class(self) -> None:
        for event, specs in EVENTS.items():
            for name in specs:
                self.assertFalse(FORBIDDEN_NAME_WORDS & set(name.split("_")), f"{event}.{name}")

    def test_path_like_and_free_text_values_never_reach_the_log(self) -> None:
        for event, specs in EVENTS.items():
            telemetry.record(event, {name: PATH_VALUE for name in specs} | {"path": PATH_VALUE, "query": "홍길동"}, tag=PATH_VALUE)
        log = self.raw_log()
        self.assertEqual(len(self.lines()), len(EVENTS))
        # ensure_ascii=True: any non-ASCII text would show up as a backslash escape.
        for fragment in ("\\", "/", "secret", "analyst", '"path"', '"query"'):
            self.assertNotIn(fragment, log)
        for line in self.lines():
            self.assertEqual(privacy_violations(line), [])

    def test_guard_flags_forbidden_names_paths_and_raw_ids(self) -> None:
        problems = privacy_violations({"props": {"file_name": "x", "artifact_type": "a/b"}, "run_hid": "run-1"})
        self.assertEqual(len(problems), 3)

    def test_export_refuses_a_log_line_that_fails_the_guard(self) -> None:
        telemetry.record("crash_reported", {"component": "api"})
        with (self.dir / "events-20000101.jsonl").open("w", encoding="utf-8") as handle:
            handle.write(json.dumps({"ts": "2000-01-01T00:00:00+00:00", "event": "x", "props": {"path": PATH_VALUE}}) + "\n")
        with self.assertRaises(TelemetryExportError):
            export_bundle(self.dir.parent / "bundle", source_dir=self.dir)

    def test_export_checks_the_entire_record_before_writing(self) -> None:
        telemetry.record("review_tag_applied", {"action": "tag"}, tag="test")
        row, = self.lines()
        log, = self.dir.glob("events-*.jsonl")
        bundle = self.dir.parent / "bundle"
        for edit in ({"path": PATH_VALUE}, {"session_id": PATH_VALUE}, {"props": {"unknown": "free text"}},
                     {"props": {"tag_hid": "raw"}}, {"props": {"action": "unlisted"}}, {"props": {"nested": {"path": PATH_VALUE}}}):
            with self.subTest(edit=edit):
                log.write_text(json.dumps(row) + "\n" + json.dumps(row | edit), encoding="utf-8")
                with self.assertRaises(TelemetryExportError):
                    export_bundle(bundle, source_dir=self.dir)
                self.assertFalse(bundle.exists())
        log.write_text(json.dumps(row), encoding="utf-8")
        self.assertEqual(export_bundle(bundle, source_dir=self.dir)["event_count"], 1)

    def test_legacy_v1_latencies_are_exported_as_buckets_only(self) -> None:
        for name in ("search_results_returned", "timeline_entered"):
            telemetry.record(name, {})
        rows = self.lines()
        log, = self.dir.glob("events-*.jsonl")
        for row in rows:
            row["props"] = {"latency_ms": 501}
        original = b"".join(json.dumps(row).encode() + b"\r\n" for row in rows)
        log.write_bytes(original)
        bundle = self.dir.parent / "bundle"
        self.assertEqual(export_bundle(bundle, source_dir=self.dir)["event_count"], 2)
        self.assertEqual(log.read_bytes(), original)
        exported = [json.loads(line) for line in (bundle / "events.jsonl").read_bytes().splitlines()]
        self.assertEqual([event["props"] for event in exported], [{"latency_bucket": "0.5-2s"}] * 2)
        self.assertEqual(build_report(self.lines())["metrics"]["first_result"]["timeline"]["n"], 1)
        for bad in ({"latency_ms": "501"}, {"latency_ms": True}, {"latency_ms": -1}, {"latency_ms": 1, "latency_bucket": "60s+"}):
            with self.subTest(props=bad):
                log.write_text(json.dumps(rows[0] | {"props": bad}), encoding="utf-8")
                with self.assertRaises(TelemetryExportError):
                    export_bundle(self.dir.parent / "other", source_dir=self.dir)

    def test_export_bundle_has_events_and_manifest_without_salt(self) -> None:
        telemetry.record("crash_reported", {"component": "api"})
        manifest = export_bundle(self.dir.parent / "bundle", source_dir=self.dir)
        self.assertEqual(manifest["event_count"], 1)
        self.assertEqual(sorted(p.name for p in (self.dir.parent / "bundle").iterdir()), ["events.jsonl", "manifest.json"])

    def test_the_manifest_hash_is_the_hash_of_the_written_events_file(self) -> None:
        telemetry.record("crash_reported", {"component": "api"})
        bundle = self.dir.parent / "bundle"
        write_text = Path.write_text

        def windows_write_text(path: Path, data: str, encoding=None, errors=None, newline=None) -> int:
            return write_text(path, data, encoding=encoding, errors=errors, newline=newline or "\r\n")

        with mock.patch.object(Path, "write_text", windows_write_text):
            manifest = export_bundle(bundle, source_dir=self.dir)
        self.assertEqual(manifest["events_sha256"], hashlib.sha256((bundle / "events.jsonl").read_bytes()).hexdigest())

    def test_name_like_ident_values_never_reach_the_log(self) -> None:
        """infra:ident-guard: a Title-cased "name.surname" value passes IDENT's own regex but is
        still code-identifier-shaped data, never a person's name (approved-p0.json why)."""
        for name_like in ("Kim.Cheolsu", "John-Smith", "Jane.Doe"):
            self.assertEqual(clean_props("provider_finished", {"provider_kind": name_like})["provider_kind"], "other")
        for real_ident in ("windows.prefetch", "OSError", "evtx"):
            self.assertEqual(clean_props("provider_finished", {"provider_kind": real_ident})["provider_kind"], real_ident)

    def test_latency_bucket_matches_the_other_buckets_rule(self) -> None:
        self.assertEqual(latency_bucket(None), "unknown")
        self.assertEqual(latency_bucket(-1), "unknown")
        self.assertEqual([latency_bucket(v) for v in (0, 499, 500, 1999, 2000, 59999, 60000)],
                          ["<0.5s", "<0.5s", "0.5-2s", "0.5-2s", "2-10s", "10-60s", "60s+"])

    def test_query_shape_keeps_only_the_shape_of_a_search(self) -> None:
        self.assertEqual(
            query_shape(parse_query("홍길동 계약서")),
            {"term_count": 2, "term_len_bucket": "1-9", "script": "hangul", "category": "keyword", "scope": "all", "from_keyword_pack": False},
        )
        self.assertEqual(query_shape(parse_query("/ab+c/"))["category"], "regex")
        self.assertEqual(query_shape(parse_query("sha256:" + "a" * 64))["category"], "hash")
        self.assertEqual(query_shape(parse_query("kim@example.com"))["category"], "email")


class E01ExtractFinishedPropsTests(unittest.TestCase):
    def test_native_rust_run_without_fallback(self) -> None:
        props = e01_extract_finished_props(
            {
                "engine": "pyewf+rapid-extract(rust)",
                "native_extraction_stats": {"files": 12345, "bytes": 50 * 10**9, "errors": 3, "disk_space_skips": 0},
            },
            duration_ms=20 * 60_000,
        )
        self.assertEqual(props, {
            "engine": "rust", "fallback": False, "fallback_reason": "none",
            "files_bucket": "10k-99k", "bytes_bucket": "10-100GB", "read_error_bucket": "1-9",
            "duration_bucket": "10-30m", "disk_space_skip": False,
        })

    def test_fallback_to_python_is_recorded_by_reason_class(self) -> None:
        props = e01_extract_finished_props(
            {
                "engine": "pyewf+dissect.ntfs",
                "native_e01_extract_engine_fallback_reason": "panic: pyo3_runtime.PanicException: boom",
                "native_extraction_stats": {"files": 0, "bytes": 0, "errors": 0, "disk_space_skips": 1},
            },
            duration_ms=90 * 60_000,
        )
        self.assertEqual((props["engine"], props["fallback"], props["fallback_reason"]), ("python", True, "panic"))
        self.assertEqual((props["duration_bucket"], props["disk_space_skip"]), ("60m+", True))

    def test_no_stats_falls_back_to_unknown_buckets_not_a_crash(self) -> None:
        props = e01_extract_finished_props({}, duration_ms=1000)
        self.assertEqual((props["files_bucket"], props["bytes_bucket"], props["read_error_bucket"]), ("unknown", "unknown", "unknown"))
        self.assertEqual(props["duration_bucket"], "<10m")


class RunProgressTelemetryTests(TelemetryCase):
    def test_run_lifecycle_emits_stage_provider_and_finish_events(self) -> None:
        progress = RunProgress(self.dir.parent / "out", heartbeat_interval=0, run_id="job-1")
        progress.start(stage="prepare")
        progress.complete_stage("prepare")
        progress.provider_running("windows.prefetch")
        progress.provider_finished("windows.prefetch", status="error", artifact_count=0, parser_error_count=3)
        progress.finish()
        names = [line["event"] for line in self.lines()]
        self.assertEqual(names, ["run_stage_completed", "provider_finished", "run_finished"])
        provider = self.lines()[1]["props"]
        self.assertEqual((provider["status"], provider["parser_error_count"]), ("failed", 3))
        self.assertEqual(self.lines()[2]["props"]["parser_error_total"], 3)
        self.assertEqual({line["run_hid"] for line in self.lines()}, {hid("run", "job-1", self.dir)})

    def test_failed_run_records_the_error_class_not_its_message(self) -> None:
        progress = RunProgress(self.dir.parent / "out", heartbeat_interval=0, run_id="job-2")
        progress.start(stage="artifacts")
        progress.fail(OSError(f"cannot read {PATH_VALUE}"))
        [line] = self.lines()
        self.assertEqual(line["props"]["error_class"], "OSError")
        self.assertNotIn("secret", self.raw_log())

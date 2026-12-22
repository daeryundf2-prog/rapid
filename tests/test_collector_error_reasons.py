"""Collector failures carry a machine-readable reason code.

Field report, live Windows C: drive: nine collections failed and the record held
only the exception name, so the analyst could not tell a locked hive (read it
from a shadow copy) from another user's profile (re-run elevated) from a corrupt
file (re-running changes nothing).
"""

from __future__ import annotations

import contextlib
import errno
import gzip
import io
import json
import os
import sqlite3
import struct
import tempfile
import unittest
import zipfile
from collections.abc import Iterable
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

HAS_FASTAPI = True
try:
    import fastapi  # noqa: F401
except ModuleNotFoundError as exc:  # pragma: no cover - optional dependency
    if exc.name == "fastapi":
        HAS_FASTAPI = False
    else:
        raise

if HAS_FASTAPI:
    from rapidtriage.api.app.run_problems import (
        ALL_REASON_LABELS,
        collect_problem_items,
        group_problems,
    )

from rapidtriage.core import collect_engine, files
from rapidtriage.core.artifacts import (
    MAX_ROW_PARSER_ERRORS_LISTED,
    UNREADABLE_PARTIAL_STATUS,
    count_parser_errors,
    observe_parser_error_row,
    run_artifact_collection,
)
from rapidtriage.core.collector_errors import (
    LOCKED_NEXT_ACTION_KO,
    classify_collector_error,
    classify_row_parser_error,
    collector_error_entry,
    merge_reason_counts,
    parser_error_reason_summary,
    reason_next_actions,
)
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.models import ArtifactRecord
from rapidtriage.core.run.steps import build_step_rows
from rapidtriage.core.run.summary import build_processing_summary
from tests.schema_validation import validate


def windows_sharing_violation() -> OSError:
    """What Python raises for ERROR_SHARING_VIOLATION on a locked hive/EVTX."""
    error = PermissionError(errno.EACCES, "The process cannot access the file")
    error.winerror = 32  # type: ignore[attr-defined]
    return error


class FailingCollector:
    """Yields ``rows`` rows, then fails the way a live Windows read fails."""

    collector_kind = "reason-probe"
    name = "reason-probe"
    description = "fails on purpose"
    target_platform = "any"

    def __init__(self, exc: BaseException, *, rows: int = 2) -> None:
        self.exc = exc
        self.rows = rows

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        for index in range(self.rows):
            yield ArtifactRecord(
                provider=self.name,
                artifact_type="reason-probe-row",
                path=str(root / f"row-{index}"),
                supported=True,
                details={"parser": self.name, "parser_version": "1"},
            )
        raise self.exc


def collect_with(exc: BaseException, *, rows: int = 2, streaming: bool = False) -> dict[str, object]:
    with tempfile.TemporaryDirectory() as tmp_dir:
        collector = FailingCollector(exc, rows=rows)
        with patch("rapidtriage.core.artifacts.collection.get_artifact_collector", return_value=collector):
            return run_artifact_collection(
                Path(tmp_dir),
                kind="reason-probe",
                use_cache=False,
                records_path=Path(tmp_dir) / "rows.jsonl" if streaming else None,
            )


class ClassificationTests(unittest.TestCase):
    def test_errno_and_exception_type_decide_the_reason(self) -> None:
        self.assertEqual(classify_collector_error(PermissionError(errno.EACCES, "denied")), "permission")
        self.assertEqual(classify_collector_error(PermissionError(errno.EPERM, "denied")), "permission")
        # ERROR_SHARING_VIOLATION arrives as winerror; a bare errno 32 is POSIX EPIPE (D30 #15).
        self.assertEqual(classify_collector_error(windows_sharing_violation()), "locked")
        self.assertEqual(classify_collector_error(OSError(errno.EPIPE, "broken pipe")), "io")
        self.assertEqual(classify_collector_error(OSError(errno.EBUSY, "busy")), "locked")
        self.assertEqual(classify_collector_error(OSError(errno.EIO, "device error")), "io")
        self.assertEqual(classify_collector_error(FileNotFoundError(errno.ENOENT, "gone")), "io")
        self.assertEqual(classify_collector_error(json.JSONDecodeError("bad", "{", 0)), "corrupt")
        self.assertEqual(classify_collector_error(struct.error("unpack requires 8 bytes")), "corrupt")
        self.assertEqual(classify_collector_error(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad")), "corrupt")
        self.assertEqual(classify_collector_error(RuntimeError("collector bug")), "unknown")

    def test_message_text_never_decides_the_reason(self) -> None:
        # Windows localizes these strings; only errno/winerror/type may decide.
        self.assertEqual(classify_collector_error(RuntimeError("Permission denied: file is locked")), "unknown")
        self.assertEqual(classify_collector_error(OSError(errno.EIO, "액세스가 거부되었습니다")), "io")

    def test_parser_error_rows_use_provider_codes_then_fall_back_to_corrupt(self) -> None:
        self.assertEqual(classify_row_parser_error({"errno": errno.EACCES}), "permission")
        self.assertEqual(classify_row_parser_error({"errno": errno.EBUSY}), "locked")
        self.assertEqual(classify_row_parser_error({"errno": errno.EPIPE}), "io")
        self.assertEqual(classify_row_parser_error({"errno": errno.EIO}), "io")
        self.assertEqual(classify_row_parser_error({"reason": "locked"}), "locked")
        self.assertEqual(classify_row_parser_error({"error": "unparsable record"}), "corrupt")


class SourceSpecificCodeTests(unittest.TestCase):
    """D30 #15: Win32 codes, POSIX errno, SQLite result codes and decoder types each mean their own thing."""

    def entry(self, exc: BaseException) -> dict[str, object]:
        return collector_error_entry(exc, kind="test", collector_name="test")

    def raised(self, action) -> BaseException:
        try:
            action()
        except Exception as exc:
            return exc
        self.fail("expected an exception")

    def test_real_decoder_pipe_and_sqlite_failures(self) -> None:
        bad_gzip = self.raised(lambda: gzip.decompress(b"bad sample"))
        self.assertEqual(self.entry(bad_gzip)["reason"], "corrupt")
        bad_zip = self.raised(lambda: zipfile.ZipFile(io.BytesIO(b"not a zip")))
        self.assertEqual(self.entry(bad_zip)["reason"], "corrupt")

        read_end, write_end = os.pipe()
        os.close(read_end)
        try:
            broken_pipe = self.raised(lambda: os.write(write_end, b"x"))
        finally:
            os.close(write_end)
        # The OS picks the number: POSIX raises EPIPE, Windows EINVAL for the same dead pipe.
        # What must hold on both is the reason the examiner reads.
        self.assertIn(broken_pipe.errno, {errno.EPIPE, errno.EINVAL})
        self.assertEqual(self.entry(broken_pipe)["reason"], "io")
        self.assertNotIn("next_action", self.entry(broken_pipe))

        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "sample.db"
            holder, reader = (sqlite3.connect(path, timeout=0) for _ in range(2))
            try:
                holder.execute("CREATE TABLE sample (n)")
                holder.execute("BEGIN EXCLUSIVE")
                busy = self.raised(lambda: reader.execute("SELECT * FROM sample").fetchall())
            finally:
                holder.close()
                reader.close()
            garbage = Path(tmp_dir) / "garbage.db"
            garbage.write_bytes(b"x" * 4096)
            with closing(sqlite3.connect(garbage)) as connection:
                not_a_db = self.raised(lambda: connection.execute("SELECT * FROM sqlite_master").fetchall())
        self.assertEqual(self.entry(busy)["reason"], "busy")
        self.assertNotIn("next_action", self.entry(busy))
        self.assertEqual(self.entry(not_a_db)["reason"], "corrupt")

    def test_win32_code_decides_over_the_mapped_errno_on_both_paths(self) -> None:
        expected = {32: "locked", 33: "locked", 5: "permission", 1314: "permission", 1392: "corrupt", 1393: "corrupt"}
        for winerror, reason in expected.items():
            with self.subTest(winerror=winerror):
                error = PermissionError(errno.EACCES, "synthetic")
                error.winerror = winerror  # type: ignore[attr-defined]
                self.assertEqual(classify_collector_error(error), reason)
                self.assertEqual(classify_row_parser_error({"winerror": winerror, "errno": errno.EACCES}), reason)
        self.assertEqual(reason_next_actions({"locked": 1, "busy": 1, "io": 1}), [LOCKED_NEXT_ACTION_KO])


class RowReasonTests(unittest.TestCase):
    """D30 #13/#14: row reasons come from the exception that made the row, and survive the 200-row cap."""

    def browser_row_reason(self, prepare, *, open_error: OSError | None = None) -> tuple[str, dict[str, object]]:
        from rapidtriage.artifacts.windows.browser import (
            BrowserRowContext,
            browser_sqlite_rows,
        )

        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "History"
            prepare(path)
            errors: list[ArtifactRecord] = []
            context = BrowserRowContext(provider="test", user="test", browser="test", profile="test")
            opening = patch.object(Path, "open", side_effect=open_error) if open_error else contextlib.nullcontext()
            try:
                with opening:
                    browser_sqlite_rows(context, path, errors, lambda *_args: [])
            finally:
                if path.exists():
                    path.chmod(0o600)
        ledger: list[dict[str, object]] = []
        observe_parser_error_row(errors[0].to_dict(), ledger, kind="browser")
        return ledger[0]["reason"], parser_error_reason_summary(ledger)

    def test_missing_unreadable_and_malformed_browser_databases(self) -> None:
        def unreadable(path: Path) -> None:
            path.write_bytes(b"SQLite format 3\x00")
            path.chmod(0)

        cases = {
            "io": lambda path: None,
            "corrupt": lambda path: path.write_bytes(b"not sqlite at all"),
        }
        # root reads anything, and Windows ignores ``chmod(0)`` — measured: the file stays
        # readable there, so the case would assert a permission error that never happens.
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            cases["permission"] = unreadable
        for reason, prepare in cases.items():
            with self.subTest(reason=reason):
                row_reason, summary = self.browser_row_reason(prepare)
                self.assertEqual(row_reason, reason)
                self.assertEqual(summary["parser_error_reasons"], {reason: 1})

    def test_a_windows_sharing_violation_on_open_is_locked_not_permission(self) -> None:
        row_reason, summary = self.browser_row_reason(
            lambda path: path.write_bytes(b"SQLite format 3\x00"), open_error=windows_sharing_violation()
        )
        self.assertEqual(row_reason, "locked")
        self.assertEqual(summary["parser_error_next_actions"], [LOCKED_NEXT_ACTION_KO])

    def test_older_rows_naming_an_os_error_type_are_not_called_corrupt(self) -> None:
        self.assertEqual(classify_row_parser_error({"error_type": "FileNotFoundError"}), "io")
        self.assertEqual(classify_row_parser_error({"error_type": "PermissionError"}), "permission")
        self.assertEqual(classify_row_parser_error({"error_type": "DatabaseError"}), "corrupt")

    def test_reasons_beyond_the_listed_rows_keep_their_own_counts(self) -> None:
        tail = ["permission", "locked"]
        for order in (["corrupt"] * MAX_ROW_PARSER_ERRORS_LISTED + tail, tail + ["corrupt"] * MAX_ROW_PARSER_ERRORS_LISTED):
            with self.subTest(first=order[0]):
                ledger: list[dict[str, object]] = []
                for reason in order:
                    observe_parser_error_row({"details": {"parser_error": True, "reason": reason}}, ledger, kind="test")
                self.assertEqual(len(ledger), MAX_ROW_PARSER_ERRORS_LISTED)
                self.assertEqual(count_parser_errors(ledger), MAX_ROW_PARSER_ERRORS_LISTED + 2)
                summary = parser_error_reason_summary(ledger)
                self.assertEqual(summary["parser_error_reasons"], {"locked": 1, "permission": 1, "corrupt": 200})
                self.assertEqual(summary["parser_error_next_actions"], [LOCKED_NEXT_ACTION_KO])


class PayloadReasonTests(unittest.TestCase):
    def test_indexed_partial_rows_distinguish_source_change_from_sharing_violation(self) -> None:
        for engine in ("python", "rust"):
            with self.subTest(engine=engine), tempfile.TemporaryDirectory() as tmp, patch.dict(
                os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1", "RAPIDTRIAGE_COLLECT_ENGINE": engine}
            ):
                if engine == "rust" and collect_engine.selected_module() is None:
                    if os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1":
                        self.fail("native collection engine required")
                    self.skipTest("native collection engine unavailable")
                root = Path(tmp).resolve() / "evidence"
                root.mkdir()
                changed = root / "row-0"
                changed.write_bytes(b"original")
                (root / "row-1").write_bytes(b"stable")
                files.enable_evidence_path_cache(root)
                try:
                    changed.write_bytes(b"replacement")
                    collector = FailingCollector(windows_sharing_violation())
                    for mode in ("inline", "cached", "stream"):
                        with self.subTest(mode=mode), patch(
                            "rapidtriage.core.artifacts.collection.get_artifact_collector", return_value=collector
                        ):
                            payload = run_artifact_collection(
                                root, kind=collector.collector_kind, use_cache=mode == "cached",
                                records_path=Path(tmp) / "rows.jsonl" if mode == "stream" else None,
                            )
                            summary = payload["summary"]
                            self.assertEqual(summary["collection_status"], UNREADABLE_PARTIAL_STATUS)
                            self.assertEqual(summary["artifact_count"], 2)
                            self.assertEqual(summary["parser_error_reasons"], {"locked": 1, "io": 1})
                            errors = {row["reason"]: row for row in payload["parser_errors"]}
                            self.assertEqual(errors["io"]["message"], "changed during collection")
                            self.assertEqual(errors["io"]["path"], str(changed))
                            self.assertEqual(errors["locked"]["next_action"], LOCKED_NEXT_ACTION_KO)
                finally:
                    files.disable_evidence_path_cache(root)

    def test_each_failure_mode_lands_in_the_record_and_the_summary(self) -> None:
        expected = {
            "permission": PermissionError(errno.EACCES, "Access is denied"),
            "locked": windows_sharing_violation(),
            "io": OSError(errno.EIO, "The device is not ready"),
            "corrupt": ValueError("not an EVTX header"),
        }
        for reason, exc in expected.items():
            with self.subTest(reason=reason):
                payload = collect_with(exc)
                summary = payload["summary"]
                error = payload["parser_errors"][0]

                self.assertEqual(error["reason"], reason)
                self.assertEqual(summary["parser_error_reasons"], {reason: 1})
                self.assertEqual(summary["parser_error_count"], 1)
                # The fields the record always had stay put.
                self.assertEqual(error["kind"], "reason-probe")
                self.assertEqual(error["collector"], "reason-probe")
                self.assertEqual(error["error_type"], type(exc).__name__)
                self.assertEqual(error["message"], str(exc))

    def test_locked_collection_states_the_next_action_once(self) -> None:
        payload = collect_with(windows_sharing_violation())
        self.assertEqual(payload["parser_errors"][0]["next_action"], LOCKED_NEXT_ACTION_KO)
        self.assertEqual(payload["summary"]["parser_error_next_actions"], [LOCKED_NEXT_ACTION_KO])

    def test_a_classified_failure_payload_still_matches_the_artifacts_schema(self) -> None:
        payload = collect_with(windows_sharing_violation())
        schema = json.loads(
            (Path(__file__).resolve().parent.parent / "rapidtriage" / "schemas" / "artifacts.schema.json").read_text(
                encoding="utf-8"
            )
        )
        validate(payload, schema)

    def test_reasons_a_retry_cannot_fix_get_no_next_action(self) -> None:
        for exc in (ValueError("bad header"), OSError(errno.EIO, "device error")):
            with self.subTest(error=type(exc).__name__):
                payload = collect_with(exc)
                self.assertNotIn("next_action", payload["parser_errors"][0])
                self.assertNotIn("parser_error_next_actions", payload["summary"])

    def test_streaming_collection_classifies_the_same_way(self) -> None:
        payload = collect_with(windows_sharing_violation(), streaming=True)
        self.assertEqual(payload["summary"]["artifact_count"], 2)
        self.assertEqual(payload["parser_errors"][0]["reason"], "locked")
        self.assertEqual(payload["summary"]["parser_error_reasons"], {"locked": 1})
        self.assertEqual(payload["summary"]["parser_error_next_actions"], [LOCKED_NEXT_ACTION_KO])

    def test_successful_collection_carries_no_reason_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            collector = FailingCollector(RuntimeError("never raised"), rows=0)
            collector.collect = lambda root: iter(())  # type: ignore[method-assign]
            with patch("rapidtriage.core.artifacts.collection.get_artifact_collector", return_value=collector):
                payload = run_artifact_collection(Path(tmp_dir), kind="reason-probe", use_cache=False)
        self.assertNotIn("parser_error_reasons", payload["summary"])
        self.assertNotIn("parser_error_next_actions", payload["summary"])


class RunAggregationTests(unittest.TestCase):
    def artifact_step_rows(self, artifact_payloads: dict[str, object]) -> list[dict[str, object]]:
        outputs = {
            name: Path(f"{name}.json")
            for name in (
                "manifest", "docs", "docs_index", "files", "docs_extract_manifest",
                "files_extract_manifest", "timeline", "timeline_report", "indicators",
            )
        }
        for kind in artifact_payloads:
            outputs[f"artifacts_{kind}"] = Path(f"artifacts-{kind}.json")
        return build_step_rows(
            manifest_payload={"providers": [1]},
            docs_payload={"summary": {"candidate_count": 0, "match_count": 0}},
            files_payload={"summary": {"scanned_file_count": 0, "candidate_count": 0}},
            docs_extract_payload={"disabled": True, "summary": {}},
            files_extract_payload={"disabled": True, "summary": {}},
            artifact_payloads=artifact_payloads,
            timeline_payload={"summary": {"event_count": 0}},
            indicators_payload={"summary": {"indicator_count": 0}},
            outputs=outputs,
        )

    def test_step_rows_and_processing_summary_count_reasons_per_run(self) -> None:
        rows = self.artifact_step_rows(
            {
                "eventlog": {
                    "summary": {
                        "artifact_count": 4,
                        "parser_error_count": 3,
                        "parser_error_reasons": {"locked": 2, "corrupt": 1},
                        "collection_status": "unreadable-partial",
                    }
                },
                "browser": {
                    "summary": {
                        "artifact_count": 0,
                        "parser_error_count": 1,
                        "parser_error_reasons": {"permission": 1},
                        "collection_status": "failed-isolated",
                    }
                },
            }
        )
        by_name = {row["name"]: row for row in rows}
        self.assertEqual(by_name["artifacts-eventlog"]["parser_error_reasons"], {"locked": 2, "corrupt": 1})
        self.assertEqual(by_name["artifacts-browser"]["parser_error_reasons"], {"permission": 1})
        eventlog_messages = by_name["artifacts-eventlog"]["warning_messages"]
        # One message per failed step, as before: the reason breakdown and the next
        # action ride along instead of counting as extra validation issues.
        self.assertEqual(len(eventlog_messages), 1)
        self.assertIn(LOCKED_NEXT_ACTION_KO, eventlog_messages[0])

        processing = build_processing_summary(rows, safety={})
        self.assertEqual(processing["parser_error_reasons"], {"locked": 2, "permission": 1, "corrupt": 1})
        self.assertEqual(processing["parser_error_next_actions"], [LOCKED_NEXT_ACTION_KO])
        self.assertEqual(processing["warning_count"], len(processing["warnings"]))
        self.assertEqual(
            [item["step"] for item in processing["warnings"] if item["level"] == "failed"],
            ["artifacts-eventlog", "artifacts-browser"],
        )

    def test_runs_without_parser_errors_keep_the_blocks_out(self) -> None:
        rows = self.artifact_step_rows({"eventlog": {"summary": {"artifact_count": 2}}})
        by_name = {row["name"]: row for row in rows}
        self.assertNotIn("parser_error_reasons", by_name["artifacts-eventlog"])
        processing = build_processing_summary(rows, safety={})
        self.assertNotIn("parser_error_reasons", processing)
        self.assertNotIn("parser_error_next_actions", processing)

    def test_merge_keeps_the_triage_order_and_drops_empty_counts(self) -> None:
        merged = merge_reason_counts(
            [{"corrupt": 1}, {"locked": 2}, {"unknown": 0}, None, {"permission": "x"}]
        )
        self.assertEqual(list(merged), ["locked", "corrupt"])
        self.assertEqual(merged, {"locked": 2, "corrupt": 1})


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for the run problems API")
class RunProblemGroupingTests(unittest.TestCase):
    def test_problems_group_by_reason_and_keep_old_outputs_in_the_generic_group(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            run_dir = Path(tmp_dir) / "run"
            run_dir.mkdir()
            evidence = Path(tmp_dir) / "evidence"
            evidence.mkdir()
            browser = run_dir / "rapidtriage-artifacts-browser.json"
            browser.write_text(
                json.dumps(
                    {
                        "parser_errors": [
                            {"kind": "browser", "error_type": "PermissionError", "message": "denied",
                             "reason": "permission"},
                            {"kind": "browser", "error_type": "PermissionError", "message": "in use",
                             "reason": "locked", "next_action": LOCKED_NEXT_ACTION_KO},
                            {"kind": "browser", "error_type": "ValueError", "message": "older output"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            summary_path = run_dir / "rapidtriage-run-summary.json"
            summary_path.write_text(
                json.dumps(
                    {
                        "profile_version": "rapidtriage-run-summary-v1",
                        "mode": "fraud",
                        "root": str(evidence),
                        "output_dir": str(run_dir),
                        "outputs": {"summary": str(summary_path), "artifacts_browser": str(browser)},
                        "safety": {"read_only": True},
                        "steps": [{"name": "artifacts-browser", "status": "failed_isolated",
                                   "parser_error_count": 3}],
                    }
                ),
                encoding="utf-8",
            )
            store = RunJobStore()
            job = store.import_completed_run(run_dir)
            groups = {
                group["reason_id"]: group
                for group in group_problems(collect_problem_items(store, job.run_id, job), limit=20)
            }

        self.assertEqual(groups["parser-error-locked"]["count"], 1)
        self.assertEqual(groups["parser-error-permission"]["count"], 1)
        self.assertIn(LOCKED_NEXT_ACTION_KO, groups["parser-error-locked"]["items"][0]["message"])
        # An output written before reason codes existed still groups as before.
        self.assertEqual(groups["parser-error"]["count"], 1)
        self.assertEqual(groups["parser-error-locked"]["label_ko"], ALL_REASON_LABELS["parser-error-locked"])


if __name__ == "__main__":
    unittest.main()

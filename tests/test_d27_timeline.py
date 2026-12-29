"""D27 timeline findings: time basis in same-instant merges (#1), key-row
citations across input files (#8), report time-basis statement (#11)."""

from __future__ import annotations

import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.run_report import build_run_report
from rapidtriage.core.timeline import (
    TimelineBuilder,
    TimelineStats,
    build_timeline_report,
    event_sort_key,
    event_utc_ticks,
    normalize_event_time,
    run_timeline,
    write_timeline_result,
)
from rapidtriage.core.timeline_export import build_unified_timeline_export

STAMP = "2024-11-03T01:30:00"
PROFILE = "Users/profile/NTUSER.DAT"


def registry_timeline(directory: Path, *rows: list[dict[str, object]]) -> dict[str, object]:
    """Timeline of one synthetic windows-registry export per ``rows`` list; the root is empty."""
    root = directory / "root"
    root.mkdir()
    inputs = []
    for number, artifacts in enumerate(rows):
        target = directory / f"input{number}.json"
        target.write_text(json.dumps({"command": "artifacts", "kind": "windows-registry", "artifacts": artifacts}), encoding="utf-8")
        inputs.append(target)
    return run_timeline(root=root, artifacts_inputs=inputs)


def install_state(install_date: str, last_written: str) -> dict[str, object]:
    return {
        "artifact_type": "registry-install-state",
        "path": PROFILE,
        "details": {"install_date": install_date, "key_last_written_at": last_written, "key_path": "sample"},
    }


def builder_event(timestamp: str, timezone: str, label: str) -> dict[str, object]:
    return {
        "timestamp": timestamp,
        "timestamp_kind": label,
        "timezone": timezone,
        "source": "artifacts",
        "event_type": f"artifact-sample-{label}",
        "path": PROFILE,
        "summary": label,
        "details": {"source_record": {"output": "artifacts_windows-registry", "row_index": 0}},
        "record_key": f"{PROFILE}|row=0|",
    }


def feature_usage(application: str) -> dict[str, object]:
    return {
        "artifact_type": "execution-feature-usage",
        "path": PROFILE,
        "details": {"application": application, "key_path": "sample", "key_last_written_at": STAMP + "Z"},
    }


class TimeBasisMergeTests(unittest.TestCase):
    """#1: a local-unknown wall time never absorbs a UTC instant with the same digits."""

    def test_local_install_time_and_utc_key_time_stay_two_events(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            payload = registry_timeline(Path(directory), [install_state(STAMP, STAMP + "Z")])
        events = sorted(
            ([event["timestamp"], event["timezone"], event.get("labels") or [event["timestamp_kind"]]] for event in payload["events"]),
            key=lambda item: item[1],
        )
        self.assertEqual(
            events,
            [
                ["2024-11-03T01:30:00+00:00", "UTC", ["last-written"]],
                [STAMP, "local-unknown", ["installed"]],
            ],
        )

    def test_explicit_offsets_for_one_instant_still_merge(self) -> None:
        for install_date in ("2024-11-03T10:30:00+09:00", "2024-11-02T20:30:00-05:00"):
            with self.subTest(install_date=install_date), tempfile.TemporaryDirectory() as directory:
                payload = registry_timeline(Path(directory), [install_state(install_date, STAMP + "Z")])
                self.assertEqual(len(payload["events"]), 1)
                event = payload["events"][0]
                self.assertEqual((event["timestamp"], event["timezone"]), ("2024-11-03T01:30:00+00:00", "UTC"))
                self.assertEqual(sorted(event["labels"]), ["installed", "last-written"])

    def test_builder_keeps_bases_apart_in_either_order(self) -> None:
        local = (STAMP, "local-unknown", "installed")
        absolute = (STAMP + "+00:00", "UTC", "last-written")
        for first, second in ((local, absolute), (absolute, local)):
            with self.subTest(first=first[1]):
                builder = TimelineBuilder(TimelineStats())
                builder.extend([builder_event(*first), builder_event(*second)])
                self.assertEqual(
                    [(event["timestamp"], event["timezone"], event.get("labels")) for event in builder.events()],
                    [(first[0], first[1], None), (second[0], second[1], None)],
                )

    def test_builder_merges_wall_clocks_of_one_basis(self) -> None:
        builder = TimelineBuilder(TimelineStats())
        builder.extend([builder_event(STAMP, "local-unknown", "installed"), builder_event(STAMP, "local-unknown", "registered")])
        self.assertEqual([event.get("labels") for event in builder.events()], [["installed", "registered"]])

    def test_row_times_without_a_zone_repeating_a_local_field_join_it(self) -> None:
        # WHY: ``timestamp`` / ``timeline_events`` with no declared zone and no offset are wall clocks of
        # undetermined zone; text equal to a mapped local field of the row is that field republished, not UTC.
        cases = {
            "undeclared": ({}, STAMP, [[STAMP, "local-unknown", ["installed", "observed", "seen"]]]),
            "declared-utc": (
                {"timestamp_timezone": "UTC"},
                STAMP,
                [[STAMP + "+00:00", "UTC", ["observed"]], [STAMP, "local-unknown", ["installed", "seen"]]],
            ),
            "explicit-offset": (
                {},
                STAMP + "Z",
                [[STAMP + "+00:00", "UTC", ["observed"]], [STAMP, "local-unknown", ["installed", "seen"]]],
            ),
        }
        for name, (extra, timestamp, expected) in cases.items():
            row = install_state(STAMP, "")
            row["details"].update(
                {"timestamp": timestamp, "timestamp_kind": "observed", "timeline_events": [{"timestamp": STAMP, "kind": "seen"}], **extra}
            )
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                payload = registry_timeline(Path(directory), [row])
                events = [
                    [event["timestamp"], event["timezone"], sorted(event.get("labels") or [event["timestamp_kind"]])]
                    for event in payload["events"]
                ]
                self.assertEqual(sorted(events, key=lambda item: item[1]), expected)


class KeyRowCitationTests(unittest.TestCase):
    """#8: each key-row citation resolves to its own input file and value."""

    def test_key_rows_from_two_files_resolve_to_their_own_rows(self) -> None:
        for reverse in (False, True):
            with self.subTest(reverse=reverse), tempfile.TemporaryDirectory() as directory:
                folder = Path(directory)
                root = folder / "root"
                root.mkdir()
                inputs = []
                for application in ("alpha", "beta"):
                    target = folder / f"{application}.json"
                    target.write_text(
                        json.dumps({"command": "artifacts", "kind": "windows-registry", "artifacts": [feature_usage(application)]})
                    , encoding="utf-8")
                    inputs.append(target)
                if reverse:
                    inputs.reverse()
                payload = run_timeline(root=root, artifacts_inputs=inputs)
                self.assertEqual(len(payload["events"]), 1)
                details = payload["events"][0]["details"]
                self.assertEqual(details["key_row_count"], 2)
                rows = details["key_rows"]
                self.assertEqual(len({(row["input_file"], row["output"], row["row_index"]) for row in rows}), 2)
                self.assertEqual(details["source_record"]["input_file"], rows[0]["input_file"])
                for row in rows:
                    cited = json.loads(Path(row["input_file"]).read_text(encoding="utf-8"))["artifacts"][row["row_index"]]
                    self.assertEqual(cited["details"]["application"], row["value"])
                    self.assertEqual(Path(row["input_file"]).stem, row["value"])
                self.assertEqual([row["value"] for row in rows], [Path(path).stem for path in inputs])


class ReportTimeBasisTests(unittest.TestCase):
    """#11: the report header, the disclosure and every row agree about offsets."""

    def test_header_disclosure_and_rows_agree(self) -> None:
        cases = {
            "local-only": ([install_state(STAMP, "")], 0, 1, "local-wall-clock"),
            "utc-only": ([feature_usage("alpha")], 1, 0, "UTC"),
            "mixed": ([install_state(STAMP, STAMP + "Z")], 1, 1, "UTC+local-wall-clock"),
        }
        for name, (rows, utc, local, storage) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                payload = registry_timeline(Path(directory), rows)
                report = build_timeline_report(payload)
                disclosure = payload["summary"]["timezone"]
                self.assertEqual(
                    (disclosure["storage"], disclosure["utc_event_count"], disclosure["local_wall_clock_event_count"]),
                    (storage, utc, local),
                )
                self.assertEqual(disclosure["local_wall_clock_by_timezone"], {"local-unknown": local} if local else {})
                self.assertNotIn("모든 이벤트 시각은 UTC", report)
                self.assertNotIn("모든 이벤트 시각은 UTC", disclosure["note"])
                header = next(line for line in report.splitlines() if line.startswith("- 저장 시간대:"))
                self.assertEqual(f"UTC ISO 8601(+00:00) {utc}건" in header, bool(utc), header)
                self.assertEqual(f"오프셋 없는 현지 벽시계 시각 {local}건" in header, bool(local), header)
                self.assertEqual("UTC 아님" in disclosure["note"], bool(local))
                self.assertIn(f"- 시간대 미확정 이벤트: {local}건", report)
                timeline = report.split("## 타임라인\n", 1)[1].splitlines()
                event_lines = [line for line in timeline if line.startswith("- `")]
                self.assertEqual(len(event_lines), utc + local)
                for line in event_lines:
                    offset_free = line.startswith(f"- `{STAMP}`")
                    self.assertEqual("시간대 표기 `local-unknown` (시간대 미확정" in line, offset_free, line)
                    self.assertEqual(line.startswith(f"- `{STAMP}+00:00`"), not offset_free, line)
                run_report = build_run_report({"disclosures": {"timezone": disclosure}})
                self.assertEqual(f"{local}건" in run_report and "현지 시각" in run_report, bool(local), run_report)


def network_profile(first_connected: str) -> dict[str, object]:
    """NetworkList DateCreated: SYSTEMTIME in local wall-clock time (zone undetermined)."""
    return {
        "artifact_type": "registry-network-profile",
        "path": PROFILE,
        "details": {"profile_name": f"net-{first_connected}", "first_connected_at": first_connected},
    }


def undeclared_row(artifact_type: str, timestamp: str, **extra: object) -> dict[str, object]:
    """A row-level ``timestamp`` + ``timestamp_kind`` that declares no ``timestamp_timezone``."""
    return {
        "artifact_type": artifact_type,
        "path": f"logs/{artifact_type}-{timestamp}.log",
        "details": {"timestamp": timestamp, "timestamp_kind": "event", **extra},
    }


class ZoneUndeterminedOrderTests(unittest.TestCase):
    """Grader r0 F5: a wall clock of undetermined zone is never ordered, bounded or labelled as UTC."""

    def test_invalid_offset_preserves_wall_clock_and_neighboring_instants(self) -> None:
        rows = [
            undeclared_row("before", STAMP + "Z"),
            undeclared_row("bad-hour", STAMP, timestamp_timezone="+24:00"),
            undeclared_row("bad-minute", STAMP, timestamp_timezone="-01:60"),
            undeclared_row("after", STAMP, timestamp_timezone="+09:00"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            events = registry_timeline(Path(directory), rows)["events"]
        by_path = {event["path"]: event for event in events}
        self.assertEqual(set(by_path), {row["path"] for row in rows})
        for row in rows[1:3]:
            event = by_path[row["path"]]
            self.assertEqual((event["timestamp"], event["timezone"]), (STAMP, "local-unknown"))
            self.assertEqual(event["details"]["source_timezone"], row["details"]["timestamp_timezone"])
            self.assertIsNone(event_utc_ticks(event))
        self.assertEqual(by_path[rows[0]["path"]]["timestamp"], STAMP + "+00:00")
        self.assertEqual(by_path[rows[3]["path"]]["timestamp"], "2024-11-02T16:30:00+00:00")

    def test_explicit_zone_wins_even_at_minute_precision(self) -> None:
        for text in ("2024-11-03T01:30Z", "2024-11-03T01:30:00z", "2024-11-03T10:30+09:00"):
            for label in ("+09:00", "+24:00"):
                result = normalize_event_time(text, stats=None, event_type="observed", field_path="time", timezone=label)
                self.assertEqual(result, (STAMP + "+00:00", "UTC", label))

    def test_malformed_offset_does_not_create_an_instant(self) -> None:
        for label in ("+9:70", "+24:00 ", "-0060", "-03:"):
            text = STAMP + ".0000007"
            result = normalize_event_time(text, stats=None, event_type="observed", field_path="time", timezone=label)
            self.assertEqual(result, (text, "local-unknown", label))

    def test_wall_clocks_are_not_interleaved_with_instants_as_if_utc(self) -> None:
        early = builder_event("2025-03-01T05:00:00+00:00", "UTC", "early")
        late = builder_event("2025-03-01T12:00:00+00:00", "UTC", "late")
        wall_morning = builder_event("2025-03-01T10:00:00", "local-unknown", "wall-morning")
        wall_night = builder_event("2025-03-01T01:00:00", "local-unknown", "wall-night")
        ordered = sorted([wall_morning, late, wall_night, early], key=event_sort_key)
        self.assertEqual([event["summary"] for event in ordered], ["early", "late", "wall-night", "wall-morning"])
        self.assertIsNone(event_utc_ticks(wall_morning))
        self.assertIsNotNone(event_utc_ticks(late))

    def test_summary_range_comes_from_instants_only(self) -> None:
        rows = [
            install_state("", "2025-03-01T05:00:00Z"),
            feature_usage("alpha"),
            network_profile("2025-03-01T10:00:00"),
            network_profile("2025-03-01T23:00:00"),
        ]
        rows[1]["details"]["key_last_written_at"] = "2025-03-01T12:00:00Z"
        with tempfile.TemporaryDirectory() as directory:
            payload = registry_timeline(Path(directory), rows)
        self.assertEqual(
            [(event["timestamp"], event["timezone"]) for event in payload["events"]],
            [
                ("2025-03-01T05:00:00+00:00", "UTC"),
                ("2025-03-01T12:00:00+00:00", "UTC"),
                ("2025-03-01T10:00:00", "local-unknown"),
                ("2025-03-01T23:00:00", "local-unknown"),
            ],
        )
        summary = payload["summary"]
        self.assertEqual(
            (summary["earliest_event_at"], summary["latest_event_at"]), ("2025-03-01T05:00:00+00:00", "2025-03-01T12:00:00+00:00")
        )
        disclosure = summary["timezone"]
        self.assertEqual(
            (disclosure["local_wall_clock_earliest"], disclosure["local_wall_clock_latest"]),
            ("2025-03-01T10:00:00", "2025-03-01T23:00:00"),
        )

    def test_plausibility_bound_does_not_read_a_wall_clock_as_utc(self) -> None:
        # WHY: reference 2025-03-01T00:00Z puts the UTC upper bound of the timestamp window at 2025-03-02T00:00Z.
        stats = TimelineStats(now=dt.datetime(2025, 3, 1, tzinfo=dt.timezone.utc))

        def kept(value: str, timezone: str) -> bool:
            return normalize_event_time(value, stats=stats, event_type="sample", field_path="sample", timezone=timezone) is not None

        # WHY: a 09:00 wall clock is 00:00 UTC at offset +09:00, inside the window for some UTC offset.
        self.assertTrue(kept("2025-03-02T09:00:00", "local-unknown"))
        # WHY: no UTC offset up to +14:00 brings a 14:00:01 wall clock back to the bound.
        self.assertFalse(kept("2025-03-02T14:00:01", "local-unknown"))
        self.assertFalse(kept("2025-03-02T00:00:01+00:00", "UTC"))
        # WHY: the DOS zero sentinel is a wall-clock timestamp by specification and stays excluded.
        self.assertFalse(kept("1980-01-01T00:00:00", "local-unknown"))
        self.assertEqual(stats.out_of_range["after-now-plus-1d"], 2)
        self.assertEqual(stats.out_of_range["dos-zero-sentinel"], 1)

    def test_row_time_without_a_declared_zone_or_offset_is_not_labelled_utc(self) -> None:
        rows = [
            # WHY: WER text timestamps without an offset are kept naive by the parser (zone not documented).
            {"artifact_type": "wer-report", "path": "Report.wer", "details": {"event_time": "2025-03-01T10:00:00", "report_id": "r1"}},
            undeclared_row("remote-control-log", "2025-03-01T11:00:00"),
            {
                "artifact_type": "fixture-timeline-events",
                "path": "fixture.json",
                "details": {"timeline_events": [{"timestamp": "2025-03-01 12:00:00", "kind": "seen"}]},
            },
            undeclared_row("remote-control-log", "2025-03-01T05:00:00Z"),
            undeclared_row("declared-utc-log", "2025-03-01T06:00:00", timestamp_timezone="UTC"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            payload = registry_timeline(folder, rows)
            events = {event["details"]["artifact_type"] + "|" + event["timestamp"]: event for event in payload["events"]}
            self.assertEqual(
                sorted(events),
                sorted(
                    [
                        "wer-report|2025-03-01T10:00:00",
                        "remote-control-log|2025-03-01T11:00:00",
                        "fixture-timeline-events|2025-03-01T12:00:00",
                        "remote-control-log|2025-03-01T05:00:00+00:00",
                        "declared-utc-log|2025-03-01T06:00:00+00:00",
                    ]
                ),
            )
            for key, event in events.items():
                undeclared = not key.endswith("+00:00")
                with self.subTest(key):
                    self.assertEqual(event["timezone"], "local-unknown" if undeclared else "UTC")
                    self.assertEqual("timestamp_utc_ticks" in event["details"], not undeclared)
                    self.assertEqual(event["details"].get("timezone_declared"), False if undeclared else None)
            report = build_timeline_report(payload)
            line = next(line for line in report.splitlines() if line.startswith("- `2025-03-01T11:00:00`"))
            self.assertIn("시간대 표기 `local-unknown` (시간대 미확정", line)
            self.assertIn("원문에 시간대 표기 없음", line)
            # WHY: the unified export carries the zone status, never a +00:00 offset the evidence did not write.
            timeline = folder / "timeline.json"
            write_timeline_result(payload, timeline)
            summary = folder / "summary.json"
            summary.write_text(json.dumps({"outputs": {"timeline": str(timeline)}}), encoding="utf-8")
            export = build_unified_timeline_export(summary)
            statuses = {event["timestamp"]: (event["timezone"], event["zone_status"]) for event in export["events"]}
            self.assertEqual(statuses["2025-03-01T11:00:00"], ("local-unknown", "wall-clock-zone-undetermined"))
            self.assertEqual(statuses["2025-03-01T05:00:00+00:00"], ("UTC", "utc-instant"))
            self.assertNotIn("2025-03-01T11:00:00+00:00", statuses)

    def test_offset_free_times_of_utc_formats_stay_utc(self) -> None:
        """Review r2 P2: SRUM, USN and BAM times are UTC by their format, written without an offset."""
        rows = [
            {"artifact_type": "srum-network-usage", "path": "SRUDB.dat", "details": {"timestamp": "2021-01-01 10:00:00"}},
            {"artifact_type": "usn-record", "path": "$UsnJrnl", "details": {"timestamp": "2021-01-01 11:00:00"}},
            {"artifact_type": "bam-entry", "path": "SYSTEM", "details": {"timestamp": "2021-01-01 12:00:00"}},
        ]
        with tempfile.TemporaryDirectory() as directory:
            payload = registry_timeline(Path(directory), rows)
        events = {event["details"]["artifact_type"]: event for event in payload["events"]}
        for artifact_type, hour in (("srum-network-usage", 10), ("usn-record", 11), ("bam-entry", 12)):
            with self.subTest(artifact_type):
                event = events[artifact_type]
                self.assertEqual((event["timestamp"], event["timezone"]), (f"2021-01-01T{hour}:00:00+00:00", "UTC"))
                self.assertIn("timestamp_utc_ticks", event["details"])
        self.assertEqual(payload["summary"]["earliest_event_at"], "2021-01-01T10:00:00+00:00")


if __name__ == "__main__":
    unittest.main()

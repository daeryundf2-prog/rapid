"""P0 metrics/funnels over a synthetic event log, and the telemetry API round trip."""

from __future__ import annotations

import datetime as dt
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.api.app.routes_telemetry import _run_facts
from rapidtriage.core import telemetry
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.telemetry.funnels import build_report
from rapidtriage.core.telemetry.recorder import ACTIVE_ENV, DIR_ENV, DISABLE_ENV
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

T0 = dt.datetime(2026, 11, 2, 9, 0, tzinfo=dt.timezone.utc)


def ev(name: str, minutes: float, props: dict[str, object] | None = None, **envelope: object) -> dict[str, object]:
    return {
        "ts": (T0 + dt.timedelta(minutes=minutes)).isoformat(),
        "event": name,
        "install_hid": "i1",
        "app_version": "0.2.0",
        "props": props or {},
        **envelope,
    }


# Case c1 goes all the way to a report (run r1); case c2 stops after its run (r2 fails a provider).
LOG = [
    ev("app_session_started", 0, session_id="s1"),
    ev("case_created", 1, case_hid="c1"),
    ev("case_created", 2, case_hid="c2"),
    ev("run_started", 3, {"input_kind": "e01"}, run_hid="r1"),
    ev("run_stage_completed", 4, {"stage": "artifacts", "duration_ms": 600}, run_hid="r1"),
    ev("provider_finished", 5, {"provider_kind": "evtx", "parser_error_count": 4}, run_hid="r1"),
    ev("provider_finished", 5, {"provider_kind": "evtx", "parser_error_count": 0}, run_hid="r2"),
    ev("run_finished", 10, {"status": "completed", "duration_ms": 1000}, run_hid="r1", case_hid="c1"),
    ev("run_failed", 11, {"stage": "artifacts", "error_class": "OSError"}, run_hid="r2", case_hid="c2"),
    ev("review_stage_entered", 12, {"ms_since_run_finished": 120000}, run_hid="r1"),
    ev("search_submitted", 13, {"script": "hangul"}, session_id="s1", run_hid="r1"),
    ev("search_results_returned", 13, {"latency_bucket": "0.5-2s", "zero_result": False, "truncated": True, "backend": "fts"}, session_id="s1", run_hid="r1"),
    ev("search_submitted", 14, {"script": "latin"}, session_id="s1", run_hid="r1"),
    ev("search_results_returned", 14, {"latency_bucket": "<0.5s", "zero_result": True, "truncated": False, "backend": "fts"}, session_id="s1", run_hid="r1"),
    ev("review_tag_applied", 15, {"is_first_in_run": True, "source_surface": "search"}, session_id="s1", run_hid="r1"),
    ev("grid_sorted", 16, {"scope": "loaded"}),
    ev("grid_sorted", 17, {"scope": "server"}),
    ev("crash_reported", 18, {"component": "api"}),
    ev("case_report_created", 60 * 24, {"status": "ok"}, run_hid="r1", case_hid="c1"),
]


class MetricsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.report = build_report(LOG)
        self.metrics = self.report["metrics"]

    def test_value_metrics_follow_the_proposal_formulas(self) -> None:
        self.assertEqual(self.metrics["wrc"]["by_week"], {"2026-W45": 1})
        self.assertEqual(self.metrics["ttv"], {"n": 1, "median_ms": (60 * 24 - 1) * 60000.0})
        self.assertEqual(self.metrics["ttfr"]["median_ms"], 120000)
        self.assertEqual(self.metrics["ttft"]["median_ms"], 5 * 60000.0)
        self.assertEqual(self.metrics["search_latency"]["by_backend_script"]["fts|latin"]["by_bucket"], {"<0.5s": 1})
        self.assertEqual(self.metrics["search_latency"]["by_backend_script"]["fts|hangul"]["share_under_2s"], 1.0)

    def test_a_resumed_run_uses_its_own_start_resources_and_finish(self) -> None:
        events = [
            ev("run_started", 0, {"input_kind": "e01"}, run_hid="r"),
            ev("run_resources", 0, {"source_disk": "ssd"}, run_hid="r"),
            ev("e01_extract_finished", 0.5, {"engine": "rust"}, run_hid="r"),
            ev("run_finished", 1, {"duration_ms": 60000}, run_hid="r"),
            ev("run_started", 120, {"input_kind": "folder", "resume": True}, run_hid="r"),
            ev("run_resources", 120, {"source_disk": "hdd"}, run_hid="r"),
            ev("run_finished", 121, {"duration_ms": 60000}, run_hid="r"),
            ev("review_tag_applied", 122, {"is_first_in_run": True}, run_hid="r"),
        ]
        metrics = build_report(events)["metrics"]
        self.assertEqual(metrics["ttr"]["median_ms"], 60000)
        self.assertEqual(metrics["ttft"]["median_ms"], 60000)
        for group, labels in ((metrics["ttr"]["by_source_disk"], {"ssd", "hdd"}),
                              (metrics["ttr"]["by_engine"], {"rust", "none"}),
                              (metrics["time_to_triage"]["by_input_kind"], {"e01", "folder"})):
            self.assertEqual({label: row["n"] for label, row in group.items()}, dict.fromkeys(labels, 1))
        unmatched = [events[3], *events[4:], ev("run_finished", 125, run_hid="r")]
        self.assertEqual(build_report(unmatched)["metrics"]["ttr"]["n"], 1)

    def test_an_unfinished_resume_cannot_borrow_the_previous_finish(self) -> None:
        events = [ev("run_finished", 1, run_hid="r"), ev("run_started", 120, {"resume": True}, run_hid="r"),
                  ev("review_tag_applied", 122, {"is_first_in_run": True}, run_hid="r")]
        self.assertEqual(build_report(events)["metrics"]["ttft"]["n"], 0)

    def test_windows_at_the_end_of_the_calendar(self) -> None:
        events = [item | {"ts": "9999-12-31T23:59:59Z"} for item in LOG]
        events.append(ev("output_downloaded", 0, {"source": "report"}, case_hid="c1", ts=events[0]["ts"]))
        report = build_report(events)
        self.assertEqual(report["metrics"]["report_taken"]["taken"], 1)
        self.assertEqual(report["funnels"]["F1"]["steps"][-1]["cases"], 1)
        self.assertEqual(report["funnels"]["F2"]["search_to_tag"], 1)

    def test_completeness_and_guard_metrics(self) -> None:
        self.assertEqual(self.metrics["full_scope_share"]["sort_server_share"], 0.5)
        self.assertEqual(self.metrics["truncation_rate"]["search"], 0.5)
        self.assertEqual(self.metrics["run_success"]["success_rate"], 0.5)
        self.assertEqual(self.metrics["parser_error_rate"]["by_provider_kind"], {"evtx": 2.0})
        self.assertEqual(self.metrics["crash_rate"]["overall"], 1.0)
        self.assertEqual(self.metrics["time_to_triage"]["by_input_kind"]["e01"]["median_ms"], 1000)
        self.assertEqual(self.metrics["time_to_triage"]["stage_share"], {"artifacts": 0.6})
        self.assertEqual(self.metrics["active_installs"]["by_week"]["2026-W45"], {"installs": 1, "cases_per_install": 2.0})

    def test_f1_counts_each_case_once_per_step_within_14_days(self) -> None:
        steps = {step["event"]: step["cases"] for step in self.report["funnels"]["F1"]["steps"]}
        self.assertEqual(
            steps,
            {"case_created": 2, "run_started": 1, "run_finished": 1, "review_stage_entered": 1, "review_tag_applied": 1, "case_report_created": 1},
        )
        late = [*LOG, ev("case_report_created", 60 * 24 * 15, {"status": "ok"}, case_hid="c2")]
        late_steps = build_report(late)["funnels"]["F1"]["steps"]
        self.assertEqual(late_steps[-1]["cases"], 1)

    def test_f2_search_to_tag_uses_the_10_minute_session_window(self) -> None:
        f2 = self.report["funnels"]["F2"]
        self.assertEqual((f2["searches"], f2["search_to_tag"], f2["zero_result_rate"]), (2, 1.0, 0.5))
        late_tag = [event for event in LOG if event["event"] != "review_tag_applied"]
        late_tag.append(ev("review_tag_applied", 30, {"source_surface": "search"}, session_id="s1"))
        self.assertEqual(build_report(late_tag)["funnels"]["F2"]["search_to_tag"], 0.0)


# WHY: these events exercise the new P0 metrics/hypotheses/funnel schema (ttr, confirm_rate,
# report_taken, screen_p95, H-B1/B2/B4/B6, F1b) against the proposal's own formulas: r3/c3 is the
# full positive path (HDD source, python engine, card opened *before* the first tag, report
# downloaded *after* it was created, inside the 14-day window); r4/c4 is every negative case at
# once (card opened *after* the tag must not count as confirmed, report downloaded *before* it was
# created must not count as taken); r6/c6 is an ok report with no confirm card at all (H-B2's
# "without" group); c8 is a report downloaded 14 days + 1 minute after it was created (F1b's
# window must exclude it).
MIN_PER_DAY = 24 * 60
SLICE3_LOG = [
    ev("case_created", 0, case_hid="c3"),
    ev("run_started", 1, run_hid="r3"),
    ev("run_resources", 1, {"source_disk": "hdd"}, run_hid="r3"),
    ev("e01_extract_finished", 5, {"engine": "python"}, run_hid="r3"),
    ev("run_finished", 10, {"status": "completed"}, run_hid="r3", case_hid="c3"),
    ev("intake_card_opened", 11, {"card": "unanalyzed", "action": "open"}, run_hid="r3"),
    ev("review_stage_entered", 11.5, {"stage": "explore"}, run_hid="r3"),
    ev("review_tag_applied", 12, {}, run_hid="r3"),
    ev("case_report_created", 20, {"status": "ok"}, run_hid="r3", case_hid="c3"),
    ev("output_downloaded", 21, {"source": "report"}, run_hid="r3", case_hid="c3"),
    ev("case_created", 0, case_hid="c4"),
    ev("run_started", 2, run_hid="r4"),
    ev("run_resources", 2, {"source_disk": "ssd"}, run_hid="r4"),
    ev("e01_extract_finished", 6, {"engine": "rust"}, run_hid="r4"),
    ev("run_finished", 8, {"status": "completed"}, run_hid="r4", case_hid="c4"),
    ev("review_tag_applied", 9, {}, run_hid="r4"),
    ev("intake_card_opened", 10, {"card": "problems", "action": "open"}, run_hid="r4"),
    ev("case_report_created", 15, {"status": "ok"}, run_hid="r4", case_hid="c4"),
    ev("output_downloaded", 14, {"source": "report"}, run_hid="r4", case_hid="c4"),
    ev("case_created", 0, case_hid="c6"),
    ev("run_finished", 5, {"status": "completed"}, run_hid="r6", case_hid="c6"),
    ev("case_report_created", 8, {"status": "ok"}, run_hid="r6", case_hid="c6"),
    ev("case_created", 0, case_hid="c8"),
    ev("output_downloaded", 14 * MIN_PER_DAY + 1, {"source": "report"}, case_hid="c8"),
    ev("api_latency", 0, {"route_group": "search", "latency_bucket": "<0.5s", "status_class": "2xx"}, session_id="s-fast"),
    *(
        ev("api_latency", 0.1, {"route_group": "runs", "latency_bucket": "<0.5s", "status_class": "2xx"}, session_id="s-fast")
        for _ in range(4)
    ),
    ev("api_latency", 0.2, {"route_group": "search", "latency_bucket": "60s+", "status_class": "2xx"}, session_id="s-slow"),
    ev("review_tag_applied", 0.3, {}, session_id="s-slow"),
]


class Slice3MetricsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.report = build_report(SLICE3_LOG)
        self.metrics = self.report["metrics"]
        self.hypotheses = self.report["hypotheses"]

    def test_ttr_splits_by_source_disk_and_engine(self) -> None:
        ttr = self.metrics["ttr"]
        self.assertEqual((ttr["n"], ttr["median_ms"]), (2, 450000.0))
        self.assertEqual(
            ttr["by_source_disk"],
            {"hdd": {"n": 1, "median_ms": 540000.0}, "ssd": {"n": 1, "median_ms": 360000.0}},
        )
        self.assertEqual(
            ttr["by_engine"],
            {"python": {"n": 1, "median_ms": 540000.0}, "rust": {"n": 1, "median_ms": 360000.0}},
        )

    def test_confirm_rate_requires_the_card_before_the_first_tag_or_report(self) -> None:
        confirm = self.metrics["confirm_rate"]
        # WHY: this event's schema takes an unordered card-open prop, so the formula below (not
        # the schema) is what enforces r3's card before its tag counting, r4's card *after* its
        # tag not counting, and r6's missing card not counting.
        self.assertEqual(confirm, {"n": 3, "confirmed": 1, "share": 1 / 3})

    def test_report_taken_requires_the_download_at_or_after_the_report(self) -> None:
        taken = self.metrics["report_taken"]
        # WHY: this event's schema takes format/source only, not an order, so the formula below is
        # what makes c3's after-report download count, c4's before-report download not count, c6's
        # missing download not count, and c8's report_created (which does not exist) not apply.
        self.assertEqual(taken, {"n": 3, "taken": 1, "share": 1 / 3})

    def test_screen_p95_buckets_by_route_group(self) -> None:
        self.assertEqual(
            self.metrics["screen_p95"],
            {"runs": {"n": 4, "p95_bucket": "<0.5s"}, "search": {"n": 2, "p95_bucket": "60s+"}},
        )

    def test_hypothesis_b1_hdd_vs_ssd_ratio(self) -> None:
        self.assertEqual(self.hypotheses["H-B1"]["hdd_vs_ssd_ratio"], 1.5)

    def test_hypothesis_b2_time_to_report_with_and_without_confirm_card(self) -> None:
        b2 = self.hypotheses["H-B2"]
        self.assertEqual(b2["with_confirm_card"], {"n": 2, "median_ms": 1_050_000.0})
        self.assertEqual(b2["without_confirm_card"], {"n": 1, "median_ms": 480000.0})

    def test_hypothesis_b4_matches_the_report_taken_metric(self) -> None:
        self.assertEqual(self.hypotheses["H-B4"], self.metrics["report_taken"])

    def test_hypothesis_b6_slow_sessions_tag_rate_vs_fast(self) -> None:
        b6 = self.hypotheses["H-B6"]
        self.assertEqual(b6["slow_sessions"], {"n": 1, "tag_rate": 1.0})
        self.assertEqual(b6["fast_sessions"], {"n": 1, "tag_rate": 0.0})

    def test_f1b_counts_each_case_once_within_the_14_day_window(self) -> None:
        steps = {step["event"]: (step["cases"], step["conversion"]) for step in self.report["funnels"]["F1b"]["steps"]}
        self.assertEqual(
            steps,
            {
                "case_created": (4, 1.0),
                "run_finished": (3, 0.75),
                "intake_card_opened": (2, 0.5),
                "review_stage_entered": (1, 0.25),
                "review_tag_applied": (2, 0.5),
                "case_report_created": (3, 0.75),
                # WHY: funnel:F1b's own 14-day window (its schema) excludes c8's download, which
                # sits past its case_created by one minute.
                "output_downloaded": (2, 0.5),
            },
        )


class TelemetryApiTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name) / "telemetry"
        env = mock.patch.dict(os.environ, {DIR_ENV: str(self.dir), ACTIVE_ENV: "1"})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(DISABLE_ENV, None)
        app = create_app(RunJobStore(), auth_token="t", cases_db_path=Path(temp.name) / "cases.db")
        self.client = TestClient(app, headers={"X-RapidTriage-Token": "t", "X-RapidTriage-Session": "sess-0001"})

    def test_console_events_get_server_facts_and_a_session(self) -> None:
        for _ in range(2):
            response = self.client.post(
                "/api/telemetry/events",
                json={"event": "review_tag_applied", "props": {"action": "tag", "row_count": 2}, "run_id": "r9", "tag": "중요"},
            )
            self.assertEqual(response.json(), {"recorded": True})
        lines = list(telemetry.iter_events(self.dir))
        self.assertEqual([line["props"]["is_first_in_run"] for line in lines], [True, False])
        self.assertEqual({line["session_id"] for line in lines}, {"sess-0001"})
        self.assertEqual(len(lines[0]["props"]["tag_hid"]), 16)
        metrics = self.client.get("/api/telemetry/metrics").json()
        self.assertEqual(metrics["event_count"], 2)

    def test_settings_show_and_change_whether_this_pc_records(self) -> None:
        state = self.client.get("/api/telemetry/settings").json()
        self.assertEqual(set(state), {"recording", "reason", "locked"})
        self.assertEqual((state["recording"], state["locked"]), (True, False))
        off = self.client.put("/api/telemetry/settings", json={"enabled": False})
        self.assertEqual(off.status_code, 200)
        self.assertEqual((off.json()["recording"], off.json()["locked"]), (False, False))
        self.assertIn("껐습니다", off.json()["reason"])
        event = {"event": "review_tag_applied", "props": {"action": "tag", "row_count": 1}}
        self.assertEqual(self.client.post("/api/telemetry/events", json=event).json(), {"recorded": False})
        self.assertTrue(self.client.put("/api/telemetry/settings", json={"enabled": True}).json()["recording"])

    def test_the_environment_variable_locks_the_setting(self) -> None:
        with mock.patch.dict(os.environ, {DISABLE_ENV: "off"}):
            state = self.client.get("/api/telemetry/settings").json()
            refused = self.client.put("/api/telemetry/settings", json={"enabled": True})
        self.assertEqual((state["recording"], state["locked"]), (False, True))
        self.assertIn(DISABLE_ENV, state["reason"])
        self.assertEqual((refused.status_code, refused.json()["detail"]), (409, state["reason"]))
        self.assertFalse((self.dir / "settings.json").exists())

    def test_an_unreadable_setting_stops_recording_until_it_is_saved_again(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "settings.json").write_bytes(b"\xff{")
        state = self.client.get("/api/telemetry/settings").json()
        self.assertEqual((state["recording"], state["locked"]), (False, False))
        self.assertIn("읽을 수 없어", state["reason"])
        self.assertTrue(self.client.put("/api/telemetry/settings", json={"enabled": True}).json()["recording"])

    def test_settings_need_the_token_and_a_real_boolean(self) -> None:
        anonymous = TestClient(self.client.app)
        self.assertEqual(anonymous.get("/api/telemetry/settings").status_code, 401)
        self.assertEqual(anonymous.put("/api/telemetry/settings", json={"enabled": False}).status_code, 401)
        for body in ({"enabled": "no"}, {}, {"enabled": False, "upload": True}):
            self.assertEqual(self.client.put("/api/telemetry/settings", json=body).status_code, 422)
        self.assertTrue(self.client.get("/api/telemetry/settings").json()["recording"])

    def test_unknown_event_names_are_rejected(self) -> None:
        response = self.client.post("/api/telemetry/events", json={"event": "search_term_typed", "props": {}})
        self.assertEqual(response.status_code, 422)

    def test_api_latency_records_only_route_group_bucket_and_status_never_the_path(self) -> None:
        response = self.client.get("/api/whoami")
        self.assertEqual(response.status_code, 200)
        [line] = [e for e in telemetry.iter_events(self.dir) if e["event"] == "api_latency"]
        self.assertEqual(set(line["props"]), {"route_group", "latency_bucket", "status_class"})
        self.assertEqual(line["props"]["status_class"], "2xx")
        self.assertIn(line["props"]["latency_bucket"], {"<0.5s", "0.5-2s", "2-10s", "10-60s", "60s+", "unknown"})
        self.assertNotIn("whoami", json.dumps(line))

    def test_telemetry_routes_are_excluded_from_api_latency(self) -> None:
        self.client.get("/api/telemetry/metrics")
        self.assertEqual([e for e in telemetry.iter_events(self.dir) if e["event"] == "api_latency"], [])

    def test_run_facts_measure_time_since_the_run_finished(self) -> None:
        finished = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=2)).isoformat()
        store = SimpleNamespace(get=lambda run_id: SimpleNamespace(status="completed", completed_at=finished))
        facts = _run_facts(store, "r1")
        self.assertEqual(facts["run_status"], "completed")
        self.assertGreaterEqual(facts["ms_since_run_finished"], 120000)

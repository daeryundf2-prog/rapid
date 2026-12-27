"""Action API v1 (docs/ai-action-api.md): the selection a console user and an agent share.

Select resolves a timeline window, an anchor's related rows and explicit locators to the same
targets the grid shows, and profiles them without writing. Mark previews by default; applied,
it goes through the run's case DB review batch and records an agent as ``agent:<name>``.
The timeline histogram's ``from``/``to`` window (the console's zoomed time overview) is here too.
"""

from __future__ import annotations

import datetime as dt
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    from fastapi import HTTPException
    from fastapi.testclient import TestClient

    from rapidtriage.api.app import actions, create_app, routes_actions
    from rapidtriage.core.case_db.run_locator import parse_ordinal
    from rapidtriage.core.jobs import RunJobStore
    from tests.test_rapidtriage_api import api_test_client
    from tests.test_rapidtriage_run import build_run_fixture

    HAS_FASTAPI = True
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False


def _instant(value: object) -> dt.datetime | None:
    try:
        parsed = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class ActionApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        base = Path(cls.temp.name)
        root = base / "case-root"
        root.mkdir()
        build_run_fixture(root)
        cls.store = RunJobStore()
        cls.client = api_test_client(cls.store, case_db_roots=[cls.temp.name])
        response = cls.client.post(
            "/api/runs",
            json={"root": str(root), "mode": "fraud", "output_dir": str(base / "run-out"), "read_only": True, "wait": True},
        )
        assert response.status_code == 202, response.text
        cls.run_id = response.json()["run_id"]
        events = cls.client.get(f"/api/runs/{cls.run_id}/timeline?limit=1000").json()["events"]
        cls.events = events
        cls.timed = [(i, _instant(e.get("timestamp"))) for i, e in enumerate(events) if _instant(e.get("timestamp"))]
        assert len(cls.timed) >= 2, "fixture timeline needs timed events"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.client.close()
        cls.temp.cleanup()

    def _select(self, selection: dict, **body):
        return self.client.post(f"/api/runs/{self.run_id}/actions/select", json={"selection": selection, **body})

    def _mark(self, selection: dict, mark: dict, **body):
        return self.client.post(f"/api/runs/{self.run_id}/actions/mark", json={"selection": selection, "mark": mark, **body})

    def test_catalog_names_the_shared_actions(self) -> None:
        catalog = self.client.get("/api/actions")
        self.assertEqual(catalog.status_code, 200, catalog.text)
        body = catalog.json()
        self.assertEqual(body["version"], "1")
        self.assertEqual({action["id"] for action in body["actions"]} >= {"select", "mark", "memory-brief", "memory-write"}, True)
        self.assertEqual(set(body["selection_forms"]), {"rows", "timeline", "related"})

    def test_time_window_around_an_anchor_matches_the_timeline_rows(self) -> None:
        anchor, at = self.timed[0]
        window = dt.timedelta(minutes=30)
        expected = {f"/events/{i}" for i, t in self.timed if abs(t - at) <= window}
        selected = self._select(
            {"related": {"relation": "time_window", "anchor": {"collection": "timeline", "locator": f"/events/{anchor}"}, "window_s": 1800}},
            sample=50,
        )
        self.assertEqual(selected.status_code, 200, selected.text)
        body = selected.json()
        self.assertEqual(body["total"], len(expected))
        self.assertEqual({row["locator"] for row in body["sample"]}, expected)
        self.assertEqual(sum(body["by_source"].values()), body["timeline_rows"])
        self.assertLessEqual(_instant(body["time_range"]["first"]), _instant(body["time_range"]["last"]))

    def test_same_path_and_explicit_rows(self) -> None:
        anchor = next(i for i, event in enumerate(self.events) if event.get("path"))
        path = str(self.events[anchor]["path"]).casefold()
        expected = sum(1 for event in self.events if str(event.get("path") or "").casefold() == path)
        related = self._select({"related": {"relation": "same_path", "anchor": {"collection": "timeline", "locator": f"/events/{anchor}"}}})
        self.assertEqual(related.json()["total"], expected)
        rows = self._select({"rows": [{"collection": "timeline", "locator": f"/events/{anchor}"}, {"collection": "files", "locator": "/candidates/0"}]})
        self.assertEqual(rows.status_code, 200, rows.text)
        self.assertEqual(rows.json()["by_collection"], {"timeline": 1, "files": 1})
        self.assertEqual(rows.json()["timeline_rows"], 1)

    def test_bad_selections_are_korean_422s(self) -> None:
        cases = [
            ({}, "하나만"),
            ({"timeline": {}, "related": {"relation": "same_name", "path": "a.txt"}}, "하나만"),
            ({"related": {"relation": "time_window", "anchor": {"collection": "files", "locator": "/candidates/0"}}}, "타임라인 행"),
            ({"related": {"relation": "time_window", "at": "어제"}}, "기준 시각"),
            ({"timeline": {"from": "2025-13-99"}}, None),
        ]
        for selection, needle in cases:
            with self.subTest(selection=selection):
                response = self._select(selection)
                self.assertEqual(response.status_code, 422, response.text)
                if needle:
                    self.assertIn(needle, response.json()["detail"])
        missing = self._select({"related": {"relation": "same_path", "anchor": {"collection": "timeline", "locator": "/events/999999"}}})
        self.assertEqual(missing.status_code, 404)

    def test_a_mistyped_or_blank_condition_never_selects_the_whole_timeline(self) -> None:
        whole = self._select({"timeline": {}}).json()["total"]
        self.assertEqual(whole, len(self.events))
        for timeline in (
            {"event_type": ["file-created"]}, {"form": "2026-04-18T14:00:00Z"}, {"weekday": ["sat"]},
            {"event_types": []}, {"event_types": [" "]}, {"contains": "  "}, {"from": ""},
        ):
            with self.subTest(timeline=timeline):
                selected = self._select({"timeline": timeline})
                self.assertEqual(selected.status_code, 422, selected.text)
                self.assertRegex(selected.text, "[가-힣]")
                applied = self._mark({"timeline": timeline}, {"status": "excluded"}, dry_run=False)
                self.assertEqual(applied.status_code, 422, applied.text)
        for body in ({"selection": {"timeline": {}}, "mark": {"status": "relevant", "tag": ["x"]}},
                     {"selection": {"timeline": {}}, "mark": {"status": "relevant"}, "dryrun": True}):
            with self.subTest(body=body):
                self.assertEqual(self.client.post(f"/api/runs/{self.run_id}/actions/mark", json=body).status_code, 422)

    def test_a_tag_name_the_apply_refuses_is_refused_by_the_preview_too(self) -> None:
        rows = {"rows": [{"collection": "files", "locator": "/candidates/0"}]}
        for name in ("A" * 61, "증거\u200b"):
            for dry_run in (True, False):
                with self.subTest(name=name, dry_run=dry_run):
                    response = self._mark(rows, {"add_tags": [name]}, dry_run=dry_run)
                    self.assertEqual(response.status_code, 422, response.text)
                    self.assertIn("태그 이름", response.json()["detail"])

    def test_a_time_without_a_known_zone_anchors_no_window(self) -> None:
        events = [
            {"event_type": "a", "timestamp": "2025-05-28T10:00:00+00:00", "timezone": "UTC"},
            {"event_type": "b", "timestamp": "2025-05-28 10:00:30", "timezone": "local-unknown"},
            {"event_type": "c", "timestamp": "2025-05-28T10:01:00", "timezone": "UTC"},
        ]

        def related(**fields: object) -> list[int]:
            selection = actions.ActionSelection.model_validate({"related": {"relation": "time_window", "window_s": 300, **fields}})
            return [index for index, _ in actions.resolve_selection(selection, lambda: events).events]

        for fields in ({"anchor": {"collection": "timeline", "locator": "/events/1"}}, {"at": "2025-05-28 10:00:30"}):
            with self.subTest(fields=fields), self.assertRaises(HTTPException) as refused:
                related(**fields)
            self.assertEqual(refused.exception.status_code, 422)
            self.assertIn("시간대를 알 수 없어", refused.exception.detail)
        self.assertEqual(related(anchor={"collection": "timeline", "locator": "/events/2"}), [0, 2])
        self.assertEqual(related(at="2025-05-28T19:00:30+09:00"), [0, 2])
        whole = actions.resolve_selection(actions.ActionSelection.model_validate({"timeline": {}}), lambda: events)
        self.assertEqual(actions.profile(whole, sample=0)["time_range"],
                         {"first": "2025-05-28T10:00:00+00:00", "last": "2025-05-28T10:01:00+00:00"})

    def test_row_numbers_are_ascii_decimal_and_bounded(self) -> None:
        self.assertEqual(parse_ordinal("007"), 7)
        self.assertEqual(parse_ordinal("9" * 12), int("9" * 12))
        for text in ("", "²", "٣", "1²", "-1", "+1", " 1", "9" * 13):
            with self.subTest(text=text):
                self.assertIsNone(parse_ordinal(text))

    def test_non_ascii_or_huge_row_numbers_are_refused_not_crashes(self) -> None:
        # isdigit() accepted these: '²' and 5000 digits made int() raise (a 500), '٣' read as row 3.
        for tail in ("²", "٣", "9" * 13, "9" * 5000):
            row = {"collection": "timeline", "locator": f"/events/{tail}"}
            calls = {
                "select rows": ("select", {"rows": [row]}, {}),
                "select anchor": ("select", {"related": {"relation": "same_path", "anchor": row}}, {}),
                "mark preview": ("mark", {"rows": [row]}, {}),
                "mark apply": ("mark", {"rows": [row]}, {"dry_run": False}),
            }
            for name, (action, selection, body) in calls.items():
                with self.subTest(tail=tail[:20], call=name):
                    if action == "select":
                        response = self._select(selection)
                    else:
                        response = self._mark(selection, {"status": "relevant"}, **body)
                    self.assertIn(response.status_code, (400, 422), response.text)
        applied = self._mark({"rows": [{"collection": "files", "locator": "/candidates/²"}]}, {"status": "relevant"}, dry_run=False)
        self.assertEqual(applied.status_code, 400, applied.text)

    def test_mark_previews_then_applies_as_the_agent(self) -> None:
        index, _ = self.timed[-1]
        selection = {"rows": [{"collection": "timeline", "locator": f"/events/{index}"}]}
        history_url = f"/api/runs/{self.run_id}/review-history?collection=timeline&locator=/events/{index}"
        preview = self._mark(selection, {"status": "needs-review"}, actor={"kind": "agent", "name": "triage-bot"})
        self.assertEqual(preview.status_code, 200, preview.text)
        self.assertTrue(preview.json()["dry_run"])
        self.assertEqual(preview.json()["actor"]["reviewer"], "agent:triage-bot")
        before = self.client.get(history_url)
        self.assertEqual(before.json().get("entries", []), [], "a dry run writes nothing")

        applied = self._mark(selection, {"status": "needs-review"}, dry_run=False, actor={"kind": "agent", "name": "triage-bot"})
        self.assertEqual(applied.status_code, 200, applied.text)
        self.assertEqual(applied.json()["updated_count"], 1)
        entries = self.client.get(history_url).json()["entries"]
        self.assertEqual([entry["author"] for entry in entries], ["agent:triage-bot"])

    def test_unnamed_actor_is_recorded_never_the_previous_reviewer(self) -> None:
        index, _ = self.timed[-2]
        selection = {"rows": [{"collection": "timeline", "locator": f"/events/{index}"}]}
        history_url = f"/api/runs/{self.run_id}/review-history?collection=timeline&locator=/events/{index}"
        steps = [
            ({"kind": "agent", "name": "bot"}, "relevant", {}, "agent:bot"),
            # No actor after an agent's mark: the author was the agent's ("agent:bot") before.
            (None, "excluded", {}, "local-user"),
            ({"kind": "human", "name": "김분석"}, "needs-review", {}, "김분석"),
            ({"kind": "human"}, "relevant", {"RAPIDTRIAGE_REVIEWER": "서버 검토자"}, "서버 검토자"),
            ({"kind": "agent", "name": "   "}, "unreviewed", {}, "agent:unnamed"),
        ]
        for actor, status, env, author in steps:
            with self.subTest(actor=actor, status=status), mock.patch.dict(os.environ, env):
                if not env:
                    os.environ.pop("RAPIDTRIAGE_REVIEWER", None)
                body = {"actor": actor} if actor is not None else {}
                applied = self._mark(selection, {"status": status}, dry_run=False, **body)
                self.assertEqual(applied.status_code, 200, applied.text)
                self.assertEqual(applied.json()["actor"]["reviewer"], author)
                self.assertEqual(self.client.get(history_url).json()["entries"][0]["author"], author)

    def test_agent_mark_history_keeps_the_agent_when_the_server_names_a_person(self) -> None:
        # PR #92 review P1: the batch re-resolved the author, so the server's person replaced the agent.
        index, _ = self.timed[-6]
        selection = {"rows": [{"collection": "timeline", "locator": f"/events/{index}"}]}
        history_url = f"/api/runs/{self.run_id}/review-history?collection=timeline&locator=/events/{index}"
        agent = {"kind": "agent", "name": "triage-bot"}
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_REVIEWER": "kim"}):
            applied = self._mark(selection, {"status": "relevant"}, dry_run=False, actor=agent)
        self.assertEqual(applied.status_code, 200, applied.text)
        self.assertEqual(applied.json()["actor"]["reviewer"], "agent:triage-bot")
        self.assertEqual(self.client.get(history_url).json()["entries"][0]["author"], "agent:triage-bot")

        with tempfile.TemporaryDirectory() as temp, mock.patch.dict(os.environ):
            for key in ("RAPIDTRIAGE_REVIEWER", "RAPIDTRIAGE_AUTH_TOKEN", "RAPIDTRIAGE_DISABLE_AUTH"):
                os.environ.pop(key, None)
            tokens = Path(temp) / "tokens"
            tokens.write_text("kim=tok-kim-0123456789abcdef0123\n", encoding="utf-8")
            app = create_app(self.store, tokens_file=tokens, case_db_roots=[self.temp.name])
            with TestClient(app, headers={"X-RapidTriage-Token": "tok-kim-0123456789abcdef0123"}) as kim:
                applied = kim.post(
                    f"/api/runs/{self.run_id}/actions/mark",
                    json={"selection": selection, "mark": {"status": "needs-review"}, "dry_run": False, "actor": agent},
                )
                self.assertEqual(applied.status_code, 200, applied.text)
                self.assertEqual(applied.json()["actor"]["reviewer"], "agent:triage-bot@kim")
                entries = kim.get(history_url).json()["entries"]
        self.assertEqual([entry["author"] for entry in entries[:2]], ["agent:triage-bot@kim", "agent:triage-bot"])

    def test_a_human_cannot_claim_an_agent_name(self) -> None:
        index, _ = self.timed[-3]
        selection = {"rows": [{"collection": "timeline", "locator": f"/events/{index}"}]}
        history_url = f"/api/runs/{self.run_id}/review-history?collection=timeline&locator=/events/{index}"
        for name in ("agent:bot", "  Agent:bot", "AGENT:"):
            for dry_run in (True, False):
                with self.subTest(name=name, dry_run=dry_run):
                    spoof = self._mark(selection, {"status": "relevant"}, dry_run=dry_run, actor={"kind": "human", "name": name})
                    self.assertEqual(spoof.status_code, 422, spoof.text)
                    self.assertIn("agent:", spoof.json()["detail"])
        self.assertEqual(self.client.get(history_url).json().get("entries", []), [])

    def test_preview_refuses_exactly_what_apply_refuses(self) -> None:
        index, _ = self.timed[-4]
        good = {"collection": "timeline", "locator": f"/events/{index}"}
        history_url = f"/api/runs/{self.run_id}/review-history?collection=timeline&locator=/events/{index}"
        cases = [
            ("unknown timeline row", [good, {"collection": "timeline", "locator": "/events/999999"}], {"status": "relevant"}, 400, "로케이터"),
            ("unknown file row", [good, {"collection": "files", "locator": "/candidates/999999"}], {"status": "relevant"}, 400, "로케이터"),
            ("non-ascii file row", [good, {"collection": "files", "locator": "/candidates/²"}], {"status": "relevant"}, 400, "로케이터"),
            ("unknown collection", [good, {"collection": "nowhere", "locator": "/rows/0"}], {"status": "relevant"}, 400, "로케이터"),
            ("tag_ids with a status", [good], {"status": "relevant", "tag_ids": [1]}, 422, "tag_ids는 다른 표시"),
            ("tag_ids with excluded", [good], {"status": "excluded", "tag_ids": [1]}, 422, "tag_ids는 다른 표시"),
            ("empty tag_ids", [good], {"tag_ids": []}, 422, "mark에 적용할 표시"),
            ("empty add_tags", [good], {"add_tags": []}, 422, "mark에 적용할 표시"),
            ("unknown tag id", [good], {"tag_ids": [999999]}, 404, "태그를 찾을 수 없습니다"),
        ]
        for name, rows, mark, status, needle in cases:
            with self.subTest(name):
                preview = self._mark({"rows": rows}, mark)
                applied = self._mark({"rows": rows}, mark, dry_run=False)
                self.assertEqual((preview.status_code, applied.status_code), (status, status), (preview.text, applied.text))
                self.assertEqual(preview.json()["detail"], applied.json()["detail"])
                self.assertIn(needle, preview.json()["detail"])
        self.assertEqual(self.client.get(history_url).json().get("entries", []), [], "a refused mark writes nothing")

        case_id = self.client.get(f"/api/runs/{self.run_id}/review-map").json()["case_id"]
        tags = self.client.get(f"/api/cases/{case_id}/tags", params={"run_id": self.run_id}).json()["tags"]
        mark = {"tag_ids": [tags[0]["id"]]}
        preview = self._mark({"rows": [good]}, mark)
        self.assertEqual(preview.status_code, 200, preview.text)
        applied = self._mark({"rows": [good]}, mark, dry_run=False)
        self.assertEqual(applied.status_code, 200, applied.text)
        self.assertEqual(applied.json()["updated_count"], 1)

    def test_dry_run_takes_only_a_json_boolean(self) -> None:
        index, _ = self.timed[-5]
        selection = {"rows": [{"collection": "timeline", "locator": f"/events/{index}"}]}
        history_url = f"/api/runs/{self.run_id}/review-history?collection=timeline&locator=/events/{index}"
        # Lax coercion read "false", "0", "no", "off" and 0 as false: they applied.
        for value in ("false", "False", "0", "no", "off", 0, "true", 1, None):
            with self.subTest(dry_run=value):
                response = self._mark(selection, {"status": "relevant"}, dry_run=value)
                self.assertEqual(response.status_code, 422, response.text)
        self.assertEqual(self.client.get(history_url).json().get("entries", []), [])
        preview = self._mark(selection, {"status": "relevant"}, dry_run=True)
        self.assertEqual(preview.status_code, 200, preview.text)
        self.assertTrue(preview.json()["dry_run"])

    def test_reads_and_previews_pass_where_the_run_folder_cannot_be_written(self) -> None:
        index, _ = self.timed[0]
        selection = {"rows": [{"collection": "timeline", "locator": f"/events/{index}"}]}
        elsewhere = Path(self.temp.name) / "other-output-root"
        elsewhere.mkdir(exist_ok=True)
        url = f"/api/runs/{self.run_id}"
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS": str(elsewhere)}):
            self.assertEqual(self._select(selection).status_code, 200)
            self.assertEqual(self._mark(selection, {"status": "relevant"}).status_code, 200)
            count = self.client.post(f"{url}/search/count", json={"terms": [{"q": "x"}]})
            hashes = self.client.post(f"{url}/search/hashes", json={"hashes": ["a" * 32]})
            applied = self._mark(selection, {"status": "relevant"}, dry_run=False)
        for response in (count, hashes):
            self.assertNotEqual(response.status_code, 403, response.text)
        self.assertEqual(applied.status_code, 403, applied.text)
        self.assertIn("RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS", applied.json()["detail"])

    def test_histogram_window_counts_only_its_range(self) -> None:
        _, at = self.timed[0]
        half = dt.timedelta(minutes=30)
        window = {"from": (at - half).isoformat(), "to": (at + half).isoformat()}
        expected = sum(1 for _, t in self.timed if abs(t - at) <= half)
        zoomed = self.client.get(f"/api/runs/{self.run_id}/timeline-histogram", params=window)
        self.assertEqual(zoomed.status_code, 200, zoomed.text)
        self.assertEqual(zoomed.json()["parsed_events"], expected)
        self.assertLessEqual(zoomed.json()["bucket_seconds"], 300)
        whole = self.client.get(f"/api/runs/{self.run_id}/timeline-histogram").json()
        self.assertEqual(whole["parsed_events"], len(self.timed))
        bad = self.client.get(f"/api/runs/{self.run_id}/timeline-histogram", params={"from": "어제"})
        self.assertEqual(bad.status_code, 422)
        self.assertIn("범위 시각", bad.json()["detail"])
        # WHY: The reported instant and zone-undetermined counts together account for every legacy timestamp.
        instants = self.client.get(f"/api/runs/{self.run_id}/timeline-histogram", params={"instants": "1"})
        self.assertEqual(instants.status_code, 200, instants.text)
        body = instants.json()
        self.assertEqual(body["parsed_events"] + body["zone_undetermined_events"], whole["parsed_events"])
        self.assertNotIn("zone_undetermined_events", whole)
        refused = self.client.get(f"/api/runs/{self.run_id}/timeline-histogram", params={"instants": "yes"})
        self.assertEqual(refused.status_code, 422)

    def test_histogram_group_kind_counts_each_artifact_family(self) -> None:
        # WHY: Derive the expected family totals from the original artifact events, not the histogram response.
        expected: dict[str, int] = {}
        for index, _ in self.timed:
            event = self.events[index]
            source = event.get("source") or event.get("event_type") or "unknown"
            details = event.get("details") if isinstance(event.get("details"), dict) else {}
            key = (details.get("kind") if source == "artifacts" else None) or source
            expected[key] = expected.get(key, 0) + 1
        url = f"/api/runs/{self.run_id}/timeline-histogram"
        by_kind = self.client.get(url, params={"group": "kind"})
        self.assertEqual(by_kind.status_code, 200, by_kind.text)
        body = by_kind.json()
        self.assertEqual(body["group"], "kind")
        self.assertEqual({item["name"]: item["count"] for item in body["sources"]}, expected)
        per_bucket: dict[str, int] = {}
        for bucket in body["buckets"]:
            for key, count in bucket["by_source"].items():
                per_bucket[key] = per_bucket.get(key, 0) + count
        self.assertEqual(per_bucket, expected)
        whole = self.client.get(url).json()
        self.assertNotIn("group", whole)
        self.assertEqual([b["count"] for b in whole["buckets"]], [b["count"] for b in body["buckets"]])
        bad = self.client.get(url, params={"group": "path"})
        self.assertEqual(bad.status_code, 422)

    def test_mark_refusals(self) -> None:
        selection = {"timeline": {}}
        empty = self._mark(selection, {})
        self.assertEqual(empty.status_code, 422)
        self.assertIn("mark", empty.json()["detail"])
        nothing = self._mark({"timeline": {"contains": "이런 문구는 없다"}}, {"status": "relevant"})
        self.assertEqual(nothing.status_code, 422)
        self.assertIn("선택한 행이 없습니다", nothing.json()["detail"])
        with mock.patch.object(routes_actions, "MAX_TARGETS", 1), mock.patch("rapidtriage.api.app.actions.MAX_TARGETS", 1):
            over = self._mark(selection, {"status": "relevant"}, dry_run=False)
        self.assertEqual(over.status_code, 422)
        self.assertIn("범위를 좁히세요", over.json()["detail"])


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class ActionPreviewWithoutCaseDbTests(unittest.TestCase):
    """A run without its case DB (``--no-case-db``, a failed persist): a preview must not build it."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        base = Path(cls.temp.name)
        root = base / "case-root"
        root.mkdir()
        build_run_fixture(root)
        cls.client = api_test_client(RunJobStore(), case_db_roots=[cls.temp.name])
        output_dir = base / "run-out"
        response = cls.client.post(
            "/api/runs",
            json={"root": str(root), "mode": "fraud", "output_dir": str(output_dir), "read_only": True, "wait": True},
        )
        assert response.status_code == 202, response.text
        cls.run_id = response.json()["run_id"]
        cls.database = output_dir / "rapidtriage-case.db"
        for path in output_dir.glob("rapidtriage-case.db*"):
            path.unlink()
        run = cls.client.get(f"/api/runs/{cls.run_id}").json()
        cls.outputs = (run.get("summary") or run)["outputs"]
        cls.events = cls.client.get(f"/api/runs/{cls.run_id}/timeline?limit=1000").json()["events"]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.client.close()
        cls.temp.cleanup()

    def _mark(self, rows: list[dict], mark: dict, **body):
        return self.client.post(f"/api/runs/{self.run_id}/actions/mark", json={"selection": {"rows": rows}, "mark": mark, **body})

    def test_preview_checks_rows_like_the_case_db_without_building_it(self) -> None:
        kind = "browser"  # the fixture's browser history output has rows
        self.assertIn(f"artifacts_{kind}", self.outputs)
        rows = [
            {"collection": collection, "kind": row_kind, "locator": locator}
            for collection, row_kind, locator in (
                ("timeline", "", "/events/0"),
                ("timeline", "", f"/events/{len(self.events) - 1}"),
                ("timeline", "", f"/events/{len(self.events)}"),
                ("files", "", "/candidates/0"),
                ("files", "", "/candidates/999999"),
                ("files", "", "/inventory/0"),
                ("files", "", "/inventory/999999"),
                ("docs", "", "/candidates/0"),
                ("docs", "", "/results/0"),
                ("docs", "", "/candidates/999999"),
                ("indicators", "", "/indicators/0"),
                ("indicators", "", "/indicators/999999"),
                ("artifacts", kind, "/artifacts/0"),
                ("artifacts", kind, "/artifacts/999999"),
                ("artifacts", "", "/artifacts/0"),
                ("nowhere", "", "/rows/0"),
            )
        ]
        without_db = {row["collection"] + row["kind"] + row["locator"]: self._mark([row], {"status": "relevant"}).status_code for row in rows}
        self.assertFalse(self.database.exists(), "a preview built the case DB")
        self.assertEqual(set(without_db.values()), {200, 400}, without_db)

        refused = [
            (rows[:3], {"status": "relevant"}, 400),
            (rows[:1], {"tag_ids": [1]}, 404),  # a new case has no tags until the tags API creates them
        ]
        for selected, mark, status in refused:
            with self.subTest(mark=mark):
                applied = self._mark(selected, mark, dry_run=False)
                self.assertEqual(applied.status_code, status, applied.text)
                self.assertEqual(self._mark(selected, mark).status_code, status)
        self.assertFalse(self.database.exists(), "a refused apply built the case DB")

        applied = self._mark(rows[:1], {"status": "relevant"}, dry_run=False)
        self.assertEqual(applied.status_code, 200, applied.text)
        self.assertTrue(self.database.exists())
        with_db = {row["collection"] + row["kind"] + row["locator"]: self._mark([row], {"status": "relevant"}).status_code for row in rows}
        self.assertEqual(without_db, with_db)


if __name__ == "__main__":
    unittest.main()

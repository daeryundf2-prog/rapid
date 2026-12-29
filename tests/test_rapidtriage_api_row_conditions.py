"""Row conditions of ``GET /artifacts`` · ``/files`` · ``/timeline`` (plan r4 §2.3 V3 필터):
relative time bounds, 요일·업무 외 시간 (time zone aware), 부분 결과, 콘텐츠 유형, 좌표 상자 —
their composition with channel / browser / flag / category filters and the Korean 422s."""

from __future__ import annotations

import datetime as dt
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import quote

try:
    from fastapi.testclient import TestClient

    from rapidtriage.api.app import artifact_sort, create_app, fs_tree, tree
    from rapidtriage.api.app.row_conditions import (
        MATCH_CACHE,
        MatchedIndexCache,
        RowConditions,
        in_geo_box,
        parse_row_conditions,
        parse_tz,
        row_content_types,
        row_coordinates,
        row_is_partial,
        row_reading,
        rows_at,
    )

    HAS_FASTAPI = True
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False

from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.triage_rules.stage import run_triage_stage

TOKEN = "row-conditions-test-token"
HANGUL = range(0xAC00, 0xD7A4)


def event(timestamp: str | None, channel: str, event_id: str = "4624", **details: object) -> dict[str, object]:
    body: dict[str, object] = {"event_id": event_id, "channel": channel, "provider": "Microsoft-Windows-Security-Auditing", **details}
    if timestamp:
        body["timestamp"] = timestamp
    return {"artifact_type": "eventlog-event", "path": rf"C:\Windows\System32\winevt\Logs\{channel}.evtx", "details": body}


# UTC instants and their Asia/Seoul (+09:00) wall clock:
EVENTS = [
    event("2025-05-26T01:00:00Z", "Security"),  # 0: Mon 10:00 KST — 업무 시간
    event("2025-05-26T10:30:00Z", "Security", parser_error=True),  # 1: Mon 19:30 KST — 업무 외, 부분 결과
    event("2025-05-31T02:00:00Z", "System"),  # 2: Sat 11:00 KST — 주말
    event("2025-05-27T23:30:00Z", "System"),  # 3: Wed 08:30 KST — 업무 외(이른 아침)
    event(None, "Security"),  # 4: no time
    event("2025-05-28T12:00:00Z", "Security", event_id="1102"),  # 5: Wed 21:00 KST — 로그 삭제(특이사항 A)
]
BROWSER = [
    {"artifact_type": "browser-history", "path": r"C:\Users\a\Chrome\History", "details": {"browser": "chrome", "timestamp": "2025-05-26T11:00:00Z"}},  # Mon 20:00 KST
    {"artifact_type": "browser-history", "path": r"C:\Users\a\Chrome\History", "details": {"browser": "chrome", "timestamp": "2025-05-26T02:00:00Z"}},  # Mon 11:00
    {"artifact_type": "browser-history", "path": r"C:\Users\a\Edge\History", "details": {"browser": "edge", "timestamp": "2025-05-26T11:00:00Z"}},
    {"artifact_type": "browser-download", "path": r"C:\Users\a\Chrome\History", "details": {"browser": "chrome", "target_path": r"C:\Users\a\Downloads\setup.exe", "timestamp": "2025-05-26T03:00:00Z"}},
]
RECENT = [
    {"artifact_type": "recent-shortcut", "path": r"C:\Users\a\Recent\report.lnk", "details": {"target_path": r"C:\Users\a\Documents\report.docx"}},
    {"artifact_type": "recent-shortcut", "path": r"C:\Users\a\Recent\photo.lnk", "details": {"target_path": r"C:\Users\a\Pictures\photo.JPG"}},
    {"artifact_type": "recent-shortcut-invalid-content", "path": r"C:\Users\a\Recent\broken.lnk", "details": {}},
    {"artifact_type": "jumplist-entry", "path": r"C:\Users\a\Recent\x.automaticDestinations-ms", "details": {"target_path": r"D:\backup\all.7z", "parse_status": "truncated-item"}},
]
MEDIA = [
    {"artifact_type": "media-image", "path": r"C:\Users\a\Pictures\a.jpg", "details": {"gps_latitude": 37.4812384, "gps_longitude": 126.9497216}},
    {"artifact_type": "media-image", "path": r"C:\Users\a\Pictures\b.jpg", "details": {"exif_gps_profile": {"latitude": 37.4851, "longitude": 126.9411}}},
    {"artifact_type": "media-image", "path": r"C:\Users\a\Pictures\c.jpg", "details": {"gps_latitude": 35.1, "gps_longitude": 129.04}},
    {"artifact_type": "media-image", "path": r"C:\Users\a\Pictures\d.png", "details": {"gps_latitude": 0, "gps_longitude": 0}},
    {"artifact_type": "media-video", "path": r"C:\Users\a\Videos\v.mp4", "details": {}},
]
FILES = {
    "candidates": [
        {"path": r"C:\Users\a\Documents\r.docx", "name": "r.docx", "extension": ".docx", "categories": ["documents"], "fs_modified_at": "2025-05-31T03:00:00Z"},
        {"path": r"C:\Users\a\Pictures\p.jpg", "name": "p.jpg", "extension": ".jpg", "categories": ["images"], "modified_at": "2025-05-26T01:00:00Z"},
        {"path": r"C:\Users\a\x.zip", "name": "x.zip", "extension": ".zip", "categories": ["archives"], "modified_at": "2025-05-26T13:00:00Z", "modified_at_origin": "acquisition-copy"},
        {"path": r"C:\Users\a\v.mp4", "name": "v.mp4", "extension": ".mp4", "categories": ["other"], "modified_at": "2025-05-26T12:00:00Z"},
    ],
    "inventory": [{"path": r"C:\Windows\a.exe", "name": "a.exe", "extension": ".exe", "categories": ["executables"], "modified_at": "2025-05-25T12:00:00Z"}],
}
TIMELINE = {
    "events": [
        {"timestamp": "2025-05-26T01:00:00Z", "source": "artifacts", "event_type": "e0", "path": r"C:\x", "details": {"kind": "lnk", "artifact_type": "recent-shortcut", "target_path": r"C:\a.docx"}},
        {"timestamp": "2025-05-26T10:30:00Z", "source": "artifacts", "event_type": "e1", "path": r"C:\x", "details": {"kind": "prefetch", "artifact_type": "prefetch-file", "event_data_truncated": True}},
        {"timestamp": "2025-05-31T02:00:00Z", "source": "artifacts", "event_type": "e2", "path": r"C:\x", "details": {"kind": "eventlog", "artifact_type": "eventlog-event", "scan_truncated": True}},
        {"timestamp": None, "source": "artifacts", "event_type": "e3", "path": r"C:\x", "details": {}},
    ]
}


def counts(rows: list[dict[str, object]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for row in rows:
        out[str(row["artifact_type"])] = out.get(str(row["artifact_type"]), 0) + 1
    return out


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for API tests")
class RowConditionApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store = RunJobStore()
        cls.app = create_app(cls.store, auth_token=TOKEN)

    def setUp(self) -> None:
        artifact_sort.SORT_INDEX_CACHE.clear()
        tree._FACET_CACHE.clear()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.run_dir = run_dir = base / "run"
        run_dir.mkdir()
        outputs: dict[str, dict[str, object]] = {}
        self.artifact_paths: dict[str, Path] = {}
        for kind, rows, jsonl in (("eventlog", EVENTS, True), ("browser", BROWSER, True), ("recent-files", RECENT, False), ("media-image", MEDIA, False)):
            payload: dict[str, object] = {"record_count": len(rows), "summary": {"artifact_count": len(rows), "artifact_type_counts": counts(rows)}}
            if jsonl:
                records = run_dir / f"{kind}.jsonl"
                records.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
                payload.update({"records_path": str(records), "artifacts": []})
            else:
                payload["artifacts"] = rows
            outputs[f"artifacts_{kind}"] = payload
        outputs["files"] = FILES
        outputs["timeline"] = TIMELINE
        summary_outputs: dict[str, str] = {}
        for name, payload in outputs.items():
            path = run_dir / f"{name}.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            summary_outputs[name] = str(path)
            if name.startswith("artifacts_"):
                self.artifact_paths[name.removeprefix("artifacts_")] = path
        summary_path = run_dir / "rapidtriage-run-summary.json"
        summary_outputs["summary"] = str(summary_path)
        summary_path.write_text(
            json.dumps(
                {
                    "profile_version": "rapidtriage-run-summary-v1",
                    "mode": "hacking",
                    "root": str(base / "evidence"),
                    "output_dir": str(run_dir),
                    "source": {"type": "directory", "analysis_root": str(base / "evidence")},
                    "outputs": summary_outputs,
                    "summary": {"counts": {"artifacts": 19}},
                }
            ),
            encoding="utf-8",
        )
        self.run_id = self.store.import_completed_run(run_dir).run_id
        self.addCleanup(self.store.remove, self.run_id)
        self.client = TestClient(self.app, headers={"X-RapidTriage-Token": TOKEN})

    # --- helpers -------------------------------------------------------------------------

    def call(self, endpoint: str, query: str, expect: int = 200) -> dict[str, object]:
        response = self.client.get(f"/api/runs/{self.run_id}/{endpoint}?{query}")
        self.assertEqual(response.status_code, expect, response.text)
        return response.json()

    def kind_indices(self, query: str, kind: str = "eventlog") -> list[int]:
        page = self.call("artifacts", f"kind={kind}&limit=50&{query}")["artifacts"][kind]
        return [row["record_index"] for row in page["artifacts"]]

    def cross(self, query: str) -> list[tuple[str, int]]:
        payload = self.call("artifacts", f"limit=50&{query}")
        return [(kind, index) for kind, index in payload["cross_kind"]["order"]]

    def korean_422(self, endpoint: str, query: str, fragment: str) -> None:
        detail = self.call(endpoint, query, expect=422)["detail"]
        self.assertIsInstance(detail, str)
        self.assertIn(fragment, detail)
        self.assertTrue(any(ord(char) in HANGUL for char in detail), detail)

    # --- artifacts -----------------------------------------------------------------------

    def test_offhours_is_time_zone_aware(self) -> None:
        self.assertEqual(self.kind_indices("offhours=1&tz=Asia/Seoul"), [1, 2, 3, 5])
        self.assertEqual(self.kind_indices("offhours=1&tz=%2B09:00"), [1, 2, 3, 5])
        # In UTC the same instants fall elsewhere: 01:00 / 10:30 / 02:00 / 23:30 / 12:00 → 01:00, Sat and 23:30.
        self.assertEqual(self.kind_indices("offhours=1&tz=UTC"), [0, 2, 3])
        page = self.call("artifacts", "kind=eventlog&limit=50&offhours=1&tz=Asia/Seoul")["artifacts"]["eventlog"]
        self.assertEqual(page["matched"], 4)
        self.assertEqual(page["pagination"]["conditions"], {"tz": "Asia/Seoul", "offhours": True})

    def test_weekday_and_hours(self) -> None:
        self.assertEqual(self.kind_indices("weekday=sat&tz=Asia/Seoul"), [2])
        self.assertEqual(self.kind_indices("weekday=mon,wed&tz=Asia/Seoul"), [0, 1, 3, 5])
        self.assertEqual(self.kind_indices("hours=18-09&tz=Asia/Seoul"), [1, 3, 5])
        self.assertEqual(self.kind_indices("weekday=mon&weekday=tue&hours=09-18&tz=Asia/Seoul"), [0])
        # 업무 외 시간 with custom hours (20-08) and days (sun): 19:30 Mon and 08:30 Wed no longer count.
        self.assertEqual(self.kind_indices("offhours=1&hours=20-08&weekday=sun&tz=Asia/Seoul"), [5])

    def test_time_bounds_compose_with_channel_and_flag(self) -> None:
        window = "from=2025-05-26T00:00:00Z&to=2025-05-28T23:59:59Z"
        self.assertEqual(self.kind_indices(window), [0, 1, 3, 5])
        self.assertEqual(self.kind_indices(f"{window}&channel=Security"), [0, 1, 5])
        self.assertEqual(self.kind_indices(f"{window}&channel=Security&offhours=1&tz=Asia/Seoul"), [1, 5])
        # Offset-less bounds are read in tz: 2025-05-26 09:00 KST = 00:00 UTC.
        self.assertEqual(self.kind_indices("from=2025-05-26T09:30&to=2025-05-26T20:00&tz=Asia/Seoul"), [0, 1])
        step = run_triage_stage(self.run_dir, artifact_outputs=self.artifact_paths)
        self.assertEqual(step["status"], "completed", step)
        self.assertEqual(self.kind_indices("flag=eventlog.log_cleared"), [5])
        self.assertEqual(self.kind_indices("flag=eventlog.log_cleared&offhours=1&tz=Asia/Seoul"), [5])
        self.assertEqual(self.kind_indices("flag=eventlog.log_cleared&weekday=mon&tz=Asia/Seoul"), [])

    def test_browser_field_and_cross_kind_composition(self) -> None:
        self.assertEqual(self.kind_indices("browser=chrome&offhours=1&tz=Asia/Seoul", kind="browser"), [0])
        # No kind: the conditions page across kinds like artifact_type does.
        order = self.cross("offhours=1&tz=Asia/Seoul")
        self.assertEqual(order, [("browser", 0), ("browser", 2), ("eventlog", 1), ("eventlog", 2), ("eventlog", 3), ("eventlog", 5)])
        payload = self.call("artifacts", "limit=50&offhours=1&tz=Asia/Seoul")
        self.assertEqual(payload["cross_kind"]["conditions"]["offhours"], True)
        self.assertEqual(payload["cross_kind"]["matched"], 6)

    def test_partial_results(self) -> None:
        order = self.cross("partial=1")
        self.assertEqual(sorted(order), [("eventlog", 1), ("recent-files", 2), ("recent-files", 3)])

    def test_content_types(self) -> None:
        self.assertEqual(sorted(self.cross("content=document")), [("recent-files", 0)])
        self.assertEqual(
            sorted(self.cross("content=image")),
            [("media-image", 0), ("media-image", 1), ("media-image", 2), ("media-image", 3), ("recent-files", 1)],
        )
        self.assertEqual(sorted(self.cross("content=executable")), [("browser", 3)])
        self.assertEqual(sorted(self.cross("content=video")), [("media-image", 4)])
        self.assertEqual(sorted(self.cross("content=archive&content=video")), [("media-image", 4), ("recent-files", 3)])
        self.assertEqual(sorted(self.cross("content=document,executable")), [("browser", 3), ("recent-files", 0)])
        # Eventlog rows point at .evtx files: no content type.
        self.assertEqual(self.kind_indices("content=document,image,video,audio,archive,executable,database,mail"), [])

    def test_geo_box(self) -> None:
        self.assertEqual(self.kind_indices("geo=37.48,126.94,37.49,126.95", kind="media-image"), [0, 1])
        self.assertEqual(self.kind_indices("geo=-90,-180,90,180", kind="media-image"), [0, 1, 2])

    def test_sorted_kind_is_narrowed(self) -> None:
        query = "kind=eventlog&limit=50&sort=timestamp&order=desc&offhours=1&tz=Asia/Seoul"
        deadline = time.monotonic() + 10
        while True:
            page = self.call("artifacts", query)["artifacts"]["eventlog"]
            if page.get("sort", {}).get("status") != "building" or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        self.assertEqual([row["record_index"] for row in page["artifacts"]], [2, 5, 3, 1])
        self.assertEqual(page["pagination"]["conditions"]["offhours"], True)

    def test_korean_422s_and_limit(self) -> None:
        self.korean_422("artifacts", "limit=10&weekday=funday", "weekday")
        self.korean_422("artifacts", "limit=10&hours=25-03", "hours")
        self.korean_422("artifacts", "limit=10&hours=9-9", "hours")
        self.korean_422("artifacts", "limit=10&hours=evening", "hours")
        self.korean_422("artifacts", "limit=10&offhours=1&tz=Mars/Olympus", "tz")
        self.korean_422("artifacts", "limit=10&tz=%2B15:00&offhours=1", "tz")
        self.korean_422("artifacts", "limit=10&from=yesterday", "from")
        self.korean_422("artifacts", "limit=10&from=2025-06-01T00:00:00Z&to=2025-05-01T00:00:00Z", "from")
        self.korean_422("artifacts", "limit=10&content=movie", "content")
        self.korean_422("artifacts", "limit=10&offhours=maybe", "offhours")
        self.korean_422("artifacts", "limit=10&partial=2", "partial")
        self.korean_422("artifacts", "limit=10&geo=1,2,3", "geo")
        self.korean_422("artifacts", "limit=10&geo=50,0,10,0", "geo")
        self.korean_422("files", "limit=10&weekday=xyz", "weekday")
        self.korean_422("timeline", "limit=10&hours=1", "hours")
        self.assertEqual(self.call("artifacts", "offhours=1&tz=Asia/Seoul")["cross_kind"]["limit"], 250)
        self.assertEqual(self.client.get(f"/api/runs/{self.run_id}/timeline?partial=1&limit=0").status_code, 422)
        # tz alone is no condition (the plain listing).
        self.assertNotIn("cross_kind", self.call("artifacts", "limit=5&tz=Asia/Seoul"))

    # --- files ---------------------------------------------------------------------------

    def test_files_conditions(self) -> None:
        def paths(query: str, scope: str = "candidates") -> list[str]:
            page = self.call("files", f"limit=50&scope={scope}&{query}")
            return [row["name"] for row in page[scope]]

        self.assertEqual(paths("content=document"), ["r.docx"])
        self.assertEqual(paths("content=image,archive"), ["p.jpg", "x.zip"])
        self.assertEqual(paths("content=video"), ["v.mp4"])
        self.assertEqual(paths("content=executable", scope="inventory"), ["a.exe"])
        # Row time: fs_modified_at, else modified_at; an acquisition copy without an NTFS join has none.
        self.assertEqual(paths("from=2025-05-26T00:00:00Z&to=2025-05-31T23:59:59Z"), ["r.docx", "p.jpg", "v.mp4"])
        self.assertEqual(paths("offhours=1&tz=Asia/Seoul"), ["r.docx", "v.mp4"])
        self.assertEqual(paths("category=images&content=image&weekday=mon&tz=Asia/Seoul"), ["p.jpg"])
        page = self.call("files", "limit=1&content=image,archive")
        self.assertEqual((page["matched"], page["pagination"]["has_more"]), (2, True))
        self.assertEqual(page["candidates"][0]["record_index"], 1)
        self.assertEqual(page["pagination"]["conditions"]["content"], ["archive", "image"])
        self.assertEqual(self.call("files", "content=image,archive")["matched"], 2)
        self.assertEqual(self.client.get(f"/api/runs/{self.run_id}/files?content=image&limit=0").status_code, 422)

    # --- timeline ------------------------------------------------------------------------

    def test_timeline_conditions(self) -> None:
        page = self.call("timeline", "limit=50&offhours=1&tz=Asia/Seoul")
        self.assertEqual([event["event_type"] for event in page["events"]], ["e1", "e2"])
        self.assertEqual([event["record_index"] for event in page["events"]], [1, 2])
        self.assertEqual((page["matched"], page["record_count"]), (2, 4))
        # A display cap (event_data_truncated) is no 부분 결과; a scan cap (scan_truncated) is.
        self.assertEqual([e["event_type"] for e in self.call("timeline", "limit=50&partial=1")["events"]], ["e2"])
        self.assertEqual([e["event_type"] for e in self.call("timeline", "limit=50&content=document")["events"]], ["e0"])
        self.assertEqual([e["event_type"] for e in self.call("timeline", "limit=50&content=executable")["events"]], ["e1"])
        paged = self.call("timeline", "limit=1&offset=1&from=2025-05-26T00:00:00Z")
        self.assertEqual([e["event_type"] for e in paged["events"]], ["e1"])
        self.assertTrue(paged["pagination"]["has_more"])
        # Without a condition the listing is unchanged (no record_index added).
        self.assertNotIn("record_index", self.call("timeline", "limit=2")["events"][0])

    def test_timeline_family(self) -> None:
        # WHY: The family overview drills into the same artifact keys as the histogram.
        def types(query: str) -> list[str]:
            return [e["event_type"] for e in self.call("timeline", f"limit=50&{query}")["events"]]

        self.assertEqual(types("family=prefetch"), ["e1"])
        self.assertEqual(types("family=eventlog&family=lnk"), ["e0", "e2"])
        self.assertEqual(types("family=eventlog,lnk&to=2025-05-30"), ["e0"])
        self.assertEqual(types("family=artifacts"), ["e3"])
        page = self.call("timeline", "limit=50&family=prefetch&family=lnk")
        self.assertEqual((page["matched"], page["record_count"]), (2, 4))
        self.assertEqual(page["pagination"]["conditions"]["family"], ["lnk", "prefetch"])
        self.korean_422("timeline", "limit=10&family=" + "x" * 201, "family")
        self.korean_422("timeline", "limit=10&family=" + ",".join(f"f{i}" for i in range(513)), "family")
        # WHY: The artifact listing uses a separate catalog classification, not timeline sources.
        for endpoint in ("artifacts", "files"):
            detail = self.call(endpoint, "limit=10&family=prefetch", expect=422)["detail"]
            self.assertEqual(detail["unsupported_filters"], ["family"])
        query = "family=eventlog&family=lnk&partial=1&from=2025-05-26&to=2025-05-31"
        grid = self.call("timeline", f"limit=50&{query}")
        chart = self.call("timeline-histogram", f"{query}&group=kind&instants=1&view=list")
        self.assertEqual(chart["group"], "kind")
        self.assertEqual(chart["sources"], [{"name": "eventlog", "count": 1}])
        self.assertEqual(chart["matched_events"], grid["matched"])
        self.assertEqual(chart["zone_undetermined_events"], 0)

    def test_timeline_family_reuses_the_span_matches(self) -> None:
        # WHY: Drilldowns into different artifact families of one span reuse its timestamp matches.
        MATCH_CACHE.clear()
        window = "from=2025-05-26T00:00:00Z&to=2025-05-31T23:59:59Z"
        self.assertEqual([e["event_type"] for e in self.call("timeline", f"limit=5&{window}&family=lnk")["events"]], ["e0"])
        self.assertEqual(len(MATCH_CACHE), 2)
        with mock.patch.object(RowConditions, "matches", autospec=True, side_effect=RowConditions.matches) as scan:
            page = self.call("timeline", f"limit=5&{window}&family=eventlog")
        self.assertEqual([e["event_type"] for e in page["events"]], ["e2"])
        self.assertEqual(scan.call_count, 0)
        self.assertEqual(len(MATCH_CACHE), 3)
        # WHY: Paging an already cached family does not need to re-read its timestamp span.
        for key in [key for key in MATCH_CACHE._entries if key[-1][-1] is None]:
            del MATCH_CACHE._entries[key]
        with mock.patch.object(RowConditions, "matches", autospec=True, side_effect=RowConditions.matches) as scan:
            again = self.call("timeline", f"limit=5&offset=0&{window}&family=eventlog")
        self.assertEqual([e["event_type"] for e in again["events"]], ["e2"])
        self.assertEqual(scan.call_count, 0)

    def test_rows_at_reads_contiguous_runs(self) -> None:
        reads: list[slice] = []

        class Rows(list):
            def __getitem__(self, item):  # type: ignore[override]
                if isinstance(item, slice):
                    reads.append(item)
                return super().__getitem__(item)

        rows = Rows(range(6000))
        got = list(rows_at(rows, [0, 1, 2, 100, 101, 5000]))
        self.assertEqual(got, [(0, 0), (1, 1), (2, 2), (100, 100), (101, 101), (5000, 5000)])
        self.assertEqual([(s.start, s.stop) for s in reads], [(0, 3), (100, 102), (5000, 5001)])
        # WHY: Sparse source record offsets should not cause the intervening rows to be decoded.
        reads.clear()
        self.assertEqual([p for p, _ in rows_at(rows, [0, 64, 128])], [0, 64, 128])
        self.assertEqual(sum(s.stop - s.start for s in reads), 3)

    def test_match_cache_touch_keeps_an_entry_without_computing(self) -> None:
        cache = MatchedIndexCache(max_entries=2)
        cache.get_or_compute(("span",), lambda: [1, 2])
        cache.get_or_compute(("other",), lambda: [3])
        cache.touch(("span",))
        cache.touch(("absent",))
        cache.get_or_compute(("third",), lambda: [4])
        self.assertEqual(list(cache._entries), [("span",), ("third",)])

    def test_histogram_and_grid_share_precise_window_and_reject_unknown_filters(self) -> None:
        self.write_timeline([
            {"timestamp": "2025-03-09T06:59:59.123399Z"},
            {"timestamp": "2025-03-09T06:59:59.123456Z"},
            {"timestamp": "2025-03-09T06:59:59.123900Z"},
        ])
        window = "from=2025-03-09T06:59:59.123400Z&to=2025-03-09T06:59:59.123456Z"
        grid = self.call("timeline", f"limit=50&{window}")
        chart = self.call("timeline-histogram", window)
        self.assertEqual([row["record_index"] for row in grid["events"]], [1])
        self.assertEqual(sum(bucket["count"] for bucket in chart["buckets"]), grid["matched"])
        for endpoint, query in (("timeline", f"limit=50&{window}"), ("timeline-histogram", window)):
            with self.subTest(endpoint=endpoint):
                error = self.call(endpoint, f"{query}&partail=1", expect=422)
                self.assertEqual(error["detail"]["unsupported_filters"], ["partail"])

    def test_histogram_dst_buckets_open_the_counted_timeline_rows(self) -> None:
        # Two 01:00 hours, a 100 ns tick before a bucket edge, and the skipped spring hour.
        self.write_timeline([
            {"timestamp": "2025-11-02T01:00:00-04:00", "coverage": "partial"},
            {"timestamp": "2025-11-02T01:04:59.9999999-04:00", "coverage": "partial"},
            {"timestamp": "2025-11-02T01:05:00-04:00", "coverage": "partial"},
            {"timestamp": "2025-11-02T01:00:00-05:00", "coverage": "partial"},
            {"timestamp": "2025-11-02T01:00:00-04:00"},
            {"timestamp": "2025-11-02T01:00:00", "timezone": "local-unknown", "coverage": "partial"},
            {"timestamp": "2025-03-09T01:59:59-05:00"},
            {"timestamp": "2025-03-09T03:00:00-04:00"},
            {"timestamp": "bad"},
            {"timestamp": "1601-01-01"},
        ])
        whole = self.call("timeline-histogram", "")
        self.assertEqual((whole["matched_events"], whole["parsed_events"], whole["unconfirmed_events"],
                          whole["unparsed_events"], whole["out_of_range_count"], whole["partial_events"]),
                         (10, 7, 1, 1, 1, 5))
        instants = self.call("timeline-histogram", "group=kind&instants=1&partial=1")
        self.assertEqual((instants["matched_events"], instants["parsed_events"], instants["zone_undetermined_events"]),
                         (5, 4, 1))
        filters = "partial=1&hours=01-02&weekday=sun&tz=America/New_York"
        chart = self.call("timeline-histogram", filters)
        grid = self.call("timeline", f"limit=50&{filters}")
        self.assertEqual(chart["matched_events"], grid["matched"])
        self.assertEqual(chart["parsed_events"], 4)
        expected = {"05:00": [0, 1], "05:05": [2], "06:00": [3]}
        for bucket in chart["buckets"]:
            start = dt.datetime.fromisoformat(bucket["start"])
            end = dt.datetime.fromisoformat(bucket["end"]) - dt.timedelta(microseconds=1)
            query = f'from={start.strftime("%Y-%m-%dT%H:%M:%SZ")}&to={end.strftime("%Y-%m-%dT%H:%M:%S.%fZ")}'
            rows = self.call("timeline", f"limit=50&{filters}&{query}")
            self.assertEqual(rows["matched"], bucket["count"])
            self.assertEqual([row["record_index"] for row in rows["events"]], expected.get(start.strftime("%H:%M"), []))
        spring = "from=2025-03-09&to=2025-03-09&hours=02-03&tz=America/New_York"
        self.assertEqual(self.call("timeline", f"limit=50&{spring}")["matched"], 0)
        self.assertEqual(self.call("timeline-histogram", spring)["buckets"], [])

    def test_a_time_of_unknown_zone_is_listed_left_out_or_counted(self) -> None:
        # WHY: civil UTC offsets span -12:00..+14:00, so 2025-05-28T14:00 without a zone is an instant between
        # 05-28T00:00Z and 05-29T02:00Z, and the day 2025-05-28 one between 05-27T10:00Z and 05-29T12:00Z.
        local = {"timestamp": "2025-05-28T14:00:00", "timestamp_timezone": "local-unknown"}
        rows = [
            {"artifact_type": "sample", "path": r"C:\a.db", "details": {**local}},
            {"artifact_type": "other", "path": r"C:\b.db", "details": {**local, "parser_error": True}},
            {"artifact_type": "sample", "path": r"C:\a.db", "details": {**local, "timestamp": "2025-05-28"}},
            {"artifact_type": "sample", "path": r"C:\a.db", "details": {"timestamp": "2025-05-28T14:00:00Z"}},
        ]
        with (self.run_dir / "browser.jsonl").open("w", encoding="utf-8") as handle:
            handle.writelines(json.dumps(row) + "\n" for row in rows)
        payload = json.loads(self.artifact_paths["browser"].read_text(encoding="utf-8"))
        self.artifact_paths["browser"].write_text(json.dumps({**payload, "record_count": 4, "summary": {}}), encoding="utf-8")
        self.write_timeline([{"timestamp": row["details"]["timestamp"], "timezone": row["details"].get("timestamp_timezone", "UTC"), "summary": row["path"], "source": "artifacts",
                              "details": {"kind": row["artifact_type"], **({"time_precision": "date"} if n == 2 else {})}} for n, row in enumerate(rows)])
        files = {"candidates": [
            {"path": row["path"], "name": f"{n}", "categories": ["other"], "fs_modified_at": row["details"]["timestamp"],
             "fs_timezone": row["details"].get("timestamp_timezone", "UTC")} for n, row in enumerate(rows)
        ], "inventory": []}
        (self.run_dir / "files.json").write_text(json.dumps(files), encoding="utf-8")

        def sorted_page(query: str) -> dict[str, object]:
            deadline = time.monotonic() + 10
            while True:
                page = self.call("artifacts", f"limit=50&sort=timestamp&{query}")
                block = page["cross_kind"] if "cross_kind" in page else page["artifacts"]["browser"]
                if block["sort"]["status"] != "building" or time.monotonic() > deadline:
                    return page
                time.sleep(0.05)

        def answers(window: str) -> dict[str, tuple[object, object]]:
            kind = "kind=browser"
            blocks = {
                "kind": self.call("artifacts", f"limit=50&{kind}&{window}")["artifacts"]["browser"]["pagination"],
                "sorted": sorted_page(f"{kind}&{window}")["artifacts"]["browser"]["pagination"],
                "across": self.call("artifacts", f"limit=50&artifact_type=sample&artifact_type=other&{window}")["cross_kind"],
                "time order": sorted_page(f"{kind}&kind=eventlog&artifact_type=sample&artifact_type=other&{window}")["cross_kind"],
                "files": self.call("files", f"limit=50&{window}")["pagination"],
                "timeline": self.call("timeline", f"limit=50&{window}")["pagination"],
            }
            return {name: (block["matched"], block.get("time_undecided_rows")) for name, block in blocks.items()}

        for window, expected in (
            ("from=2025-05-27&to=2025-05-30", (4, None)),
            ("from=2025-05-28&to=2025-05-29T02:00:00Z", (3, 1)),
            ("from=2025-05-28T13:00:00Z&to=2025-05-28T15:00:00Z", (1, 3)),
            ("from=2025-06-01&to=2025-06-30", (0, None)),
        ):
            with self.subTest(window=window):
                self.assertEqual(answers(window), dict.fromkeys(answers(window), expected))
        narrow = "from=2025-05-28T13:00:00Z&to=2025-05-28T15:00:00Z"
        # WHY: an evidence row another condition leaves out is not counted, whichever part of the listing applies it.
        for query in ("kind=browser&artifact_type=sample", "kind=browser&path_contains=a.db", "kind=browser&q=a.db"):
            for page in (self.call("artifacts", f"limit=50&{query}&{narrow}"), sorted_page(f"{query}&{narrow}")):
                self.assertEqual(page["artifacts"]["browser"]["pagination"]["time_undecided_rows"], 2, query)
        for query in ("family=sample", "q=a.db"):
            self.assertEqual(self.call("timeline", f"limit=50&{query}&{narrow}")["pagination"]["time_undecided_rows"], 2, query)
        self.assertEqual(self.call("timeline-histogram", narrow)["time_undecided_rows"], 3)
        page = self.call("artifacts", "limit=1&artifact_type=sample&artifact_type=other&from=2025-05-28&to=2025-05-29T02:00:00Z")["cross_kind"]
        seen = page["returned"]
        while page["has_more"]:
            page = self.call("artifacts", f"limit=1&artifact_type=sample&artifact_type=other&from=2025-05-28&to=2025-05-29T02:00:00Z&after={quote(page['next_after'])}")["cross_kind"]
            seen += page["returned"]
        self.assertEqual((seen, page["matched"], page["time_undecided_rows"]), (3, 3, 1))
        chosen = self.client.post(f"/api/runs/{self.run_id}/actions/select", json={"selection": {"timeline": {"from": "2025-05-28T13:00:00Z", "to": "2025-05-28T15:00:00Z"}}}).json()
        self.assertEqual((chosen["total"], chosen["time_undecided_rows"]), (1, 3))
        # WHY: evidence rows inside the payload itself are scanned at every request and not kept as a list of matches.
        inline = {key: value for key, value in payload.items() if key not in ("records_path", "records_file")}
        self.artifact_paths["browser"].write_text(json.dumps({**inline, "artifacts": rows, "record_count": 4, "summary": {}}), encoding="utf-8")
        page = self.call("artifacts", f"limit=50&kind=browser&{narrow}")["artifacts"]["browser"]["pagination"]
        self.assertEqual((page["matched"], page["time_undecided_rows"]), (1, 3))

    def test_grid_page_supplies_the_histogram_membership_of_its_rows(self) -> None:
        self.write_timeline([
            {"summary": "other", "timestamp": "2025-01-01T00:00:00Z"},
            {"summary": "needle", "timestamp": "2025-01-01T00:04:59.9999999Z", "coverage": "partial"},
            {"summary": "other", "timestamp": "2025-01-01T00:05:00Z", "coverage": "partial"},
            {"timestamp": "2025-01-01", "timezone": "local-unknown", "coverage": "partial"},
            {"timestamp": "invalid", "coverage": "partial"},
            {"timestamp": "1601-01-01", "coverage": "partial"},
        ])
        grid = self.call("timeline", "limit=50&partial=1&histogram_rows=1")
        self.assertEqual([row["record_index"] for row in grid["events"]], [1, 2, 3, 4, 5])
        facts = grid["histogram_rows"]
        self.assertEqual([fact["time"] for fact in facts], [
            1735689899, 1735689900, "unconfirmed", "unparsed", "out_of_range",
        ])
        self.assertTrue(all(fact["partial"] for fact in facts))
        chart = self.call("timeline-histogram", "partial=1")
        self.assertEqual([b["count"] for b in chart["buckets"] if b["count"]], [1, 1])
        matched = [fact["time"] for row, fact in zip(grid["events"], facts, strict=True)
                   if row.get("summary") == "needle"]
        self.assertEqual(matched, [1735689899])
        self.assertNotIn("histogram_rows", self.call("timeline", "limit=1"))

    def test_explicit_histogram_bounds_include_legacy_years_and_the_last_tick(self) -> None:
        self.write_timeline([
            {"timestamp": "0001-01-01T00:00:00Z"},
            {"timestamp": "1969-12-31T23:59:59.9999999Z"},
            {"timestamp": "1970-01-01T00:00:00Z"},
            {"timestamp": "9999-12-31T23:59:59.9999999Z"},
        ])
        self.assertEqual(self.call("timeline-histogram", "")["out_of_range_count"], 4)
        expected = [
            ("from=0001-01-01&to=0001-01-01", ["0001-01-01T00:00:00"]),
            ("from=1969-12-31&to=1970-01-01", ["1969-12-31T23:55:00", "1970-01-01T00:00:00"]),
            ("from=9999-12-31&to=9999-12-31", ["9999-12-31T23:55:00"]),
        ]
        for query, starts in expected:
            chart = self.call("timeline-histogram", query)
            self.assertEqual(chart["parsed_events"], self.call("timeline", f"limit=50&{query}")["matched"])
            self.assertEqual([b["start"][:19] for b in chart["buckets"] if b["count"]], starts)
        self.assertEqual(chart["range_end"], "+010000-01-01T00:00:00+00:00")

    def test_histogram_discloses_input_cuts_separately_from_event_counts(self) -> None:
        path = self.run_dir / "timeline.json"
        path.write_text(json.dumps({
            **TIMELINE, "inputs_partial": True, "partial_kinds": ["interrupted"], "summary": {"input_row_truncation": {
                "scanned": {"scan_coverage": {"unscanned": 3}},
                "limited": {"rows_with_truncation": 2},
                "preview": {"preview_only_rows": 5},
            }},
        }), encoding="utf-8")
        chart = self.call("timeline-histogram", "partial=1")
        self.assertTrue(chart["inputs_partial"])
        self.assertEqual(chart["partial_input_kinds"], ["interrupted", "limited", "scanned"])
        self.assertEqual((chart["total_events"], chart["matched_events"], chart["partial_events"]), (4, 1, 1))
        self.assertEqual(chart["parsed_events"], self.call("timeline", "limit=50&partial=1")["matched"])

    # --- review fixes (r4 V3 adversarial review) -------------------------------------------

    def append_records(self, kind: str, rows: list[dict[str, object]]) -> None:
        """Append rows to a JSONL artifact kind (the output cache keys on size/mtime)."""
        records = self.run_dir / f"{kind}.jsonl"
        with records.open("a", encoding="utf-8") as handle:
            handle.writelines(json.dumps(row) + "\n" for row in rows)
        payload_path = self.artifact_paths[kind]
        payload = json.loads(payload_path.read_text(encoding="utf-8"))
        payload["record_count"] = int(payload["record_count"]) + len(rows)
        payload_path.write_text(json.dumps(payload), encoding="utf-8")
        artifact_sort.SORT_INDEX_CACHE.clear()

    def write_timeline(self, events: list[dict[str, object]]) -> None:
        (self.run_dir / "timeline.json").write_text(json.dumps({"events": events}), encoding="utf-8")

    def sorted_kind(self, query: str) -> dict[str, object]:
        deadline = time.monotonic() + 10
        while True:
            page = self.call("artifacts", query)["artifacts"]["eventlog"]
            if page.get("sort", {}).get("status") != "building" or time.monotonic() > deadline:
                return page
            time.sleep(0.05)

    def test_tz_directories_are_korean_422(self) -> None:
        # "Asia" / "America" are tzdata directories: ZoneInfo raised PermissionError /
        # IsADirectoryError (a 500) before.
        for name in ("Asia", "America", "Asia%2F", "Etc"):
            self.korean_422("artifacts", f"limit=10&offhours=1&tz={name}", "tz")
            self.korean_422("timeline", f"limit=10&offhours=1&tz={name}", "tz")
            self.korean_422("files", f"limit=10&offhours=1&tz={name}", "tz")

    def test_extreme_row_times_never_500(self) -> None:
        self.append_records(
            "eventlog",
            [
                event("0001-01-01T00:00:00Z", "System"),  # 6
                event("9999-12-31T23:30:00Z", "System"),  # 7
                {"artifact_type": "eventlog-event", "path": "C:/x/System.evtx", "details": {"channel": "System", "timestamp": 253402300799}},  # 8
            ],
        )
        for query in ("offhours=1&tz=-05:00", "offhours=1&tz=%2B09:00", "weekday=fri&tz=%2B14:00", "hours=0-1&tz=-14:00"):
            self.kind_indices(query)
            self.cross(query)
            self.sorted_kind(f"kind=eventlog&limit=50&sort=timestamp&{query}")
        # In UTC year 1 (a Monday 00:00) and 9999-12-31 (a Friday 23:xx) are representable.
        self.assertEqual(self.kind_indices("weekday=mon&hours=0-1&tz=UTC"), [6])
        self.assertEqual(self.kind_indices("weekday=fri&hours=23-24&tz=UTC"), [7, 8])
        # Shifted past year 1 / 9999 by the zone: the row does not match (no 500).
        self.assertEqual(self.kind_indices("weekday=sun&tz=-05:00"), [0])  # Mon 01:00Z = Sun 20:00 local
        self.assertEqual(self.kind_indices("weekday=sat&tz=%2B09:00"), [2])
        self.write_timeline(
            [
                {"timestamp": "0001-01-01T00:00:00Z", "source": "artifacts", "event_type": "y1", "path": "C:/x", "details": {}},
                {"timestamp": "9999-12-31T23:30:00Z", "source": "artifacts", "event_type": "y9", "path": "C:/x", "details": {}},
                {"timestamp": 253402300799, "source": "artifacts", "event_type": "epoch", "path": "C:/x", "details": {}},
            ]
        )
        # +09:00: y1 is Mon 09:00 local (업무 시간); 9999 rows cannot be shifted (no match).
        self.assertEqual(self.call("timeline", "limit=50&offhours=1&tz=%2B09:00")["events"], [])
        # -05:00: year 1 cannot be shifted (no match); 9999-12-31 23:30Z is Fri 18:30 local (업무 외).
        western = self.call("timeline", "limit=50&offhours=1&tz=-05:00")["events"]
        self.assertEqual([event["event_type"] for event in western], ["y9", "epoch"])
        utc = self.call("timeline", "limit=50&weekday=fri&tz=UTC")["events"]
        self.assertEqual([event["event_type"] for event in utc], ["y9", "epoch"])

    def test_to_covers_its_unit_and_weekday_names(self) -> None:
        # Date-only to = the whole day (in tz); event 3 is 2025-05-27T23:30Z.
        self.assertEqual(self.kind_indices("from=2025-05-26&to=2025-05-27"), [0, 1, 3])
        self.assertEqual(self.kind_indices("from=2025-05-26&to=2025-05-27&tz=%2B09:00"), [0, 1])
        # Minute / second precision covers the whole minute / second; a fraction is exact.
        self.assertEqual(self.kind_indices("to=2025-05-26T10:30Z"), [0, 1])
        self.assertEqual(self.kind_indices("to=2025-05-26T10:29:59Z"), [0])
        self.assertEqual(self.kind_indices("to=2025-05-26T10:30:00.000Z"), [0, 1])
        self.assertEqual(self.kind_indices("to=2025-05-26T10:29:59.999Z"), [0])
        self.assertEqual(self.kind_indices("to=2025-05-26T10Z"), [0, 1])
        conditions = self.call("artifacts", "kind=eventlog&limit=5&to=2025-05-27")["artifacts"]["eventlog"]["pagination"]["conditions"]
        self.assertEqual(conditions["to_exclusive"], "2025-05-28T00:00:00+00:00")
        self.assertEqual(self.kind_indices("weekday=Saturday&tz=Asia/Seoul"), [2])
        self.korean_422("artifacts", "limit=10&weekday=monkey", "weekday")
        self.korean_422("artifacts", "limit=10&weekday=sa", "weekday")
        self.korean_422("artifacts", "limit=10&offhours=1&tz=%2B14:30", "tz")
        self.korean_422("artifacts", "limit=10&offhours=1&tz=-14:01", "tz")
        self.assertEqual(self.call("artifacts", "kind=eventlog&limit=5&offhours=1&tz=-14:00")["artifacts"]["eventlog"]["pagination"]["conditions"]["tz"], "-14:00")

    def test_geo_half_open_antimeridian_and_other_listings(self) -> None:
        # Upper edges exclusive: c.jpg (35.1, 129.04) sits on the lower edge of one box, the
        # upper edge of the other.
        self.assertEqual(self.kind_indices("geo=35.1,129.04,36,130", kind="media-image"), [2])
        self.assertEqual(self.kind_indices("geo=30,120,35.1,129.04", kind="media-image"), [])
        self.assertEqual(self.kind_indices("geo=-90,-180,90,180", kind="media-image"), [0, 1, 2])
        # lon_min > lon_max crosses the antimeridian (170°E → 130°E the long way round).
        self.assertEqual(self.kind_indices("geo=30,170,40,127", kind="media-image"), [0, 1])
        self.korean_422("artifacts", "limit=10&geo=30,120,30,130", "geo")
        self.korean_422("artifacts", "limit=10&geo=30,120,40,120", "geo")
        self.korean_422("files", "limit=10&geo=30,120,40,130", "geo")
        self.korean_422("timeline", "limit=10&geo=30,120,40,130", "geo")

    def test_content_ignores_container_paths(self) -> None:
        self.append_records(
            "browser",
            [
                {"artifact_type": "browser-history", "path": r"C:\Users\a\Firefox\places.sqlite", "details": {"browser": "firefox", "url": "http://a"}},
                {"artifact_type": "browser-history", "path": r"C:\Users\a\Firefox\places.sqlite", "details": {"browser": "firefox", "source_path": r"C:\a\b.db"}},
            ],
        )
        self.assertEqual(self.kind_indices("content=database", kind="browser"), [])
        self.assertEqual(self.kind_indices("content=executable", kind="browser"), [3])

    def test_timeline_matches_are_cached_per_revision(self) -> None:
        MATCH_CACHE.clear()
        first = self.call("timeline", "limit=1&offset=0&from=2025-05-26T00:00:00Z")
        self.assertEqual(len(MATCH_CACHE), 1)
        second = self.call("timeline", "limit=1&offset=1&from=2025-05-26T00:00:00Z")
        self.assertEqual(len(MATCH_CACHE), 1)  # page 2 reused the matched positions
        self.assertEqual([first["events"][0]["record_index"], second["events"][0]["record_index"]], [0, 1])
        self.assertEqual((first["matched"], second["matched"]), (3, 3))
        # A rewritten timeline is a new revision (size / mtime in the key): no stale matches.
        self.write_timeline(TIMELINE["events"][:1])
        third = self.call("timeline", "limit=5&offset=0&from=2025-05-26T00:00:00Z")
        self.assertEqual(third["matched"], 1)

    def test_files_time_condition_without_acquisition_copies_skips_ntfs(self) -> None:
        with mock.patch("rapidtriage.api.app.routes_runs.files.ntfs_si_modified_resolver") as resolver:
            page = self.call("files", "limit=50&scope=inventory&from=2025-05-01T00:00:00Z")
            resolver.assert_not_called()
        self.assertEqual([row["name"] for row in page["inventory"]], ["a.exe"])
        with mock.patch("rapidtriage.api.app.routes_runs.files.ntfs_si_modified_resolver", return_value=None) as resolver:
            self.call("files", "limit=50&from=2025-05-01T00:00:00Z")
            resolver.assert_called_once()


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for API tests")
class FilesPathAndConditionTests(unittest.TestCase):
    """``path_prefix`` + ``recursive`` (파일 시스템 탐색기) AND-ed with time / weekday conditions."""

    def setUp(self) -> None:
        from tests.test_rapidtriage_explorers_api import ExplorersApiTests

        fixture = ExplorersApiTests("test_fs_tree_root_counts_and_special_nodes")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.client, self.run_id = fixture.client, fixture.run_id
        files_path = fixture.store.output_path(fixture.run_id, "files")
        payload = json.loads(files_path.read_text(encoding="utf-8"))
        for index, row in enumerate(payload["candidates"]):
            row["fs_modified_at"] = f"2025-05-{index + 1:02d}T12:00:00Z"
        files_path.write_text(json.dumps(payload), encoding="utf-8")
        fs_tree.clear_fs_index_cache()

    def rows(self, **query: str) -> tuple[list[int], int, dict[str, object]]:
        response = self.client.get(f"/api/runs/{self.run_id}/files", params=query)
        self.assertEqual(response.status_code, 200, response.text)
        page = response.json()
        return [row["record_index"] for row in page["candidates"]], page["matched"], page["pagination"]

    def test_path_prefix_recursive_with_time_and_weekday(self) -> None:
        everything, total, _ = self.rows(path_prefix="Users", recursive="1", limit="50")
        self.assertGreaterEqual(total, 3)
        later, matched, pagination = self.rows(path_prefix="Users", recursive="1", limit="50", **{"from": "2025-05-03T00:00:00Z"})
        self.assertEqual(later, [index for index in everything if index >= 2])
        self.assertEqual(matched, len(later))
        self.assertEqual(pagination["conditions"]["from"], "2025-05-03T00:00:00+00:00")
        # Paging counts matches; record_index stays the position in the files list.
        paged, paged_matched, paged_pagination = self.rows(
            path_prefix="Users", recursive="1", limit="2", offset="1", **{"from": "2025-05-03T00:00:00Z"}
        )
        self.assertEqual(paged, later[1:3])
        self.assertEqual(paged_matched, matched)
        self.assertEqual(paged_pagination["has_more"], len(later) > 3)
        # 2025-05-03 is a Saturday (12:00Z = 21:00 KST): only that row.
        saturday, sat_matched, _ = self.rows(path_prefix="Users", recursive="1", limit="50", weekday="sat", tz="Asia/Seoul")
        self.assertEqual((saturday, sat_matched), ([2], 1))
        # Without recursive only the folder's direct rows remain.
        direct, _, _ = self.rows(path_prefix="Users", limit="50", **{"from": "2025-05-01T00:00:00Z"})
        self.assertTrue(set(direct) <= set(everything))


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for API tests")
class RowConditionUnitTests(unittest.TestCase):
    def test_row_reading_per_collection(self) -> None:
        self.assertEqual(row_reading({"details": {"time_created": "2025-01-01T00:00:00.1234567Z"}}, "artifacts")[0].year, 2025)
        self.assertIsNone(row_reading({"details": {"timestamp": {"x": 1}}}, "artifacts")[0])
        copy = {"modified_at": "2025-01-01T00:00:00Z", "modified_at_origin": "acquisition-copy"}
        self.assertIsNone(row_reading(copy, "files")[0])
        self.assertEqual(row_reading({**copy, "ntfs": {"si_modified_at": "2020-02-02T00:00:00Z"}}, "files")[0].year, 2020)
        self.assertEqual(row_reading({"fs_modified_at": "2019-01-01 10:00:00", **copy}, "files")[0].year, 2019)
        self.assertEqual(row_reading({"timestamp": 0}, "timeline")[0].year, 1970)

    def test_undetermined_wall_clock_skips_ranges_and_keeps_its_written_clock(self) -> None:
        def at(collection: str, stamp: str, zone: str) -> dict[str, object]:
            if collection == "timeline":
                return {"timestamp": stamp, "timezone": zone}
            return {"artifact_type": "av-detection-log", "details": {"timestamp": stamp, "timestamp_timezone": zone}}

        for collection in ("timeline", "artifacts"):
            wall = at(collection, "2025-03-01T10:00:00", "local-unknown")
            instant = at(collection, "2025-03-01T10:00:00Z", "UTC")

            def keeps(row: dict[str, object], collection: str = collection, **query: object) -> bool:
                conditions = parse_row_conditions(**query)
                assert conditions is not None
                return conditions.predicate(collection)(row)

            with self.subTest(collection=collection):
                day = {"time_from": "2025-03-01T00:00:00Z", "time_to": "2025-03-01T23:59:59Z"}
                self.assertTrue(keeps(instant, **day))
                self.assertFalse(keeps(wall, **day))
                self.assertFalse(keeps(wall, time_from="2025-03-01T10:00:00Z"))
                # WHY: 10:00Z is 19:00 at +09:00, while the offset-free timestamp was written as 10:00 in an unknown zone.
                self.assertFalse(keeps(instant, hours="09-12", tz="+09:00"))
                self.assertTrue(keeps(wall, hours="09-12", tz="+09:00"))
                self.assertFalse(keeps(wall, hours="09-12", tz="+09:00", **day))
                late = at(collection, "2025-03-01T23:30:00", "local-unknown")
                self.assertTrue(keeps(late, weekday=["sat"], tz="+09:00"))
                self.assertFalse(keeps(late, weekday=["sun"], tz="+09:00"))
                # WHY: a local label on text that carries its own UTC offset is still an instant.
                self.assertTrue(keeps(at(collection, "2025-03-01T10:00:00+00:00", "local-unknown"), **day))

    def test_partial_and_coordinates(self) -> None:
        self.assertTrue(row_is_partial({"details": {"decrypt_status": "candidate-keys-tried-sqlite-header-not-found"}}))
        self.assertFalse(row_is_partial({"details": {"decrypt_status": "success", "parse_status": "parsed"}}))
        self.assertTrue(row_is_partial({"details": {"coverage": {"status": "partial"}}}))
        self.assertTrue(row_is_partial({"artifact_type": "media-image-unreadable"}))
        self.assertEqual(row_coordinates({"details": {"latitude": "37.5", "longitude": "127"}}), (37.5, 127.0))
        self.assertIsNone(row_coordinates({"details": {"gps_latitude": 91, "gps_longitude": 0}}))
        self.assertEqual(row_content_types({"artifact_type": "email-message", "details": {}}, "artifacts"), {"mail"})

    def test_tz_load_failures_are_korean_value_errors(self) -> None:
        for error in (PermissionError("denied"), IsADirectoryError("dir"), UnicodeDecodeError("utf-8", b"x", 0, 1, "bad"), OSError("no tzdata")):
            with mock.patch("zoneinfo.ZoneInfo", side_effect=error):
                with self.assertRaises(ValueError) as caught:
                    parse_tz("Asia/Seoul")
            self.assertIn("±HH:MM", str(caught.exception))
        self.assertEqual(parse_tz("+14:00")[1], "+14:00")
        for bad in ("+14:59", "-15:00", "+09:60"):
            with self.assertRaises(ValueError):
                parse_tz(bad)

    def test_partial_classification(self) -> None:
        def partial(**details: object) -> bool:
            return row_is_partial({"details": details})

        # Display caps of values the parser read completely.
        self.assertFalse(partial(message_text_truncated=True))
        self.assertFalse(partial(value_truncated=True))
        self.assertFalse(partial(event_data_truncated=True, event_message_truncated=True))
        # Read / scan caps.
        self.assertTrue(partial(scan_truncated=True))
        self.assertTrue(partial(truncated=True))
        self.assertTrue(partial(cache_body_truncated=True))
        # Whole-word statuses, negation aware.
        self.assertFalse(partial(parse_status="parsed-no-errors"))
        self.assertFalse(partial(parse_status="parsed"))
        self.assertFalse(partial(parse_status="errorless"))
        self.assertTrue(partial(parse_status="unrecognized"))
        self.assertTrue(partial(parse_status="header-unrecognized"))
        self.assertTrue(partial(parse_status="numeric-out-of-range"))
        self.assertTrue(partial(parse_status="not-parsed"))
        self.assertTrue(partial(parse_status="bytes-not-decoded"))
        self.assertTrue(partial(parse_status="truncated-item"))
        self.assertTrue(partial(parse_status="too_large"))
        self.assertFalse(partial(decrypt_status="unknown"))
        self.assertTrue(partial(decrypt_status="key-not-found"))

    def test_content_types_by_path_owner(self) -> None:
        self.assertEqual(row_content_types({"artifact_type": "browser-history", "path": r"C:\x\places.sqlite", "details": {}}, "artifacts"), set())
        self.assertEqual(row_content_types({"artifact_type": "kakaotalk-message", "path": r"C:\x\chatLogs_1.edb", "details": {}}, "artifacts"), set())
        self.assertEqual(
            row_content_types({"artifact_type": "registry-run", "path": r"C:\x\NTUSER.DAT", "details": {"source_path": r"C:\x\a.db"}}, "artifacts"),
            set(),
        )
        self.assertEqual(row_content_types({"artifact_type": "file", "path": r"C:\x\a.pdf", "details": {}}, "artifacts"), {"document"})
        self.assertEqual(row_content_types({"artifact_type": "email-attachment", "path": r"C:\x\a.zip", "details": {}}, "artifacts"), {"archive", "mail"})
        self.assertEqual(row_content_types({"artifact_type": "recent-shortcut", "path": r"C:\x\a.lnk", "details": {"target_path": r"C:\a.mp3"}}, "artifacts"), {"audio"})
        for source in ("files", "docs"):
            self.assertEqual(row_content_types({"source": source, "path": "work.PDF"}, "timeline"), {"document"})
            self.assertEqual(row_content_types({"source": source, "path": "work", "details": {"extension": ".JPG"}}, "timeline"), {"image"})
        self.assertEqual(row_content_types({"source": "artifacts", "path": "places.sqlite"}, "timeline"), set())
        self.assertEqual(row_content_types({"path": r"C:\x\a.pdf", "details": {"artifact_type": "file"}}, "timeline"), set())

    def test_row_reading_falls_through_and_resolves_ntfs(self) -> None:
        row = {"details": {"timestamp": "not a time", "time_created": "2025-01-02T00:00:00Z"}}
        self.assertEqual(row_reading(row, "artifacts"), (dt.datetime(2025, 1, 2, tzinfo=dt.timezone.utc), False))
        copy = {"path": "C:/x/a.zip", "modified_at": "2025-01-01T00:00:00Z", "modified_at_origin": "acquisition-copy"}
        self.assertEqual(row_reading(copy, "files", lambda _row: "2020-03-03T00:00:00Z")[0].year, 2020)
        self.assertIsNone(row_reading(copy, "files", lambda _row: None)[0])
        # Naive row text is UTC, whatever tz says.
        conditions = parse_row_conditions(hours="9-10", tz="Asia/Seoul")
        self.assertFalse(conditions.matches({"timestamp": "2025-05-30T09:30:00"}, "timeline"))
        self.assertTrue(conditions.matches({"timestamp": "2025-05-30T00:30:00"}, "timeline"))

    def test_geo_box_edges(self) -> None:
        self.assertTrue(in_geo_box((10, 10), (10, 10, 20, 20)))
        self.assertFalse(in_geo_box((20, 15), (10, 10, 20, 20)))
        self.assertFalse(in_geo_box((15, 20), (10, 10, 20, 20)))
        self.assertTrue(in_geo_box((90, 180), (80, 170, 90, 180)))
        self.assertTrue(in_geo_box((0, 175), (-10, 170, 10, -170)))
        self.assertTrue(in_geo_box((0, -175), (-10, 170, 10, -170)))
        self.assertFalse(in_geo_box((0, 0), (-10, 170, 10, -170)))

    def test_matched_index_cache_is_bounded(self) -> None:
        cache = MatchedIndexCache(max_entries=2, max_indices=5)
        calls: list[str] = []

        def compute(name: str, count: int):
            return lambda: calls.append(name) or range(count)

        self.assertEqual(list(cache.get_or_compute(("a",), compute("a", 2))), [0, 1])
        cache.get_or_compute(("a",), compute("a", 2))
        self.assertEqual(calls, ["a"])
        cache.get_or_compute(("b",), compute("b", 2))
        cache.get_or_compute(("c",), compute("c", 2))
        self.assertEqual(len(cache), 2)  # "a" evicted (entries)
        cache.get_or_compute(("d",), compute("d", 4))
        self.assertEqual(len(cache), 1)  # total indices bound
        cache.get_or_compute(("big",), compute("big", 9))
        self.assertEqual(len(cache), 1)  # too big to keep
        cache.get_or_compute(None, compute("none", 1))
        self.assertEqual(calls, ["a", "b", "c", "d", "big", "none"])

    def test_parse_returns_none_without_conditions(self) -> None:
        self.assertIsNone(parse_row_conditions(tz="Asia/Seoul"))
        conditions = parse_row_conditions(offhours=True, tz="+09:00")
        self.assertIsNotNone(conditions)
        self.assertEqual(conditions.describe(), {"tz": "+09:00", "offhours": True})


if __name__ == "__main__":
    unittest.main()

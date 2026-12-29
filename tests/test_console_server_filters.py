"""Server-side type and quick text filters across run list endpoints (console gap #1)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from rapidtriage.api.app import artifact_sort, create_app, tree
from rapidtriage.api.app.text_filter import parse_text_query, row_matches_text
from rapidtriage.core.jobs import RunJobStore
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "server-filters-test-token"


class ServerFilterApiTests(unittest.TestCase):
    def setUp(self) -> None:
        artifact_sort.SORT_INDEX_CACHE.clear()
        tree._FACET_CACHE.clear()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.run_dir = run_dir = base / "run"
        run_dir.mkdir()

        event_rows = [
            {
                "artifact_type": "eventlog-event",
                "path": rf"C:\Windows\Logs\Security-{i}.evtx",
                "details": {
                    "event_id": "4624" if i != 9 else "1102",
                    "channel": "Security",
                    "message": f"synthetic log entry {i}" + (" needle-alpha beta" if i == 9 else ""),
                    "timestamp": f"2025-05-26T00:00:{i:02d}Z",
                },
            }
            for i in range(12)
        ]
        ev_jsonl = run_dir / "eventlog.jsonl"
        ev_jsonl.write_text("\n".join(json.dumps(r) for r in event_rows) + "\n", encoding="utf-8")
        ev_payload = {
            "record_count": len(event_rows),
            "records_path": str(ev_jsonl),
            "artifacts": [],
            "summary": {"artifact_count": len(event_rows), "artifact_type_counts": {"eventlog-event": len(event_rows)}},
        }
        ev_path = run_dir / "rapidtriage-artifacts-eventlog.json"
        ev_path.write_text(json.dumps(ev_payload), encoding="utf-8")

        browser_rows = [
            {
                "artifact_type": "browser-download" if i == 8 else "browser-history",
                "path": r"C:\Users\synth\History",
                "details": {"url": f"https://example.invalid/item-{i}", "title": f"title {i}"},
            }
            for i in range(10)
        ]
        br_path = run_dir / "rapidtriage-artifacts-browser.json"
        br_path.write_text(
            json.dumps(
                {
                    "record_count": len(browser_rows),
                    "artifacts": browser_rows,
                    "summary": {
                        "artifact_count": len(browser_rows),
                        "artifact_type_counts": {"browser-history": 9, "browser-download": 1},
                    },
                }
            ),
            encoding="utf-8",
        )

        files_payload = {
            "candidates": [
                {
                    "path": rf"C:\Users\synth\file-{i:02d}.{'pdf' if i == 9 else 'txt'}",
                    "name": f"file-{i:02d}.{'pdf' if i == 9 else 'txt'}",
                    "extension": ".pdf" if i == 9 else ".txt",
                    "categories": ["documents"],
                    "size": 100 + i,
                    "modified_at": f"2025-05-26T00:00:{i:02d}Z",
                }
                for i in range(12)
            ],
            "inventory": [],
        }
        files_path = run_dir / "rapidtriage-files.json"
        files_path.write_text(json.dumps(files_payload), encoding="utf-8")

        timeline_payload = {
            "events": [
                {
                    "timestamp": f"2025-05-26T00:00:{i:02d}Z",
                    "source": "artifacts",
                    "event_type": "eventlog-audit-log-cleared" if i == 10 else "file-modified",
                    "path": rf"C:\Users\synth\ev-{i}.dat",
                    "summary": f"synthetic summary {i}" + (" deep-marker" if i == 10 else ""),
                    "details": {"kind": "eventlog" if i == 10 else "files"},
                }
                for i in range(12)
            ]
        }
        timeline_path = run_dir / "rapidtriage-timeline.json"
        timeline_path.write_text(json.dumps(timeline_payload), encoding="utf-8")

        docs_payload = {
            "candidates": [
                {
                    "path": rf"C:\Users\synth\doc-{i}.{'hwpx' if i == 10 else 'txt'}",
                    "kind": "hwpx" if i == 10 else "txt",
                    "matched": i == 10,
                    "matched_keywords": ["target-word"] if i == 10 else [],
                    "preview": f"doc preview {i}" + (" secret-memo" if i == 10 else ""),
                    "size": 200 + i,
                }
                for i in range(12)
            ],
            "results": [
                {
                    "path": r"C:\Users\synth\doc-10.hwpx",
                    "kind": "hwpx",
                    "matched": True,
                    "matched_keywords": ["target-word"],
                    "preview": "doc preview 10 secret-memo",
                    "size": 210,
                }
            ],
        }
        docs_path = run_dir / "rapidtriage-docs.json"
        docs_path.write_text(json.dumps(docs_payload), encoding="utf-8")

        indicators_payload = {
            "indicators": [
                {
                    "type": "ipv4" if i == 9 else "domain",
                    "value": f"198.51.100.{i}" if i == 9 else f"host-{i}.example.invalid",
                    "count": i + 1,
                    "classification": "suspicious" if i == 9 else "normal",
                    "risk_flags": ["synthetic-flag"] if i == 9 else [],
                    "sources": [{"path": rf"C:\Users\synth\src-{i}.log"}],
                }
                for i in range(12)
            ]
        }
        indicators_path = run_dir / "rapidtriage-indicators.json"
        indicators_path.write_text(json.dumps(indicators_payload), encoding="utf-8")

        analysis_dir = run_dir / "analyses" / "an-1"
        analysis_dir.mkdir(parents=True)
        analysis_rows = [
            {
                "artifact_type": "ntfs-usn-row" if i == 9 else "ntfs-mft-row",
                "path": rf"\Users\synth\item-{i}.bin",
                "details": {"source": "usn" if i == 9 else "mft", "name": f"item-{i}.bin", "note": "tail-hit" if i == 9 else "plain"},
            }
            for i in range(12)
        ]
        (analysis_dir / "rows.jsonl").write_text("\n".join(json.dumps(r) for r in analysis_rows) + "\n", encoding="utf-8")
        (analysis_dir / "analysis.json").write_text(
            json.dumps(
                {
                    "analysis_id": "an-1",
                    "kind": "ntfs-meta",
                    "status": "completed",
                    "row_count": len(analysis_rows),
                }
            ),
            encoding="utf-8",
        )

        summary_path = run_dir / "rapidtriage-run-summary.json"
        summary_path.write_text(
            json.dumps(
                {
                    "profile_version": "rapidtriage-run-summary-v1",
                    "mode": "triage",
                    "root": str(base / "evidence"),
                    "output_dir": str(run_dir),
                    "source": {"type": "directory", "analysis_root": str(base / "evidence")},
                    "outputs": {
                        "summary": str(summary_path),
                        "artifacts_eventlog": str(ev_path),
                        "artifacts_browser": str(br_path),
                        "files": str(files_path),
                        "timeline": str(timeline_path),
                        "docs": str(docs_path),
                        "indicators": str(indicators_path),
                    },
                }
            ),
            encoding="utf-8",
        )

        store = RunJobStore()
        self.run_id = store.import_completed_run(run_dir).run_id
        app = create_app(store, auth_token=TOKEN)
        self.client = TestClient(app, headers={"X-RapidTriage-Token": TOKEN})
        self.url = f"/api/runs/{self.run_id}"

    def test_artifacts_quick_filter_searches_details_across_pages_and_kinds(self) -> None:
        resp = self.client.get(f"{self.url}/artifacts?kind=eventlog&limit=2&q=needle-alpha+beta")
        self.assertEqual(resp.status_code, 200, resp.text)
        page = resp.json()["artifacts"]["eventlog"]
        self.assertEqual(page["matched"], 1)
        self.assertEqual([r["record_index"] for r in page["artifacts"]], [9])

        cross = self.client.get(f"{self.url}/artifacts?limit=2&q=item-8")
        self.assertEqual(cross.status_code, 200, cross.text)
        body = cross.json()
        self.assertEqual(body["cross_kind"]["matched"], 1)
        self.assertEqual(body["cross_kind"]["order"], [["browser", 8]])

    def test_a_value_of_a_grid_column_read_from_a_nested_field_is_found(self) -> None:
        for collection in ("artifacts", "analysis"):
            row = {
                "artifact_type": "linux-journal-entry",
                "details": {"fields": {"MESSAGE": "세션 열림 for kim", "_COMM": "sshd"}, "event_data": {"ClientAddress": "198.51.100.7"}, "review": {"note": "숨은값"}},
            }
            for text, expected in (("세션", True), ("sshd", True), ("198.51.100.7", True), ("숨은값", False)):
                with self.subTest(collection=collection, text=text):
                    self.assertEqual(row_matches_text(row, parse_text_query(text) or (), collection=collection), expected)

    def test_quick_filter_finds_a_mail_by_its_title_and_by_an_attachment_that_was_not_read(self) -> None:
        mail = {
            "path": "C:/메일/보관.pst::item-0x134", "kind": "pst", "item_kind": "message", "title": "이사회안건", "preview": "본문 테스트",
            "matched": True, "attachments_not_indexed": [{"name": "특별예산.pdf", "status": "unsupported"}],
        }
        hit = {key: value for key, value in mail.items() if key != "attachments_not_indexed"}
        payload = {"candidates": [{"path": "C:/다른.pdf", "kind": "pdf", "matched": False}, mail], "results": [hit]}
        (self.run_dir / "rapidtriage-docs.json").write_text(json.dumps(payload), encoding="utf-8")
        for text, found in (("이사회안건", 1), ("이사회안건 본문", 1), ("특별예산", 1), ("unsupported", 0), ("없는말", 0)):
            for view in ({"all": 1, "order": "documents-first"}, {}):
                with self.subTest(text=text, view=view):
                    page = self.client.get(f"{self.url}/docs", params={**view, "q": text}).json()
                    self.assertEqual(page["matched"], found)

    def test_equivalent_extensions_keep_both_original_paths(self) -> None:
        import unicodedata

        paths = ["자료.한글", unicodedata.normalize("NFD", "자료.한글")]
        rows = [{"path": paths[0]}, {"path": paths[1], "extension": paths[1].split(".")[1]}]
        (self.run_dir / "rapidtriage-files.json").write_text(json.dumps({"candidates": rows}), encoding="utf-8")
        for path in paths:
            page = self.client.get(f"{self.url}/files", params={"extension": path.split(".")[1]}).json()
            self.assertEqual([row["path"] for row in page["candidates"]], paths)

    def test_files_server_type_extension_and_quick_filter(self) -> None:
        by_ext = self.client.get(f"{self.url}/files?limit=2&extension=pdf")
        self.assertEqual(by_ext.status_code, 200, by_ext.text)
        data = by_ext.json()
        self.assertEqual(data["matched"], 1)
        self.assertEqual([r["record_index"] for r in data["candidates"]], [9])

        by_q = self.client.get(f"{self.url}/files?limit=2&q=file-09+pdf")
        self.assertEqual(by_q.status_code, 200, by_q.text)
        self.assertEqual(by_q.json()["matched"], 1)
        self.assertEqual([r["record_index"] for r in by_q.json()["candidates"]], [9])

    def test_timeline_server_event_type_and_quick_filter(self) -> None:
        by_type = self.client.get(f"{self.url}/timeline?limit=2&event_type=eventlog-audit-log-cleared")
        self.assertEqual(by_type.status_code, 200, by_type.text)
        self.assertEqual(by_type.json()["matched"], 1)
        self.assertEqual([r["record_index"] for r in by_type.json()["events"]], [10])

        by_q = self.client.get(f"{self.url}/timeline?limit=2&q=deep-marker")
        self.assertEqual(by_q.status_code, 200, by_q.text)
        self.assertEqual(by_q.json()["matched"], 1)
        self.assertEqual([r["record_index"] for r in by_q.json()["events"]], [10])

    def test_docs_server_kind_and_quick_filter(self) -> None:
        by_kind = self.client.get(f"{self.url}/docs?all=1&limit=2&kind=hwpx")
        self.assertEqual(by_kind.status_code, 200, by_kind.text)
        self.assertEqual(by_kind.json()["matched"], 1)
        self.assertEqual([r["record_index"] for r in by_kind.json()["candidates"]], [10])

        by_q = self.client.get(f"{self.url}/docs?all=1&limit=2&q=secret-memo")
        self.assertEqual(by_q.status_code, 200, by_q.text)
        self.assertEqual(by_q.json()["matched"], 1)
        self.assertEqual([r["record_index"] for r in by_q.json()["candidates"]], [10])

    def test_indicators_server_type_and_quick_filter(self) -> None:
        by_type = self.client.get(f"{self.url}/indicators?limit=2&type=ipv4")
        self.assertEqual(by_type.status_code, 200, by_type.text)
        self.assertEqual(by_type.json()["matched"], 1)
        self.assertEqual([r["record_index"] for r in by_type.json()["indicators"]], [9])

        by_q = self.client.get(f"{self.url}/indicators?limit=2&q=198.51.100.9")
        self.assertEqual(by_q.status_code, 200, by_q.text)
        self.assertEqual(by_q.json()["matched"], 1)
        self.assertEqual([r["record_index"] for r in by_q.json()["indicators"]], [9])

    def test_analysis_rows_server_artifact_type_and_quick_filter(self) -> None:
        by_type = self.client.get(f"{self.url}/analyses/an-1/rows?limit=2&artifact_type=ntfs-usn-row")
        self.assertEqual(by_type.status_code, 200, by_type.text)
        self.assertEqual(by_type.json()["matched"], 1)
        self.assertEqual([r["record_index"] for r in by_type.json()["rows"]], [9])

        by_q = self.client.get(f"{self.url}/analyses/an-1/rows?limit=2&q=tail-hit")
        self.assertEqual(by_q.status_code, 200, by_q.text)
        self.assertEqual(by_q.json()["matched"], 1)
        self.assertEqual([r["record_index"] for r in by_q.json()["rows"]], [9])

    def test_invalid_quick_filter_returns_korean_422_and_limit_zero_422(self) -> None:
        bad = self.client.get(f"{self.url}/files?limit=2&q=bad%00text")
        self.assertEqual(bad.status_code, 422, bad.text)
        zero = self.client.get(f"{self.url}/files?limit=0&q=file")
        self.assertEqual(zero.status_code, 422, zero.text)


if __name__ == "__main__":
    unittest.main()

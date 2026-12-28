"""``sort=timestamp`` over several kinds: one time order, and only the rows of the asked page are read."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from rapidtriage.api.app import artifact_sort, artifact_sort_merged, create_app
from rapidtriage.core.jobs import RunJobStore
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir


def row(kind: str, subject: str, **details: str) -> dict[str, object]:
    return {"artifact_type": kind, "path": f"{subject}.eml", "details": {"subject": subject, **details}}


EMAIL = [
    row("email-message", "c", sent_at="2026-01-03T09:00:00+09:00"),
    row("email-attachment", "x", sent_at="2026-01-01T00:00:00Z"),
    row("email-message", "a", sent_at="2026-01-01T00:00:00Z"),
    row("email-message", "undated"),
]
CLOUD = [row("cloud-mail", "d", timestamp="2026-01-04T00:00:00Z"), row("cloud-mail", "b", timestamp="2026-01-02T00:00:00Z")]


class MergedSortTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        artifact_sort.SORT_INDEX_CACHE.clear()
        run_dir = self.run_dir = Path(folder.name).resolve() / "run"
        run_dir.mkdir()
        outputs: dict[str, str] = {}
        for kind, rows in (("email", EMAIL), ("cloud-export", CLOUD), ("browser", None)):
            records = run_dir / f"{kind}.jsonl"
            payload: dict[str, object] = {"artifacts": [row("history", "h")]}
            if rows is not None:
                records.write_text("".join(json.dumps(item) + "\n" for item in rows), encoding="utf-8")
                payload = {"records_path": str(records), "record_count": len(rows), "artifacts": []}
            output = run_dir / f"artifacts_{kind}.json"
            output.write_text(json.dumps(payload), encoding="utf-8")
            outputs[f"artifacts_{kind}"] = str(output)
        summary = run_dir / "rapidtriage-run-summary.json"
        fields = {"profile_version": "rapidtriage-run-summary-v1", "mode": "fraud", "root": folder.name, "output_dir": str(run_dir)}
        summary.write_text(json.dumps({**fields, "outputs": {**outputs, "summary": str(summary)}}), encoding="utf-8")
        store = RunJobStore()
        run = store.import_completed_run(run_dir).run_id
        self.url = f"/api/runs/{run}/artifacts"
        self.client = TestClient(create_app(store, auth_token="t"), headers={"X-RapidTriage-Token": "t"})

    def page(self, kinds: tuple[str, ...] = ("email", "cloud-export"), **params: object) -> dict:
        query = {"kind": list(kinds), "sort": "timestamp", "limit": 10, **params}
        for _attempt in range(200):
            body = self.client.get(self.url, params=query)
            self.assertEqual(body.status_code, 200, body.text)
            if body.json()["cross_kind"]["sort"]["status"] != "building":
                return body.json()
            time.sleep(0.02)
        self.fail("the time index was never ready")

    def subjects(self, body: dict) -> list[str]:
        rows = {(kind, item["record_index"]): item for kind, page in body["artifacts"].items() for item in page["artifacts"]}
        return [rows[kind, index]["details"]["subject"] for kind, index in body["cross_kind"]["order"]]

    def test_mails_of_two_kinds_come_in_one_time_order_with_undated_ones_last(self) -> None:
        types = {"artifact_type": ["email-message", "cloud-mail"]}
        body = self.page(**types)
        self.assertEqual(self.subjects(body), ["a", "b", "c", "d", "undated"])
        self.assertEqual((body["cross_kind"]["matched"], body["cross_kind"]["has_more"]), (5, False))
        self.assertEqual(self.subjects(self.page(order="desc", **types)), ["d", "c", "b", "a", "undated"])
        self.assertEqual(self.subjects(self.page()), ["x", "a", "b", "c", "d", "undated"])

    def test_a_page_reads_only_its_own_rows(self) -> None:
        self.page()
        reads: list[int] = []
        real = artifact_sort_merged.read_rows_at

        def counted(path, index, wanted, profiles):
            reads.extend(wanted)
            return real(path, index, wanted, profiles)

        with patch.object(artifact_sort_merged, "read_rows_at", counted):
            body = self.page(offset=2, limit=2)
        self.assertEqual(self.subjects(body), ["b", "c"])
        self.assertEqual((len(reads), body["cross_kind"]["next_offset"]), (2, 4))

    def test_rows_the_file_no_longer_gives_leave_the_count_open(self) -> None:
        records = self.run_dir / "email.jsonl"
        records.write_bytes(b"".join(records.read_bytes().splitlines(keepends=True)[:2]))
        first, last = self.page(limit=1), self.page(offset=1)
        for body in (first, last):
            self.assertEqual((body["cross_kind"]["matched"], body["cross_kind"]["unreadable_rows"]), (None, 2))
        self.assertEqual((first["cross_kind"]["has_more"], last["cross_kind"]["has_more"]), (True, False))
        self.assertEqual(self.subjects(last), ["b", "c", "d"])

    def test_missing_header_leaves_the_readable_kind_in_time_order(self) -> None:
        (self.run_dir / "artifacts_email.json").unlink()
        first, last = self.page(limit=1), self.page(offset=1)
        self.assertEqual(self.subjects(first) + self.subjects(last), ["b", "d"])
        for page in (first, last):
            self.assertEqual(page["cross_kind"]["missing_kinds"], ["email"])
            self.assertIsNone(page["cross_kind"]["matched"])
        self.assertTrue(first["cross_kind"]["has_more"])
        self.assertFalse(last["cross_kind"]["has_more"])

    def test_a_kind_that_cannot_be_sorted_is_named_and_the_rows_stay_listed(self) -> None:
        body = self.page(("email", "browser"))
        self.assertEqual(body["cross_kind"]["sort"]["status"], "unsupported")
        self.assertTrue(body["cross_kind"]["sort"]["reason"])
        self.assertEqual(len(body["cross_kind"]["order"]), 5)


if __name__ == "__main__":
    unittest.main()

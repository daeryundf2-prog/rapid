"""A disk image that is processed again, with decisions on its rows."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run.pipeline import run_triage_mode
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.fat_volume_gen import FatBuilder

TOKEN = "token-1234567890"
SKIPPED = ("messaging", "mobile", "media-docs", "cross-platform", "memory")
LIVE, GONE = "live.txt", "gone.txt"
TEXTS = {LIVE: b"live meeting note " * 40, GONE: b"deleted payment note " * 40}
IMAGE_TIME = 1_700_000_000_000_000_000


def stick(changed: str = "") -> bytes:
    volume = FatBuilder(16, 5000)
    for name, text in TEXTS.items():
        volume.add(volume.root, name, text.swapcase() if name == changed else text, deleted=name == GONE)
    volume.add(volume.root, "raw.bin", bytes(1000))
    return volume.image()


class ProcessedStickCase(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory(ignore_cleanup_errors=True)))
        self.folder = self.base / "out"
        self.image = self.base / "stick.dd"

    def write(self, changed: str = "") -> None:
        # WHY: evidence: the image keeps its size and file time whatever is in it.
        self.image.write_bytes(stick(changed))
        os.utime(self.image, ns=(IMAGE_TIME, IMAGE_TIME))

    def process(self, **options: object) -> None:
        run_triage_mode(self.image, mode=str(options.pop("mode", "fraud")), output_dir=self.folder, read_only=True, skip_groups=SKIPPED, **options)

    def open(self) -> tuple[TestClient, str, dict[str, str]]:
        store = RunJobStore()
        self.addCleanup(store._executor.shutdown)
        client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        self.addCleanup(client.close)
        run = client.post("/api/runs/import", json={"output_dir": str(self.folder)}).json()["run_id"]
        return client, run, client.post(f"/api/runs/{run}/case-db/ensure", json={}).json()

    def rows(self, name: str) -> list[dict[str, object]]:
        payload = json.loads((self.folder / f"rapidtriage-{name}.json").read_text(encoding="utf-8"))
        return payload["events" if name == "timeline" else "candidates"]

    def decide(self) -> set[str]:
        """A verdict and a bookmark for the report on every file, document and event; their notes."""
        client, run, case = self.open()
        notes = set()
        for name, member in (("files", "candidates"), ("docs", "candidates"), ("timeline", "events")):
            for number, _row in enumerate(self.rows(name)):
                pointer, note = f"/{member}/{number}", f"{name} {number}"
                answers = [
                    client.post("/api/case-db/review-batch", json={
                        "database": case["database"], "case_id": case["case_id"], "run_id": run, "status": "relevant", "note": note,
                        "include_in_report": True, "targets": [{"collection": name, "locator": pointer}],
                    }),
                    client.post(f"/api/runs/{run}/bookmarks", json={"source": name, "pointer": pointer, "bookmark_id": f"b {note}", "note": note, "include_in_report": True}),
                ]
                self.assertEqual([answer.status_code for answer in answers], [200, 200], [answer.text[:300] for answer in answers])
                notes.add(note)
        self.assertGreater(len(notes), 4)
        return notes

    def shown(self) -> tuple[set[str], set[str], dict[str, object]]:
        """Notes of the verdicts on the board, notes of what a submission carries, and the list of the others."""
        client, run, _case = self.open()
        marks = {mark["note"] for mark in client.get(f"/api/runs/{run}/review-map", params={"limit": 5000}).json()["marks"]}
        manifest = client.get(f"/api/runs/{run}/submission-manifest").json()
        self.assertEqual(manifest["skipped"], [])
        return marks, {item["note"] for item in manifest["items"]}, client.get(f"/api/runs/{run}/earlier-decisions").json()

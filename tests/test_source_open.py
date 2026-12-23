"""Search hits open their source, and paths outside the evidence stay refused."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.api.app.routes_runs import extract
from rapidtriage.cli import main
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.search_index.row_values import BuildContext
from rapidtriage.core.source_paths import (
    AmbiguousEvidencePathError,
    expand_evidence_path,
)
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir


class EvidencePathTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name).resolve()
        self.root = self.base / "ev"
        (self.root / "Users").mkdir(parents=True)
        (self.root / "Users" / "a.zip").write_bytes(b"PK")
        (self.base / "secret.txt").write_text("x", encoding="utf-8")

    def test_a_path_written_from_the_evidence_root_gets_its_root_back(self) -> None:
        full = str(self.root / "Users" / "a.zip")
        self.assertEqual(expand_evidence_path("\\Users\\a.zip", [self.root]), full)
        self.assertEqual(expand_evidence_path("/Users/a.zip::안/메모.txt", [self.root]), f"{full}::안/메모.txt")

    def test_other_paths_stay_as_they_are(self) -> None:
        for path in ("\\..\\secret.txt", "\\none.txt", "\\\\host\\share\\a.zip", "Users/a.zip", "\\", "", str(self.base / "secret.txt")):
            self.assertEqual(expand_evidence_path(path, [self.root]), path)

    def test_a_path_two_roots_hold_is_never_guessed(self) -> None:
        other = self.base / "stage"
        (other / "Users").mkdir(parents=True)
        (other / "Users" / "a.zip").write_bytes(b"other")
        with self.assertRaises(AmbiguousEvidencePathError):
            expand_evidence_path("\\Users\\a.zip", [self.root, other])

    def test_the_index_strips_a_root_only_at_a_folder_boundary(self) -> None:
        context = BuildContext(output_dir=self.base, roots=["c:\\ev"], domain_of=lambda *_: "", timeline={})
        self.assertEqual(context.evidence_path("C:\\EV\\a.txt"), "\\a.txt")
        self.assertEqual(context.evidence_path("C:\\ev-run\\a.txt"), "C:\\ev-run\\a.txt")


class RunSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.base = Path(folder.name).resolve()
        cls.root = cls.base / "ev"
        docs = cls.root / "C" / "Users" / "kim"
        docs.mkdir(parents=True)
        (docs / "메모.txt").write_text("비밀유지 메모", encoding="utf-8")
        (docs / "보고.eml").write_bytes("Subject: 보고\nFrom: kim@example.com\nTo: lee@example.com\nDate: Mon, 05 Jan 2026 09:30:00 +0900\n\n비밀유지 본문\n".encode())
        (cls.base / "secret.txt").write_text("비밀", encoding="utf-8")
        cls.out = cls.base / "ev-run"
        assert main(["run", str(cls.root), "--mode", "fraud", "--output-dir", str(cls.out)]) == 0
        cls.client = TestClient(
            create_app(RunJobStore(), auth_token="t", case_db_roots=[str(cls.base)]), headers={"X-RapidTriage-Token": "t"}
        )
        cls.addClassCleanup(cls.client.close)
        run = cls.client.post("/api/runs/import", json={"output_dir": str(cls.out)}).json()["run_id"]
        cls.url = f"/api/runs/{run}"
        cls.client.post(f"{cls.url}/search/index/build", json={})
        for _attempt in range(300):
            if cls.client.get(f"{cls.url}/search/index").json()["status"] == "ready":
                break
            time.sleep(0.1)
        cls.docs = docs

    def status(self, path: str) -> int:
        return self.client.get(f"{self.url}/source-preview", params={"path": path}).status_code

    def test_every_hit_opens_by_the_index_path_and_by_the_full_path(self) -> None:
        rows = self.client.post(f"{self.url}/search/query", json={"q": "비밀유지"}).json()["rows"]
        self.assertEqual({Path(row["path"]).name for row in rows}, {"메모.txt", "보고.eml"})
        for row in rows:
            self.assertTrue(row["path"].startswith("\\C\\") or row["path"].startswith("/C/"), row["path"])
            self.assertTrue(row["source_path"].startswith(str(self.docs)), row["source_path"])
            self.assertEqual((self.status(row["path"]), self.status(row["source_path"])), (200, 200), row["path"])

    def test_a_path_outside_the_evidence_stays_refused(self) -> None:
        for path in ("\\..\\secret.txt", "/../secret.txt", str(self.base / "secret.txt"), "\\C\\..\\..\\secret.txt", "\\\\host\\share\\x"):
            self.assertIn(self.status(path), (403, 404), path)
        self.assertEqual(self.status("\\rapidtriage-run-summary.json"), 404 if self.docs.drive else 403)

    def test_rows_of_a_search_can_be_extracted(self) -> None:
        for path, expected in (("\\C\\Users\\kim\\메모.txt", 200), ("\\..\\secret.txt", 403)):
            answer = self.client.post(f"{self.url}/extract", json={"rows": [{"path": path}]})
            self.assertEqual(answer.status_code, expected, answer.text)

    def test_two_extractions_of_one_moment_keep_their_own_record(self) -> None:
        moment = mock.Mock(wraps=extract.dt.datetime)
        moment.now.return_value = extract.dt.datetime(2026, 1, 2, tzinfo=extract.dt.timezone.utc)
        answers = []
        with mock.patch.object(extract.dt, "datetime", moment):
            for name in ("메모.txt", "보고.eml"):
                answers.append(self.client.post(f"{self.url}/extract", json={"rows": [{"path": f"\\C\\Users\\kim\\{name}"}]}).json())
        self.assertEqual(len({answer["name"] for answer in answers}), 2)
        for answer, name in zip(answers, ("메모.txt", "보고.eml"), strict=True):
            record = json.loads((Path(answer["output_dir"]) / "rapidtriage-extract-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual([Path(entry["original_path"]).name for entry in record["entries"]], [name])
            self.assertEqual(self.client.get(answer["download_url"]).status_code, 200)

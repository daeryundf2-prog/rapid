"""A condition that was sent but names nothing is refused; it never becomes "every row"."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.api.app.analysis_kinds.carve import CarveOptions
from rapidtriage.core.jobs import RunJobStore
from tests import no_browser  # noqa: F401


class ConditionWithoutValueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        source = base / "source"
        source.mkdir()
        for index in range(3):
            (source / f"memo{index}.txt").write_text("합성 메모", encoding="utf-8")
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_DISABLE_AUTH": "1"}):
            cls.client = TestClient(create_app(RunJobStore()), base_url="http://127.0.0.1:8765")
        cls.addClassCleanup(cls.client.close)
        run = cls.client.post(
            "/api/runs", json={"root": str(source), "mode": "fraud", "output_dir": str(base / "out"), "wait": True}
        ).json()
        cls.run_id = run["run_id"]
        cls.run_url = f"/api/runs/{cls.run_id}"
        cls.analysis = cls.client.post(f"{cls.run_url}/analyses", json={"kind": "carve", "options": {}}).json()["analysis_id"]

    def status(self, path: str, **params: str) -> int:
        return self.client.get(path, params=params).status_code

    def test_list_conditions(self) -> None:
        for path, name, value in (
            ("files", "extension", "."), ("files", "extension", ""), ("files", "weekday", ","), ("files", "content", " , "),
            ("files", "from", " "), ("timeline", "family", ","), ("docs", "kind", " "), ("indicators", "type", ""),
            ("artifacts", "kind", ""), ("artifacts", "artifact_type", " "), ("artifacts", "flag", ""), ("artifacts", "q", " "),
            (f"analyses/{self.analysis}/rows", "source", ","), (f"analyses/{self.analysis}/rows", "signature_kind", " , "),
        ):
            with self.subTest(path=path, name=name, value=value):
                self.assertEqual(self.status(f"{self.run_url}/{path}", limit="5"), 200)
                self.assertEqual(self.status(f"{self.run_url}/{path}", limit="5", **{name: value}), 422)

    def test_a_blank_among_values_and_paging_without_a_value_change_nothing(self) -> None:
        answer = self.client.get(f"{self.run_url}/files?limit=5&extension=txt&extension=&sort=")
        self.assertEqual((answer.status_code, answer.json()["matched"]), (200, 3))
        self.assertEqual(answer.json()["applied_filters"], {"extension": ["txt"]})

    def test_a_literal_comma_is_a_text_to_look_for(self) -> None:
        answer = self.client.get(f"{self.run_url}/files", params={"limit": 5, "q": ","})
        self.assertEqual((answer.status_code, answer.json()["matched"]), (200, 0))

    def test_runs_to_compare(self) -> None:
        self.assertEqual([item["run_id"] for item in self.client.get("/api/ioc/cross-device").json()["devices"]], [self.run_id])
        self.assertEqual(self.status("/api/ioc/cross-device", run_ids=self.run_id), 200)
        for run_ids in (",", "", f"{self.run_id},gone"):
            answer = self.client.get("/api/ioc/cross-device", params={"run_ids": run_ids})
            self.assertEqual(answer.status_code, 422, run_ids)
        self.assertIn("gone", answer.json()["detail"])

    def test_search_notes_and_carve_options(self) -> None:
        self.assertEqual(self.status(f"{self.run_url}/search", keyword="메모", extension="."), 400)
        self.assertEqual(self.status(f"{self.run_url}/memory", kind=","), 422)
        self.assertIsNone(CarveOptions(ext="", kinds=[]).ext)
        for options in ({"ext": " , "}, {"kinds": [" "]}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                CarveOptions(**options)


if __name__ == "__main__":
    unittest.main()

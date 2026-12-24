"""Case DB, review, report and export defects found in the 2026-12-22 review (synthetic data only)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.audit import build_input_root_record

try:
    from rapidtriage.api.app import routes_reports
    from tests.test_rapidtriage_api import api_test_client
except ModuleNotFoundError as exc:  # pragma: no cover - optional dependency
    if exc.name != "fastapi":
        raise
    api_test_client = None


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name).resolve()

    def write_json(self, relative: str, payload: object) -> str:
        path = self.tmp / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, default=str), encoding="utf-8")
        return str(path)

    def summary(self, name: str, paths: dict[str, str]) -> dict[str, object]:
        return {"root": str(self.tmp / "evidence"), "output_dir": str(self.tmp / name), "mode": "directory", "outputs": paths}


class CatalogAndAuditTests(TempCase):
    def test_inventory_counts_a_file_once_despite_a_linked_folder(self) -> None:
        root = self.tmp / "evidence"
        (root / "a").mkdir(parents=True)
        (root / "a/f").write_text("x", encoding="utf-8")
        try:
            (root / "a/loop").symlink_to(root, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"symlinks are not available: {exc}")
        self.assertEqual(build_input_root_record(root)["file_count"], 1)


if __name__ == "__main__":
    unittest.main()

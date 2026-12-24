"""Case catalog changes keep every case and run, and refuse to join two cases."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

from rapidtriage.core.case_catalog import CaseCatalog, CaseCatalogError


class CaseCatalogChangeTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.catalog = CaseCatalog(self.base / "catalog.json")

    def summary(self, number: int) -> Path:
        path = self.base / f"run{number}" / "rapidtriage-run-summary.json"
        path.parent.mkdir()
        path.write_text(
            json.dumps({"command": "run", "root": f"/ev{number}", "output_dir": str(path.parent), "outputs": {"summary": str(path)}}),
            encoding="utf-8",
        )
        return path

    def test_cases_added_at_the_same_time_are_all_kept(self) -> None:
        summaries = [self.summary(number) for number in range(12)]
        errors: list[BaseException] = []

        def add(number: int) -> None:
            try:
                CaseCatalog(self.catalog.path).add_run(run_output=summaries[number], case_id=f"case-{number}")
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=add, args=(number,)) for number in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual((errors, len(self.catalog.list_cases())), ([], 12))

    def test_an_export_holds_every_run_summary_and_names_a_missing_one(self) -> None:
        for number in range(3):
            self.catalog.add_run(run_output=self.summary(number), case_id="A")
        (self.base / "run1" / "rapidtriage-run-summary.json").unlink()

        exported = self.catalog.export_case(case_id="A", output_zip=self.base / "a.zip")

        with zipfile.ZipFile(self.base / "a.zip") as archive:
            names = [name for name in archive.namelist() if name.startswith("runs/")]
        self.assertEqual((len(names), len(set(names))), (2, 2))
        self.assertEqual(len(exported["missing_run_summaries"]), 1)

    def test_an_import_does_not_drop_the_runs_of_the_same_case(self) -> None:
        self.catalog.add_run(run_output=self.summary(0), case_id="A")
        self.catalog.export_case(case_id="A", output_zip=self.base / "a.zip")
        self.catalog.import_archive(self.base / "a.zip")
        self.catalog.add_run(run_output=self.summary(1), case_id="A")

        with self.assertRaisesRegex(CaseCatalogError, "바꾸지 않았습니다"):
            self.catalog.import_archive(self.base / "a.zip")

        self.assertEqual(len(self.catalog.list_cases()[0]["runs"]), 2)

    def test_two_case_numbers_stored_under_one_id_are_not_joined(self) -> None:
        self.catalog.add_run(run_output=self.summary(0), case_id="2026/1", name="갑")
        self.catalog.add_run(run_output=self.summary(1), case_id="2026/1")
        with self.assertRaisesRegex(CaseCatalogError, "2026/1"):
            self.catalog.add_run(run_output=self.summary(2), case_id="2026-1", name="을")
        (case,) = self.catalog.list_cases()
        self.assertEqual((case["name"], len(case["runs"])), ("갑", 2))

    def test_the_id_the_list_shows_means_the_case_it_is_shown_for(self) -> None:
        self.catalog.add_run(run_output=self.summary(0), case_id="사건 2026-1", name="갑")
        shown = str(self.catalog.list_cases()[0]["case_id"])
        self.assertEqual(shown, "사건-2026-1")
        self.catalog.add_run(run_output=self.summary(1), case_id=shown)
        self.catalog.add_run(run_output=self.summary(2), case_id=shown, name="갑")
        with self.assertRaisesRegex(CaseCatalogError, "사건 2026-1"):
            self.catalog.add_run(run_output=self.summary(3), case_id="사건/2026-1")
        self.catalog.add_run(run_output=self.summary(4), case_id="사건 2026-1")
        (case,) = self.catalog.list_cases()
        self.assertEqual((case["name"], len(case["runs"])), ("갑", 4))


if __name__ == "__main__":
    unittest.main()

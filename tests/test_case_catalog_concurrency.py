"""The case catalog keeps every case and run when threads and processes add them at once.

WHY (round-15 review): ``CaseCatalog.save`` wrote a fixed ``<catalog>.tmp`` and the add was an
unlocked load-change-save; of 800 concurrent saves 448 failed (two writers renamed one temp file)
and later saves dropped earlier cases.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from rapidtriage.core.case_catalog import CaseCatalog

REPO = Path(__file__).resolve().parents[1]
THREADS = 8
ADDS_PER_THREAD = 20
PROCESSES = 4
ADDS_PER_PROCESS = 15


def _summary(case_dir: Path, worker: str, number: int) -> dict[str, object]:
    run_dir = case_dir / f"{worker}-{number}"
    return {
        "mode": "files",
        "root": f"/evidence/{worker}",
        "output_dir": str(run_dir),
        "outputs": {"summary": str(run_dir / "rapidtriage-run-summary.json")},
        "summary": {"files": number},
    }


_CHILD = """
import sys
from pathlib import Path
from rapidtriage.core.case_catalog import CaseCatalog
catalog = CaseCatalog(Path(sys.argv[1]))
worker, adds = sys.argv[2], int(sys.argv[3])
for number in range(adds):
    run_dir = Path(sys.argv[1]).parent / f"{worker}-{number}"
    catalog.add_run(
        run_output={"mode": "files", "root": f"/evidence/{worker}", "output_dir": str(run_dir),
                    "outputs": {"summary": str(run_dir / "rapidtriage-run-summary.json")}},
        case_id=f"case-{number % 3}",
    )
"""


class CaseCatalogConcurrencyTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.path = self.folder / "case-catalog.json"

    def _run_count(self) -> int:
        cases = json.loads(self.path.read_text(encoding="utf-8"))["cases"]
        return sum(len(case["runs"]) for case in cases)

    def test_threads_adding_runs_at_once_lose_no_run_and_fail_none(self) -> None:
        errors: list[BaseException] = []
        start = threading.Barrier(THREADS)

        def add(worker: str) -> None:
            catalog = CaseCatalog(self.path)
            start.wait()
            for number in range(ADDS_PER_THREAD):
                try:
                    catalog.add_run(run_output=_summary(self.folder, worker, number), case_id=f"case-{number % 3}")
                except BaseException as exc:  # WHY: a failed add of an evidence run is the defect under test; collect it.
                    errors.append(exc)

        threads = [threading.Thread(target=add, args=(f"t{index}",)) for index in range(THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(self._run_count(), THREADS * ADDS_PER_THREAD)
        self.assertEqual(sorted(path.name for path in self.folder.iterdir()), ["case-catalog.json", "case-catalog.json.lock"])

    def test_processes_adding_runs_at_once_lose_no_run_and_fail_none(self) -> None:
        children = [
            subprocess.Popen(
                [sys.executable, "-c", _CHILD, str(self.path), f"p{index}", str(ADDS_PER_PROCESS)],
                cwd=REPO,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            for index in range(PROCESSES)
        ]
        failures = []
        for child in children:
            _out, err = child.communicate(timeout=120)
            if child.returncode != 0:
                failures.append(err.decode("utf-8", "replace")[-400:])
        self.assertEqual(failures, [])
        self.assertEqual(self._run_count(), PROCESSES * ADDS_PER_PROCESS)


if __name__ == "__main__":
    unittest.main()

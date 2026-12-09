"""N4: per-stage durations reach the run summary/report instead of one undifferentiated step.

A run's plan already records per-group/per-task started_at/finished_at/duration_ms
(``rapidtriage/core/run/plan.py``); this tests that ``apply_plan_to_steps`` copies that
timing onto the matching summary step row, and that ``stage_timing_step_rows`` adds a row
(with its own plan timing) for the stage tasks that otherwise never produce one
(``image-extract``/``fingerprint``/``persist``/``report``). Synthetic plan data only.
"""

from __future__ import annotations

import unittest

from rapidtriage.core.run.planned_out import apply_plan_to_steps, stage_timing_step_rows


def task(task_id: str, *, status: str = "completed", started_at: str = "", finished_at: str = "",
         duration_ms: int | None = None) -> dict:
    return {
        "id": task_id,
        "status": status,
        "started_at": started_at or None,
        "finished_at": finished_at or None,
        "duration_ms": duration_ms,
    }


def plan_of(*tasks: dict) -> dict:
    return {"groups": [{"id": "g", "label": "g", "tasks": list(tasks)}]}


class ApplyPlanToStepsDurationTests(unittest.TestCase):
    def test_completed_step_gets_its_task_duration(self) -> None:
        rows = [{"name": "docs", "status": "completed"}]
        plan = plan_of(task("docs", duration_ms=4200, started_at="2026-01-01T00:00:00Z", finished_at="2026-01-01T00:00:04Z"))
        apply_plan_to_steps(rows, plan)
        self.assertEqual(rows[0]["duration_ms"], 4200)
        self.assertEqual(rows[0]["started_at"], "2026-01-01T00:00:00Z")
        self.assertEqual(rows[0]["finished_at"], "2026-01-01T00:00:04Z")

    def test_provider_step_name_maps_to_its_task_duration(self) -> None:
        rows = [{"name": "artifacts-browser", "status": "completed"}]
        plan = plan_of(task("browser", duration_ms=9000))
        apply_plan_to_steps(rows, plan)
        self.assertEqual(rows[0]["duration_ms"], 9000)

    def test_no_matching_task_leaves_row_unchanged(self) -> None:
        rows = [{"name": "unknown-step", "status": "completed"}]
        apply_plan_to_steps(rows, plan_of(task("docs")))
        self.assertNotIn("duration_ms", rows[0])


class StageTimingStepRowsTests(unittest.TestCase):
    def test_adds_a_row_per_unrowed_stage_with_its_plan_duration(self) -> None:
        plan = plan_of(
            task("image-extract", duration_ms=11_520_000, started_at="2026-01-01T00:00:00Z", finished_at="2026-01-01T03:12:00Z"),
            task("fingerprint", duration_ms=1500),
            task("persist", duration_ms=800),
            task("report", duration_ms=300),
        )
        rows = stage_timing_step_rows(plan, existing_names=set())
        by_name = {row["name"]: row for row in rows}
        self.assertEqual(set(by_name), {"image-extract", "fingerprint", "persist", "report"})
        self.assertEqual(by_name["image-extract"]["duration_ms"], 11_520_000)
        self.assertEqual(by_name["image-extract"]["finished_at"], "2026-01-01T03:12:00Z")

    def test_a_stage_already_rowed_is_not_duplicated(self) -> None:
        plan = plan_of(task("fingerprint", duration_ms=1500))
        rows = stage_timing_step_rows(plan, existing_names={"fingerprint"})
        self.assertEqual(rows, [])

    def test_no_plan_adds_nothing(self) -> None:
        self.assertEqual(stage_timing_step_rows(None, existing_names=set()), [])


if __name__ == "__main__":
    unittest.main()

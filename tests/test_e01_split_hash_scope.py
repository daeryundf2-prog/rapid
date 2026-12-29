"""A preflight hash of one segment file of a split EWF set is never reported as the full source hash."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.e01.segments import (
    build_e01_intake_profile,
    describe_source_integrity,
)
from rapidtriage.core.e01.validation_plan import build_e01_report_grade_validation_plan


class SplitEwfHashScopeTests(unittest.TestCase):
    def test_small_first_segment_of_a_split_set_is_not_a_full_source_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            first = Path(tmp_dir) / "case.E01"
            first.write_bytes(b"EVF-first-segment")
            (Path(tmp_dir) / "case.E02").write_bytes(b"EVF-second-segment")

            integrity = describe_source_integrity(first)
            intake = build_e01_intake_profile(first, source_integrity=integrity)
            plan = build_e01_report_grade_validation_plan(
                first,
                source_integrity={"hash_status": "computed", "sha256": "a" * 64},
                segment_set_profile=intake["segment_set_profile"],
            )

        self.assertEqual(integrity["hash_status"], "computed-selected-segment-only")
        self.assertEqual(intake["segment_set_profile"]["segment_count"], 2)
        self.assertFalse(intake["hash_feasibility"]["full_hash_feasible_in_preflight"])
        self.assertNotEqual(intake["hash_feasibility"]["acquisition_hash_warning"], "Full source hash was computed in preflight.")
        slots = {slot["id"]: slot["status"] for slot in plan["evidence_slots"]}
        self.assertEqual(slots["full-source-hash"], "pending-e01-hash-run")

    def test_a_next_descriptor_requires_another_segment(self):
        from tests.ewf_writer import ewf_segments

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "case.E01"
            path.write_bytes(ewf_segments(b"A" * 65536, chunks_per_segment=1)[0])
            facts = build_e01_intake_profile(path)["hash_feasibility"]
            self.assertEqual(facts["preflight_hash_status"], "computed-selected-segment-only")
            self.assertFalse(facts["full_hash_feasible_in_preflight"])

    def test_single_segment_image_keeps_the_computed_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            only = Path(tmp_dir) / "case.E01"
            only.write_bytes(b"EVF-only-segment")

            self.assertEqual(describe_source_integrity(only)["hash_status"], "computed")


if __name__ == "__main__":
    unittest.main()

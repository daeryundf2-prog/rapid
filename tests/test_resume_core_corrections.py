"""``--resume`` reads the evidence again where the reading of an earlier version was corrected."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core.artifact_profiles import iter_payload_records
from rapidtriage.core.rules import parse_rule_set
from rapidtriage.core.run import RUN_PROFILES, run_triage_mode
from rapidtriage.core.run.stage_reuse import STAGE_REVISIONS, run_stage_reuse_bindings


def _previous_separator(line: bytes, following: bytes = b"") -> bool:
    return line.startswith(b"From ") and len(line) > 6 and line.endswith(b"\n")


class ResumeCorrectionTests(unittest.TestCase):
    def test_mailbox_split_by_the_previous_version_is_read_again(self) -> None:
        kinds = RUN_PROFILES["fraud"].artifacts_kinds
        self.assertIn("email", kinds)
        with tempfile.TemporaryDirectory() as tmp:
            root, output = Path(tmp) / "source", Path(tmp) / "out"
            root.mkdir()
            (root / "box.mbox").write_bytes(
                b"From a@example.org Mon Jan  1 00:00:00 2024\nSubject: tea\n\nHello\n\nFrom Monday we serve tea\n\nbye\n"
            )

            def run(resume: bool) -> tuple[int, bool]:
                result = run_triage_mode(
                    root, mode="fraud", output_dir=output, resume=resume, case_db=False, skip_tasks=[kind for kind in kinds if kind != "email"]
                )
                path = Path(result["outputs"]["artifacts_email"])
                rows = iter_payload_records(json.loads(path.read_text(encoding="utf-8")), payload_path=path)
                return sum(row["artifact_type"] == "email-message" for row in rows), "artifacts-email" in result["safety"]["reused_outputs"]

            with mock.patch("rapidtriage.artifacts.email.constants.PARSER_VERSION", "email-artifacts-v4"), mock.patch(
                "rapidtriage.artifacts._mbox.mbox_separator", _previous_separator
            ):
                self.assertEqual(run(resume=False), (2, False))
            self.assertEqual(run(resume=True), (1, False))
            self.assertEqual(run(resume=True), (1, True))

    def test_corrected_stages_are_made_again_with_what_reads_them(self) -> None:
        def bindings(rule: dict[str, object]) -> dict[str, dict[str, str]]:
            return run_stage_reuse_bindings(
                evidence_identity={"source_path": "fixture"}, input_fingerprint="same", mode="fraud", input_kind="windows",
                artifact_kinds=["email"], max_file_count=0, rule_set=parse_rule_set(Path("rule.json"), json.dumps({"rules": [{"id": "r", **rule}]})),
                collector_options=None, known_good={}, extract={},
            )

        plain, dated = {"domain": "example.org"}, {"date_on": "2024-01-01"}
        everything = set(bindings(plain))
        for name, rule, expected in (
            ("timeline", plain, {"timeline"}),
            ("indicators", plain, {"indicators"}),
            ("docs", plain, {"docs", "docs-extract"}),
            ("files", plain, {"files", "files-extract", "timeline", "indicators"}),
            ("dated_rules", plain, set()),
            ("dated_rules", dated, everything),
        ):
            with self.subTest(name=name, rule=rule):
                now = bindings(rule)
                with mock.patch.dict(STAGE_REVISIONS, {name: 2 if name == "timeline" else 1}):
                    before = bindings(rule)
                self.assertEqual({stage for stage in now if now[stage] != before[stage]}, expected)


if __name__ == "__main__":
    unittest.main()

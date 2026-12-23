"""``validated`` needs a reference made by a named tool other than Rapid, with its version and file hash."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.cross_tool import build_cross_tool_validation_report
from rapidtriage.core.independent_reference import reference_gaps, references_gaps

REFERENCE_CSV = b"EventRecordID,EventID,Provider\n1001,4624,Security\n1002,4625,Security\n"


class IndependentReferenceTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.csv = self.root / "reference.csv"
        self.csv.write_bytes(REFERENCE_CSV)

    def reference(self, **changes: object) -> dict[str, object]:
        base = {
            "tool": "EvtxECmd",
            "version": "1.5.0.0",
            "path": str(self.csv),
            "sha256": hashlib.sha256(REFERENCE_CSV).hexdigest(),
        }
        return base | changes

    def test_a_named_tool_with_version_and_matching_hash_has_no_gap(self) -> None:
        self.assertEqual(reference_gaps(self.reference()), [])
        self.assertEqual(reference_gaps(self.reference(path="reference.csv"), base_dir=self.root), [])

    def test_each_missing_or_wrong_part_is_named_in_korean(self) -> None:
        for changes, expected in (
            ({"tool": ""}, "독립 도구 이름이 없음"),
            ({"tool": "RapidTriage 0.1"}, "참조 결과를 만든 도구가 Rapid 자신임"),
            ({"tool": "rapid_triage-old"}, "참조 결과를 만든 도구가 Rapid 자신임"),
            ({"tool": "internal-smoke-reference"}, "참조 도구 이름이 실제 도구 이름이 아님"),
            ({"version": ""}, "독립 도구 버전이 없음"),
            ({"version": "unknown"}, "독립 도구 버전이 없음"),
            ({"sha256": ""}, "참조 파일 SHA-256이 없음"),
            ({"sha256": "0" * 64}, "참조 파일의 SHA-256이 기록값과 다름"),
            ({"path": str(self.root / "gone.csv")}, "참조 파일이 없어 SHA-256을 다시 계산할 수 없음"),
        ):
            with self.subTest(changes=changes):
                gaps = reference_gaps(self.reference(**changes))
                self.assertEqual(len(gaps), 1)
                self.assertIn(expected, gaps[0])
        self.assertIn("독립 도구 비교 결과가 없음", references_gaps(None)[0])

    def test_a_rapid_output_under_another_tool_name_does_not_validate(self) -> None:
        rows = [{"provider": "eventlog", "artifact_type": "eventlog-event", "details": {"event_record_id": number, "event_id": 4624}}
                for number in (1001, 1002)]
        payload = json.dumps({"command": "artifacts", "kind": "eventlog", "artifacts": rows})
        rapid = self.root / "rapid.json"
        rapid.write_text(payload, encoding="utf-8")
        copies = {
            "copy.json": payload,
            "older-run.json": json.dumps({"command": "artifacts", "kind": "eventlog", "root": "x", "artifacts": rows}, indent=2),
            "rows.jsonl": "\n".join(json.dumps(row, separators=(",", ":")) for row in rows),
        }
        for name, text in copies.items():
            with self.subTest(name=name):
                copy = self.root / name
                copy.write_text(text, encoding="utf-8")
                report = build_cross_tool_validation_report(
                    rapid_output=rapid,
                    reference_outputs={"evtxecmd": copy},
                    output=self.root / "cross-tool.json",
                    backlog_items=[1],
                    tool_versions={"evtxecmd": "1.5.0.0"},
                )
                assessment = report["cross_tool_validation_assessment"]
                self.assertEqual(report["status"], "pass")
                self.assertFalse(assessment["ready_for_validated_gate"])
                self.assertEqual(assessment["validated_missing"], ["참조 파일이 Rapid가 만든 결과 파일임"])


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core.cross_tool import (
    CrossToolValidationError,
    build_cross_tool_validation_report,
)


class RapidTriageCrossToolTests(unittest.TestCase):
    def test_repeated_reference_name_cannot_hide_the_first_input(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            rapid, first, second = (root / f"{name}.csv" for name in ("rapid", "first", "second"))
            for path in (rapid, first, second):
                path.write_bytes(b"path\na\n")
            with self.assertRaises(SystemExit) as error:
                main(["cross-tool-validate", "--rapid-output", str(rapid), "--reference-output", f"tool={first}",
                      "--reference-output", f"tool={second}", "--output", str(first)])
            self.assertEqual(error.exception.code, 2)
            self.assertEqual(first.read_bytes(), b"path\na\n")

    def test_a_self_comparison_cannot_allow_commercial_claims(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            rapid, source, review = root / "rapid.csv", root / "source.txt", root / "review.txt"
            rapid.write_bytes(b"path\na\n")
            source.write_bytes(b"source")
            review.write_bytes(b"review")
            reference = root / "reference.csv"
            reference.write_bytes(b"path\r\na\r\n")
            for path, independent in ((rapid, False), (reference, True)):
                result = build_cross_tool_validation_report(
                    rapid_output=rapid, reference_outputs={"MFTECmd": path}, output=root / "out.json", backlog_items=[1],
                    source_evidence=[source], independent_reports=[review], corpus_scope="fixture",
                    tool_versions={"MFTECmd": "1.0"}, tool_commands={"MFTECmd": "MFTECmd source.txt"},
                )
                assessment = result["cross_tool_validation_assessment"]
                self.assertEqual(result["status"], "pass")
                self.assertIs(assessment["ready_for_commercial_grade"], independent)
                profile = assessment["functional_priority_profile"]
                self.assertIs(profile["reportability_decision"]["commercial_claim_allowed"], independent)
                self.assertEqual("independent-reference-required" in profile["failed_validation_check_ids"], not independent)

    def test_report_cannot_change_an_input_or_a_file_in_the_evidence_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            rapid, reference, review = root / "rapid.json", root / "export.csv", root / "review.txt"
            folder = root / "자료"
            folder.mkdir()
            source = folder / "기록.bin"
            rapid.write_bytes(b'[{"path":"a"}]')
            reference.write_bytes(b"path\na\n")
            review.write_bytes(b"review")
            source.write_bytes(b"original")
            linked = root / "linked.json"
            linked.hardlink_to(source)
            before = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
            for target in (rapid, reference, review, source, folder / "new.json", linked):
                with self.assertRaises(CrossToolValidationError, msg=target.name):
                    build_cross_tool_validation_report(
                        rapid_output=rapid,
                        reference_outputs={"export": reference},
                        source_evidence=iter([source if target == source else folder]),
                        independent_reports=iter([review]),
                        output=target,
                    )
            self.assertEqual({path: path.read_bytes() for path in root.rglob("*") if path.is_file()}, before)

    def test_cross_tool_validate_compares_nested_usn_state_replay_transitions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            rapid = root / "rapid-usn.json"
            reference = root / "known-state-replay.csv"
            output = root / "usn-state-replay-cross-tool.json"
            rapid.write_text(
                json.dumps(
                    {
                        "artifacts": [
                            {
                                "artifact_type": "usn-journal-inventory",
                                "details": {
                                    "usn_replay_inventory_profile": {
                                        "bounded_state_replay_preview": {
                                            "transitions": [
                                                {
                                                    "usn": 9004,
                                                    "file_reference_number": 41,
                                                    "record_cursor": 408,
                                                    "transition": "delete",
                                                    "timestamp": "2026-01-02T03:05:00Z",
                                                    "previous_path": r"C:\Users\new.txt",
                                                    "new_path": "",
                                                    "file_name": "new.txt",
                                                    "state_effect": "remove-current-path",
                                                }
                                            ]
                                        }
                                    }
                                },
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            reference.write_text(
                "USN,FRN,RecordCursor,Transition,Timestamp,PreviousPath,NewPath,FileName,StateEffect\n"
                r"9004,41,408,delete,2026-01-02T03:05:00Z,C:\Users\new.txt,,new.txt,remove-current-path"
                "\n",
                encoding="utf-8",
            )

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main(
                    [
                        "cross-tool-validate",
                        "--rapid-output",
                        str(rapid),
                        "--reference-output",
                        f"known-answer-state-replay={reference}",
                        "--backlog-item",
                        "13",
                        "--min-overlap",
                        "1.0",
                        "--output",
                        str(output),
                        "--json",
                    ]
                )

            self.assertEqual(exit_code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["status"], "pass")
            comparison = payload["comparisons"][0]
            state_diff = comparison["usn_state_replay_field_comparison"]
            self.assertEqual(state_diff["mode"], "usn-state-replay-field-diff")
            self.assertEqual(state_diff["common_record_count"], 1)
            self.assertEqual(state_diff["mismatch_count"], 0)
            self.assertIn("transition", state_diff["compared_canonical_fields"])
            self.assertIn("previous_path", state_diff["compared_canonical_fields"])
            self.assertIn("state_effect", state_diff["compared_canonical_fields"])
            profile = payload["cross_tool_validation_assessment"]["functional_priority_profile"]
            self.assertIn(
                "usn-state-replay-transition-field-diff-supported",
                profile["passed_validation_check_ids"],
            )
            manifest = payload["cross_tool_validation_assessment"]["trusted_tool_diff_manifest"]
            self.assertEqual(
                manifest["comparison_summaries"][0]["field_diffs"]["usn_state_replay_field_comparison"]["mode"],
                "usn-state-replay-field-diff",
            )
            self.assertTrue(output.is_file())

    def test_cross_tool_validate_fails_on_usn_state_replay_transition_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            rapid = root / "rapid-usn.json"
            reference = root / "known-state-replay.csv"
            rapid.write_text(
                json.dumps(
                    {
                        "artifacts": [
                            {
                                "details": {
                                    "usn_replay_inventory_profile": {
                                        "bounded_state_replay_preview": {
                                            "transitions": [
                                                {
                                                    "usn": 9004,
                                                    "file_reference_number": 41,
                                                    "record_cursor": 408,
                                                    "transition": "delete",
                                                    "previous_path": r"C:\Users\new.txt",
                                                }
                                            ]
                                        }
                                    }
                                }
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            reference.write_text(
                "USN,FRN,RecordCursor,Transition,PreviousPath\n"
                r"9004,41,408,rename-new-name,C:\Users\new.txt"
                "\n",
                encoding="utf-8",
            )

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main(
                    [
                        "cross-tool-validate",
                        "--rapid-output",
                        str(rapid),
                        "--reference-output",
                        f"known-answer-state-replay={reference}",
                        "--backlog-item",
                        "13",
                        "--min-overlap",
                        "1.0",
                        "--json",
                    ]
                )

            self.assertEqual(exit_code, 0)
            payload = json.loads(stdout.getvalue())
            comparison = payload["comparisons"][0]
            self.assertEqual(comparison["status"], "failed")
            state_diff = comparison["usn_state_replay_field_comparison"]
            self.assertEqual(state_diff["mismatch_count"], 1)
            self.assertEqual(state_diff["mismatch_samples"][0]["field"], "transition")
            self.assertFalse(payload["cross_tool_validation_assessment"]["ready_for_validated_gate"])

    def test_cross_tool_validate_blocks_duplicate_record_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            rapid = root / "rapid-evtx.json"
            reference = root / "evtxecmd.csv"
            rapid.write_text(
                json.dumps(
                    {
                        "events": [
                            {"EventRecordID": 42, "EventID": 4624, "Provider": "Microsoft-Windows-Security-Auditing", "Channel": "Security"},
                            {"EventRecordID": 42, "EventID": 4624, "Provider": "Microsoft-Windows-Security-Auditing", "Channel": "Security"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            reference.write_text(
                "EventRecordID,EventID,Provider,Channel\n"
                "42,4624,Microsoft-Windows-Security-Auditing,Security\n",
                encoding="utf-8",
            )

            payload = build_cross_tool_validation_report(
                rapid_output=rapid,
                reference_outputs={"evtxecmd": reference},
                min_overlap=1.0,
                backlog_items=[1],
            )

        comparison = payload["comparisons"][0]
        self.assertEqual(comparison["status"], "failed")
        self.assertIn("rapid-output-duplicate-record-keys", comparison["input_quality"]["blockers"])
        self.assertGreater(comparison["input_quality"]["rapid_duplicate_key_count"], 0)
        assessment = payload["cross_tool_validation_assessment"]
        self.assertFalse(assessment["ready_for_validated_gate"])
        self.assertIn("trusted-tool-input-quality-clean-required", assessment["commercial_grade_blockers"])

    def test_cross_tool_validate_blocks_row_cap_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            rapid = root / "rapid-evtx.csv"
            reference = root / "evtxecmd.csv"
            text = (
                "EventRecordID,EventID,Provider,Channel\n"
                "1,4624,Microsoft-Windows-Security-Auditing,Security\n"
                "2,4624,Microsoft-Windows-Security-Auditing,Security\n"
                "3,4624,Microsoft-Windows-Security-Auditing,Security\n"
                "4,4624,Microsoft-Windows-Security-Auditing,Security\n"
            )
            rapid.write_text(text, encoding="utf-8")
            reference.write_text(text, encoding="utf-8")

            with patch("rapidtriage.core.cross_tool.datasets.MAX_ROWS_PER_TOOL", 3):
                payload = build_cross_tool_validation_report(
                    rapid_output=rapid,
                    reference_outputs={"evtxecmd": reference},
                    min_overlap=1.0,
                    backlog_items=[1],
                )

        comparison = payload["comparisons"][0]
        self.assertEqual(comparison["status"], "failed")
        self.assertTrue(comparison["input_quality"]["rapid_truncated"])
        self.assertTrue(comparison["input_quality"]["reference_truncated"])
        self.assertIn("rapid-output-row-cap-truncated", comparison["input_quality"]["blockers"])
        self.assertIn("reference-output-row-cap-truncated", comparison["input_quality"]["blockers"])
        self.assertIn("input quality", payload["operator_guidance"][0])

    def test_run_attach_validation_diff_registers_usn_state_replay_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            run_dir = root / "run"
            run_dir.mkdir()
            summary_path = run_dir / "rapidtriage-run-summary.json"
            summary_path.write_text(
                json.dumps(
                    {
                        "profile_version": "rapidtriage-run-summary-v1",
                        "output_dir": str(run_dir),
                        "outputs": {
                            "summary": str(summary_path),
                        },
                    }
                ),
                encoding="utf-8",
            )
            diff_output = root / "usn-state-cross-tool.json"
            diff_output.write_text(
                json.dumps(
                    {
                        "command": "cross-tool-validate",
                        "status": "pass",
                        "comparisons": [
                            {
                                "reference_name": "known-answer-state-replay",
                                "status": "pass",
                                "usn_state_replay_field_comparison": {
                                    "mode": "usn-state-replay-field-diff",
                                    "common_record_count": 2,
                                    "mismatch_count": 0,
                                    "missing_common_field_count": 0,
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main(
                    [
                        "run-attach-validation-diff",
                        str(run_dir),
                        "--diff-output",
                        f"usn_state={diff_output}",
                        "--json",
                    ]
                )

            self.assertEqual(exit_code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["command"], "run-attach-validation-diff")
            self.assertEqual(payload["attached_count"], 1)
            self.assertEqual(len(payload["summary_sha256"]), 64)
            attached_path = Path(payload["attached_outputs"][0]["attached_path"])
            self.assertTrue(attached_path.is_file())
            self.assertTrue(Path(payload["manifest_path"]).is_file())

            updated_summary = json.loads(summary_path.read_text(encoding="utf-8"))
            outputs = updated_summary["outputs"]
            self.assertIn("validation_diff_usn_state", outputs)
            self.assertIn("validation_diff_manifest", outputs)
            self.assertEqual(updated_summary["validation_diff_attachments"]["attachment_count"], 1)

    def test_run_attach_validation_diff_rejects_non_json_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            run_dir = root / "run"
            run_dir.mkdir()
            (run_dir / "rapidtriage-run-summary.json").write_text(
                json.dumps({"output_dir": str(run_dir), "outputs": {}}),
                encoding="utf-8",
            )
            not_json = root / "not-json.txt"
            not_json.write_text("not json", encoding="utf-8")

            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    main(
                        [
                            "run-attach-validation-diff",
                            str(run_dir),
                            "--diff-output",
                            f"bad={not_json}",
                        ]
                    )

            self.assertIn("must be readable JSON", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()

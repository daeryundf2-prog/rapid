from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.columnar_store import (
    ColumnarStoreUnavailable,
    columnar_capabilities,
    convert_jsonl_to_parquet,
    normalize_artifact_record_for_columnar,
    write_parquet_artifacts,
)


class RapidTriageColumnarStoreTests(unittest.TestCase):
    def test_columnar_capabilities_are_machine_readable(self) -> None:
        capabilities = columnar_capabilities()

        self.assertIn("pyarrow_available", capabilities)
        self.assertEqual(capabilities["parquet_write_available"], capabilities["pyarrow_available"])
        self.assertEqual(capabilities["optional_dependency_group"], "columnar")
        self.assertIn("columnar", capabilities["install_hint"])

    def test_write_parquet_artifacts_has_clear_optional_dependency_error(self) -> None:
        capabilities = columnar_capabilities()
        if capabilities["parquet_write_available"]:
            self.skipTest("pyarrow is installed; unavailable-path test is not applicable")

        with self.assertRaisesRegex(ColumnarStoreUnavailable, "pyarrow is required"):
            write_parquet_artifacts([], output_path=Path("artifacts.parquet"))

    def test_convert_jsonl_to_parquet_uses_optional_dependency_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            input_jsonl = Path(tmp_dir) / "artifact-records.jsonl"
            record = {
                "schema": "ArtifactRecordV1",
                "artifact_family": "windows-eventlog",
                "artifact_type": "eventlog-event",
                "parser": "test",
                "parser_version": "1",
                "source": {"case_id": "CASE", "source_id": "SRC", "source_path": "Security.evtx", "offset": 0, "length": 0, "hashes": {}},
                "confidence": 0.7,
                "validation_required": True,
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [],
                "legal_limitations": [],
                "fields": {"event_id": "4104"},
            }
            input_jsonl.write_text(
                "".join(json.dumps({**record, "artifact_id": f"A{index}"}) + "\n" for index in range(5)), encoding="utf-8"
            )
            output_parquet = Path(tmp_dir) / "converted.parquet"

            if not columnar_capabilities()["parquet_write_available"]:
                with self.assertRaisesRegex(ColumnarStoreUnavailable, "pyarrow is required"):
                    convert_jsonl_to_parquet(input_jsonl=input_jsonl, output_parquet=output_parquet)
                return

            payload = convert_jsonl_to_parquet(
                input_jsonl=input_jsonl,
                output_parquet=output_parquet,
                row_group_size=2,
            )

            self.assertEqual(payload["command"], "columnar-convert")
            self.assertEqual(payload["record_count"], 5)
            self.assertTrue(output_parquet.is_file())
            self.assertTrue(Path(payload["manifest_path"]).is_file())

    def test_columnar_normalization_uses_stable_scalar_columns(self) -> None:
        row = normalize_artifact_record_for_columnar(
            {
                "schema": "ArtifactRecordV1",
                "artifact_id": "A1",
                "artifact_family": "windows-eventlog",
                "artifact_type": "eventlog-event",
                "parser": "test",
                "parser_version": "1",
                "source": {
                    "case_id": "CASE",
                    "source_id": "SRC",
                    "source_path": "Security.evtx",
                    "offset": 128,
                    "length": 64,
                    "hashes": {"sha256": "abc"},
                },
                "confidence": 0.7,
                "validation_required": True,
                "commercial_grade_ready": False,
                "commercial_grade_blockers": ["validation"],
                "legal_limitations": ["test"],
                "fields": {"event_id": "4104"},
            },
            fallback_id="fallback",
        )

        self.assertEqual(row["artifact_id"], "A1")
        self.assertEqual(row["offset"], 128)
        self.assertIn('"event_id": "4104"', row["fields_json"])


if __name__ == "__main__":
    unittest.main()

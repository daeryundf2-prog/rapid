"""Stage outputs name the native builds that produced them (``native_producers``).

The key travels inside the stage JSON, so it must stay a valid output under the published
schemas (a bookmark source is schema-validated) and survive an evidence-delta merge.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import artifacts
from rapidtriage.core.case import load_source_payload
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.incremental import EvidenceDeltaContext, merge_delta_files_payload
from rapidtriage.core.memscan import memscan_thread_settings
from rapidtriage.core.models import ArtifactRecord
from rapidtriage.core.native_engines import (
    NATIVE_PRODUCERS_KEY,
    produce_with_native_producers,
    record_native_producer,
)

BUILD_A = "a" * 64
BUILD_B = "b" * 64


class RecordingCollector:
    name = "fixture-native-producer"
    description = "Synthetic collector whose rows a native build read"
    target_platform = "any"

    @staticmethod
    def supported():
        return True

    def collect(self, root):
        record_native_producer("registry", BUILD_A)
        yield ArtifactRecord(self.name, "fixture-row", str(root / "input.txt"), True, {"marker": "synthetic"})


def write_json(path: Path, payload: dict[str, object]) -> Path:
    path.write_text(json.dumps(payload, ensure_ascii=False, default=str), encoding="utf-8")
    return path


class ProducerPayloadSchemaTests(unittest.TestCase):
    def test_artifacts_output_with_a_recorded_build_is_a_valid_bookmark_source(self) -> None:
        collector = RecordingCollector()
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(
            artifacts, "get_artifact_collector", {collector.name: collector}.__getitem__
        ):
            base = Path(temp)
            root = base / "evidence"
            root.mkdir()
            (root / "input.txt").write_text("synthetic", encoding="utf-8")
            for streamed in (False, True):
                with self.subTest(streamed=streamed):
                    payload = artifacts.run_artifact_collection(
                        root,
                        kind=collector.name,
                        use_cache=False,
                        records_path=base / f"rows-{streamed}.jsonl" if streamed else None,
                    )
                    loaded = load_source_payload(write_json(base / f"artifacts-{streamed}.json", payload))
                    self.assertEqual(loaded[NATIVE_PRODUCERS_KEY], {"registry": [{"sha256": BUILD_A}]})

    def test_stage_output_with_a_memscan_thread_receipt_is_a_valid_bookmark_source(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "evidence"
            root.mkdir()
            (root / "note.txt").write_text("synthetic", encoding="utf-8")
            receipt = memscan_thread_settings(rust_selected=True)

            def scan() -> dict[str, object]:
                record_native_producer("memscan", BUILD_A, threads=receipt)
                record_native_producer("indicators", None)
                return run_files_scan(root)

            payload = produce_with_native_producers(scan)
            loaded = load_source_payload(write_json(base / "files.json", payload))
        self.assertEqual(
            loaded[NATIVE_PRODUCERS_KEY],
            {"memscan": [{"sha256": BUILD_A, "threads": receipt}], "indicators": [{"sha256": None}]},
        )


class DeltaFilesProducerTests(unittest.TestCase):
    def test_delta_merge_keeps_the_builds_of_reused_and_rescanned_candidates(self) -> None:
        source, scope = Path("/case/root"), Path("/case/scope")
        delta = EvidenceDeltaContext(
            scope_root=scope,
            source_root=source,
            scope_file_count=1,
            added=frozenset(),
            removed=frozenset(),
            changed=frozenset({"b.txt"}),
            unchanged=frozenset({"a.txt"}),
            files_delta_enabled=True,
            artifacts_delta_enabled=True,
            blockers=(),
            scope_manifest={"entries": [{"relative_path": "b.txt"}]},
        )
        previous = {
            "command": "files",
            "candidates": [{"path": str(source / "a.txt")}, {"path": str(source / "b.txt")}],
            "summary": {},
            NATIVE_PRODUCERS_KEY: {"ntfs": [{"sha256": BUILD_A}]},
        }
        rescanned = {
            "command": "files",
            "candidates": [{"path": str(scope / "b.txt")}],
            "summary": {},
            NATIVE_PRODUCERS_KEY: {"ntfs": [{"sha256": BUILD_B}], "memscan": [{"sha256": BUILD_A}]},
        }
        merged = merge_delta_files_payload(previous, rescanned, delta=delta)
        self.assertEqual(
            merged[NATIVE_PRODUCERS_KEY],
            {"ntfs": [{"sha256": BUILD_A}, {"sha256": BUILD_B}], "memscan": [{"sha256": BUILD_A}]},
        )
        # WHY: provenance: a delta with nothing to rescan still credits the reused candidates to their build.
        merged = merge_delta_files_payload(previous, None, delta=delta)
        self.assertEqual(merged[NATIVE_PRODUCERS_KEY], {"ntfs": [{"sha256": BUILD_A}]})


if __name__ == "__main__":
    unittest.main()

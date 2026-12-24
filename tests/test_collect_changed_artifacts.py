import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts._shared import HashedSnapshot
from rapidtriage.artifacts.windows import filesystem
from rapidtriage.core import artifacts, files
from rapidtriage.core.artifact_profiles import iter_payload_records


class ChangedArtifactTests(unittest.TestCase):
    def test_ads_record_replaced_when_source_changes_before_hash(self):
        class AdsCollector(filesystem.WindowsFilesystemProvider):
            def collect(self, root):
                yield from filesystem.collect_ads_stream_artifacts(root)

        for mode in ("inline", "stream", "pump"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "evidence"
                root.mkdir()
                source = root / "item.Zone.Identifier"
                source.write_bytes(b"[ZoneTransfer]\nZoneId=1")
                stable = root / "unchanged.Zone.Identifier"
                stable.write_bytes(b"[ZoneTransfer]\nZoneId=2")
                records = None if mode == "inline" else Path(tmp) / "records.jsonl"
                capture = HashedSnapshot.capture

                def hash_then_edit(snapshot, stream, algorithms, *, source=source, capture=capture):
                    capture(snapshot, stream, algorithms)
                    if snapshot.source.name == source.name:
                        source.write_bytes(b"[ZoneTransfer]\nZoneId=3\nUpdated=true")

                with patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"}):
                    files.enable_evidence_path_cache(root)
                try:
                    with patch.object(artifacts, "get_artifact_collector", return_value=AdsCollector()), patch.object(
                        HashedSnapshot, "capture", hash_then_edit
                    ):
                        payload = artifacts.run_artifact_collection(
                            root, kind="windows-filesystem", use_cache=False, records_path=records,
                            check_cancel=(lambda: False) if mode == "pump" else None,
                        )
                    self.assertEqual(payload["summary"]["artifact_count"], 2)
                    self.assertEqual(payload["summary"]["parser_error_count"], 1)
                    rows = {Path(row["path"]).name: row for row in iter_payload_records(payload)}
                    self.assertEqual(rows[stable.name]["artifact_type"], "ads-stream-candidate")
                    row = rows[source.name]
                    self.assertEqual(row["artifact_type"], "collection-error")
                    self.assertEqual(row["details"]["reason"], "changed during collection")
                    self.assertEqual(Path(row["path"]), source.resolve())
                    for field in ("source_size", "source_hashes", "zone_id", "bounded_preview"):
                        self.assertNotIn(field, row["details"])
                finally:
                    files.disable_evidence_path_cache(root)

    def test_changed_secondary_sources_in_provider_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            primary, secondary = root / "primary", root / "secondary"
            for path in (primary, secondary):
                path.write_bytes(b"old")
            with patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"}):
                files.enable_evidence_path_cache(root)
            try:
                secondary.write_bytes(b"updated sidecar or recycle payload")
                for details in (
                    {"paired_payload_kind": "file", "paired_payload_path": str(secondary)},
                    {"transcript_sidecars": [{"path": str(secondary), "size": 3}]},
                    {"ocr_sidecar": {"source_path": str(secondary), "source_size": 3}},
                ):
                    with self.subTest(details=details):
                        row = artifacts.checked_artifact_row({"path": str(primary), "details": details}, indexed=True)
                        self.assertEqual(row["details"]["source_path"], str(secondary))
                        self.assertEqual(row["details"]["reason"], "changed during collection")
            finally:
                files.disable_evidence_path_cache(root)

"""Compatibility of media checkpoints across digest policy revisions."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts import media
from rapidtriage.core.artifact_profiles import iter_payload_records
from rapidtriage.core.run import (
    build_stage_reuse_binding,
    run_stage_reuse_bindings,
    run_triage_mode,
)
from rapidtriage.core.run.plan import MEMORY_RESIDUE_TASK


class MediaCheckpointTests(unittest.TestCase):
    def test_full_and_memory_enabled_match_legacy_bindings(self):
        kinds = ["media-image", MEMORY_RESIDUE_TASK]
        args = dict(
            evidence_identity={"source_path": "fixture"}, input_fingerprint="fixture-fingerprint",
            mode="fraud", input_kind="folder", artifact_kinds=kinds, max_file_count=10,
            rule_set=None, known_good={}, extract={},
        )
        legacy = run_stage_reuse_bindings(**args, collector_options=None)
        full = run_stage_reuse_bindings(**args, collector_options={"media-image": {"media_hash_profile": "full"}})
        self.assertEqual(full, legacy)

    def test_old_sha256_only_evidence_checkpoint_is_invalidated(self):
        source = {"evidence_identity": {"source_path": "fixture"}, "input_fingerprint": "fixture-fingerprint"}
        prior_options = {"media_hash_profile": "evidence"}
        prior = build_stage_reuse_binding(**source, options={
            "kind": "media-image", "input_kind": "folder", "rule_set": None, "collector_options": prior_options,
        })
        current = run_stage_reuse_bindings(
            **source, mode="fraud", input_kind="folder", artifact_kinds=["media-image"],
            max_file_count=10, rule_set=None, known_good={}, extract={}, collector_options={"media-image": prior_options},
        )
        self.assertNotEqual(current["artifacts-media-image"], prior)

    def test_resume_refreshes_the_previous_evidence_header_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            root.mkdir()
            (root / "broken.jpg").write_bytes(b"\xff\xd8\xffsynthetic broken JPEG")
            output = Path(tmp) / "output"
            with patch.object(media, "Image", None):
                first = run_triage_mode(root, mode="fraud", output_dir=output, case_db=False)
            path = Path(first["outputs"]["artifacts_media-image"])
            payload = json.loads(path.read_bytes())
            old_row, = iter_payload_records(payload, payload_path=path, expand=True)
            self.assertEqual(old_row["details"]["decode_status"], "skipped-dimensions-unverified")

            # Stamp the pre-fix binding, retaining the actual evidence identity and fingerprint.
            fingerprint = json.loads(Path(first["outputs"]["fingerprint"]).read_bytes())
            payload["stage_reuse"] = build_stage_reuse_binding(
                evidence_identity=fingerprint["evidence_identity"], input_fingerprint=fingerprint["fingerprint"],
                options={"kind": "media-image", "input_kind": "folder", "rule_set": None, "collector_options": {
                    "media_hash_profile": "evidence", "image_video_algorithms": ["md5", "sha256"],
                }},
            )
            path.write_text(json.dumps(payload), encoding="utf-8")
            resumed = run_triage_mode(root, mode="fraud", output_dir=output, case_db=False, resume=True)
            self.assertNotIn("artifacts-media-image", resumed["safety"]["reused_outputs"])
            row, = iter_payload_records(json.loads(path.read_bytes()), payload_path=path, expand=True)
            self.assertEqual(row["artifact_type"], "media-image-unreadable")
            self.assertEqual(row["details"]["decode_status"], "decode-failed")

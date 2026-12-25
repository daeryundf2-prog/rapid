"""Compatibility of media checkpoints across digest policy revisions."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts import media
from rapidtriage.core.artifact_profiles import iter_payload_records
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.incremental_indexing import build_stage_reuse_binding
from rapidtriage.core.run.plan import MEMORY_RESIDUE_TASK
from rapidtriage.core.run.stage_reuse import run_stage_reuse_bindings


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

    def test_a_corrected_parser_is_not_resumed_from_its_old_rows(self):
        kinds = ["email", "mobile-export", "prefetch"]
        args = dict(
            evidence_identity={"source_path": "fixture"}, input_fingerprint="fixture-fingerprint",
            mode="fraud", input_kind="folder", artifact_kinds=kinds, max_file_count=10,
            rule_set=None, known_good={}, extract={}, collector_options=None,
        )
        current = run_stage_reuse_bindings(**args)
        with patch("rapidtriage.artifacts.mobile.constants.PARSER_VERSION", "older"):
            older = run_stage_reuse_bindings(**args)
        self.assertEqual(
            {stage for stage in current if current[stage] != older[stage]},
            {"artifacts-mobile-export", "manifest", "timeline", "indicators"},
        )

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

    def test_checkpoints_before_the_derived_media_semantics_are_recollected(self):
        # WHY: The legacy checkpoint options match today's full profile, but the derived artifact
        # fields predate the current 16-bit pixel handling and pixel guard.
        source = {"evidence_identity": {"source_path": "fixture"}, "input_fingerprint": "fixture-fingerprint"}
        legacy_media = build_stage_reuse_binding(**source, options={
            "kind": "media-image", "input_kind": "folder", "rule_set": None, "collector_options": {},
        })
        legacy_manifest = build_stage_reuse_binding(**source, options={
            "mode": "fraud", "input_kind": "folder", "rule_set": None,
            "artifact_kinds": ["media-image"], "collector_options": {},
        })
        for collector_options in (None, {"media-image": {"media_hash_profile": "full"}}):
            with self.subTest(collector_options=collector_options):
                current = run_stage_reuse_bindings(
                    **source, mode="fraud", input_kind="folder", artifact_kinds=["media-image"], max_file_count=10,
                    rule_set=None, known_good={}, extract={}, collector_options=collector_options,
                )
                self.assertNotEqual(current["artifacts-media-image"], legacy_media)
                self.assertNotEqual(current["manifest"], legacy_manifest)

    def test_resume_recollects_a_legacy_full_checkpoint_like_a_fresh_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            root.mkdir()
            media.Image.new("I;16", (8, 8), 16448).save(root / "gray16.png")
            output = Path(tmp) / "output"
            first = run_triage_mode(root, mode="fraud", output_dir=output, case_db=False, media_hash_profile="full")
            path = Path(first["outputs"]["artifacts_media-image"])
            payload = json.loads(path.read_bytes())
            fresh, = iter_payload_records(payload, payload_path=path, expand=True)
            fingerprint = json.loads(Path(first["outputs"]["fingerprint"]).read_bytes())
            payload["stage_reuse"] = build_stage_reuse_binding(
                evidence_identity=fingerprint["evidence_identity"], input_fingerprint=fingerprint["fingerprint"],
                options={"kind": "media-image", "input_kind": "folder", "rule_set": None, "collector_options": {}},
            )
            path.write_text(json.dumps(payload), encoding="utf-8")
            resumed = run_triage_mode(
                root, mode="fraud", output_dir=output, case_db=False, resume=True, media_hash_profile="full"
            )
            self.assertNotIn("artifacts-media-image", resumed["safety"]["reused_outputs"])
            row, = iter_payload_records(json.loads(path.read_bytes()), payload_path=path, expand=True)
            self.assertEqual(row["details"]["hashes"], fresh["details"]["hashes"])
            self.assertEqual(row["details"].get("color_signature"), fresh["details"].get("color_signature"))

    def test_resume_refreshes_the_previous_evidence_header_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            root.mkdir()
            (root / "broken.jpg").write_bytes(b"\xff\xd8\xffsynthetic broken JPEG")
            output = Path(tmp) / "output"
            # WHY: Block the import too so the original artifact records unverified dimensions, not late Pillow availability.
            with patch.object(media.pixels, "Image", None), patch.dict(sys.modules, {"PIL": None, "PIL.Image": None}):
                first = run_triage_mode(root, mode="fraud", output_dir=output, case_db=False)
            path = Path(first["outputs"]["artifacts_media-image"])
            payload = json.loads(path.read_bytes())
            old_row, = iter_payload_records(payload, payload_path=path, expand=True)
            self.assertEqual(old_row["details"]["decode_status"], "skipped-dimensions-unverified")

            # WHY: Keep the evidence identity and fingerprint fixed so only the old header policy can invalidate the checkpoint.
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

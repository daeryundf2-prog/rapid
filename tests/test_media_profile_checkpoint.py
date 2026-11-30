"""Compatibility of media checkpoints across digest policy revisions."""

import unittest

from rapidtriage.core.run import build_stage_reuse_binding, run_stage_reuse_bindings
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

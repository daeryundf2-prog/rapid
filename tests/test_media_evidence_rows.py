"""Media engine receipts must not change the evidence examined by reviewers."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core.artifact_profiles import iter_payload_records
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.rules import Rule, RuleSet, StreamingArtifactAnnotator


class MediaEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.source = self.root / "source"
        self.source.mkdir()
        self.frame = self.source / "frame.jpg"
        self.frame.write_bytes(b"\xff\xd8\xff\xd9")

    def collect(self, engine, folder, *, rules=None, stream=True):
        folder.mkdir(exist_ok=True)
        with patch.dict(os.environ, {"RAPIDTRIAGE_MEDIASCAN_ENGINE": engine}):
            payload = run_artifact_collection(
                self.source, kind="media-image", use_cache=False, rule_set=rules,
                records_path=folder / "media.jsonl" if stream else None,
            )
        (folder / "media.json").write_text(json.dumps(payload), encoding="utf-8")
        return payload

    def test_ioc_only_matches_the_image_with_the_keyword_in_its_name(self):
        (self.source / "python-frame.jpg").write_bytes(self.frame.read_bytes())
        rules = RuleSet("sample", "json", (Rule("language", "sample", keywords=("python",)),))
        for engine in ("python", "rust"):
            for stream in (True, False):
                with self.subTest(engine=engine, stream=stream):
                    payload = self.collect(engine, self.root / "results", rules=rules, stream=stream)
                    hits = {Path(row["path"]).name: len(row.get("ioc_hits", [])) for row in iter_payload_records(payload)}
                    self.assertEqual(hits, {"frame.jpg": 0, "python-frame.jpg": 1})

    def test_archived_producer_is_excluded_only_at_the_media_details_boundary(self):
        rules = RuleSet("sample", "json", (Rule("language", "sample", keywords=("python",)),))
        annotator = StreamingArtifactAnnotator(rules)
        row = {"artifact_type": "media-image", "details": {"media_scan_provenance": {"python_version": "3.12"}}}
        annotator.annotate(row)
        self.assertFalse(row.get("ioc_hits"))
        row["details"]["metadata"] = {"media_scan_provenance": "python"}
        annotator.annotate(row)
        self.assertEqual(row["matched_rules"], ["language"])

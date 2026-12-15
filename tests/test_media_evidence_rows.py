"""Media engine receipts must not change the evidence examined by reviewers."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core.artifact_profiles import iter_payload_records
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.case import create_or_update_case_payload, save_case_payload
from rapidtriage.core.review_carryover import carry_review_decisions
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

    def test_image_bookmark_survives_engine_change_but_detects_changed_evidence(self):
        original = self.root / "original"
        self.collect("python", original)
        case = original / "rapidtriage-case.json"
        save_case_payload(case, create_or_update_case_payload(
            case, source_path=original / "media.json", source_pointer="/artifacts/0",
            review_status="relevant", include_in_report=True,
        ))
        for changed in (False, True):
            with self.subTest(changed=changed):
                if changed:
                    self.frame.write_bytes(self.frame.read_bytes() + b"gimp")
                replay = self.root / ("changed" if changed else "replay")
                self.collect("rust", replay)
                record = carry_review_decisions(
                    original_output=original, recorded_output_dir=str(original), recorded_root=str(self.source),
                    replay_output=replay, replay_summary={"root": str(self.source)},
                )
                bookmark, = record["case_bookmarks"]
                self.assertEqual(bookmark["carried"], not changed)
                self.assertEqual(bookmark.get("match") or bookmark["reason"], "row-changed" if changed else "same-pointer")


    def test_bookmark_from_a_legacy_row_with_producer_details(self):
        original = self.root / "original"
        payload = self.collect("python", original, stream=False)
        payload["artifacts"][0]["details"]["media_scan_provenance"] = {"engine": "python"}
        source = original / "media.json"
        source.write_text(json.dumps(payload), encoding="utf-8")
        case = original / "rapidtriage-case.json"
        save_case_payload(case, create_or_update_case_payload(
            case, source_path=source, source_pointer="/artifacts/0", review_status="relevant", include_in_report=True,
        ))
        replay = self.root / "replay"
        self.collect("rust", replay)
        record = carry_review_decisions(
            original_output=original, recorded_output_dir=str(original), recorded_root=str(self.source),
            replay_output=replay, replay_summary={"root": str(self.source)},
        )
        self.assertTrue(record["case_bookmarks"][0]["carried"])

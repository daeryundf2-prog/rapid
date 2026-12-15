"""--replay-audit restores the media hash profile of old and new run audits (#131 with #146)."""

import argparse
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.cli.runops import apply_replay_audit


class ReplayMediaProfileTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.audit = Path(temp.name) / "rapidtriage-run-audit.json"

    def replay(self, options):
        self.audit.write_text(json.dumps({"command": "run", "provenance": {"options": options}}), encoding="utf-8")
        args = argparse.Namespace(replay_audit=str(self.audit))
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            try:
                apply_replay_audit(args, argparse.ArgumentParser(prog="rapidtriage"))
            except SystemExit:
                return None, errors.getvalue()
        return args, errors.getvalue()

    def test_new_audits_replay_their_recorded_profile(self):
        for profile in ("evidence", "full"):
            with self.subTest(profile=profile):
                args, errors = self.replay({
                    "mode": "fraud",
                    "media_hash_profile": profile,
                    "collector_options": {"media-image": {"media_hash_profile": profile}},
                })
                self.assertIsNotNone(args, errors)
                self.assertEqual(args.media_hash_profile, profile)
                self.assertEqual(args.replay_collector_options["media-image"], {"media_hash_profile": profile})

    def test_audits_before_selectable_media_hashing_replay_the_full_profile(self):
        args, errors = self.replay({"mode": "fraud", "collector_options": {}})
        self.assertIsNotNone(args, errors)
        self.assertEqual(args.media_hash_profile, "full")
        self.assertNotIn("media-image", args.replay_collector_options)

    def test_unsupported_or_inconsistent_media_options_are_still_refused(self):
        cases = {
            "unknown key": {"media_hash_profile": "evidence", "output": "/elsewhere"},
            "unknown profile": {"media_hash_profile": "sha512-only"},
            "differs from top level": {"media_hash_profile": "full"},
        }
        for name, media_options in cases.items():
            with self.subTest(name):
                args, errors = self.replay({
                    "mode": "fraud",
                    "media_hash_profile": "evidence",
                    "collector_options": {"media-image": media_options},
                })
                self.assertIsNone(args)
                self.assertIn("--replay-audit", errors)
        args, errors = self.replay({"mode": "fraud", "collector_options": {"browser": {"output": "/elsewhere"}}})
        self.assertIsNone(args)
        self.assertIn("cannot restore collector options for browser", errors)


if __name__ == "__main__":
    unittest.main()

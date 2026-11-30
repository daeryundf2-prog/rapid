"""Audit the digest policy actually used by a standalone manifest or docs search."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from rapidtriage.cli import main
from rapidtriage.core.audit import audit_path_for


class StandaloneMediaProfileTests(unittest.TestCase):
    def test_profile_and_audit_match_collected_hashes(self):
        with TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            source.mkdir()
            clip = source / "sample.mp4"
            clip.write_bytes(b"synthetic clip")
            for command, args in (("manifest", []), ("docs", ["-k", "sample"])):
                for profile, flags in (("evidence", []), ("full", ["--media-hash-profile", "full"])):
                    with self.subTest(command=command, profile=profile):
                        out = Path(tmp) / f"{command}-{profile}.json"
                        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                            self.assertEqual(main([command, str(source), "--output", str(out), *args, *flags]), 0)
                        audit = json.loads(audit_path_for(out).read_bytes())["provenance"]
                        self.assertEqual(audit["options"]["media_hash_profile"], profile)
                        row, = audit["media_hash_files"]
                        self.assertEqual(row["path"], str(clip.resolve()))
                        expected = ["md5", "sha1", "sha256"] if profile == "full" else ["md5", "sha256"]
                        self.assertEqual(row["algorithms"], expected)
                        if command == "manifest":
                            payload = json.loads(out.read_bytes())
                            artifact, = [a for p in payload["providers"] for a in p["artifacts"] if a["artifact_type"] == "media-video"]
                            self.assertEqual(sorted(artifact["details"]["hashes"]), expected)

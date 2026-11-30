"""Resume must bind each media row to the current poster bytes in the evidence tree."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.artifact_profiles import iter_payload_records
from rapidtriage.core.run import run_triage_mode


class PosterResumeTests(unittest.TestCase):
    def collect(self, root: Path, profile: str, *, resume: bool):
        output = root.parent / "run"
        summary = run_triage_mode(root, mode="fraud", output_dir=output, case_db=False,
                                  media_hash_profile=profile, resume=resume)
        path = output / "artifacts" / "rapidtriage-artifacts-media-image.json"
        payload = json.loads(path.read_bytes())
        self.assertEqual(payload["parser_errors"], [])
        rows = iter_payload_records(payload, payload_path=path, expand=True)
        videos = {Path(row["path"]).stem: row["details"] for row in rows if row["artifact_type"] == "media-video"}
        audit = json.loads(Path(summary["audit"]).read_bytes())["provenance"]["media_hash_files"]
        return videos, {Path(row["path"]).name: row["collection"] for row in audit}

    def assert_current_posters(self, root: Path, names: tuple[str, ...], videos: dict, decisions: dict) -> None:
        for name in names:
            with self.subTest(video=name):
                sidecars = videos[name]["preview_sidecars"]
                poster = root / f"{name}.png"
                if poster.exists():
                    self.assertEqual([row["path"] for row in sidecars], [str(poster)])
                    self.assertEqual(sidecars[0]["sidecar_hashes"]["sha256"], hashlib.sha256(poster.read_bytes()).hexdigest())
                else:
                    self.assertEqual(sidecars, [])
                self.assertNotIn("reused", decisions[f"{name}.mp4"])

    def test_added_changed_and_removed_posters_invalidate_unchanged_video_rows(self) -> None:
        for profile in ("evidence", "full"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve() / "evidence"
                root.mkdir()
                names = ("add", "change", "remove")
                for name in names:
                    (root / f"{name}.mp4").write_bytes(b"synthetic video")
                for name in ("change", "remove"):
                    (root / f"{name}.png").write_bytes(b"initial synthetic poster")

                self.collect(root, profile, resume=False)
                (root / "change.png").write_bytes(b"replacement poster")
                (root / "add.png").write_bytes(b"new poster")
                (root / "remove.png").unlink()
                self.assert_current_posters(root, names, *self.collect(root, profile, resume=True))

                # Removal-only deltas have an empty materialized scope.
                (root / "change.png").unlink()
                self.assert_current_posters(root, ("change",), *self.collect(root, profile, resume=True))

    def test_changed_and_new_videos_find_unchanged_posters(self) -> None:
        for profile in ("evidence", "full"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve() / "evidence"
                root.mkdir()
                names = ("changed", "new")
                for name in names:
                    (root / f"{name}.png").write_bytes(b"unchanged poster")
                (root / "changed.mp4").write_bytes(b"synthetic video")
                self.collect(root, profile, resume=False)
                for name in names:
                    (root / f"{name}.mp4").write_bytes(b"current video")
                self.assert_current_posters(root, names, *self.collect(root, profile, resume=True))

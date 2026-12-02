"""Media hashes identify the source bytes across hash profiles and poster reuse (PR #131)."""

import hashlib
import inspect
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from hypothesis import example, given, settings
from hypothesis import strategies as st
from PIL import Image

from rapidtriage.artifacts import media
from rapidtriage.core.artifact_profiles import iter_payload_records
from rapidtriage.core.run import RUN_PROFILES, run_triage_mode

HAS_HASH_PROFILES = "media_hash_profile" in inspect.signature(run_triage_mode).parameters


def write_media(root, data, color, poster_name):
    Image.new("RGB", (3, 3), color).save(root / poster_name)
    (root / "duplicate.png").write_bytes((root / poster_name).read_bytes())
    (root / "clip.mp4").write_bytes(data)
    (root / "sound.mp3").write_bytes(data + b"audio")


def collect(root, provider):
    records = list(provider.collect(root))
    return {Path(record.path).name: record.details for record in records}


def digests(path, algorithms):
    data = path.read_bytes()
    return {algorithm: hashlib.new(algorithm, data, usedforsecurity=False).hexdigest() for algorithm in algorithms}


class MediaHashProperties(unittest.TestCase):
    @settings(max_examples=12, derandomize=True, database=None)
    @given(
        data=st.binary(min_size=1, max_size=96),
        color=st.integers(min_value=0, max_value=0xFFFFFF),
        poster=st.sampled_from(["clip.poster.png", "clip.thumbnail.png", "clip.mp4.png"]),
    )
    def test_source_and_linked_poster_hashes_identify_their_own_bytes(self, data, color, poster):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_media(root, data, color, poster)
            rows = collect(root, media.MediaImageProvider())
            self.assertEqual(rows.keys(), {"clip.mp4", "sound.mp3", poster, "duplicate.png"})
            for name, record in rows.items():
                self.assertEqual(record["hashes"]["sha256"], digests(root / name, ["sha256"])["sha256"])
            link, = rows["clip.mp4"]["preview_sidecars"]
            self.assertEqual(Path(link["path"]), (root / poster).resolve())
            self.assertEqual(link["sidecar_hashes"], digests(root / poster, ["md5", "sha1", "sha256"]))
            self.assertEqual(link["source_sha256"], rows["clip.mp4"]["hashes"]["sha256"])

    @unittest.skipUnless(HAS_HASH_PROFILES, "PR #131 adds media hash profiles")
    @settings(max_examples=12, derandomize=True, database=None)
    @given(data=st.binary(min_size=1, max_size=96), color=st.integers(min_value=0, max_value=0xFFFFFF),
           profiles=st.permutations(("evidence", "full")))
    def test_a_cached_full_or_poster_digest_set_never_changes_a_rows_profile(self, data, color, profiles):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_media(root, data, color, "clip.poster.png")
            for profile in profiles:
                rows = collect(root, media.MediaImageProvider(profile))
                self.assertEqual(rows.keys(), {"clip.mp4", "sound.mp3", "clip.poster.png", "duplicate.png"})
                for name, record in rows.items():
                    algorithms = ["md5", "sha1", "sha256"] if profile == "full" or name == "sound.mp3" else ["md5", "sha256"]
                    self.assertEqual(record["hashes"], digests(root / name, algorithms))
                link, = rows["clip.mp4"]["preview_sidecars"]
                self.assertEqual(link["sidecar_hashes"], digests(root / "clip.poster.png", ["md5", "sha1", "sha256"]))

    @unittest.skipUnless(HAS_HASH_PROFILES, "PR #131 adds the media hash profile run option")
    @settings(max_examples=6, derandomize=True, database=None, deadline=None)
    @given(profile=st.sampled_from(["evidence", "full"]), color=st.integers(1, 0xFFFFFF),
           suffix=st.sampled_from([".png", ".mp4.png", ".poster.png", ".thumbnail.png"]))
    @example(profile="evidence", color=1, suffix=".png")
    def test_resume_binds_unchanged_videos_to_added_edited_and_removed_posters(self, profile, color, suffix):
        with tempfile.TemporaryDirectory() as tmp:
            root, output = Path(tmp) / "evidence", Path(tmp) / "run"
            root.mkdir()
            for name in ("new", "edited", "removed"):
                (root / (name + ".mp4")).write_bytes(b"sample video")
            for name in ("edited", "removed"):
                Image.new("RGB", (2, 2)).save(root / (name + suffix))

            media_only = replace(RUN_PROFILES["fraud"], artifacts_kinds=("media-image",))
            with patch.dict(RUN_PROFILES, {"fraud": media_only}):
                options = {"mode": "fraud", "output_dir": output, "media_hash_profile": profile, "case_db": False}
                run_triage_mode(root, **options)
                (root / ("removed" + suffix)).unlink()
                for name in ("new", "edited"):
                    Image.new("RGB", (3, 3), color).save(root / (name + suffix))
                run_triage_mode(root, **options, resume=True)

            path = output / "artifacts" / "rapidtriage-artifacts-media-image.json"
            rows = iter_payload_records(json.loads(path.read_bytes()), payload_path=path, expand=True)
            details = {Path(row["path"]).name: row["details"] for row in rows}
            self.assertEqual(details["removed.mp4"]["preview_sidecars"], [])
            self.assertNotIn("removed" + suffix, details)
            for name in ("new", "edited"):
                poster = root / (name + suffix)
                digest = hashlib.sha256(poster.read_bytes()).hexdigest()
                link, = details[name + ".mp4"]["preview_sidecars"]
                self.assertEqual(Path(link["path"]), poster.resolve())
                self.assertEqual(link["sidecar_hashes"]["sha256"], digest)
                self.assertEqual(details[poster.name]["hashes"]["sha256"], digest)

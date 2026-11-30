"""Synthetic file identities, cache audit order, and bounded poster decoding."""
import hashlib
import tempfile
import unittest
from pathlib import Path, PureWindowsPath
from unittest.mock import patch

from PIL import Image

from rapidtriage.artifacts import media
from rapidtriage.core import hash_cache
from rapidtriage.core.files import build_duplicate_content_groups
from rapidtriage.core.models import FileCandidate


class MediaCollectorRegressionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.addCleanup(hash_cache.reset_hash_cache)
        hash_cache.reset_hash_cache()

    def test_default_digest_pair_in_one_source_read(self):
        source = self.root / "clip.mp4"
        data = b"synthetic stream" * 150_000
        source.write_bytes(data)
        with patch.object(Path, "open", autospec=True, side_effect=Path.open) as reads:
            [(path, digests)] = media.iter_media_hashes([source])
        self.assertEqual(path, source)
        self.assertEqual(digests, {name: hashlib.new(name, data).hexdigest() for name in ("md5", "sha256")})
        self.assertEqual(reads.call_count, 1)

    def test_duplicate_detection_reuses_media_digest(self):
        paths = [self.root / name for name in ("one.png", "two.png")]
        for path in paths:
            path.write_bytes(b"synthetic duplicate")
        candidates = [FileCandidate(str(p), p.name, p.suffix, p.stat().st_size, "", 0, [], {}) for p in paths]
        for profile in ("full", "evidence"):
            with self.subTest(profile=profile):
                hash_cache.reset_hash_cache()
                rows = list(media.MediaImageProvider(profile).collect(self.root))
                with patch.object(Path, "open", side_effect=AssertionError("duplicate pass reopened source")):
                    group, = build_duplicate_content_groups(candidates)
                self.assertEqual(group["sha256"], rows[0].details["hashes"]["sha256"])
                self.assertEqual(group["file_count"], 2)

    def test_default_cache_assessment_and_snapshot_preserve_actual_algorithms(self):
        source = self.root / "clip.mp4"
        source.write_bytes(b"synthetic")
        [(path, digests)] = media.iter_media_hashes([source])
        snapshot = self.root / "cache.json"
        hash_cache.export_hash_cache_snapshot(snapshot)
        hash_cache.reset_hash_cache()
        self.assertEqual(hash_cache.import_hash_cache_snapshot(snapshot)["imported_count"], 1)
        assessment = hash_cache.hash_cache_assessment()
        self.assertEqual(assessment["algorithms"], ["md5", "sha256"])
        self.assertEqual(assessment["algorithm_count"], 2)
        self.assertEqual(assessment["hash_cache_manifest"]["algorithm_entry_counts"], {"md5": 1, "sha256": 1})
        with patch.object(Path, "open", side_effect=AssertionError("matching snapshot was reread")):
            self.assertEqual(list(media.iter_media_hashes([path])), [(path, digests)])
        self.assertEqual(set(hash_cache.compute_hashes_cached(source)), {"md5", "sha1", "sha256"})

    def test_full_cache_assessment_matches_serial_source_and_sidecar_accesses(self):
        source = self.root / "a.mp4"
        transcript = self.root / "a.srt"
        preview = self.root / "a.png"
        codec = self.root / "a.ffprobe.json"
        for path in (source, transcript, preview, codec):
            path.write_bytes(b"{}")
        # The legacy AV builder requests the source at each sidecar and again for its row.
        with patch.object(hash_cache, "_HASH_CACHE_SESSION_ID", "synthetic-session"):
            for path in (source, transcript, source, preview, source, codec, source, preview):
                hash_cache.compute_hashes_cached(path)
            expected = hash_cache.hash_cache_assessment()
        hash_cache.reset_hash_cache()
        with patch.object(hash_cache, "_HASH_CACHE_SESSION_ID", "synthetic-session"):
            list(media.MediaImageProvider("full").collect(self.root))
            self.assertEqual(hash_cache.hash_cache_assessment(), expected)

    def test_case_distinct_windows_paths_return_their_own_hash(self):
        root = self.root

        class WindowsSource(PureWindowsPath):
            def expanduser(self):
                return self

            def resolve(self):
                return root / ("first" if self.name == "Frame.jpg" else "second")

        paths = [WindowsSource("D:/sample") / n for n in ("Frame.jpg", "frame.jpg")]
        self.assertEqual(*paths)
        for p in paths:
            p.resolve().write_bytes(p.name.encode())
        for profile in ("full", "evidence"):
            with self.subTest(profile=profile):
                with media._media_hash_queue(profile) as queue:
                    for path, digests in queue.ordered(paths, {paths[0]}):
                        self.assertEqual(digests["sha256"], hashlib.sha256(path.name.encode()).hexdigest())

    def test_sidecar_digests_are_preserved_and_shared_poster_is_read_once(self):
        poster = self.root / "clip.png"
        data = b"synthetic shared poster"
        poster.write_bytes(data)
        for name in ("clip.wav", "clip.mp4"):
            (self.root / name).write_bytes(b"synthetic source")
        with patch.object(hash_cache, "compute_hashes_fresh", wraps=hash_cache.compute_hashes_fresh) as digest:
            rows = list(media.MediaImageProvider().collect(self.root))
        expected = {name: hashlib.new(name, data).hexdigest() for name in ("md5", "sha1", "sha256")}
        for row in rows:
            with self.subTest(row=row.path):
                if row.path == str(poster):
                    self.assertEqual(row.details["hashes"], {k: expected[k] for k in ("md5", "sha256")})
                else:
                    self.assertEqual(row.details["preview_sidecars"][0]["sidecar_hashes"], expected)
        self.assertEqual(sum(call.args[0] == poster for call in digest.call_args_list), 1)

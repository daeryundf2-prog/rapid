"""Synthetic file identities, cache audit order, and bounded poster decoding."""
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path, PureWindowsPath
from unittest.mock import patch

from PIL import Image

from rapidtriage.artifacts import media
from rapidtriage.artifacts.media.av_sidecars import find_transcript_sidecars
from rapidtriage.artifacts.media.text_sidecars import load_translation_sidecar
from rapidtriage.core import hash_cache
from rapidtriage.core.files import build_duplicate_content_groups
from rapidtriage.core.models import FileCandidate
from rapidtriage.core.ocr_queue.sidecars import (
    load_translation_sidecar as queue_translation_sidecar,
)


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
        # WHY: Model the legacy digest-cache accounting, which requests the source for each sidecar and its own row.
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

    def test_size_skips_preserve_header_dimensions_and_apply_to_posters(self):
        image = self.root / "clip.png"
        Image.new("RGB", (4, 3)).save(image)
        (self.root / "clip.mp4").write_bytes(b"synthetic")
        for limit, value in (("IMAGE_MAX_PIXELS", 10), ("IMAGE_MAX_SOURCE_BYTES", image.stat().st_size - 1)):
            with self.subTest(limit=limit), patch.object(media.pixels, limit, value), patch.object(
                media.records, limit, value, create=True
            ):
                video, still = media.MediaImageProvider().collect(self.root)
                preview = video.details["preview_sidecars"][0]["image_profile"]
                self.assertEqual(still.details["decode_status"], "skipped-too-large")
                self.assertEqual((still.details.get("width"), still.details.get("height")), (4, 3))
                self.assertEqual(still.details["dimension_source"], "image-header")
                self.assertEqual(preview["parse_status"], "skipped-too-large")
                self.assertFalse(preview["decoded"])
                self.assertEqual((preview["width"], preview["height"]), (4, 3))

    def test_byte_capped_webp_keeps_dimensions_without_opening_a_decoder(self):
        poster = self.root / "clip.webp"
        Image.new("RGB", (4, 3)).save(poster)
        (self.root / "clip.mp4").write_bytes(b"synthetic video")
        with (
            patch.object(media.pixels, "IMAGE_MAX_SOURCE_BYTES", poster.stat().st_size - 1),
            patch.object(media.records, "IMAGE_MAX_SOURCE_BYTES", poster.stat().st_size - 1),
            patch.object(media.pixels, "open_evidence_image", side_effect=AssertionError("opened over the byte cap")),
            patch.object(media.exif_profile, "open_evidence_image", side_effect=AssertionError("opened over the byte cap")),
        ):
            video, still = media.MediaImageProvider().collect(self.root)
        profile = video.details["preview_sidecars"][0]["image_profile"]
        self.assertEqual(profile["parse_status"], "skipped-too-large")
        self.assertEqual((profile["width"], profile["height"]), (4, 3))
        self.assertEqual(still.details["decode_status"], "skipped-too-large")
        self.assertEqual((still.details["width"], still.details["height"]), (4, 3))

    def test_default_webp_profile_uses_native_dimensions_when_pillow_is_unavailable(self):
        source = self.root / "still.webp"
        Image.new("RGB", (4, 3), "blue").save(source, lossless=True)
        if not media.image_decoder_available() or isinstance(media.cv2, media.PillowCv2Compat):
            self.skipTest("OpenCV is not installed")
        with (
            patch.object(media.pixels, "pillow_image", return_value=None),
            patch.object(media.exif_profile, "pillow_image", return_value=None),
            patch.object(media.records, "pillow_image", return_value=None),
        ):
            still, = media.MediaImageProvider().collect(self.root)
            self.assertTrue(still.details["decoded"])
            self.assertEqual((still.details["width"], still.details["height"]), (4, 3))
            with patch.object(media.pixels, "IMAGE_MAX_PIXELS", 10):
                capped, = media.MediaImageProvider().collect(self.root)
            self.assertFalse(capped.details["decoded"])
            self.assertEqual(capped.details["decode_status"], "skipped-too-large")
            self.assertEqual((capped.details["width"], capped.details["height"]), (4, 3))

    def test_corrupt_jpeg_header_keeps_unreadable_classification(self):
        source = self.root / "broken.jpg"
        source.write_bytes(b"\xff\xd8\xffsynthetic broken JPEG")
        for byte_limit in (media.IMAGE_MAX_SOURCE_BYTES, source.stat().st_size - 1):
            with self.subTest(byte_limit=byte_limit), patch.object(
                media.pixels, "IMAGE_MAX_SOURCE_BYTES", byte_limit
            ), patch.object(media.records, "IMAGE_MAX_SOURCE_BYTES", byte_limit), patch.object(
                media.records, "decode_image", side_effect=AssertionError("entered pixel decoder after header failure")
            ):
                row, = media.MediaImageProvider().collect(self.root)
                self.assertEqual(row.artifact_type, "media-image-unreadable")
                self.assertEqual(row.details["decode_status"], "decode-failed")
                self.assertEqual(row.details["coverage_status"], "unreadable-image-content")
                self.assertEqual(row.details["parser_confidence"], 0.35)
                self.assertTrue(row.details["decode_error"])

    def test_oversized_unsupported_container_keeps_its_heif_header_dimensions(self):
        def box(kind, data):
            return (len(data) + 8).to_bytes(4, "big") + kind + data

        source = self.root / "still.heic"
        extent = box(b"ispe", bytes(4) + (4).to_bytes(4, "big") + (3).to_bytes(4, "big"))
        source.write_bytes(
            box(b"ftyp", b"heic" + bytes(4) + b"mif1heic")
            + box(b"meta", bytes(4) + box(b"iprp", box(b"ipco", extent)))
        )
        with patch.object(media.pixels, "IMAGE_MAX_SOURCE_BYTES", 12), patch.object(
            media.records, "IMAGE_MAX_SOURCE_BYTES", 12
        ), patch.object(media.Image, "open", side_effect=OSError):
            row, = media.MediaImageProvider().collect(self.root)
        self.assertEqual(row.artifact_type, "media-image")
        self.assertEqual(row.details["decode_status"], "skipped-too-large")
        self.assertEqual((row.details["width"], row.details["height"], row.details["dimension_source"]), (4, 3, "heif-ispe"))

    def test_unavailable_header_reader_does_not_enter_pixel_decoder(self):
        # WHY: Block import as well as clearing the cached Pillow module so the artifact exercises
        # a genuinely missing header reader, not the late-availability case in test_web_pillow.py.
        source = self.root / "frame.png"
        Image.new("RGB", (4, 3)).save(source)
        with patch.object(media.pixels, "IMAGE_MAX_PIXELS", 10), patch.object(media.pixels, "Image", None), patch.dict(
            sys.modules, {"PIL": None, "PIL.Image": None}
        ), patch.object(
            media.records, "decode_image", side_effect=AssertionError("entered pixel decoder without checking dimensions")
        ):
            row = media.build_image_record(source, media_hash_profile="evidence")
        self.assertFalse(row.details["decoded"])
        self.assertEqual(row.details["decode_status"], "skipped-dimensions-unverified")
        self.assertEqual(row.artifact_type, "media-image")
        self.assertIn("Pillow", row.details["decode_reason"])
        self.assertEqual(row.details["perceptual_hash_status"], "unavailable: Pillow is not installed")

    def test_truncated_poster_with_valid_header_is_not_reported_as_decoded(self):
        source = self.root / "frame.png"
        Image.new("RGB", (40, 30)).save(source)
        source.write_bytes(source.read_bytes()[:45])
        profile = media.preview_image_profile(source)
        self.assertFalse(profile["decoded"])
        self.assertNotEqual(profile["parse_status"], "decoded")

    def test_a_stem_only_sidecar_beside_two_same_stem_files_is_not_adopted(self):
        for name in ("IMG_0001.JPG", "IMG_0001.HEIC", "clip.mp4", "clip.mov"):
            (self.root / name).write_bytes(b"x")
        (self.root / "IMG_0001.en.txt").write_text("translated", encoding="utf-8")
        (self.root / "clip.srt").write_text("1\n00:00:01,000 --> 00:00:02,000\nshared\n", encoding="utf-8")
        (self.root / "clip.mp4.srt").write_text("1\n00:00:01,000 --> 00:00:02,000\nown\n", encoding="utf-8")
        image, clip = self.root / "IMG_0001.JPG", self.root / "clip.mp4"

        def adopted():
            media.clear_sibling_stems_cache()
            translation = load_translation_sidecar(image).get("source_path", "")
            queued = queue_translation_sidecar(image).get("path", "")
            transcripts = [Path(str(row["path"])).name for row in find_transcript_sidecars(clip, source_sha256="0" * 64)]
            return Path(translation).name, Path(queued).name, transcripts

        self.assertEqual(adopted(), ("", "", ["clip.mp4.srt"]))
        (self.root / "IMG_0001.HEIC").unlink()
        (self.root / "clip.mov").unlink()
        self.assertEqual(adopted(), ("IMG_0001.en.txt", "IMG_0001.en.txt", ["clip.mp4.srt", "clip.srt"]))

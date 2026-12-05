"""Resume must bind each media row to the current poster bytes in the evidence tree."""

from __future__ import annotations

import hashlib
import json
import os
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

                # WHY: A removed poster must invalidate its video's artifact row even when the delta materializes no files.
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

    def test_subtitle_and_codec_changes_refresh_hashes_and_parsed_details(self) -> None:
        for sidecar, field, before, after in (
            ("clip.srt", "transcript_sidecars", b"1\n00:00:01,000 --> 00:00:02,000\nfirst\n",
             b"1\n00:00:01,000 --> 00:00:02,000\nsecond\n"),
            ("clip.mp4.ffprobe.json", "codec_metadata_sidecars", b'{"streams":[{"codec_name":"first"}]}',
             b'{"streams":[{"codec_name":"second"}]}'),
        ):
            with self.subTest(sidecar=sidecar), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve() / "evidence"
                root.mkdir()
                (root / "clip.mp4").write_bytes(b"synthetic video")
                path = root / sidecar
                path.write_bytes(before)
                self.collect(root, "evidence", resume=False)
                for data, expected in ((after, "second"), (None, None), (before, "first")):
                    if data is None:
                        path.unlink()
                    else:
                        path.write_bytes(data)
                    details = self.collect(root, "evidence", resume=True)[0]["clip"]
                    if data is None:
                        self.assertEqual(details[field], [])
                        continue
                    row, = details[field]
                    self.assertEqual(row["sidecar_hashes"]["sha256"], hashlib.sha256(data).hexdigest())
                    if field == "transcript_sidecars":
                        self.assertEqual(details["transcript_cue_samples"][0]["text"], expected)
                    else:
                        self.assertEqual(row["stream_profiles"][0]["codec_name"], expected)

    def test_image_resume_keeps_current_ocr_and_translation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "evidence"
            root.mkdir()
            image = root / "still.jpg"
            image.write_bytes(b"synthetic image")
            ocr = root / "still.jpg.ocr.txt"
            translation = root / "still.en.txt"
            ocr.write_bytes(b"initial OCR")
            translation.write_bytes(b"initial translation")
            self.collect(root, "evidence", resume=False)

            for changed, content in ((ocr, b"current OCR"), (translation, b"current translation"), (image, b"changed image")):
                changed.write_bytes(content)
                self.collect(root, "evidence", resume=True)
                path = root.parent / "run/artifacts/rapidtriage-artifacts-media-image.json"
                row, = iter_payload_records(json.loads(path.read_bytes()), payload_path=path, expand=True)
                for field, sidecar in (("ocr_sidecar", ocr), ("translation_sidecar", translation)):
                    self.assertEqual(row["details"][field]["source_sha256"], hashlib.sha256(sidecar.read_bytes()).hexdigest())

    def rewrite_in_place(self, path: Path, mask: int) -> None:
        before = path.stat()
        data = bytearray(path.read_bytes())
        data[-2] ^= mask
        with path.open("r+b") as handle:
            handle.write(data)
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))

    def media_rows(self, root: Path) -> dict[str, dict]:
        path = root.parent / "run/artifacts/rapidtriage-artifacts-media-image.json"
        rows = iter_payload_records(json.loads(path.read_bytes()), payload_path=path, expand=True)
        return {Path(row["path"]).name: row["details"] for row in rows}

    def assert_current_digests(self, root: Path, rows: dict[str, dict]) -> None:
        for name, details in rows.items():
            data = (root / name).read_bytes()
            self.assertEqual(details["hashes"]["sha256"], hashlib.sha256(data).hexdigest(), name)
            self.assertEqual(details["hashes"]["md5"], hashlib.md5(data, usedforsecurity=False).hexdigest(), name)
            for field in ("preview_sidecars", "transcript_sidecars"):
                for sidecar in details.get(field) or []:
                    current = hashlib.sha256(Path(sidecar["path"]).read_bytes()).hexdigest()
                    self.assertEqual(sidecar["sidecar_hashes"]["sha256"], current, sidecar["path"])

    def test_same_process_resumes_rehash_rewrites_that_keep_size_and_mtime(self) -> None:
        # WHY: A resumed run in the web console process keeps the metadata-keyed digest cache, so an
        # in-place rewrite with the same size, inode and mtime must not report earlier bytes' digests.
        # The video and its sidecars are recollected from the evidence tree, photo.png from the
        # rebuilt delta-scope hardlink, whose path, inode and mtime repeat on every resume.
        for changed in ("clip.mp4", "clip.png", "clip.srt", "photo.png"):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve() / "evidence"
                root.mkdir()
                (root / "clip.mp4").write_bytes(b"synthetic video")
                (root / "clip.png").write_bytes(b"initial synthetic poster")
                (root / "clip.srt").write_bytes(b"1\n00:00:01,000 --> 00:00:02,000\nfirst\n")
                (root / "photo.png").write_bytes(b"synthetic standalone photo")
                self.collect(root, "evidence", resume=False)

                for mask in (0x01, 0x02):
                    with self.subTest(resume=mask):
                        self.rewrite_in_place(root / changed, mask)
                        videos, decisions = self.collect(root, "evidence", resume=True)
                        self.assertEqual(videos["clip"]["hashes"]["sha256"], hashlib.sha256((root / "clip.mp4").read_bytes()).hexdigest())
                        self.assert_current_digests(root, self.media_rows(root))
                        if changed == "photo.png":
                            self.assertEqual(decisions["photo.png"], "recollected-changed-evidence")
                        else:
                            self.assertEqual(decisions["clip.mp4"], "collected")

    @unittest.skipIf(os.name == "nt", "a backslash is a path separator on Windows")
    def test_same_process_resume_rehashes_names_containing_a_backslash(self) -> None:
        # WHY: The fingerprint normalizes "\\" to "/" in relative_path; the digest cache keys on the
        # exact evidence path, so a POSIX file named odd\clip.mp4 must be invalidated by that name.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "evidence"
            root.mkdir()
            video = root / "odd\\clip.mp4"
            video.write_bytes(b"synthetic video")
            self.collect(root, "evidence", resume=False)
            self.rewrite_in_place(video, 0x01)
            self.collect(root, "evidence", resume=True)
            self.assert_current_digests(root, self.media_rows(root))

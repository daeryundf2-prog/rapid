"""Media collection policy, ordered source reads and compatibility with legacy rows."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import tempfile
import threading
import unittest
import wave
from collections import Counter
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts import media
from rapidtriage.cli import main
from rapidtriage.core import files, hash_cache
from rapidtriage.core.artifacts import media_hash_audit_files, run_artifact_collection
from rapidtriage.core.audit import audit_path_for
from rapidtriage.core.run import run_triage_mode


class MediaHashPolicyTests(unittest.TestCase):
    def test_run_audit_and_resume_follow_the_effective_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "source"
            source.mkdir()
            (source / "clip.mp4").write_bytes(b"synthetic video")
            output = base / "run"
            for profile, reuse in (("evidence", False), ("full", False), ("full", True)):
                summary = run_triage_mode(
                    source, mode="fraud", output_dir=output, case_db=False,
                    media_hash_profile=None if profile == "evidence" else profile, resume=output.is_dir(),
                )
                provenance = json.loads(Path(summary["audit"]).read_bytes())["provenance"]
                self.assertEqual(provenance["options"]["media_hash_profile"], profile)
                self.assertEqual(provenance["options"]["image_video_hash_algorithms"],
                                 ["md5", "sha1", "sha256"] if profile == "full" else ["md5", "sha256"])
                row, = provenance["media_hash_files"]
                self.assertEqual(row["path"], str((source / "clip.mp4").resolve()))
                self.assertEqual(row["algorithms"], ["md5", "sha1", "sha256"] if profile == "full" else ["md5", "sha256"])
                self.assertEqual(row["collection"], "reused-checkpoint" if reuse else "collected")

    def test_duplicate_file_records_have_all_digests_under_the_default_media_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            source.mkdir()
            data = b"synthetic duplicate image"
            names = ("first.png", "second.png", "clip.poster.png")
            for name in names:
                (source / name).write_bytes(data)
            (source / "clip.mp4").write_bytes(b"synthetic video")
            # WHY: The poster has a cached SHA-1 digest, unlike the standalone images with the same bytes.
            summary = run_triage_mode(source, mode="fraud", output_dir=Path(tmp) / "run")
            outputs = summary["outputs"]
            payload = json.loads(Path(outputs["files"]).read_bytes())
            expected = {name: hashlib.new(name, data).hexdigest() for name in ("md5", "sha1", "sha256")}
            group, = payload["duplicate_content_groups"]
            self.assertEqual(set(names), {Path(path).name for path in group["paths"]})
            candidates = {row["name"]: row["hashes"] for row in payload["candidates"] if row["name"] in names}
            self.assertEqual(candidates, dict.fromkeys(names, expected))
            with closing(sqlite3.connect(outputs["case_db"])) as db:
                records = {
                    Path(path).name: (md5, sha1, sha256)
                    for path, md5, sha1, sha256 in db.execute(
                        "SELECT path, hash_md5, hash_sha1, hash_sha256 FROM file_record WHERE extension = '.png'"
                    )
                }
            self.assertEqual(records, dict.fromkeys(names, tuple(expected.values())))

    def test_resume_rebuilds_partial_duplicate_file_hashes_from_older_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            source.mkdir()
            data = b"synthetic image"
            for name in ("first.png", "second.png"):
                (source / name).write_bytes(data)
            output = Path(tmp) / "run"
            summary = run_triage_mode(source, mode="fraud", output_dir=output, case_db=False)
            files_path = Path(summary["outputs"]["files"])
            for changed_input in (False, True):
                with self.subTest(changed_input=changed_input):
                    # WHY: Recreate the missing SHA-1 digest that older file rows could carry into a resumed run.
                    prior = json.loads(files_path.read_bytes())
                    prior["candidates"][0]["hashes"].pop("sha1", None)
                    files_path.write_text(json.dumps(prior), encoding="utf-8")
                    if changed_input:
                        (source / "new.txt").write_bytes(b"unrelated synthetic text")
                    run_triage_mode(source, mode="fraud", output_dir=output, case_db=False, resume=True)
                    rows = json.loads(files_path.read_bytes())["candidates"]
                    for row in rows:
                        if row["name"].endswith(".png"):
                            self.assertEqual(row["hashes"].get("sha1"), hashlib.sha1(data).hexdigest())

    def test_cli_full_and_default_audits_for_the_same_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "source"
            source.mkdir()
            clip = source / "sample.mp4"
            clip.write_bytes(b"synthetic video")
            for profile, flags in (("full", ["--media-hash-profile", "full"]), ("evidence", [])):
                output = base / f"{profile}.json"
                with redirect_stdout(io.StringIO()):
                    status = main(["artifacts", str(source), "--kind", "media-image", "--output", str(output), *flags])
                self.assertEqual(status, 0)
                audit = json.loads(audit_path_for(output).read_bytes())["provenance"]
                self.assertEqual(audit["options"]["media_hash_profile"], profile)
                row, = audit["media_hash_files"]
                self.assertEqual(row["path"], str(clip.resolve()))
                expected = ["md5", "sha1", "sha256"] if profile == "full" else ["md5", "sha256"]
                self.assertEqual(row["algorithms"], expected)
                payload = json.loads(output.read_bytes())
                artifact, = payload["artifacts"]
                self.assertEqual(sorted(artifact["details"]["hashes"]), expected)
                # WHY: The default evidence digest profile must be readable from the JSON without its audit;
                # the full profile keeps the legacy payload that carries no collector options.
                self.assertEqual(
                    payload.get("collector_options"),
                    None if profile == "full" else {"media_hash_profile": "evidence"},
                )

    def test_default_cli_hashes_audio_alias_even_when_the_target_has_no_extension(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "source"
            source.mkdir()
            target = source / "recording"
            with wave.open(str(target), "wb") as wav:
                wav.setparams((1, 2, 8000, 0, "NONE", "not compressed"))
                wav.writeframes(b"\x00\x00" * 32)
            try:
                (source / "recording.wav").symlink_to(target.name)
            except OSError as exc:
                if os.name != "nt":
                    raise
                self.skipTest(f"File symlinks unavailable: {exc}")
            output = base / "audio.json"
            with redirect_stdout(io.StringIO()):
                status = main(["artifacts", str(source), "--kind", "media-image", "--output", str(output)])
            self.assertEqual(status, 0)
            artifact, = json.loads(output.read_bytes())["artifacts"]
            data = target.read_bytes()
            expected = {name: hashlib.new(name, data, usedforsecurity=False).hexdigest() for name in ("md5", "sha1", "sha256")}
            self.assertEqual(artifact["details"]["hashes"], expected)
            audit_row, = json.loads(audit_path_for(output).read_bytes())["provenance"]["media_hash_files"]
            self.assertEqual(audit_row["algorithms"], sorted(expected))

    def test_full_legacy_serialized_rows(self) -> None:
        # WHY: Fix the resolved path and mtime so the golden SHA-256 digests cover every serialized
        # field, including derived manifests, without depending on the host.
        fixtures = (
            ("sample.jpg", b"synthetic invalid image", "dbb7b42bbbc07425b11d9f1d7478ccb6fb7c3f60cb456d70ee79a2d44fad9767"),
            ("sample.mp4", b"synthetic invalid video", "1a98c7eff097a6eeab5882b35defec0805809ad655b06aaf5a589915c1acf752"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            original = Path.cwd()
            try:
                os.chdir(tmp)
                paths = []
                for name, data, _ in fixtures:
                    path = Path(name)
                    path.write_bytes(data)
                    os.utime(path, ns=(1_700_000_000_000_000_000,) * 2)
                    paths.append(path)
                with (
                    patch.object(Path, "resolve", lambda self: self),
                    patch.object(media.provider, "sorted_evidence_files", return_value=paths),
                ):
                    records = list(media.MediaImageProvider("full").collect(Path(".")))
                for record, (_, _, expected) in zip(records, fixtures, strict=True):
                    data = json.dumps(record.to_dict(), ensure_ascii=False, separators=(",", ":")).encode()
                    self.assertEqual(hashlib.sha256(data).hexdigest(), expected)
            finally:
                os.chdir(original)

    def test_digests_read_each_source_once_and_emit_in_input_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp).resolve() / name for name in ("b.mp4", "a.jpg", "c.png")]
            data = bytes(range(256)) * 5000
            for path in paths:
                path.write_bytes(data)
            reads = Counter()
            second_opened = threading.Event()
            open_file = Path.open

            def count_open(path, *args, **kwargs):
                reads[path] += 1
                if path == paths[0]:
                    self.assertTrue(second_opened.wait(10), "a second digest worker must make progress")
                elif path == paths[1]:
                    second_opened.set()
                return open_file(path, *args, **kwargs)

            with patch.object(Path, "open", count_open):
                rows = list(media.iter_media_hashes(paths, media_hash_profile="full"))
            expected = {name: hashlib.new(name, data, usedforsecurity=False).hexdigest() for name in ("md5", "sha1", "sha256")}
            self.assertEqual(rows, [(path, expected) for path in paths])
            self.assertEqual(reads, dict.fromkeys(paths, 1))

    def test_indexed_media_hash_uses_the_current_checked_file_not_a_queued_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path = root / "edited.mp4"
            path.write_bytes(b"first local revision")
            earlier = hash_cache.compute_hashes_fresh(path, algorithms=("md5", "sha256"))
            current = b"the current local revision"
            path.write_bytes(current)
            with patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1", "RAPIDTRIAGE_COLLECT_ENGINE": "python"}):
                files.enable_evidence_path_cache(root, prefetch_hashes=False)
                try:
                    # WHY: Inject the stale digest without changing the indexed metadata to isolate
                    # whether collection trusts an unverified background result.
                    with patch.object(hash_cache, "compute_hashes_fresh", return_value=earlier):
                        [(hashed_path, hashes)] = media.iter_media_hashes([path])
                    self.assertEqual(hashed_path, path)
                    self.assertEqual(hashes["sha256"], hashlib.sha256(current).hexdigest())
                    self.assertEqual(hashes["md5"], hashlib.md5(current, usedforsecurity=False).hexdigest())
                finally:
                    files.disable_evidence_path_cache(root)

    def test_streamed_audit_includes_rows_beyond_preview_and_profile_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "source"
            root.mkdir()
            for name in ("c.jpg", "b.mp4", "a.wav"):
                (root / name).write_bytes(name.encode())
            for profile in ("evidence", "full"):
                options = {"media_hash_profile": profile} if profile == "full" else None
                payload = run_artifact_collection(
                    root, kind="media-image", collector_options=options, records_path=base / f"{profile}.jsonl",
                    preview_limit=1,
                )
                self.assertEqual(len(payload["artifacts"]), 1)
                if profile == "full":
                    self.assertNotIn("collector_options", payload)
                rows = media_hash_audit_files(payload, reused=True)
                self.assertEqual([Path(row["path"]).name for row in rows], ["a.wav", "b.mp4", "c.jpg"])
                for row in rows:
                    legacy = profile == "full" or row["path"].endswith(".wav")
                    self.assertEqual(row["algorithms"], ["md5", "sha1", "sha256"] if legacy else ["md5", "sha256"])
                    self.assertEqual(row["collection"], "reused-checkpoint")

    @unittest.skipUnless(media.Image is not None, "requires Pillow")
    def test_default_caps_keep_evidence_digest_and_record_skip_before_decoding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "frame.png"
            media.Image.new("RGB", (12, 10)).save(source)
            expected = {name: hashlib.new(name, source.read_bytes()).hexdigest() for name in ("md5", "sha256")}
            for cap, value in (("IMAGE_MAX_PIXELS", 119), ("IMAGE_MAX_SOURCE_BYTES", source.stat().st_size - 1)):
                with self.subTest(cap=cap), patch.object(media.pixels, cap, value), patch.object(
                    media.records, cap, value, create=True
                ), patch.object(
                    media.records, "decode_image", side_effect=AssertionError("over-limit source decoded"),
                ):
                    record, = media.MediaImageProvider().collect(source.parent)
                    self.assertEqual(record.details["hashes"], expected)
                    self.assertFalse(record.details.get("perceptual_hash"))
                    self.assertEqual(record.details["perceptual_hash_status"], "skipped: too large")
                    audit, = media_hash_audit_files({"artifacts": [record.to_dict()]})
                    self.assertEqual(audit["perceptual_hash_status"], "skipped: too large")
                    self.assertEqual(audit["algorithms"], ["md5", "sha256"])
            record, = media.MediaImageProvider().collect(source.parent)
            self.assertTrue(record.details["perceptual_hash"])
            audit, = media_hash_audit_files({"artifacts": [record.to_dict()]})
            self.assertEqual(audit["algorithms"], ["md5", "sha256", "average-hash"])
            legacy, = media.MediaImageProvider("full").collect(source.parent)
            self.assertEqual(legacy.details["perceptual_hash"], record.details["perceptual_hash"])
            self.assertNotIn("perceptual_hash_status", legacy.details)
            # WHY: Full still enforces the shared decoder pixel ceiling, but does not report
            # that limit as an evidence-profile size skip.
            with patch.object(media.pixels, "IMAGE_MAX_PIXELS", 1), patch.object(
                media.records, "decode_image", side_effect=AssertionError("over-limit source decoded"),
            ):
                guarded, = media.MediaImageProvider("full").collect(source.parent)
            self.assertEqual(guarded.details["decode_status"], "decoder-pixel-limit")
            self.assertNotIn("perceptual_hash_status", guarded.details)

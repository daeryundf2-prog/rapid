from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import build_parser, main
from rapidtriage.core import e01_hash
from rapidtriage.core.e01_hash import run_e01_streaming_hash


class _FakeEwfHandle:
    """WHY: a fake pyewf handle stands in for libewf so the media-hash evidence path is testable."""

    def __init__(self, media: bytes, hash_values: dict[str, str]) -> None:
        self._media = media
        self._hash_values = hash_values
        self._pos = 0

    def open(self, filenames: list[str]) -> None:
        self._filenames = list(filenames)

    def get_hash_values(self) -> dict[str, str]:
        return dict(self._hash_values)

    def get_media_size(self) -> int:
        return len(self._media)

    def get_chunk_size(self) -> int:
        return 32768

    def tell(self) -> int:
        return self._pos

    def read(self, size: int) -> bytes:
        chunk = self._media[self._pos : self._pos + size]
        self._pos += len(chunk)
        return chunk

    def close(self) -> None:
        pass


class _FakePyewf:
    def __init__(self, media: bytes, hash_values: dict[str, str]) -> None:
        self._media = media
        self._hash_values = hash_values

    def glob(self, filename: str) -> list[str]:
        return [filename]

    def handle(self) -> _FakeEwfHandle:
        return _FakeEwfHandle(self._media, self._hash_values)


class RapidTriageE01HashTests(unittest.TestCase):
    def test_e01_streaming_hash_writes_full_hash_and_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "case.E01"
            source.write_bytes((b"EVF" + b"A" * 1024) * 8)
            expected_sha256 = hashlib.sha256(source.read_bytes()).hexdigest()

            payload = run_e01_streaming_hash(
                source_path=source,
                output_dir=root / "hash-out",
                algorithms=("sha256", "md5"),
                chunk_size=1024,
                checkpoint_interval_bytes=2048,
            )
            checkpoint = json.loads(Path(payload["outputs"]["checkpoint"]).read_text(encoding="utf-8"))

            self.assertTrue(Path(payload["outputs"]["json"]).is_file())
            self.assertTrue(Path(payload["outputs"]["markdown"]).is_file())

        self.assertEqual(payload["profile_version"], "e01-streaming-full-hash-v1")
        self.assertEqual(payload["digests"]["sha256"], expected_sha256)
        self.assertEqual(payload["bytes_hashed"], payload["source"]["size_bytes"])
        self.assertEqual(checkpoint["status"], "complete")
        self.assertEqual(checkpoint["bytes_hashed"], payload["source"]["size_bytes"])
        self.assertTrue(payload["background_job_ready"])
        self.assertRegex(payload["manifest_sha256"], r"^[0-9a-f]{64}$")

    def test_e01_hash_cli_emits_json(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["e01-hash", "case.E01", "--output-dir", "out"])
        self.assertEqual(args.command, "e01-hash")

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "case.E01"
            source.write_bytes(b"EVF-cli-hash")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main(
                    [
                        "e01-hash",
                        str(source),
                        "--output-dir",
                        str(root / "hash-out"),
                        "--algorithm",
                        "sha256",
                        "--chunk-size",
                        "4",
                        "--checkpoint-interval-bytes",
                        "4",
                        "--json",
                    ]
                )
            payload = json.loads(stdout.getvalue())

        self.assertEqual(exit_code, 0)
        self.assertEqual(payload["digests"]["sha256"], hashlib.sha256(b"EVF-cli-hash").hexdigest())

    def test_ewf_media_hash_matches_embedded_hash(self) -> None:
        media = b"decoded evidence bytes" * 10
        media_md5 = hashlib.md5(media).hexdigest()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "case.E01"
            source.write_bytes(b"EVF container bytes, not the media")
            with patch.object(e01_hash, "pyewf", _FakePyewf(media, {"MD5": media_md5})):
                payload = run_e01_streaming_hash(source_path=source, output_dir=root / "hash-out")
        self.assertTrue(payload["media"]["available"])
        self.assertEqual(payload["media"]["digests"]["md5"], media_md5)
        self.assertEqual(payload["media"]["embedded_hashes"]["md5"], media_md5)

    def test_ewf_media_hash_differs_from_embedded_hash(self) -> None:
        media = b"decoded evidence bytes" * 10
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "case.E01"
            source.write_bytes(b"EVF container bytes, not the media")
            with patch.object(e01_hash, "pyewf", _FakePyewf(media, {"MD5": "0" * 32})):
                payload = run_e01_streaming_hash(source_path=source, output_dir=root / "hash-out")
        self.assertTrue(payload["media"]["available"])
        self.assertNotEqual(payload["media"]["digests"]["md5"], payload["media"]["embedded_hashes"]["md5"])

    def test_the_command_says_whether_the_stored_hash_agrees(self) -> None:
        media = b"decoded evidence bytes" * 10
        sha1, md5 = hashlib.sha1(media).hexdigest(), hashlib.md5(media).hexdigest()
        cases: tuple[tuple[dict[str, str], str, dict[str, str]], ...] = (
            ({"MD5": md5.upper(), "SHA1": sha1}, "matched", {"md5": "matched", "sha1": "matched"}),
            ({"MD5": "0" * 32, "SHA1": sha1}, "mismatched", {"md5": "mismatched", "sha1": "matched"}),
            ({}, "not-compared", {}),
        )
        for stored, status, algorithms in cases:
            for as_json in (False, True):
                with self.subTest(status, json=as_json), tempfile.TemporaryDirectory() as temp:
                    source = Path(temp) / "case.E01"
                    source.write_bytes(b"EVF container bytes, not the media")
                    command = ["e01-hash", str(source), "--output-dir", str(Path(temp) / "out"), *(["--json"] if as_json else [])]
                    out, err = io.StringIO(), io.StringIO()
                    with patch.object(e01_hash, "pyewf", _FakePyewf(media, stored)), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        self.assertEqual(main(command), 0)
                    payload = json.loads((Path(temp) / "out" / "e01-streaming-hash.json").read_text(encoding="utf-8"))
                    check = payload["media"]["stored_hash_check"]
                    self.assertEqual((check["status"], check["algorithms"]), (status, algorithms))
                    self.assertEqual(check["message_ko"] in err.getvalue(), as_json and status != "matched")
                    # WHY: evidence: one equal hash shows that the content did not change, so nothing may say that it did.
                    self.assertNotIn("조각이 섞였을", check["message_ko"])
                    if as_json:
                        self.assertEqual(json.loads(out.getvalue())["media"]["stored_hash_check"], check)
                    else:
                        self.assertIn(check["message_ko"], out.getvalue())

    def test_a_source_that_changes_while_it_is_hashed_has_no_hash(self) -> None:
        """FIPS 180-4 digests one message: bytes read before and after a write belong to no state of the file."""
        for change in ("grow", "same-size"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temp:
                source = Path(temp) / "memory.raw"
                source.write_bytes(b"A" * 4096)
                original = e01_hash.write_e01_hash_checkpoint

                def changing(*args, source=source, change=change, original=original, **kwargs) -> None:
                    original(*args, **kwargs)
                    if kwargs["bytes_hashed"] == 1024:
                        with source.open("r+b") as handle:
                            handle.seek(0 if change == "same-size" else 4096)
                            handle.write(b"B" * 10)
                        stamp = source.stat().st_mtime_ns + 1_000_000_000
                        os.utime(source, ns=(stamp, stamp))

                with patch.object(e01_hash, "write_e01_hash_checkpoint", changing), self.assertRaisesRegex(e01_hash.E01StreamingHashError, "memory.raw"):
                    run_e01_streaming_hash(source_path=source, output_dir=Path(temp) / "out", chunk_size=1024, checkpoint_interval_bytes=1024)
                self.assertFalse((Path(temp) / "out" / "e01-streaming-hash.json").exists())
                checkpoint = json.loads((Path(temp) / "out" / "e01-streaming-hash-checkpoint.json").read_text(encoding="utf-8"))
                self.assertEqual(checkpoint["status"], "running")

    def test_ewf_media_hash_unavailable_without_pyewf(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "case.E01"
            source.write_bytes(b"EVF container bytes")
            with patch.object(e01_hash, "pyewf", None):
                payload = run_e01_streaming_hash(source_path=source, output_dir=root / "hash-out")
        self.assertFalse(payload["media"]["available"])
        self.assertEqual(payload["media"]["digests"], {})
        self.assertEqual(payload["media"]["embedded_hashes"], {})

    def test_ewf_media_hash_not_computed_for_non_e01_source(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "case.bin"
            source.write_bytes(b"not an EWF image")
            payload = run_e01_streaming_hash(source_path=source, output_dir=root / "hash-out")
        self.assertFalse(payload["media"]["available"])


if __name__ == "__main__":
    unittest.main()

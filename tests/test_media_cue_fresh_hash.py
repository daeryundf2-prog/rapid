"""A media cue citation hashes the media and its sidecar as they are now, not from the metadata-keyed cache."""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path

HAS_FASTAPI = True
try:
    from rapidtriage.api.app.media import build_media_cue_package
except ModuleNotFoundError as exc:
    if exc.name != "fastapi":
        raise
    HAS_FASTAPI = False

from rapidtriage.core.submission import compute_hashes

SRT = "1\n00:00:01,000 --> 00:00:02,000\n안녕하세요\n\n"


def rewrite_keeping_metadata(path: Path, data: bytes) -> None:
    """Same size, same inode, mtime restored: what ``touch -r`` after an in-place edit leaves."""
    before = path.stat()
    with path.open("r+b") as handle:
        handle.write(data)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))


@unittest.skipUnless(HAS_FASTAPI, "fastapi is not installed")
class MediaCueFreshHashTests(unittest.TestCase):
    def test_cue_citation_hashes_rewritten_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            media = Path(tmp) / "call.mp3"
            sidecar = Path(tmp) / "call.srt"
            media.write_bytes(b"A" * 4096)
            sidecar.write_text(SRT, encoding="utf-8")
            compute_hashes(media)  # WHY: warm the metadata-keyed cache with the old bytes
            compute_hashes(sidecar)
            rewrite_keeping_metadata(media, b"B" * 4096)
            new_srt = SRT.replace("안녕", "잘가").encode("utf-8")
            rewrite_keeping_metadata(sidecar, new_srt)
            package = build_media_cue_package(
                run_id="run-media", source_path=media, sidecar_index=1, cue_index=1, include_source_hashes=True
            )
        fresh = hashlib.sha256(b"B" * 4096).hexdigest()
        self.assertEqual(package["source_hashes"]["sha256"], fresh)
        self.assertEqual(package["media_cue_proof_manifest"]["cue"]["source_sha256"], fresh)
        self.assertEqual(package["sidecar_sha256"], hashlib.sha256(new_srt).hexdigest())


if __name__ == "__main__":
    unittest.main()

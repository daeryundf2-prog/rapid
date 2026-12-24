"""Bounded EWF model: both families and all eight subsets of the first three letter suffixes."""

import hashlib
import unittest
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory

from rapidtriage.api.app.case_workspace import evidence_size_bytes
from rapidtriage.core.browse import browse_directory
from rapidtriage.core.e01 import (
    build_e01_segment_set_profile,
    discover_e01_segments,
    e01_source_signature,
)
from rapidtriage.core.e01_hash import run_e01_streaming_hash
from rapidtriage.core.run.approved_image import image_input_paths


class SegmentSetModel(unittest.TestCase):
    def test_numeric_to_letter_cutover(self):
        for family in ("E", "Ex"):
            with TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                numeric = [root / f"disk.{family}{n:02}" for n in range(1, 100)]
                tail = [root / f"disk.{family}{s}" for s in ("AA", "AB", "AC")]
                selected = numeric[0]
                for path in numeric:
                    path.write_bytes(b"n")
                for suffix in ("txt", "jpg", "exe", "ExAA" if family == "E" else "EAA"):
                    (root / f"disk.{suffix}").write_bytes(b"unrelated")
                for bits in product((True, False), repeat=len(tail)):
                    for path, present in zip(tail, bits, strict=True):
                        if present:
                            path.write_bytes(b"xx")
                        else:
                            path.unlink(missing_ok=True)
                    prefix = bits.index(False) if False in bits else len(bits)
                    expected = numeric + tail[:prefix]
                    self.assertEqual(image_input_paths(selected), expected)
                    self.assertEqual(discover_e01_segments(selected), expected, (family, bits))
                    self.assertEqual(evidence_size_bytes(selected), 99 + 2 * prefix)
                    profile = build_e01_segment_set_profile(selected)
                    self.assertEqual(profile["segment_numbers"], list(range(1, len(expected) + 1)))
                    signature = e01_source_signature(selected)
                    self.assertEqual([row["path"] for row in signature["segments"]], list(map(str, expected)))
                    listed = browse_directory(root)["entries"]
                    self.assertEqual({entry["name"] for entry in listed if entry["evidence_candidate"]},
                                     {path.name for path in expected})

    def test_container_hash_includes_the_first_letter_segment_without_writing_inputs(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "input"
            root.mkdir()
            parts = [root / f"set.E{n:02}" for n in range(1, 100)] + [root / "set.EAA"]
            for n, path in enumerate(parts, 1):
                path.write_bytes(bytes([n]))

            def snapshot():
                return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in root.iterdir()}

            original = snapshot()
            for chunk_size in (1, 128):
                result = run_e01_streaming_hash(source_path=parts[0], output_dir=root.parent / f"out-{chunk_size}",
                                                algorithms=("sha256",), chunk_size=chunk_size)
                self.assertEqual(result["bytes_hashed"], 100)
                self.assertEqual(result["digests"]["sha256"], hashlib.sha256(bytes(range(1, 101))).hexdigest())
                self.assertEqual([r["segment_number"] for r in result["segment_digests"]], list(range(1, 101)))
                self.assertEqual(snapshot(), original)

"""Check checkpoint write amplification with one-byte synthetic inputs."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import carving


class CheckpointVolumeTests(unittest.TestCase):
    def test_large_source_sets_do_not_rewrite_full_checkpoints_per_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for count in (128, 256, 512):
                with self.subTest(count=count):
                    root = base / f"input-{count}"
                    root.mkdir()
                    for n in range(count):
                        (root / f"{n}.bin").write_bytes(b"x")
                    with patch.object(carving.run, "_write_checkpoint", wraps=carving._write_checkpoint) as writes:
                        report = carving.run_bounded_carving(root, base / f"out-{count}", kinds=["pdf"])
                    self.assertEqual(report["summary"]["scanned_file_count"], count)
                    self.assertLessEqual(writes.call_count, 4)

    def test_interrupted_journal_replays_only_durable_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "inputs"
            root.mkdir()
            files = [root / f"{i}.bin" for i in range(4)]
            for i, path in enumerate(files):
                path.write_bytes(f"%PDF-1.4\n{i}\n%%EOF".encode())
            out = root / "out"
            scan = carving._scan_source

            def interrupt(path, **kwargs):
                if path == files[-1]:
                    raise KeyboardInterrupt
                return scan(path, **kwargs)

            with patch.object(carving.run, "_scan_source", side_effect=interrupt):
                with self.assertRaises(KeyboardInterrupt):
                    carving.run_bounded_carving(root, out, kinds=["pdf"], extract=True)
            journal = (out / carving.CARVE_CHECKPOINT_NAME).with_suffix(".jsonl")
            with journal.open("ab") as handle:
                handle.write(b'{"source":"3.bin"')
            with patch.object(carving.run, "_scan_source", wraps=scan) as scans:
                result = carving.run_bounded_carving(root, out, kinds=["pdf"], extract=True, resume=True)
            self.assertEqual([call.args[0] for call in scans.call_args_list], files[-1:])
            self.assertEqual(result["summary"]["scanned_file_count"], 4)
            self.assertEqual([row["source_path"] for row in result["entries"]], list(map(str, files)))
            self.assertFalse(journal.exists())

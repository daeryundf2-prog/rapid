import os
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path

from rapidtriage.core import files
from tests.collection_patch import patch_lookup


class ProviderOpenTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "source.txt"
        self.payload = "sample\r\n".encode("utf-16le")
        self.path.write_bytes(self.payload)
        self.expected = self.path.stat()
        self.provider_path = files._SnapshotPath(self.path)
        # Exercise provider I/O independently of the admission policy. The
        # expectation can come directly from enumeration without any prefetched head.
        lookups = ExitStack()
        self.addCleanup(lookups.close)
        lookups.enter_context(patch_lookup("read_expectation", return_value=(self.path, self.expected)))
        self.changed = lookups.enter_context(patch_lookup("note_changed"))

    def test_open_preserves_native_file_semantics_and_explicit_close(self):
        with self.provider_path.open("rt", buffering=2, encoding="utf-16le", errors="strict", newline="") as stream:
            self.assertEqual(list(stream), ["sample\r\n"])
            self.assertEqual(os.fstat(stream.fileno()).st_ino, self.expected.st_ino)
        for method in ("close", "__exit__"):
            with self.subTest(method=method):
                self.path.write_bytes(self.payload)
                os.utime(self.path, ns=(self.expected.st_atime_ns, self.expected.st_mtime_ns))
                stream = self.provider_path.open("rb", buffering=0)
                self.assertEqual(stream.read(2), self.payload[:2])
                self.path.write_bytes(b"changed")
                with self.assertRaisesRegex(OSError, "changed during collection"):
                    if method == "close":
                        stream.close()
                    else:
                        stream.__exit__(None, None, None)
                self.assertTrue(stream.closed)
                stream.close()
        self.assertEqual(self.changed.call_count, 2)

    def test_read_bytes_and_read_text_refuse_replacement(self):
        self.assertEqual(self.provider_path.read_text(encoding="utf-16le"), "sample\n")
        self.assertEqual(self.provider_path.read_bytes(), self.payload)
        self.path.rename(self.path.with_suffix(".original"))
        self.path.write_bytes(self.payload)
        for read in (self.provider_path.read_bytes, lambda: self.provider_path.read_text(encoding="utf-16le")):
            with self.assertRaisesRegex(OSError, "changed during collection"):
                read()
        self.assertEqual(self.changed.call_count, 2)

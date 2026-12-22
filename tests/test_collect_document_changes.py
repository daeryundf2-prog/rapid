import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import docs, files


class DocumentChangeTests(unittest.TestCase):
    def setUp(self):
        setting = patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"})
        setting.start()
        self.addCleanup(setting.stop)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.path = self.root / "note.txt"
        self.path.write_bytes(b"old text")
        files.enable_evidence_path_cache(self.root, prefetch_hashes=False)
        self.addCleanup(files.disable_evidence_path_cache, self.root)

    def assert_document_error(self):
        spooled = []
        payload = docs.run_docs_search(
            self.root, ["text"], manifest={}, text_sink=lambda *row: spooled.append(row),
        )
        candidate, = payload["candidates"]
        self.assertEqual(candidate["size"], len(b"old text"))
        self.assertEqual(candidate["text_status"], "error")
        self.assertEqual(candidate["text_length"], 0)
        self.assertEqual(payload["results"], [])
        error, = payload["extraction_errors"]
        self.assertEqual((error["path"], error["reason"]), (str(self.path), "changed-during-collection"))
        self.assertEqual(spooled[0][:2], (str(self.path), ""))
        self.assertTrue(spooled[0][2])

    def test_document_changed_after_candidate_selection(self):
        scan = docs.scan_document_candidates

        def edit_after_scan(*args, **kwargs):
            candidates = scan(*args, **kwargs)
            self.path.write_bytes(b"replacement text")
            return candidates

        with patch.object(docs.document_search, "scan_document_candidates", edit_after_scan):
            self.assert_document_error()

    def test_document_changed_during_extraction(self):
        decode = docs.extraction.decode_text_bytes

        def edit_during_decode(data):
            self.path.write_bytes(b"replacement text")
            return decode(data)

        with patch.object(docs.extraction, "decode_text_bytes", edit_during_decode):
            self.assert_document_error()

    def test_document_changed_before_selection_retains_enumerated_metadata(self):
        self.path.write_bytes(b"replacement text")
        self.assert_document_error()

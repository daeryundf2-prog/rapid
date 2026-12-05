"""Indexed-document review must identify the object each digest describes."""

import hashlib
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path

from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.review import load_review_target_match
from rapidtriage.core.case_db.search import build_source_reference


class MediaReviewHashScopeTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.db = CaseDatabase(Path(scratch.name) / "case.db")
        self.db.initialize()
        self.db.create_case(case_id="sample", examiner="test")
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.connection = stack.enter_context(self.db.connect())
        self.source_hashes = {name: hashlib.new(name, b"container").hexdigest() for name in ("md5", "sha1", "sha256")}
        self.file_hash = hashlib.sha256(b"video").hexdigest()
        self.connection.execute(
            """INSERT INTO evidence_source (id, citation_id, case_id, display_name, source_type,
               original_path, hash_md5, hash_sha1, hash_sha256, added_at)
               VALUES (1, 'source', 'sample', 'sample', 'raw', 'sample.raw', ?, ?, ?, 't')""",
            tuple(self.source_hashes.values()),
        )
        self.connection.execute(
            """INSERT INTO file_record (id, citation_id, case_id, evidence_source_id, path, normalized_path,
               hash_sha256, created_at) VALUES (1, 'file', 'sample', 1, 'clip.mp4', 'clip.mp4', ?, 't')""",
            (self.file_hash,),
        )

    def test_review_document_hashes_identify_exactly_the_displayed_object(self):
        for file_id, path, expected in ((1, "clip.mp4", {"sha256": self.file_hash}), (None, "sample.raw", self.source_hashes)):
            with self.subTest(path=path):
                document = self.connection.execute(
                    """INSERT INTO indexed_document (citation_id, case_id, evidence_source_id, file_record_id,
                       source_type, title, body, indexed_at) VALUES (?, 'sample', 1, ?, 'text', 'title', 'sample', 't')""",
                    (path, file_id),
                )
                row = load_review_target_match(self.connection, "sample", target_type="indexed_document", target_id=str(document.lastrowid))
                ref = build_source_reference(row)
                self.assertEqual((ref["path"], ref["source_hashes"]), (path, expected))
                if file_id:
                    self.assertEqual(row["metadata"]["evidence_path"], "sample.raw")
                    self.assertEqual(row["metadata"]["evidence_hashes"], self.source_hashes)

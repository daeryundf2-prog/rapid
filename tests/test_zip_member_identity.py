"""ZIP names use the central directory spelling, including dot components."""

import unittest
from io import BytesIO
from zipfile import ZipFile

from rapidtriage.core.docs.archive_members import ArchiveScan, ContainerDocuments
from rapidtriage.core.docs.document_search import _extract_candidate_text
from rapidtriage.core.memory_file import MemoryFile


class ZipIdentityTests(unittest.TestCase):
    def test_distinct_names_must_not_read_the_same_body(self):
        stream = BytesIO()
        names = {"dir/./note.txt": "first", "dir/note.txt": "second", "dir//note.txt": "third"}
        with ZipFile(stream, "w") as archive:
            for name, body in names.items():
                archive.writestr(name, body)
        source = MemoryFile.holding("demo.zip", stream.getvalue())
        with ContainerDocuments() as files:
            bodies = {}
            for candidate in ArchiveScan().candidates(source, files):
                text, error, _ = _extract_candidate_text(candidate, files)
                self.assertFalse(error)
                bodies[str(candidate.path).split("::", 1)[1]] = text.text
        self.assertEqual(bodies, names)

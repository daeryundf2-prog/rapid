import tempfile
import unittest
from pathlib import Path
from struct import pack

from rapidtriage.artifacts.unified_log import UnifiedLogProvider
from tests.unified_log_fixture import make_uuidtext, write_fixture
from tests.unified_trace_fixture import MAIN, entry, make_trace, packed_chunkset


class CollectionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def put(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        return path

    def render(self, template, items):
        store = self.root / "test.logarchive"
        write_fixture(store, store)
        self.put(
            f"test.logarchive/{MAIN[:2]}/{MAIN[2:]}",
            make_uuidtext([(0x100, template + b"\0")], "/synthetic/demo"),
        )
        event = entry(4, 1, 0x202, 0x100, 1, pack("<IH", 0, 7) + items)
        self.put(
            "test.logarchive/Persist/sample.tracev3",
            make_trace(records=event, chunkset=packed_chunkset),
        )
        return next(iter(UnifiedLogProvider().collect(self.root))).details

    def test_text_precision(self):
        items = bytes([34, 1]) + pack("<BBHH", 34, 4, 0, 7) + "서울".encode() + b"\0"
        self.assertEqual(self.render(b"name=%.3s", items)["message"], "name=서")
        self.assertEqual(
            self.render(b"name=%.4s", items)["message_status"], "rendered-truncated"
        )

from struct import pack

from rapidtriage.artifacts.unified_log import UnifiedLogProvider
from tests.test_export_row_readers import TemporaryRoot
from tests.unified_log_fixture import make_uuidtext, write_fixture
from tests.unified_trace_fixture import MAIN, entry, make_trace, packed_chunkset


class UnifiedFormatTests(TemporaryRoot):
    def render(self, template, items):
        store = self.root / "test.logarchive"
        write_fixture(store, store)
        self.write(
            f"test.logarchive/{MAIN[:2]}/{MAIN[2:]}",
            make_uuidtext([(0x100, template + b"\0")], "/synthetic/demo"),
        )
        event = entry(4, 1, 0x202, 0x100, 1, pack("<IH", 0, 7) + items)
        self.write(
            "test.logarchive/Persist/sample.tracev3",
            make_trace(records=event, chunkset=packed_chunkset),
        )
        return next(iter(UnifiedLogProvider().collect(self.root))).details

    def test_text_precision(self):
        items = bytes([34, 1]) + pack("<BBHH", 34, 4, 0, 7) + "서울".encode() + b"\0"
        self.assertEqual(self.render(b"name=%.3s", items)["message"], "name=서")
        self.assertEqual(self.render(b"name=%.4s", items)["message_status"], "rendered-truncated")

    def test_negative_precision(self):
        count = pack("<BBi", 16, 4, -1)
        items = bytes([34, 2]) + count + pack("<BBHH", 34, 4, 0, 7) + "서울".encode() + b"\0"
        self.assertEqual(self.render(b"name=%.*s", items)["message"], "name=서울")

    def test_integer_formats(self):
        for template, n, expected in [
            (b"%#x", 0, "0"),
            (b"%.0d", 0, ""),
            (b"%08.4d", 12, "    0012"),
        ]:
            with self.subTest(template=template):
                row = self.render(b"id=" + template, bytes([2, 1]) + pack("<BBi", 2, 4, n))
                self.assertEqual(row["message"], "id=" + expected)

import io
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.execution.srum_export import (
    build_srum_record,
    srum_export_row_has_required_columns,
)
from rapidtriage.artifacts.windows.filesystem.imports import (
    _import_rows,
    build_filesystem_record,
)
from rapidtriage.artifacts.windows.search_index.exports import build_search_index_entry


class FileColumnTests(unittest.TestCase):
    def test_counter_attribution(self):
        row = {"앱 이름": "T", "수신 바이트": "100", "송신 바이트": "0"}
        self.assertTrue(srum_export_row_has_required_columns(row))
        d = build_srum_record(Path("srum.csv"), {}, row, 0, "utf-8").details
        self.assertEqual((d["bytes_sent"], d["bytes_received"]), (0, 100))
        self.assertEqual(d["srum_counter_source_columns"]["bytes_sent"], "송신 바이트")
        self.assertEqual(d["raw"], row)

    def test_file_columns(self):
        path = Path("mft.csv")
        stream = io.BytesIO("내보내기\n\n이름,파일 경로,크기(바이트),번호\na.txt,/a.txt,20,1".encode("cp949"))
        row, = _import_rows(path, stream)
        d = build_filesystem_record(path, "mft", row, 0, source_hashes={}).details
        self.assertEqual((d["file_path"], d["file_size"], d["record_number"]), ("/a.txt", 20, ""))
        self.assertEqual(d["raw"]["번호"], "1")
        d = build_search_index_entry(Path("search-index.csv"), row, 0, {}, "cp949").details
        self.assertEqual((d["item_path"], d["file_name"], d["size"]), ("/a.txt", "a.txt", "20"))

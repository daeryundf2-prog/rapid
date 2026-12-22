"""JSON Lines readers that skip a line that is not JSON: only a line break ends a line. A string may hold U+2028,
U+2029 and U+0085 as they are (RFC 8259 7: only the quotation mark, the backslash and U+0000-U+001F are escaped)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.memory import volatility
from rapidtriage.artifacts.windows.browser.ai_export_rows import (
    parse_ai_export_payloads,
)
from rapidtriage.artifacts.windows.execution import srum_export
from rapidtriage.artifacts.windows.filesystem import imports as filesystem_imports
from rapidtriage.artifacts.windows.search_index import exports as search_exports
from rapidtriage.core import frametrace_import
from rapidtriage.core.worker import parse_jsonl_records


class LineSeparatorTests(unittest.TestCase):
    def test_a_string_with_a_line_separator_is_one_row(self) -> None:
        rows = [{"name": "one\u2028two"}, {"name": "next"}]
        text = "".join(json.dumps(row, ensure_ascii=False) + "\r\n" for row in rows)
        self.assertEqual(parse_ai_export_payloads(text, suffix=".jsonl"), rows)
        self.assertEqual(list(search_exports.iter_json_rows(text.encode(), json_lines=True)), rows)
        self.assertEqual(parse_jsonl_records(text), (rows, []))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pslist.jsonl"
            path.write_bytes(text.encode())
            for reader in (srum_export.iter_json_rows, filesystem_imports.iter_json_rows):
                self.assertEqual(list(reader(path)), rows, reader.__module__)
            with path.open("rb") as handle:
                self.assertEqual(volatility.load_rows(path, handle), rows)
            index = Path(tmp) / frametrace_import.VIDEO_JSONL_NAME
            index.parent.mkdir()
            path.rename(index)
            self.assertEqual(frametrace_import.read_video_index(Path(tmp)), rows)


if __name__ == "__main__":
    unittest.main()

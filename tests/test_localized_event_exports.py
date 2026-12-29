from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.eventlog.exports import (
    collect_csv_events,
    collect_json_like_events,
    mapping_has_event_identity,
)


class EventColumnTests(unittest.TestCase):
    def test_identity(self):
        for label in ("수준", "원본", "채널", "일시", "이름", "번호", "내용"):
            self.assertFalse(mapping_has_event_identity({label: "1"}))
        self.assertTrue(mapping_has_event_identity({"イベント ID": "1"}))

    def test_events(self):
        row = {"이벤트 ID": "42", "레코드 ID": "7", "원본": "T", "날짜 및 시간": "2026. 12. 29. 오후 2:03", "기타 (값)": "X"}
        table = "<table><tr><th>" + "</th><th>".join(row) + "</th></tr><tr><td>" + "</td><td>".join(row.values()) + "</td></tr></table>"
        with tempfile.TemporaryDirectory() as folder:
            for suffix, text, codec in (
                ("csv", "이벤트 목록\n\n" + ",".join(row) + "\n" + ",".join(row.values()), "cp949"),
                ("json", json.dumps([row], ensure_ascii=False), "utf-16"),
                ("html", table, "utf-8-sig"),
            ):
                with self.subTest(suffix):
                    path = Path(folder) / ("이벤트." + suffix)
                    path.write_bytes(text.encode(codec))
                    collect = collect_csv_events if suffix == "csv" else collect_json_like_events
                    record, = collect(path)
                    d = record.details
                    self.assertEqual((d["event_id"], d["record_id"], d["provider_name"]), ("42", "7", "T"))
                    self.assertEqual(d["timestamp"], "2026-12-29T14:03:00")
                    self.assertEqual(d["data"], row)

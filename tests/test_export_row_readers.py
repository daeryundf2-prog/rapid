"""Rows read from tool exports: event log CSV/JSON, SRUM JSON and Windows Search JSON.

JSON Lines (jsonlines.org): one JSON value per line, lines separated by "\\n". CSV: RFC 4180.
RFC 8259 §7: U+2028, U+2029 and U+0085 may appear unescaped in a JSON string, so they never end a row.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts._export_rows import ExportRows
from rapidtriage.artifacts.generic.local_llm import local_llm_jsonl_prompt_fragments
from rapidtriage.artifacts.memory.volatility import load_rows
from rapidtriage.artifacts.windows.browser.ai_export_rows import (
    parse_ai_export_payloads,
)
from rapidtriage.artifacts.windows.eventlog.exports import (
    collect_csv_events,
    collect_json_like_events,
)
from rapidtriage.artifacts.windows.execution.srum_export import collect_srum_imports
from rapidtriage.artifacts.windows.filesystem import WindowsFilesystemProvider
from rapidtriage.artifacts.windows.filesystem import imports as filesystem_imports
from rapidtriage.artifacts.windows.search_index.provider import (
    WindowsSearchIndexProvider,
)
from rapidtriage.core.frametrace_import import read_video_index
from rapidtriage.core.worker import parse_jsonl_records

CSV_HEADER = "TimeCreated,EventID,Channel,Computer,EventRecordID,TargetUserName"


class TemporaryRoot(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def write(self, relative: str, data: bytes | str) -> Path:
        path = self.root.joinpath(*relative.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        return path


class CsvEventTests(TemporaryRoot):
    def collect(self, data: bytes) -> tuple[list[dict[str, object]], dict[str, object]]:
        stats: dict[str, object] = {}
        path = self.write("security_events.csv", data)
        return [record.details for record in collect_csv_events(path, stats=stats)], stats

    def test_quoted_line_breaks_commas_and_quotes_stay_in_one_row(self) -> None:
        text = (
            CSV_HEADER + "\r\n"
            '2024-01-02T03:04:05.1234567Z,4625,Security,PC-A,101,"Kim, ""admin""\r\nsecond line"\r\n'
            "2024-01-02T03:04:06Z,4624,Security,PC-B,102,이영희\r\n"
        )
        rows, stats = self.collect(b"\xef\xbb\xbf" + text.encode("utf-8"))
        self.assertEqual(
            [(row["source_index"], row["event_id"], row["computer"], row["record_id"], row["data"]["TargetUserName"]) for row in rows],
            [(0, "4625", "PC-A", "101", 'Kim, "admin"\r\nsecond line'), (1, "4624", "PC-B", "102", "이영희")],
        )
        self.assertTrue(str(rows[0]["event_created_at"]).startswith("2024-01-02T03:04:05.123456"), rows[0]["event_created_at"])
        self.assertEqual(stats, {"rows_emitted": 2})

    def test_rows_before_a_damaged_byte_are_kept_and_the_error_is_recorded(self) -> None:
        good = "".join(f"2024-01-02T03:04:05Z,4624,Security,PC-A,{number},user{number}\r\n" for number in range(400))
        rows, stats = self.collect((CSV_HEADER + "\r\n" + good).encode() + b"2024-01-02T03:04:05Z,4625,Security,PC-A,999,\xff\xfe\r\n")
        self.assertEqual(stats["error_type"], "UnicodeDecodeError")
        self.assertEqual(stats["rows_emitted"], len(rows))
        self.assertGreater(len(rows), 0)
        self.assertEqual([row["record_id"] for row in rows], [str(number) for number in range(len(rows))])

    def test_utf8_cut_inside_its_last_letter_is_not_read_as_cp949(self) -> None:
        rows, stats = self.collect("EventID,TargetUserName\r\n4624,문서\r\n4624,총무부".encode()[:-1])
        self.assertEqual(rows[0]["user_name"], "문서")
        self.assertEqual(stats["error_type"], "UnicodeDecodeError")
        self.assertNotIn("source_encoding", stats)

    def test_table_without_an_event_identity_column_is_not_an_event_log(self) -> None:
        rows, stats = self.collect(b"name,version,license\r\nevents,1.0,MIT\r\n")
        self.assertEqual((rows, stats["skipped_reason"]), ([], "no-event-identity-in-header"))


class CsvExtraCellTests(TemporaryRoot):
    """A row with more cells than the header is still a row, and its extra cells stay visible."""

    def assert_extra(self, rows: list[dict[str, object]], raw_key: str = "raw") -> None:
        self.assertEqual([row[raw_key].get("csv_extra_fields") for row in rows], [["extra", "more"], None])
        self.assertIn('"csv_extra_fields": ["extra", "more"]', rows[0]["raw_preview"])

    def test_event_log(self) -> None:
        path = self.write("events.csv", b"EventID,Computer\r\n4624,PC,extra,more\r\n4625,PC\r\n")
        rows = [record.details for record in collect_csv_events(path)]
        self.assertEqual([row["event_id"] for row in rows], ["4624", "4625"])
        self.assert_extra(rows, "data")

    def test_srum(self) -> None:
        self.write("SRUM/network.csv", b"AppId,BytesSent\r\na.exe,1,extra,more\r\nb.exe,2\r\n")
        rows = [record.details for record in collect_srum_imports(self.root)]
        self.assertEqual([row["bytes_sent"] for row in rows], [1, 2])
        self.assert_extra(rows)

    def test_mft(self) -> None:
        self.write("mft.csv", b"EntryNumber,FileName\r\n50,a.txt,extra,more\r\n51,b.txt\r\n")
        rows = [record.details for record in WindowsFilesystemProvider().collect(self.root) if record.artifact_type == "mft-record"]
        self.assertEqual([row["record_number"] for row in rows], ["50", "51"])
        self.assert_extra(rows)

    def test_windows_search(self) -> None:
        self.write("windows-search/export.csv", b"DocID,Path\r\n1,C:\\a.txt,extra,more\r\n2,C:\\b.txt\r\n")
        rows = [record.details for record in WindowsSearchIndexProvider().collect(self.root) if record.artifact_type == "windows-search-index-entry"]
        self.assertEqual([row["entry_id"] for row in rows], ["1", "2"])
        self.assert_extra(rows)


class JsonLinesSeparatorTests(TemporaryRoot):
    TEXT = "a\u2028b\u2029c\x85d"
    LINES = (json.dumps({"id": TEXT}, ensure_ascii=False) + '\r\n{"id": "second"}\n').encode()

    def test_row_readers(self) -> None:
        path = self.write("rows.jsonl", self.LINES)
        (self.root / "db").mkdir()
        self.write("db/videos.jsonl", self.LINES)
        text = self.LINES.decode()
        readers = {
            "search index and srum": lambda: ExportRows(io.BytesIO(self.LINES), ".jsonl"),
            "filesystem": lambda: filesystem_imports.iter_json_rows(path),
            "ai export": lambda: parse_ai_export_payloads(text, suffix=".jsonl"),
            "volatility": lambda: load_rows(path, io.BytesIO(self.LINES)),
            "frametrace": lambda: read_video_index(self.root),
            "worker": lambda: parse_jsonl_records(text)[0],
        }
        for name, read in readers.items():
            with self.subTest(reader=name):
                self.assertEqual([row["id"] for row in read()], [self.TEXT, "second"])

    def test_worker_error_names_the_physical_line(self) -> None:
        _records, errors = parse_jsonl_records(self.LINES.decode() + "cut\n")
        self.assertEqual([error["line_number"] for error in errors], [3])

    def test_local_llm_messages_and_offsets(self) -> None:
        first = json.dumps({"role": "user", "content": self.TEXT}, ensure_ascii=False) + "\r\n"
        fragments = local_llm_jsonl_prompt_fragments(first + '{"role": "assistant", "content": "answer"}\n')
        self.assertEqual([offset for offset, _text in fragments], [0, len(first.encode())])


class RowsWrapperTests(TemporaryRoot):
    """RFC 8259 §3: null, numbers and strings are values too; a "rows" member that is no array holds no rows."""

    def test_rows_member_that_is_not_an_array(self) -> None:
        for value in ("null", "5", '"text"', "{}"):
            data = f'{{"rows": {value}}}'.encode()
            path = self.write("rows.json", data)
            with self.subTest(value=value):
                self.assertEqual(list(ExportRows(io.BytesIO(data), ".json")), [])
                self.assertEqual(list(filesystem_imports.iter_json_rows(path)), [])

    def test_event_with_a_scalar_field_named_like_a_wrapper(self) -> None:
        path = self.write("security.json", b'{"EventID": 4624, "records": 5}')
        stats: dict[str, object] = {}
        self.assertEqual([record.details["event_id"] for record in collect_json_like_events(path, stats=stats)], ["4624"])
        self.assertNotIn("rows_failed", stats)


class JsonEventTests(TemporaryRoot):
    def collect(self, name: str, text: str) -> tuple[list[dict[str, object]], dict[str, object]]:
        stats: dict[str, object] = {}
        path = self.write(name, text.encode("utf-8"))
        return [record.details for record in collect_json_like_events(path, stats=stats)], stats

    def test_wrapped_and_single_event_documents(self) -> None:
        events = [{"EventID": 4624, "Computer": "PC-A"}, {"EventID": 4625, "Computer": "PC-B"}]
        for document in (events, {"events": events}, {"Events": events}, {"records": events}):
            rows, _stats = self.collect("security.json", json.dumps(document))
            with self.subTest(document=type(document).__name__):
                self.assertEqual([(row["event_id"], row["computer"]) for row in rows], [("4624", "PC-A"), ("4625", "PC-B")])
        single, _stats = self.collect("security.json", json.dumps(events[1]))
        self.assertEqual([row["event_id"] for row in single], ["4625"])

    def test_elements_that_are_not_events_are_counted_with_their_position(self) -> None:
        rows, stats = self.collect("security.json", json.dumps([{"EventID": 4624}, "text", {"EventID": 4625}, 7]))
        self.assertEqual([row["event_id"] for row in rows], ["4624", "4625"])
        self.assertEqual((stats["rows_failed"], [item["element"] for item in stats["failed_locations"]]), (2, [1, 3]))

    def test_cut_off_document_is_a_read_error_not_an_empty_export(self) -> None:
        rows, stats = self.collect("security.json", json.dumps([{"EventID": 4624}, {"EventID": 4625}])[:-10])
        self.assertEqual((rows, stats["error_type"]), ([], "JSONDecodeError"))

    def test_line_separator_characters_inside_a_string_do_not_split_the_row(self) -> None:
        """RFC 8259 §7: U+2028 and U+0085 may appear unescaped in a string; only "\\n" ends a JSON Lines row."""
        lines = [{"EventID": 4104, "ScriptBlockText": "a\u2028b\x85c"}, {"EventID": 4624}]
        rows, stats = self.collect("events.jsonl", "\n".join(json.dumps(line, ensure_ascii=False) for line in lines))
        self.assertEqual([(row["event_id"], row["source_line_number"]) for row in rows], [("4104", 1), ("4624", 2)])
        self.assertNotIn("rows_failed", stats)


class SrumJsonTests(TemporaryRoot):
    APP = "\\device\\harddiskvolume3\\windows\\system32\\curl.exe"

    def rows(self) -> list[tuple[object, ...]]:
        names = ("source_index", "app_id", "bytes_sent", "bytes_received", "bytes_total", "timestamp")
        return [
            tuple(record.details[name] for name in names)
            for record in collect_srum_imports(self.root)
            if record.artifact_type != "collection-error"
        ]

    def entry(self, sent: object, received: object) -> dict[str, object]:
        return {"AppId": self.APP, "BytesSent": sent, "BytesRecvd": received, "TimeStamp": "2024-01-02T03:00:00Z"}

    def test_json_lines_continue_after_a_damaged_line(self) -> None:
        lines = [json.dumps(self.entry(2**60 + 1, 1)), '{"AppId": "cut', "", json.dumps(["not", "a", "row"]), json.dumps(self.entry("7", "8"))]
        self.write("SRUM/network.jsonl", "\r\n".join(lines).encode())
        self.assertEqual(
            self.rows(),
            [(0, self.APP, 2**60 + 1, 1, 2**60 + 2, "2024-01-02T03:00:00+00:00"), (1, self.APP, 7, 8, 15, "2024-01-02T03:00:00+00:00")],
        )

    def test_array_and_rows_wrapper_give_the_same_rows(self) -> None:
        entries = [self.entry(1, 2), "noise", self.entry(3, 4)]
        self.write("SRUM/array.json", b"\xef\xbb\xbf" + json.dumps(entries).encode())
        self.write("SRUM/wrapped.json", json.dumps({"rows": entries}).encode())
        expected = [(0, self.APP, 1, 2, 3, "2024-01-02T03:00:00+00:00"), (1, self.APP, 3, 4, 7, "2024-01-02T03:00:00+00:00")]
        self.assertEqual(self.rows(), expected * 2)


class ExportEncodingTests(TemporaryRoot):
    """PowerShell ``>`` and ``Export-Csv -Encoding Unicode`` write UTF-16LE with a mark; Excel "CSV" writes the ANSI page."""

    CSV = "AppId,BytesSent,User\r\nC:\\도구\\a.exe,5,홍길동\r\n"
    ENCODINGS = (
        ("utf-8", b"", "utf-8"),
        ("utf-8", b"\xef\xbb\xbf", "utf-8-sig"),
        ("utf-16-le", b"\xff\xfe", "utf-16"),
        ("utf-16-be", b"\xfe\xff", "utf-16"),
        ("utf-16-le", b"", "utf-16-le"),
        ("cp949", b"", "cp949"),
    )

    def test_srum_and_search_exports_in_every_encoding(self) -> None:
        json_text = json.dumps([{"AppId": "C:\\도구\\a.exe", "BytesSent": 5, "User": "홍길동"}], ensure_ascii=False)
        for encoding, mark, name in self.ENCODINGS:
            for suffix, text in ((".csv", self.CSV), (".json", json_text), (".jsonl", json_text[1:-1] + "\n")):
                with self.subTest(encoding=name, suffix=suffix):
                    path = self.write(f"SRUM/network{suffix}", mark + text.encode(encoding))
                    [row] = [record.details for record in collect_srum_imports(self.root)]
                    self.assertEqual((row["app_id"], row["bytes_sent"], row["user"], row["source_encoding"]), ("C:\\도구\\a.exe", 5, "홍길동", name))
                    path.unlink()
        self.write("windows-search/export.csv", b"\xff\xfe" + "DocID,Path\r\n1,C:\\자료\\a.txt\r\n".encode("utf-16-le"))
        [row] = [record.details for record in WindowsSearchIndexProvider().collect(self.root) if record.artifact_type == "windows-search-index-entry"]
        self.assertEqual((row["item_path"], row["source_encoding"]), ("C:\\자료\\a.txt", "utf-16"))

    def test_event_log_exports_in_every_encoding(self) -> None:
        row = {"EventID": "4624", "Channel": "Security", "TargetUserName": "홍길동"}
        for encoding, mark, name in self.ENCODINGS:
            for suffix, collect in ((".csv", collect_csv_events), (".json", collect_json_like_events), (".jsonl", collect_json_like_events)):
                with self.subTest(encoding=name, suffix=suffix):
                    text = json.dumps(row, ensure_ascii=False) if suffix != ".csv" else ",".join(row) + "\r\n" + ",".join(row.values()) + "\r\n"
                    stats: dict[str, object] = {}
                    path = self.write(f"events{suffix}", mark + text.encode(encoding))
                    self.assertEqual([record.details["user_name"] for record in collect(path, stats=stats)], ["홍길동"])
                    self.assertNotIn("error_type", stats)
                    self.assertEqual(stats.get("source_encoding"), None if name.startswith("utf-8") else name)

    def test_an_export_that_cannot_be_read_is_reported(self) -> None:
        cases = {
            "encoding.csv": (b"AppId,BytesSent\r\na.exe,1\r\n\xff\xff,2\r\n", 0, "export-unreadable"),
            "cut.json": (b'[{"AppId": "a.exe", "BytesSent": 1}, {"App', 0, "export-unreadable"),
            "line.jsonl": (b'{"AppId": "a.exe", "BytesSent": 1}\n{"App\n', 1, "export-rows-unreadable"),
        }
        for folder, collect in (("SRUM", collect_srum_imports), ("windows-search", WindowsSearchIndexProvider().collect)):
            for name, (data, row_count, reason) in cases.items():
                with self.subTest(folder=folder, name=name):
                    path = self.write(f"{folder}/{name}", data)
                    records = list(collect(self.root))
                    [error] = [record.details for record in records if record.artifact_type == "collection-error"]
                    self.assertEqual((error["parser_error"], error["reason"], Path(str(error["source_path"])).name), (True, reason, name))
                    self.assertEqual(sum(record.artifact_type in ("srum-entry", "srum-network-usage", "windows-search-index-entry") for record in records), row_count)
                    path.unlink()


class SearchExportTests(TemporaryRoot):
    def test_json_lines_continue_after_a_damaged_line(self) -> None:
        data = b'\xef\xbb\xbf{"System.ItemPathDisplay": "C:\\\\a.txt"}\n{"System.ItemPathDisplay"\n\n[1]\n{"System.ItemPathDisplay": "C:\\\\b.txt"}'
        rows = ExportRows(io.BytesIO(data), ".jsonl")
        self.assertEqual([row["System.ItemPathDisplay"] for row in rows], ["C:\\a.txt", "C:\\b.txt"])
        self.assertEqual((rows.unreadable_row_count, rows.first_unreadable_line), (2, 2))

    def test_undecodable_documents_give_no_rows_and_an_error(self) -> None:
        for data, reported in ((b'[{"Path": "C:\\\\a.txt"}, {"Path"', True), (b'{"Path": "\xff"}', True), (b'"text"', False), (b"7", False)):
            with self.subTest(data=data):
                rows = ExportRows(io.BytesIO(data), ".json")
                self.assertEqual((list(rows), bool(rows.error)), ([], reported))

    def test_exported_properties_reach_their_own_fields(self) -> None:
        """Windows property names: each System.* column feeds one field and never a neighbour."""
        row = {
            "System.ItemPathDisplay": "D:\\자료\\계약서.DOCX",
            "System.Title": "용역 계약",
            "System.Author": "Kim",
            "System.Search.Contents": "계약 금액",
            "System.DateCreated": "2024-01-01T00:00:01Z",
            "System.DateModified": "2024-01-02T00:00:02Z",
            "System.DateAccessed": "2024-01-03T00:00:03Z",
            "System.Size": 4096,
            "DocID": 77,
        }
        self.write("windows-search/export.json", json.dumps({"rows": [row]}, ensure_ascii=False).encode())
        entry = next(record.details for record in WindowsSearchIndexProvider().collect(self.root) if record.artifact_type == "windows-search-index-entry")
        names = ("item_path", "file_name", "extension", "title", "author", "content_snippet", "created_at", "modified_at", "accessed_at", "size", "entry_id")
        self.assertEqual(
            tuple(entry[name] for name in names),
            (
                "D:\\자료\\계약서.DOCX",
                "계약서.DOCX",
                ".docx",
                "용역 계약",
                "Kim",
                "계약 금액",
                "2024-01-01T00:00:01+00:00",
                "2024-01-02T00:00:02+00:00",
                "2024-01-03T00:00:03+00:00",
                "4096",
                "77",
            ),
        )


if __name__ == "__main__":
    unittest.main()

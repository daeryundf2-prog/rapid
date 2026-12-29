"""Queries over small synthetic runs with partial or unusual recorded values."""

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.search_index.build import build_search_index, index_meta
from rapidtriage.core.search_index.engine import Budget, QueryRequest, run_query
from rapidtriage.core.search_index.schema import INDEX_FILE_NAME
from tests.search_index_fixture import write_kind


class PartialValueTests(unittest.TestCase):
    def run_dir(self) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name)

    def query_rows(self, root, outputs):
        build_search_index(root, {"output_dir": str(root), "outputs": {k: str(p) for k, p in outputs.items()}})
        index = root / INDEX_FILE_NAME
        meta = index_meta(index)
        return lambda q: run_query(index, meta, QueryRequest(q=q), budget=Budget(15))["rows"]

    def test_drive_queries_keep_namespace_paths_but_not_another_drive(self):
        root = self.run_dir()
        output = root / "files.json"
        paths = [prefix + r"\부서\문서.txt" for prefix in (r"\??\C:", r"\\?\C:", r"\\.\C:", "C:", "", r"\\?\D:", r"C:\임시")]
        output.write_text(json.dumps({"candidates": [{"path": path, "name": "문서.txt"} for path in paths]}))
        query = self.query_rows(root, {"files": output})
        for term in (r"path:C:\부서", r"under:C:\부서", r"path:\\?\C:\부서", r"under:\??\C:\부서"):
            self.assertEqual({row["path"] for row in query(term)}, set(paths[:5]), term)

        for term in ("path:C:", "under:C:", r"path:C:\*"):
            self.assertEqual({row["path"] for row in query(term)}, set(paths) - {paths[5]}, term)

    def test_large_size_stays_with_its_file_without_losing_neighbors(self):
        root = self.run_dir()
        output = root / "files.json"
        sizes = [0, "17", 37, None, 2**63 - 1]
        def index(values):
            output.write_text(json.dumps({"command": "files", "candidates": [
                {"path": f"/ev/f{i}.bin", "size": size} for i, size in enumerate(values)
            ]}), encoding="utf-8")
            return self.query_rows(root, {"files": output})("ext:bin")

        def observed(rows):
            return {row["path"]: row["size"] for row in rows}
        expected = {f"/ev/f{i}.bin": int(v) if v is not None else None for i, v in enumerate(sizes)}
        self.assertEqual(observed(index(sizes)), expected)
        rows = index([*sizes, 2**63, 7])
        self.assertEqual(observed(rows), {**expected, "/ev/f5.bin": None, "/ev/f6.bin": 7})
        fields = next(row["fields"] for row in rows if row["path"] == "/ev/f5.bin")
        self.assertEqual(fields["size_raw"], str(2**63))
        self.assertEqual(fields["size_status"], "outside-integer-range")

    def test_date_query_follows_each_explicit_timeline_source(self):
        root = self.run_dir()
        rows = [{"artifact_type": "browser-visit", "path": f"/ev/{i}", "details": {"title": "sample"}}
                for i in range(7)]
        events = [{"timestamp": f"2024-05-{20+i}T12:00:00Z", "timezone": "UTC", "timestamp_kind": "last-visited",
                   "details": {"source_record": {"output": "artifacts_browser", "row_index": i}}} for i in range(5)]
        events[0]["details"].update(also_in=[{"output": "artifacts_browser", "row_index": 5, "label": "visited"}],
                                    also_in_count=2, also_in_truncated=True)
        timeline = root / "timeline.json"
        timeline.write_text(json.dumps({"command": "timeline", "events": events}), encoding="utf-8")
        query = self.query_rows(root, {"artifacts_browser": write_kind(root, "browser", rows), "timeline": timeline})
        for i in range(5):
            with self.subTest(day=20+i):
                self.assertEqual([r["path"] for r in query(f"sample time:2024-05-{20+i} tskind:last-visited")], [f"/ev/{i}"])
        self.assertEqual([r["path"] for r in query("sample time:2024-05-20 tskind:visited")], ["/ev/5"])

    def test_zero_is_a_recorded_eventdata_value(self):
        root = self.run_dir()
        values = [1, 2, "3", "4", "five", 0, "0", None, ""]
        rows = [{"artifact_type": "eventlog-event", "path": f"/ev/{i}.evtx",
                 "details": {"event_id": 4689, "event_data": {"ExitCode": value}}} for i, value in enumerate(values)]
        query = self.query_rows(root, {"artifacts_eventlog": write_kind(root, "eventlog", rows)})
        for i, value in enumerate(values[:5]):
            with self.subTest(value=value):
                self.assertEqual([r["path"] for r in query(f"data.ExitCode:{value}")], [f"/ev/{i}.evtx"])
        self.assertCountEqual([r["path"] for r in query("data.ExitCode:0")], ["/ev/5.evtx", "/ev/6.evtx"])

    def test_rendered_message_cannot_mask_the_recorded_eventdata_pair(self):
        root = self.run_dir()
        rows = [
            {"artifact_type": "eventlog-event", "path": f"/ev/{i}.evtx",
             "details": {"event_message": f"ExitCode={i}", "event_data": {"ExitCode": i}}}
            for i in range(10)
        ]
        query = self.query_rows(root, {"artifacts_eventlog": write_kind(root, "eventlog", rows)})
        for i in range(10):
            with self.subTest(code=i):
                (hit,) = query(f"data.ExitCode:{i}")
                self.assertEqual(hit["path"], f"/ev/{i}.evtx")
                self.assertEqual(hit["snippet"]["text"].count(f"ExitCode={i}"), 1)

    def test_boolean_timeline_references_do_not_cite_the_first_two_records(self):
        root = self.run_dir()
        rows = [{"artifact_type": "browser-visit", "path": f"/ev/{i}", "details": {"title": "sample"}} for i in range(3)]
        event = {
            "timestamp": "2024-05-20T12:00:00Z",
            "details": {
                "source_record": {"output": "artifacts_browser", "row_index": False},
                "also_in": [{"output": "artifacts_browser", "row_index": i, "label": "visited"} for i in (True, 2)],
            },
        }
        timeline = root / "timeline.json"
        timeline.write_text(json.dumps({"command": "timeline", "events": [event]}), encoding="utf-8")
        query = self.query_rows(root, {"artifacts_browser": write_kind(root, "browser", rows), "timeline": timeline})
        self.assertEqual([hit["path"] for hit in query("sample time:2024-05-20")], ["/ev/2"])

    def test_deleted_file_row_keeps_its_own_path_and_the_original_one(self):
        root = self.run_dir()
        row = {"artifact_type": "recycle-bin-entry", "path": "/ev/bin/$I123.txt", "details": {"original_path": "C:\\Docs\\memo.txt"}}
        (hit,) = self.query_rows(root, {"artifacts_fs": write_kind(root, "fs", [row])})("type:recycle-bin-entry")
        self.assertEqual((hit["path"], hit["fields"]), ("/ev/bin/$I123.txt", {"original_path": "C:\\Docs\\memo.txt"}))

    def test_text_that_looks_like_a_field_is_not_eventdata(self):
        root = self.run_dir()
        data = {"LogonType": "3", "ScriptBlockText": "first line\nLogonType=10\n\x1eLogonType=11", "IpAddress": "10.1.2.3"}
        row = {"artifact_type": "eventlog-event", "path": "/ev/s.evtx",
               "details": {"event_id": 4624, "event_message": "example\nLogonType=10\n\x1eLogonType=12", "event_data": data}}
        query = self.query_rows(root, {"artifacts_eventlog": write_kind(root, "eventlog", [row])})
        for value, count in ((3, 1), (10, 0), (11, 0), (12, 0)):
            with self.subTest(value=value):
                self.assertEqual(len(query(f"data.LogonType:{value}")), count)
        self.assertEqual(len(query("data.IpAddress:10.1.*")), 1)
        (hit,) = query('"LogonType=3"')
        shown = hit["snippet"]["text"]
        self.assertNotIn("\x1e", shown)
        self.assertEqual([shown[a:b] for a, b in hit["snippet"]["marks"]], ["LogonType=3"])
        self.assertIn("example LogonType=10", shown)

    def test_a_regex_sees_line_starts_and_ends_around_eventdata(self):
        root = self.run_dir()
        data = {"LogonType": "3", "TargetUserName": "kim"}
        row = {"artifact_type": "eventlog-event", "path": "/ev/s.evtx", "details": {"event_id": 4624, "event_message": "hello", "event_data": data}}
        query = self.query_rows(root, {"artifacts_eventlog": write_kind(root, "eventlog", [row])})
        for regex, count in ((r"/(?m)^LogonType=3$/", 1), (r"/LogonType=3\nTargetUserName=kim/", 1), (r"/3\sTargetUserName/", 1),
                             (r"-/(?m)^LogonType=3/ type:eventlog-event", 0), (r"/(?m)^ogonType/", 0)):
            with self.subTest(regex=regex):
                self.assertEqual(len(query(regex)), count)
        self.assertEqual([len(query(f"data.TargetUserName:{name}")) for name in ("kim", "ki*", "lee")], [1, 1, 0])

    def test_ios_backup_path_is_searchable_with_the_member_name(self):
        root = self.run_dir()
        listed = {"artifact_type": "ios-backup-file", "path": "/ev/보관함/Manifest.db",
                  "details": {"domain": "HomeDomain", "relative_path": "Library/발주서.xlsx", "file_id": "a1" * 20}}
        query = self.query_rows(root, {"artifacts_mobile-export": write_kind(root, "mobile-export", [listed])})
        for text in ("보관함", "path:보관함", "발주서", "보관함 AND 발주서"):
            self.assertEqual([hit["path"] for hit in query(text)], [listed["path"]])

    def test_ios_file_id_is_an_identifier_and_no_hash(self):
        root = self.run_dir()
        file_id, amcache = "05f34e483519f39f73b5f287343efdef1c312850", "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
        listed = {"artifact_type": "ios-backup-file", "path": "/ev/Manifest.db",
                  "details": {"file_id": file_id, "relative_path": "Documents/note.txt", "source_hashes": {"sha256": "ab" * 32}}}
        program = {"artifact_type": "amcache-entry", "path": "/ev/Amcache.hve", "details": {"file_id": f"0000{amcache}"}}
        query = self.query_rows(root, {
            "artifacts_mobile-export": write_kind(root, "mobile-export", [listed]),
            "artifacts_windows-execution": write_kind(root, "windows-execution", [program]),
        })
        self.assertEqual(query(f"sha1:{file_id}"), [])
        self.assertEqual(query(f"sha256:{'ab' * 32}"), [])
        (hit,) = query(f'"{file_id}"')
        self.assertEqual(hit["hashes"], {"md5": None, "sha1": None, "sha256": None})
        self.assertEqual([row["path"] for row in query(f"sha1:{amcache}")], ["/ev/Amcache.hve"])

"""Synthetic regression cases for search, timeline and file inventory."""

import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from rapidtriage.core.files import run_files_scan


class FileTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "files"
        self.root.mkdir()
        (self.root / "a.txt").write_bytes(b"hello")
        self.sha = hashlib.sha256(b"hello").hexdigest()
        self.feed = self.root.parent / "feed.csv"

    def test_reference_is_never_authoritative(self):
        self.feed.write_text(f"sha256,reference\n,{self.sha}\n", encoding="utf-8")
        scan = run_files_scan(self.root, known_good_hash_feeds=[self.feed], hide_known_good=True)
        self.assertEqual(len(scan["candidates"]), 1)

    def test_unique_file_retains_feed_hash(self):
        self.feed.write_text(f"sha256,name\n{self.sha},a.txt\n", encoding="utf-8")
        scan = run_files_scan(self.root, known_good_hash_feeds=[self.feed])
        self.assertEqual(scan["candidates"][0]["hashes"]["sha256"], self.sha)
        self.assertEqual(scan["summary"]["hashed_candidate_count"], 1)

    def test_offset_bound_preserves_instant_during_fall_back(self):
        import datetime as dt
        import os

        for name, clock in (("early", "05:50"), ("late", "06:10")):
            path = self.root / (name + ".txt")
            path.write_text(name, encoding="utf-8")
            stamp = dt.datetime.fromisoformat(f"2025-11-02T{clock}+00:00").timestamp()
            os.utime(path, (stamp, stamp))
        scan = run_files_scan(self.root, modified_after="2025-11-02T01:00-05:00")
        self.assertEqual({r["name"] for r in scan["candidates"]} & {"early.txt", "late.txt"}, {"late.txt"})
        self.assertIsNotNone(dt.datetime.fromisoformat(scan["filters"]["modified_after"]).tzinfo)


class OutputTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.run = Path(tmp.name)
        self.outputs = {}
        self.summary = {"outputs": self.outputs}

    def save(self, key, **values):
        import json

        path = self.run / (key + ".json")
        path.write_text(json.dumps(values), encoding="utf-8")
        self.outputs[key] = str(path)
        return path

    def build(self):
        from rapidtriage.core.search_index.build import build_search_index, index_meta

        build_search_index(self.run, self.summary)
        self.db = self.run / "rapidtriage-search.db"
        self.meta = index_meta(self.db)

    def query(self, term):
        from rapidtriage.core.search_index.engine import Budget, QueryRequest, run_query

        return run_query(self.db, self.meta, QueryRequest(term), budget=Budget(5))

    def test_file_manifest_uses_nested_digest(self):
        digest = hashlib.sha256(b"example").hexdigest()
        self.save("files", candidates=[dict(path="memo.txt", hashes={"sha256": digest})])
        hit = self.search("files", "memo")["matches"][0]
        self.assertTrue(hit["source_verification_profile"]["source_hash_available"])
        self.assertEqual(hit["advanced_search_hit_manifest"]["source_sha256"], digest)

    def test_source_manifest_needs_a_valid_digest_for_the_named_file(self):
        digest = hashlib.sha256(b"example").hexdigest()
        self.save("files", candidates=[dict(path="memo.txt", hashes={"sha256": "unavailable"})])
        hit = self.search("files", "memo")["matches"][0]
        self.assertFalse(hit["source_verification_profile"]["source_hash_available"])
        self.assertEqual(hit["advanced_search_hit_manifest"]["source_sha256"], "")
        rows = [dict(path="memo.docx", artifact_type="document-metadata-risk",
                     details=dict(source_path=path, source_hashes={"sha256": digest}))
                for path in ("memo.docx", "other.docx")]
        self.save("artifacts_generic-documents", artifacts=rows)
        hits = self.search("artifacts", "memo")["matches"]
        self.assertEqual([row["advanced_search_hit_manifest"]["source_sha256"] for row in hits], [digest, ""])

    def client(self):
        from types import SimpleNamespace

        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from rapidtriage.api.app.routes_runs.documents import register_document_routes
        from rapidtriage.api.app.routes_runs.files import register_file_routes

        app = FastAPI()
        rows = [dict(path=name + ".pdf", kind="pdf") for name in ("memo", "memo copy")]
        store = SimpleNamespace(
            get=lambda run_id: SimpleNamespace(origin="web", status="completed", run_id=run_id, summary=self.summary),
            read_output=lambda run_id, name: {"results": rows, "candidates": rows},
        )
        register_document_routes(app, store)
        register_file_routes(app, store)
        return TestClient(app)

    def test_only_list_filters_are_repeatable(self):
        with self.client() as client:
            self.assertEqual(client.get("/api/runs/x/docs", params={"q": ["memo", "copy"]}).status_code, 422)
            self.assertEqual(client.get("/api/runs/x/docs", params={"kind": ["pdf", "txt"]}).status_code, 200)

    def test_unsupported_file_sort(self):
        with self.client() as client:
            self.assertEqual(client.get("/api/runs/x/files", params={"sort": "timestamp:desc"}).status_code, 422)

    def flags(self, kind, rows):
        import json

        from rapidtriage.core.triage_rules.engine import TriageInputs, run_triage_flags

        path = self.run / (kind + ".jsonl")
        path.write_text("".join((json.dumps(r) if r else "{") + "\n" for r in rows), encoding="utf-8")
        output = self.save(kind, records_path=str(path), record_count=len(rows))
        result = run_triage_flags(TriageInputs(self.run, {kind: output}), self.run / "flags", source_label="synthetic")
        self.assertFalse(result["rule_errors"])
        return result

    def test_bad_middle_row_does_not_hide_last_record_or_gap(self):
        message = {"artifact_type": "mobile-message", "details": {"deleted_state": "deleted"}}
        result = self.flags("mobile-export", [message, None, message])
        self.assertFalse(result["coverage"]["complete"])
        self.assertEqual(result["coverage"]["sources"]["mobile-export"]["unread"], 1)
        self.assertEqual(result["by_rule"]["mobile.deleted_calls_sms"], 2)

    def test_negated_export_states(self):
        rows = [dict(artifact_type="mobile-message", details=dict(deleted_state=state))
                for state in ("not deleted", "Not deleted", "undeleted", "deleted")]
        rules = self.flags("mobile-export", rows)["by_rule"]
        for key in ("messenger.deleted_recovered", "mobile.deleted_calls_sms"):
            self.assertEqual(rules[key], 1)

    def test_deleted_filter_uses_declared_message_states(self):
        from tests.search_index_fixture import write_kind

        for kind, artifact, deleted in (
            ("mobile-export", "mobile-message", "Deleted"),
            ("email", "email-message", "deleted-folder"),
            ("windows-messenger", "chat-message", "deleted-in-app"),
        ):
            rows = [dict(artifact_type=artifact, path=kind, details={"deleted_state": state})
                    for state in (deleted, "not deleted", "undeleted", "deleted-or-recovered-candidate", "live")]
            self.outputs["artifacts_" + kind] = str(write_kind(self.run, kind, rows))
        self.build()
        hits = [(row["kind"], row["locator"]) for row in self.query("deleted:true")["rows"]]
        self.assertCountEqual(hits, [(kind, "/artifacts/0") for kind in ("mobile-export", "email", "windows-messenger")])

    def search(self, source, word, **options):
        from rapidtriage.core.search import run_unified_search

        return run_unified_search(self.summary, [word], sources=[source], include_ocr=False, use_case_db=False, **options)

    def test_inventory_pointer(self):
        self.save("files", candidates=[], inventory=[{"name": "Security.evtx", "path": "logs/Security.evtx"}])
        self.assertEqual(self.search("files", "Security.evtx")["matches"][0]["pointer"], "/inventory/0")

    def test_file_time_uses_the_row_offset_only_without_an_explicit_offset(self):
        self.save("files", candidates=[
            dict(path="east.txt", fs_created_at="2025-05-28 12:00", fs_timezone="+09:00"),
            dict(path="west.txt", fs_created_at="2025-05-27T23:30:00", fs_timezone="-0330"),
            dict(path="explicit.txt", fs_created_at="2025-05-28T03:00Z", fs_timezone="+09:00"),
            dict(path="invalid.txt", fs_created_at="2025-05-28T12:00:00", fs_timezone="+99:00"),
        ])
        self.build()
        rows = self.query("time:2025-05-28T03:00Z")["rows"]
        self.assertCountEqual([row["path"] for row in rows], ["east.txt", "west.txt", "explicit.txt"])
        self.assertEqual(self.query("time:2025-05-28T12:00Z")["rows"], [])
        self.assertEqual(self.query("invalid.txt")["rows"][0]["ts_wall"], "2025-05-28T12:00:00")

    def test_search_preserves_artifact_positions_across_unread_records(self):
        from tests.search_index_fixture import write_kind

        row = dict(artifact_type="browser-visit", path="History", details={"title": "방문기록"})
        path = write_kind(self.run, "browser", [row] * 3)
        self.outputs["artifacts_browser"] = str(path)
        records = path.with_suffix(".jsonl")
        line = records.read_bytes().splitlines(keepends=True)[0]
        records.write_bytes(line + b"\n{bad\n" + line)
        for inline in (False, True):
            if inline:
                self.save("artifacts_browser", artifacts=[row, None, row])
            result = self.search("web", "방문기록")
            self.assertEqual([hit["pointer"] for hit in result["matches"]], ["/artifacts/0", "/artifacts/2"])
            self.assertFalse(result["scanned"]["artifacts"]["complete"])

    def test_search_keeps_legacy_line_endings_and_reports_unnumbered_damage(self):
        records = self.run / "rows.jsonl"
        self.save("artifacts_browser", records_file=records.name, record_count=2)
        line = b'{"artifact_type":"browser-visit","path":"History"}'
        for separator, complete in ((b"\r", True), (b"\r\n", True), (b"\ninvalid\n", False)):
            with self.subTest(separator=separator):
                records.write_bytes(line + separator + line)
                result = self.search("web", "History")
                self.assertEqual([hit["pointer"] for hit in result["matches"]], ["/artifacts/0", "/artifacts/1"])
                self.assertEqual(result["scanned"]["artifacts"]["complete"], complete)

    def test_bad_utf8_keeps_the_record_number_and_shared_fields(self):
        records = self.run / "rows.jsonl"
        self.save("artifacts_browser", records_file=records.name, record_count=3,
                  artifact_type_profiles={"visit": {"details": {"title": "방문기록"}}})
        line = b'{"profile_ref":"visit","artifact_type":"browser-visit","details":{}}\r\n'
        records.write_bytes(line + b'{"title":"\xff"}\r\n' + line)
        result = self.search("web", "방문기록")
        self.assertEqual([hit["pointer"] for hit in result["matches"]], ["/artifacts/0", "/artifacts/2"])
        self.assertFalse(result["scanned"]["artifacts"]["complete"])

    def test_large_decimal_message_id_gap(self):
        rows = [dict(artifact_type="mobile-message", details=dict(message_id=str(10**17 + i), conversation_id="room"))
                for i in (0, 1, 2, 4, 5)]
        self.assertEqual(self.flags("mobile-export", rows)["by_rule"]["messenger.id_gap"], 1)

    def test_ipv6_port_is_unambiguous(self):
        from rapidtriage.core.triage_rules.base import clean_ip

        self.assertEqual(clean_ip("2001:db8::1:1234"), "2001:db8::1:1234")
        self.assertEqual(clean_ip("[2001:db8::1]:1234"), "2001:db8::1")

    def test_expired_large_upload_cannot_inflate_a_later_version(self):
        rows = [dict(artifact_type="cloud-sync-event", details=dict(
            operation="upload", client="sync", account="a", file_path=key, size=size, timestamp=f"2025-01-01T{at}:00Z"))
            for at, key, size in (("09:00", "a", 600000000), ("09:55", "a", 100), ("10:05", "b", 100))]
        self.assertNotIn("cloud.bulk_upload", self.flags("cloud-sync", rows)["by_rule"])

    def test_fuzzy_zero_is_exact(self):
        self.save("files", candidates=[dict(name="AnyDesk", path="AnyDesk")])
        for distance in (0, 1):
            hits = self.search("files", "anydesq", search_mode="fuzzy", fuzzy_distance=distance)["matches"]
            self.assertEqual(len(hits), distance)

    def test_skipped_document_is_unread(self):
        path = str(self.run / "letter.txt")
        self.save("docs", candidates=[dict(path=path, kind="txt", text_status="error")],
                  extraction_errors=[dict(path=path, kind="txt", message="read failed")])
        scan = self.search("documents", "memo")["scanned"]["documents"]
        self.assertFalse(scan["complete"])
        self.assertEqual(scan["unread_documents"], 1)

    def test_all_sha1_candidates_without_claiming_a_single_digest(self):
        from tests.search_index_fixture import write_kind

        hashes = ["a" * 40, "b" * 40]
        row = dict(artifact_type="amcache-hive", details=dict(sha1_candidates=hashes))
        self.outputs["artifacts_windows-execution"] = str(write_kind(self.run, "windows-execution", [row]))
        self.build()
        for digest in hashes:
            result = self.query("sha1:" + digest)["rows"][0]
            self.assertCountEqual(result["hash_candidates"]["sha1"], hashes)
            self.assertIsNone(result["hashes"]["sha1"])

    def test_secondary_label_in_rows_and_facets(self):
        from tests.search_index_fixture import build_fixture_run

        fixture = build_fixture_run(self.run)
        self.run, self.summary = fixture["run_dir"], fixture["summary"]
        self.build()
        result = self.query("tskind:last_written")
        self.assertEqual(len(result["rows"]), 2)
        for row in result["rows"]:
            self.assertIn("last-written", row["ts_kinds"])
        self.assertIn({"key": "last-written", "count": 2}, result["facets"]["ts_kind"])

    def test_member_citations_and_ids_are_distinct(self):
        from zipfile import ZipFile

        from rapidtriage.api.app.runops.source_search import (
            build_archived_source_search,
        )

        archive = self.run / "notes.zip"
        members = ["one.txt", "two.txt"]
        with ZipFile(archive, "w") as stream:
            for name in members:
                stream.writestr(name, "work")
        hits = [build_archived_source_search(archive, name, ["work"])["matches"][0] for name in members]
        self.assertNotEqual(hits[0]["match_id"], hits[1]["match_id"])
        for name, hit in zip(members, hits, strict=True):
            self.assertIn(name, hit["citation_profile"]["citation"])
            self.assertEqual(hit["citation_profile"]["citation"], hit["citation"])

    def test_resume_between_keywords_at_one_byte_offset(self):
        from rapidtriage.api.app.runops.source_search import build_source_search

        path = self.run / "memo.txt"
        path.write_text("invoice.pdf " + "work " * 20, encoding="utf-8")
        for keys in (["invoice", "invoice.pdf"], ["invoice.pdf", "invoice"]):
            token = None
            found = []
            for _ in range(10):
                result = build_source_search(path, keys, limit=1, max_plain_text_bytes=40, file_resume_token=token)
                found.extend((m["keyword"], m["offset"]) for m in result["matches"])
                token = result["summary"].get("file_resume_token")
                if not token:
                    break
            self.assertIsNone(token)
            self.assertEqual(found, [(k, 0) for k in keys])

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

    def test_merged_event_and_key_references_retain_their_dates(self):
        from rapidtriage.core.timeline import run_timeline
        from tests.search_index_fixture import write_kind

        stamp = "2025-01-15T05:00:00Z"
        rows = {
            "eventlog": [dict(artifact_type="eventlog-" + kind, path="System.evtx",
                              details=dict(record_id=14, event_id=7045, timestamp=stamp)) for kind in ("event", "detection")],
            "windows-registry": [dict(artifact_type="execution-feature-usage", path="NTUSER.DAT",
                                      details=dict(application=v, key_path="FeatureUsage", key_last_written_at=stamp))
                                 for v in ("one", "two")],
        }
        root = self.run / "empty"
        root.mkdir()
        paths = [write_kind(self.run, kind, items) for kind, items in rows.items()]
        for kind, path in zip(rows, paths, strict=True):
            self.outputs["artifacts_" + kind] = str(path)
        self.save("timeline", **run_timeline(root=root, artifacts_inputs=paths))
        self.build()
        for kind, count in (("eventlog-event", 1), ("eventlog-detection", 1), ("execution-feature-usage", 2)):
            self.assertEqual(self.query(f"type:{kind} time:2025-01-15")["page"]["total"], count)

    def test_non_usb_volume_is_not_a_removable_target(self):
        from rapidtriage.core.triage_rules.engine import TriageInputs, run_triage_flags

        vbr = bytearray(512)
        vbr[3:11] = b"NTFS    "
        vbr[72:76] = bytes.fromhex("78563412")
        event = dict(artifact_type="eventlog-event", details=dict(
            channel="Microsoft-Windows-Partition/Diagnostic", event_id=1006,
            event_data=dict(BusType="NVMe", Vbr0=vbr.hex(), SerialNumber="DEV")))
        link = dict(artifact_type="recent-shortcut", details=dict(
            target_path="C:/docs/a.txt", drive_type=3, volume_serial_number="12345678"))
        paths = {key: self.save(key, artifacts=[item], record_count=1)
                 for key, item in (("eventlog", event), ("recent-files", link))}
        result = run_triage_flags(TriageInputs(self.run, paths), self.run / "flags", source_label="synthetic")
        self.assertTrue(result["coverage"]["complete"])
        self.assertNotIn("lnk.removable_target", result["by_rule"])

    def test_usb_field_offset(self):
        from rapidtriage.core.triage_rules.base import RowView

        row = dict(artifact_type="windows-usb-device", details={
            "first_install_at": "2025-01-02T08:30:00", "first_install_at_timezone": "+09:00",
        })
        view = RowView(kind="windows-registry", source_kind="windows-registry", collection="artifacts", index=0, row=row)
        self.assertEqual(view.time("first_install_at").isoformat(), "2025-01-01T23:30:00+00:00")

    def test_same_bookmark_in_two_folders(self):
        from rapidtriage.core.timeline import run_timeline
        from tests.search_index_fixture import write_kind

        rows = [dict(artifact_type="browser-bookmark", path="Bookmarks", details=dict(
            url="https://example.org", source_table="roots.bookmark_bar", folder=name, source_row_id=i,
            timestamp="2025-01-15T05:00:00Z", timestamp_kind="added")) for i, name in enumerate(("a", "b"), 1)]
        path = write_kind(self.run, "browser", rows)
        root = self.run / "empty"
        root.mkdir()
        events = run_timeline(root=root, artifacts_inputs=[path])["events"]
        self.assertEqual(len(events), 2)

    def test_file_manifest_uses_nested_digest(self):
        digest = hashlib.sha256(b"example").hexdigest()
        self.save("files", candidates=[dict(path="memo.txt", hashes={"sha256": digest})])
        hit = self.search("files", "memo")["matches"][0]
        self.assertTrue(hit["source_verification_profile"]["source_hash_available"])
        self.assertEqual(hit["advanced_search_hit_manifest"]["source_sha256"], digest)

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

    def test_filtered_cursor(self):
        with self.client() as client:
            page = client.get("/api/runs/x/docs", params={"q": "memo", "limit": 1, "cursor": "offset:1"})
            self.assertEqual(page.json()["results"][0]["path"], "memo copy.pdf")

    def test_sort_follows_first_parseable_field_and_its_offset(self):
        from rapidtriage.api.app.artifact_sort import as_utc_ticks, sort_value

        row = dict(artifact_type="eventlog-event", details={
            "timestamp": "unknown", "modified_at": "2025-01-01T09:00:00", "modified_at_timezone": "+09:00",
        })
        reference = dict(artifact_type="eventlog-event", details={"timestamp": "2025-01-01T00:00:00Z"})
        ticks = as_utc_ticks(sort_value(row, "timestamp"))
        self.assertIsNotNone(ticks)
        self.assertEqual(ticks, as_utc_ticks(sort_value(reference, "timestamp")))

    def test_only_list_filters_are_repeatable(self):
        with self.client() as client:
            self.assertEqual(client.get("/api/runs/x/docs", params={"q": ["memo", "copy"]}).status_code, 422)
            self.assertEqual(client.get("/api/runs/x/docs", params={"kind": ["pdf", "txt"]}).status_code, 200)

    def test_unsupported_file_sort(self):
        with self.client() as client:
            self.assertEqual(client.get("/api/runs/x/files", params={"sort": "timestamp:desc"}).status_code, 422)

    def test_inventory_citation_and_key_times(self):
        from rapidtriage.core.timeline import run_timeline
        from tests.search_index_fixture import write_kind

        root = self.run / "empty"
        root.mkdir()
        rows = [
            dict(artifact_type="amcache-driver-binary", path="Amcache.hve",
                 details=dict(source_path="Amcache.hve", section="InventoryDriverBinary",
                              key_name=k, key_last_written_at=f"2025-01-0{day}T03:00:00Z"))
            for k, day in zip("ABC", (1, 2, 2), strict=True)
        ]
        path = write_kind(self.run, "windows-execution", rows)
        self.outputs["artifacts_windows-execution"] = str(path)
        timeline = run_timeline(root=root, artifacts_inputs=[path])
        ref = timeline["events"][0]["details"]["source_record"]
        self.assertIn(ref["row_index"], (1, 2))
        self.save("timeline", **timeline)
        self.build()
        for day, expected in [(1, ["0"]), (2, ["1", "2"])]:
            hits = self.query(f"type:amcache-driver-binary time:2025-01-0{day}")["rows"]
            self.assertCountEqual([h["locator"].split("/")[-1] for h in hits], expected)

    def test_fixed_evidence_offset(self):
        from rapidtriage.core.timeline.timezones import (
            detect_evidence_timezone,
            evidence_display_zone,
        )

        for minutes, name in ((-480, "Etc/GMT+8"), (330, "+05:30")):
            zone = detect_evidence_timezone("windows-timezone", {
                "time_zone_key_name": "Pacific Standard Time", "dynamic_daylight_time_disabled": 1,
                "utc_offset_minutes": minutes,
            })
            self.assertEqual(evidence_display_zone({"disclosures": {"timezone": {"evidence_timezone": zone}}}), name)

    def test_timeline_content_belongs_to_file_and_document(self):
        from rapidtriage.api.app.row_conditions import row_content_types

        for source in ("files", "docs"):
            self.assertIn("document", row_content_types({"source": source, "path": "a.pdf"}, "timeline"))
        self.assertNotIn("document", row_content_types({"source": "artifacts", "path": "a.pdf"}, "timeline"))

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

    def test_registered_missing_inputs_prevent_exact_zero(self):
        self.outputs["timeline"] = str(self.run / "missing.json")
        self.save("docs", candidates=[dict(path=str(self.run / "lost.zip") + "::memo.txt", kind="txt", text_status="ok")])
        self.build()
        result = self.query("memo")
        self.assertFalse(result["page"]["total_exact"])
        self.assertTrue(result["truncated"])
        warnings = str(result["query"]["parsed"]["warnings"])
        self.assertIn("timeline", warnings)
        self.assertIn("본문", warnings)

    def search(self, source, word, **options):
        from rapidtriage.core.search import run_unified_search

        return run_unified_search(self.summary, [word], sources=[source], include_ocr=False, use_case_db=False, **options)

    def test_inventory_pointer(self):
        self.save("files", candidates=[], inventory=[{"name": "Security.evtx", "path": "logs/Security.evtx"}])
        self.assertEqual(self.search("files", "Security.evtx")["matches"][0]["pointer"], "/inventory/0")

    def indicators(self, **options):
        from rapidtriage.core.indicators import build_indicator_summary

        return build_indicator_summary(self.summary, **options)

    def test_missing_and_broken_indicator_sources_are_named(self):
        self.outputs["artifacts_one"] = str(self.run / "missing.json")
        self.save("artifacts_two").write_text("{", encoding="utf-8")
        summary = self.indicators()["summary"]
        self.assertFalse(summary["complete"])
        self.assertEqual({e["output"] for e in summary["output_errors"]}, set(self.outputs))

    def test_url_chain_and_exclusions_across_readers(self):
        import json

        chain = ["https://start.test/", "https://end.test/file"]
        rows = [
            dict(artifact_type="browser-download", details=dict(url_chain=chain, source_url=chain[0])),
            dict(artifact_type="registry-key-tree-node", details=dict(name="https://skip.test/")),
            dict(artifact_type="chat-message", details=dict(message_text="x " * 2100 + "https://long.test/")),
        ]
        self.save("artifacts_test", artifacts=rows)
        records = self.run / "rows.jsonl"
        records.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        results = [self.indicators(), self.indicators(streamed_outputs=["artifacts_test"])]
        self.save("artifacts_test", records_path=str(records), record_count=len(rows))
        for result in [*results, self.indicators()]:
            urls = {i["value"]: i["count"] for i in result["indicators"] if i["type"] == "url"}
            self.assertEqual(urls, dict.fromkeys(chain, 1))
            self.assertFalse(result["summary"]["complete"])
            self.assertEqual(result["summary"]["rejected_token_counts"]["field:too-long"], 1)

    def test_long_field_without_an_indicator_leaves_the_scan_complete(self):
        self.save("artifacts_test", artifacts=[dict(artifact_type="chat-message", details=dict(message_text="plain words. " * 500))])
        for streamed in ([], ["artifacts_test"]):
            summary = self.indicators(streamed_outputs=streamed)["summary"]
            self.assertTrue(summary["complete"])
            self.assertNotIn("field:too-long", summary["rejected_token_counts"])

    def test_only_searches_that_reach_a_shortened_row_are_partial(self):
        from rapidtriage.core.search_index.engine import (
            Budget,
            SearchOptions,
            run_count,
        )
        from rapidtriage.core.timeline import run_timeline
        from tests.search_index_fixture import write_kind

        stamp = "2025-01-15T05:00:00Z"
        rows = [
            dict(artifact_type="recent-shortcut", details=dict(target_path="C:/long/a.txt", note="alpha " + "filler " * 3000 + "omega", target_created_at=stamp)),
            dict(artifact_type="recent-shortcut", details=dict(target_path="C:/short/b.txt", note="alpha", target_created_at="2025-02-15T05:00:00Z")),
        ]
        self.outputs["artifacts_recent-files"] = str(write_kind(self.run, "recent-files", rows))
        self.outputs["artifacts_eventlog"] = str(write_kind(
            self.run, "eventlog", [dict(artifact_type="eventlog-event", details=dict(event_id="1", message="alpha", timestamp=stamp))]))
        root = self.run / "empty"
        root.mkdir()
        self.save("timeline", **run_timeline(root=root, artifacts_inputs=[Path(path) for path in self.outputs.values()]))
        self.build()
        self.assertEqual(sum(self.meta["summary"]["truncated_by_domain"].values()), 1)
        reach = ["omega", "omega path:long", "omega time:2025-01-15", "alpha -omega", "type:eventlog-event OR omega", "type:recent-shortcut -(path:short OR omega)"]
        apart = ["alpha type:eventlog-event", "omega time:2025-02-15", "alpha path:short", "path:short time:2025-02-15", "alpha -path:long", "type:recent-shortcut"]
        for terms, partial in ((reach, True), (apart, False)):
            for term in terms:
                with self.subTest(term=term):
                    result = self.query(term)
                    self.assertEqual((result["truncated"], result["page"]["total_exact"]), (partial, not partial))
                    self.assertEqual("잘린 행" in str(result["query"]["parsed"]["warnings"]), partial)
                    counted = run_count(self.db, self.meta, [dict(q=term)], SearchOptions(), offset=0, budget=Budget(5))["items"][0]
                    self.assertEqual(counted["count_exact"], not partial)

    def test_rule_must_match_one_source_even_beyond_display_cap(self):
        from rapidtriage.core.rules.model import Rule, RuleSet

        rule = Rule("mail", "", domains=("page.test",), artifact_types=("email-message",))
        rules = RuleSet("example", "json", (rule,))
        rows = [dict(artifact_type="browser-history", details={"url": "https://page.test/"})]
        for expected in (0, 1):
            self.save("artifacts_test", artifacts=rows)
            result = self.indicators(rule_set=rules, max_sources_per_indicator=1)
            self.assertEqual(result["summary"]["matched_indicator_count"], expected)
            rows.append(dict(artifact_type="email-message", details=rows[0]["details"]))

    def test_negated_export_states(self):
        rows = [dict(artifact_type="mobile-message", details=dict(deleted_state=state))
                for state in ("not deleted", "undeleted", "deleted")]
        rules = self.flags("mobile-export", rows)["by_rule"]
        for key in ("messenger.deleted_recovered", "mobile.deleted_calls_sms"):
            self.assertEqual(rules[key], 1)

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

    def test_exif_and_xmp_same_instant(self):
        rows = [dict(artifact_type="media-image", details=dict(
            exif_datetime_original="2025:01:01 09:00:00", exif_offset_time_original="+09:00",
            xmp_create_date="2025-01-01T00:00:00Z"))]
        self.assertNotIn("media.metadata_conflict", self.flags("media-image", rows)["by_rule"])

    def test_path_and_extension_must_match_the_same_source(self):
        self.save("indicators", indicators=[dict(type="domain", value="page.test",
                  sources=[dict(path="/a/one.txt"), dict(path="/b/two.log")])])
        for folder, expected in [("/b/", ["/b/two.log"]), ("/a/", [])]:
            hits = self.search("indicators", "page.test", path_contains=folder, extensions=["log"])["matches"]
            self.assertEqual([h["path"] for h in hits], expected)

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

    def test_files_outside_the_selected_categories_are_counted_not_listed(self):
        from rapidtriage.core.timeline.file_events import extract_file_events
        from rapidtriage.core.timeline.stats import TimelineStats

        item = dict(path="note.txt", fs_modified_at="2025-01-15T05:00:00Z")
        for candidates in ([], [item]):
            stats = TimelineStats()
            events = extract_file_events(dict(candidates=candidates, inventory=[item]), self.run / "files.json", stats=stats)
            self.assertEqual(len(events), len(candidates))
            self.assertEqual(stats.as_dict()["unselected_category_files_not_emitted"], 1)

    def test_archive_filter_uses_member_path(self):
        from zipfile import ZipFile

        archive = self.run / "reports.zip"
        with ZipFile(archive, "w") as stream:
            stream.writestr("memo.txt", "budgetmemo")
        self.save("docs", candidates=[dict(path=f"{archive}::memo.txt", kind="txt", zip_index=0, text_status="ok")])
        self.build()
        self.assertEqual(self.query("budgetmemo archive:true")["page"]["total"], 1)
        self.assertEqual(self.query("budgetmemo archive:false")["page"]["total"], 0)

    def event_data(self, **fields):
        from tests.search_index_fixture import write_kind

        row = dict(artifact_type="eventlog-event", details=dict(event_id=4104, event_data=fields))
        self.outputs["artifacts_eventlog"] = str(write_kind(self.run, "eventlog", [row]))
        self.build()

    def test_multiline_exact_pair(self):
        self.event_data(ScriptBlockText="print(1)\nprint(2)")
        self.assertFalse(self.query('data.ScriptBlockText:"print(1)"')["rows"])
        self.assertTrue(self.query('data.ScriptBlockText:"print(1)\nprint(2)"')["rows"])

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

    def test_regex_crossing_windows(self):
        self.event_data(ScriptBlockText="START " + "order " * 80 + "END")
        self.assertEqual(self.query("re:/START.*END/")["page"]["total"], 1)

    def test_count_scopes_coverage_by_domain_even_without_a_hit(self):
        from rapidtriage.core.search_index.engine import (
            Budget,
            SearchOptions,
            run_count,
        )

        self.event_data(Description="description " * 100 + "tailword")
        queries = [{"q": "tailword"}, {"q": "in:files tailword"}]
        counts = run_count(self.db, self.meta, queries, SearchOptions(), offset=0, budget=Budget(5))["items"]
        self.assertEqual([item["count_exact"] for item in counts], [False, True])
        self.assertTrue(counts[0]["warnings"])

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

    def test_ip_hosts_and_explicit_ipv6(self):
        self.save("artifacts_test", artifacts=[dict(artifact_type="eventlog-event", details={
            "source_ip": "2001:db8::7", "url": "http://[2001:db8::8]/help", "referrer": "http://8.8.8.8/help",
        })])
        ips = {item["value"]: item["count"] for item in self.indicators()["indicators"] if item["type"] == "ip"}
        self.assertEqual(ips, {"2001:db8::7": 1, "2001:db8::8": 1, "8.8.8.8": 1})

    def test_absolute_dns_name_matches_feed_twice(self):
        self.save("artifacts_test", artifacts=[dict(artifact_type="browser-history", details={"url": "https://portal.test./"})])
        feed = self.run / "feed.json"
        feed.write_text('["portal.test"]', encoding="utf-8")
        self.assertEqual(self.indicators(ti_feeds=[feed])["summary"]["enriched_indicator_count"], 2)

    def test_an_end_minute_shown_twice_keeps_both_readings_unless_an_offset_picks_one(self):
        from rapidtriage.api.app.row_conditions import parse_row_conditions

        shown_0130_again = {"timestamp": "2025-11-02T06:30:00Z"}
        for end, inside in (("2025-11-02T01:59", True), ("2025-11-02T01:59-04:00", False)):
            cond = parse_row_conditions(time_from="2025-11-02T00:00", time_to=end, tz="America/New_York")
            self.assertTrue(cond.matches({"timestamp": "2025-11-02T05:59:30Z"}, "timeline"))
            self.assertEqual(cond.matches(shown_0130_again, "timeline"), inside)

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

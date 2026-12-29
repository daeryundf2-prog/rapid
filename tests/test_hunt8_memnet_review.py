"""Hunt 8 (memory and network) review regressions. Synthetic inputs only."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path


class RuleDateZoneTests(unittest.TestCase):
    """R-1: a date condition reads a time in the zone the timeline gives it; a wall clock of unknown zone is no time."""

    @staticmethod
    def matched(artifact_type: str, details: dict, date: dict) -> list[str]:
        from rapidtriage.core.rules import annotate_artifacts_payload, parse_rule_set

        rules = parse_rule_set(
            Path("rules.json"),
            json.dumps([{"id": "dated", "domain": "evil-example.net", "date": date}, {"id": "undated", "domain": "evil-example.net"}]),
        )
        payload = {"artifacts": [{"artifact_type": artifact_type, "path": "a", "details": {**details, "note": "http://pay.evil-example.net/x"}}]}
        annotate_artifacts_payload(payload, rules)
        return sorted(payload["artifacts"][0].get("matched_rules") or [])

    def test_mail_time_of_unknown_zone_does_not_match_a_dated_rule(self) -> None:
        details = {"sent_at": "2024-03-01T23:30:00", "sent_at_timezone": "local-unknown"}
        self.assertEqual(self.matched("email-message", details, {"after": "2024-03-01T20:00:00+00:00"}), ["undated"])
        # WHY: the declared zone of the sent_at timestamp is "" (undetermined) even without the row label.
        self.assertEqual(self.matched("email-message", {"sent_at": "2024-03-01T23:30:00"}, {"after": "2024-03-01T20:00:00+00:00"}), ["undated"])

    def test_mail_time_with_offset_matches(self) -> None:
        details = {"sent_at": "2024-03-01T23:30:00+09:00", "sent_at_timezone": "UTC"}
        self.assertEqual(self.matched("email-message", details, {"before": "2024-03-01T15:00:00+00:00"}), ["dated", "undated"])
        self.assertEqual(self.matched("email-message", details, {"after": "2024-03-01T15:00:00+00:00"}), ["undated"])

    def test_local_install_date_gives_way_to_utc_key_time(self) -> None:
        details = {"install_date": "2024-03-05", "key_last_written_at": "2024-01-02T03:04:05+00:00"}
        self.assertEqual(self.matched("windows-installed-program", details, {"on": "2024-01-02"}), ["dated", "undated"])
        self.assertEqual(self.matched("windows-installed-program", details, {"on": "2024-03-05"}), ["undated"])

    def test_row_zone_label_of_a_common_time_key_is_honoured(self) -> None:
        local = {"timestamp": "2024-03-01T23:30:00", "timestamp_timezone": "local-unknown"}
        self.assertEqual(self.matched("custom-row", local, {"on": "2024-03-01"}), ["undated"])
        offset = {"timestamp": "2024-03-01T23:30:00", "timestamp_timezone": "+09:00"}
        self.assertEqual(self.matched("custom-row", offset, {"before": "2024-03-01T15:00:00+00:00"}), ["dated", "undated"])
        self.assertEqual(self.matched("custom-row", {"timestamp": "2024-03-01T23:30:00"}, {"on": "2024-03-01"}), ["dated", "undated"])


class TextFeedRangeTests(unittest.TestCase):
    """R-3a: a feed range never makes a private, reserved or other non-global address a TI hit."""

    def test_bogon_ranges_are_skipped_and_disclosed(self) -> None:
        from rapidtriage.core.indicators.ti_feeds import (
            load_ti_feeds,
            lookup_ti_enrichment,
        )

        with tempfile.TemporaryDirectory() as tmp:
            feed = Path(tmp) / "firehol_level1.netset"
            feed.write_text("10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n0.0.0.0/0\nfc00::/7\n45.33.32.0/24\n10.1.2.3\n", encoding="utf-8")
            feeds, (source,) = load_ti_feeds([feed])

        def matched_on(value: str) -> str | None:
            hit = lookup_ti_enrichment({"type": "ip", "value": value}, feeds)
            return None if hit is None else str(hit["matched_on"])

        for value in ("192.168.1.10", "10.9.9.9", "172.16.0.5", "fd00::5", "8.8.8.8"):
            with self.subTest(value=value):
                self.assertIsNone(matched_on(value))
        self.assertEqual(matched_on("45.33.32.156"), "cidr-range")
        # WHY: an address listed by itself still matches the evidence: the analyst named that host.
        self.assertEqual(matched_on("10.1.2.3"), "exact")
        self.assertEqual((source["indicator_count"], source["skipped_range_count"]), (2, 5))
        self.assertEqual(source["skipped_range_samples"], ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "0.0.0.0/0", "fc00::/7"])
        self.assertIn("not loaded", source["skipped_range_note"])

    def test_range_listed_in_a_csv_feed_does_not_match_a_non_global_address(self) -> None:
        from rapidtriage.core.indicators.ti_feeds import (
            load_ti_feeds,
            lookup_ti_enrichment,
        )

        with tempfile.TemporaryDirectory() as tmp:
            feed = Path(tmp) / "a.csv"
            feed.write_text("value,classification\n100.64.0.0/10,cgnat\n45.0.0.0/8,c2\n", encoding="utf-8")
            feeds, (source,) = load_ti_feeds([feed])
        self.assertEqual(source["skipped_range_samples"], ["100.64.0.0/10"])
        self.assertIsNone(lookup_ti_enrichment({"type": "ip", "value": "100.64.1.1"}, feeds))
        self.assertEqual(lookup_ti_enrichment({"type": "ip", "value": "45.33.32.156"}, feeds)["classification"], "c2")


class TextFeedCommentTests(unittest.TestCase):
    """R-3b: only the first word of a text feed line is a value; the words after it are a comment, counted."""

    def test_words_after_the_value_are_not_loaded(self) -> None:
        from rapidtriage.core.indicators.ti_feeds import (
            load_ti_feeds,
            lookup_ti_enrichment,
        )

        with tempfile.TemporaryDirectory() as tmp:
            feed = Path(tmp) / "list.txt"
            feed.write_text(
                "; Spamhaus DROP List 2024/03/01\n45.33.32.0/24 ; SBL256894\nphish-login.example ; impersonates paypal.com\n"
                "c2.example impersonates microsoft.com // seen 2024\n0.0.0.0 sink-a.example sink-b.example\n",
                encoding="utf-8",
            )
            feeds, (source,) = load_ti_feeds([feed])
        self.assertEqual(
            sorted(feeds),
            [("cidr", "45.33.32.0/24"), ("domain", "c2.example"), ("domain", "phish-login.example"),
             ("domain", "sink-a.example"), ("domain", "sink-b.example")],
        )
        for kind, value in (("domain", "paypal.com"), ("url", "https://paypal.com/signin"), ("domain", "microsoft.com")):
            with self.subTest(value=value):
                self.assertIsNone(lookup_ti_enrichment({"type": kind, "value": value}, feeds))
        self.assertEqual((source["skipped_value_count"], source["ignored_text_count"]), (0, 1))
        self.assertEqual(source["ignored_text_samples"], ["impersonates microsoft.com"])


class FeedConflictAcrossKeysTests(unittest.TestCase):
    """R-4: an exact listing and an enclosing range (or a URL and its host) in other feeds are both named."""

    def test_exact_value_and_range_disagree(self) -> None:
        from rapidtriage.core.indicators.ti_feeds import (
            load_ti_feeds,
            lookup_ti_enrichment,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.csv").write_text("value,classification,severity\n45.33.32.0/24,malicious-c2,high\n45.33.0.0/16,malicious-c2,high\n", encoding="utf-8")
            (root / "b.csv").write_text("value,classification,severity\n45.33.32.156,benign-cdn,low\nhttps://evil.example/a,phish,high\n", encoding="utf-8")
            (root / "c.txt").write_text("evil.example\n", encoding="utf-8")
            feeds, _sources = load_ti_feeds([root / "a.csv", root / "b.csv", root / "c.txt"])
        hit = lookup_ti_enrichment({"type": "ip", "value": "45.33.32.156"}, feeds)
        self.assertEqual((hit["classification"], hit["feed_name"], hit["matched_on"], hit["feed_conflict"]), ("benign-cdn", "b.csv", "exact", True))
        self.assertEqual(
            [(row["value"], row["classification"], row["feed_name"], row["matched_on"]) for row in hit["other_feed_rows"]],
            [("45.33.32.0/24", "malicious-c2", "a.csv", "cidr-range"), ("45.33.0.0/16", "malicious-c2", "a.csv", "cidr-range")],
        )
        ranged = lookup_ti_enrichment({"type": "ip", "value": "45.33.33.1"}, feeds)
        self.assertEqual((ranged["value"], ranged.get("other_feed_rows"), ranged.get("feed_conflict")), ("45.33.0.0/16", None, None))
        nested = lookup_ti_enrichment({"type": "ip", "value": "45.33.32.1"}, feeds)
        self.assertEqual((nested["value"], nested["feed_conflict"], [row["value"] for row in nested["other_feed_rows"]]), ("45.33.32.0/24", False, ["45.33.0.0/16"]))
        url = lookup_ti_enrichment({"type": "url", "value": "https://evil.example/a"}, feeds)
        self.assertEqual((url["classification"], url["feed_conflict"]), ("phish", True))
        self.assertEqual([(row["value"], row["feed_name"], row["matched_on"]) for row in url["other_feed_rows"]], [("evil.example", "c.txt", "url-host-domain")])


class ChatLinkLabelTests(unittest.TestCase):
    """R-2: the label of a chat link "<url|label>" is not part of a URL with parentheses, on either span path."""

    def test_label_after_parentheses_is_cut(self) -> None:
        from collections import Counter

        from rapidtriage.core.indicators.extraction import (
            collect_indicators_from_text,
        )

        text = "<https://en.wikipedia.org/wiki/Foo_(bar)|Foo> and https://example.org/a_(b)|c"
        start = text.index("https")
        # WHY: the worker (scan.rs) ends the byte span of a labelled URL at "(", as URL_RE does.
        rust_spans = [(0, start, text.index("(")), (0, text.index("https://example"), text.index("(b)"))]
        for spans in (None, rust_spans):
            with self.subTest(spans=spans):
                accumulator: dict = {}
                collect_indicators_from_text(text, accumulator, source={}, max_sources_per_indicator=5, rejections=Counter(), spans=spans)
                urls = sorted(value for kind, value in accumulator if kind == "url")
                # WHY: without "<" before it, "|" stays part of the URL in the evidence as before.
                self.assertEqual(urls, ["https://en.wikipedia.org/wiki/Foo_(bar)", "https://example.org/a_(b)|c"])


class VolatilityZoneNameTests(unittest.TestCase):
    """R-5: Volatility 2 times written with --tz ("KST+0900", "KST") are read or kept as a clock of unknown zone."""

    def test_named_zone_with_and_without_offset(self) -> None:
        from rapidtriage.artifacts.memory.volatility import normalize_row
        from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events

        row = normalize_row(
            {"Name": "cmd.exe", "PID": 1880, "Time created": "2024-03-01 18:15:00 KST+0900", "Time exited": "2024-03-01 18:20:00 KST"},
            plugin="psscan",
        )
        self.assertEqual(row["created_at"], "2024-03-01T09:15:00+00:00")
        self.assertEqual(
            (row["exited_at"], row["exited_at_timezone"], row["exited_at_zone_name"]), ("2024-03-01T18:20:00", "local-unknown", "KST")
        )
        self.assertNotIn("created_at_timezone", row)
        events = [(event["timestamp"], event["timezone"]) for event in iter_artifact_detail_events("memory-process", row)]
        self.assertEqual(events, [("2024-03-01T09:15:00+00:00", "UTC"), ("2024-03-01T18:20:00", "local-unknown")])

    def test_unnamed_zone_utc_name_and_unreadable_cell(self) -> None:
        from rapidtriage.artifacts.memory.volatility import normalize_row

        row = normalize_row({"Name": "a.exe", "Start": "2024-03-01 13:15:00 +04+0400", "Exit": "2024-03-01 09:20:00 GMT"}, plugin="pslist")
        self.assertEqual((row["created_at"], row["exited_at"]), ("2024-03-01T09:15:00+00:00", "2024-03-01T09:20:00+00:00"))
        self.assertNotIn("time_unparsed", row)
        bad = normalize_row({"Name": "b.exe", "Created": "01/03/2024 09:15", "ExitTime": "1970-01-01 00:00:00 UTC+0000"}, plugin="netscan")
        self.assertEqual((bad["created_at"], bad["exited_at"], bad["time_unparsed"]), ("", "", ["Created"]))


class BaiduSearchTests(unittest.TestCase):
    """R-7: Baidu is a search engine for memory URLs and browser history, and its wd field is the search."""

    def test_baidu_result_page(self) -> None:
        from rapidtriage.artifacts.memory.web_urls import classify_memory_url
        from rapidtriage.artifacts.windows.browser.urls import search_query

        result = classify_memory_url("https://www.baidu.com/s?wd=mimikatz")
        self.assertEqual(result["categories"], ["search-engine", "search-query", "web-url"])
        self.assertEqual(search_query("https://m.baidu.com/s?wd=%E5%AF%86%E7%A0%81"), ("wd", "密码"))
        self.assertEqual(search_query("https://www.baidu.com/link?wd=x"), ("", ""))
        self.assertEqual(classify_memory_url("https://map.baidu.com/s?wd=x")["categories"], ["web-url"])


def minidump(streams: list[tuple[int, int, int]], body: bytes) -> bytes:
    """An MDMP header and stream directory ``(type, size, rva)`` followed by ``body`` at 0x40."""
    import struct

    data = bytearray(struct.pack("<4sIIIIIQ", b"MDMP", 0xA793, len(streams), 0x20, 0, 1_700_000_000, 0))
    for kind, size, rva in streams:
        data += struct.pack("<III", kind, size, rva)
    data += b"\0" * (0x40 - len(data))
    return bytes(data + body)


class MinidumpPartialStreamTests(unittest.TestCase):
    """R-6: a MiscInfo stream past the end and a module list cut by the end are named in unreadable_streams."""

    def test_misc_info_past_the_end(self) -> None:
        from rapidtriage.artifacts.memory.minidump import parse_minidump_bytes

        result = parse_minidump_bytes(minidump([(15, 1364, 0x10000), (6, 168, 0x20000)], b"\0" * 100))
        self.assertNotIn("misc_info", result)
        self.assertEqual([stream["name"] for stream in result["unreadable_streams"]], ["MiscInfo", "Exception"])

    def test_misc_info_read_in_part(self) -> None:
        import struct

        from rapidtriage.artifacts.memory.minidump import parse_minidump_bytes

        result = parse_minidump_bytes(minidump([(15, 1364, 0x40)], struct.pack("<IIIIII", 1364, 0x3, 4242, 1_699_990_000, 1, 2)))
        self.assertEqual(result["misc_info"]["process_id"], 4242)
        self.assertEqual(result["unreadable_streams"], [{"type": 15, "name": "MiscInfo", "rva": 0x40, "size": 1364, "available_bytes": 24}])

    def test_module_list_cut_by_the_end(self) -> None:
        import struct

        from rapidtriage.artifacts.memory.minidump import parse_minidump_bytes

        module = struct.pack("<QIIII", 0x400000, 0x1000, 0, 0, 0) + b"\0" * (108 - 24)
        result = parse_minidump_bytes(minidump([(4, 4 + 3 * 108, 0x40)], struct.pack("<I", 3) + module * 2 + b"\0" * 10))
        self.assertEqual(result["module_count"], 2)
        (entry,) = result["unreadable_streams"]
        self.assertEqual((entry["name"], entry["read_count"], entry["stated_count"]), ("ModuleList", 2, 3))


if __name__ == "__main__":
    unittest.main()

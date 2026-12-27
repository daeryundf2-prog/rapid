"""Threat-intelligence feed files: each listed value must be found again under the type the extractor uses."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.cli import main
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.indicators.ti_feeds import load_ti_feeds, lookup_ti_enrichment
from rapidtriage.core.indicators.ti_policy import IndicatorSummaryError
from rapidtriage.core.run import run_triage_mode

MD5, SHA1, SHA256 = "ab" * 16, "cd" * 20, "ef" * 32


class TiFeedCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def feed(self, name: str, text: str) -> Path:
        path = self.root / name
        path.write_bytes(text.encode("utf-8"))
        return path


class FeedFormatTests(TiFeedCase):
    def test_a_range_of_one_address_is_that_address(self) -> None:
        path = self.feed("one.txt", "192.168.1.10/32\n45.33.32.9/32\nfd00::5/128\n10.0.0.0/8\n")
        feeds, (source,) = load_ti_feeds([path])
        self.assertEqual(set(feeds), {("ip", "192.168.1.10"), ("ip", "45.33.32.9"), ("ip", "fd00::5")})
        self.assertEqual((source["indicator_count"], source["skipped_range_samples"]), (3, ["10.0.0.0/8"]))
        self.assertEqual(lookup_ti_enrichment({"type": "ip", "value": "192.168.1.10"}, feeds)["matched_on"], "exact")

    def test_conflicts_and_unused_lines_are_told_on_the_command_line_and_in_the_case_report(self) -> None:
        run = self.root / "run"
        evidence = self.root / "evidence"
        evidence.mkdir()
        (evidence / "note.eml").write_text("From: a@b.net\nSubject: x\n\nhttp://dup.evil-site.net/a\n", encoding="utf-8")
        run_triage_mode(evidence, mode="fraud", output_dir=run)
        output = run / "rapidtriage-indicators.json"
        feeds = [
            self.feed("bad.csv", "value,classification,severity\ndup.evil-site.net,malicious-c2,high\n"),
            self.feed("good.csv", "value,classification,severity\ndup.evil-site.net,benign-cdn,low\n"),
            self.feed("mixed.txt", "10.0.0.0/8\nother.example.com seen in 2024\n"),
        ]
        shown = io.StringIO()
        with contextlib.redirect_stdout(shown):
            main(["indicators", str(run), "--output", str(output), *(part for feed in feeds for part in ("--ti-feed", str(feed)))])
        payload = json.loads(output.read_text(encoding="utf-8"))
        place = next(place for place, row in enumerate(payload["indicators"]) if row["value"] == "dup.evil-site.net")
        item = {
            "bookmark_id": "B-1", "summary": "s", "review": {"status": "relevant", "include_in_report": True},
            "reference": {"command": "indicators", "file": str(output), "pointer": f"/indicators/{place}"},
            "evidence": {"name": "a", "path": str(evidence / "note.eml"), "size": 1, "hashes": {"sha256": "ab"}},
        }
        report = build_case_report_markdown(run_summary={}, case_payload={"case_id": "C-1", "bookmarks": [item]}, submission_manifest={"items": [item]})
        report = report.replace("\\", "")
        for text in (shown.getvalue(), report):
            self.assertIn("malicious-c2 high(bad.csv) / 목록끼리 판단이 다름: benign-cdn low(good.csv)", text)
            self.assertIn("주소 대역 1개는 쓰지 않음(예: 10.0.0.0/8)", text)
            self.assertIn("값 뒤에 다른 글이 적힌 줄 1개는 값만 읽음(예: seen in 2024)", text)

    def test_text_feed_types_come_from_the_values(self) -> None:
        path = self.feed("list.txt", f"# comment\n\nEvil.Example.\r\n203.0.113.9\nhttps://evil.example/a?b=1\n{MD5.upper()}\n{SHA1}\n  {SHA256}  \n999.1.1.1\n")
        feeds, (source,) = load_ti_feeds([path])
        self.assertEqual(
            [key for key in feeds if key[0] != "url"],
            [("domain", "evil.example"), ("ip", "203.0.113.9"), ("md5", MD5), ("sha1", SHA1), ("sha256", SHA256)],
        )
        self.assertEqual(source["indicator_count"], 6)
        self.assertEqual((source["skipped_value_count"], source["skipped_value_samples"]), (1, ["999.1.1.1"]))
        self.assertEqual(source["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(source["ti_feed_manifest"]["indicator_count"], 6)
        self.assertEqual(source["ti_feed_manifest"]["feed_row_hash_count"], 6)
        hit = lookup_ti_enrichment({"type": "url", "value": "https://evil.example/a?b=1"}, feeds)
        self.assertEqual(hit["matched_on"], "exact")

    def test_csv_columns(self) -> None:
        path = self.feed("list.csv", 'value,type,risk,label,description\n"203.0.113.9",IPv4,high,c2,"seen, twice"\nHost.example,hostname,,,\n,domain,high,,\n')
        feeds, (source,) = load_ti_feeds([path])
        self.assertEqual(set(feeds), {("ip", "203.0.113.9"), ("domain", "host.example")})
        row = feeds[("ip", "203.0.113.9")]
        self.assertEqual((row["severity"], row["classification"], row["note"], row["feed_name"]), ("high", "c2", "seen, twice", "list.csv"))
        self.assertEqual(source["indicator_count"], 2)

    def test_byte_order_mark_is_not_part_of_the_first_value(self) -> None:
        """Unicode 23.8: U+FEFF at the start of a file is a signature, not text (Excel writes it in "CSV UTF-8")."""
        for name, text in (("a.csv", "value,type\nevil.example,domain\n"), ("a.txt", "evil.example\n"), ("a.json", '[{"value": "evil.example"}]')):
            with self.subTest(name=name):
                self.assertEqual(list(load_ti_feeds([self.feed(name, "\ufeff" + text)])[0]), [("domain", "evil.example")])

    def test_type_names_of_other_feed_formats(self) -> None:
        """STIX 2.1 chapter 6 (observables) and 10.7 (hashing-algorithm-ov); MISP attribute types, composites included."""
        for stated, value, expected in (
            ("ipv4-addr", "203.0.113.5", [("ip", "203.0.113.5")]),
            ("ip-dst", "203.0.113.5", [("ip", "203.0.113.5")]),
            ("domain-name", "Evil.example", [("domain", "evil.example")]),
            ("SHA-256", SHA256, [("sha256", SHA256)]),
            ("SHA-1", SHA1.upper(), [("sha1", SHA1)]),
            ("MD5", MD5, [("md5", MD5)]),
            ("c2", "203.0.113.5", [("ip", "203.0.113.5")]),
            ("", SHA1, [("sha1", SHA1)]),
            ("ip-dst|port", "203.0.113.5|443", [("ip", "203.0.113.5")]),
            ("domain|ip", "evil.example|203.0.113.5", [("domain", "evil.example"), ("ip", "203.0.113.5")]),
            ("filename|sha256", f"a.com|{SHA256}", [("sha256", SHA256)]),
        ):
            with self.subTest(stated=stated):
                feeds, (source,) = load_ti_feeds([self.feed("a.csv", f"type,value\n{stated},{value}\n")])
                self.assertEqual(list(feeds), expected)
                self.assertEqual(source["indicator_count"], len(expected))

    def test_json_list_of_plain_values(self) -> None:
        values = ["evil.example", "203.0.113.5", "https://evil.example/a", SHA256]
        for payload in (values, {"indicators": values}):
            with self.subTest(payload=type(payload).__name__):
                self.assertEqual([kind for kind, _value in load_ti_feeds([self.feed("a.json", json.dumps(payload))])[0]], ["domain", "ip", "url", "sha256"])

    def test_json_shapes(self) -> None:
        rows = [{"value": "evil.example", "severity": "low"}, "damaged", {"value": "203.0.113.9"}]
        expected = {("domain", "evil.example"), ("ip", "203.0.113.9")}
        for name, payload, feed_name in (
            ("list", rows, "list.json"),
            ("object", {"feed": {"name": "Feed A", "version": 3}, "indicators": rows}, "Feed A"),
            ("keyed", {"metadata": {"source": "Feed B"}, "evil.example": {"severity": "low"}, "203.0.113.9": {}}, "Feed B"),
        ):
            with self.subTest(shape=name):
                feeds, (source,) = load_ti_feeds([self.feed(f"{name}.json", json.dumps(payload))])
                self.assertEqual(set(feeds), expected)
                self.assertEqual(feeds[("domain", "evil.example")]["severity"], "low")
                self.assertEqual(source["name"], feed_name)

    def test_unreadable_feeds_are_errors(self) -> None:
        for path in (self.feed("cut.json", '[{"value": "evil.exa'), self.feed("number.json", "5"), self.root / "missing.csv"):
            with self.subTest(path=path.name), self.assertRaises(IndicatorSummaryError):
                load_ti_feeds([path])

    def test_later_feed_does_not_hide_values_of_an_earlier_one(self) -> None:
        feeds, sources = load_ti_feeds([self.feed("a.txt", "one.example\n"), self.feed("b.txt", "two.example\n")])
        self.assertEqual({value: row["feed_name"] for (_type, value), row in feeds.items()}, {"one.example": "a.txt", "two.example": "b.txt"})
        self.assertEqual([source["indicator_count"] for source in sources], [1, 1])


class FeedLookupTests(TiFeedCase):
    def test_url_falls_back_to_its_exact_host_only(self) -> None:
        feeds, _ = load_ti_feeds([self.feed("list.txt", f"evil.example\n203.0.113.9\n{SHA256}\n")])

        def lookup(kind: str, value: str) -> str | None:
            hit = lookup_ti_enrichment({"type": kind, "value": value}, feeds)
            return None if hit is None else str(hit["matched_on"])

        self.assertEqual(lookup("url", "https://user@EVIL.example:8443/x"), "url-host-domain")
        self.assertEqual(lookup("domain", "Evil.Example."), "exact")
        self.assertEqual(lookup("sha256", SHA256.upper()), "exact")
        for kind, value in (("url", "https://notevil.example/evil.example"), ("url", "https://evil.example.org/"), ("domain", "devil.example"),
                            ("ip", "203.0.113.90"), ("domain", "203.0.113.9")):
            with self.subTest(value=value):
                self.assertIsNone(lookup(kind, value))


if __name__ == "__main__":
    unittest.main()

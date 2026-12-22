"""Threat-intelligence feed files: each listed value must be found again under the type the extractor uses."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.indicators.ti_feeds import load_ti_feeds, lookup_ti_enrichment
from rapidtriage.core.indicators.ti_policy import IndicatorSummaryError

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
    def test_text_feed_types_come_from_the_values(self) -> None:
        path = self.feed("list.txt", f"# comment\n\nEvil.Example.\r\n203.0.113.9\nhttps://evil.example/a?b=1\n{MD5.upper()}\n{SHA1}\n  {SHA256}  \n999.1.1.1\n")
        feeds, (source,) = load_ti_feeds([path])
        self.assertEqual(
            [key for key in feeds if key[0] != "url"],
            [("domain", "evil.example"), ("ip", "203.0.113.9"), ("md5", MD5), ("sha1", SHA1), ("sha256", SHA256), ("domain", "999.1.1.1")],
        )
        self.assertEqual(source["indicator_count"], 7)
        self.assertEqual(source["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(source["ti_feed_manifest"]["indicator_count"], 7)
        self.assertEqual(source["ti_feed_manifest"]["feed_row_hash_count"], 7)
        hit = lookup_ti_enrichment({"type": "url", "value": "https://evil.example/a?b=1"}, feeds)
        self.assertEqual(hit["matched_on"], "exact")

    def test_csv_columns(self) -> None:
        path = self.feed("list.csv", 'value,type,risk,label,description\n"203.0.113.9",IPv4,high,c2,"seen, twice"\nHost.example,hostname,,,\n,domain,high,,\n')
        feeds, (source,) = load_ti_feeds([path])
        self.assertEqual(set(feeds), {("ip", "203.0.113.9"), ("domain", "host.example")})
        row = feeds[("ip", "203.0.113.9")]
        self.assertEqual((row["severity"], row["classification"], row["note"], row["feed_name"]), ("high", "c2", "seen, twice", "list.csv"))
        self.assertEqual(source["indicator_count"], 2)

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

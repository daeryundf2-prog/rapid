"""Domain and category of a visited address."""

from __future__ import annotations

import unittest

from rapidtriage.artifacts.windows.browser.urls import summarize_internet_usage


class VisitedAddressTests(unittest.TestCase):
    def usage(self, url: str) -> tuple[object, object]:
        (row,) = summarize_internet_usage([{"url": url, "title": "", "visit_count": 1}])
        return row["domain"], row["category"]

    def test_ipv6_hosts_are_whole(self) -> None:
        self.assertEqual(self.usage("https://user@[2001:db8::1]:8443/a")[0], "2001:db8::1")
        self.assertEqual(self.usage("https://[2001:db8::2]/b")[0], "2001:db8::2")

    def test_only_result_pages_of_a_search_engine_are_searches(self) -> None:
        for url, category in {
            "https://mail.google.com/mail/u/0/": "email",
            "https://mail.naver.com/v2/folders/0": "email",
            "https://drive.google.com/drive/my-drive": "cloud",
            "https://docs.google.com/document/d/1/edit": "web",
            "https://blog.naver.com/someone/1": "web",
            "https://www.google.com/search?q=a": "search",
            "https://www.google.co.kr/": "search",
            "https://search.naver.com/search.naver?query=a": "search",
        }.items():
            with self.subTest(url):
                self.assertEqual(self.usage(url)[1], category)


if __name__ == "__main__":
    unittest.main()

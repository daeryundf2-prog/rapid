"""Domain and category of a visited address."""

from __future__ import annotations

import unittest

from rapidtriage.artifacts.windows.browser.urls import (
    extract_ai_usage,
    extract_query_hint,
    summarize_internet_usage,
)


class VisitedAddressTests(unittest.TestCase):
    def usage(self, url: str) -> tuple[object, object]:
        (row,) = summarize_internet_usage([{"url": url, "title": "", "visit_count": 1}])
        return row["domain"], row["category"]

    def test_service_mentions_do_not_imply_visits(self) -> None:
        history = [
            {"url": "https://news.example/review", "title": "Perplexity 사용법"},
            {"url": "https://perplexity.ai.example/"},
            {"url": "https://google.com/search?q=perplexity"},
            {"url": "https://www.bing.com/search?q=chatbot"},
            {"url": "https://notion.so/mail"},
            {"url": "https://www.bing.com/chat?q=weather"},
            {"url": "https://www.perplexity.ai/search?q=weather"},
        ]
        self.assertEqual([row["source_index"] for row in extract_ai_usage(history)], [5, 6])
        usage = summarize_internet_usage(history)
        self.assertEqual([row["category"] for row in usage], ["web", "web", "search", "search", "web", "ai", "ai"])
        self.assertEqual(usage[0]["title"], history[0]["title"])

    def test_query_hint_decodes_the_original_field_once(self) -> None:
        for query, term in (("q=C%2B%2B", "C++"), ("q=100%2525", "100%25"), ("ie=euc-kr&q=%C7%D1%B1%DB", "한글")):
            with self.subTest(query=query):
                self.assertEqual(extract_query_hint(f"https://google.com/search?{query}"), term)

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

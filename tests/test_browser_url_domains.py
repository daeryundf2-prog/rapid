"""Domain and category of a visited address."""

from __future__ import annotations

import unittest

from rapidtriage.artifacts.windows.browser.urls import (
    extract_ai_usage,
    extract_query_hint,
    search_term,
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

    def test_dedicated_bing_hosts_count_without_a_chat_path(self) -> None:
        urls = ("chat.bing.com", "copilot.bing.com", "news.bing.com", "chat.bing.com.example", "notchat.bing.com")
        history = [{"url": f"https://{host}/"} for host in urls]
        self.assertEqual([row["source_index"] for row in extract_ai_usage(history)], [0, 1])
        self.assertEqual([row["category"] for row in summarize_internet_usage(history)], ["ai", "ai", "web", "web", "web"])

    def test_only_bing_search_with_the_conversation_switch_counts_as_chat(self) -> None:
        history = [{"url": f"https://{path}"} for path in (
            "www.bing.com/search?q=weather&showconv=1",
            "bing.com/search?showconv=1&q=weather",
            "www.bing.com/search?q=showconv=1",
            "www.bing.com/search?q=chat&showconv=10",
            "www.bing.com/search?q=chat&showconv=0",
            "bing.com/search/other?showconv=1",
            "bing.com.example/search?showconv=1",
        )]
        self.assertEqual([row["source_index"] for row in extract_ai_usage(history)], [0, 1])
        self.assertEqual([r["category"] for r in summarize_internet_usage(history)[:5]], ["ai", "ai", "search", "search", "search"])

    def test_unrelated_bytes_do_not_change_the_search_terms_encoding(self) -> None:
        url = "https://google.com/search?q=%ED%95%9C%EA%B8%80%2B&extra=%FF"
        self.assertEqual(extract_query_hint(url), "한글+")
        self.assertEqual(search_term(url), "한글+")
        self.assertEqual(search_term("https://google.com/search?q=caf%E9&ie=ISO-8859-1&extra=%FF"), "café")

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

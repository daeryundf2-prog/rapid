from __future__ import annotations

import unittest

from rapidtriage.artifacts.memory import (
    classify_memory_url,
    collect_memory_pivots,
    compute_text_sha256,
)


class MemoryUrlClassificationTests(unittest.TestCase):
    def test_classify_memory_url_survives_bracketed_regex_fragment(self) -> None:
        # Carved from a real hiberfil/pagefile scan: the string "[a-z1-9-]"
        # looks like a bracketed host to urlparse and raises ValueError in
        # _check_bracketed_host before this guard existed, killing the whole
        # run against the parser crash isolation contract.
        result = classify_memory_url("[a-z1-9-]", context_preview="regex charset fragment")

        self.assertEqual(result["host"], "")
        self.assertEqual(result["scheme"], "")
        self.assertIn("web-url", result["categories"])
        self.assertNotIn("ai-service", result["categories"])

    def test_classify_memory_url_survives_ipv6_like_garbage(self) -> None:
        result = classify_memory_url("http://[not-an-address]/path", context_preview="")

        self.assertIsInstance(result, dict)
        self.assertEqual(result["host"], "")

    def test_classify_memory_url_still_classifies_real_urls(self) -> None:
        result = classify_memory_url("https://chat.openai.com/chat?q=forensics", context_preview="")

        self.assertEqual(result["host"], "chat.openai.com")
        self.assertEqual(result["scheme"], "https")
        self.assertEqual(result["service"], "ChatGPT")
        self.assertIn("ai-service", result["categories"])
        self.assertIn("search-query", result["categories"])


class MemoryResiduePivotScanTests(unittest.TestCase):
    def test_scan_finds_email_and_known_tool_name_with_offsets(self) -> None:
        # WHY: a synthetic pagefile-like blob stands in for evidence that would come from a real dump.
        filler = b"\x00" * 64
        email_bytes = b"analyst@example.test"
        tool_bytes = b"mimikatz.exe --command sekurlsa::logonpasswords"
        blob = filler + email_bytes + filler + tool_bytes + filler

        pivots: list[dict[str, object]] = []
        seen: set[tuple[str, str, int]] = set()
        collect_memory_pivots(blob, 0, pivots, seen)

        email_pivots = [pivot for pivot in pivots if pivot["type"] == "email"]
        self.assertEqual(len(email_pivots), 1)
        # Email addresses are redacted like other PII pivots (value_redacted/value_sha256), never stored raw.
        self.assertEqual(email_pivots[0]["value_sha256"], compute_text_sha256("analyst@example.test"))
        self.assertEqual(email_pivots[0]["offset"], len(filler))

        tool_pivots = [
            pivot
            for pivot in pivots
            if pivot["type"] == "suspicious-string" and pivot["value"] == "mimikatz"
        ]
        self.assertEqual(len(tool_pivots), 1)
        expected_offset = len(filler) + len(email_bytes) + len(filler)
        self.assertEqual(tool_pivots[0]["offset"], expected_offset)

        sekurlsa_pivots = [
            pivot
            for pivot in pivots
            if pivot["type"] == "suspicious-string" and pivot["value"] == "sekurlsa"
        ]
        self.assertEqual(len(sekurlsa_pivots), 1)


if __name__ == "__main__":
    unittest.main()

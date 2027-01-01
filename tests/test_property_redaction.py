"""Synthetic secrets are masked at the text and URL preview boundaries."""

import hashlib
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote, urlencode

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.api.app.runops import build_source_text
from rapidtriage.artifacts.url_redaction import REDACTED_VALUE, redact_url_fields


class RedactionProperties(unittest.TestCase):
    @settings(max_examples=30, derandomize=True, database=None)
    @given(
        groups=st.lists(st.integers(0, 65535), min_size=8, max_size=8).filter(any),
        separator=st.sampled_from(["-", " ", ""]),
        codec=st.sampled_from(["utf-8", "utf-16", "utf-32", "cp949"]),
        cut=st.integers(1, 47),
    )
    def test_encoded_source_and_partial_preview_only_show_masked_text(self, groups, separator, codec, cut):
        password = separator.join(f"{number * 11:06d}" for number in groups)
        masked = "-".join(["XXXXXX"] * 7 + ["XXXX" + password[-2:]])
        prefix = "합성 기록\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.txt"
            path.write_bytes((prefix + password + "\n끝").encode(codec))
            full = build_source_text(path)
            self.assertTrue(full["redacted"])
            self.assertEqual(full["text"], prefix + masked + "\n끝")

            boundary = len((prefix + password[:cut]).encode(codec))
            partial = build_source_text(path, max_bytes=boundary)
            self.assertFalse(partial["complete"])
            self.assertEqual(partial["text"], prefix)

    @settings(max_examples=36, derandomize=True, database=None)
    @given(
        values=st.lists(st.text(alphabet="가éA0+ /?&%", min_size=1, max_size=12), min_size=1, max_size=4),
        key=st.sampled_from(["password", "sig", "access_token", "otp"]),
        uppercase=st.booleans(),
        fragment=st.booleans(),
    )
    def test_all_sensitive_values_are_replaced_and_original_url_remains_identifiable(
        self, values, key, uppercase, fragment
    ):
        key = key.upper() if uppercase else key
        base = "https://example.test/item" + ("#" if fragment else "?")
        pairs = [(key, "synthetic-" + value) for value in values]
        raw = base + urlencode([("page", "2"), *pairs], quote_via=quote)
        row = redact_url_fields({"url": raw}, ["url"])
        self.assertEqual(row["url"], base + "page=2" + ("&" + key + "=" + REDACTED_VALUE) * len(values))
        self.assertEqual(row["url_sha256"], hashlib.sha256(raw.encode()).hexdigest())

"""Mail share-link boundaries beside Korean prose and quoted replies (PR #153)."""

import unittest
from urllib.parse import quote

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.api.app import email
from rapidtriage.core.derived.url_classes import load_url_classes


class MailUrlProperties(unittest.TestCase):
    @unittest.skipUnless(hasattr(email, "body_share_links"), "PR #153 adds per-message share links")
    @settings(max_examples=32, derandomize=True, database=None)
    @given(
        st.text(alphabet="abcXYZ019~-한글", min_size=1, max_size=18),
        st.sampled_from(("를", "가", "에서", "으로", "입니다", "이에요.")),
        st.integers(1, 4),
    )
    def test_adjacent_particle_ends_unquoted_link(self, path, particle, quote_depth):
        host = next(host for host, category in load_url_classes().domains.items() if category == "cloud")
        link = f"https://{host}/share/{quote(path)}?view=1"
        quoted = f"https://{host}/prior/{quote(path)}"
        body = f"{link}{particle} 확인\n  {'>' * quote_depth} {quoted}{particle}\n{link}."
        self.assertEqual([item["url"] for item in email.body_share_links(body)], [link])

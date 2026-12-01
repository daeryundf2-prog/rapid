"""Mailbox slot indices identify storage positions. Thread chronology follows message dates (PR #153)."""

import unittest
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.api.app import email


class MailThreadProperties(unittest.TestCase):
    @settings(max_examples=24, derandomize=True, database=None)
    @given(st.lists(st.integers(1, 50), min_size=2, max_size=6, unique=True), st.data())
    def test_storage_order_preserves_thread_membership_without_message_ids(self, numbers, data):
        # Older exports can lack threading headers. Their subject and participants still group replies.
        rows = [
            {"subject": "Subject" if index == 0 else "Re: Subject",
             "from": "a@example.test", "to": "b@example.test", "index": number}
            for index, number in enumerate(numbers)
        ]
        rows.append({"subject": "Other", "from": "a@example.test", "to": "b@example.test", "index": 0})
        threads = email.build_email_threads(data.draw(st.permutations(rows)))
        self.assertCountEqual((set(thread["message_indices"]) for thread in threads), [set(numbers), {0}])

    @unittest.skipUnless(hasattr(email, "parsed_message_date"), "PR #153 adds date-ordered mail conversations")
    @settings(max_examples=32, derandomize=True, database=None)
    @given(st.lists(st.integers(-720, 840), min_size=2, max_size=6), st.data())
    def test_reordered_mailbox_keeps_root_and_instant_order(self, offsets, data):
        # All instants are distinct. Equal or missing Date headers legitimately retain storage order.
        start = datetime(2024, 1, 1, tzinfo=timezone.utc)
        rows = []
        for index, minutes in enumerate(offsets):
            local = (start + timedelta(minutes=index)).astimezone(timezone(timedelta(minutes=minutes)))
            rows.append({
                "message_id": f"<{index}@example.test>",
                "subject": "Root" if index == 0 else f"Reply {index}",
                "date": format_datetime(local),
                "references": "<0@example.test>" if index else "",
            })
        storage_order = data.draw(st.permutations(rows))
        stored = [dict(row, index=slot) for slot, row in enumerate(storage_order)]
        threads = email.build_email_threads(stored)
        thread, = email.build_email_conversation_viewer(stored, threads)["threads"]
        self.assertEqual(thread["subject"], rows[0]["subject"])
        self.assertEqual((thread["first_date"], thread["last_date"]), (rows[0]["date"], rows[-1]["date"]))
        self.assertEqual([row["message_id"] for row in thread["message_order"]], [row["message_id"] for row in rows])

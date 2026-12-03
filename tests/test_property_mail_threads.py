"""Mailbox slot indices identify storage positions. Thread chronology follows message dates (PR #153)."""

import unittest
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

from hypothesis import example, given, settings
from hypothesis import strategies as st

from rapidtriage.api.app import email


def mailbox(rng):
    size = rng.randint(2, 6)
    offsets = [rng.randint(-720, 840) for _ in range(size)]
    root = rng.randrange(size)
    storage_order = rng.sample(range(size), k=size)
    return offsets, root, storage_order


class MailThreadProperties(unittest.TestCase):
    @settings(max_examples=24, derandomize=True, database=None)
    @given(rng=st.randoms(use_true_random=True))
    def test_storage_order_preserves_thread_membership_without_message_ids(self, rng):
        # Older exports can lack threading headers. Their subject and participants still group replies.
        numbers = rng.sample(range(1, 51), k=rng.randint(2, 6))
        rows = [
            {"subject": "Subject" if index == 0 else "Re: Subject",
             "from": "a@example.test", "to": "b@example.test", "index": number}
            for index, number in enumerate(numbers)
        ]
        rows.append({"subject": "Other", "from": "a@example.test", "to": "b@example.test", "index": 0})
        rng.shuffle(rows)
        threads = email.build_email_threads(rows)
        self.assertCountEqual((set(thread["message_indices"]) for thread in threads), [set(numbers), {0}])

    # The mail viewer shipped before its date-ordering fix. Rolling back that fix must still run this test.
    @unittest.skipUnless(hasattr(email, "body_share_links"), "requires the PR #153 mail viewer")
    @settings(max_examples=32, derandomize=True, database=None)
    @example(case=([0, 0], 1, [1, 0]))
    @example(case=([840, 0], 1, [1, 0]))
    @example(case=([-720, 0], 1, [1, 0]))
    @given(case=st.randoms(use_true_random=True).map(mailbox))
    def test_reordered_mailbox_keeps_root_and_instant_order(self, case):
        # All instants are distinct. Equal or missing Date headers legitimately retain storage order.
        offsets, root, storage_order = case
        start = datetime(2024, 1, 1, tzinfo=timezone.utc)
        rows = []
        for index, minutes in enumerate(offsets):
            local = (start + timedelta(minutes=index)).astimezone(timezone(timedelta(minutes=minutes)))
            rows.append({
                "message_id": f"<{index}@example.test>",
                "subject": "Root" if index == root else f"Reply {index}",
                "date": format_datetime(local),
                "references": "" if index == root else f"<{root}@example.test>",
            })
        stored = [dict(rows[index], index=slot) for slot, index in enumerate(storage_order)]
        threads = email.build_email_threads(stored)
        thread, = email.build_email_conversation_viewer(stored, threads)["threads"]
        self.assertEqual(thread["subject"], rows[root]["subject"])
        self.assertEqual((thread["first_date"], thread["last_date"]), (rows[0]["date"], rows[-1]["date"]))
        self.assertEqual([row["message_id"] for row in thread["message_order"]], [row["message_id"] for row in rows])

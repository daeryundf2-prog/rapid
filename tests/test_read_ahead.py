"""Reads done ahead of their loop keep its order, its cancel and its bound."""

from __future__ import annotations

import threading
import time
import unittest
from itertools import count, islice

from rapidtriage.core.collection_scope import CollectionScope, current_scope, scopes
from rapidtriage.core.provider_progress import stage_cancelled, stage_control
from rapidtriage.core.read_ahead import BATCH_ROWS, BATCHES_AHEAD, read_ahead


class ReadAheadTests(unittest.TestCase):
    def test_results_keep_the_order_of_the_rows(self) -> None:
        def slow_first_rows(row: int) -> int:
            time.sleep(0.02 if row % BATCH_ROWS == 0 and row < 64 else 0)
            return row * 2

        self.assertEqual(list(read_ahead(range(500), slow_first_rows)), [(row, row * 2) for row in range(500)])
        self.assertEqual(list(read_ahead([], slow_first_rows)), [])

    def test_a_loop_that_stops_leaves_the_rest_unread(self) -> None:
        read: list[int] = []
        rows = read_ahead(count(), lambda row: read.append(row))
        self.assertEqual([row for row, _ in islice(rows, 3)], [0, 1, 2])
        rows.close()
        self.assertLessEqual(len(read), (BATCHES_AHEAD + 1) * BATCH_ROWS)
        self.assertFalse([thread for thread in threading.enumerate() if thread.name.startswith("rapidtriage-read-ahead")])

    def test_reads_see_the_cancel_and_the_collection_of_their_loop(self) -> None:
        scope = CollectionScope(None, legacy=True)
        token = scopes.set((scope,))
        self.addCleanup(scopes.reset, token)
        cancelled = threading.Event()
        with stage_control(cancelled.is_set, lambda _message: None):
            before = list(read_ahead(range(40), lambda _row: (stage_cancelled(), current_scope())))
            cancelled.set()
            after = list(read_ahead(range(40), lambda _row: stage_cancelled()))
        self.assertTrue(all(seen == (False, scope) for _row, seen in before))
        self.assertTrue(all(seen for _row, seen in after))


if __name__ == "__main__":
    unittest.main()

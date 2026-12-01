"""Collector reasons survive serialization, numeric-code namespaces, and the detailed-row cap."""

import errno
import sqlite3
import unittest
from collections import Counter

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.core import collector_errors
from rapidtriage.core.artifacts import (
    MAX_ROW_PARSER_ERRORS_LISTED,
    count_parser_errors,
    observe_parser_error_row,
)

REASONS = st.sampled_from(["locked", "permission", "io", "corrupt", "unknown"])
HAS_PR_163 = hasattr(collector_errors, "REASON_BUSY")


class CollectorErrorProperties(unittest.TestCase):
    def assert_ledger(self, reasons):
        ledger = []
        for reason in reasons:
            observe_parser_error_row({"details": {"parser_error": True, "reason": reason}}, ledger, kind="sample")
        self.assertEqual(len(ledger), min(len(reasons), MAX_ROW_PARSER_ERRORS_LISTED))
        self.assertEqual(count_parser_errors(ledger), len(reasons))
        summary = collector_errors.parser_error_reason_summary(ledger)
        self.assertEqual(summary["parser_error_reasons"], dict(Counter(reasons)))

    @settings(max_examples=24, derandomize=True, database=None)
    @given(st.lists(REASONS, min_size=1, max_size=15))
    def test_each_listed_error_contributes_its_reason_exactly_once(self, reasons):
        self.assert_ledger(reasons)

    @unittest.skipUnless(HAS_PR_163, "PR #163 counts truncated row reasons independently")
    @settings(max_examples=12, derandomize=True, database=None)
    @given(REASONS, st.lists(REASONS, min_size=1, max_size=8))
    def test_truncation_and_order_preserve_reason_counts(self, first, tail):
        rows = [first] * MAX_ROW_PARSER_ERRORS_LISTED + tail
        self.assert_ledger(rows)
        self.assert_ledger(rows[::-1])

    @unittest.skipUnless(HAS_PR_163, "PR #163 distinguishes Win32, POSIX and SQLite result codes")
    @settings(max_examples=24, derandomize=True, database=None)
    @given(st.sampled_from([(5, "busy"), (6, "busy"), (10, "io"), (14, "io"), (23, "permission"),
                            (26, "corrupt")]), st.integers(0, 12), st.text("abc 0가", max_size=12))
    def test_exception_and_row_agree_on_the_raising_layers_code(self, sqlite_result, extension, message):
        primary, expected = sqlite_result
        code = primary + (extension << 8)
        error = sqlite3.DatabaseError(message)
        error.sqlite_errorcode = code
        self.assertEqual(collector_errors.classify_collector_error(error), expected)
        self.assertEqual(collector_errors.classify_row_parser_error({"sqlite_errorcode": code}), expected)
        # Numeric 32 is a lock only in Win32. A missing file has no evidence of format corruption.
        for row, reason in [({"winerror": 32, "errno": errno.EACCES}, "locked"),
                            ({"errno": errno.EPIPE}, "io"), ({"error_type": "FileNotFoundError"}, "io")]:
            self.assertEqual(collector_errors.classify_row_parser_error({**row, "message": message}), reason)

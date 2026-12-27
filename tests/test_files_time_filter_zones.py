"""--modified-after/--modified-before against exFAT times whose UTC-offset bits differ per field.

exFAT (Microsoft exFAT specification 7.4.10) records an OffsetValid bit separately for the created,
modified and accessed times, so one entry can mix a wall clock with an offset-bearing modified time.
"""

from __future__ import annotations

import datetime as dt
import unittest

from rapidtriage.core.files import FileCandidate
from rapidtriage.core.files.scan import _filter_time


class MixedZoneFilterTimeTests(unittest.TestCase):
    def test_an_offset_bearing_modified_time_under_a_wall_clock_label_compares_with_a_local_bound(self) -> None:
        candidate = FileCandidate(
            path="/e/DCIM/IMG_0001.JPG",
            name="IMG_0001.JPG",
            extension=".jpg",
            size=1,
            modified_at="",
            modified_epoch=0.0,
            categories=[],
            reasons={},
            fs_modified_at="2024-05-01T03:00:00+00:00",
            fs_timezone="local-unknown",
        )
        moment = _filter_time(candidate)
        self.assertLess(moment, dt.datetime(2030, 1, 1))  # WHY: a naive --modified-before bound; a UTC-aware moment would raise TypeError
        instant = dt.datetime(2024, 5, 1, 3, 0, tzinfo=dt.timezone.utc).timestamp()
        self.assertEqual(moment, dt.datetime.fromtimestamp(instant))  # noqa: DTZ006


if __name__ == "__main__":
    unittest.main()

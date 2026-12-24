"""Every FILETIME converter of the parsers gives the same instant for the same ticks.

FILETIME counts 100 ns from 1601-01-01 UTC ([MS-DTYP] 2.3.3); 1970-01-01 is 116444736000000000. The converters differ on
purpose only in how they show an unset or out-of-range value, and in keeping six or seven fraction digits.
"""

from __future__ import annotations

import unittest

from rapidtriage.artifacts import _shared, kakaotalk_windows
from rapidtriage.artifacts.generic import values as generic_values
from rapidtriage.artifacts.windows import browser_webcache
from rapidtriage.artifacts.windows.eventlog import values as eventlog_values
from rapidtriage.artifacts.windows.filesystem import values as filesystem_values
from rapidtriage.artifacts.windows.recent_files import values as recent_values
from rapidtriage.artifacts.windows.registry import values as registry_values
from rapidtriage.artifacts.windows.registry_depth import values as depth_values
from rapidtriage.artifacts.windows.system import wer
from rapidtriage.core import egg_archive, filetime, ntfs_logfile

CONVERTERS = {
    "core": filetime.filetime_to_iso,
    "core-7-digits": filetime.filetime_to_iso_7,
    "shared": _shared.filetime_to_iso,
    "generic": generic_values.filetime_to_iso,
    "kakaotalk": kakaotalk_windows.filetime_to_utc_iso,
    "browser-webcache": browser_webcache.filetime_iso,
    "eventlog": eventlog_values.filetime_to_iso,
    "eventlog-100ns": eventlog_values.filetime_to_iso_100ns,
    "filesystem": filesystem_values.filetime_to_iso,
    "recent-files": recent_values.plausible_filetime_to_iso,
    "registry": registry_values.filetime_to_iso_ticks,
    "registry-depth": depth_values.filetime_text,
    "wer": lambda ticks: wer.wer_time_to_iso(str(ticks)),
    "ntfs-logfile": ntfs_logfile._filetime_iso,
    "egg-archive": egg_archive._filetime,
}
# WHY: FILETIME format: (ticks, UTC time, seven fraction digits), worked out by hand: 125911584000000000 is 116444736000000000 plus
# 10957 days (1970-01-01 to 2000-01-01) of 864000000000 ticks.
INSTANTS = (
    (125911584000000000, "2000-01-01T00:00:00", "0000000"),
    (132223104000000010, "2020-01-01T00:00:00", "0000010"),
    (132223104001234567, "2020-01-01T00:00:00", "1234567"),
    (133614366719999999, "2024-05-29T06:11:11", "9999999"),
)


class FiletimeConverterTests(unittest.TestCase):
    def test_converters_name_the_same_instant(self) -> None:
        for ticks, second, fraction in INSTANTS:
            for name, convert in CONVERTERS.items():
                with self.subTest(converter=name, ticks=ticks):
                    text = str(convert(ticks))
                    self.assertTrue(text.endswith(("+00:00", "Z")), text)
                    shown_second, _, shown_fraction = text.removesuffix("+00:00").removesuffix("Z").partition(".")
                    self.assertEqual(shown_second, second)
                    # WHY: timestamp evidence: digits may be dropped, never rounded.
                    self.assertEqual(shown_fraction.ljust(6, "0")[:6], fraction[:6])
                    self.assertIn(shown_fraction[6:], ("", fraction[6:]))

    def test_an_unset_time_is_no_time(self) -> None:
        for name, convert in CONVERTERS.items():
            with self.subTest(converter=name):
                self.assertIn(convert(0), (None, "") if name != "wer" else (None, "", "1970-01-01T00:00:00+00:00"))


if __name__ == "__main__":
    unittest.main()

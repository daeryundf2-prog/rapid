"""Derived identifier tables and cross-device package: one person split in two, recipients or totals dropped."""
from __future__ import annotations

import unittest

from rapidtriage.core.cross_device import build_cross_device_ioc_package
from rapidtriage.core.derived.engine import iter_items
from rapidtriage.core.derived.normalize import normalize


class DerivedIdentifierTests(unittest.TestCase):
    def test_korean_country_code_with_trunk_zero_is_the_same_number(self) -> None:
        forms = ("010-1234-5678", "+82-10-1234-5678", "+82 (0)10-1234-5678", "+82 010-1234-5678", "0082 010 1234 5678")
        self.assertEqual({normalize("people", form) for form in forms}, {"+821012345678"})
        self.assertEqual(normalize("people", "+1 (020) 555-0199"), "+10205550199")

    def test_every_recipient_of_a_list_with_commas_in_names_is_kept(self) -> None:
        text = '"Kim, Minsu" <minsu@example.com>; 이영희 <lee@example.com>, park@example.com'
        keys = {normalize("people", str(item)) for item in iter_items(text, "person_recipient")}
        self.assertEqual(keys, {"minsu@example.com", "lee@example.com", "park@example.com"})
        self.assertEqual(list(iter_items('"Kim, Minsu" <minsu@example.com>', "person_sender")), ['"Kim, Minsu" <minsu@example.com>'])


    def test_the_real_address_wins_over_one_in_the_display_name(self) -> None:
        self.assertEqual(normalize("people", '"boss@corp.example" <attacker@evil.example>'), "attacker@evil.example")
        spoofed = '"boss@corp.example, CEO" <attacker@evil.example>'
        self.assertEqual({normalize("people", str(item)) for item in iter_items(spoofed, "person_sender")}, {"attacker@evil.example"})
        several = '"x@y.example, CEO" <a@evil.example>; <b@evil.example>'
        self.assertEqual(
            {normalize("people", str(item)) for item in iter_items(several, "person_recipient")}, {"a@evil.example", "b@evil.example"}
        )

    def test_korean_050_number_is_the_same_with_and_without_country_code(self) -> None:
        self.assertEqual(normalize("people", "0504-1234-5678"), "+8250412345678")
        self.assertEqual(normalize("people", "+82 504-1234-5678"), "+8250412345678")


class CrossDeviceTests(unittest.TestCase):
    def test_capped_package_says_how_many_indicators_are_shared(self) -> None:
        indicators = [{"type": "md5", "value": f"{index:032x}", "count": 1} for index in range(8)]
        runs = [{"run_id": name, "root": f"/{name}", "indicators": indicators} for name in ("a", "b")]
        summary = build_cross_device_ioc_package(runs, max_shared=5)["summary"]
        self.assertEqual((summary["shared_ioc_count"], summary["shared_ioc_total"]), (5, 8))
        self.assertTrue(summary["shared_iocs_truncated"])
        self.assertFalse(build_cross_device_ioc_package(runs)["summary"]["shared_iocs_truncated"])


if __name__ == "__main__":
    unittest.main()

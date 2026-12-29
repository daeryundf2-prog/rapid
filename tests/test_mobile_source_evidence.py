import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.mobile.collector.exports import collect_mobile_export


def mobile(name, data):
    with tempfile.TemporaryDirectory() as root:
        path = Path(root) / Path(name).name
        path.write_text(data if isinstance(data, str) else json.dumps(data))
        return list(collect_mobile_export(path, hint=Path(name)))


class MobileSourceTests(unittest.TestCase):
    def test_blank(self):
        for name, row, kind in (
            ("calls", dict(phone="555", calltype="incoming", duration=22, url=""), "call"),
            ("contacts", dict(name="a", phone="555", latitude="", longitude=""), "contact"),
            ("calls", dict(number="555", calltype="incoming", duration=22, sender="", body=None), "call"),
        ):
            with self.subTest(row=row):
                self.assertEqual(mobile(name + ".json", row)[0].artifact_type, "mobile-" + kind)

    def test_aliases(self):
        for field in ("number", "email_address", "mail"):
            with self.subTest(field=field):
                self.assertEqual(mobile("contacts.json", {"name": "a", field: "555" if field == "number" else "a@example.test"})[0].artifact_type,
                                 "mobile-contact")

    def test_csv(self):
        row = mobile("contacts.csv", "Name,Phone,Phone\na,555,666\n")[0].details
        self.assertTrue({"555", "666"} <= set(row["raw"].values()))

    def test_call_null(self):
        for key in ("duration", "call_type", "missed"):
            self.assertEqual(mobile("contacts.json", {"name": "a", "phone": "555", key: None})[0].artifact_type, "mobile-contact")

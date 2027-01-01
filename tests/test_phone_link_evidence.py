import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.phone_link import (
    WindowsPhoneLinkProvider,
    _DeviceRun,
)


class PhoneEvidenceTests(unittest.TestCase):
    def read(self, sql):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "phone.db"
            conn = sqlite3.connect(path)
            conn.executescript(sql)
            conn.close()
            self.run_data = _DeviceRun("", path.parent)
            WindowsPhoneLinkProvider()._database(self.run_data, path)
            return [r.details for r in self.run_data.rows]

    def test_capacity(self):
        rows = self.read("".join(f"CREATE TABLE a{i}(x);" for i in range(200)) + "CREATE TABLE sms(id,body);INSERT INTO sms VALUES(1,'ok');")
        self.assertEqual(len(rows), 1)
        self.assertEqual(self.run_data.databases[0]["table_count"], 201)
        self.assertTrue(self.run_data.capped)

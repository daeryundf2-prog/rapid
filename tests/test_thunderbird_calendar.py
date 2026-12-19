import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.email_clients import EmailClientsProvider
from tests import r5_l1_fixtures as fx


class ThunderbirdCalendarTests(unittest.TestCase):
    def test_legacy_uid_only_schema_distinguishes_zero_from_missing_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = fx.home(root) / "AppData/Roaming/Thunderbird/Profiles/example.default"
            fx.sqlite_db(profile / "calendar-data/local.sqlite", """
                CREATE TABLE cal_events (id, title);
                CREATE TABLE cal_properties (item_id, key, value);
                CREATE TABLE cal_attendees (item_id, icalString);
                INSERT INTO cal_events VALUES (0, 'Zero'), (NULL, 'Unknown');
                INSERT INTO cal_properties VALUES (0, 'LOCATION', 'Office'), ('', 'LOCATION', 'Other');
                INSERT INTO cal_attendees VALUES (0, 'ATTENDEE:mailto:team@example.org'), (NULL, 'Unlinked');
            """)
            events = [row.details for row in EmailClientsProvider().collect(root) if row.artifact_type == "calendar-event"]
        self.assertEqual({e["title"]: (e["uid"], e["location"], e["attendees"]) for e in events}, {
            "Zero": ("0", "Office", ["team@example.org"]),
            "Unknown": ("", "", []),
        })

    def test_shared_uid_keeps_each_calendar_and_occurrence_separate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = fx.home(root) / "AppData/Roaming/Thunderbird/Profiles/example.default"
            fx.sqlite_db(profile / "calendar-data/local.sqlite", """
                CREATE TABLE cal_events (cal_id TEXT, id TEXT, recurrence_id INTEGER, title TEXT);
                CREATE TABLE cal_properties (cal_id TEXT, item_id TEXT, recurrence_id INTEGER, key TEXT, value TEXT);
                CREATE TABLE cal_attendees (cal_id TEXT, item_id TEXT, recurrence_id INTEGER, icalString TEXT);
                INSERT INTO cal_events VALUES
                    ('work', 'evt', NULL, 'Series'), ('work', 'evt', 1717203600000000, 'Exception'),
                    ('home', 'evt', NULL, 'Copy');
                INSERT INTO cal_properties VALUES
                    ('work', 'evt', NULL, 'LOCATION', 'Main hall'),
                    ('work', 'evt', 1717203600000000, 'LOCATION', 'Side room');
                INSERT INTO cal_attendees VALUES
                    ('work', 'evt', NULL, 'ATTENDEE:mailto:team@example.org'),
                    ('home', 'evt', NULL, 'ATTENDEE:mailto:guest@example.org');
            """)
            events = [row.details for row in EmailClientsProvider().collect(root) if row.artifact_type == "calendar-event"]
        self.assertEqual({e["title"]: (e["location"], e["attendees"]) for e in events}, {
            "Series": ("Main hall", ["team@example.org"]),
            "Exception": ("Side room", []),
            "Copy": ("", ["guest@example.org"]),
        })

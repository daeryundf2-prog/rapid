import gzip
import plistlib
import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.macos import MacOsSystemArtifactsProvider


class CollectionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def put(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        return path

    def collect(self):
        return [r.details for r in MacOsSystemArtifactsProvider().collect(self.root)]

    def test_native_only_volume(self):
        body = "Users/u/문서.txt".encode() + b"\0" + struct.pack("<QIQ", 12, 1, 43)
        self.put(
            ".fseventsd/000000000000000c",
            gzip.compress(struct.pack("<4s4xI", b"2SLD", 12 + len(body)) + body),
        )
        self.put("etc/crontab", "0 8 * * * u date")
        (row,) = self.collect()
        self.assertEqual(row["fsevents_status"], "parsed")
        self.assertEqual(row["fsevents_records"][0]["event_id"], 12)

    def test_launch_agent_owner(self):
        self.put(
            "Library/LaunchAgents/a.plist",
            plistlib.dumps(dict(Label="demo", Program="/bin/date", RunAtLoad=True)),
        )
        self.assertEqual(
            [r["owner"] for r in self.collect() if "owner" in r], [self.root.name]
        )
        self.put("System/Library/test", "")
        (row,) = self.collect()
        self.assertEqual(row["owner"], "system")

    def test_empty_argument(self):
        args = ["/bin/echo", "", "test"]
        self.put(
            "Users/u/Library/LaunchAgents/a.plist",
            plistlib.dumps(dict(Label="demo", ProgramArguments=args)),
        )
        self.assertEqual(
            [r["program_arguments"] for r in self.collect() if "owner" in r], [args]
        )

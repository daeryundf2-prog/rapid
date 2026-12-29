import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.linux import LinuxSystemArtifactsProvider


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

    def rows(self, kind):
        return [
            r.details
            for r in LinuxSystemArtifactsProvider().collect(self.root)
            if r.artifact_type == kind
        ]

    def test_home_account(self):
        self.put("home/old/.bash_history", "#1700000010\nid")
        passwd = self.put("etc/passwd", "u:x:1001:1001::/home/old:/bin/bash\n")
        (row,) = self.rows("linux-shell-history")
        self.assertEqual(row["user"], "u")
        self.assertIn("/home/old/", row["source_path"])
        passwd.write_text(passwd.read_text() + "v:x:1002:1002::/home/old:/bin/sh\n")
        (row,) = self.rows("linux-shell-history")
        self.assertEqual(row["user"], "")
        self.assertEqual(row["user_candidates"], ["u", "v"])

    def test_history_format(self):
        self.put("home/old/.bash_history", "#1700000000\n: 60; echo ready")
        self.put("home/old/.zsh_history", ": 1700000000:60;echo ready")
        rows = self.rows("linux-shell-history")
        self.assertCountEqual(
            [r["command"] for r in rows], [": 60; echo ready", "echo ready"]
        )
        self.assertEqual({r["timestamp"] for r in rows}, {"2023-11-14T22:13:20+00:00"})

    def test_cron_zones(self):
        self.put(
            "etc/cron.d/archive",
            'CRON_TZ=Asia/Seoul\n0 8 * * * u /bin/date\nCRON_TZ = "UTC"\n@daily u id',
        )
        self.put("etc/cron.d/other", "@weekly u id")
        self.assertEqual(
            {r["schedule"]: r.get("cron_tz") for r in self.rows("linux-cron-entry")},
            {"0 8 * * *": "Asia/Seoul", "@daily": "UTC", "@weekly": None},
        )

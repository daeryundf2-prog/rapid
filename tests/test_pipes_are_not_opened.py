from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PIPES = (
    "note.txt", "noext", "a.docx", "a.hwp", "a.pdf", "a.zip", "a.7z", "a.eml", "a.pst", "a.html", "photo.jpg", "clip.mp4", "SMS.csv", "result.json", "data.db",
    "export/x.ufd", "export/Calls.csv", "data/com.android.providers.telephony/databases/mmssms.db", "edbtmp.log", "Windows/WinSxS/a.dll", "Windows/Prefetch/A.EXE-12345678.pf",
    "Windows/System32/winevt/Logs/Security.evtx", "Windows/System32/config/SYSTEM", "$Recycle.Bin/S-1-5-21-1-2-3-1001/$IABC.txt", "Users/kim/a.lnk", "Users/kim/NTUSER.DAT",
    "Users/kim/AppData/Local/Google/Chrome/User Data/Default/History", "Users/kim/Library/Safari/History.db", "Users/kim/Dropbox/unlink.db",
)  # fmt: skip
CHILD = """
import faulthandler, sys
import tests
from pathlib import Path
faulthandler.dump_traceback_later(LIMIT - 10, exit=True)
from fastapi.testclient import TestClient
from rapidtriage.api.app import create_app
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run import run_triage_mode
evidence, output = map(Path, sys.argv[1:3])
run_triage_mode(evidence, mode=sys.argv[3], output_dir=output)
print("processed", flush=True)
store = RunJobStore()
client = TestClient(create_app(store, auth_token="token-1234567890"), headers={"X-RapidTriage-Token": "token-1234567890"}, base_url="http://127.0.0.1:8000")
run = client.post("/api/runs/import", json={"output_dir": str(output)}).json()["run_id"]
for name in sys.argv[4:]:
    print(client.get(f"/api/runs/{run}/source-preview", params={"path": str(evidence / name)}).status_code)
store._executor.shutdown()
"""
LIMIT = 120


@unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
class PipeTests(unittest.TestCase):
    def test_a_run_and_a_preview_end_beside_pipes_that_nobody_writes_to(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            evidence = Path(folder) / "evidence"
            for name in PIPES:
                (evidence / name).parent.mkdir(parents=True, exist_ok=True)
                os.mkfifo(evidence / name)
            (evidence / "$Recycle.Bin/S-1-5-21-1-2-3-1001/$RABC.txt").write_text("deleted", encoding="utf-8")
            (evidence / "real.txt").write_text("real", encoding="utf-8")
            for mode in ("fraud", "seizure"):
                with self.subTest(mode):
                    child = subprocess.run([sys.executable, "-c", CHILD.replace("LIMIT", str(LIMIT)), str(evidence), str(Path(folder) / mode), mode, "real.txt", *PIPES], capture_output=True, text=True, timeout=LIMIT)
                    self.assertEqual(child.returncode, 0, child.stderr[-6000:])
                    self.assertEqual(child.stdout.split()[:2], ["processed", "200"])
                    self.assertNotIn("200", child.stdout.split()[2:])


if __name__ == "__main__":
    unittest.main()

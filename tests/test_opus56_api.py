"""API defects found by the 1222 full review: evidence shown as complete."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

try:
    import fastapi  # noqa: F401
except ModuleNotFoundError as exc:
    raise unittest.SkipTest("fastapi is required for RapidTriage API tests") from exc

from rapidtriage.api.app.case_workspace import CaseWorkspace
from rapidtriage.core.jobs import RunJobStore


class ApiCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name).resolve()
        self.root = self.temp / "evidence"
        self.root.mkdir()
        self.store = RunJobStore()


class EvidenceHashTests(ApiCase):
    def test_an_image_that_cannot_be_decoded_is_not_a_normal_hash(self) -> None:
        image = self.root / "broken.E01"
        image.write_bytes(b"not an ewf file")
        workspace = CaseWorkspace(self.store)
        recorded: dict[str, object] = {}
        workspace._intake = SimpleNamespace(set_evidence_hash=lambda _id, **fields: recorded.update(fields))
        payload = {
            "digests": {"sha256": "c" * 64},
            "source": {"supported_e01_extension": True},
            "media": {"available": False, "reason": "bad section"},
        }
        with (
            mock.patch("rapidtriage.api.app.case_workspace.run_e01_streaming_hash", return_value=payload),
            mock.patch.object(workspace, "hash_dir", return_value=self.temp),
        ):
            workspace._hash_worker("case", "EVID-1", image, "")
        self.assertIn("복호화할 수 없어", recorded["message"])
        self.assertIn("bad section", recorded["message"])


if __name__ == "__main__":
    unittest.main()

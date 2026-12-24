"""Access checks look at the path the router matches, not at a URL rebuilt from the client's Host header."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient
from packaging.utils import canonicalize_name
from starlette.datastructures import URL
from starlette.requests import HTTPConnection

from rapidtriage.api.app import create_app
from rapidtriage.core.jobs import RunJobStore
from scripts.project_requirements import REPO_ROOT, project_requirements
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "routed-path-test-token-0123456789"


def url_from_host_header(connection: HTTPConnection) -> URL:
    """``request.url`` as Starlette before 1.0.1 built it (CVE-2026-48710)."""
    return URL(f"http://{connection.headers['host']}{connection.scope['path']}")


class RoutedPathTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        app = create_app(RunJobStore(), auth_token=TOKEN, cases_db_path=Path(temp.name) / "cases.db")
        self.client = TestClient(app)

    def test_a_crafted_host_header_never_skips_the_token(self) -> None:
        with mock.patch.object(HTTPConnection, "url", property(url_from_host_header)):
            for host in ("evil.example/x", "127.0.0.1/x", "x?", "x#"):
                with self.subTest(host=host):
                    self.assertEqual(self.client.get("/api/runs", headers={"host": host}).status_code, 403)
                    self.assertEqual(self.client.get("/openapi.json", headers={"host": host}).status_code, 401)
            self.assertEqual(self.client.get("/api/runs").status_code, 401)

    def test_a_trailing_line_break_never_skips_the_token(self) -> None:
        for path in ("/api/runs%0A", "/openapi.json%0A"):
            with self.subTest(path):
                self.assertEqual(self.client.get(path).status_code, 401)

    def test_an_install_cannot_keep_a_starlette_with_a_known_advisory(self) -> None:
        (starlette,) = [item for item in project_requirements([]) if canonicalize_name(item.name) == "starlette"]
        for version, allowed in (("1.0.0", False), ("1.11.1", False), ("1.11.2", True)):
            self.assertEqual(starlette.specifier.contains(version), allowed, version)
        lock = (REPO_ROOT / "scripts/windows-bundle/requirements-cp312-win_amd64.txt").read_text(encoding="utf-8")
        pinned = next(line.split("==")[1].split()[0] for line in lock.splitlines() if line.startswith("starlette=="))
        self.assertTrue(starlette.specifier.contains(pinned), pinned)


if __name__ == "__main__":
    unittest.main()

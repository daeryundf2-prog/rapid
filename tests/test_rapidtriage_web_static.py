from __future__ import annotations

import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

HAS_FASTAPI = True
try:
    from fastapi.testclient import TestClient
except ModuleNotFoundError as exc:
    if exc.name == "fastapi":
        HAS_FASTAPI = False
    else:
        raise

if HAS_FASTAPI:
    from rapidtriage.api.app.factory import create_app
    from rapidtriage.core.jobs import RunJobStore


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for console tests")
class RapidTriageConsoleTests(unittest.TestCase):
    TOKEN = "console-test-token"

    def _client(self) -> TestClient:
        app = create_app(RunJobStore(), auth_token=self.TOKEN)
        return TestClient(app, headers={"X-RapidTriage-Token": self.TOKEN})

    def test_console_is_served_at_root_and_v2(self) -> None:
        client = self._client()
        for path in ("/", "/v2/"):
            with self.subTest(path):
                page = client.get(path)
                self.assertEqual(page.status_code, 200)
                self.assertIn('<div id="root"></div>', page.text)
        # The legacy v1 console and its /legacy and /assets mounts are gone.
        self.assertEqual(client.get("/legacy/").status_code, 404)
        self.assertEqual(client.get("/assets/favicon.svg").status_code, 404)
        favicon = client.get("/favicon.ico")
        self.assertEqual(favicon.status_code, 200)
        self.assertEqual(favicon.headers["content-type"], "image/svg+xml")

    def test_console_keeps_api_auth_gate(self) -> None:
        unauthenticated = TestClient(self._client().app)
        response = unauthenticated.get("/api/forensic-capabilities")
        self.assertEqual(response.status_code, 401)

    def test_bundle_assets_are_gzipped_when_accepted(self) -> None:
        client = self._client()
        assets = REPO_ROOT / "rapidtriage" / "web" / "static" / "v2" / "assets"
        script = max(assets.glob("index-*.js"), key=lambda path: path.stat().st_size)
        url = f"/v2/assets/{script.name}"
        raw = script.read_bytes()

        gzipped = client.get(url, headers={"Accept-Encoding": "gzip, deflate"})
        self.assertEqual(gzipped.status_code, 200)
        self.assertEqual(gzipped.headers["content-encoding"], "gzip")
        self.assertEqual(gzipped.headers["vary"], "Accept-Encoding")
        self.assertIn("javascript", gzipped.headers["content-type"])
        self.assertLess(int(gzipped.headers["content-length"]), len(raw) // 2)
        self.assertEqual(gzipped.content, raw)  # httpx decodes the gzip body
        etag = gzipped.headers["etag"]
        self.assertTrue(etag.startswith('W/"'))

        revalidated = client.get(url, headers={"Accept-Encoding": "gzip", "If-None-Match": etag})
        self.assertEqual(revalidated.status_code, 304)
        self.assertEqual(revalidated.headers["vary"], "Accept-Encoding")

        for refused in ("identity", "gzip;q=0", "br"):
            plain = client.get(url, headers={"Accept-Encoding": refused})
            self.assertEqual(plain.status_code, 200)
            self.assertNotIn("content-encoding", plain.headers)
            self.assertEqual(plain.headers["vary"], "Accept-Encoding")
            self.assertEqual(int(plain.headers["content-length"]), len(raw))

        ranged = client.get(url, headers={"Accept-Encoding": "gzip", "Range": "bytes=0-9"})
        self.assertEqual(ranged.status_code, 206)
        self.assertNotIn("content-encoding", ranged.headers)

        font = next(assets.glob("*.woff2"))
        binary = client.get(f"/v2/assets/{font.name}", headers={"Accept-Encoding": "gzip"})
        self.assertNotIn("content-encoding", binary.headers)


if __name__ == "__main__":
    unittest.main()

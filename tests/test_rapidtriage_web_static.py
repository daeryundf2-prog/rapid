from __future__ import annotations

import unittest
from pathlib import Path

from rapidtriage.core.visible_capabilities import (
    build_visible_capability_response,
    validate_visible_capability_contract,
)
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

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


class VisibleCapabilityContractTests(unittest.TestCase):
    def test_visible_capability_registry_has_gui_contract_for_every_feature(self) -> None:
        issues = validate_visible_capability_contract()
        payload = build_visible_capability_response()
        capabilities = {
            capability["id"]: capability
            for group in payload["groups"]
            for capability in group["capabilities"]
        }

        self.assertEqual(issues, [])
        self.assertTrue(payload["summary"]["gui_contract_pass"])
        self.assertEqual(payload["gui_contract"]["issue_count"], 0)
        self.assertEqual(capabilities["media-audio"]["status"], "partial")
        self.assertIn("media-audio", capabilities["media-audio"]["artifact_types"])
        self.assertEqual(capabilities["dfir-webshell-log"]["status"], "partial")
        self.assertIn("webshell-source-candidate", capabilities["dfir-webshell-log"]["artifact_types"])
        self.assertIn("web-server-log", capabilities["dfir-webshell-log"]["artifact_types"])
        for capability_id in (
            "windows-search-edb-row-candidate",
            "browser-storage-inventory",
            "kakaotalk-macos-inventory",
            "messenger-whatsapp-telegram-signal-line",
            "cloud-icloud-export",
            "cloud-message",
            "image-vm-disk",
            "image-export-only",
            "browser-ai-export-parser",
            "eventlog-provider-message-rendering",
            "eventlog-corrupt-recovery",
            "registry-deleted-candidate",
            "email-pst-ost-import",
        ):
            self.assertEqual(capabilities[capability_id]["status"], "partial")
        self.assertIn("virtual-disk-workflow", capabilities["image-vm-disk"]["artifact_types"])
        self.assertIn("forensic-container-workflow", capabilities["image-export-only"]["artifact_types"])
        self.assertIn("ai-service-export-conversation", capabilities["browser-ai-export-parser"]["artifact_types"])
        self.assertIn("eventlog-event", capabilities["eventlog-provider-message-rendering"]["artifact_types"])
        self.assertIn("eventlog-record-candidate", capabilities["eventlog-corrupt-recovery"]["artifact_types"])
        self.assertIn("registry-deleted-cell-candidate", capabilities["registry-deleted-candidate"]["artifact_types"])
        self.assertIn("registry-value-recovery-candidate", capabilities["registry-deleted-candidate"]["artifact_types"])
        self.assertIn("email-mailbox", capabilities["email-pst-ost-import"]["artifact_types"])
        self.assertEqual(capabilities["evidence-fde-unlock"]["status"], "external-required")
        self.assertIn("fde_operator_runbook", capabilities["evidence-fde-unlock"]["terms"])
        self.assertIn("decrypted root", capabilities["evidence-fde-unlock"]["next_action"].lower())
        for group in payload["groups"]:
            self.assertIn("tab", group)
            self.assertIn("workflow_stage", group)
            for capability in group["capabilities"]:
                self.assertTrue(capability["id"])
                self.assertTrue(capability["tab"])
                self.assertTrue(capability["viewer"])
                self.assertTrue(capability["artifact_types"])
                self.assertTrue(capability["workflow_stage"])
                self.assertTrue(capability["next_action"])
                self.assertTrue(capability["gui_surfaces"])


if __name__ == "__main__":
    unittest.main()

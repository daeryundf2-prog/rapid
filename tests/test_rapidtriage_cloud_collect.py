from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from rapidtriage.cli import build_parser, main


class RapidTriageCloudCollectTests(unittest.TestCase):
    def test_parser_exposes_cloud_collect_command(self) -> None:
        parser = build_parser()
        commands = parser._subparsers._group_actions[0].choices

        self.assertIn("cloud-collect", commands)
        self.assertIn("--bearer-token-env", commands["cloud-collect"].format_help())

    def test_cloud_collect_saves_redacted_response_manifest_and_importable_json(self) -> None:
        with cloud_test_server() as server:
            with tempfile.TemporaryDirectory() as tmp_dir:
                root = Path(tmp_dir)
                manifest = root / "cloud-api-manifest.json"
                output_dir = root / "cloud-api-raw"
                os.environ["RAPIDTRIAGE_TEST_TOKEN"] = "secret-token"
                try:
                    manifest.write_text(
                        json.dumps(
                            {
                                "provider": "google",
                                "account": "alice@example.com",
                                "scopes": ["https://www.googleapis.com/auth/userinfo.profile"],
                                "legal_authority": "unit-test-authority",
                                "oauth_consent_record": "consent-ticket-123",
                                "vault_record_id": "vault-record-abc",
                                "token_rotation_audit_record": "rotation-audit-789",
                                "requests": [
                                    {
                                        "name": "google-activity",
                                        "service": "google",
                                        "url": f"{server.url}/activity",
                                        "bearer_token_env": "RAPIDTRIAGE_TEST_TOKEN",
                                        "retry": {"max_attempts": 2, "backoff_seconds": 0},
                                        "pagination": {
                                            "mode": "next_link_field",
                                            "max_pages": 2,
                                            "next_link_field": "nextPageToken",
                                            "delta_token_field": "syncToken",
                                        },
                                    }
                                ]
                            }
                        ),
                        encoding="utf-8",
                    )

                    exit_code = main(["cloud-collect", str(manifest), "--output-dir", str(output_dir)])
                finally:
                    os.environ.pop("RAPIDTRIAGE_TEST_TOKEN", None)

                self.assertEqual(exit_code, 0)
                payload_path = output_dir / "rapidtriage-cloud-collect.json"
                payload = json.loads(payload_path.read_text(encoding="utf-8"))
                self.assertEqual(payload["summary"]["collected_count"], 1)
                self.assertIn("listed requests only", payload["limitations"][0])
                scope_profile = payload["cloud_api_provider_scope_profile"]
                self.assertEqual(scope_profile["profile_version"], "cloud-api-provider-scope-v1")
                self.assertEqual(scope_profile["provider"], "google")
                self.assertTrue(scope_profile["scope_inventory_captured"])
                self.assertTrue(scope_profile["legal_authority_record_present"])
                self.assertFalse(payload["credential_handling"]["tokens_written_to_output"])
                self.assertEqual(payload["credential_handling"]["credential_storage"], "environment-variable-only")
                self.assertNotIn("consent-ticket-123", payload_path.read_text(encoding="utf-8"))
                self.assertNotIn("vault-record-abc", payload_path.read_text(encoding="utf-8"))
                self.assertNotIn("rotation-audit-789", payload_path.read_text(encoding="utf-8"))
                self.assertEqual(payload["requests"][0]["request_headers"]["Authorization"], "<REDACTED>")
                request_profile = payload["requests"][0]["request_acquisition_profile"]
                self.assertEqual(request_profile["profile_version"], "cloud-api-request-acquisition-v1")
                self.assertEqual(request_profile["retry_max_attempts"], 2)
                self.assertEqual(request_profile["pagination_mode"], "next_link_field")
                self.assertEqual(request_profile["pagination_execution_status"], "configured-for-execution")
                self.assertEqual(request_profile["next_query_param"], "nextPageToken")
                self.assertEqual(payload["requests"][0]["attempt_count"], 2)
                pagination_profile = payload["requests"][0]["pagination_execution_profile"]
                self.assertEqual(pagination_profile["profile_version"], "cloud-api-pagination-execution-v1")
                self.assertTrue(pagination_profile["executed"])
                self.assertEqual(pagination_profile["status"], "complete")
                self.assertEqual(pagination_profile["page_count"], 2)
                self.assertEqual(pagination_profile["page_sidecar_count"], 2)
                self.assertEqual(len(pagination_profile["response_sha256s"]), 2)
                self.assertEqual(len(pagination_profile["response_paths"]), 2)
                self.assertEqual(len(pagination_profile["next_token_sha256s"]), 1)
                self.assertEqual(len(pagination_profile["delta_token_sha256s"]), 2)
                self.assertNotIn("page-2", payload_path.read_text(encoding="utf-8"))
                self.assertNotIn("sync-token", payload_path.read_text(encoding="utf-8"))
                self.assertEqual(payload["requests"][0]["credential_handling"]["sensitive_header_names"], ["Authorization"])
                self.assertTrue(payload["requests"][0]["credential_handling"]["sensitive_values_redacted"])
                self.assertFalse(payload["requests"][0]["credential_handling"]["tokens_written_to_output"])
                self.assertNotIn("secret-token", payload_path.read_text(encoding="utf-8"))
                response_path = Path(payload["requests"][0]["response_path"])
                self.assertTrue(response_path.exists())
                for page_path in pagination_profile["response_paths"]:
                    self.assertTrue(Path(page_path).exists())
                self.assertIn("response_sha256", payload["requests"][0])
                self.assertEqual(server.handler_class.last_authorization, "Bearer secret-token")

                cloud_output = root / "cloud-artifacts.json"
                self.assertEqual(
                    main(["artifacts", str(output_dir / "responses"), "--kind", "cloud-export", "--output", str(cloud_output)]),
                    0,
                )
                cloud_payload = json.loads(cloud_output.read_text(encoding="utf-8"))
                self.assertEqual(cloud_payload["summary"]["artifact_type_counts"]["cloud-activity"], 2)

    def test_cloud_collect_dry_run_does_not_call_endpoint(self) -> None:
        with cloud_test_server() as server:
            with tempfile.TemporaryDirectory() as tmp_dir:
                root = Path(tmp_dir)
                manifest = root / "manifest.json"
                output_dir = root / "dry"
                manifest.write_text(
                    json.dumps({"requests": [{"name": "dry", "url": f"{server.url}/activity"}]}),
                    encoding="utf-8",
                )

                exit_code = main(["cloud-collect", str(manifest), "--output-dir", str(output_dir), "--dry-run"])

                self.assertEqual(exit_code, 0)
                payload = json.loads((output_dir / "rapidtriage-cloud-collect.dry-run.json").read_text(encoding="utf-8"))
                self.assertTrue(payload["summary"]["dry_run"])
                self.assertEqual(payload["summary"]["validated_count"], 1)
                self.assertEqual(payload["summary"]["collected_count"], 0)
                self.assertTrue(payload["credential_handling"]["headers_redacted"])
                self.assertTrue(payload["requests"][0]["credential_handling"]["sensitive_values_redacted"])
                self.assertEqual(server.handler_class.request_count, 0)

class CloudApiHandler(BaseHTTPRequestHandler):
    request_count = 0
    last_authorization = ""

    def do_GET(self) -> None:
        type(self).request_count += 1
        type(self).last_authorization = self.headers.get("Authorization", "")
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if query.get("nextPageToken") == ["page-2"]:
            payload = {
                "items": [
                    {
                        "time": "2026-04-26T01:03:00Z",
                        "title": "Opened second cloud API page",
                        "products": ["Search"],
                    }
                ],
                "syncToken": "sync-token-final",
            }
        else:
            payload = {
                "items": [
                    {
                        "time": "2026-04-26T01:02:03Z",
                        "title": "Searched for cloud API collection",
                        "products": ["Search"],
                    }
                ],
                "nextPageToken": "page-2",
                "syncToken": "sync-token-page-1",
            }
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class CloudTestServer:
    def __enter__(self) -> CloudTestServer:
        self.handler_class = type("PerTestCloudApiHandler", (CloudApiHandler,), {"request_count": 0, "last_authorization": ""})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self.handler_class)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.url = f"http://{host}:{port}"
        return self

    def __exit__(self, _exc_type: object, _exc: object, _traceback: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def cloud_test_server() -> CloudTestServer:
    return CloudTestServer()


if __name__ == "__main__":
    unittest.main()

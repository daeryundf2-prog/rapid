from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import http.server
import io
import os
import re
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

HAS_FASTAPI = True
try:
    from fastapi.testclient import TestClient
except ModuleNotFoundError as exc:
    if exc.name == "fastapi":
        HAS_FASTAPI = False
    else:
        raise

if HAS_FASTAPI:
    from rapidtriage.api.app import create_app
from rapidtriage.cli import run_web_server
from rapidtriage.core.jobs import RunJobStore
from tests import no_browser
from tests.test_rapidtriage_run import build_run_fixture

TEST_API_TOKEN = "rapidtriage-test-token"


def security_test_client(store: RunJobStore | None = None, case_db_roots=None):
    return TestClient(
        create_app(store or RunJobStore(), auth_token=TEST_API_TOKEN, case_db_roots=case_db_roots),
        headers={"X-RapidTriage-Token": TEST_API_TOKEN},
    )


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class RapidTriageApiSecurityTests(unittest.TestCase):
    def _completed_run(self, client, tmp_dir: str) -> str:
        root = Path(tmp_dir) / "case-root"
        output_dir = Path(tmp_dir) / "run-out"
        root.mkdir(parents=True, exist_ok=True)
        build_run_fixture(root)
        run_response = client.post(
            "/api/runs",
            json={
                "root": str(root),
                "mode": "fraud",
                "output_dir": str(output_dir),
                "read_only": True,
                "wait": True,
            },
        )
        self.assertEqual(run_response.status_code, 202, run_response.text)
        return run_response.json()["run_id"]

    def test_auth_token_accepts_and_rejects_requests(self) -> None:
        client = security_test_client(RunJobStore())
        ok = client.get("/api/health")
        self.assertEqual(ok.status_code, 200)

        denied = TestClient(
            create_app(RunJobStore(), auth_token=TEST_API_TOKEN),
            headers={"X-RapidTriage-Token": "wrong-token"},
        )
        self.assertEqual(denied.get("/api/health").status_code, 401)

        missing = TestClient(create_app(RunJobStore(), auth_token=TEST_API_TOKEN))
        self.assertEqual(missing.get("/api/health").status_code, 401)

    def test_every_response_carries_nosniff_referrer_and_anti_framing_headers(self) -> None:
        client = security_test_client(RunJobStore())
        unauthenticated = TestClient(create_app(RunJobStore(), auth_token=TEST_API_TOKEN))
        responses = {
            "health": client.get("/api/health"),
            "unauthorized": unauthenticated.get("/api/health"),
            "not-found": client.get("/api/runs/missing-run"),
            "too-large": client.post("/api/runs", content=b"{}", headers={"Content-Length": str(1 << 40)}),
            "console": client.get("/"),
        }
        self.assertEqual(responses["console"].status_code, 200)
        self.assertEqual(responses["too-large"].status_code, 413)
        for name, response in responses.items():
            with self.subTest(name):
                self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(response.headers.get("Referrer-Policy"), "no-referrer")
                if name == "console":
                    self.assertEqual(response.headers.get("X-Frame-Options"), "SAMEORIGIN")
                    self.assertIn("frame-ancestors 'self'", response.headers.get("Content-Security-Policy", ""))
                else:
                    self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
                    self.assertEqual(response.headers.get("Content-Security-Policy"), "frame-ancestors 'none'")

    def test_the_worker_that_reads_pdfs_may_load_only_files_of_the_console(self) -> None:
        worker = "/v2/pdfjs/worker/pdf.worker.min.mjs"
        client = security_test_client(RunJobStore())
        response = client.get(worker)
        self.assertEqual(response.headers["Content-Security-Policy"], "default-src 'none'; script-src 'self'; connect-src 'self'")
        self.assertTrue(response.headers["Content-Type"].startswith("text/javascript"))
        again = client.get(worker, headers={"If-None-Match": response.headers["etag"]})
        self.assertEqual((again.status_code, again.headers["Content-Security-Policy"]), (304, response.headers["Content-Security-Policy"]))

    def test_evidence_cannot_be_loaded_as_a_script_or_worker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            client = security_test_client(RunJobStore())
            run_id = self._completed_run(client, tmp_dir)
            script = Path(tmp_dir) / "case-root" / "evil.js"
            script.write_text("postMessage(1)", encoding="utf-8")
            url = f"/api/runs/{run_id}/source-file"
            taken = client.get(url, params={"path": str(script)})
            self.assertEqual(taken.status_code, 200)
            self.assertEqual(taken.headers["X-Content-Type-Options"], "nosniff")
            self.assertTrue(taken.headers["Content-Disposition"].startswith("attachment"))
            self.assertNotIn("javascript", taken.headers["Content-Type"])
            # WHY: evidence: a script or worker element cannot send the token header, and this is what it would get.
            bare = client.get(url, params={"path": str(script)}, headers={"X-RapidTriage-Token": ""})
            self.assertEqual(bare.status_code, 401)

    def test_console_html_carries_a_script_policy_that_admits_only_its_own_inline_script(self) -> None:
        index = Path(__file__).resolve().parent.parent / "rapidtriage" / "web" / "static" / "v2" / "index.html"
        html = index.read_text(encoding="utf-8")
        opener = '<script id="theme-boot">'
        start = html.index(opener) + len(opener)
        theme_boot = html[start : html.index("</script>", start)]
        digest = base64.b64encode(hashlib.sha256(theme_boot.encode("utf-8")).digest()).decode("ascii")
        expected = (
            "default-src 'self'; "
            f"script-src 'self' 'sha256-{digest}'; "
            "style-src 'self'; "
            "img-src 'self' data: blob:; "
            "media-src 'self' blob:; "
            "font-src 'self' data:; "
            "connect-src 'self'; "
            "frame-src blob:; "
            "worker-src 'self'; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "form-action 'self'; "
            "frame-ancestors 'self'"
        )
        client = security_test_client(RunJobStore())
        responses = {
            "root": client.get("/"),
            "v2": client.get("/v2/"),
            "popout": client.get("/v2/?popout=1"),
            "v2-index": client.get("/v2/index.html", follow_redirects=True),
        }
        etag = responses["v2"].headers["etag"]
        responses["revalidated"] = client.get("/v2/", headers={"If-None-Match": etag})
        self.assertEqual(responses["revalidated"].status_code, 304)
        for name, response in responses.items():
            with self.subTest(name):
                self.assertEqual(response.headers.get("Content-Security-Policy"), expected)
                self.assertEqual(response.headers.get("X-Frame-Options"), "SAMEORIGIN")
        asset = re.search(r'src="(/v2/assets/[^"]+\.js)"', html)
        assert asset is not None
        asset_response = client.get(asset.group(1))
        self.assertEqual(asset_response.headers.get("Content-Security-Policy"), "frame-ancestors 'none'")
        self.assertEqual(asset_response.headers.get("X-Frame-Options"), "DENY")

    def test_console_policy_hashes_every_inline_script_of_the_page_it_serves(self) -> None:
        from rapidtriage.api.app.factory import console_content_security_policy

        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "index.html"
            page.write_bytes(
                b'<script id="a">\r\n  boot("\xc3\xa9");\r\n</script>'
                b'<script type="module" crossorigin src="/v2/assets/x.js"></script>'
                b"<SCRIPT>two()</SCRIPT >"
            )
            policy = console_content_security_policy(page)
        script_src = next(part for part in policy.split("; ") if part.startswith("script-src "))
        hashes = [
            "'sha256-" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii") + "'"
            for body in ('\n  boot("é");\n', "two()")
        ]
        self.assertEqual(script_src, "script-src 'self' " + " ".join(hashes))

    def test_security_headers_are_added_when_the_app_sends_no_header_list(self) -> None:
        from rapidtriage.api.app.factory import SECURITY_HEADERS, SecurityHeaders

        async def bare_app(_scope, _receive, send) -> None:
            await send({"type": "http.response.start", "status": 204})
            await send({"type": "http.response.body", "body": b""})

        sent: list[dict] = []

        async def receive() -> dict:
            return {"type": "http.request", "body": b""}

        async def send(message: dict) -> None:
            sent.append(message)

        asyncio.run(SecurityHeaders(bare_app)({"type": "http", "method": "GET", "path": "/"}, receive, send))
        self.assertEqual(sent[0]["status"], 204)
        self.assertEqual(
            dict(sent[0]["headers"]),
            {name.lower().encode("latin-1"): value.encode("latin-1") for name, value in SECURITY_HEADERS},
        )

    def test_every_test_module_that_builds_the_app_keeps_crash_reports_out_of_the_home_folder(self) -> None:
        # WHY: the 500 handler writes crash reports that name evidence paths; tests.crash_log_sandbox
        # sends them to a temp folder, but `unittest discover -s tests` imports modules top-level,
        # so each module that builds the app must import from the tests package itself.
        tests_dir = Path(__file__).resolve().parent
        missing = [
            path.name
            for path in sorted(tests_dir.glob("test_*.py"))
            if "create_app(" in (source := path.read_text(encoding="utf-8"))
            and not re.search(r"^\s*(?:from tests(?:\.\w+)* import |import tests\b)", source, re.MULTILINE)
        ]
        self.assertEqual(missing, [])

        env = {key: value for key, value in os.environ.items() if key != "RAPIDTRIAGE_CRASH_LOG_DIR"}
        probe = (
            "import os, sys; sys.path.insert(0, 'tests'); import test_rapidtriage_web_static; "
            "print(os.environ.get('RAPIDTRIAGE_CRASH_LOG_DIR', ''))"
        )
        result = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=tests_dir.parent,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        crash_dir = result.stdout.strip()
        self.assertTrue(crash_dir, result.stderr)
        self.assertFalse(Path(crash_dir).resolve().is_relative_to(Path.home() / ".rapidtriage"), crash_dir)

    def test_case_db_ensure_uses_run_output_dir_root_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            client = security_test_client(RunJobStore())
            run_id = self._completed_run(client, tmp_dir)

            response = client.post(f"/api/runs/{run_id}/case-db/ensure", json={})

            self.assertEqual(response.status_code, 200, response.text)
            payload = response.json()
            default_db = (Path(tmp_dir) / "run-out" / "rapidtriage-case.db").resolve()
            self.assertEqual(payload["database"], str(default_db))
            self.assertTrue(default_db.is_file())

    def test_case_db_rejects_database_outside_allowed_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            outside_dir = Path(tmp_dir) / "outside-roots"
            db_path = outside_dir / "nested" / "escape.db"
            client = security_test_client(RunJobStore())

            response = client.post(
                "/api/case-db/saved-searches/list",
                json={"database": str(db_path), "case_id": "CASE-OUT-OF-ROOT"},
            )

            self.assertEqual(response.status_code, 403, response.text)
            self.assertIn("outside allowed case-db roots", response.json()["detail"])
            self.assertFalse(db_path.exists())

    def test_case_db_allows_explicit_create_app_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            allowed_root = Path(tmp_dir) / "case-dbs"
            db_path = allowed_root / "case.db"
            client = security_test_client(RunJobStore(), case_db_roots=[allowed_root])

            response = client.post(
                "/api/case-db/saved-searches/list",
                json={"database": str(db_path), "case_id": "CASE-EXPLICIT-ROOT"},
            )

            self.assertEqual(response.status_code, 200, response.text)
            self.assertTrue(db_path.is_file())

    def test_case_db_allows_env_var_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            env_root = Path(tmp_dir) / "env-roots"
            db_path = env_root / "deep" / "case.db"
            client = security_test_client(RunJobStore())

            with patch.dict(os.environ, {"RAPIDTRIAGE_CASE_DB_ROOTS": str(env_root)}):
                response = client.post(
                    "/api/case-db/saved-searches/list",
                    json={"database": str(db_path), "case_id": "CASE-ENV-ROOT"},
                )

            self.assertEqual(response.status_code, 200, response.text)
            self.assertTrue(db_path.is_file())

    def test_case_db_unrestricted_env_restores_legacy_behavior(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "anywhere" / "case.db"
            client = security_test_client(RunJobStore())

            with patch.dict(os.environ, {"RAPIDTRIAGE_CASE_DB_UNRESTRICTED": "1"}):
                response = client.post(
                    "/api/case-db/saved-searches/list",
                    json={"database": str(db_path), "case_id": "CASE-UNRESTRICTED"},
                )

            self.assertEqual(response.status_code, 200, response.text)
            self.assertTrue(db_path.is_file())


class RapidTriageWebServerSecurityTests(unittest.TestCase):
    def test_run_web_server_warns_when_auth_disabled_on_remote_host(self) -> None:
        captured_run: dict[str, object] = {}
        fake_uvicorn = types.SimpleNamespace(
            run=lambda *args, **kwargs: captured_run.update({"args": args, "kwargs": kwargs})
        )
        stderr = io.StringIO()
        previous = os.environ.pop("RAPIDTRIAGE_DISABLE_AUTH", None)
        # A non-loopback bind always needs the server roots (no auth or not).
        base = Path(tempfile.gettempdir())
        roots = {
            "RAPIDTRIAGE_ANALYSIS_ROOTS": str(base / "rt-evidence"),
            "RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS": str(base / "rt-out"),
        }
        try:
            with patch.dict(sys.modules, {"uvicorn": fake_uvicorn}), patch.dict(os.environ, roots):
                with contextlib.redirect_stderr(stderr):
                    result = run_web_server("0.0.0.0", 8877, allow_remote_without_auth=True)
        finally:
            if previous is None:
                os.environ.pop("RAPIDTRIAGE_DISABLE_AUTH", None)
            else:
                os.environ["RAPIDTRIAGE_DISABLE_AUTH"] = previous

        self.assertEqual(result, 0)
        self.assertEqual(captured_run["kwargs"]["host"], "0.0.0.0")
        warning = stderr.getvalue()
        self.assertIn("WARNING", warning)
        self.assertIn("authentication is DISABLED", warning)

    def test_run_web_server_refuses_remote_bind_without_token_or_flag(self) -> None:
        fake_uvicorn = types.SimpleNamespace(run=lambda *args, **kwargs: None)
        with patch.dict(sys.modules, {"uvicorn": fake_uvicorn}):
            with self.assertRaises(RuntimeError) as raised:
                run_web_server("0.0.0.0", 8877)
        self.assertIn("non-localhost", str(raised.exception))

    def test_run_web_server_allows_loopback_without_auth_flag(self) -> None:
        captured: dict[str, object] = {}
        fake_uvicorn = types.SimpleNamespace(
            run=lambda *args, **kwargs: captured.update({"kwargs": kwargs})
        )
        stderr = io.StringIO()
        previous_disable = os.environ.pop("RAPIDTRIAGE_DISABLE_AUTH", None)
        previous_token = os.environ.get("RAPIDTRIAGE_AUTH_TOKEN")
        try:
            with patch.dict(sys.modules, {"uvicorn": fake_uvicorn}):
                with contextlib.redirect_stderr(stderr):
                    result = run_web_server("127.0.0.1", 8877, auth_token="fixed-token")
        finally:
            if previous_disable is None:
                os.environ.pop("RAPIDTRIAGE_DISABLE_AUTH", None)
            else:
                os.environ["RAPIDTRIAGE_DISABLE_AUTH"] = previous_disable
            if previous_token is None:
                os.environ.pop("RAPIDTRIAGE_AUTH_TOKEN", None)
            else:
                os.environ["RAPIDTRIAGE_AUTH_TOKEN"] = previous_token

        self.assertEqual(result, 0)
        self.assertNotIn("DISABLED", stderr.getvalue())
        self.assertNotIn("RAPIDTRIAGE_DISABLE_AUTH", os.environ)

    def test_run_web_server_disable_auth_skips_token_generation_on_loopback(self) -> None:
        captured: dict[str, object] = {}
        fake_uvicorn = types.SimpleNamespace(
            run=lambda *args, **kwargs: captured.update({"kwargs": kwargs})
        )
        previous_disable = os.environ.pop("RAPIDTRIAGE_DISABLE_AUTH", None)
        previous_token = os.environ.pop("RAPIDTRIAGE_AUTH_TOKEN", None)
        try:
            os.environ["RAPIDTRIAGE_DISABLE_AUTH"] = "1"
            with patch.dict(sys.modules, {"uvicorn": fake_uvicorn}):
                result = run_web_server("127.0.0.1", 8877)
            self.assertEqual(result, 0)
            self.assertNotIn("RAPIDTRIAGE_AUTH_TOKEN", os.environ)
            self.assertEqual(captured["kwargs"]["host"], "127.0.0.1")
        finally:
            os.environ.pop("RAPIDTRIAGE_DISABLE_AUTH", None)
            os.environ.pop("RAPIDTRIAGE_AUTH_TOKEN", None)
            if previous_disable is not None:
                os.environ["RAPIDTRIAGE_DISABLE_AUTH"] = previous_disable
            if previous_token is not None:
                os.environ["RAPIDTRIAGE_AUTH_TOKEN"] = previous_token

    def test_run_web_server_disable_auth_conflicts_with_explicit_token(self) -> None:
        previous_disable = os.environ.pop("RAPIDTRIAGE_DISABLE_AUTH", None)
        try:
            os.environ["RAPIDTRIAGE_DISABLE_AUTH"] = "1"
            with self.assertRaises(RuntimeError) as raised:
                run_web_server("127.0.0.1", 8877, auth_token="fixed-token")
            self.assertIn("conflicting authentication settings", str(raised.exception))
        finally:
            os.environ.pop("RAPIDTRIAGE_DISABLE_AUTH", None)
            if previous_disable is not None:
                os.environ["RAPIDTRIAGE_DISABLE_AUTH"] = previous_disable

    def test_a_loopback_start_in_tests_never_reaches_a_real_browser(self) -> None:
        # A real Chrome tab (127.0.0.1:8877/#token=fixed-token) once stole focus from GUI tests on
        # the shared Mac: even with RAPIDTRIAGE_NO_BROWSER cleared, tests.no_browser only records.
        class Answer(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_error(401)

            def log_message(self, *_args: object) -> None:
                pass

        opened_before_listening: list[str] = []

        def serve(*_args: object, host: str, port: int, **_kwargs: object) -> None:
            time.sleep(1.5)
            opened_before_listening.extend(no_browser.OPENED[before:])
            with http.server.HTTPServer((host, port), Answer) as server:
                server.timeout = 1
                for _ in range(10):
                    if len(no_browser.OPENED) > before:
                        break
                    server.handle_request()

        fake_uvicorn = types.SimpleNamespace(run=serve)
        before = len(no_browser.OPENED)
        with patch.dict(sys.modules, {"uvicorn": fake_uvicorn}), patch.dict(os.environ, {}, clear=False):
            os.environ.pop("RAPIDTRIAGE_NO_BROWSER", None)
            os.environ.pop("RAPIDTRIAGE_DISABLE_AUTH", None)
            self.assertEqual(run_web_server("127.0.0.1", 8877, auth_token="fixed-token"), 0)
        self.assertEqual(opened_before_listening, [])
        self.assertEqual(no_browser.OPENED[before:], ["http://127.0.0.1:8877/#token=fixed-token"])


if __name__ == "__main__":
    unittest.main()

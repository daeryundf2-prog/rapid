"""Cloud API paging, redirects and retries against a local HTTP server.

RFC 9110 15.4 (redirects), 15.5 / 15.6 (status codes); RFC 8288 style next links in the JSON body.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import threading
import unittest
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar
from unittest import mock

from rapidtriage.core.cloud_api.collection import run_cloud_api_collection
from rapidtriage.core.cloud_api.pagination import next_page_url_from_value
from rapidtriage.core.cloud_api.requests import (
    encode_body,
    execute_request,
    load_manifest,
    normalize_retry_config,
    prepare_request,
)
from rapidtriage.core.cloud_api.transport import CloudApiCollectionError

TOKEN = "synthetic-token"


class LocalServer:
    """Answers each path with ``routes[path](request number)`` = (status, headers, body) and keeps the requests."""

    def __init__(self, routes: dict[str, Callable[[int], tuple[int, dict[str, str], bytes]]]) -> None:
        owner = self
        self.routes = routes
        self.requests: list[tuple[str, str, dict[str, str], bytes]] = []

        class Handler(BaseHTTPRequestHandler):
            def answer(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                owner.requests.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, body))
                number = sum(1 for request in owner.requests if request[1] == self.path)
                status, headers, data = owner.routes[self.path](number)
                self.send_response(status)
                for name, value in {"Content-Type": "application/json", "Content-Length": str(len(data)), **headers}.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = answer

            def log_message(self, *_args: object) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    @property
    def paths(self) -> list[str]:
        return [request[1] for request in self.requests]


def page(payload: object) -> Callable[[int], tuple[int, dict[str, str], bytes]]:
    return lambda _number: (200, {}, json.dumps(payload).encode())


class CloudApiHttpTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.responses = Path(temp.name) / "responses"
        self.responses.mkdir()

    def serve(self, **routes: Callable[[int], tuple[int, dict[str, str], bytes]]) -> LocalServer:
        server = LocalServer({f"/{name}": answer for name, answer in routes.items()})
        self.addCleanup(server.close)
        return server

    def collect(self, url: str, *, limit: int = 1 << 20, **definition: object) -> dict[str, object]:
        with mock.patch.dict("os.environ", {"TEST_CLOUD_TOKEN": TOKEN}):
            prepared = prepare_request({"name": "drive files", "url": url, **definition},
                                       default_bearer_token_env="TEST_CLOUD_TOKEN", allow_insecure_http=False)
        return execute_request(index=3, prepared=prepared, responses_dir=self.responses, timeout_seconds=5, max_response_bytes=limit)

    PAGING: ClassVar[dict[str, object]] = {"mode": "next_link_field", "next_link_field": "nextLink", "max_pages": 10}

    def test_every_page_is_saved_in_order_and_hashed(self) -> None:
        server = self.serve()
        bodies = [json.dumps({"value": [n], **({"nextLink": f"{server.url}/p{n + 1}"} if n < 2 else {})}).encode() for n in range(3)]
        server.routes.update({f"/p{n}": lambda _number, body=body: (200, {}, body) for n, body in enumerate(bodies)})
        row = self.collect(f"{server.url}/p0", pagination=self.PAGING)
        profile = row["pagination_execution_profile"]
        self.assertEqual(server.paths, ["/p0", "/p1", "/p2"])
        self.assertEqual((profile["status"], profile["page_count"], profile["cross_origin_hop_count"]), ("complete", 3, 0))
        self.assertEqual(profile["response_sha256s"], [hashlib.sha256(body).hexdigest() for body in bodies])
        self.assertEqual([Path(path).read_bytes() for path in profile["response_paths"]], bodies)
        self.assertEqual(len({Path(path).name for path in profile["response_paths"]}), 3)
        self.assertEqual((row["response_sha256"], row["response_size"]), (hashlib.sha256(bodies[0]).hexdigest(), len(bodies[0])))
        self.assertTrue(all(request[2]["authorization"] == f"Bearer {TOKEN}" for request in server.requests))

    def test_a_json_body_is_sent_as_json(self) -> None:
        """Microsoft Graph search/query takes a JSON body; RFC 9110 8.3 Content-Type names its media type."""
        server = self.serve(search=page({"value": []}))
        self.collect(f"{server.url}/search", method="POST", body={"requests": [{"entityTypes": ["driveItem"]}]})
        ((method, _path, headers, body),) = server.requests
        self.assertEqual((method, headers["content-type"], json.loads(body)), ("POST", "application/json", {"requests": [{"entityTypes": ["driveItem"]}]}))

    def test_paging_that_stops_early_is_not_called_complete(self) -> None:
        server = self.serve()
        server.routes.update({f"/p{n}": page({"nextLink": f"{server.url}/p{(n + 1) % 3}"}) for n in range(3)})
        loop = self.collect(f"{server.url}/p0", pagination=self.PAGING)["pagination_execution_profile"]
        self.assertEqual((loop["status"], loop["page_count"], loop["repeated_next_url_detected"]), ("stopped-repeated-next-url", 3, True))
        capped = self.collect(f"{server.url}/p0", pagination={**self.PAGING, "max_pages": 2})["pagination_execution_profile"]
        self.assertEqual((capped["status"], capped["page_count"], capped["max_pages_reached"]), ("max-pages-reached", 2, True))

    def test_a_page_whose_next_link_cannot_be_read_is_not_the_last(self) -> None:
        server = self.serve()
        body = json.dumps({"value": "x" * 200, "nextLink": f"{server.url}/p1"}).encode()
        server.routes.update({
            "/cut": lambda _number: (200, {}, body), "/html": lambda _number: (200, {"Content-Type": "text/html"}, b"<p>sign in</p>"),
            "/damaged": lambda _number: (200, {}, b'{"nextLink": '), "/last": page({"value": []}), "/empty": lambda _number: (204, {}, b""),
        })
        for path, status in (("cut", "stopped-truncated-page"), ("html", "stopped-unreadable-page"), ("damaged", "stopped-unreadable-page"),
                             ("last", "complete"), ("empty", "complete")):
            with self.subTest(path=path):
                row = self.collect(f"{server.url}/{path}", limit=100, pagination=self.PAGING)
                self.assertEqual(row["pagination_execution_profile"]["status"], status)
                self.assertEqual(row["truncated"], path == "cut")

    def test_body_that_ends_early_is_an_error(self) -> None:
        """RFC 9112 8: a message shorter than its Content-Length, or without its last chunk, is incomplete."""
        server = self.serve(
            short=lambda number: (200, {"Content-Length": "1000", "Connection": "close"} if number < 3 else {}, b'{"value": [1, 2'),
            chunks=lambda _number: (200, {"Transfer-Encoding": "chunked", "Connection": "close"}, b"a\r\n0123456789\r\n5\r\nab"),
        )
        for path in ("short", "chunks"):
            with self.subTest(path=path):
                row = self.collect(f"{server.url}/{path}")
                self.assertEqual(row["error"], "io-error")
                self.assertIn("IncompleteRead", row["attempts"][0]["reason"])
                self.assertNotIn("response_path", row)
        retried = self.collect(f"{server.url}/short", retry={"max_attempts": 2})
        self.assertEqual((retried["attempt_count"], retried.get("error")), (2, None))

    def test_failed_later_page_marks_the_request_as_failed_and_keeps_the_first(self) -> None:
        server = self.serve(p1=lambda _number: (403, {}, b"{}"))
        server.routes["/p0"] = page({"nextLink": f"{server.url}/p1"})
        row = self.collect(f"{server.url}/p0", pagination=self.PAGING)
        self.assertEqual((row["error"], row["status"]), ("http-error", 403))
        self.assertEqual((row["pagination_execution_profile"]["status"], row["pagination_execution_profile"]["page_count"]), ("page-error", 1))
        self.assertTrue(Path(row["response_path"]).is_file())

    def test_other_origin_gets_no_credentials(self) -> None:
        """RFC 9110 15.4: drop Authorization when a redirect leaves the origin (another port is another origin)."""
        other = self.serve(final=page({"value": ["moved"]}), next=page({"value": ["paged"]}))
        first = self.serve(
            here=lambda _number: (302, {"Location": "/there"}, b""), there=page({"value": ["same origin"]}),
            away=lambda _number: (302, {"Location": f"{other.url}/final"}, b""),
        )
        first.routes["/paged"] = page({"nextLink": f"{other.url}/next"})
        headers = {"X-Api-Key": "k", "Accept-Language": "ko"}
        self.collect(f"{first.url}/here", headers=headers)
        self.assertEqual([request[2].get("authorization") for request in first.requests], [f"Bearer {TOKEN}"] * 2)
        redirected = self.collect(f"{first.url}/away", headers=headers)
        self.assertEqual(json.loads(Path(redirected["response_path"]).read_bytes()), {"value": ["moved"]})
        paged = self.collect(f"{first.url}/paged", headers=headers, pagination=self.PAGING)["pagination_execution_profile"]
        self.assertEqual((paged["cross_origin_hop_count"], paged["credential_headers_stripped_cross_origin"]), (1, True))
        self.assertEqual(other.paths, ["/final", "/next"])
        for _method, path, received, _body in other.requests:
            with self.subTest(path=path):
                self.assertNotIn("authorization", received)
                self.assertNotIn("x-api-key", received)
                self.assertEqual(received["accept-language"], "ko")

    def test_redirect_to_a_foreign_plain_http_or_file_address_is_refused(self) -> None:
        for target in ("http://cloud.example.invalid/x", "file:///etc/passwd"):
            server = self.serve(away=lambda _number, target=target: (302, {"Location": target}, b""))
            with self.subTest(target=target):
                try:
                    row = self.collect(f"{server.url}/away")
                except CloudApiCollectionError:
                    continue
                self.assertEqual(row["error"], "http-error")
                self.assertNotIn("response_path", row)

    def test_retry_only_for_listed_status_codes(self) -> None:
        def flaky(number: int) -> tuple[int, dict[str, str], bytes]:
            return (503, {}, b"busy") if number < 3 else (200, {}, b'{"ok": 1}')

        server = self.serve(flaky=flaky, denied=lambda _number: (401, {}, b"{}"), busy=lambda _number: (429, {}, b"{}"))
        row = self.collect(f"{server.url}/flaky", retry={"max_attempts": 3})
        self.assertEqual([(a["status"], a["retryable"]) for a in row["attempts"]], [(503, True), (503, True), (200, False)])
        self.assertEqual((row["status"], row.get("error")), (200, None))
        self.assertEqual(Path(row["response_path"]).read_bytes(), b'{"ok": 1}')
        self.assertEqual(self.collect(f"{server.url}/denied", retry={"max_attempts": 3})["attempt_count"], 1)
        exhausted = self.collect(f"{server.url}/busy", retry={"max_attempts": 2})
        self.assertEqual((exhausted["attempt_count"], exhausted["error"], exhausted["status"]), (2, "http-error", 429))
        self.assertFalse(exhausted["attempts"][-1]["retryable"])

    def test_size_limit_is_exact(self) -> None:
        body = b"0123456789"
        server = self.serve(data=lambda _number: (200, {"Content-Type": "application/octet-stream"}, body))
        for limit, truncated in ((10, False), (9, True)):
            with self.subTest(limit=limit):
                row = self.collect(f"{server.url}/data", limit=limit)
                self.assertEqual((row["truncated"], row["response_size"]), (truncated, limit))
                self.assertEqual(row["response_sha256"], hashlib.sha256(body[:limit]).hexdigest())

    def test_post_body_is_sent_as_written(self) -> None:
        server = self.serve(search=page({}))
        self.collect(f"{server.url}/search", method="post", body={"query": "\ud55c\uae00"})
        method, _path, _headers, body = server.requests[0]
        self.assertEqual((method, body), ("POST", '{"query": "\ud55c\uae00"}'.encode()))
        self.assertEqual([encode_body(value) for value in (None, "", "a\u00e9", b"\xff", [])], [None, None, b"a\xc3\xa9", b"\xff", b"[]"])

    def test_dropped_connection_is_recorded_and_retried(self) -> None:
        def drop(number: int) -> tuple[int, dict[str, str], bytes]:
            if number < 3:
                raise ConnectionAbortedError
            return 200, {}, b"{}"

        server = self.serve(drop=drop)
        with mock.patch.object(server.server, "handle_error"):
            failed = self.collect(f"{server.url}/drop")
            self.assertEqual((failed["error"], failed["attempt_count"]), ("io-error", 1))
            self.assertNotIn("response_path", failed)
            self.assertEqual(self.collect(f"{server.url}/drop", retry={"max_attempts": 2})["status"], 200)


    def test_body_is_never_sent_to_another_server(self) -> None:
        other = self.serve(next=page({"value": ["paged"]}))
        first = self.serve(search=page({"value": [1], "nextLink": f"{other.url}/next"}), own=lambda _number: (200, {}, b"{}"))
        first.routes["/local"] = page({"nextLink": "/own"})
        row = self.collect(f"{first.url}/search", method="post", body={"query": "case-term"}, pagination=self.PAGING)
        self.assertEqual(other.requests, [])
        self.assertEqual(row["error"], "refused-hop")
        self.assertIn("another server", row["reason"])
        profile = row["pagination_execution_profile"]
        self.assertEqual((profile["status"], profile["page_count"]), ("stopped-refused-hop", 1))
        self.assertEqual(row["response_sha256"], hashlib.sha256(Path(row["response_path"]).read_bytes()).hexdigest())
        same = self.collect(f"{first.url}/local", method="post", body={"query": "case-term"}, pagination=self.PAGING)
        self.assertEqual((same.get("error"), same["pagination_execution_profile"]["page_count"]), (None, 2))
        self.assertEqual(first.requests[-1][3], b'{"query": "case-term"}')

    def test_redirected_response_names_where_it_came_from(self) -> None:
        other = self.serve(login=lambda _number: (200, {"Content-Type": "text/html"}, b"<h1>Sign in</h1>"))
        other.routes["/data?token=s3cr3tvalue"] = page({"v": 1})
        first = self.serve(
            expired=lambda _number: (302, {"Location": f"{other.url}/login"}, b""),
            moved=lambda _number: (302, {"Location": f"{other.url}/data?token=s3cr3tvalue"}, b""), plain=page({}),
        )
        login = self.collect(f"{first.url}/expired")
        self.assertEqual((login["error"], login["status"]), ("redirected-to-html", 200))
        self.assertTrue(login["response_sha256"])
        moved = self.collect(f"{first.url}/moved")
        self.assertNotIn("error", moved)
        entry, = moved["redirected_responses"]
        self.assertEqual((entry["page"], entry["cross_origin"]), (1, True))
        self.assertTrue(entry["final_url"].startswith(f"{other.url}/data"))
        self.assertNotIn("s3cr3tvalue", json.dumps(moved))
        self.assertEqual(self.collect(f"{first.url}/plain")["redirected_responses"], [])


class CollectionRunTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.server = LocalServer({
            "/ok": page({"value": [1]}), "/next": page({"value": [2], "nextLink": "http://cloud.example.invalid/x"}),
            "/broken": page({"nextLink": "https://[broken"}), "/away": lambda _number: (302, {"Location": "http://cloud.example.invalid/x"}, b""),
        })
        self.addCleanup(self.server.close)

    def run_manifest(self, *requests: dict[str, object], out: str = "out") -> dict[str, object]:
        manifest = self.base / "manifest.json"
        manifest.write_text(json.dumps({"requests": list(requests)}), encoding="utf-8")
        return run_cloud_api_collection(manifest, output_dir=self.base / out, timeout_seconds=5)

    def request(self, path: str) -> dict[str, object]:
        return {"name": path, "url": f"{self.server.url}/{path}", "pagination": CloudApiHttpTests.PAGING}

    def test_a_refused_address_fails_its_request_only(self) -> None:
        payload = self.run_manifest(*map(self.request, ("ok", "next", "away", "broken", "ok")))
        rows = payload["requests"]
        self.assertEqual([row.get("error") for row in rows], [None, "refused-hop", "http-error", "invalid-url", None])
        self.assertEqual((payload["summary"]["collected_count"], payload["summary"]["error_count"]), (2, 3))
        recorded = {row["response_path"]: row["response_sha256"] for row in rows if row.get("response_path")}
        saved = {str(path.resolve()): hashlib.sha256(path.read_bytes()).hexdigest() for path in (self.base / "out" / "responses").iterdir()}
        self.assertEqual(recorded, saved)
        self.assertTrue((self.base / "out" / "rapidtriage-cloud-collect.json").is_file())

    def test_a_manifest_error_is_found_before_anything_is_sent(self) -> None:
        with self.assertRaises(CloudApiCollectionError):
            self.run_manifest(self.request("ok"), {"url": "ftp://a.example/"})
        self.assertEqual(self.server.requests, [])

    def test_a_folder_with_earlier_responses_is_not_reused(self) -> None:
        self.run_manifest(self.request("ok"))
        saved = sorted((self.base / "out" / "responses").iterdir())
        with self.assertRaisesRegex(CloudApiCollectionError, "earlier collection"):
            self.run_manifest(self.request("ok"))
        self.assertEqual((len(self.server.requests), sorted((self.base / "out" / "responses").iterdir())), (1, saved))
        self.assertEqual(self.run_manifest(self.request("ok"), out="second")["summary"]["collected_count"], 1)


class NextPageAddressTests(unittest.TestCase):
    """RFC 3986 5.2 reference resolution; an opaque token (base64 has "/", RFC 4648 4) replaces the old one in the query."""

    CURRENT = "https://api.example/v1/files?size=2&pageToken=old&q=a%26b"

    def test_links_and_tokens(self) -> None:
        for value, expected in (
            ("https://api.example/v1/files?cursor=2", "https://api.example/v1/files?cursor=2"),
            ("/v1/files?cursor=3", "https://api.example/v1/files?cursor=3"),
            ("../v2/files", "https://api.example/v2/files"),
            ("./files2", "https://api.example/v1/files2"),
            ("abc/def==", "https://api.example/v1/files?size=2&q=a%26b&pageToken=abc%2Fdef%3D%3D"),
            ("tok+en==&x", "https://api.example/v1/files?size=2&q=a%26b&pageToken=tok%2Ben%3D%3D%26x"),
        ):
            with self.subTest(value=value):
                self.assertEqual(next_page_url_from_value(current_url=self.CURRENT, next_value=value, query_param="pageToken"), expected)


    def test_the_field_name_tells_a_token_from_a_link(self) -> None:
        """Google ``nextPageToken`` and Slack ``next_cursor`` are values for a query parameter; Graph and OData ``nextLink``
        is a URL, which OData JSON 4.0 4.3 lets be relative. Confluence sends ``nextCursor`` and a relative ``next`` link."""
        def token(value: str) -> str:
            return f"https://api.example/v1/files?size=2&q=a%26b&pageToken={value}"

        for field, value, expected in (
            ("nextPageToken", "/abc/def==", token("%2Fabc%2Fdef%3D%3D")),
            ("next_cursor", "../x", token("..%2Fx")),
            ("NextMarker", "a/b", token("a%2Fb")),
            ("@odata.nextLink", "/v1/files?$skiptoken=2", "https://api.example/v1/files?$skiptoken=2"),
            ("nextLink", "files?$skiptoken=2", "https://api.example/v1/files?$skiptoken=2"),
            ("next_page_url", "?page=2", "https://api.example/v1/files?page=2"),
            ("next", "/v1/files?start=2", "https://api.example/v1/files?start=2"),
            ("next", "abc/def==", token("abc%2Fdef%3D%3D")),
            ("nextPageToken", "https://api.example/v1/files?page=2", "https://api.example/v1/files?page=2"),
        ):
            with self.subTest(field=field, value=value):
                self.assertEqual(next_page_url_from_value(current_url=self.CURRENT, next_value=value, query_param="pageToken", field_name=field), expected)

    def test_a_token_that_starts_with_a_slash_is_sent_as_the_parameter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = LocalServer({"/files": page({"nextPageToken": "/abc=="}), "/files?pageToken=%2Fabc%3D%3D": page({"files": []})})
            self.addCleanup(server.close)
            pagination = {"mode": "next_link_field", "next_link_field": "nextPageToken", "next_query_param": "pageToken", "max_pages": 5}
            prepared = prepare_request({"url": f"{server.url}/files", "pagination": pagination}, default_bearer_token_env="NO_SUCH_TOKEN_VARIABLE", allow_insecure_http=False)
            row = execute_request(index=1, prepared=prepared, responses_dir=Path(tmp), timeout_seconds=5, max_response_bytes=1000)
        self.assertEqual(server.paths, ["/files", "/files?pageToken=%2Fabc%3D%3D"])
        self.assertEqual((row.get("error"), row["pagination_execution_profile"]["status"]), (None, "complete"))


class ManifestInputTests(unittest.TestCase):
    def test_damaged_manifest_and_unsafe_values_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in (("cut.json", '{"requests": ['), ("list.json", "[]")):
                path = Path(tmp) / name
                path.write_text(text, encoding="utf-8")
                with self.subTest(name=name), self.assertRaises(CloudApiCollectionError):
                    load_manifest(path)
        for retry in ({"max_attempts": 6}, {"max_attempts": -1}, {"backoff_seconds": 31}, {"backoff_seconds": -1}, {"statuses": "503"}, [3]):
            with self.subTest(retry=retry), self.assertRaises(CloudApiCollectionError):
                normalize_retry_config(retry)
        self.assertEqual(normalize_retry_config({"attempts": 5, "backoff": 30, "statuses": [503, "429", 503]}),
                         {"max_attempts": 5, "backoff_seconds": 30.0, "retry_statuses": [429, 503]})
        for definition in ({"url": "ftp://a.example/"}, {"url": "https://a.example/", "method": "DELETE"}, {"url": "http://a.example/"},
                           {"url": "https://a.example/", "body": 5}, {"url": "https://a.example/", "headers": ["x"]}):
            with self.subTest(definition=definition), self.assertRaises(CloudApiCollectionError):
                prepare_request(definition, default_bearer_token_env="NO_SUCH_TOKEN_VARIABLE", allow_insecure_http=False)


if __name__ == "__main__":
    unittest.main()

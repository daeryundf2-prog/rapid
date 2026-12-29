"""Web source and web server log rows against the script languages, the IIS schema and the log formats.

Script text that a virus scanner takes for a web shell never appears whole in this file or on disk: the scanner
of the test machine would block it.
"""

from __future__ import annotations

import errno
import gzip
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.system import (
    collect_webshell_and_server_log_artifacts,
)
from rapidtriage.artifacts.windows.system.webshell import (
    resolve_iis_physical_path,
    webshell_evidence_spans,
    webshell_semantic_profile,
)


class WebSourceTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def put(self, relative: str, data: str | bytes) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        return path

    def rows(self) -> dict[str, dict]:
        """Details of the collected rows by path below the evidence root."""
        base = self.root.resolve()
        return {
            Path(record.path).relative_to(base).as_posix(): record.details
            for record in collect_webshell_and_server_log_artifacts(self.root)
        }

    def source(self, text: str, name: str = "inetpub/wwwroot/page.aspx") -> dict:
        self.put(name, text)
        return self.rows()[name]


class ExecutionPrimitiveTests(WebSourceTestCase):
    def test_an_ordinary_page_has_no_execution_primitive(self) -> None:
        """``using System;`` imports a namespace and ``Eval("Title")`` in a data-binding expression reads a field
        (Microsoft Learn, "Data-Binding Expressions Overview"), as does ``DataBinder.Eval`` in the
        DefaultWsdlHelpGenerator.aspx of .NET; PHP ``curl_exec`` sends an HTTP request."""
        page = (
            '<%@ Import Namespace="System.Data" %>\nusing System;\n<%# Eval("Title") %><%# Eval("Day", "{0:d}") %>\n'
            '<%#DataBinder.Eval(Container.DataItem, "Key")%>\n'
            'string id = Request.QueryString["id"]; // executable\ncommand.ExecuteReader();\n'
        )
        for name, text in (("a.aspx", page), ("b.php", "<?php $id = $_GET['id']; curl_exec($c); $db->exec('x'); ?>")):
            with self.subTest(name):
                details = self.source(text, name)
                self.assertEqual(details["webshell_semantic_profile"]["execution_primitives"], [])
                self.assertNotIn("system", details["suspicious_terms"])
                self.assertNotEqual(details["webshell_semantic_profile"]["review_priority"], "high")

    def test_calls_that_run_code_are_named_where_they_stand(self) -> None:
        """PHP Manual "Program execution Functions"; VBScript ``Eval``/``Execute``; .NET ``Process.Start``."""
        cases = (
            ("a.asp", "ev|al req|uest(1)", "eval", (1, 1)),
            ("b.asp", "x = 1\nexe|cute req|uest(1)", "execute", (2, 1)),
            ("c.php", "$system = 1;\n@sys|tem ($a);", "system", (2, 2)),
            ("d.php", "pcntl|_exec($a);", "exec", (1, 1)),
            ("e.aspx", "using System;\nPro|cess.Start(a);", "process.start", (2, 1)),
            ("f.jsp", "Run|time.getRun|time().exec(a);", "runtime.getruntime", (1, 1)),
        )
        for name, text, primitive, place in cases:
            with self.subTest(name):
                source = text.replace("|", "")
                found = webshell_semantic_profile(Path(name), source)["execution_primitives"]
                self.assertEqual(found, [primitive])
                spans = webshell_evidence_spans(source, found)
                self.assertEqual([(span["line_number"], span["column"]) for span in spans], [place])

    def test_a_call_behind_twenty_thousand_characters_is_found(self) -> None:
        """A source file runs whole; c99 and r57 are longer than 100,000 characters."""
        details = self.source("<?php\n" + "// filler\n" * 3_000 + "passthru($a);\n", "long.php")
        self.assertEqual(details["webshell_semantic_profile"]["execution_primitives"], ["passthru"])
        self.assertEqual(details["webshell_evidence_spans"][0]["line_number"], 3_002)
        self.assertFalse(details["scan_truncated"])

    def test_text_offset_points_at_the_term_in_a_crlf_file(self) -> None:
        """Windows editors end lines with CR LF, two characters; a form feed does not end a line."""
        text = "a\r\nb\fb\r\n\r\nnew ProcessStartInfo();\r\n"
        (span,) = webshell_evidence_spans(text, ["processstartinfo"])
        self.assertEqual((span["line_number"], span["column"]), (4, 5))
        self.assertEqual(text[span["text_offset"] :][:16], "ProcessStartInfo")

    def test_request_values_of_each_language_are_listed(self) -> None:
        """HttpRequest collections (C# indexes with ``[]``, VB and classic ASP with ``()``); PHP superglobals."""
        for text in ('Request.Form["k"]', 'Request.QueryString("k")', 'Request.Item["k"]', 'Request("k")', "$_COOKIE['k']"):
            with self.subTest(text):
                found = webshell_semantic_profile(Path("a.aspx"), text)["request_parameters"]
                self.assertEqual([item["name"] for item in found], ["k"])


class IisSiteTests(WebSourceTestCase):
    """applicationHost.config against IIS_schema.xml and Microsoft Learn "IIS sites <application>"."""

    def site_of(self, page: str, applications: str, defaults: str = "") -> dict:
        self.put(
            "Windows/System32/inetsrv/config/applicationHost.config",
            f'<configuration><system.applicationHost><sites><site name="S" id="1">{applications}</site>{defaults}</sites>'
            "</system.applicationHost></configuration>",
        )
        return self.source("<html/>", page)["iis_site_correlation"]

    @staticmethod
    def application(path: str, folder: str, pool: str = "") -> str:
        attribute = f' applicationPool="{pool}"' if pool else ""
        return f'<application path="{path}"{attribute}><virtualDirectory path="/" physicalPath="{folder}"/></application>'

    def test_pool_comes_from_the_defaults_not_from_another_application(self) -> None:
        applications = self.application("/", r"C:\web") + self.application("/admin", r"C:\admin", "AdminPool")
        for defaults, expected in (('<applicationDefaults applicationPool="SitePool"/>', "SitePool"), ("", "")):
            with self.subTest(expected):
                (match,) = self.site_of("web/page.aspx", applications, defaults)["matches"]
                self.assertEqual(match["application_pool"], expected)

    def test_a_nested_application_is_named_first(self) -> None:
        applications = self.application("/", r"C:\web", "RootPool") + self.application("/admin", r"C:\web\admin", "AdminPool")
        matches = self.site_of("web/admin/page.aspx", applications)["matches"]
        self.assertEqual([match["application_path"] for match in matches], ["/admin", "/"])

    def test_paths_of_the_configuration_stay_inside_the_evidence(self) -> None:
        """``physicalPath`` may be a UNC path; opening it would send the examiner's machine to a server the evidence names."""
        self.assertIsNone(resolve_iis_physical_path(self.root, r"\\server\share"))
        self.assertIsNone(resolve_iis_physical_path(self.root, "//server/share"))
        self.assertEqual(resolve_iis_physical_path(self.root, "/srv/web"), self.root / "srv" / "web")
        self.assertEqual(resolve_iis_physical_path(self.root, r"%windir%\Web"), self.root / "Windows" / "Web")


W3C_FIELDS = "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent)\r\n"


def line_packed(times: int) -> bytes:
    data = b"a line\n"
    for _ in range(times):
        data = gzip.compress(data)
    return data


class ServerLogTests(WebSourceTestCase):
    """W3C Extended Log File Format as IIS writes it (Microsoft Learn, "W3C Logging")."""

    LOG = "inetpub/logs/LogFiles/W3SVC1/u_ex260501.log"

    def test_rotated_server_logs_keep_the_original_file_identity(self) -> None:
        line = b'192.0.2.1 - - [01/Jan/2024:12:00:00 +0000] "GET /index.html HTTP/1.1" 200 10\n'
        files = {}
        for name in ("access_log", "error_log", "access.log.1", "error.log", "access_log.12"):
            for suffix in ("", ".gz"):
                path = "var/log/httpd/" + name + suffix
                files[path] = gzip.compress(line) if suffix else line
                self.put(path, files[path])
        self.put("var/log/httpd/access.log.old.gz", b"unrelated")
        self.put("LogFiles/Firewall/access.log.1.gz", b"unrelated")
        rows = self.rows()
        self.assertEqual(set(rows), set(files))
        for path, raw in files.items():
            self.assertEqual(rows[path]["parsed_row_count"], 1)
            self.assertEqual(rows[path]["source_size"], len(raw))
            self.assertEqual(rows[path]["source_hashes"]["sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual((self.root / path).read_bytes(), raw)

    def test_names_and_packing_of_rotated_logs(self) -> None:
        line = '192.0.2.1 - - [01/Jan/2024:12:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "a\u2028b"\n'.encode()
        files = {
            "access_log-20240107": line,
            "access.log-20240107.gz": gzip.compress(line),
            "ssl_access_log.1": line,
            "access.log.2.gz.gz": gzip.compress(gzip.compress(line)),
            "unpacked.log.gz": line,
        }
        for name, raw in files.items():
            self.put("var/log/httpd/" + name, raw)
        self.put("var/log/httpd/access_log_notes", line)
        rows = self.rows()
        self.assertEqual({path.rsplit("/", 1)[-1]: row["line_count_sampled"] for path, row in rows.items()}, dict.fromkeys(files, 1))
        self.assertEqual({row["parsed_row_count"] for row in rows.values()}, {1})

    def test_file_that_is_no_gzip_is_reported(self) -> None:
        for name, raw in (("noise", bytes(range(256))), ("deep", line_packed(4))):
            self.put(f"nginx/{name}.log.gz", raw)
        records = list(collect_webshell_and_server_log_artifacts(self.root))
        gaps = [r.details["reason"] for r in records if r.artifact_type == "collection-error"]
        self.assertEqual(gaps, ["damaged-compression"] * 2)

    def test_incomplete_gzip_discloses_the_gap_and_retains_complete_lines(self) -> None:
        line = "2024-01-01 12:00:00 192.0.2.1 GET /index.html - 200 Agent\n"
        data = (W3C_FIELDS + line).encode()
        self.put("nginx/access.log.1.gz", gzip.compress(data + line.encode()))
        self.put("apache/error_log.gz", gzip.compress(data)[:-5])
        self.put("apache/access_log", data)
        with mock.patch("rapidtriage.artifacts.windows.system.web_logs.WEB_SOURCE_READ_LIMIT", len(data) + 8):
            records = list(collect_webshell_and_server_log_artifacts(self.root))
        gaps = {r.details["reason"] for r in records if r.artifact_type == "collection-error"}
        self.assertEqual(gaps, {"damaged-compression", "unpacked-size-limit"})
        logs = [r.details for r in records if r.artifact_type == "web-server-log"]
        self.assertEqual([row["parsed_row_count"] for row in logs], [1, 1, 1])
        self.assertEqual(sum(bool(row.get("scan_truncated")) for row in logs), 2)

    def test_every_request_of_a_long_log_is_counted_and_correlated(self) -> None:
        self.put("inetpub/wwwroot/up.aspx", "<html/>")
        quiet = "".join(f"2026-05-01 00:{i // 60:02}:{i % 60:02} 10.0.0.1 GET /a.css - 200 Edge\r\n" for i in range(3_000))
        hits = "".join(f"2026-05-01 09:00:{i:02} 10.0.0.{i} POST /up.aspx cmd=x 500 Edge\r\n" for i in range(60))
        self.put(self.LOG, W3C_FIELDS + quiet + hits)
        rows = self.rows()
        log = rows[self.LOG]
        self.assertEqual((log["parsed_row_count"], log["line_count_sampled"], log["suspicious_line_count"]), (3_060, 3_061, 60))
        self.assertEqual(log["parsed_log"]["status_counts"], {"200": 3_000, "500": 60})
        self.assertEqual(log["parsed_log"]["suspicious_request_count"], 60)
        self.assertEqual(log["request_file_correlation"]["matches"][0]["request_basename"], "up.aspx")
        found = rows["inetpub/wwwroot/up.aspx"]["webshell_log_correlation"]
        self.assertEqual((found["matched_request_count"], found["source_ip_count"], found["scanned_log_count"]), (60, 60, 1))
        self.assertEqual((found["first_seen"], found["last_seen"]), ("2026-05-01T09:00:00+00:00", "2026-05-01T09:00:59+00:00"))
        self.assertEqual((len(found["matches"]), found["matches"][0]["source_ip"]), (25, "10.0.0.0"))

    def test_a_file_that_cannot_be_read_is_reported_and_hides_no_other(self) -> None:
        """A virus scanner that guards the examiner's machine refuses to open a web shell (EINVAL, WinError 225)."""
        self.put("a.aspx", "<html/>")
        self.put("b.aspx", "<html/>")
        self.put(self.LOG, W3C_FIELDS)
        blocked = {"a.aspx", "u_ex260501.log"}
        original = Path.open

        def refuse(path: Path, *args: object, **kwargs: object) -> object:
            if path.name in blocked:
                raise OSError(errno.EINVAL, "Invalid argument")
            return original(path, *args, **kwargs)

        with mock.patch.object(Path, "open", refuse):
            records = list(collect_webshell_and_server_log_artifacts(self.root))
        found = {Path(record.path).name: record.artifact_type for record in records}
        self.assertEqual(found, {**dict.fromkeys(blocked, "collection-error"), "b.aspx": "webshell-source-candidate"})

    def test_requests_for_a_page_of_the_same_name_elsewhere_count_apart(self) -> None:
        """The URI stem names the resource requested; /blog/index.php and /shop/index.php are different files."""
        for folder in ("blog", "shop", "old"):
            self.put(f"xampp/htdocs/{folder}/index.php", "<html/>")
        lines = ("08:00:00 10.0.0.1 GET /blog/index.php", "09:00:00 10.0.0.2 GET /shop/index.php")
        self.put(self.LOG, W3C_FIELDS + "".join(f"2026-05-01 {line} - 200 Edge\r\n" for line in lines))
        rows = self.rows()
        shop, old = (rows[f"xampp/htdocs/{name}/index.php"]["webshell_log_correlation"] for name in ("shop", "old"))
        self.assertEqual((shop["first_seen"], shop["source_ips"]), ("2026-05-01T09:00:00+00:00", ["10.0.0.2"]))
        self.assertEqual((shop["matched_request_count"], shop["same_name_other_path_request_count"]), (1, 1))
        self.assertEqual({match["match_basis"] for match in shop["matches"]}, {"web-log-request-path"})
        self.assertEqual({match["match_basis"] for match in old["matches"]}, {"web-log-request-basename"})

    def test_user_agent_of_an_iis_row_is_examined(self) -> None:
        self.put(self.LOG, W3C_FIELDS + "2026-05-01 09:00:00 10.0.0.9 GET / - 200 WindowsPowerShell/5.1\r\n")
        (request,) = self.rows()[self.LOG]["parsed_log"]["suspicious_requests"]
        self.assertEqual(request["risk_flags"], ["powershell", "shell"])


if __name__ == "__main__":
    unittest.main()

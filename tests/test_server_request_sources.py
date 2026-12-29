from pathlib import Path

from rapidtriage.artifacts.windows.system.web_logs import parse_web_server_log_lines
from rapidtriage.artifacts.windows.system.webshell import (
    collect_webshell_and_server_log_artifacts,
)
from tests.test_export_row_readers import TemporaryRoot


class ServerLogTests(TemporaryRoot):
    header = "#Fields: date time c-ip cs-method cs-uri-stem sc-status"
    iis = "2025-01-02 01:00:00.123 192.0.2.1 GET /a 200"
    apache = '192.0.2.2 - u [02/Jan/2025:10:00:01 +0900] "POST /b HTTP/1.1" 201 10'

    def matches(self, log, names, path="nginx/access.log"):
        self.write(path, log)
        for name in names:
            self.write("wwwroot/" + name, "<html/>")
        return {
            Path(r.path).name: r.details["webshell_log_correlation"]
            for r in collect_webshell_and_server_log_artifacts(self.root)
            if "webshell_log_correlation" in r.details
        }

    def test_switch_format(self):
        profile = parse_web_server_log_lines([self.header, self.iis, self.apache, self.iis])
        self.assertEqual(profile["format"], "mixed")
        self.assertEqual(profile["method_counts"], {"POST": 1, "GET": 2})
        row = profile["timeline_samples"][1]
        self.assertEqual(
            (row["source_ip"], row["uri"], row["normalized_time"]),
            ("192.0.2.2", "/b", "2025-01-02T01:00:01+00:00"),
        )

    def test_w3c_first_column_with_equals(self):
        for field, value, uri in (("cs-uri-query", "page=1", "/a?page=1"), ("cs(Cookie)", "lang=ko", "/a")):
            header = self.header.replace("date", field + " date")
            profile = parse_web_server_log_lines([header, value + " " + self.iis])
            self.assertEqual(profile["format"], "iis-w3c")
            (sample,) = profile["timeline_samples"]
            self.assertEqual((sample["uri"], sample["source_ip"]), (uri, "192.0.2.1"))
            self.assertEqual(sample["normalized_time"], "2025-01-02T01:00:00.123000+00:00")

    def test_key_value_after_w3c_header(self):
        line = "timestamp=2025-01-02T03:04:05Z src=192.0.2.4 method=GET path=/x status=200 ua=demo"
        profile = parse_web_server_log_lines([self.header, self.iis, line])
        self.assertEqual((profile["format"], profile["uri_samples"]), ("mixed", ["/a", "/x"]))

    def test_brackets_in_w3c_values(self):
        line = self.iis.replace("192.0.2.1", "[2001:db8::1]")
        self.assertEqual(parse_web_server_log_lines([self.header, line])["parsed_row_count"], 1)

    def test_missing_column(self):
        profile = parse_web_server_log_lines([self.header, self.iis.replace("192.0.2.1 ", "")])
        self.assertEqual((profile["parsed_row_count"], profile["unparsed_line_count"]), (0, 1))

    def test_path_decoding(self):
        names = ["a+b.php", "a b.php", "a%20b.php", "a?b.php"]
        log = "\n".join(
            self.apache.replace("/b", "/" + target + "?q=x+y").replace("192.0.2.2", f"192.0.2.{i}")
            for i, target in enumerate(("a+b.php", "a%20b.php", "a%2520b.php", "a%3Fb.php"), 2)
        )
        hits = self.matches(log, names)
        for i, name in enumerate(names, 2):
            self.assertEqual(hits[name]["source_ips"], [f"192.0.2.{i}"])

    def test_timestamp_after_sample_limit(self):
        profile = parse_web_server_log_lines(
            [
                self.header,
                *([self.iis] * 50),
                self.iis.replace("01:", "25:"),
                self.iis.replace("01-02", "02-30"),
            ]
        )
        self.assertEqual(
            (profile["timeline_sample_count"], profile["time_parse_error_count"]),
            (50, 2),
        )

    def test_request_time_uses_a_readable_field_in_source_order(self):
        lines = [
            '{"path":"/a","timestamp":"2025-01-02T03:04:05Z","ts":1735787045}',
            '{"path":"/b","time":"invalid","datetime":"2025-01-02T03:04:05Z"}',
            '{"path":"/c","timestamp":"2025-01-02T03:04:05Z","ts":"2020-01-01T00:00:00Z"}',
            'path=/d ts=unknown timestamp=2025-01-02T03:04:05Z',
            '{"path":"/e","timestamp":"invalid","ts":1735787045}',
        ]
        result = parse_web_server_log_lines(lines)
        self.assertEqual([s["normalized_time"] for s in result["timeline_samples"]], ["2025-01-02T03:04:05+00:00"] * 4)
        self.assertEqual(result["time_parse_error_count"], 1)
        self.assertEqual(result["row_samples"][-1]["time"], "invalid")

    def test_request_line(self):
        line = '{"time":"2025-01-02T01:00:00Z","request":"GET /a.php HTTP/1.1","status":200,"remote_addr":"192.0.2.1","remote_user":"u"}'
        profile = parse_web_server_log_lines([line, 'request="GET /a.php HTTP/1.1" status=200'])
        self.assertEqual(profile["method_counts"], {"GET": 2})
        self.assertEqual(profile["uri_samples"], ["/a.php"] * 2)
        self.assertEqual(self.matches(line, ["a.php"])["a.php"]["matched_request_count"], 1)

    def test_webdav_without_protocol_or_status(self):
        result = parse_web_server_log_lines([
            '{"timestamp":"2025-01-02T03:04:05Z","request":"REPORT /cal"}',
            '{"timestamp":"2025-01-02T03:04:05Z","method":"MKCOL"}',
            '{"timestamp":"2025-01-02T03:04:05Z","method":"PROPPATCH"}',
            'timestamp=2025-01-02T03:04:05Z method=LOCK',
        ])
        self.assertEqual(result["method_counts"], {"REPORT": 1, "MKCOL": 1, "PROPPATCH": 1, "LOCK": 1})
        self.assertEqual(result["uri_samples"], ["/cal"])
        self.assertEqual(result["timeline_sample_count"], 4)

    def test_words_that_are_method_names_are_no_requests(self):
        result = parse_web_server_log_lines([
            '{"timestamp":"2025-01-02T03:04:05Z","request":"update finished"}',
            '{"timestamp":"2025-01-02T03:04:05Z","request":"SEARCH done"}',
            '{"timestamp":"2025-01-02T03:04:05Z","method":"merge"}',
        ])
        self.assertEqual(result["parsed_row_count"], 0)

    def test_non_http(self):
        lines = [
            "time=2025-01-02T07:00:00Z user=u remote=192.0.2.8 status=connected",
            '{"time":"2025-01-01T10:00:00Z","level":"info","msg":"server started"}',
        ]
        self.assertEqual(parse_web_server_log_lines(lines)["parsed_row_count"], 0)

    def test_rotated_access(self):
        hit = self.matches(
            self.apache.replace("/b", "/a.php"),
            ["a.php"],
            "var/log/apache2/access.log.1",
        )["a.php"]
        self.assertEqual(hit["source_ips"], ["192.0.2.2"])

    def test_firewall_time_format(self):
        from rapidtriage.artifacts.windows.system.network import collect_firewall_logs

        block = (
            "#Version: 1.5\n#Time Format: Local\n#Fields: date time action protocol src-ip dst-ip\n"
            "2025-01-02 01:00:00 DROP TCP 192.0.2.1 192.0.2.2\n"
        )
        self.write(
            "Windows/System32/LogFiles/Firewall/pfirewall.log",
            block + block.replace("Local", "UTC") + block.replace("#Time Format: Local\n", ""),
        )
        (record,) = collect_firewall_logs(self.root)
        self.assertEqual(
            [(r["line_number"], r.get("time_format")) for r in record.details["sample_entries"]],
            [("4", "Local"), ("8", "UTC"), ("11", None)],
        )

    def test_unknown_ip(self):
        row = self.iis.replace("192.0.2.1", "-").replace("/a", "/a.php")
        self.assertEqual(
            parse_web_server_log_lines([self.header, row])["row_samples"][0]["c-ip"],
            "-",
        )
        hit = self.matches(self.header + "\n" + row, ["a.php"])["a.php"]
        self.assertEqual((hit["matched_request_count"], hit["source_ips"]), (1, []))

    long_header = "#Fields: date time cs-method cs-uri-stem c-ip cs(User-Agent) sc-status time-taken"
    long_row = "2025-01-02 01:00:00 GET /a.aspx 192.0.2.1 Mozilla/5.0+(X) 200 153"

    def requests(self, *lines):
        profile = parse_web_server_log_lines(lines)
        return [(r["source_ip"], r["uri"], r["status"]) for r in profile["timeline_samples"]]

    def test_browser_name_with_blanks(self):
        for agent in ('"Mozilla/5.0 (X; Y)"', "Mozilla/5.0 (X; Y)"):
            line = self.long_row.replace("Mozilla/5.0+(X)", agent)
            self.assertEqual(self.requests(self.long_header, line), [("192.0.2.1", "/a.aspx", "200")])

    def test_cut_last_line(self):
        cut = self.long_row.rsplit(" ", 1)[0]
        self.assertEqual(self.requests(self.long_header, cut), [("192.0.2.1", "/a.aspx", "200")])
        half_address = self.long_row.split(".1 ")[0]
        self.assertEqual(self.requests(self.long_header, half_address), [])
        without_agent = self.long_row.replace("Mozilla/5.0+(X) ", "")
        self.assertEqual(self.requests(self.long_header, without_agent), [])

    def test_iis_blank_in_path(self):
        log = self.long_header + "\n" + self.long_row.replace("/a.aspx", "/a+b.aspx")
        hit = self.matches(log, ["a b.aspx"], "inetpub/logs/LogFiles/W3SVC1/u_ex.log")["a b.aspx"]
        self.assertEqual(hit["source_ips"], ["192.0.2.1"])

    def test_malformed_request_is_kept(self):
        lines = [
            '{"request":"GET /a b.php HTTP/1.1","status":400}',
            '{"request":"GET /old"}',
            '{"request":"\\u0016\\u0003","status":400}',
        ]
        self.assertEqual(parse_web_server_log_lines(lines)["uri_samples"], ["/a b.php", "/old", "\x16\x03"])

    def test_vpn_method(self):
        line = "time=2025-01-02T07:00:00Z remote=192.0.2.8 method=ikev2 status=connected"
        self.assertEqual(parse_web_server_log_lines([line])["parsed_row_count"], 0)

    def test_rotated_site_logs(self):
        for name in ("ssl_access.log.2", "access.log-20250102"):
            with self.subTest(name=name):
                log = self.apache.replace("/b", "/a.php")
                self.assertTrue(self.matches(log, ["a.php"], "var/log/nginx/" + name)["a.php"]["source_ips"])

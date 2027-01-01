import os
from pathlib import Path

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

    def test_path_decoding(self):
        targets = {"a+b.php": "a+b.php", "a b.php": "a%20b.php", "a%20b.php": "a%2520b.php"}
        # WHY: no evidence file on a Windows volume has "?" in its name.
        if os.name != "nt":
            targets["a?b.php"] = "a%3Fb.php"
        names = list(targets)
        log = "\n".join(
            self.apache.replace("/b", "/" + target + "?q=x+y").replace("192.0.2.2", f"192.0.2.{i}")
            for i, target in enumerate(targets.values(), 2)
        )
        hits = self.matches(log, names)
        for i, name in enumerate(names, 2):
            self.assertEqual(hits[name]["source_ips"], [f"192.0.2.{i}"])

    def test_an_encoded_query_stays_readable(self):
        log = self.apache.replace("/b", "/a.php?cmd%3D%77%68%6f%61%6d%69")
        match = self.matches(log, ["a.php"])["a.php"]["matches"][0]
        self.assertEqual((match["decoded_uri"], match["url_decode_applied"]), ("/a.php?cmd=whoami", True))

    def test_rotated_access(self):
        hit = self.matches(
            self.apache.replace("/b", "/a.php"),
            ["a.php"],
            "var/log/apache2/access.log.1",
        )["a.php"]
        self.assertEqual(hit["source_ips"], ["192.0.2.2"])

    long_header = "#Fields: date time cs-method cs-uri-stem c-ip cs(User-Agent) sc-status time-taken"
    long_row = "2025-01-02 01:00:00 GET /a.aspx 192.0.2.1 Mozilla/5.0+(X) 200 153"

    def test_iis_blank_in_path(self):
        log = self.long_header + "\n" + self.long_row.replace("/a.aspx", "/a+b.aspx")
        hit = self.matches(log, ["a b.aspx"], "inetpub/logs/LogFiles/W3SVC1/u_ex.log")["a b.aspx"]
        self.assertEqual(hit["source_ips"], ["192.0.2.1"])

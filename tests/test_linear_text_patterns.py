"""Text patterns that read evidence in one pass give the results of the simple patterns they replaced."""

from __future__ import annotations

import functools
import random
import re
import shlex
import time
import unittest
from pathlib import Path

from rapidtriage.artifacts.linux_packages import apt_packages
from rapidtriage.artifacts.windows.system.web_logs import (
    is_web_server_log,
    parse_apache_combined_line,
    parse_web_log_line,
    split_shell_words,
)
from rapidtriage.artifacts.windows.system_extras import secret_policy
from rapidtriage.artifacts.windows.system_extras.mcafee import slash_date_order
from rapidtriage.core.doc_text.pdf_syntax import _PDF_REF_RE, pdf_objects
from rapidtriage.core.docs.mail_text import _strip_markup
from rapidtriage.core.docs.redaction import mask_shown_text, redact_document_text

ROUNDS = 6_000
MASK = "(비밀번호 값 — 저장하지 않음)"
KEYS = "(?:password|proxypassword|tunnelpassword|encryptedpassword|passphrase)"


def test_transaction_logs_of_a_browser_database_are_no_web_logs() -> None:
    edge = "Users/kim/AppData/Local/Packages/Microsoft.MicrosoftEdge_8wekyb3d8bbwe/AC/MicrosoftEdge/User/Default/DataStore/Data/nouser1/120712-0049/DBStore/LogFiles/edb00001.log"
    assert not is_web_server_log(Path(edge).as_posix().lower())
    assert is_web_server_log("/inetpub/logs/logfiles/w3svc1/u_ex260501.log")


def old_strip_markup(text: str) -> str:
    text = re.sub(r"<script\b.*?</script>", " ", text, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<style\b.*?</style>", " ", text, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<(?=[A-Za-z/!?])[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def old_pdf_objects(data: bytes) -> list[tuple[int, int, bytes, int]]:
    pattern = re.compile(rb"(\d+)\s+(\d+)\s+obj\b(.*?)\bendobj", re.DOTALL)
    return [(int(match[1]), int(match[2]), match[3], match.start()) for match in pattern.finditer(data)]


def old_apt_packages(text: str) -> list[tuple[str, str, str]]:
    pattern = re.compile(r"(?P<name>[^\s:,()]+)(?::(?P<architecture>[^\s,()]+))? \((?P<versions>[^()]*)\)")
    return [(match["name"], match["architecture"] or "", match["versions"]) for match in pattern.finditer(text)]


OLD_APACHE = re.compile(
    r'(?P<remote>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<uri>\S+) (?P<protocol>[^"]+)" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)")?'
)


def old_apache(line: str) -> dict[str, str] | None:
    match = OLD_APACHE.search(line)
    return match.groupdict() if match else None


def old_ini(text: str) -> str:
    if re.search(r"(?im)^\s*\[Sessions[\\\]]", text):
        text = re.sub(rf"(?im)^(\s*{KEYS}\s*=).*$", rf"\1{MASK}", text)
    return re.sub(r"(?is)(<Pass\b[^>]*>).*?(</Pass\s*>)", rf"\1{MASK}\2", text)


def old_reg(text: str) -> str:
    return re.sub(rf'(?im)^(\s*"{KEYS}"\s*=)(?:[^\r\n]*\\\r?\n)*[^\r\n]*', rf"\1{MASK}", text)


def old_slash_dates(text: str) -> str:
    dates = re.findall(r"(?m)^\s*(\d{1,2})/(\d{1,2})/\d{4}\b", text)
    first, second = max((int(a) for a, _b in dates), default=0), max((int(b) for _a, b in dates), default=0)
    if first > 12 and second > 12:
        return "inconsistent"
    return "day-first" if first > 12 else "month-first" if second > 12 else "month-first-assumed"


class SameResultTests(unittest.TestCase):
    def compare(self, old, new, parts: list[str], *, lengths: tuple[int, int] = (1, 14)) -> None:
        rng = random.Random(20261224)
        changed = 0
        for _ in range(ROUNDS):
            text = "".join(rng.choice(parts) for _ in range(rng.randint(*lengths)))
            expected = old(text)
            self.assertEqual(new(text), expected, repr(text))
            changed += bool(expected) and expected != text
        self.assertGreater(changed, ROUNDS // 50)

    def test_markup(self) -> None:
        self.compare(
            old_strip_markup, _strip_markup,
            ["<script", "<SCRIPT>", "</script>", "</Script>", "<\u017fcript>", "<style", "</style>", "<styles>", "<", ">", "<b>",
             "</b>", "< 5", " ", "\n", "x", "가", "<!--", "-->", '<a href="', '">'],
        )

    def test_pdf_objects(self) -> None:
        self.compare(
            lambda text: old_pdf_objects(text.encode()), lambda text: list(pdf_objects(text.encode())),
            ["1", "20", " ", "\n", " 0 ", "obj", "1 0 obj", " endobj", "endobj", "xendobj", "<<", "objx", "a"],
        )

    def test_pdf_references(self) -> None:
        old = re.compile(rb"(\d+)\s+(\d+)\s+R\b")
        self.compare(
            lambda text: old.findall(text.encode()), lambda text: _PDF_REF_RE.findall(text.encode()),
            ["1", "20", " ", "\n", " 0 ", "R", "R ", "[", "x"],
        )

    def test_apt_packages(self) -> None:
        self.compare(
            old_apt_packages, lambda text: list(apt_packages(text)),
            ["libc6", ":", "amd64", " (", "1.2", ")", ", ", " ", "a:b (1)", "(", ",", "::"],
        )

    def test_apache_lines(self) -> None:
        self.compare(
            old_apache, parse_apache_combined_line,
            ["1.2.3.4", " ", " - ", "kim", " [", "01/Jan/2026:00:00:00 +0000", "] ", '"', "GET /a HTTP/1.1", '" ', "200", " 12",
             '1.1.1.1 - - [t] "GET / H" 200 5', ' "ref" "agent"', "]"],
        )

    def test_shell_words(self) -> None:
        def words(split, text: str) -> list[str] | None:
            try:
                return split(text)
            except ValueError:
                return None

        self.compare(
            lambda text: words(shlex.split, text), lambda text: words(split_shell_words, text),
            ["a", "b=", "가", " ", "\t", "\n", "\r", "\x0b", "'", '"', '"', "\\", '\\"', "\\\\", "''", '""', "#", "'x y'", '"p q"'],
        )

    def test_saved_password_lines(self) -> None:
        parts = ["[Sessions\\a]", "\n", "\r\n", " ", "\t", "Password", "=", "secret", "passphrase = x", '"password"', "\\", "\x0b", "x",
                 "<Pass>", "<Pass a='1'>", "</Pass>", "</pass >", "<Password>"]
        self.compare(old_ini, lambda text: secret_policy.redact_secret_store_text(Path("a.ini"), text), parts)
        self.compare(
            lambda text: old_ini(old_reg(text)) if "[" not in text else "",
            lambda text: secret_policy.redact_secret_store_text(Path("a.reg"), text) if "[" not in text else "",
            parts,
        )

    def test_slash_dates(self) -> None:
        self.compare(old_slash_dates, slash_date_order, ["13/1/2026", "1/13/2026", "2/3/2026", "\n", " ", "\t", "x", "\r\n", "/"])


class OnePassTests(unittest.TestCase):
    """Inputs that took from ten seconds to hours at this size."""

    def test_large_repetitive_input(self) -> None:
        blank_ini = "[Sessions\\x]\n" + "\n" * 200_000
        for label, read in (
            ("unclosed style", lambda: _strip_markup("<style" * 50_000)),
            ("unclosed script", lambda: _strip_markup("<script>" * 40_000)),
            ("unclosed tag", lambda: _strip_markup("<a " * 100_000)),
            ("pdf objects without an end", lambda: list(pdf_objects(b"1 0 obj " * 40_000))),
            ("pdf digits", lambda: list(pdf_objects(b"0" * 300_000))),
            ("blank ini lines", lambda: secret_policy.redact_secret_store_text(Path("a.ini"), blank_ini)),
            ("blank reg lines", lambda: secret_policy.redact_secret_store_text(Path("a.reg"), blank_ini)),
            ("unclosed pass", lambda: secret_policy.redact_secret_store_text(Path("a.xml"), "<Pass>" * 50_000)),
            ("long url", lambda: parse_web_log_line("ts=1 path=/x?" + "A" * 300_000 + " status=200", [])),
            ("very long url", lambda: parse_web_log_line("ts=1 path=/x?" + "A" * 1_200_000 + " status=200", [])),
            ("long quoted url", lambda: parse_web_log_line('ts=1 path="' + "A\\b" * 400_000 + '" status=200', [])),
            ("unclosed quote", lambda: parse_web_log_line('ts=1 path="' + "A\\b" * 400_000, [])),
            ("many log heads", lambda: parse_web_log_line("a b c [" * 100_000 + 'x] "', [])),
            ("many log heads without an end", lambda: parse_web_log_line("a b c [" * 100_000, [])),
            ("pass tags without an end", lambda: secret_policy.redact_secret_store_text(Path("a.xml"), "<Pass " * 100_000)),
            ("pass tags before an end", lambda: secret_policy.redact_secret_store_text(Path("a.xml"), "<Pass " * 100_000 + "</Pass>")),
            *(
                (f"{label}, {mask.__name__}", functools.partial(mask, Path("a.txt"), text))
                for mask in (redact_document_text, mask_shown_text)
                for label, text in (
                    ("first lines of keys", "-----BEGIN RSA PRIVATE KEY-----\n" * 50_000),
                    ("first lines of keys before an end", "-----BEGIN PRIVATE KEY-----\n" * 50_000 + "-----END PRIVATE KEY-----"),
                    ("first lines of many kinds", "".join(f"-----BEGIN {kind} PRIVATE KEY-----\n" for kind in range(40_000))),
                    ("first and last lines of many kinds", "".join(f"-----BEGIN {kind} PRIVATE KEY-----\n" for kind in range(40_000)) + "".join(f"-----END {kind} PRIVATE KEY-----\n" for kind in range(40_000))),
                    ("a key without an end", "-----BEGIN PRIVATE KEY-----\n" + ("QUJD" * 16 + "\n") * 20_000),
                    ("words behind a first line", "-----BEGIN PRIVATE KEY-----\n" + "AbcDef" * 100_000),
                    ("private lines", "Private-Lines: 3\n" * 50_000),
                )
            ),
            ("long package list", lambda: list(apt_packages("a:" * 150_000))),
            ("blank lines before a date", lambda: slash_date_order("\n" * 300_000)),
        ):
            with self.subTest(label):
                started = time.process_time()
                read()
                self.assertLess(time.process_time() - started, 2)


if __name__ == "__main__":
    unittest.main()

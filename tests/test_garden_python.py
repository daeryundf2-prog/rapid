from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.mobile.vendor import build_vendor_export_manifest_profile
from rapidtriage.core.hash_cache import read_hashed_bytes
from tests.lint_forensic_sources import ROOT, analyze, repository_findings

ALLOWLIST = Path("tests/fixtures/forensic-lint-allowlist.json")
# WHY: the same hash-and-read pair or engine label, whose source text changed when its function was split:
# (rule, function, new digest) -> digest of the evidence expression it replaces.
REWRITTEN = {
    ("split-open", "collect_cloud_csv", "5eb6172fadb80e467a0c"): "0f5b4bcdab751815f079",
    ("split-open", "collect_cloud_json", "fbdeefb57aa86cefe8b0"): "0b464f30e84c5e460f0d",
    ("engine-source", "_extract_e01_native_fallback", "436d2c8f4630bba66db9"): "86cba17dd8dc84afe5cb",
    ("engine-source", "_extract_e01_native_fallback", "7e37e970a78371f3c58c"): "86cba17dd8dc84afe5cb",
    ("engine-source", "_extract_e01_native_fallback", "9a038e044c10b47d60a0"): "86cba17dd8dc84afe5cb",
    ("engine-source", "_extract_e01_native_fallback", "e24a41a4b08a42d955d4"): "86cba17dd8dc84afe5cb",
    ("engine-source", "_extract_e01_native_fallback", "1af7760217438c5ed1ba"): "86cba17dd8dc84afe5cb",
    ("engine-source", "_extract_e01_native_fallback", "b386757473c1d48ec16b"): "86cba17dd8dc84afe5cb",
}


def allowed_counts(entries):
    counts = Counter()
    for site, (count, reason) in entries.items():
        if (
            type(count) is not int
            or count < 1
            or not isinstance(reason, str)
            or not reason.strip()
        ):
            raise ValueError(f"Invalid count or missing reason for {site}")
        counts[site] = count
    return counts


def grown(before, after):
    """Added entries that do not replace the same rule, function and expression gone from another file."""

    def without_path(counts):
        totals = Counter()
        for site, count in counts.items():
            rule, _, scope, digest = site.split("|")
            totals[rule, scope, REWRITTEN.get((rule, scope, digest), digest)] += count
        return totals

    return without_path(after - before) - without_path(before - after)


class ForensicLintTests(unittest.TestCase):
    def test_repository_and_allowlist(self):
        expected = allowed_counts(
            json.loads((ROOT / ALLOWLIST).read_text(encoding="utf-8"))
        )
        findings = list(repository_findings())
        actual = Counter(f.site for f in findings)
        new = actual - expected
        self.assertFalse(
            new,
            "\n".join(
                f"{f.path}:{f.line} {f.rule} ({f.site}): {f.expression}"
                for f in findings
                if f.site in new
            ),
        )
        self.assertFalse(
            expected - actual, f"Remove stale entries: {expected - actual}"
        )
        base = os.environ.get("GARDEN_BASE") or "HEAD"
        if (ROOT / ".git").exists():
            listing = subprocess.check_output(
                ["git", "ls-tree", base, "--", ALLOWLIST.as_posix()], cwd=ROOT
            )
            if listing:
                original = subprocess.check_output(
                    ["git", "show", f"{base}:{ALLOWLIST.as_posix()}"], cwd=ROOT
                )
                self.assertFalse(
                    grown(allowed_counts(json.loads(original)), expected),
                    "Allow-list may only shrink",
                )

    def test_an_entry_may_follow_its_function_to_another_file_but_not_multiply(self):
        old, moved, copy = (f"split-open|rapidtriage/artifacts/{name}.py|collect|abc" for name in "xyz")
        self.assertFalse(grown(Counter({old: 1}), Counter({moved: 1})))
        self.assertTrue(grown(Counter({old: 1}), Counter({old: 1, moved: 1})))
        self.assertTrue(grown(Counter({old: 1}), Counter({moved: 1, copy: 1})))
        self.assertTrue(grown(Counter({old: 1}), Counter({moved.replace("abc", "def"): 1})))

    def test_receipt_sinks_use_the_execution_result(self):
        examples = [
            ('audit["executed"] = status["selected"]', True),
            ('label = options.get("engine")\nreceipt.update(engine=label)', True),
            ('record = dict(native_test_engine=os.environ.get("ENGINE"))', True),
            ("receipt.engine = cfg.engine", True),
            (
                'receipt.setdefault("executed_this_run", row.get("engine_requested"))',
                True,
            ),
            ("configure_parser(engine=settings.engine)", False),
            ('receipt["engine_requested"] = settings.engine', False),
            ('receipt["executed"] = outcome.engine', False),
        ]
        for code, bad in examples:
            with self.subTest(code=code):
                findings = list(analyze("audit.py", code, False))
                self.assertEqual(
                    ["engine-source"] if bad else [], [f.rule for f in findings]
                )

    def test_e01_request_cannot_reuse_the_active_engine_exceptions(self):
        path = "rapidtriage/core/e01/native_extraction.py"
        original = (ROOT / path).read_text(encoding="utf-8")
        selector = 'if extract_engine.get("active") == "rust"'
        self.assertEqual(original.count(selector), 1)
        mutant = original.replace(selector, selector.replace("active", "requested"))
        allowed = allowed_counts(json.loads((ROOT / ALLOWLIST).read_text(encoding="utf-8")))
        self.assertFalse(Counter(f.site for f in analyze(path, original, False)) - allowed)
        violations = Counter(f.site for f in analyze(path, mutant, False)) - allowed
        self.assertEqual(violations.total(), 2)

    def test_engine_fingerprint_follows_aliases_to_their_assignment(self):
        source = 'origin = outcome.engine_status\nlabel = origin["active"]\nalias = label\nreceipt.engine = alias'

        def site(text):
            finding, = analyze("audit.py", text, False)
            return finding.site

        self.assertNotEqual(site(source), site(source.replace("outcome", "request")))
        self.assertEqual(site(source), site(source.replace(" = ", "=")))

    def test_same_path_across_reads_and_helpers(self):
        examples = [
            ("digest = file_hashes(p)\nparse_evidence(p)", True),
            ("alias = p\ndigest = file_hashes(alias)\nparse_evidence(p)", True),
            (
                "def digest(p): return file_hashes(p)\na = digest(p)\nparse_evidence(p)",
                True,
            ),
            ("buf = p.read_bytes()\nsha256(buf)\nparse_evidence(p)", True),
            (
                'with open(p, "rb") as h:\n    file_digest(h, "sha256")\nparse_evidence(p)',
                True,
            ),
            ("sha256(p.read_bytes())\nparse_evidence(p.read_bytes())", True),
            ("a = file_hashes(p)\nparse_evidence(q)", False),
            ("buf = p.read_bytes()\nsha256(buf)\njson.loads(buf)", False),
            ("data, digest = read_hashed_bytes(p)\njson.loads(data)", False),
            ("data, digest = read_hashed_bytes(p)\nparse_evidence(p)", True),
        ]
        for code, bad in examples:
            with self.subTest(code=code):
                found = list(analyze("collector.py", code, True))
                self.assertEqual(bad, any(f.rule == "split-open" for f in found))

    def test_collector_ruff_gate_recognizes_naive_and_aware_times(self):
        source = "from datetime import datetime as D, timezone\nD.now()\nD.fromtimestamp(0)\nD.now(timezone.utc)\n"
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "ruff",
                "check",
                "--isolated",
                "--no-cache",
                "--select",
                "DTZ",
                "--output-format",
                "json",
                "--stdin-filename",
                "collector.py",
                "-",
            ],
            input=source,
            capture_output=True,
            encoding="utf-8",
        )
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertEqual(
            ["DTZ005", "DTZ006"], [item["code"] for item in json.loads(result.stdout)]
        )

    def test_collectors_do_not_use_host_clock_conversions(self):
        for symbol in ("mktime", "localtime"):
            code = f"import time\nstamp = time.{symbol}(value)"
            self.assertEqual(
                ["local-clock"], [f.rule for f in analyze("collector.py", code, True)]
            )
        for call in ("stamp.astimezone()", "stamp.astimezone(tz=None)"):
            self.assertEqual(
                ["local-clock"], [f.rule for f in analyze("collector.py", call, True)]
            )
        self.assertEqual(
            [], list(analyze("collector.py", "stamp.astimezone(timezone.utc)", True))
        )

    def test_sidecar_digest_identifies_the_bytes_parsed_after_path_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            export = Path(tmp) / "sample.csv"
            sidecar = export.with_suffix(".csv.manifest.json")
            first = b'{"parser_version":"first"}'
            second = b'{"parser_version":"other"}'
            sidecar.write_bytes(first)
            original_open = Path.open
            opens = []

            @contextmanager
            def replacing_open(path, *args, **kwargs):
                with original_open(path, *args, **kwargs) as stream:
                    yield stream
                opens.append(path)
                with original_open(path, "wb") as stream:
                    stream.write(second)

            with patch.object(Path, "open", replacing_open):
                profile = build_vendor_export_manifest_profile(
                    export, source_hashes={}, source_tool="", rows=[]
                )
            self.assertEqual(opens, [sidecar])
            self.assertEqual(profile["parser_version"], "first")
            self.assertEqual(
                profile["manifest_sha256"], hashlib.sha256(first).hexdigest()
            )
            self.assertEqual(sidecar.read_bytes(), second)
            self.assertEqual(
                read_hashed_bytes(sidecar, max_bytes=len(second))[0], second
            )
            with self.assertRaisesRegex(ValueError, "byte limit"):
                read_hashed_bytes(sidecar, max_bytes=len(second) - 1)

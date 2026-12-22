import inspect
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows import superfetch
from tests.lint_forensic_sources import analyze, imported_helpers


class SplitOpenTests(unittest.TestCase):
    def test_superfetch_prefix_and_path_digest_are_separate_opens(self):
        findings = analyze(superfetch.__file__, inspect.getsource(superfetch), True)
        self.assertEqual(
            [
                f.expression
                for f in findings
                if f.scope == "superfetch_records" and f.rule == "split-open"
            ],
            ["compute_sha256(path) + superfetch_profile(path, stat_result.st_size)"],
        )

    def test_reader_wrapper_only_pairs_matching_paths(self):
        helper = "def header(item): return read_prefix(item, 8)\n"
        for read, expected in (
            ("header(source)", ["split-open"]),
            ("header(other)", []),
            ("header(item=source)", ["split-open"]),
            ("metadata.header(source)", []),
        ):
            with self.subTest(read=read):
                source = helper + f"{read}\ncompute_sha256(source)"
                self.assertEqual(
                    [f.rule for f in analyze("collector.py", source, True)], expected
                )

    def test_helper_that_both_reads_and_hashes_reports_its_separate_opens_once(self):
        source = """
def profile(path):
    return read_prefix(path, 8), compute_sha256(path)

def collect(path):
    return profile(path)
"""
        self.assertEqual(
            [(f.rule, f.scope) for f in analyze("collector.py", source, True)],
            [("split-open", "profile")],
        )

    def test_prefix_reader_resolves_in_the_callers_scope(self):
        source = """
def header(path):
    return read_prefix(path, 8)

def collect(path):
    def header(path):
        return b"AB"
    def nested():
        return header(path), file_hashes(path)
    return header(path), file_hashes(path)

def other(path):
    return header(path), file_hashes(path)

def local_reader(path):
    def header(item):
        return read_prefix(item, 8)
    return header(item=path), file_hashes(path)

def callback(path, header):
    return header(path), file_hashes(path)

class Collector:
    def header(self, path):
        return b"AB"
    def collect(self, path):
        return header(path), file_hashes(path)
"""
        self.assertCountEqual(
            [(f.scope, f.rule) for f in analyze("collector.py", source, True)],
            [
                ("other", "split-open"),
                ("local_reader", "split-open"),
                ("Collector.collect", "split-open"),
            ],
        )


class SplitCollectorPackageTests(unittest.TestCase):
    def test_a_helper_from_a_sibling_module_still_pairs_the_hash_with_the_second_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp)
            (package / "readers.py").write_text(
                "def header(item): return read_prefix(item, 8)\n"
                "def digest(item): return compute_sha256(item)\n",
                encoding="utf-8",
            )
            source = "from .readers import digest as full, header\ndef collect(path):\n    return header(path), full(path)\n"
            helpers = imported_helpers(package / "collector.py", source)
            self.assertEqual(list(analyze("collector.py", source, True)), [])
            self.assertEqual(
                [(f.rule, f.scope) for f in analyze("collector.py", source, True, helpers)],
                [("split-open", "collect")],
            )

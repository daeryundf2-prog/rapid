import unittest

from tests.lint_forensic_sources import analyze


class SplitOpenTests(unittest.TestCase):
    def test_prefix_and_path_digest_are_separate_opens(self):
        source = (
            "def profile(path, size):\n    with path.open('rb') as handle: return handle.read(size)\n"
            "def records(path):\n    return compute_sha256(path), profile(path, 8)\n"
        )
        findings = analyze("rapidtriage/fixture.py", source, True)
        self.assertEqual(
            [f.expression for f in findings if f.scope == "records" and f.rule == "split-open"],
            ["compute_sha256(path) + profile(path, 8)"],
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

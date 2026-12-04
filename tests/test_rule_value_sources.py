"""Field-specific comparisons against synthetic collector output."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from rapidtriage.artifacts.windows.system import collect_hosts_file
from rapidtriage.artifacts.windows.web_upload import (
    build_upload_candidate,
    load_upload_patterns,
)
from rapidtriage.core.models import ArtifactRecord
from tests.rule_value_reads import compared_values
from tests.rule_value_sources import collector_values
from tests.test_rule_values_exist import unemitted


class RuleValueSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.known = collector_values()

    def accepts(self, field, value, kind=None, reader="text", method=""):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            selector = f"    selector = select(types={{{kind!r}}})\n" if kind else ""
            (root / "probe.py").write_text(
                "class Probe(Rule):\n"
                + selector
                + "    def apply(self, row, ctx):\n"
                + f"        return row.{reader}({field!r}){method} == {value!r}\n",
                encoding="utf-8",
            )
            comparisons = compared_values(root)
        self.assertEqual(len(comparisons), 1)
        return not unemitted(comparisons, self.known)

    def test_record_type_cannot_be_a_redirect_kind(self):
        self.assertFalse(self.accepts("redirect_kind", "hosts-entry"))

    def test_input_hostname_and_its_classification_are_accepted(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            hosts = root / "Windows/System32/drivers/etc/hosts"
            hosts.parent.mkdir(parents=True)
            hosts.write_text("192.0.2.10 generated-host.invalid\n", encoding="utf-8")
            row = next(row for row in collect_hosts_file(root) if row.artifact_type == "hosts-entry")
        self.assertEqual(row.details["host_name"], "generated-host.invalid")
        for key in ("host_name", "redirect_kind"):
            self.assertTrue(self.accepts(key, row.details[key]), key)
        self.assertFalse(self.accepts("redirect_kind", row.details["host_name"]))

    def test_upload_ids_and_categories_from_emitted_rows(self):
        source = ArtifactRecord(
            "probe",
            "browser-history",
            "fixture",
            True,
            {"url": "https://example.invalid/upload"},
        )
        for pattern in load_upload_patterns():
            row = build_upload_candidate(source, pattern, pattern.strength, "POST")
            self.assertEqual(row.details["match_pattern_id"], pattern.id)
            for key in ("match_pattern_id", "category"):
                self.assertTrue(self.accepts(key, row.details[key]), key)

    def test_input_category_and_upload_category_share_a_name(self):
        self.assertTrue(self.accepts("category", "fixture-label", "p2p-transfer"))
        self.assertFalse(self.accepts("category", "fixture-label", "web-upload-candidate"))

    def test_absent_text_and_dynamic_normalization(self):
        self.assertTrue(self.accepts("redirect_kind", ""))
        self.assertFalse(self.accepts("redirect_kind", "", reader="get"))
        self.assertFalse(self.accepts("redirect_kind", "null"))
        self.assertFalse(self.accepts("host_name", "UPPER.invalid", method=".lower()"))

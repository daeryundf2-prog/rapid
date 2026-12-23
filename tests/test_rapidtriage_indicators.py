from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.cli import build_parser, main
from rapidtriage.core import indicator_kernel
from rapidtriage.core.analysis.entities import ENTITY_PATTERNS
from rapidtriage.core.case_db import open_case_database
from rapidtriage.core.indicators import (
    build_indicator_summary,
    build_indicator_ti_enrichment_package,
    build_ioc_ti_trusted_diff,
    ioc_ti_core_accuracy_gates,
    tokens,
)
from rapidtriage.core.indicators.field_policy import (
    EVIDENCE_NAMED_MAPS,
    EVIDENCE_PAYLOAD_MEMBERS,
)
from rapidtriage.core.rules import annotate_artifacts_payload, parse_rule_set, values
from rapidtriage.core.triage_rules import messenger
from tests.test_rapidtriage_rule_engine import sha256_hex
from tests.test_rapidtriage_run import build_run_fixture


class RapidTriageIndicatorsTests(unittest.TestCase):
    def test_fullwidth_punctuation_in_a_url_does_not_drop_later_hits(self) -> None:
        text = "https://first.example：안내문 https://second.example/invoice"
        payload = {"artifacts": [{"details": {"message": text}}]}
        rules = parse_rule_set(Path("rules.json"), '[{"id":"invoice","domain":"second.example"}]')
        with self.subTest(stage="rules"):
            annotate_artifacts_payload(payload, rules)
            self.assertEqual(payload["artifacts"][0]["matched_rules"], ["invoice"])

        with self.subTest(stage="indicators"), tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "messages.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            result = build_indicator_summary({"outputs": {"artifacts_messages": str(path)}})
            self.assertEqual(result["summary"]["rejected_token_counts"]["url:malformed-netloc"], 1)
            self.assertIndicatorPresent(result, "domain", "second.example")
            self.assertIndicatorPresent(result, "url", "https://second.example/invoice")

    def test_a_link_label_is_no_part_of_the_url(self) -> None:
        """Slack writes a link as ``<https://host|label>``. A bare ``|``, as in a font list, is part of the URL."""
        for text, expected in (
            ("see <https://evil.example/x|the plan>, ok", ["https://evil.example/x"]),
            ("<HTTPS://evil.example/x|https://bank.example/>", ["HTTPS://evil.example/x", "https://bank.example/"]),
            ("https://fonts.example/css?family=A|B", ["https://fonts.example/css?family=A|B"]),
            ("< https://a.example/1|2>", ["https://a.example/1|2"]),
            ("<https://|x>", []),
        ):
            for name, pattern in (("indicators", tokens.URL_RE), ("rules", values.URL_RE), ("entities", dict(ENTITY_PATTERNS)["url"]), ("messenger", messenger._URL)):
                with self.subTest(text=text, reader=name):
                    self.assertEqual(pattern.findall(text), expected)

    def test_one_indicator_does_not_fulfil_a_yara_rule_that_needs_every_string(self) -> None:
        text = 'rule %s { strings: $a = "evil.example" $b = "stage two" condition: %s of them }'
        payload = {"artifacts": [{"details": {"message": "https://evil.example/invoice"}}]}
        for quantifier, expected in (("all", None), ("any", ["R"])):
            with self.subTest(quantifier=quantifier), tempfile.TemporaryDirectory() as tmp_dir:
                path = Path(tmp_dir) / "messages.json"
                path.write_text(json.dumps(payload), encoding="utf-8")
                rules = parse_rule_set(Path("r.yar"), text % ("R", quantifier))
                result = build_indicator_summary({"outputs": {"artifacts_messages": str(path)}}, rule_set=rules)
                (domain,) = [row for row in result["indicators"] if row["type"] == "domain"]
                self.assertEqual(domain.get("matched_rules") or None, expected)

    def test_a_domain_rule_without_a_dot_marks_hosts_with_that_label(self) -> None:
        rules = parse_rule_set(Path("r.json"), '[{"id": "R", "domain": "naver"}]')
        payload = {"artifacts": [{"details": {"message": "https://mail.naver.com/x https://navercorp.com/x"}}]}
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "messages.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            result = build_indicator_summary({"outputs": {"artifacts_messages": str(path)}}, rule_set=rules)
        matched = {row["value"]: row.get("matched_rules") or [] for row in result["indicators"] if row["type"] == "domain"}
        self.assertEqual(matched, {"mail.naver.com": ["R"], "navercorp.com": []})

    def test_parser_exposes_indicators_command(self) -> None:
        parser = build_parser()
        commands = parser._subparsers._group_actions[0].choices

        self.assertIn("indicators", commands)
        self.assertIn("--rules", commands["indicators"].format_help())
        self.assertIn("--ti-feed", commands["indicators"].format_help())

    def test_run_writes_indicator_summary_and_cli_matches_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            payload_installer = add_indicator_fixture_content(root)
            rules_path = write_indicator_rule_file(Path(tmp_dir), payload_installer)

            self.assertEqual(
                main(["run", str(root), "--mode", "hacking", "--rules", str(rules_path), "--output-dir", str(output_dir)]),
                0,
            )

            summary = json.loads((output_dir / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
            self.assertIn("indicators", summary["outputs"])
            indicators_path = Path(summary["outputs"]["indicators"])
            self.assertTrue(indicators_path.is_file())

            indicators_payload = json.loads(indicators_path.read_text(encoding="utf-8"))
            self.assertEqual(indicators_payload["command"], "indicators")
            self.assertIndicatorPresent(indicators_payload, "domain", "malicious.example")
            self.assertIndicatorPresent(indicators_payload, "url", "https://malicious.example/login")
            self.assertIndicatorPresent(indicators_payload, "domain", "download.example")
            self.assertIndicatorMatchedRule(indicators_payload, "malicious.example", "credential-url-hit")

            output = Path(tmp_dir) / "indicators-manual.json"
            ti_feed = Path(tmp_dir) / "ti-feed.json"
            ti_feed.write_text(
                json.dumps(
                    {
                        "plugin": {"name": "unit-ti-plugin", "version": "2026.04"},
                        "indicators": [
                            {
                                "type": "domain",
                                "value": "malicious.example",
                                "severity": "high",
                                "source": "unit-feed",
                                "note": "Known credential collection host.",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                main(["indicators", str(output_dir), "--rules", str(rules_path), "--ti-feed", str(ti_feed), "--output", str(output)]),
                0,
            )
            manual_payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertIndicatorMatchedRule(manual_payload, "download.example", "browser-download-ioc")
            self.assertIndicatorEnriched(manual_payload, "malicious.example", "unit-feed")
            self.assertEqual(manual_payload["summary"]["ti_feed_count"], 1)
            self.assertIn("#63", manual_payload["summary"]["commercial_gap_ids"])
            self.assertIn("#63", manual_payload["ti_enrichment_assessment"]["commercial_gap_ids"])
            self.assertEqual(manual_payload["core_accuracy_gates"][0]["gap_id"], "#63")
            self.assertIn("offline feed provenance", manual_payload["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("local-only/no-external-call warning", manual_payload["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("ioc-ti enrichment manifest", manual_payload["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("indicator row hashes", manual_payload["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("feed manifest hashes", manual_payload["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("ioc-ti report-grade validation plan", manual_payload["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("ioc-ti report-grade ready slots", manual_payload["core_accuracy_gates"][0]["satisfied_checks"])
            enrichment_manifest = manual_payload["ioc_ti_enrichment_manifest"]
            self.assertEqual(enrichment_manifest["manifest_version"], "ioc-ti-enrichment-manifest-v1")
            self.assertEqual(manual_payload["ioc_ti_enrichment_manifest_hash"], enrichment_manifest["manifest_hash"])
            self.assertGreaterEqual(enrichment_manifest["indicator_row_hash_count"], 1)
            self.assertEqual(enrichment_manifest["feed_manifest_hash_count"], 1)
            ioc_ti_plan = manual_payload["ioc_ti_report_grade_validation_plan"]
            self.assertEqual(ioc_ti_plan["profile_version"], "ioc-ti-report-grade-validation-plan-v1")
            self.assertEqual(ioc_ti_plan["item_number"], 63)
            self.assertEqual(ioc_ti_plan["gap_id"], "#63")
            self.assertEqual(ioc_ti_plan["plan_context"], "indicator-summary")
            self.assertEqual(ioc_ti_plan["ioc_ti_enrichment_manifest_sha256"], enrichment_manifest["manifest_hash"])
            self.assertEqual(ioc_ti_plan["validation_plan_sha256"], manual_payload["ioc_ti_report_grade_validation_plan_hash"])
            self.assertEqual(manual_payload["report_grade_ready_slot_count"], 6)
            self.assertEqual(manual_payload["report_grade_blocking_slot_count"], 6)
            self.assertEqual(ioc_ti_plan["ready_slot_count"], 6)
            self.assertEqual(ioc_ti_plan["blocking_slot_count"], 6)
            self.assertEqual(ioc_ti_plan["validation_status"], "report-validation-blocked")
            self.assertFalse(ioc_ti_plan["commercial_grade"])
            ioc_ti_slots = {slot["slot_id"]: slot for slot in ioc_ti_plan["validation_slots"]}
            self.assertEqual(ioc_ti_slots["ioc-ti-local-only-boundary-recorded"]["status"], "complete")
            self.assertEqual(ioc_ti_slots["ioc-ti-feed-provenance-recorded"]["status"], "complete")
            self.assertEqual(ioc_ti_slots["ioc-ti-feed-manifest-hashes"]["status"], "complete")
            self.assertEqual(ioc_ti_slots["ioc-ti-trusted-enrichment-diff"]["status"], "external-required")
            self.assertIn("signed-ti-feed-package-required", ioc_ti_plan["blockers"])
            self.assertIn("trusted-ioc-ti-enrichment-diff-required", ioc_ti_plan["blockers"])
            ioc_uplift = manual_payload["commercial_uplift_evidence"]
            self.assertEqual(ioc_uplift["batch_id"], "commercial-uplift-061-065")
            self.assertEqual(ioc_uplift["item_numbers"], [63])
            self.assertIn("offline feed provenance", ioc_uplift["passed_validation_check_ids"])
            self.assertIn("trusted-ioc-ti-enrichment-diff-missing", ioc_uplift["failed_validation_check_ids"])
            self.assertFalse(ioc_uplift["large_data_controls"]["external_ti_api_calls"])
            self.assertEqual(
                ioc_uplift["large_data_controls"]["ioc_ti_enrichment_manifest_hash"],
                enrichment_manifest["manifest_hash"],
            )
            self.assertEqual(
                ioc_uplift["large_data_controls"]["ioc_ti_report_grade_validation_plan_hash"],
                ioc_ti_plan["validation_plan_sha256"],
            )
            self.assertEqual(ioc_uplift["large_data_controls"]["ioc_ti_report_grade_ready_slot_count"], 6)
            self.assertEqual(ioc_uplift["large_data_controls"]["ioc_ti_report_grade_blocking_slot_count"], 6)
            self.assertGreaterEqual(ioc_uplift["large_data_controls"]["indicator_row_hash_count"], 1)
            self.assertEqual(
                ioc_uplift["reportability_decision"]["decision"],
                "do-not-report-ioc-enrichment-as-live-ti-verdict",
            )
            self.assertEqual(ioc_uplift["reportability_decision"]["allowed_use"], "offline-ioc-ti-triage-pivot")
            self.assertEqual(
                ioc_uplift["reportability_decision"]["ioc_ti_report_grade_validation_plan_hash"],
                ioc_ti_plan["validation_plan_sha256"],
            )
            self.assertFalse(manual_payload["indicator_native_capabilities"]["external_ti_api_calls"])
            self.assertEqual(manual_payload["ti_feed_sources"][0]["name"], "unit-ti-plugin")
            self.assertEqual(manual_payload["ti_feed_sources"][0]["version"], "2026.04")
            self.assertEqual(manual_payload["ti_feed_sources"][0]["size_bytes"], ti_feed.stat().st_size)
            self.assertEqual(len(manual_payload["ti_feed_sources"][0]["sha256"]), 64)
            self.assertIn("#63", manual_payload["ti_feed_sources"][0]["commercial_gap_ids"])
            self.assertEqual(
                manual_payload["ti_feed_sources"][0]["ti_feed_manifest"]["manifest_version"],
                "ioc-ti-feed-manifest-v1",
            )
            self.assertEqual(
                manual_payload["ti_feed_sources"][0]["ti_feed_manifest_hash"],
                manual_payload["ti_feed_sources"][0]["ti_feed_manifest"]["manifest_hash"],
            )
            self.assertGreaterEqual(manual_payload["ti_feed_sources"][0]["ti_feed_manifest"]["feed_row_hash_count"], 1)
            self.assertGreaterEqual(manual_payload["summary"]["indicator_count"], 3)
            self.assertGreaterEqual(manual_payload["summary"]["ioc_scanner_hit_count"], 3)
            self.assertGreaterEqual(manual_payload["summary"]["ioc_scanner_rule_count"], 2)
            self.assertGreaterEqual(manual_payload["summary"]["enriched_indicator_count"], 1)
            self.assertTrue(manual_payload["indicator_native_capabilities"]["rule_based_ioc_scanner"])
            self.assertTrue(manual_payload["indicator_native_capabilities"]["bounded_file_content_keyword_scanning"])
            self.assertTrue(manual_payload["indicator_native_capabilities"]["yara_string_rule_import"])
            self.assertFalse(manual_payload["indicator_native_capabilities"]["yara_compatible_full_grammar"])
            self.assertIocScannerHit(manual_payload, "credential-url-hit", "domain", "malicious.example")
            self.assertIocScannerHit(manual_payload, "payload-sha256", "hash", sha256_hex(payload_installer))
            self.assertEqual(manual_payload["ioc_scanner_manifest"]["manifest_version"], "ioc-scanner-manifest-v1")
            self.assertEqual(
                manual_payload["ioc_scanner_manifest_hash"],
                manual_payload["ioc_scanner_manifest"]["manifest_hash"],
            )
            self.assertIn("native-yara-full-grammar-engine", manual_payload["ioc_scanner_manifest"]["blockers"])
            enriched_indicator = next(item for item in manual_payload["indicators"] if item.get("ti_enrichment"))
            self.assertEqual(enriched_indicator["ioc_ti_indicator_manifest"]["manifest_version"], "ioc-ti-indicator-manifest-v1")
            self.assertEqual(
                enriched_indicator["ioc_ti_indicator_manifest_hash"],
                enriched_indicator["ioc_ti_indicator_manifest"]["manifest_hash"],
            )
            self.assertEqual(enriched_indicator["indicator_row_hash"], enriched_indicator["ioc_ti_indicator_manifest"]["indicator_row_hash"])
            enrichment_package = build_indicator_ti_enrichment_package(
                manual_payload,
                ti_feeds=[ti_feed],
                include_unmatched=False,
                limit=10,
            )
            self.assertEqual(enrichment_package["command"], "indicator-ti-enrichment")
            self.assertEqual(enrichment_package["profile_version"], "ioc-ti-enrichment-review-package-v1")
            self.assertTrue(enrichment_package["local_only"])
            self.assertTrue(enrichment_package["no_external_calls"])
            self.assertEqual(enrichment_package["summary"]["ti_feed_count"], 1)
            self.assertGreaterEqual(enrichment_package["summary"]["matched_indicator_count"], 1)
            self.assertEqual(enrichment_package["core_accuracy_gates"][0]["gap_id"], "#63")
            self.assertIn("offline feed provenance", enrichment_package["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertIn("ioc-ti enrichment manifest", enrichment_package["core_accuracy_gates"][0]["satisfied_checks"])
            self.assertEqual(
                enrichment_package["ioc_ti_enrichment_manifest_hash"],
                enrichment_package["ioc_ti_enrichment_manifest"]["manifest_hash"],
            )
            package_plan = enrichment_package["ioc_ti_report_grade_validation_plan"]
            self.assertEqual(package_plan["profile_version"], "ioc-ti-report-grade-validation-plan-v1")
            self.assertEqual(package_plan["plan_context"], "api-review-package")
            self.assertEqual(package_plan["ioc_ti_enrichment_manifest_sha256"], enrichment_package["ioc_ti_enrichment_manifest_hash"])
            self.assertEqual(
                enrichment_package["ioc_ti_report_grade_validation_plan_hash"],
                package_plan["validation_plan_sha256"],
            )
            self.assertEqual(enrichment_package["report_grade_ready_slot_count"], 6)
            self.assertEqual(enrichment_package["report_grade_blocking_slot_count"], 6)
            self.assertEqual(
                enrichment_package["reportability_decision"]["allowed_use"],
                "offline-ioc-ti-triage-pivot",
            )
            self.assertEqual(
                enrichment_package["reportability_decision"]["ioc_ti_report_grade_validation_plan_hash"],
                package_plan["validation_plan_sha256"],
            )
            self.assertTrue(
                any(item.get("ti_review_status") == "feed-match-review-required" for item in enrichment_package["indicators"])
            )
            trusted_diff = build_ioc_ti_trusted_diff(manual_payload["indicators"], manual_payload["indicators"])
            trusted_gates = ioc_ti_core_accuracy_gates(
                indicators=manual_payload["indicators"],
                ti_feed_sources=manual_payload["ti_feed_sources"],
                trusted_diff=trusted_diff,
            )
            self.assertEqual(trusted_diff["status"], "pass")
            self.assertIn("trusted IOC/TI enrichment diff pass", trusted_gates[0]["satisfied_checks"])

            search_output = Path(tmp_dir) / "search.json"
            self.assertEqual(
                main(["search", str(output_dir), "-k", "malicious.example", "--no-ocr", "--output", str(search_output)]),
                0,
            )
            search_payload = json.loads(search_output.read_text(encoding="utf-8"))
            self.assertTrue(
                any(match["source"] == "indicators" for match in search_payload["matches"]),
                "unified search should include indicator pivot hits",
            )
            scanner_search_output = Path(tmp_dir) / "scanner-search.json"
            self.assertEqual(
                main(["search", str(output_dir), "-k", "payload-sha256", "--no-ocr", "--output", str(scanner_search_output)]),
                0,
            )
            scanner_search_payload = json.loads(scanner_search_output.read_text(encoding="utf-8"))
            self.assertTrue(
                any(match["source"] == "indicators" and match["kind"] == "ioc-scanner-hit" for match in scanner_search_payload["matches"]),
                "unified search should include local IOC scanner hits",
            )

            database = open_case_database(Path(tmp_dir) / "case.db")
            import_payload = database.import_run_output(output_dir, case_id="CASE-IOC", case_name="IOC Case")
            self.assertGreaterEqual(import_payload["summary"]["indicator_count"], 3)
            case_search = database.search_case(
                case_id="CASE-IOC",
                keywords=["malicious.example"],
                sources=["indicators"],
            )
            self.assertGreaterEqual(case_search["summary"]["match_count"], 1)
            self.assertTrue(all(match["source"] == "indicators" for match in case_search["matches"]))
            case_scanner_search = database.search_case(
                case_id="CASE-IOC",
                keywords=["payload-sha256"],
                sources=["indicators"],
            )
            self.assertGreaterEqual(case_scanner_search["summary"]["match_count"], 1)

    def test_yara_lite_string_rules_feed_ioc_scanner_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_run_fixture(root)
            add_indicator_fixture_content(root)
            yara_rules = Path(tmp_dir) / "case-iocs.yar"
            yara_rules.write_text(
                """
rule CredentialLeak {
  meta:
    description = "Credential collection domain"
  strings:
    $domain = "malicious.example" nocase ascii
    $phrase = "credential password" nocase ascii
  condition:
    any of them
}
""".strip()
                + "\n",
                encoding="utf-8",
            )

            self.assertEqual(
                main(["run", str(root), "--mode", "hacking", "--rules", str(yara_rules), "--output-dir", str(output_dir)]),
                0,
            )
            output = Path(tmp_dir) / "indicators-yara.json"
            self.assertEqual(
                main(["indicators", str(output_dir), "--rules", str(yara_rules), "--output", str(output)]),
                0,
            )

            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertTrue(payload["indicator_native_capabilities"]["yara_string_rule_import"])
            self.assertFalse(payload["indicator_native_capabilities"]["native_yara_engine_integration"])
            self.assertEqual(payload["ioc_scanner_manifest"]["rule_set_format"], "yara-lite")
            self.assertTrue(payload["ioc_scanner_manifest"]["yara_string_rule_import"])
            self.assertGreaterEqual(payload["ioc_scanner_manifest"]["rule_set_rule_count"], 2)
            self.assertIn("native-yara-full-grammar-engine", payload["ioc_scanner_manifest"]["blockers"])
            self.assertIocScannerHit(payload, "CredentialLeak", "domain", "malicious.example")

    def assertIndicatorPresent(self, payload: dict[str, object], indicator_type: str, value: str) -> None:
        for indicator in payload["indicators"]:
            if indicator["type"] == indicator_type and indicator["value"] == value:
                return
        self.fail(f"expected indicator {indicator_type}:{value}")

    def assertIndicatorMatchedRule(self, payload: dict[str, object], value: str, rule_id: str) -> None:
        for indicator in payload["indicators"]:
            if indicator["value"] == value and rule_id in indicator.get("matched_rules", []):
                return
        self.fail(f"expected indicator {value!r} to match rule {rule_id!r}")

    def assertIndicatorEnriched(self, payload: dict[str, object], value: str, source: str) -> None:
        for indicator in payload["indicators"]:
            enrichment = indicator.get("ti_enrichment")
            if indicator["value"] == value and isinstance(enrichment, dict) and enrichment.get("source") == source:
                self.assertEqual(enrichment.get("feed_name"), "unit-ti-plugin")
                self.assertEqual(enrichment.get("feed_version"), "2026.04")
                self.assertIn(enrichment.get("matched_on"), {"exact", "url-host-domain"})
                self.assertIn("#63", indicator["commercial_gap_ids"])
                self.assertIn("#63", enrichment["commercial_gap_ids"])
                self.assertEqual(enrichment["validation_status"], "analyst-feed-provenance-review-required")
                return
        self.fail(f"expected indicator {value!r} to be enriched by {source!r}")

    def assertIocScannerHit(self, payload: dict[str, object], rule_id: str, hit_type: str, value: str) -> None:
        for hit in payload["ioc_scanner_hits"]:
            if hit["rule_id"] == rule_id and hit["type"] == hit_type and hit["value"] == value:
                self.assertGreaterEqual(hit["count"], 1)
                self.assertTrue(hit["sources"])
                self.assertEqual(hit["source_viewer_locator"]["viewer"], "ioc-scanner-source-review")
                return
        self.fail(f"expected IOC scanner hit {rule_id}:{hit_type}:{value}")


def add_indicator_fixture_content(root: Path) -> Path:
    downloads_dir = root / "Users" / "alice" / "Downloads"
    payload_installer = downloads_dir / "payload-installer.exe"
    docs_dir = root / "Users" / "alice" / "Documents"
    credential_note = docs_dir / "credential-note.txt"
    credential_note.write_text(
        "credential password reset evidence https://malicious.example/login",
        encoding="utf-8",
    )
    return payload_installer


# WHY: top-level members of the three scanned output schemas that the tool writes about its own work; none is evidence.
TOOL_PAYLOAD_MEMBERS = {
    "artifacts": {
        "artifact_record_contract", "artifacts_preview", "collector_options", "command", "decoder_history", "generated_at",
        "incremental_delta", "kind", "media_scan_builds", "parser_errors", "provider", "record_count", "records_file",
        "records_format", "records_path", "reused_decoder_history", "root", "rule_set", "stage_reuse", "summary",
    },
    "files": {
        "command", "core_accuracy_gates", "duplicate_content_manifest", "duplicate_detection_assessment",
        "file_exclusions", "file_signature_profile", "filters", "generated_at", "hash_cache_assessment",
        "hash_cache_manifest", "known_good_suppression_profile", "plan_reason", "plan_status", "root", "rule_set",
        "scan_scope_root", "stage_reuse", "summary", "time_provenance",
    },
    "docs": {
        "command", "generated_at", "index", "manifest", "plan_reason", "plan_status", "root", "rule_set",
        "scan_scope_root", "stage_reuse", "summary",
    },
}
# WHY: members that repeat evidence rows or rule values already read elsewhere, or files hidden by the known-good feed.
REPEATED_PAYLOAD_MEMBERS = {
    "artifacts": {"ioc_hits", "matched_rules"},
    "files": {
        "duplicate_content_groups", "fuzzy_text_duplicate_groups", "ioc_hits", "known_good_suppressed_candidates",
        "matched_rules", "signature_mismatch_candidates",
    },
    "docs": {"ioc_hits", "matched_rules"},
}


class IndicatorPayloadHeadTests(unittest.TestCase):
    """``docs/rapidtriage-output-schemas.md``, *indicators.json*: only evidence-derived fields are scanned."""

    def collect(self, name: str, payload: dict[str, object]) -> dict[str, dict[tuple[str, str], list[str]]]:
        """``(type, value) -> source pointers`` of each way an output is read."""
        rows = payload.get("artifacts", [])
        found = {}
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "output.json"
            modes = [("memory", payload, "0"), ("stream", payload, "0")]
            if name.startswith("artifacts_"):
                path.with_suffix(".jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
                split = {**payload, "artifacts": [], "records_file": "output.jsonl"}
                modes.append(("jsonl", split, "0"))
                if indicator_kernel.worker_path():
                    modes.append(("rust", split, "1"))
            for mode, body, switch in modes:
                path.write_text(json.dumps(body), encoding="utf-8")
                with mock.patch.dict(os.environ, {"RAPIDTRIAGE_RUST_INDICATORS": switch}):
                    result = build_indicator_summary(
                        {"outputs": {name: str(path)}}, streamed_outputs={name} if mode == "stream" else (), max_indicators=None
                    )
                found[mode] = {
                    (row["type"], row["value"]): sorted(source["pointer"] for source in row["sources"])
                    for row in result["indicators"]
                }
        return found

    def test_the_digests_of_the_run_itself_are_no_indicators_and_evidence_hashes_stay(self) -> None:
        """Two builds with different options over one evidence row give one list, also when a digest equals an evidence hash."""
        amcache, message = "0123456789abcdef0123456789abcdef01234567", "89abcdef" * 8
        row = {
            "artifact_type": "amcache-entry",
            "path": "/ev/Amcache.hve",
            "details": {"sha1": amcache, "values": {"SHA1": amcache}, "message": f"drop sha256={message} from https://evil.example/a"},
        }
        shared = {"details": {"sha256": "13579bdf" * 8}}
        expected = {
            ("sha1", amcache): ["/artifacts/0/details/sha1", "/artifacts/0/details/values/SHA1"],
            ("sha256", message): ["/artifacts/0/details/message"],
            ("sha256", "13579bdf" * 8): ["/artifact_type_profiles/amcache-entry/details/sha256"],
            ("url", "https://evil.example/a"): ["/artifacts/0/details/message"],
            ("domain", "evil.example"): ["/artifacts/0/details/message"],
        }
        for build in ("fedcba98" * 8, "76543210" * 8, message):
            payload = {
                "command": "artifacts",
                "stage_reuse": {"options": build, "evidence_identity": build},
                "media_scan_builds": {"artifact-0123456789abcdef01234567": build},
                "decoder_history": [{"executed": "rust", "build": build}],
                "collector_options": {"feed": "https://feed.example/list"},
                "artifact_type_profiles": {"amcache-entry": shared},
                "artifacts": [row],
            }
            for mode, found in self.collect("artifacts_windows-execution", payload).items():
                with self.subTest(build=build[:8], mode=mode):
                    self.assertEqual(found, expected)

    def test_every_member_of_the_output_schemas_is_evidence_or_tool(self) -> None:
        """A new top-level member must be put in one of the lists, so that it can neither leak nor be lost unseen."""
        planted = {"/ev/a": {"details": {"sha256": "89abcdef" * 8, "note": "https://evil.example/a"}, "options": "89abcdef" * 8}}
        schemas = Path(__file__).resolve().parents[1] / "rapidtriage" / "schemas"
        for name, tool in TOOL_PAYLOAD_MEMBERS.items():
            members = set(json.loads((schemas / f"{name}.schema.json").read_text(encoding="utf-8"))["properties"])
            repeated = REPEATED_PAYLOAD_MEMBERS[name]
            with self.subTest(schema=name):
                self.assertEqual(members - tool - repeated, members & EVIDENCE_PAYLOAD_MEMBERS)
                self.assertFalse((tool | repeated) - members)
            for member in sorted(members - {"records_file", "records_path"}):
                value = [planted["/ev/a"]] if member in {"artifacts", "ioc_hits"} else planted
                for mode, found in self.collect("artifacts_x" if name == "artifacts" else name, {member: value}).items():
                    with self.subTest(schema=name, member=member, mode=mode):
                        self.assertEqual(bool(found), member in EVIDENCE_PAYLOAD_MEMBERS)

    def test_shared_values_of_a_source_file_named_like_a_tool_field_are_read(self) -> None:
        """The keys of ``contexts`` are evidence paths: ``/ev/site_manifest`` is a file, not a manifest of the tool."""
        contexts = {f"/ev/{name}": {"details": {"url": f"https://{index}.example/a"}} for index, name in enumerate(("site_manifest", "old_profile", "log"))}
        payload = {"artifacts": [], "artifact_type_profiles": {"browser-history": {"contexts": contexts}}}
        for mode, found in self.collect("artifacts_browser", payload).items():
            with self.subTest(mode=mode):
                self.assertEqual({value for kind, value in found if kind == "url"}, {f"https://{index}.example/a" for index in range(3)})

    def test_a_labelled_hash_in_evidence_text_is_an_indicator_in_every_text_field(self) -> None:
        """The same document: hash tokens count "when labelled (``SHA1=``)", so also in a mail body or document preview."""
        sha1, sha256 = "0123456789abcdef0123456789abcdef01234567", "89abcdef" * 8
        text = f"drop SHA1={sha1.upper()} and SHA-256 : {sha256}"
        payloads = {
            "docs": {"results": [{"preview": text}]},
            "artifacts_email": {"artifacts": [{"details": {field: text}} for field in ("body_preview", "raw_preview", "title", "message")]},
        }
        for name, payload in payloads.items():
            for mode, found in self.collect(name, payload).items():
                with self.subTest(output=name, mode=mode):
                    self.assertEqual(set(found), {("sha1", sha1), ("sha256", sha256)})
                    self.assertTrue(all(len(pointers) == len(next(iter(payload.values()))) for pointers in found.values()))

    def test_an_unlabelled_hash_in_a_name_field_is_no_indicator(self) -> None:
        """A cache file named after a hash, or a hash the tool computed over a source file, is not a hash found in evidence."""
        digest = "89abcdef" * 8
        details = {"file_name": digest, "cache_key": digest, "body_preview": f"see {digest}", "row_hash": f"sha256={digest}",
                   "source_hashes": {"sha256": digest}, "source_hashes_by_file": {"/ev/a": f"sha256={digest}"}}
        for mode, found in self.collect("artifacts_x", {"artifacts": [{"details": details}]}).items():
            with self.subTest(mode=mode):
                self.assertEqual(found, {})

    def test_evidence_named_like_a_tool_field_is_read_where_the_evidence_names_the_members(self) -> None:
        """A registry value ``output`` or an exported column ``install_hash`` is evidence; ``/details/output`` is a tool path."""
        digest = "89abcdef" * 8
        members = {
            "output": "https://a.example/", "root": "https://b.example/", "index": {"text": "https://c.example/"},
            "site_manifest": [{"text": "https://d.example/"}], "install_hash": digest,
        }
        expected = {"a.example", "b.example", "c.example", "d.example", digest}
        for name in sorted(EVIDENCE_NAMED_MAPS):
            for mode, found in self.collect("artifacts_x", {"artifacts": [{"details": {name: members}}]}).items():
                with self.subTest(map=name, mode=mode):
                    self.assertEqual({value for kind, value in found if kind in {"domain", "sha256"}}, expected)
        for details in (members, {"values": [members]}, {"values": {"blob": members}}):
            for mode, found in self.collect("artifacts_x", {"artifacts": [{"details": details}]}).items():
                with self.subTest(tool_fields=list(details), mode=mode):
                    self.assertEqual(found, {})

    def test_the_rows_of_a_manifest_are_read_without_the_head_of_each_provider(self) -> None:
        """``rapidtriage/schemas/manifest.schema.json``: ``providers`` holds one payload with its own rows per provider."""
        provider = {"provider": {"note": "https://tool.example/a"}, "stage_reuse": {"options": "89abcdef" * 8},
                    "artifacts": [{"details": {"url": "https://evil.example/a"}}]}
        for mode, found in self.collect("artifacts_manifest", {"platform": "https://tool.example/b", "providers": [provider]}).items():
            with self.subTest(mode=mode):
                self.assertEqual({value for _, value in found}, {"https://evil.example/a", "evil.example"})

    def test_a_rule_value_is_no_indicator_in_the_streamed_reader_either(self) -> None:
        """``ioc_hits`` hold values of the analyst's rules; they are scanner hits, in memory as in a stream."""
        hit = {"rule_id": "r", "type": "url", "value": "https://rule.example/a", "count": 1}
        for mode, found in self.collect("artifacts_x", {"artifacts": [{"details": {"note": "x"}, "ioc_hits": [hit]}]}).items():
            with self.subTest(mode=mode):
                self.assertEqual(found, {})


def write_indicator_rule_file(directory: Path, payload_installer: Path) -> Path:
    rule_payload = {
        "rules": [
            {
                "id": "credential-url-hit",
                "description": "Match credential-themed document hits and IOC strings.",
                "keyword": ["credential", "password"],
                "domain": ["malicious.example"],
                "url": ["https://malicious.example/login"],
            },
            {
                "id": "browser-download-ioc",
                "description": "Match browser download artifacts with IOC domains and URLs.",
                "artifact": ["browser-history-downloads"],
                "domain": ["download.example"],
                "url": ["https://download.example/tools/installer.exe"],
            },
            {
                "id": "payload-sha256",
                "description": "Match payload hash.",
                "hash": [sha256_hex(payload_installer)],
            },
        ]
    }
    rules_path = directory / "rapidtriage-indicator-rules.json"
    rules_path.write_text(json.dumps(rule_payload, indent=2), encoding="utf-8")
    return rules_path


if __name__ == "__main__":
    unittest.main()

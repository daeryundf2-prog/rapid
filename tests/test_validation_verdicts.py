"""Release-validation helpers must not pass wrong or damaged results (scripts/trusted-diff.py, normalize-trusted-export.py, build-evidence-bundle.py).

Expected verdicts come from docs/validation/known-answer-corpus/trusted-tool-diff-protocol.md
("Diff Categories", "Pass/Fail Rule") and truth-manifest-schema-v1.md ("Verification Rules").
"""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path

from rapidtriage.validation.evidence_bundle import build_bundle_manifest
from rapidtriage.validation.known_answer_files import run_file_checks
from rapidtriage.validation.known_answer_schema import validate_schema_document
from rapidtriage.validation.known_answer_schema_builtin import validate_with_builtin
from rapidtriage.validation.normalizers import NormalizerResult, normalize_export
from rapidtriage.validation.observed_results import load_observed_results
from rapidtriage.validation.trusted_diff import compare
from rapidtriage.validation.trusted_diff_result import TrustedDiffResult
from rapidtriage.validation.truth_manifest import load_truth_manifest
from tests.trusted_diff_helpers import MANIFEST, RAPID_RESULTS, TRUSTED_RESULTS

# WHY: FIPS 180-4 example: SHA-256("abc").
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
ITEM_COUNT = 2
Change = Callable[[dict], None]


def _nothing(_item: dict) -> None:
    return None


def _set(**values: object) -> Change:
    return lambda item: item.update(values)


class _TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)

    def write(self, name: str, document: object) -> Path:
        path = self.dir / name
        path.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
        return path


def _tier0() -> tuple[dict, dict, dict]:
    """Manifest, Rapid results and trusted results of the first two tier-0 items."""
    manifest, ours, theirs = (json.loads(path.read_text(encoding="utf-8")) for path in (MANIFEST, RAPID_RESULTS, TRUSTED_RESULTS))
    for document, key in ((manifest, "expected_items"), (ours, "items"), (theirs, "items")):
        document[key] = document[key][:ITEM_COUNT]
    return manifest, ours, theirs


class TrustedDiffVerdictTests(_TempCase):
    """One of two tier-0 items is changed; the other always matches."""

    def diff(self, *, expected: Change = _nothing, rapid: Change = _nothing, trusted: Change = _nothing) -> TrustedDiffResult:
        manifest, ours, theirs = _tier0()
        expected(manifest["expected_items"][0])
        rapid(ours["items"][0])
        trusted(theirs["items"][0])
        return compare(self.write("m.json", manifest), self.write("r.json", ours), self.write("t.json", theirs))

    def assert_verdict(self, result: TrustedDiffResult, status: str, category: str) -> None:
        self.assertEqual(result.document["errors"], [])
        changed = [diff["category"] for diff in result.document["diffs"] if diff["category"] != "MATCH"]
        self.assertEqual((result.status, result.ok, changed), (status, status == "PASS", [category]))
        counts = result.document["counts"]
        self.assertEqual((counts["total"], counts["match"]), (ITEM_COUNT, ITEM_COUNT - 1))
        self.assertEqual(counts["critical"], 0 if status == "PASS" else 1)

    def test_both_tools_agreeing_against_the_manifest_is_a_failure(self) -> None:
        """Truth manifest "must_recover_byte_exact": two equal wrong answers are still wrong."""
        for name, change, category in (
            ("sha256", _set(sha256="f" * 64), "HASH_MISMATCH"),
            ("size", _set(size_bytes=1), "METADATA_MISMATCH"),
            ("mode", _set(recovery_mode="carve"), "METADATA_MISMATCH"),
            ("status", _set(observed_status="partial"), "METADATA_MISMATCH"),
        ):
            with self.subTest(name):
                self.assert_verdict(self.diff(rapid=change, trusted=change), "FAIL", category)

    ONE_SIDED = (
        ("sha256", _set(sha256="f" * 64), "HASH_MISMATCH"),
        ("size", _set(size_bytes=1), "METADATA_MISMATCH"),
        ("mode", _set(recovery_mode="carve"), "METADATA_MISMATCH"),
        ("status", _set(observed_status="error"), "METADATA_MISMATCH"),
        ("item", _set(item_id="other"), "METADATA_MISMATCH"),
    )

    def test_a_wrong_rapid_value_is_a_failure(self) -> None:
        for name, change, category in self.ONE_SIDED:
            with self.subTest(name):
                self.assert_verdict(self.diff(rapid=change), "FAIL", category)

    def test_a_reference_that_misses_the_truth_is_a_failure(self) -> None:
        for name, change, category in self.ONE_SIDED:
            with self.subTest(name):
                self.assert_verdict(self.diff(trusted=change), "FAIL", category)

    def test_hash_case_is_not_a_difference(self) -> None:
        """The schemas accept ``[A-Fa-f0-9]{64}``: upper and lower case digits are one digest."""

        def upper(item: dict) -> None:
            item["sha256"] = item["sha256"].upper()

        partial = _set(observed_status="partial")

        def upper_partial(item: dict) -> None:
            partial(item)
            upper(item)

        for name, change in (
            ("trusted", {"trusted": upper}),
            ("rapid", {"rapid": upper}),
            ("manifest", {"expected": upper}),
            ("tools only", {"expected": self.PARTIAL_TRUTH, "rapid": partial, "trusted": upper_partial}),
        ):
            with self.subTest(name):
                result = self.diff(**change)
                self.assertEqual((result.status, result.document["counts"]["match"]), ("PASS", ITEM_COUNT))

    def test_a_size_written_as_an_integral_float_is_compared(self) -> None:
        """JSON Schema: ``100.0`` is an integer, so the schemas accept it as a size."""

        def partial(size: float) -> Change:
            return _set(observed_status="partial", sha256=None, size_bytes=size)

        for ours, theirs, status in ((100.0, 200.0, "FAIL"), (100, 200.0, "FAIL"), (100.0, 100, "PASS")):
            with self.subTest(ours=ours, theirs=theirs):
                self.assertEqual(self.diff(expected=self.PARTIAL_TRUTH, rapid=partial(ours), trusted=partial(theirs)).status, status)

    def test_both_schema_engines_read_an_integral_float_as_an_integer(self) -> None:
        for value, valid in ((100, True), (100.0, True), (100.5, False), (True, False), ("100", False)):
            for engine in (validate_schema_document, validate_with_builtin):
                with self.subTest(value=value, engine=engine.__name__):
                    self.assertEqual(engine(value, {"type": "integer"}) == [], valid)

    def test_a_path_only_one_tool_lists_fails_and_names_the_tool(self) -> None:
        """RAPID_ONLY is a possible false positive, TRUSTED_ONLY a possible false negative; both block."""
        manifest, ours, theirs = _tier0()
        extra = {**ours["items"][0], "item_id": "extra", "normalized_path": "extra/new.txt"}
        dropped = ours["items"][0]["normalized_path"]
        for name, rapid_items, trusted_items, category, path in (
            ("rapid misses", ours["items"][1:], theirs["items"], "TRUSTED_ONLY", dropped),
            ("trusted misses", ours["items"], theirs["items"][1:], "RAPID_ONLY", dropped),
            ("rapid adds", [*ours["items"], extra], theirs["items"], "RAPID_ONLY", "extra/new.txt"),
            ("both add", [*ours["items"], extra], [*theirs["items"], extra], "METADATA_MISMATCH", "extra/new.txt"),
        ):
            with self.subTest(name):
                result = compare(
                    self.write("m.json", manifest),
                    self.write("r.json", {**ours, "items": rapid_items}),
                    self.write("t.json", {**theirs, "items": trusted_items}),
                )
                changed = [(d["category"], d["normalized_path"], d["severity"]) for d in result.document["diffs"] if d["category"] != "MATCH"]
                self.assertEqual((result.status, changed), ("FAIL", [(category, path, "critical")]))

    def test_expected_nonrecovery_passes_only_when_both_tools_report_it(self) -> None:
        """EXPECTED_UNSUPPORTED / EXPECTED_UNRECOVERABLE / EXPECTED_INCONCLUSIVE of the protocol's category table."""
        empty = {"size_bytes": None, "sha256": None, "recovery_mode": "none"}
        for recovery, item_status, observed, category in (
            ("expected_unsupported", "unsupported", "unsupported", "EXPECTED_UNSUPPORTED"),
            ("must_not_recover", "deleted_unrecoverable", "not_found", "EXPECTED_UNRECOVERABLE"),
            ("expected_inconclusive", "inconclusive", "inconclusive", "EXPECTED_INCONCLUSIVE"),
        ):
            truth = _set(expected_recovery=recovery, expected_status=item_status, expected_recovery_mode="none", expected_failure_reason="r")
            honest = _set(observed_status=observed, **empty)
            with self.subTest(recovery, case="both honest"):
                self.assert_verdict(self.diff(expected=truth, rapid=honest, trusted=honest), "PASS", category)
            with self.subTest(recovery, case="Rapid claims a recovery"):
                self.assertEqual(self.diff(expected=truth, trusted=honest).status, "FAIL")
            with self.subTest(recovery, case="reference recovered it"):
                self.assertEqual(self.diff(expected=truth, rapid=honest).status, "FAIL")

    def test_both_tools_agreeing_on_a_result_the_manifest_rules_out_is_a_failure(self) -> None:
        """A recovered negative control is a false positive although the reference made the same one."""
        failed = {"size_bytes": None, "sha256": None, "recovery_mode": "none"}
        for recovery, item_status, changes in (
            ("must_not_recover", "deleted_unrecoverable", ({}, {"observed_status": "partial"}, {"observed_status": "error", **failed})),
            ("expected_unsupported", "unsupported", ({}, {"observed_status": "not_found", **failed})),
            ("expected_inconclusive", "inconclusive", ({}, {"observed_status": "not_found", **failed})),
            ("must_list_metadata", "metadata_only", tuple({"observed_status": s, **failed} for s in ("error", "not_found", "unsupported"))),
        ):
            truth = _set(expected_recovery=recovery, expected_status=item_status, expected_recovery_mode="none", expected_failure_reason="r")
            for change in changes:
                with self.subTest(recovery, both=change.get("observed_status", "recovered")):
                    both = _set(**change)
                    self.assert_verdict(self.diff(expected=truth, rapid=both, trusted=both), "FAIL", "METADATA_MISMATCH")

    def test_agreed_nonrecovery_or_listing_still_passes(self) -> None:
        listed = _set(observed_status="listed_metadata", sha256=None, recovery_mode="metadata")
        for recovery, item_status in (("must_not_recover", "deleted_unrecoverable"), ("must_list_metadata", "metadata_only")):
            truth = _set(expected_recovery=recovery, expected_status=item_status, expected_recovery_mode="none", expected_failure_reason="r")
            with self.subTest(recovery):
                self.assertEqual(self.diff(expected=truth, rapid=listed, trusted=listed).status, "PASS")

    PARTIAL_TRUTH = staticmethod(_set(expected_recovery="may_recover_partial", expected_status="partially_overwritten", expected_failure_reason="r"))
    PARTIAL = staticmethod(_set(observed_status="partial"))
    PARTIAL_CHANGES = (
        ("sha256", _set(observed_status="partial", sha256="f" * 64), "HASH_MISMATCH"),
        ("missing sha256", _set(observed_status="partial", sha256=None), "HASH_MISMATCH"),
        ("size", _set(observed_status="partial", size_bytes=1), "METADATA_MISMATCH"),
        ("status", _set(observed_status="recovered"), "METADATA_MISMATCH"),
        ("inconclusive", _set(observed_status="inconclusive"), "INCONCLUSIVE"),
    )

    def test_a_partial_item_still_compares_rapid_with_the_reference(self) -> None:
        for name, change, category in self.PARTIAL_CHANGES:
            with self.subTest(name):
                self.assert_verdict(self.diff(expected=self.PARTIAL_TRUTH, rapid=change, trusted=self.PARTIAL), "FAIL", category)

    def test_a_partial_item_still_compares_the_reference_with_rapid(self) -> None:
        for name, change, category in self.PARTIAL_CHANGES:
            with self.subTest(name):
                self.assert_verdict(self.diff(expected=self.PARTIAL_TRUTH, rapid=self.PARTIAL, trusted=change), "FAIL", category)

    def test_missing_or_damaged_input_is_an_error_never_a_pass(self) -> None:
        """Pass/Fail Rule: any missing required output is blocked, not pass."""
        good = {"m": MANIFEST, "r": RAPID_RESULTS, "t": TRUSTED_RESULTS}
        cut = self.dir / "cut.json"
        listing = self.write("list.json", [])
        for role in good:
            cut.write_bytes(good[role].read_bytes()[:-20])
            for name, path in (("absent", self.dir / "absent.json"), ("truncated", cut), ("not an object", listing)):
                with self.subTest(role=role, damage=name):
                    paths = {**good, role: path}
                    result = compare(paths["m"], paths["r"], paths["t"])
                    self.assertEqual((result.status, result.ok), ("ERROR", False))
                    self.assertTrue(result.document["errors"])


class TruthDocumentTests(_TempCase):
    def manifest_errors(self, change: Callable[[dict], None]) -> list[str]:
        document = json.loads(MANIFEST.read_text(encoding="utf-8"))
        change(document)
        loaded, errors = load_truth_manifest(self.write("m.json", document))
        self.assertIsNone(loaded)
        return [error.message for error in errors]

    def test_manifest_items_that_cannot_be_compared_are_refused(self) -> None:
        """Two items with one id or path, or an item without a path, would silently drop an expectation."""

        def same_id(document: dict) -> None:
            document["expected_items"][1]["item_id"] = document["expected_items"][0]["item_id"]

        def no_path(document: dict) -> None:
            item = document["expected_items"][2]
            item.pop("normalized_path")
            item["expected_metadata"].pop("fixture_relative_path", None)

        def same_path(document: dict) -> None:
            items = document["expected_items"]
            items[3]["expected_metadata"]["fixture_relative_path"] = items[4]["expected_metadata"]["fixture_relative_path"]

        self.assertEqual(self.manifest_errors(same_id), ["duplicate expected item_id: tier0-duplicate-a"])
        self.assertEqual(self.manifest_errors(no_path), ["expected item has no comparable path"])
        (message,) = self.manifest_errors(same_path)
        self.assertIn("duplicate expected path", message)

    def test_fixture_file_check_reads_the_hash_in_either_case(self) -> None:
        (self.dir / "abc.txt").write_bytes(b"abc")
        item = {
            "item_id": "abc", "normalized_path": "abc.txt", "expected_status": "allocated",
            "expected_recovery": "must_recover_byte_exact", "expected_recovery_mode": "filesystem",
        }
        for digest, status in ((ABC_SHA256, "PASS"), (ABC_SHA256.upper(), "PASS"), ("f" * 64, "FAIL")):
            with self.subTest(digest[:4]):
                manifest = {"expected_items": [{**item, "size_bytes": 3, "sha256": digest}]}
                self.assertEqual([check.status for check in run_file_checks(manifest, self.dir).checks], [status])

    def test_byte_exact_item_without_a_hash_is_refused(self) -> None:
        """Verification Rules: every complete recoverable file must include SHA256."""

        def null_hash(document: dict) -> None:
            document["expected_items"][0]["sha256"] = None

        self.assertTrue(self.manifest_errors(null_hash))

    def test_observed_rows_keep_their_values_and_duplicates_are_refused(self) -> None:
        document = json.loads(RAPID_RESULTS.read_text(encoding="utf-8"))
        document["items"] = [
            {**document["items"][0], "normalized_path": "가/보고서.txt", "size_bytes": 0, "sha256": None, "observed_status": "partial"},
            {**document["items"][1], "normalized_path": "가/보고서.TXT", "size_bytes": 2**40, "sha256": ABC_SHA256},
        ]
        results, errors = load_observed_results(self.write("o.json", document))
        self.assertEqual(errors, [])
        self.assertEqual(
            [(i.normalized_path, i.size_bytes, i.sha256, i.observed_status) for i in results.items],
            [("가/보고서.txt", 0, None, "partial"), ("가/보고서.TXT", 2**40, ABC_SHA256, "recovered")],
        )
        document["items"][1]["normalized_path"] = "가/보고서.txt"
        results, errors = load_observed_results(self.write("o.json", document))
        self.assertIsNone(results)
        self.assertEqual([error.validator for error in errors], ["unique"])


class NormalizerTests(_TempCase):
    HEADER = "normalized_path\tsize_bytes\tsha256\tobserved_status\trecovery_mode\tsource_tool_run_id"

    def tsv(self, *rows: str, end: str = "\n") -> NormalizerResult:
        path = self.dir / "export.tsv"
        path.write_text("\n".join([self.HEADER, *rows]) + end, encoding="utf-8", newline="")
        return normalize_export("synthetic-tsv", path)

    def assert_refused(self, result: NormalizerResult, *words: str) -> None:
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(result.document["status"], "ERROR")
        self.assertNotIn("items", result.document)
        for word in words:
            self.assertIn(word, result.document["message"])

    def test_every_row_keeps_its_own_values_and_the_summary_counts_them(self) -> None:
        result = self.tsv(
            f"가/문서.docx\t3\t{ABC_SHA256}\trecovered\tfilesystem\trun-7",
            "b.bin\t\t\terror\tnone\t",
            "c.bin\t12\t\tpartial\tcarve\trun-8",
            "d.bin\t\t\tinconclusive\tnone\t",
            "e.bin\t\t\terror\tnone\t",
        )
        self.assertEqual(result.exit_code, 0, result.document)
        rows = [
            (i["normalized_path"], i["size_bytes"], i["sha256"], i["observed_status"], i["recovery_mode"], i["source_tool_run_id"])
            for i in result.document["items"]
        ]
        self.assertEqual(rows[0], ("가/문서.docx", 3, ABC_SHA256, "recovered", "filesystem", "run-7"))
        self.assertEqual(rows[1][:4], ("b.bin", None, None, "error"))
        self.assertEqual(rows[2], ("c.bin", 12, None, "partial", "carve", "run-8"))
        self.assertEqual(len({i["item_id"] for i in result.document["items"]}), 5)
        self.assertEqual(
            result.document["summary"], {"item_count": 5, "recovered_count": 1, "error_count": 2, "inconclusive_count": 1}
        )

    def test_a_blank_status_is_counted_as_the_inconclusive_item_it_becomes(self) -> None:
        document = self.tsv("a.txt\t\t\t\tnone\t", "b.txt\t\t\terror\tnone\t").document
        self.assertEqual([item["observed_status"] for item in document["items"]], ["inconclusive", "error"])
        self.assertEqual((document["summary"]["inconclusive_count"], document["summary"]["error_count"]), (1, 1))

    def test_quotes_are_part_of_the_path(self) -> None:
        """IANA text/tab-separated-values has no quoting: a leading quote must not swallow the rows behind it."""
        paths = ['"a.txt', "b.txt", '"c d".txt']
        document = self.tsv(*(f"{path}\t\t\tnot_found\tnone\t" for path in paths)).document
        self.assertEqual([item["normalized_path"] for item in document["items"]], paths)

    def test_one_bad_row_refuses_the_whole_export(self) -> None:
        """A cut export or a value of the wrong kind must not shrink into a valid shorter result."""
        good = f"a.txt\t3\t{ABC_SHA256}\trecovered\tfilesystem\t"
        for name, row, words in (
            ("cut inside the hash", f"b.txt\t3\t{ABC_SHA256[:40]}", ()),
            ("cut before the hash", "b.txt\t3\t\trecovered\tfilesystem\t", ("row 2", "sha256")),
            ("no size", f"b.txt\t\t{ABC_SHA256}\trecovered\tfilesystem\t", ("row 2", "size_bytes")),
            ("hex size", f"b.txt\t0x10\t{ABC_SHA256}\trecovered\tfilesystem\t", ("row 2", "size_bytes")),
            ("negative size", "b.txt\t-1\t\tpartial\tcarve\t", ("size_bytes",)),
            ("unknown status", "b.txt\t1\t\tok\tcarve\t", ("observed_status",)),
            ("no path", "\t1\t\tpartial\tcarve\t", ("normalized_path",)),
        ):
            with self.subTest(name):
                self.assert_refused(self.tsv(good, row, end=""), *words)

    def test_an_export_that_is_not_utf8_is_an_error_result(self) -> None:
        tsv = self.dir / "cp949.tsv"
        tsv.write_bytes(f"{self.HEADER}\n한글.txt\t\t\tnot_found\tnone\t\n".encode("cp949"))
        self.assert_refused(normalize_export("synthetic-tsv", tsv), "could not be read")
        document = self.dir / "cp949.json"
        document.write_bytes('{"notes": "한글"}'.encode("cp949"))
        self.assert_refused(normalize_export("manual-json", document), "could not be read")
        result = compare(MANIFEST, RAPID_RESULTS, document)
        self.assertEqual((result.status, len(result.document["errors"])), ("ERROR", 1))

    def test_unavailable_inputs_and_unimplemented_tools_never_succeed(self) -> None:
        missing = self.dir / "missing.tsv"
        for tool in ("synthetic-tsv", "manual-json"):
            self.assert_refused(normalize_export(tool, missing), "does not exist")
        for tool in ("fls-tsv-placeholder", "tsk-recover-manifest-placeholder"):
            self.assert_refused(normalize_export(tool, TRUSTED_RESULTS), "placeholder")

    def test_manual_json_is_validated_not_trusted(self) -> None:
        document = json.loads(TRUSTED_RESULTS.read_text(encoding="utf-8"))
        accepted = normalize_export("manual-json", self.write("ok.json", document))
        self.assertEqual((accepted.exit_code, accepted.document), (0, document))
        document["items"][0]["sha256"] = "g" * 64
        self.assert_refused(normalize_export("manual-json", self.write("bad.json", document)), "sha256")
        self.assert_refused(normalize_export("manual-json", self.write("list.json", document["items"])), "JSON object")
        cut = self.dir / "cut.json"
        cut.write_bytes(TRUSTED_RESULTS.read_bytes()[:-5])
        self.assert_refused(normalize_export("manual-json", cut), "parse error")


class EvidenceBundleInventoryTests(_TempCase):
    """docs/validation/release-evidence-bundle-structure.md: hashes for all artifacts, no raw evidence binaries."""

    def test_inventory_lists_each_file_with_its_size_and_hash(self) -> None:
        nested = self.dir / "rapid-results" / "하위"
        nested.mkdir(parents=True)
        (nested / "abc.txt").write_bytes(b"abc")
        (self.dir / "empty.log").write_bytes(b"")
        result = build_bundle_manifest(self.dir)
        rows = {a["relative_path"]: (a["size_bytes"], a["sha256"]) for a in result.document["artifacts"]}
        # WHY: FIPS 180-4 / NIST CAVP: SHA-256 of the empty message.
        empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        self.assertEqual(rows, {"rapid-results/하위/abc.txt": (3, ABC_SHA256), "empty.log": (0, empty)})
        self.assertEqual((result.exit_code, result.document["summary"]["total_size_bytes"]), (0, 3))

    def test_raw_images_block_wherever_they_are_and_whatever_their_case(self) -> None:
        whole = ("disk.E01", "disk.ex01", "deep/er/disk.DD", "disk.raw", "disk.img", "disk.vhd", "disk.VHDX", "disk.aff", "disk.001")
        later_segments = ("disk.E02", "disk.e99", "disk.Ex02", "disk.002", "disk.123", "disk.0001", "disk.00002")
        for name in (*whole, *later_segments):
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                target = Path(temp) / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"x")
                result = build_bundle_manifest(Path(temp))
                self.assertEqual((result.exit_code, result.document["release_evidence_status"]), (1, "release_blocked"))
                self.assertEqual([i["relative_path"] for i in result.document["policy_issues"]], [name])

    def test_schema_copies_are_typed_schema(self) -> None:
        for name in ("x.schema.json", "truth-manifest-schema-v1.schema.json", "Observed-Results.SCHEMA.JSON"):
            (self.dir / name).write_bytes(b"{}")
        (self.dir / "manifest.json").write_bytes(b"{}")
        types = {a["relative_path"]: a["artifact_type"] for a in build_bundle_manifest(self.dir).document["artifacts"]}
        self.assertEqual(types.pop("manifest.json"), "manifest")
        self.assertEqual(set(types.values()), {"schema"})

    def test_names_that_only_resemble_a_segment_do_not_block(self) -> None:
        for name in ("mail.eml", "tool.exe.txt", "run.2026", "notes.12", "e02", "table.e2"):
            (self.dir / name).write_bytes(b"x")
        self.assertEqual(build_bundle_manifest(self.dir).document["policy_issues"], [])

    def test_only_a_file_over_one_mebibyte_is_reported_as_large(self) -> None:
        for size, warnings in ((1024 * 1024, 0), (1024 * 1024 + 1, 1)):
            (self.dir / "table.json").write_bytes(b" " * size)
            result = build_bundle_manifest(self.dir)
            self.assertEqual((result.exit_code, result.document["summary"]["warning_count"]), (0, warnings))


if __name__ == "__main__":
    unittest.main()

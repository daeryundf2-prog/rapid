"""Parity of the mobile export rows with the per-row code they replaced.

``collect_mobile_export`` wraps the export path in ``collector.snapshot._SourcePath`` so the
``path.resolve()`` calls per row (getcwd + lstat per component) run once per source. The old
function is embedded below; the rows must serialize byte-identically.
"""

from __future__ import annotations

import contextlib
import csv
import hashlib
import json
import ntpath
import os
import tempfile
import unittest
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path, PureWindowsPath
from unittest import mock

from rapidtriage.artifacts.mobile import collector
from rapidtriage.artifacts.mobile.collector.provider import MobileExportProvider
from rapidtriage.artifacts.mobile.collector.records import build_record
from rapidtriage.artifacts.mobile.collector.snapshot import _SourcePath
from rapidtriage.artifacts.mobile.constants import (
    EXPORT_NOT_EXAMINED,
    MAX_ROWS_PER_SOURCE,
)
from rapidtriage.artifacts.mobile.correlation import build_mobile_correlation_summary
from rapidtriage.artifacts.mobile.detect import (
    detect_artifact_type,
    detect_source_tool,
)
from rapidtriage.artifacts.mobile.helpers import (
    normalize_keys,
    source_format_for,
    source_record_id,
    source_validation_checks,
)
from rapidtriage.artifacts.mobile.loaders import load_rows
from rapidtriage.artifacts.mobile.normalize import normalize_mobile_row
from rapidtriage.artifacts.mobile.roots import MobileAcquisitionRoot
from rapidtriage.artifacts.mobile.vendor.export_manifest import (
    build_mobile_export_source_profile,
    build_vendor_export_manifest_profile,
)
from rapidtriage.core import files
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.files.evidence_paths import sorted_evidence_files
from rapidtriage.core.models import ArtifactRecord
from rapidtriage.core.submission import compute_hashes

# WHY: The renamed pre-cache functions preserve the reference rows and schema matrix for parity tests.


def old_collect_mobile_export(path: Path, *, hint: Path | None = None, source_tool: str = "") -> Iterable[ArtifactRecord]:
    hint_path = hint if hint is not None else Path(path.name)
    source_hashes = compute_hashes(path)
    source_tool = source_tool or detect_source_tool(hint_path)
    rows = load_rows(path)
    source_format = source_format_for(path)
    vendor_manifest_profile = build_vendor_export_manifest_profile(
        path,
        source_hashes=source_hashes,
        source_tool=source_tool,
        rows=rows,
    )
    emitted = 0
    detected_types: set[str] = set()
    detected_type_counts: dict[str, int] = {}
    normalized_details: list[Mapping[str, object]] = []
    for index, row in enumerate(rows):
        if emitted >= MAX_ROWS_PER_SOURCE:
            break
        normalized = normalize_keys(row)
        artifact_type = detect_artifact_type(normalized, hint_path)
        if not artifact_type:
            continue
        detected_types.add(artifact_type)
        detected_type_counts[artifact_type] = detected_type_counts.get(artifact_type, 0) + 1
        emitted += 1
        details = normalize_mobile_row(artifact_type, normalized, hint_path)
        normalized_details.append(
            {
                "artifact_type": artifact_type,
                "source_index": index,
                "source_record_id": source_record_id(details, index),
                **details,
            }
        )
        yield build_record(
            path,
            artifact_type=artifact_type,
            source_index=index,
            source_hashes=source_hashes,
            source_format=source_format,
            source_tool=source_tool,
            details=details,
        )
    if emitted:
        source_profile = build_mobile_export_source_profile(
            path=path,
            source_format=source_format,
            source_tool=source_tool,
            rows=rows,
            emitted=emitted,
            detected_types=detected_types,
            vendor_manifest_profile=vendor_manifest_profile,
        )
        yield build_record(
            path,
            artifact_type="mobile-export-source",
            source_index=0,
            source_hashes=source_hashes,
            source_format=source_format,
            source_tool=source_tool,
            details={
                "event_type": "export-source",
                "timestamp": "",
                "row_count": emitted,
                "input_row_count": len(rows),
                "artifact_types": sorted(detected_types),
                "artifact_type_counts": [
                    {"artifact_type": name, "row_count": count} for name, count in sorted(detected_type_counts.items())
                ],
                "coverage_status": "vendor-export-import",
                "mobile_export_source_profile": source_profile,
                "validation_checks": source_validation_checks(
                    source_format,
                    source_tool,
                    emitted,
                    detected_types,
                    input_rows=len(rows),
                    vendor_manifest_profile=vendor_manifest_profile,
                ),
                "vendor_export_manifest_profile": vendor_manifest_profile,
                "reporting_guidance": "Validate source export settings and original device/acquisition hashes before final reporting.",
                "legal_limitations": [EXPORT_NOT_EXAMINED],
                "legal_warning": "Import only exports produced from authorized mobile acquisitions. RapidTriage preserves row text for review but does not validate proprietary extraction fidelity.",
                "risk_flags": ["mobile-export"],
            },
        )
        yield build_record(
            path,
            artifact_type="mobile-correlation-summary",
            source_index=0,
            source_hashes=source_hashes,
            source_format=source_format,
            source_tool=source_tool,
            details=build_mobile_correlation_summary(normalized_details),
        )


EXPORT_COLUMNS = [
    "Timestamp", "From", "To", "Body", "Direction", "Service", "Chat ID", "Message ID", "Attachment", "Deleted",
    "App Version",
]


def dumps(value: object) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def dumps_ordered(value: object) -> str:
    """Insertion order too: streamed JSONL rows are not key-sorted."""
    return json.dumps(value, ensure_ascii=False, default=str)


def write_export(folder: Path, services: Sequence[str], rows: int) -> Path:
    """Cellebrite-style ``Messages.csv`` (+ metadata sidecar); services cycle row by row."""
    export = folder / "Cellebrite UFED" / "Messages.csv"
    export.parent.mkdir(parents=True, exist_ok=True)
    with export.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(EXPORT_COLUMNS)
        for index in range(rows):
            writer.writerow([
                f"2026-04-{1 + index % 28:02d}T{index % 24:02d}:{index % 60:02d}:{(index * 7) % 60:02d}Z",
                f"+8210{index * 7919 % 10**8:08d}",
                f"+8210{index * 104729 % 10**8:08d}",
                f"합성 대화 {index} 단어{index * 31 % 1000}" + (" é\u2028" if index % 5 == 0 else ""),
                "outgoing" if index % 2 else "incoming",
                services[index % len(services)],
                f"room-{index % 3}",
                f"m{index:08d}" if index % 7 else "",
                f"IMG_{index:05d}.jpg" if index % 4 == 0 else "",
                "true" if index % 6 == 0 else "",
                "10.4.1" if index % 3 == 0 else "",
            ])
    digest = hashlib.sha256(export.read_bytes()).hexdigest()
    (export.parent / "export-metadata.json").write_text(
        json.dumps({
            "vendor_tool": "Cellebrite Physical Analyzer",
            "vendor_tool_version": "7.66",
            "schema_version": "messages-v1",
            "source_sha256": digest,
            "original_acquisition_sha256": "c" * 64,
        }),
        encoding="utf-8",
    )
    return export


@contextlib.contextmanager
def old_code():
    with mock.patch.object(collector.provider, "collect_mobile_export", old_collect_mobile_export):
        yield


def serialized_rows(records: Iterable[ArtifactRecord]) -> list[tuple[str, str]]:
    # WHY: Collecting first exposes any later mutation of an earlier row’s nested schema fields.
    collected = list(records)
    return [(dumps(record.to_dict()), dumps_ordered(record.to_dict())) for record in collected]


def outcome(produce) -> tuple[str, object]:
    try:
        return "rows", serialized_rows(produce())
    except Exception as exc:
        return "error", type(exc).__name__


class MessengerResolveParityTest(unittest.TestCase):
    """(1) ``_SourcePath``: resolve once per source, same ``source_path`` strings."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def assert_same_export(self, path: Path, **kwargs: object) -> tuple[str, object]:
        with old_code():
            old = outcome(lambda: old_collect_mobile_export(path, **kwargs))
        new = outcome(lambda: collector.collect_mobile_export(path, **kwargs))
        self.assertEqual(old, new)
        return new

    def test_source_citations_follow_retargeted_export_between_rows(self) -> None:
        targets = []
        for folder in ("a", "b"):
            target = self.base / folder / "Messages.csv"
            target.parent.mkdir()
            target.write_text("Service,Body,MessageId\nSMS,one,1\nSMS,two,2\n", encoding="utf-8")
            targets.append(target)
        source = self.base / "Messages.csv"
        try:
            source.symlink_to(targets[0])
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")

        rows = collector.collect_mobile_export(source)
        for index, target in enumerate(targets):
            if index:
                source.unlink()
                source.symlink_to(target)
            row = next(rows).to_dict()
            expected = str(target.resolve())
            self.assertEqual(row["path"], expected)
            self.assertEqual(row["details"]["source_path"], expected)

    def test_retargeted_different_export_keeps_message_and_summaries_on_original_source(self) -> None:
        data = b"Service,Body,MessageId\nSMS,a1,1\nSMS,a2,2\n"
        original = self.base / "a.csv"
        replacement = self.base / "b.csv"
        original.write_bytes(data)
        replacement.write_bytes(data.replace(b"SMS,a", b"SMS,b"))
        source = self.base / "Messages.csv"
        try:
            source.symlink_to(original)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")

        rows = collector.collect_mobile_export(source)
        self.assertEqual(next(rows).details["message_text"], "a1")
        source.unlink()
        source.symlink_to(replacement)
        message, summary, correlation = rows
        self.assertEqual(message.details["message_text"], "a2")
        expected = str(original.resolve())
        for record in (message, summary, correlation):
            self.assertEqual(record.path, expected)
            self.assertEqual(record.details["source_path"], expected)
            self.assertEqual(record.details["source_hashes"]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(summary.details["mobile_export_source_profile"]["source_path"], expected)

    def test_rewritten_export_hashes_match_parsed_bytes_despite_same_cache_key(self) -> None:
        source = self.base / "Messages.csv"
        data = b"Service,Body,MessageId\nSMS,two,1\n"
        source.write_bytes(data.replace(b"two", b"one"))
        original_stat = source.stat()
        compute_hashes(source)
        source.write_bytes(data)
        os.utime(source, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
        row = next(collector.collect_mobile_export(source))
        self.assertEqual(row.details["message_text"], "two")
        self.assertEqual(row.details["source_hashes"]["sha256"], hashlib.sha256(data).hexdigest())

    def _two_sms_exports(self, root: Path) -> tuple[Path, Path]:
        directory = root / "data/data/example.synthetic"
        directory.mkdir(parents=True)
        first, sibling = directory / "A-Messages.csv", directory / "Z-Messages.csv"
        first.write_bytes(b"Service,Body,MessageId\nSMS,one,1\nSMS,two,2\n")
        sibling.write_bytes(b"Service,Body,MessageId\nSMS,three,3\nSMS,four,4\n")
        return first, sibling

    def test_provider_accepts_identical_replacement_of_message_export(self) -> None:
        first, sibling = self._two_sms_exports(self.base)
        rows = iter(MobileExportProvider().collect(self.base))
        initial = next(rows)
        replacement = self.base / "replacement"
        replacement.write_bytes(first.read_bytes())
        replacement.replace(first)

        records = [initial, *rows]
        self.assertEqual(len(records), 8)
        self.assertEqual([r.details["message_text"] for r in records if r.artifact_type == "mobile-message"],
                         ["one", "two", "three", "four"])
        for path in (first, sibling):
            cited = [r for r in records if r.path == str(path.resolve())]
            self.assertEqual(len(cited), 4)
            self.assertEqual({r.details["source_hashes"]["sha256"] for r in cited},
                             {hashlib.sha256(path.read_bytes()).hexdigest()})

    def test_changed_export_reports_partial_and_collects_sibling(self) -> None:
        collect = MobileExportProvider.collect
        for indexed in (False, True):
            with self.subTest(indexed=indexed):
                root = self.base / str(indexed)
                first, sibling = self._two_sms_exports(root)
                if indexed:
                    with mock.patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"}):
                        files.enable_evidence_path_cache(root)
                    self.addCleanup(files.disable_evidence_path_cache, root)

                def replace_after_first(provider, source, first=first):
                    records = iter(collect(provider, source))
                    yield next(records)
                    replacement = self.base / "replacement"
                    replacement.write_bytes(first.read_bytes().replace(b"two", b"new"))
                    replacement.replace(first)
                    yield from records

                with mock.patch.object(MobileExportProvider, "collect", replace_after_first):
                    payload = run_artifact_collection(
                        root, kind="mobile-export", records_path=self.base / "records.jsonl", use_cache=False,
                    )
                self.assertEqual(payload["summary"]["collection_status"], "unreadable-partial")
                records = payload["artifacts"]
                self.assertEqual([r["details"]["message_text"] for r in records if r["artifact_type"] == "mobile-message"],
                                 ["one", "three", "four"])
                self.assertEqual([e["path"] for e in payload["parser_errors"]], [str(first.resolve())])
                sibling_rows = [r for r in records if r["path"] == str(sibling.resolve())]
                self.assertEqual([r["artifact_type"] for r in sibling_rows],
                                 ["mobile-message", "mobile-message", "mobile-export-source", "mobile-correlation-summary"])

    def test_replaced_export_with_no_remaining_citation_reports_change(self) -> None:
        path = self.base / "Messages.csv"
        data = b"Service,Body,MessageId\nSMS,a1,1\nSMS,a2,2\n"
        path.write_bytes(data)
        rows = collector.collect_mobile_export(path)
        self.assertEqual(next(rows).details["message_text"], "a1")
        replacement = self.base / "replacement"
        replacement.write_bytes(data.replace(b"SMS,a", b"SMS,b"))
        replacement.replace(path)
        with self.assertRaisesRegex(OSError, "file changed during collection"):
            next(rows)

    def test_replaced_indexed_export_cannot_cite_cached_directory_entry(self) -> None:
        path = self.base / "Messages.csv"
        data = b"Service,Body,MessageId\nSMS,a1,1\nSMS,a2,2\n"
        path.write_bytes(data)
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"}):
            files.enable_evidence_path_cache(self.base)
        self.addCleanup(files.disable_evidence_path_cache, self.base)
        indexed_path, = sorted_evidence_files(self.base)
        rows = collector.collect_mobile_export(indexed_path)
        self.assertEqual(next(rows).details["message_text"], "a1")
        replacement = self.base / "replacement"
        replacement.write_bytes(data.replace(b"SMS,a", b"SMS,b"))
        replacement.replace(path)
        with self.assertRaisesRegex(OSError, "file changed during collection"):
            next(rows)

    def test_provider_rows_identical_per_service(self) -> None:
        for services in (["KakaoTalk"], ["WhatsApp"], ["SMS"], ["WhatsApp", "KakaoTalk", "SMS", "Telegram"]):
            root = self.base / "-".join(services).lower()
            write_export(root, services, 23)
            with old_code():
                old = serialized_rows(MobileExportProvider().collect(root))
            new = serialized_rows(MobileExportProvider().collect(root))
            self.assertGreater(len(new), 20, services)
            self.assertEqual(old, new, services)

    def test_symlinked_export_outside_root_resolves_to_target(self) -> None:
        outside = self.base / "outside"
        real = write_export(outside, ["KakaoTalk"], 9)
        root = self.base / "root"
        root.mkdir()
        try:
            (root / "linked").symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        linked = root / "linked" / "Cellebrite UFED" / "Messages.csv"
        kind, rows = self.assert_same_export(linked, hint=Path("Cellebrite UFED/Messages.csv"))
        self.assertEqual(kind, "rows")
        self.assertIn(json.dumps(str(real.resolve())), rows[0][0])
        with old_code():
            old = serialized_rows(MobileExportProvider().collect(root))
        self.assertEqual(old, serialized_rows(MobileExportProvider().collect(root)))

    def test_relative_dotdot_and_odd_casing_paths(self) -> None:
        write_export(self.base / "exp", ["WhatsApp", "SMS"], 11)
        (self.base / "exp" / "sub").mkdir()
        previous = Path.cwd()
        os.chdir(self.base)
        try:
            for candidate in (
                Path("exp/Cellebrite UFED/Messages.csv"),
                Path("exp/sub/../Cellebrite UFED/Messages.csv"),
                Path("EXP/cellebrite ufed/MESSAGES.csv"),
            ):
                self.assert_same_export(candidate)
        finally:
            os.chdir(previous)

    def test_missing_export_fails_the_same_way(self) -> None:
        kind, _ = self.assert_same_export(self.base / "missing" / "Messages.csv")
        self.assertEqual(kind, "error")

    def test_source_path_resolve_semantics(self) -> None:
        real = write_export(self.base / "exp", ["KakaoTalk"], 2)
        missing = self.base / "exp" / "nope" / ".." / "gone.csv"

        def assert_resolves_like_path(raw: Path) -> None:
            wrapped = _SourcePath(raw)
            self.assertEqual(str(wrapped.resolve()), str(Path(raw).resolve()))
            self.assertIs(wrapped.resolve(), wrapped.resolve())
            self.assertEqual(str(wrapped.parent.resolve()), str(Path(raw).parent.resolve()))
            self.assertEqual(wrapped, Path(raw))
            self.assertEqual(str(wrapped), str(raw))

        assert_resolves_like_path(real)
        assert_resolves_like_path(missing)
        previous = Path.cwd()
        try:
            os.chdir(self.base)
            assert_resolves_like_path(real.relative_to(self.base))
        finally:
            os.chdir(previous)
        with self.assertRaises(FileNotFoundError):
            _SourcePath(missing).resolve(strict=True)
        self.assertEqual(str(_SourcePath(real).resolve(strict=True)), str(real.resolve(strict=True)))

    def test_acquisition_root_preserves_absolute_path_across_windows_drives(self) -> None:
        evidence = PureWindowsPath(r"C:\EVIDEN~1\Export")
        base = PureWindowsPath(r"D:\checkout")
        with self.assertRaises(ValueError):
            ntpath.relpath(evidence, base)
        root = MobileAcquisitionRoot(evidence, "mobile-export", "", "synthetic")
        self.assertEqual(root.to_details(base)["mobile_acquisition_root"], str(evidence))

    def test_full_streamed_and_inline_collection_identical(self) -> None:
        root = self.base / "evidence"
        write_export(root / "a", ["KakaoTalk", "WhatsApp"], 17)
        write_export(root / "b", ["SMS"], 9)
        runs = {}
        for label in ("old", "new"):
            records_path = self.base / f"{label}.jsonl"
            with old_code() if label == "old" else contextlib.nullcontext():
                streamed = run_artifact_collection(root, kind="mobile-export", records_path=records_path, use_cache=False)
                inline = run_artifact_collection(root, kind="mobile-export", use_cache=False)
            for payload in (streamed, inline):
                payload.pop("generated_at", None)
                payload.pop("records_path", None)
                payload.pop("records_file", None)
            runs[label] = (records_path.read_bytes(), dumps(streamed), dumps(inline))
        self.assertGreater(runs["new"][0].count(b"\n"), 26)
        self.assertEqual(runs["old"], runs["new"])


if __name__ == "__main__":
    unittest.main()

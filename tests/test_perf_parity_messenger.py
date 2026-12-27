"""Parity of the mobile messenger row perf fixes with the per-row code they replaced.

1. ``collect_mobile_export`` wraps the export path in ``collector.snapshot._SourcePath`` so the dozen
   ``path.resolve()`` calls per row (getcwd + lstat per component) run once per source.
2. ``build_mobile_schema_compatibility_matrix`` takes a per-source ``source_cache``: the matrix of
   rows with the same inputs is built once; each row only gets its ``source_index`` and
   ``manifest_sha256``.

The old functions are embedded verbatim below; rows and matrices must serialize byte-identically.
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

from rapidtriage.artifacts._export_rows import export_text_reading
from rapidtriage.artifacts._shared import optional_text
from rapidtriage.artifacts.mobile import collector, vendor
from rapidtriage.artifacts.mobile.collector.provider import MobileExportProvider
from rapidtriage.artifacts.mobile.collector.records import build_record
from rapidtriage.artifacts.mobile.collector.snapshot import _SourcePath
from rapidtriage.artifacts.mobile.constants import (
    CHAT_APP_PROFILES,
    MAX_ROWS_PER_SOURCE,
    VENDOR_SCHEMA_REGISTRY,
)
from rapidtriage.artifacts.mobile.correlation import build_mobile_correlation_summary
from rapidtriage.artifacts.mobile.detect import (
    detect_artifact_type,
    detect_source_tool,
    service_family,
)
from rapidtriage.artifacts.mobile.gates import build_mobile_export_source_profile
from rapidtriage.artifacts.mobile.helpers import (
    _gap_item_numbers,
    _matrix_item_numbers,
    _mobile_matrix_status,
    chat_app_blockers,
    chat_app_gap_ids,
    mobile_export_blockers,
    normalize_keys,
    source_format_for,
    source_record_id,
    source_validation_checks,
    stable_mobile_sha256,
)
from rapidtriage.artifacts.mobile.loaders import load_rows
from rapidtriage.artifacts.mobile.messengers import chat_app_profile
from rapidtriage.artifacts.mobile.normalize import normalize_mobile_row
from rapidtriage.artifacts.mobile.roots import MobileAcquisitionRoot
from rapidtriage.artifacts.mobile.vendor.export_manifest import (
    build_mobile_vendor_export_report_grade_validation_plan,
    build_mobile_vendor_schema_mapper_manifest,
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
    with path.open("rb") as stream:
        source_encoding, _damage = export_text_reading(stream)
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
        mapper_manifest = build_mobile_vendor_schema_mapper_manifest(
            path=path,
            source_format=source_format,
            source_tool=source_tool,
            source_hashes=source_hashes,
            rows=rows,
            detected_type_counts=detected_type_counts,
            source_profile=source_profile,
            vendor_manifest_profile=vendor_manifest_profile,
        )
        validation_plan = build_mobile_vendor_export_report_grade_validation_plan(
            path=path,
            source_format=source_format,
            source_tool=source_tool,
            source_hashes=source_hashes,
            rows=rows,
            detected_type_counts=detected_type_counts,
            source_profile=source_profile,
            vendor_manifest_profile=vendor_manifest_profile,
            mapper_manifest=mapper_manifest,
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
                "source_encoding": source_encoding,
                "artifact_types": sorted(detected_types),
                "coverage_status": "vendor-export-import",
                "commercial_grade_ready": False,
                "mobile_export_source_profile": source_profile,
                "mobile_vendor_schema_mapper_manifest": mapper_manifest,
                "mobile_vendor_schema_mapper_manifest_hash": mapper_manifest["manifest_sha256"],
                "mobile_vendor_export_validation_plan": validation_plan,
                "mobile_vendor_export_validation_plan_hash": validation_plan["manifest_sha256"],
                "validation_checks": source_validation_checks(
                    source_format,
                    source_tool,
                    emitted,
                    detected_types,
                    input_rows=len(rows),
                    vendor_manifest_profile=vendor_manifest_profile,
                ),
                "vendor_export_manifest_profile": vendor_manifest_profile,
                "commercial_grade_blockers": mobile_export_blockers(source_tool),
                "reporting_guidance": "Validate source export settings and original device/acquisition hashes before final reporting.",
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


def old_build_mobile_schema_compatibility_matrix(
    *,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
    gap_ids: Sequence[str],
) -> dict[str, object]:
    service = optional_text(details.get("service"))
    profile = chat_app_profile(service) if service else None
    source_profile = (
        details.get("mobile_export_source_profile")
        if isinstance(details.get("mobile_export_source_profile"), Mapping)
        else {}
    )
    vendor_manifest = (
        details.get("vendor_export_manifest_profile")
        if isinstance(details.get("vendor_export_manifest_profile"), Mapping)
        else {}
    )
    mapper_manifest = (
        details.get("mobile_vendor_schema_mapper_manifest")
        if isinstance(details.get("mobile_vendor_schema_mapper_manifest"), Mapping)
        else {}
    )
    validation_plan = (
        details.get("mobile_vendor_export_validation_plan")
        if isinstance(details.get("mobile_vendor_export_validation_plan"), Mapping)
        else {}
    )
    validation_checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    matrix_rows: list[dict[str, object]] = []
    base_item_numbers = _gap_item_numbers(gap_ids)

    if "#26" in gap_ids:
        observed_artifacts = (
            source_profile.get("detected_artifact_types")
            if isinstance(source_profile.get("detected_artifact_types"), list)
            else []
        )
        registry_profile = source_profile.get("vendor_schema_registry_profile")
        schema_versions: list[str] = []
        if isinstance(registry_profile, Mapping):
            raw_versions = registry_profile.get("schema_versions")
            if isinstance(raw_versions, list):
                schema_versions = [optional_text(value) for value in raw_versions if optional_text(value)]
        for vendor, registry in sorted(VENDOR_SCHEMA_REGISTRY.items()):
            observed_vendor = vendor == source_tool
            metadata_complete = observed_vendor and all(
                bool(vendor_manifest.get(key))
                for key in ("vendor_tool_version", "source_hash_matches_manifest", "original_acquisition_hash_present")
            )
            matrix_rows.append(
                {
                    "row_id": f"vendor-export:{vendor}",
                    "scope": "vendor-export",
                    "item_number": 26,
                    "target": vendor,
                    "vendor_family": optional_text(registry.get("family") or vendor),
                    "observed_in_source": observed_vendor,
                    "source_tool_version": optional_text(
                        vendor_manifest.get("vendor_tool_version") or source_profile.get("vendor_tool_version")
                    )
                    if observed_vendor
                    else "",
                    "schema_versions": schema_versions if observed_vendor else [],
                    "source_format": source_format if observed_vendor else "",
                    "required_export_metadata": list(registry.get("required_export_metadata", ())),
                    "metadata_linkage_complete": bool(metadata_complete),
                    "expected_artifact_families": list(registry.get("expected_artifacts", ())),
                    "observed_artifact_types": observed_artifacts if observed_vendor else [],
                    "mapper_manifest_sha256": optional_text(mapper_manifest.get("manifest_sha256")) if observed_vendor else "",
                    "validation_plan_sha256": optional_text(validation_plan.get("manifest_sha256")) if observed_vendor else "",
                    "known_answer_validated": False,
                    "commercial_grade_ready": False,
                    "status": _mobile_matrix_status(observed_vendor),
                    "blockers": [
                        "per-vendor-version-schema-fixtures-required",
                        "trusted-vendor-mobile-export-diff-required",
                    ],
                }
            )
        artifact_mappers = mapper_manifest.get("artifact_mappers")
        if isinstance(artifact_mappers, list):
            for mapper in artifact_mappers:
                if not isinstance(mapper, Mapping):
                    continue
                observed_mapper = bool(mapper.get("observed"))
                matrix_rows.append(
                    {
                        "row_id": f"vendor-mapper:{optional_text(mapper.get('family'))}",
                        "scope": "vendor-artifact-mapper",
                        "item_number": 26,
                        "target": optional_text(mapper.get("family")),
                        "output_artifact_type": optional_text(mapper.get("output_artifact_type")),
                        "observed_in_source": observed_mapper,
                        "normalized_row_count": int(mapper.get("normalized_row_count") or 0),
                        "semantic_fields": list(mapper.get("semantic_fields", ())),
                        "known_answer_validated": False,
                        "commercial_grade_ready": False,
                        "status": _mobile_matrix_status(observed_mapper),
                        "blockers": [
                            "mapper-field-semantics-known-answer-required",
                            "deleted-record-semantics-known-answer-required",
                        ],
                    }
                )

    if artifact_type in {"ios-backup-file", "ios-backup-source", "ios-backup-metadata", "ios-keychain-inventory"}:
        root_profile = details.get("ios_backup_root_profile") if isinstance(details.get("ios_backup_root_profile"), Mapping) else {}
        scope_profile = details.get("ios_backup_scope_profile") if isinstance(details.get("ios_backup_scope_profile"), Mapping) else {}
        is_keychain = artifact_type == "ios-keychain-inventory"
        matrix_rows.append(
            {
                "row_id": "ios-backup:manifest-db",
                "scope": "ios-backup",
                "item_number": 27,
                "target": "Manifest.db / Info.plist / Status.plist",
                "observed_in_source": artifact_type != "ios-keychain-inventory",
                "product_version": optional_text(root_profile.get("product_version") or details.get("product_version")),
                "manifest_row_count": int(scope_profile.get("manifest_row_count") or details.get("manifest_row_count") or 0),
                "required_files_present": bool(root_profile.get("required_files_present") or validation_checks.get("required_backup_files_present")),
                "encrypted_backup_unlocked": bool(validation_checks.get("encrypted_backup_unlocked")),
                "commercial_grade_ready": False,
                "status": _mobile_matrix_status(artifact_type != "ios-keychain-inventory"),
                "blockers": [
                    "trusted-ios-backup-parser-diff-required",
                    "encrypted-backup-authority-review-required",
                ],
            }
        )
        matrix_rows.append(
            {
                "row_id": "ios-keychain:redacted-inventory",
                "scope": "ios-keychain",
                "item_number": 28,
                "target": "keychain inventory",
                "observed_in_source": is_keychain or bool(root_profile.get("keychain_file")),
                "values_redacted": bool(validation_checks.get("values_redacted", True)),
                "secrets_extracted": bool(validation_checks.get("secrets_extracted")),
                "lawful_authority_gate_required": True,
                "commercial_grade_ready": False,
                "status": _mobile_matrix_status(is_keychain or bool(root_profile.get("keychain_file"))),
                "blockers": [
                    "trusted-ios-keychain-inventory-diff-required",
                    "lawful-authority-and-controlled-reveal-audit-required",
                ],
            }
        )

    if artifact_type == "mobile-app":
        package = optional_text(details.get("package") or details.get("bundle_id") or details.get("bundle") or details.get("app_id"))
        matrix_rows.append(
            {
                "row_id": f"android-app-package:{package or 'unknown'}",
                "scope": "android-app-or-ios-bundle",
                "item_numbers": [29, 30],
                "target": package or optional_text(details.get("app_name") or "unknown"),
                "observed_in_source": True,
                "app_version": optional_text(details.get("version") or details.get("app_version")),
                "apk_or_app_data_inventory": True,
                "native_app_database_decoded": False,
                "permission_risk_model_present": bool(details.get("risk_flags")),
                "commercial_grade_ready": False,
                "status": "inventory-only-validation-required",
                "blockers": [
                    "android-backup-artifact-known-answer-required",
                    "apk-binary-manifest-and-data-schema-validation-required",
                ],
            }
        )

    if service:
        selected_services = {
            "KakaoTalk",
            "WhatsApp",
            "Telegram",
            "Signal",
            "LINE",
            "Discord",
            "Instagram",
            "WeChat",
        }
        for chat_profile in CHAT_APP_PROFILES:
            chat_service = optional_text(chat_profile.get("service"))
            if chat_service not in selected_services and chat_service != service:
                continue
            observed_chat = chat_service == service
            chat_gap_ids = chat_app_gap_ids(chat_service)
            blockers = chat_app_blockers(chat_service)
            if chat_service == "KakaoTalk":
                blockers = sorted(
                    {
                        *blockers,
                        "post-bigbang-known-answer-corpus-required",
                        "kakaotalk-version-and-memory-key-boundary-validation-required",
                    }
                )
            matrix_rows.append(
                {
                    "row_id": f"messenger-service:{service_family(chat_service)}",
                    "scope": "messenger-service",
                    "item_numbers": _gap_item_numbers(chat_gap_ids),
                    "target": chat_service,
                    "observed_in_source": observed_chat,
                    "aliases": list(chat_profile.get("aliases", ())),
                    "message_tables": list(chat_profile.get("message_tables", ())),
                    "source_tool": source_tool if observed_chat else "",
                    "app_version": optional_text(details.get("app_version")) if observed_chat else "",
                    "schema_version": optional_text(details.get("schema_version")) if observed_chat else "",
                    "strategy_track": optional_text(
                        (details.get("chat_app_strategy_profile") or {}).get("selected_track")
                        if isinstance(details.get("chat_app_strategy_profile"), Mapping)
                        else ""
                    )
                    if observed_chat
                    else "supported-profile",
                    "row_citation_present": bool(details.get("source_record_id") or source_index is not None) if observed_chat else False,
                    "known_answer_validated": False,
                    "commercial_grade_ready": False,
                    "status": _mobile_matrix_status(observed_chat),
                    "blockers": blockers,
                }
            )

    row_item_numbers = _matrix_item_numbers(matrix_rows, base_item_numbers)
    row_blockers = sorted(
        {
            str(blocker)
            for row in matrix_rows
            for blocker in row.get("blockers", [])
            if isinstance(blocker, str) and blocker
        }
    )
    scope = "mobile-record"
    if artifact_type == "mobile-export-source":
        scope = "vendor-export-source"
    elif service:
        scope = "messenger-service"
    elif artifact_type.startswith("ios-"):
        scope = "ios-backup-or-keychain"
    elif artifact_type == "mobile-app":
        scope = "mobile-app-package"
    matrix: dict[str, object] = {
        "profile_version": "mobile-schema-compatibility-matrix-v1",
        "scope": scope,
        "artifact_type": artifact_type,
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_path": str(source_path.resolve()),
        "source_sha256": optional_text(source_hashes.get("sha256")),
        "gap_ids": list(gap_ids),
        "item_numbers": row_item_numbers,
        "service": service,
        "known_service_profile": profile is not None if service else False,
        "matrix_row_count": len(matrix_rows),
        "matrix_rows": matrix_rows,
        "coverage": {
            "vendor_export_rows": sum(1 for row in matrix_rows if row.get("scope") == "vendor-export"),
            "vendor_mapper_rows": sum(1 for row in matrix_rows if row.get("scope") == "vendor-artifact-mapper"),
            "messenger_service_rows": sum(1 for row in matrix_rows if row.get("scope") == "messenger-service"),
            "backup_or_keychain_rows": sum(1 for row in matrix_rows if str(row.get("scope", "")).startswith("ios-")),
            "android_or_app_rows": sum(1 for row in matrix_rows if row.get("scope") == "android-app-or-ios-bundle"),
            "observed_row_count": sum(1 for row in matrix_rows if row.get("observed_in_source")),
            "commercial_grade_row_count": sum(1 for row in matrix_rows if row.get("commercial_grade_ready")),
        },
        "reportability_decision": {
            "decision": "do-not-report-mobile-schema-as-commercial-complete",
            "allowed_use": "triage-schema-version-and-source-review-pivot",
            "blockers": row_blockers,
        },
        "commercial_grade_ready": False,
        "ready_for_court_report": False,
    }
    matrix["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in matrix.items() if key != "manifest_sha256"}
    )
    return matrix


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


def old_matrix_ignoring_cache(**kwargs: object) -> dict[str, object]:
    kwargs.pop("source_cache", None)
    return old_build_mobile_schema_compatibility_matrix(**kwargs)  # type: ignore[arg-type]


@contextlib.contextmanager
def old_code():
    with (
        mock.patch.object(collector.provider, "collect_mobile_export", old_collect_mobile_export),
        mock.patch.object(collector.records, "build_mobile_schema_compatibility_matrix", old_matrix_ignoring_cache),
    ):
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

    def test_modifying_returned_matrix_preserves_next_record_and_digest(self) -> None:
        path = self.base / "Messages.csv"
        path.write_text("Service,Body,MessageId\nSMS,one,1\nSMS,two,2\n", encoding="utf-8")
        with old_code():
            reference = old_collect_mobile_export(path)
            next(reference)
            expected = next(reference).to_dict()

        rows = collector.collect_mobile_export(path)
        first = next(rows).details["mobile_schema_compatibility_matrix"]
        first["coverage"]["observed_row_count"] = 777
        first["matrix_rows"].clear()
        second = next(rows).to_dict()
        matrix = second["details"]["mobile_schema_compatibility_matrix"]
        digest = stable_mobile_sha256({key: value for key, value in matrix.items() if key != "manifest_sha256"})
        self.assertEqual(matrix["manifest_sha256"], digest)
        self.assertEqual(dumps_ordered(second), dumps_ordered(expected))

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
            matrix = row["details"]["mobile_schema_compatibility_matrix"]
            self.assertEqual(matrix["source_path"], expected)
            digest = stable_mobile_sha256({key: value for key, value in matrix.items() if key != "manifest_sha256"})
            self.assertEqual(matrix["manifest_sha256"], digest)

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
            self.assertEqual(record.details["mobile_schema_compatibility_matrix"]["source_path"], expected)
        for key in ("mobile_export_source_profile", "mobile_vendor_schema_mapper_manifest", "mobile_vendor_export_validation_plan"):
            self.assertEqual(summary.details[key]["source_path"], expected)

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


class MessengerManifestParityTest(unittest.TestCase):
    """(2) per-source schema matrix cache: same matrix and ``manifest_sha256`` as the per-row build."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.source = write_export(self.base / "exp", ["KakaoTalk"], 1)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def cases(self) -> list[dict[str, object]]:
        hashes = {"md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64}
        base = {
            "artifact_type": "mobile-message",
            "source_tool": "cellebrite",
            "source_format": "csv",
            "source_hashes": hashes,
            "source_path": self.source,
        }
        message = {"service": "KakaoTalk", "source_record_id": "m1", "risk_flags": ["mobile-export"]}
        variants: list[tuple[dict[str, object], dict[str, object], Sequence[str]]] = [
            ({}, message, ["#26", "#33"]),
            ({}, {**message, "service": "WhatsApp", "app_version": "2.24"}, ["#26", "#31"]),
            ({}, {**message, "service": "SMS"}, ["#26"]),
            ({}, {**message, "service": "Telegram", "schema_version": "v9"}, ["#26", "#32"]),
            ({}, {**message, "service": "Signal"}, []),
            ({}, {**message, "service": "Session"}, ["#35"]),
            ({}, {**message, "source_record_id": ""}, ["#26"]),
            ({}, {key: value for key, value in message.items() if key != "source_record_id"}, ["#26"]),
            ({}, {**message, "chat_app_strategy_profile": {"selected_track": "native-parser", "other": [1]}}, ["#26"]),
            ({}, {**message, "chat_app_strategy_profile": {}}, ["#26"]),
            ({}, {**message, "chat_app_strategy_profile": {"other": 1}}, ["#26"]),
            ({}, {**message, "chat_app_strategy_profile": "not-a-mapping"}, ["#26"]),
            ({}, {**message, "app_version": 1.0}, ["#26"]),
            ({}, {**message, "app_version": 1}, ["#26"]),
            ({}, {**message, "app_version": True}, ["#26"]),
            ({}, {**message, "app_version": 0.0}, ["#26"]),
            ({}, {**message, "app_version": -0.0}, ["#26"]),
            ({}, {**message, "app_version": Path("odd")}, ["#26"]),
            ({}, {**message, "app_version": "\x00rapidtriage-schema-matrix-source-index\x00"}, ["#26"]),
            ({}, {**message, "app_version": "\\u0000rapidtriage-schema-matrix-source-index\\u0000"}, ["#26"]),
            ({"source_tool": ""}, {**message, "service": "LINE", "risk_flags": []}, ["#26"]),
            (
                {"artifact_type": "mobile-export-source"},
                {
                    "mobile_export_source_profile": {
                        "detected_artifact_types": ["mobile-message"],
                        "vendor_schema_registry_profile": {"schema_versions": ["messages-v1", "", 3]},
                        "vendor_tool_version": "7.66",
                    },
                    "vendor_export_manifest_profile": {
                        "vendor_tool_version": "7.66",
                        "source_hash_matches_manifest": True,
                        "original_acquisition_hash_present": True,
                    },
                    "mobile_vendor_schema_mapper_manifest": {
                        "manifest_sha256": "d" * 64,
                        "artifact_mappers": [
                            {"family": "messages", "observed": True, "normalized_row_count": 3, "semantic_fields": ["body"]},
                            "not-a-mapping",
                            {"family": "calls", "observed": False},
                        ],
                    },
                    "mobile_vendor_export_validation_plan": {"manifest_sha256": "e" * 64},
                    "validation_checks": {"rows": 3},
                    "risk_flags": ["mobile-export"],
                },
                ["#26"],
            ),
            (
                {"artifact_type": "ios-backup-file"},
                {
                    "ios_backup_root_profile": {"product_version": "17.4", "keychain_file": "keychain-2.db"},
                    "ios_backup_scope_profile": {"manifest_row_count": 12},
                    "validation_checks": {
                        "required_backup_files_present": 1,
                        "encrypted_backup_unlocked": False,
                        "secrets_extracted": "",
                        "unrelated": [1, 2],
                    },
                },
                ["#27", "#28"],
            ),
            (
                {"artifact_type": "ios-keychain-inventory"},
                {"product_version": "16.0", "manifest_row_count": "4", "validation_checks": {"values_redacted": 0}},
                ["#28"],
            ),
            ({"artifact_type": "ios-backup-source"}, {"validation_checks": ["not", "a", "mapping"]}, ["#27"]),
            (
                {"artifact_type": "mobile-app"},
                {"bundle_id": "com.example.chat", "version": "3.1", "risk_flags": ["sms-permission"]},
                ["#29", "#30"],
            ),
            ({"artifact_type": "mobile-app"}, {"app_name": "Example", "risk_flags": []}, ["#29"]),
        ]
        return [{**base, **overrides, "details": details, "gap_ids": gap_ids} for overrides, details, gap_ids in variants]

    def assert_same(self, old: Mapping[str, object], new: Mapping[str, object], label: object) -> None:
        self.assertEqual(dumps(old), dumps(new), label)
        self.assertEqual(dumps_ordered(old), dumps_ordered(new), label)

    def test_matrix_matches_old_builder_with_and_without_cache(self) -> None:
        cache: dict[object, object] = {}
        for repeat in range(2):
            for number, case in enumerate(self.cases()):
                for source_index in (0, 7, 7, 12345, None):
                    label = (repeat, number, source_index)
                    kwargs = {**case, "source_index": source_index}
                    old = old_build_mobile_schema_compatibility_matrix(**kwargs)
                    self.assert_same(old, vendor.build_mobile_schema_compatibility_matrix(**kwargs), label)
                    self.assert_same(
                        old, vendor.build_mobile_schema_compatibility_matrix(**kwargs, source_cache=cache), label
                    )

    def test_cache_reuses_the_matrix_only_for_equal_inputs(self) -> None:
        cache: dict[object, object] = {}
        case = self.cases()[0]
        first = vendor.build_mobile_schema_compatibility_matrix(**case, source_index=1, source_cache=cache)
        second = vendor.build_mobile_schema_compatibility_matrix(**case, source_index=2, source_cache=cache)
        self.assertEqual(len(cache), 1)
        self.assertIs(first["matrix_rows"], second["matrix_rows"])
        self.assertNotEqual(first["manifest_sha256"], second["manifest_sha256"])
        self.assertEqual((first["source_index"], second["source_index"]), (1, 2))
        other = {**case, "details": {**case["details"], "app_version": "9"}}
        vendor.build_mobile_schema_compatibility_matrix(**other, source_index=3, source_cache=cache)
        self.assertEqual(len(cache), 2)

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

"""The mobile-export evidence record every mobile source is wrapped in."""

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from functools import partial
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.report_grade import as_mapping
from ..._shared import optional_text
from ..constants import PARSER_VERSION
from ..correlation import mobile_correlation_core_accuracy_gates
from ..detect import build_mobile_analyst_review_profile
from ..gates import (
    build_mobile_forensic_review,
    mobile_commercial_uplift_evidence,
    mobile_core_accuracy_gates,
    mobile_native_capabilities,
    mobile_report_grade_assessment,
)
from ..helpers import (
    chat_app_gap_ids,
    mobile_commercial_gap_ids,
    mobile_validation_matrix,
    source_record_id,
)
from ..ios import build_ios_backup_parser_manifest
from ..messengers import (
    build_extended_messenger_parser_manifest,
    build_extended_messenger_report_grade_validation_plan,
    build_kakaotalk_parser_manifest,
    build_kakaotalk_report_grade_validation_plan,
    build_messenger_export_framework_manifest,
    build_signal_parser_manifest,
    build_signal_report_grade_validation_plan,
    build_telegram_parser_manifest,
    build_telegram_report_grade_validation_plan,
    build_whatsapp_parser_manifest,
    build_whatsapp_report_grade_validation_plan,
    chat_app_core_accuracy_gates,
    chat_app_review_payload,
    chat_app_strategy_profile,
)
from ..vendor import (
    build_mobile_schema_compatibility_matrix,
    build_mobile_vendor_import_manifest,
)

PROVIDER_NAME = "mobile-export-artifacts"


_MESSENGER_BUILDERS = {
    "KakaoTalk": ("kakaotalk", build_kakaotalk_parser_manifest, build_kakaotalk_report_grade_validation_plan),
    "WhatsApp": ("whatsapp", build_whatsapp_parser_manifest, build_whatsapp_report_grade_validation_plan),
    "Telegram": ("telegram", build_telegram_parser_manifest, build_telegram_report_grade_validation_plan),
    "Signal": ("signal", build_signal_parser_manifest, build_signal_report_grade_validation_plan),
}


def _attach_manifest(detail_payload: dict[str, object], key: str, manifest: dict[str, object]) -> None:
    """Keep a manifest the source already supplied; the ``_hash`` always names the one kept."""
    detail_payload.setdefault(key, manifest)
    detail_payload.setdefault(f"{key}_hash", detail_payload[key]["manifest_sha256"])


def _attach_messenger_manifests(detail_payload: dict[str, object], service: str, source: Mapping[str, object]) -> None:
    detail_payload.setdefault(
        "chat_app_strategy_profile",
        chat_app_strategy_profile(service, artifact_type=source["artifact_type"], details=detail_payload),
    )
    steps = [("messenger_export_framework_manifest", partial(build_messenger_export_framework_manifest, service=service))]
    if service in _MESSENGER_BUILDERS:
        prefix, parser_manifest, validation_plan = _MESSENGER_BUILDERS[service]
    elif chat_app_gap_ids(service) == ["#35"]:
        prefix = "extended_messenger"
        parser_manifest = partial(build_extended_messenger_parser_manifest, service=service)
        validation_plan = partial(build_extended_messenger_report_grade_validation_plan, service=service)
    else:
        prefix = ""
    if prefix:
        steps.insert(0, (f"{prefix}_parser_manifest", parser_manifest))
        # WHY: The KakaoTalk plan follows the framework manifest it cites, the other plans precede it; reordering changes row bytes.
        steps.insert(2 if prefix == "kakaotalk" else 1, (f"{prefix}_report_grade_validation_plan", validation_plan))
    for key, build in steps:
        _attach_manifest(detail_payload, key, build(**source, details=detail_payload))


def build_record(
    path: Path,
    *,
    artifact_type: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_format: str,
    source_tool: str,
    details: Mapping[str, object],
    schema_matrix_cache: dict[object, tuple[dict[str, object], tuple[object, bytes] | None]] | None = None,
) -> ArtifactRecord:
    detail_payload = dict(details)
    detail_payload.setdefault("source_path", str(path.resolve()))
    service = optional_text(detail_payload.get("service"))
    row = {
        "artifact_type": artifact_type,
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_hashes": source_hashes,
    }
    if artifact_type in {"mobile-message", "mobile-chat-database"} and service:
        _attach_messenger_manifests(detail_payload, service, {**row, "source_path": path})
    gap_ids = mobile_commercial_gap_ids(artifact_type, source_tool)
    if "#26" in gap_ids:
        _attach_manifest(
            detail_payload,
            "mobile_vendor_import_manifest",
            build_mobile_vendor_import_manifest(**row, source_path=path, details=detail_payload),
        )
    if artifact_type in {"ios-backup-file", "ios-backup-source", "ios-backup-metadata", "ios-keychain-inventory"}:
        _attach_manifest(
            detail_payload,
            "ios_backup_parser_manifest",
            build_ios_backup_parser_manifest(**row, source_path=path, details=detail_payload),
        )
    schema_gap_ids = list(dict.fromkeys([*gap_ids, *(chat_app_gap_ids(service) if service else [])]))
    schema_compatibility_matrix = build_mobile_schema_compatibility_matrix(
        **row,
        source_path=path,
        details=detail_payload,
        gap_ids=schema_gap_ids,
        source_cache=schema_matrix_cache,
    )
    if schema_matrix_cache is not None:
        # WHY: Editing one row’s nested schema fields must leave the cached matrix intact.
        schema_compatibility_matrix = deepcopy(schema_compatibility_matrix)
    matrix_scopes = ["mobile"]
    if "#26" in schema_gap_ids:
        matrix_scopes.append("mobile_vendor")
    if service:
        matrix_scopes.append("messenger")
    if any(gap_id in schema_gap_ids for gap_id in ("#27", "#28")):
        matrix_scopes.append("mobile_backup")
    for scope in matrix_scopes:
        detail_payload.setdefault(f"{scope}_schema_compatibility_matrix", schema_compatibility_matrix)
        detail_payload.setdefault(
            f"{scope}_schema_compatibility_matrix_hash", schema_compatibility_matrix["manifest_sha256"]
        )
    validation_checks = as_mapping(detail_payload.get("validation_checks"))
    report_grade = mobile_report_grade_assessment(
        artifact_type=artifact_type,
        source_tool=source_tool,
        gap_ids=gap_ids,
        validation_checks=validation_checks,
        source_hashes=source_hashes,
    )
    core_accuracy_gates = [
        *mobile_core_accuracy_gates(**row, details=detail_payload),
        *chat_app_core_accuracy_gates(**row, details=detail_payload),
        *mobile_correlation_core_accuracy_gates(**row, details=detail_payload),
    ]
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "mobile-export",
            "parser_version": PARSER_VERSION,
            "source_path": str(path.resolve()),
            "source_format": source_format,
            "source_tool": source_tool,
            "source_index": source_index,
            "source_hashes": dict(source_hashes),
            "source_record_id": source_record_id(details, source_index),
            "commercial_grade_ready": False,
            "commercial_gap_ids": gap_ids,
            "mobile_validation_matrix": mobile_validation_matrix(
                artifact_type=artifact_type,
                source_tool=source_tool,
                validation_checks=validation_checks,
                source_hashes=source_hashes,
            ),
            "mobile_report_grade_assessment": report_grade,
            "commercial_uplift_evidence": mobile_commercial_uplift_evidence(
                **row,
                gap_ids=gap_ids,
                validation_checks=validation_checks,
                report_grade=report_grade,
                details=detail_payload,
            ),
            "mobile_native_capabilities": mobile_native_capabilities(artifact_type),
            "core_accuracy_gates": core_accuracy_gates,
            "forensic_review": build_mobile_forensic_review(
                artifact_type=artifact_type,
                source_tool=source_tool,
                gap_ids=gap_ids,
                report_grade=report_grade,
                details=detail_payload,
            ),
            "mobile_analyst_review_profile": build_mobile_analyst_review_profile(
                **row,
                gap_ids=gap_ids,
                report_grade=report_grade,
                details=detail_payload,
            ),
            **chat_app_review_payload(
                artifact_type,
                detail_payload,
                source_tool=source_tool,
                source_format=source_format,
                source_index=source_index,
                source_hashes=source_hashes,
            ),
            "legal_warning": "Use only with authorized mobile exports. Correlate with original acquisition logs and hashes before testimony.",
            **detail_payload,
        },
    )

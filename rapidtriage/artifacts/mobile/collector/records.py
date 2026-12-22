"""The mobile-export evidence record every mobile source is wrapped in."""

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path

from ....core.models import ArtifactRecord
from ..constants import PARSER_VERSION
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
    mobile_correlation_core_accuracy_gates,
    mobile_validation_matrix,
    optional_text,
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
    if artifact_type in {"mobile-message", "mobile-chat-database"} and service:
        detail_payload.setdefault(
            "chat_app_strategy_profile",
            chat_app_strategy_profile(
                service,
                artifact_type=artifact_type,
                details=detail_payload,
            ),
        )
        if service == "KakaoTalk":
            detail_payload.setdefault(
                "kakaotalk_parser_manifest",
                build_kakaotalk_parser_manifest(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "kakaotalk_parser_manifest_hash",
                detail_payload["kakaotalk_parser_manifest"]["manifest_sha256"],
            )
        if service == "WhatsApp":
            detail_payload.setdefault(
                "whatsapp_parser_manifest",
                build_whatsapp_parser_manifest(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "whatsapp_parser_manifest_hash",
                detail_payload["whatsapp_parser_manifest"]["manifest_sha256"],
            )
            detail_payload.setdefault(
                "whatsapp_report_grade_validation_plan",
                build_whatsapp_report_grade_validation_plan(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "whatsapp_report_grade_validation_plan_hash",
                detail_payload["whatsapp_report_grade_validation_plan"]["manifest_sha256"],
            )
        if service == "Telegram":
            detail_payload.setdefault(
                "telegram_parser_manifest",
                build_telegram_parser_manifest(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "telegram_parser_manifest_hash",
                detail_payload["telegram_parser_manifest"]["manifest_sha256"],
            )
            detail_payload.setdefault(
                "telegram_report_grade_validation_plan",
                build_telegram_report_grade_validation_plan(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "telegram_report_grade_validation_plan_hash",
                detail_payload["telegram_report_grade_validation_plan"]["manifest_sha256"],
            )
        if service == "Signal":
            detail_payload.setdefault(
                "signal_parser_manifest",
                build_signal_parser_manifest(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "signal_parser_manifest_hash",
                detail_payload["signal_parser_manifest"]["manifest_sha256"],
            )
            detail_payload.setdefault(
                "signal_report_grade_validation_plan",
                build_signal_report_grade_validation_plan(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "signal_report_grade_validation_plan_hash",
                detail_payload["signal_report_grade_validation_plan"]["manifest_sha256"],
            )
        if chat_app_gap_ids(service) == ["#35"]:
            detail_payload.setdefault(
                "extended_messenger_parser_manifest",
                build_extended_messenger_parser_manifest(
                    artifact_type=artifact_type,
                    service=service,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "extended_messenger_parser_manifest_hash",
                detail_payload["extended_messenger_parser_manifest"]["manifest_sha256"],
            )
            detail_payload.setdefault(
                "extended_messenger_report_grade_validation_plan",
                build_extended_messenger_report_grade_validation_plan(
                    artifact_type=artifact_type,
                    service=service,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "extended_messenger_report_grade_validation_plan_hash",
                detail_payload["extended_messenger_report_grade_validation_plan"]["manifest_sha256"],
            )
        detail_payload.setdefault(
            "messenger_export_framework_manifest",
            build_messenger_export_framework_manifest(
                artifact_type=artifact_type,
                service=service,
                source_tool=source_tool,
                source_format=source_format,
                source_index=source_index,
                source_hashes=source_hashes,
                source_path=path,
                details=detail_payload,
            ),
        )
        detail_payload.setdefault(
            "messenger_export_framework_manifest_hash",
            detail_payload["messenger_export_framework_manifest"]["manifest_sha256"],
        )
        if service == "KakaoTalk":
            detail_payload.setdefault(
                "kakaotalk_report_grade_validation_plan",
                build_kakaotalk_report_grade_validation_plan(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "kakaotalk_report_grade_validation_plan_hash",
                detail_payload["kakaotalk_report_grade_validation_plan"]["manifest_sha256"],
            )
    gap_ids = mobile_commercial_gap_ids(artifact_type, source_tool)
    if "#26" in gap_ids:
        detail_payload.setdefault(
            "mobile_vendor_import_manifest",
            build_mobile_vendor_import_manifest(
                artifact_type=artifact_type,
                source_tool=source_tool,
                source_format=source_format,
                source_index=source_index,
                source_hashes=source_hashes,
                source_path=path,
                details=detail_payload,
            ),
        )
        detail_payload.setdefault(
            "mobile_vendor_import_manifest_hash",
            detail_payload["mobile_vendor_import_manifest"]["manifest_sha256"],
        )
    if artifact_type in {"ios-backup-file", "ios-backup-source", "ios-backup-metadata", "ios-keychain-inventory"}:
        detail_payload.setdefault(
            "ios_backup_parser_manifest",
            build_ios_backup_parser_manifest(
                artifact_type=artifact_type,
                source_tool=source_tool,
                source_format=source_format,
                source_index=source_index,
                source_hashes=source_hashes,
                source_path=path,
                details=detail_payload,
            ),
        )
        detail_payload.setdefault(
            "ios_backup_parser_manifest_hash",
            detail_payload["ios_backup_parser_manifest"]["manifest_sha256"],
        )
    schema_gap_ids = list(dict.fromkeys([*gap_ids, *(chat_app_gap_ids(service) if service else [])]))
    schema_compatibility_matrix = build_mobile_schema_compatibility_matrix(
        artifact_type=artifact_type,
        source_tool=source_tool,
        source_format=source_format,
        source_index=source_index,
        source_hashes=source_hashes,
        source_path=path,
        details=detail_payload,
        gap_ids=schema_gap_ids,
        source_cache=schema_matrix_cache,
    )
    if schema_matrix_cache is not None:
        # WHY: Editing one row’s nested schema fields must leave the cached matrix intact.
        schema_compatibility_matrix = deepcopy(schema_compatibility_matrix)
    detail_payload.setdefault("mobile_schema_compatibility_matrix", schema_compatibility_matrix)
    detail_payload.setdefault(
        "mobile_schema_compatibility_matrix_hash",
        schema_compatibility_matrix["manifest_sha256"],
    )
    if "#26" in schema_gap_ids:
        detail_payload.setdefault("mobile_vendor_schema_compatibility_matrix", schema_compatibility_matrix)
        detail_payload.setdefault(
            "mobile_vendor_schema_compatibility_matrix_hash",
            schema_compatibility_matrix["manifest_sha256"],
        )
    if service:
        detail_payload.setdefault("messenger_schema_compatibility_matrix", schema_compatibility_matrix)
        detail_payload.setdefault(
            "messenger_schema_compatibility_matrix_hash",
            schema_compatibility_matrix["manifest_sha256"],
        )
    if any(gap_id in schema_gap_ids for gap_id in ("#27", "#28")):
        detail_payload.setdefault("mobile_backup_schema_compatibility_matrix", schema_compatibility_matrix)
        detail_payload.setdefault(
            "mobile_backup_schema_compatibility_matrix_hash",
            schema_compatibility_matrix["manifest_sha256"],
        )
    validation_checks = detail_payload.get("validation_checks")
    if not isinstance(validation_checks, Mapping):
        validation_checks = {}
    report_grade = mobile_report_grade_assessment(
        artifact_type=artifact_type,
        source_tool=source_tool,
        gap_ids=gap_ids,
        validation_checks=validation_checks,
    )
    core_accuracy_gates = [
        *mobile_core_accuracy_gates(
            artifact_type=artifact_type,
            source_tool=source_tool,
            source_format=source_format,
            source_index=source_index,
            source_hashes=source_hashes,
            details=detail_payload,
        ),
        *chat_app_core_accuracy_gates(
            artifact_type=artifact_type,
            source_tool=source_tool,
            source_format=source_format,
            source_index=source_index,
            source_hashes=source_hashes,
            details=detail_payload,
        ),
        *mobile_correlation_core_accuracy_gates(
            artifact_type=artifact_type,
            source_tool=source_tool,
            source_format=source_format,
            source_index=source_index,
            source_hashes=source_hashes,
            details=detail_payload,
        ),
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
            ),
            "mobile_report_grade_assessment": report_grade,
            "commercial_uplift_evidence": mobile_commercial_uplift_evidence(
                artifact_type=artifact_type,
                source_tool=source_tool,
                source_format=source_format,
                source_index=source_index,
                source_hashes=source_hashes,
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
                artifact_type=artifact_type,
                source_tool=source_tool,
                source_format=source_format,
                source_index=source_index,
                source_hashes=source_hashes,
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

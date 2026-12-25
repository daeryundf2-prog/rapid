"""The mobile-export evidence record every mobile source is wrapped in."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import optional_text
from ..constants import PARSER_VERSION
from ..helpers import source_record_id
from ..messengers import (
    build_kakaotalk_parser_manifest,
    build_kakaotalk_report_grade_validation_plan,
    build_messenger_export_framework_manifest,
)

PROVIDER_NAME = "mobile-export-artifacts"


def _attach_messenger_manifests(detail_payload: dict[str, object], service: str, source: Mapping[str, object]) -> None:
    def attach(key: str, manifest: dict[str, object]) -> None:
        detail_payload[key] = manifest
        detail_payload[f"{key}_hash"] = manifest["manifest_sha256"]

    is_kakaotalk = service == "KakaoTalk"
    if is_kakaotalk:
        attach("kakaotalk_parser_manifest", build_kakaotalk_parser_manifest(**source, details=detail_payload))
    attach(
        "messenger_export_framework_manifest",
        build_messenger_export_framework_manifest(**source, service=service, details=detail_payload),
    )
    if is_kakaotalk:
        # WHY: provenance: the KakaoTalk plan cites the hashes of both manifests above.
        attach(
            "kakaotalk_report_grade_validation_plan",
            build_kakaotalk_report_grade_validation_plan(**source, details=detail_payload),
        )


def build_record(
    path: Path,
    *,
    artifact_type: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_format: str,
    source_tool: str,
    details: Mapping[str, object],
) -> ArtifactRecord:
    detail_payload = dict(details)
    source_path = str(path.resolve())
    detail_payload.setdefault("source_path", source_path)
    service = optional_text(detail_payload.get("service"))
    if artifact_type in {"mobile-message", "mobile-chat-database"} and service:
        _attach_messenger_manifests(
            detail_payload,
            service,
            {
                "artifact_type": artifact_type,
                "source_tool": source_tool,
                "source_format": source_format,
                "source_index": source_index,
                "source_hashes": source_hashes,
                "source_path": path,
            },
        )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=source_path,
        supported=True,
        details={
            "parser": "mobile-export",
            "parser_version": PARSER_VERSION,
            "source_path": source_path,
            "source_format": source_format,
            "source_tool": source_tool,
            "source_index": source_index,
            "source_hashes": dict(source_hashes),
            "source_record_id": source_record_id(details, source_index),
            "legal_warning": "Use only with authorized mobile exports. Correlate with original acquisition logs and hashes before testimony.",
            **detail_payload,
        },
    )

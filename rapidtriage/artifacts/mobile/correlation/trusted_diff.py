"""Diff of correlation rows against a trusted tool's output."""

from __future__ import annotations

from collections.abc import Mapping

from ....core.trusted_diff import compare_trusted_rows
from ..._shared import trusted_field_reader
from ..constants import (
    MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS,
    MOBILE_CORRELATION_TRUSTED_TOOLS,
)


def build_mobile_correlation_trusted_diff(
    rapid_rows: list[Mapping[str, object]],
    trusted_rows: list[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    rapid_index = index_mobile_correlation_rows(rapid_rows)
    trusted_index = index_mobile_correlation_rows(trusted_rows)
    return compare_trusted_rows(
        rapid_index,
        trusted_index,
        trusted_tool=trusted_tool,
        recognized_tools=MOBILE_CORRELATION_TRUSTED_TOOLS,
        mode="mobile-correlation-trusted-diff-v1",
        key_label="mobile_correlation_key",
        failed_decision="do-not-use-mobile-correlation-output-as-final",
        blockers=list(MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS.values()),
        identity={"kind", "service", "message_id"},
    )


def index_mobile_correlation_rows(rows: list[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        field = trusted_field_reader(row)
        kind = field("kind", "artifact_type", "event_type", "type")
        service = field("service", "app_identifier", "app")
        message_id = field("message_id", "msg_id", "id")
        actor = field("actor", "participant", "phone", "email")
        media_sha256 = field("media_sha256", "sha256", "attachment_sha256")
        schema_version = field("schema_or_app_version", "schema_version", "app_version", "version")
        timestamp = field("timestamp", "message_timestamp", "date")
        key = "|".join(item for item in (kind, service, message_id, actor, media_sha256, schema_version, timestamp) if item)
        if not key:
            continue
        indexed[key] = {
            "kind": kind,
            "service": service,
            "message_id": message_id,
            "actor": actor,
            "media_sha256": media_sha256,
            "schema_or_app_version": schema_version,
            "timestamp": timestamp,
        }
    return indexed

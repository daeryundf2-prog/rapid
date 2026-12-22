from __future__ import annotations

from collections.abc import Mapping

from .detect import (
    trusted_field_reader,
)


def index_mobile_trusted_rows(rows: list[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        field = trusted_field_reader(row)
        event_type = field("artifact_type", "event_type", "type")
        source_record_id_value = field("source_record_id", "record_id", "id")
        timestamp = field("timestamp", "date", "time")
        message_id = field("message_id", "guid", "msg_id")
        text_hash = field("message_text_sha256", "text_sha256", "body_sha256")
        sender = field("sender", "from")
        recipient = field("recipient", "to")
        domain = field("domain")
        file_id = field("file_id", "fileID")
        logical_path = field("logical_path", "relative_path", "path")
        table = field("table", "table_name")
        row_count = field("row_count", "count")
        key = "|".join(
            item
            for item in (
                event_type,
                source_record_id_value,
                message_id,
                timestamp,
                sender,
                recipient,
                domain,
                file_id,
                logical_path,
                table,
            )
            if item
        )
        if not key:
            continue
        indexed[key] = {
            "event_type": event_type,
            "source_record_id": source_record_id_value,
            "timestamp": timestamp,
            "message_id": message_id,
            "message_text_sha256": text_hash,
            "sender": sender,
            "recipient": recipient,
            "domain": domain,
            "file_id": file_id,
            "logical_path": logical_path,
            "table": table,
            "row_count": row_count,
        }
    return indexed

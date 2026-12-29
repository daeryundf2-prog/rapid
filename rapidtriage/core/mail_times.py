"""Mail clock roles for newly collected and previously saved rows."""

from collections.abc import Mapping


def mail_times(kind: str, fields: Mapping[str, object]) -> Mapping[str, object]:
    if kind == "email-message" and (delivery := fields.get("delivery_time")) and not fields.get("received_at"):
        # WHY: format: older Outlook exports copied delivery into both date and sent_at when submission was absent.
        sent = fields.get("submit_time") or fields.get("sent_at")
        if not fields.get("submit_time") and sent == delivery and fields.get("date", delivery) == delivery:
            sent = ""
        return {**fields, "sent_at": sent, "received_at": delivery}
    if kind == "cloud-mail" and fields.get("timestamp") and not fields.get("timestamp_kind"):
        raw = fields.get("raw")
        source = fields.get("timestamp_raw")
        role = "recorded"
        if isinstance(raw, Mapping) and source:
            from ..artifacts.cloud.mail import mail_time_fields
            from ..artifacts.cloud.values import cloud_columns

            chosen = mail_time_fields(cloud_columns(raw, "mail"))
            if chosen.get("timestamp_raw") == source:
                return {**fields, "timestamp_kind": chosen.get("timestamp_kind", role), "timestamp_source": chosen.get("timestamp_source", "")}
        return {**fields, "timestamp_kind": role}
    return fields

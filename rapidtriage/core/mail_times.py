"""Mail clock roles for newly collected and previously saved rows."""

from collections.abc import Mapping


def mail_times(kind: str, fields: Mapping[str, object]) -> Mapping[str, object]:
    """``fields`` of a mail row; a row without a sending time, or one saved before rows named the kind of their time, says what its time is."""
    if kind == "email-message":
        delivery = fields.get("delivery_time")
        # WHY: format: Outlook rows repeat the delivery time in date and sent_at when nothing says when the mail was sent.
        if not delivery or fields.get("submit_time") or fields.get("timestamp") or not delivery == fields.get("sent_at") == fields.get("date", delivery):
            return fields
        zone = fields.get("delivery_time_timezone")
        return {**fields, "sent_at": "", "timestamp": delivery, "timestamp_kind": "delivered", **({"timestamp_timezone": zone} if zone else {})}
    if kind == "cloud-mail" and fields.get("timestamp") and not fields.get("timestamp_kind"):
        from ..artifacts.cloud.mail import recorded_mail_time_role

        return {**fields, **recorded_mail_time_role(fields.get("raw"), fields.get("timestamp_raw") or fields["timestamp"])}
    return fields

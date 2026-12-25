"""Call log of the Android and Samsung contacts providers (``calls`` table of ``calllog.db`` or an older ``contacts2.db``)."""

from __future__ import annotations

from collections.abc import Iterator

from ...core.models import ArtifactRecord
from .constants import CALL_TYPES
from .messages import message_fields
from .reader import Database, filled, integer, text_of
from .times import TimeCell, unix_time

# Android ``CallLog.Calls`` PRESENTATION_* and the numbers old versions wrote in their place
PRESENTATIONS = {2: "발신번호 표시 제한", 3: "번호 알 수 없음", 4: "공중전화"}
FEATURE_VIDEO = 1
# WHY: Samsung's provider also logs messages in this table, told apart by ``logtype``
# (documented in ALEAPP samsungMessageLogs.py and calllog.py).
SAMSUNG_SMS_LOG, SAMSUNG_MMS_LOG = 300, 200
SAMSUNG_MESSAGE_LOGS = {200, 250, 300, 350, 1250, 1300}
COLUMNS = (
    "_id", "number", "date", "duration", "type", "name", "new", "is_read", "numbertype", "countryiso", "geocoded_location",
    "presentation", "features", "voicemail_uri", "subscription_id", "subscription_component_name", "phone_account_address",
    "via_number", "post_dial_digits", "block_reason", "missed_reason", "last_modified", "logtype", "m_content", "m_subject", "messageid",
)  # fmt: skip


def android_calls(db: Database) -> Iterator[ArtifactRecord]:
    db.require("calls")
    yield from call_rows(db, "calls")


def call_rows(db: Database, table: str) -> Iterator[ArtifactRecord]:
    for row in db.select(table, COLUMNS):
        row_id = row["_id"] if row["_id"] is not None else row["rowid"]
        time = unix_time(row["date"])
        log_type = integer(row["logtype"])
        if log_type in SAMSUNG_MESSAGE_LOGS:
            yield _message_log(db, table, row, row_id, time, log_type)
            continue
        code = integer(row["type"])
        direction, status, label = CALL_TYPES.get(code, ("unknown", "unknown", "불명")) if code is not None else ("unknown", "unknown", "불명")
        number = text_of(row["number"])
        withheld = PRESENTATIONS.get(integer(row["presentation"]) or 0, "") or ("번호 없음" if number in ("", "-1", "-2", "-3") else "")
        yield db.row(
            "mobile-call",
            table=table,
            row_id=row_id,
            time=time,
            time_column="date",
            time_kind="call",
            event_type="call",
            service="Phone",
            phone_number="" if number in ("-1", "-2", "-3") else number,
            number_status=withheld or None,
            contact_name=text_of(row["name"]),
            direction=direction,
            call_status=status,
            call_type=label,
            call_type_code=code,
            call_type_source="column:type (Android CallLog.Calls)",
            duration_seconds=integer(row["duration"]),
            video_call=bool((integer(row["features"]) or 0) & FEATURE_VIDEO),
            deleted_state="live",
            risk_flags=["missed-call"] if status == "missed" else [],
            raw_fields=filled({key: row[key] for key in COLUMNS[6:22]}),
        )


def _message_log(db: Database, table: str, row: dict[str, object], row_id: object, time: TimeCell, log_type: int) -> ArtifactRecord:
    """A message Samsung's call log repeats. The same message is normally in ``mmssms.db`` too, possibly in full."""
    direction = {1: "incoming", 2: "outgoing"}.get(integer(row["type"]) or 0, "unknown")
    number = text_of(row["number"])
    return db.row(
        "mobile-message",
        table=table,
        row_id=row_id,
        time=time,
        time_column="date",
        time_kind="message",
        **message_fields(
            service={SAMSUNG_SMS_LOG: "SMS", SAMSUNG_MMS_LOG: "MMS"}.get(log_type, "메시지(종류 미확인)"),
            direction=direction,
            text=text_of(row["m_content"]) or text_of(row["m_subject"]),
            sender=number if direction == "incoming" else "",
            recipients=[number] if direction == "outgoing" else (),
            members=[number],
            message_id=row["messageid"],
        ),
        message_kind="samsung-message-log",
        message_log_code=log_type,
        contact_name=text_of(row["name"]) or None,
        deleted_state="live",
        limitation_ko="삼성 통화 기록 DB에 남은 메시지 사본입니다. 본문이 줄었을 수 있어 mmssms.db와 대조해야 합니다.",
    )

"""Phone, FaceTime and app calls of iOS 8 and later (``CallHistory.storedata``)."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator

from ...core.models import ArtifactRecord
from .reader import Database, distinct, filled, integer, text_of
from .times import apple_time

PROVIDERS = {"com.apple.telephony": "Phone", "com.apple.facetime": "FaceTime", "net.whatsapp.whatsapp": "WhatsApp"}
CALL_KINDS = {1: "phone", 8: "facetime-video", 16: "facetime-audio"}
COLUMNS = (
    "Z_PK", "ZDATE", "ZDURATION", "ZADDRESS", "ZNAME", "ZORIGINATED", "ZANSWERED", "ZREAD", "ZCALLTYPE", "ZSERVICE_PROVIDER",
    "ZISO_COUNTRY_CODE", "ZLOCATION", "ZDISCONNECTED_CAUSE", "ZNUMBER_AVAILABILITY", "ZUNIQUE_ID", "ZJUNKCONFIDENCE",
)  # fmt: skip


def ios_calls(db: Database) -> Iterator[ArtifactRecord]:
    db.require("ZCALLRECORD")
    remote = _remote_participants(db)
    for row in db.select("ZCALLRECORD", COLUMNS, needed=("ZDATE", "ZDURATION", "ZADDRESS", "ZORIGINATED", "ZANSWERED")):
        originated, answered = integer(row["ZORIGINATED"]), integer(row["ZANSWERED"])
        direction = {0: "incoming", 1: "outgoing"}.get(originated, "unknown") if originated is not None else "unknown"
        if direction == "incoming":
            # WHY: format: a declined call and a missed one are stored alike.
            status, label = ("answered", "수신") if answered else ("missed", "부재중(거절 포함)") if answered == 0 else ("unknown", "수신(응답 여부 불명)")
        elif direction == "outgoing":
            status, label = "dialed", "발신"
        else:
            status, label = "unknown", "불명"
        address = text_of(row["ZADDRESS"])
        # WHY: format: the participant table repeats the dialled number in its international form.
        same = _tail(address)
        people = distinct([address, *(other for other in remote.get(row["Z_PK"], []) if not same or _tail(other) != same)])
        code = integer(row["ZCALLTYPE"])
        provider = text_of(row["ZSERVICE_PROVIDER"])
        service = PROVIDERS.get(provider.lower(), provider) or {1: "Phone", 8: "FaceTime", 16: "FaceTime"}.get(code or 0, "")
        duration = row["ZDURATION"]
        yield db.row(
            "mobile-call",
            table="ZCALLRECORD",
            row_id=row["Z_PK"] if row["Z_PK"] is not None else row["rowid"],
            time=apple_time(row["ZDATE"]),
            time_column="ZDATE",
            time_kind="call",
            event_type="call",
            service=service,
            service_provider=provider,
            call_kind=CALL_KINDS.get(code or 0, "unknown"),
            phone_number=", ".join(people),
            participants=people,
            number_status=None if people else "번호 없음",
            contact_name=text_of(row["ZNAME"]),
            direction=direction,
            call_status=status,
            call_type=label,
            call_type_code=code,
            call_type_source="columns:ZORIGINATED, ZANSWERED",
            duration_seconds=round(duration, 3) if isinstance(duration, float) else integer(duration),
            video_call=code == 8,
            deleted_state="live",
            risk_flags=["missed-call"] if status == "missed" else [],
            raw_fields=filled({key: row[key] for key in COLUMNS[5:]}),
        )


def _tail(address: str) -> str:
    """The last digits that a number keeps with and without its country code; an e-mail address as it is."""
    digits = re.sub(r"\D", "", address)
    return address.lower() if "@" in address or len(digits) < 7 else digits[-8:]


def _remote_participants(db: Database) -> dict[object, list[str]]:
    """Call -> handles of the other people (iOS 13 and later). Core Data numbers the join table and its columns."""
    handles = {row["Z_PK"]: text_of(row["ZNORMALIZEDVALUE"] or row["ZVALUE"]) for row in db.select("ZHANDLE", ("Z_PK", "ZVALUE", "ZNORMALIZEDVALUE"))}
    people: dict[object, list[str]] = defaultdict(list)
    for name in db.tables:
        if not re.fullmatch(r"z_\d+remoteparticipanthandles", name):
            continue
        columns = db.columns(name)
        call = next((column for column in columns if re.fullmatch(r"z_\d+remoteparticipantcalls", column)), "")
        handle = next((column for column in columns if re.fullmatch(r"z_\d+remoteparticipanthandles", column)), "")
        if call and handle:
            for row in db.select(name, (call, handle)):
                people[row[call]].append(handles.get(row[handle], ""))
    return people

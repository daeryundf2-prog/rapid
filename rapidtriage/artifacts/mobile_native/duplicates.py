"""Marks a message, call or account that a database of the same phone copied from another, so that it is not counted twice.

Two rows are one record only when one store is known to copy the other: Android messaging apps copy the telephony provider,
a file can lie in two views of the storage. Equal rows of two phones, or of two apps, are two records.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from ...core.filetime import parse_iso_utc
from ..mobile.collector.snapshot import _ExportSnapshot
from ..mobile.constants import MOBILE_EXPORT_SUFFIXES
from ..mobile.detect import detect_artifact_type
from ..mobile.helpers import normalize_keys
from ..mobile.normalize import normalize_mobile_row
from ..mobile.roots import (
    ANDROID_TREE,
    IOS_TREE,
    detect_mobile_acquisition_roots,
    root_for_path,
)
from ..mobile.times import ExportTimes
from .constants import MAX_EXPORT_BYTES
from .sources import NativeSource

TYPES = ("mobile-message", "mobile-call", "mobile-account")
_RAW_ROOTS = {ANDROID_TREE, IOS_TREE, "ios-backup", "android-adb-backup"}
# WHY: evidence identity: Databases that keep copies of the same records of one phone. Any other database copies only itself.
_TELEPHONY = frozenset({
    "android-telephony", "android-calls", "android-contacts", "android-google-messages", "android-samsung-messages", "android-samsung-logs",
})  # fmt: skip
# WHY: evidence identity: Databases whose rows can name the row of the telephony provider they were copied from.
LINKING_ROLES = _TELEPHONY - {"android-telephony", "android-contacts"}
LINK_SECONDS = 2
_PROVIDER_URI = re.compile(r"content://(sms|mms)/(\d+)")
_SERVICES = (
    ("imessage", ("imessage",)), ("whatsapp", ("whatsapp",)), ("facebook", ("facebook",)), ("telegram", ("telegram",)), ("signal", ("signal",)),
    ("kakaotalk", ("kakaotalk", "카카오톡")), ("line", ("line",)), ("instagram", ("instagram",)), ("text", ("sms", "mms", "rcs")),
)  # fmt: skip
_INCOMING_WORDS, _OUTGOING_WORDS = ("incoming", "received", "missed", "수신", "부재중"), ("outgoing", "dialed", "sent", "발신")

Citation = tuple[str, str, object]


def _person(value: object) -> str:
    text = str(value or "").strip().lower()
    digits = re.sub(r"\D", "", text)
    return text if "@" in text or len(digits) < 7 else digits[-8:]


def _people(value: object) -> str:
    return ",".join(sorted({_person(part) for part in str(value or "").split(",") if part.strip()}))


def _second(details: Mapping[str, object]) -> int | None:
    moment = parse_iso_utc(details.get("timestamp"))
    return None if moment is None or details.get("timestamp_timezone") == "local-unknown" else int(moment.timestamp())


def _text(details: Mapping[str, object]) -> str:
    return " ".join(str(details.get("message_text") or "").split())


def _seconds_long(details: Mapping[str, object]) -> str:
    match = re.match(r"\d+", str(details.get("duration_seconds") or "0"))
    return match[0] if match else ""


def _service_class(value: object) -> str:
    text = str(value or "").lower()
    return next((name for name, words in _SERVICES if any(re.search(rf"(?<![a-z]){word}(?![a-z])", text) for word in words)), "")


def store_of(source: NativeSource) -> tuple[object, ...]:
    """The phone, the Android user and the group of databases within which a repeated record is a copy."""
    if source.role in _TELEPHONY:
        family = "telephony"
    elif source.role == "android-messenger-msys":
        family = source.path.name.lower()  # WHY: evidence identity: the Facebook app and Messenger keep one database per account each
    elif source.role in ("android-accounts", "ios-accounts"):
        family = source.role
    else:
        # WHY: evidence identity: The app folder keeps WhatsApp and WhatsApp Business apart.
        folders = [part for part in source.logical_path.lower().split("/") if "." in part]
        family = f"{source.role}:{folders[0] if len(folders) > 1 else ''}"
    return source.shared_root, source.android_user, family


def record_key(artifact_type: str, details: Mapping[str, object]) -> tuple[object, ...] | None:
    """What a copy repeats: second, service, side, other person and text or length. None when one of them is not known."""
    if artifact_type == "mobile-account":
        named = [str(details.get(key) or "").lower() for key in ("account_type", "account_name", "account_identifier")]
        return (artifact_type, *named) if named[0] and named[1] else None
    second, direction, service = _second(details), details.get("direction"), str(details.get("service") or "").lower()
    if second is None or direction not in ("incoming", "outgoing", "draft") or not service:
        return None
    person = _people(details.get("counterpart") if artifact_type == "mobile-message" else details.get("phone_number"))
    if not person:
        return None
    said = _text(details) if artifact_type == "mobile-message" else (_seconds_long(details), details.get("call_type_code"))
    return (artifact_type, second, service, direction, person, said)


@dataclass
class _Original:
    citation: Citation
    second: int | None
    direction: object
    # WHY: evidence identity: The fields of the row itself, which gets a note when a copy says something else; emptied once no copy can follow.
    details: dict[str, object]
    # WHY: evidence identity: two equal messages in one database are two records; each copy database may repeat each of them once.
    repeated_in: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class _ExportRow:
    path: str
    index: int
    service: str
    direction: str
    sender: str
    recipient: str
    counterpart: str

    def is_record(self, artifact_type: str, details: Mapping[str, object]) -> bool:
        """The table states nothing else about the record, and it states who is on which side."""
        direction = details.get("direction")
        if self.direction and self.direction != direction:
            return False
        if artifact_type == "mobile-call":
            return True
        service, person = _service_class(details.get("service")), _people(details.get("counterpart"))
        if (self.service and service and self.service != service) or not person:
            return False
        stated = {"incoming": self.sender, "outgoing": self.recipient}.get(str(direction), "")
        return person == stated or bool(self.direction) and person == self.counterpart


def _differences(first: _Original, copy: _Original) -> list[str]:
    """What two linked rows say differently, in Korean. A person or a text that one of them lacks is no contradiction."""
    fields = []
    if first.second is not None and copy.second is not None and abs(first.second - copy.second) > LINK_SECONDS:
        fields.append("시각")
    if first.direction != copy.direction:
        fields.append("방향")
    people = _people(first.details.get("counterpart")), _people(copy.details.get("counterpart"))
    if all(people) and people[0] != people[1]:
        fields.append("상대")
    said, copied = _text(first.details), _text(copy.details)
    # WHY: format: the call log keeps the beginning of a long message only.
    shortened = copy.details.get("message_kind") == "samsung-message-log" and said.startswith(copied)
    # WHY: evidence identity: An MMS may miss its text in either store until it is downloaded; an SMS has one from the start.
    comparable = bool(said and copied) or first.details.get("message_kind") == "sms"
    if comparable and said != copied and not shortened:
        fields.append("본문")
    return fields


class DuplicateIndex:
    def __init__(self) -> None:
        self.rows: dict[tuple[object, ...], list[_Original]] = defaultdict(list)
        self.provider_rows: dict[tuple[object, ...], _Original] = {}
        self.exports: dict[tuple[object, ...], list[_ExportRow]] = defaultdict(list)
        self.devices: set[Path | None] = set()
        self.unmatched_export_rows = 0
        self.export_files: list[str] = []
        self.marked_exports = 0
        # WHY: evidence identity: Tables (sms, mms) of the telephony provider that were read, and its databases that were not read to the end.
        self.provider_tables: set[tuple[object, ...]] = set()
        self.unread_providers: dict[tuple[object, ...], set[Path]] = defaultdict(set)
        self.differing_rows = 0
        # WHY: evidence identity: Whether a database that can name rows of the telephony provider follows the one being read.
        self.links_expected = False

    def mark(self, source: NativeSource, artifact_type: str, details: dict[str, object]) -> bool:
        """Adds the duplicate fields to ``details``; True when an earlier database of the phone already holds the record."""
        if artifact_type not in TYPES:
            return False
        if artifact_type != "mobile-account":
            self.devices.add(source.shared_root)
            self._mark_export(artifact_type, details)
        store = store_of(source)
        here = (str(details["source_path"]), str(details["source_table"]), details["source_row_id"])
        original = _Original(here, _second(details), details.get("direction"), details)
        basis = "provider-row-id"
        first, differs = self._provider_row(store, source, original)
        if differs:
            return False
        if first is None:
            key = record_key(artifact_type, details)
            if key is None:
                return False
            known = self.rows[(*store, *key)]
            first, basis = next((item for item in known if item.citation[0] != here[0] and here[0] not in item.repeated_in), None), "same-record-fields"
            if first is None:
                known.append(original)
                if not self.links_expected or source.role != "android-telephony":
                    original.details = {}
                return False
        first.repeated_in.add(here[0])
        details["is_duplicate"] = True
        details["duplicate_basis"] = basis
        details["duplicate_of"] = {"source_path": first.citation[0], "source_table": first.citation[1], "source_row_id": first.citation[2]}
        details["duplicate_note_ko"] = "같은 휴대폰의 다른 DB에 있는 같은 기록의 사본입니다. 두 행을 한 건으로 세어야 합니다."
        return True

    def _provider_row(self, store: tuple[object, ...], source: NativeSource, row: _Original) -> tuple[_Original | None, bool]:
        """The row of the telephony provider this one names as its origin and repeats, and whether the two contradict each other."""
        match = _PROVIDER_URI.fullmatch(str(row.details.get("provider_uri") or ""))
        if match is None:
            return None, False
        key = (*store, match[1], match[2])
        if source.role == "android-telephony":
            if self.links_expected:
                self.provider_rows.setdefault(key, row)
            return None, False
        first = self.provider_rows.get(key)
        if first is None:
            # WHY: evidence identity: only Google Messages was checked against the provider on a phone; absence says nothing after a partial read.
            if source.role == "android-google-messages" and (*store, match[1]) in self.provider_tables and not self.unread_providers.get(store):
                row.details["provider_row_status"] = "absent"
                row.details["provider_row_note_ko"] = (
                    f"기본 문자 DB(mmssms.db)에는 이 행이 가리키는 {match[1]}/{match[2]}이(가) 없습니다. 지워졌을 수 있습니다. 추출할 때 최근 변경(-wal)이 빠져도 이렇게 보입니다."
                )
            return None, False
        if first.citation[0] == row.citation[0] or None in (first.second, row.second) or "unknown" in (first.direction, row.direction):
            return None, False
        fields = _differences(first, row)
        # WHY: evidence identity: what Samsung's numbers point to was not checked on a phone; without the same time they prove no link.
        if "시각" in fields and source.role != "android-google-messages":
            return None, False
        if not fields:
            return first, False
        for own, other in ((first, row), (row, first)):
            entry = {"source_path": other.citation[0], "source_table": other.citation[1], "source_row_id": other.citation[2], "fields_ko": fields}
            own.details.setdefault("content_differs", []).append(entry)  # type: ignore[attr-defined]
            own.details["content_differs_note_ko"] = (
                "행 번호로 이어진 다른 DB의 행과 내용이 다릅니다. 한쪽을 고쳤거나, 지운 뒤 같은 번호를 다시 썼을 수 있으나 단정할 수 없습니다. 두 행을 함께 확인하세요."
            )
        self.differing_rows += 1
        return None, True

    def forget_provider_rows(self, store: tuple[object, ...]) -> None:
        """Lets go of the rows of a store after its last copy was read."""
        for key in [key for key in self.provider_rows if key[: len(store)] == store]:
            self.provider_rows.pop(key).details = {}

    def _mark_export(self, artifact_type: str, details: dict[str, object]) -> None:
        key = _export_key(artifact_type, details)
        found = next((item for item in self.exports.get(key, ()) if item.is_record(artifact_type, details)), None) if key else None
        if found is None:
            return
        self.marked_exports += 1
        details["also_in_export"] = {"source_path": found.path, "source_index": found.index}
        details["duplicate_note_ko"] = "같은 기록이 내보내기 표에도 있습니다. 두 행을 한 건으로 세어야 합니다."

    def add_exports(self, root: Path, files: Iterable[Path]) -> None:
        """The message and call rows of the vendor export tables that lie beside the originals."""
        files = list(files)
        roots = [item for item in detect_mobile_acquisition_roots(root, files) if item.kind not in _RAW_ROOTS]
        for path in files if roots else ():
            owner = root_for_path(path, roots) if path.suffix.lower() in MOBILE_EXPORT_SUFFIXES else None
            if owner is None:
                continue
            try:
                if path.stat().st_size > MAX_EXPORT_BYTES:
                    continue
                snapshot = _ExportSnapshot(path)
            except OSError:
                continue  # WHY: evidence identity: the export collector reports the file
            hint, times, matched, index = owner.relative_hint(path), ExportTimes(path, snapshot.rows), False, -1
            for table in snapshot.tables:
                table_hint = hint / table.name if table.name else hint
                for exported in table.rows:
                    index += 1
                    row = normalize_keys(exported)
                    artifact_type = detect_artifact_type(row, table_hint)
                    if artifact_type not in ("mobile-message", "mobile-call"):
                        continue
                    matched = True
                    details = normalize_mobile_row(artifact_type, row, table_hint, times)
                    key = _export_key(artifact_type, details)
                    if key is None:
                        self.unmatched_export_rows += 1
                    else:
                        self.exports[key].append(_export_row(path, index, details))
            if matched:
                self.export_files.append(str(path))


def _export_key(artifact_type: str, details: Mapping[str, object]) -> tuple[object, ...] | None:
    second = _second(details)
    if second is None:
        return None
    if artifact_type == "mobile-message":
        return (artifact_type, second, _text(details))
    number = _person(str(details.get("phone_number") or "").split(",")[0])
    return (artifact_type, second, number, _seconds_long(details)) if number else None


def _export_row(path: Path, index: int, details: Mapping[str, object]) -> _ExportRow:
    stated = str(details.get("direction") or details.get("call_type") or "").lower()
    incoming, outgoing = (any(word in stated for word in words) for words in (_INCOMING_WORDS, _OUTGOING_WORDS))
    return _ExportRow(
        path=str(path),
        index=index,
        service=_service_class(details.get("service")),
        direction="" if incoming == outgoing else "incoming" if incoming else "outgoing",
        sender=_people(details.get("sender")),
        recipient=_people(details.get("recipient")),
        counterpart=_people(details.get("counterpart") or details.get("sender") or details.get("recipient")),
    )

"""Phone Link / Your Phone (휴대폰과 연결; plan r5-residual L1, re-audit §3 item 3): ``windows-phone-link``.

Per user profile, every device folder
``AppData\\Local\\Packages\\Microsoft.YourPhone_8wekyb3d8bbwe\\LocalCache\\Indexed\\<GUID>``
is read. Its ``System\\Database\\*.db`` files (``phone.db``, ``contacts.db``,
``calling.db``, ``photos.db``, ``settings.db`` …) are plaintext SQLite whose
columns change between app versions, so tables are recognised by *name and
columns* (alias lists), never by a fixed schema:

* ``phone-link-message`` — ``message`` / ``mms`` (+ ``mms_part`` text and
  attachment names) rows: thread, counterpart (``conversation.recipient_list``),
  direction, body, status, time.
* ``phone-link-call`` — ``call_history``-like rows: number, name, type, duration, start.
* ``phone-link-contact`` — ``contact`` rows joined with ``phonenumber`` /
  ``emailaddress`` by contact id.
* ``phone-link-photo`` — ``photo`` / ``media`` rows: name, taken/updated time,
  size, URI (metadata only — the synced image bytes are not read here; the
  file walk lists any cached files).
* ``phone-link-device`` — one per device folder: device GUID, database list
  (size, tables, rows), counts, caps and any device name/model column found.
* ``phone-link-parse-error`` — a database that could not be read (the
  collect continues with the next one).

Times: integer columns are decoded by magnitude (Windows FILETIME, Unix
s/ms/µs) and the chosen encoding is kept (``timestamp_encoding``); a text
time without an offset is never turned into an instant. Message/call type
codes follow the Android ``Telephony.Sms`` / ``CallLog.Calls`` constants the
app mirrors (``direction_source``); the raw code is always kept.
"""

from __future__ import annotations

import datetime as dt
import re
import sqlite3
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ...core.filetime import filetime_to_iso
from ...core.models import ArtifactRecord
from ...core.unread_evidence import note_damaged_start
from .._coverage import isolated_rows
from .common import collect_user_homes, open_sqlite_snapshot

PARSER = "windows-phone-link"
PARSER_VERSION = "windows-phone-link-v5"
SQLITE_HEADER = b"SQLite format 3\x00"
PACKAGE_DIRS = ("Microsoft.YourPhone_8wekyb3d8bbwe",)
MAX_DB_BYTES = 512 * 1024 * 1024
MAX_DBS_PER_DEVICE = 64
MAX_TABLES = 200
MAX_ROWS_PER_TABLE = 50_000
MAX_ROWS_PER_DEVICE = 200_000
MAX_TEXT_CHARS = 8_000
MAX_INVENTORY_FILES = 20_000
MAX_UNLINKED_ROWS = 500
"""Rows of a device summary that name no parent row, or several; ``…_count`` counts all."""

FILETIME_EPOCH_OFFSET = 11_644_473_600
SECONDS_2000 = 946_684_800
SECONDS_2100 = 4_102_444_800

MESSAGE_TABLES = frozenset({"message", "messages", "sms"})
MMS_TABLES = frozenset({"mms"})
MMS_PART_TABLES = frozenset({"mms_part", "mmspart", "part"})
CONVERSATION_TABLES = frozenset({"conversation", "conversations", "thread", "threads"})
CONTACT_TABLES = frozenset({"contact", "contacts"})
PHONE_TABLES = frozenset({"phonenumber", "phone_number", "phonenumbers"})
EMAIL_TABLES = frozenset({"emailaddress", "email_address", "emailaddresses"})
PHOTO_TABLES = frozenset({"photo", "photos", "media", "mediaitem", "media_item"})

TIME_ALIASES = ("timestamp", "date", "time", "datetime", "sent_time", "received_time", "last_updated_time", "creation_time")
BODY_ALIASES = ("body", "text", "message_body", "content", "subject")
FROM_ALIASES = ("from_address", "sender", "from", "sender_address")
TO_ALIASES = ("recipient_list", "recipients", "to", "to_address")
TYPE_ALIASES = ("type", "msg_box", "message_type", "box", "direction")
THREAD_ALIASES = ("thread_id", "conversation_id", "threadid")
ID_ALIASES = ("message_id", "id", "_id", "msg_id")
STATUS_ALIASES = ("status", "delivery_status")
READ_ALIASES = ("read", "is_read", "seen")
CALL_NUMBER_ALIASES = ("phone_number", "number", "address", "phonenumber", "display_phone_number")
CALL_NAME_ALIASES = ("display_name", "name", "contact_name", "cached_name")
CALL_TIME_ALIASES = ("start_time", "timestamp", "date", "call_time", "time")
CALL_TYPE_ALIASES = ("call_type", "type")
DURATION_ALIASES = ("duration", "duration_seconds", "call_duration")
CALL_EVENT_COLUMNS = (*CALL_TIME_ALIASES, *CALL_TYPE_ALIASES, *TIME_ALIASES, "direction")
NUMBER_LIST_TABLE = re.compile(r"(?:block|black|white|allow|deny|reject|spam)[a-z]*_?(?:list|number|contact)")
"""A list of numbers to block or allow can have a type and the date of its entry, but its rows are no calls."""
# WHY: format: Android MMS programs name the text of a slide in the part ("text_0.txt", "text000001.txt"); it is what the sender typed.
SLIDE_TEXT_NAME = re.compile(r"(?:smil|text|part)?[-_.]?\d*(?:\.(?:txt|html?))?|text/(?:plain|html)", re.IGNORECASE)
SMIL_TEXT = re.compile(r"""<text\b[^>]*?\bsrc\s*=\s*["']?(?:cid:)?([^"'\s>]+)""", re.IGNORECASE)
CONTACT_ID_ALIASES = ("contact_id", "id", "_id")
CONTACT_NAME_ALIASES = ("display_name", "name", "full_name", "nickname")
PHONE_VALUE_ALIASES = ("display_phone_number", "phone_number", "number", "normalized_number")
EMAIL_VALUE_ALIASES = ("address", "email_address", "email", "value")
PHOTO_NAME_ALIASES = ("name", "file_name", "filename", "display_name", "title")
PHOTO_TAKEN_ALIASES = ("taken_time", "date_taken", "datetaken", "taken_at", "capture_time")
PHOTO_UPDATED_ALIASES = ("last_updated_time", "last_modified_time", "date_modified", "modified_time", "last_seen_time")
PHOTO_SIZE_ALIASES = ("size", "file_size", "size_bytes")
PHOTO_URI_ALIASES = ("uri", "media_uri", "path", "file_path", "content_uri")
PHOTO_MIME_ALIASES = ("mime_type", "mimetype", "content_type")
PHOTO_ID_ALIASES = ("media_id", "photo_id", "id", "_id")
DEVICE_FIELD_ALIASES = ("device_name", "friendly_name", "model", "manufacturer", "os_version", "android_version", "brand")

SMS_TYPE_LABELS = {1: ("incoming", "수신"), 2: ("outgoing", "발신"), 3: ("draft", "임시 저장"), 4: ("outgoing", "발신 대기"),
                   5: ("outgoing", "발신 실패"), 6: ("outgoing", "발신 대기열")}
CALL_TYPE_LABELS = {1: "수신", 2: "발신", 3: "부재중", 4: "음성사서함", 5: "거절", 6: "차단", 7: "다른 기기에서 받음"}
_SECRET_MARKERS = ("token", "password", "secret", "key", "credential", "auth")


def decode_phone_time(value: object) -> tuple[str, str]:
    """``(ISO-8601 UTC, encoding)``; ``("", "")`` when the value is not a plausible 2000–2099 instant."""
    if value is None or isinstance(value, bool) or value == "":
        return "", ""
    number: float | None = None
    if isinstance(value, (int, float)):
        number = float(value)
    else:
        text = str(value).strip()
        if re.fullmatch(r"-?\d{9,19}(?:\.\d+)?", text):
            value = float(text) if "." in text else int(text)
            number = float(value)
        else:
            candidate = text.replace("Z", "+00:00").replace(" ", "T", 1)
            candidate = re.sub(r"(\.\d{6})\d+", r"\1", candidate)
            try:
                moment = dt.datetime.fromisoformat(candidate)
            except ValueError:
                return "", ""
            if moment.tzinfo is None or not 2000 <= moment.year < 2100:
                return "", ""
            return moment.astimezone(dt.timezone.utc).isoformat(), "iso-8601"
    if number is None or number <= 0:
        return "", ""
    for encoding, seconds in (
        ("windows-filetime", number / 10_000_000 - FILETIME_EPOCH_OFFSET if number > 1e17 else None),
        ("unix-us", number / 1e6 if 1e14 < number < 1e17 else None),
        ("unix-ms", number / 1e3 if 1e11 < number <= 1e14 else None),
        ("unix-s", number if number <= 1e11 else None),
    ):
        if seconds is not None and SECONDS_2000 <= seconds <= SECONDS_2100:
            if encoding == "windows-filetime":
                # WHY: float keeps 15 of the 18 FILETIME digits and moves the timestamp by microseconds.
                return filetime_to_iso(int(value)) or "", encoding  # type: ignore[call-overload]
            return dt.datetime.fromtimestamp(seconds, dt.timezone.utc).isoformat(), encoding
    return "", ""


def _pick(row: Mapping[str, object], aliases: Sequence[str]) -> tuple[str, object]:
    for alias in aliases:
        value = row.get(alias)
        if value not in (None, ""):
            return alias, value
    return "", None


def _pick_time(row: Mapping[str, object], aliases: Sequence[str]) -> tuple[str, object, str, str]:
    for key in aliases:
        value = row.get(key)
        if value not in (None, ""):
            iso, encoding = decode_phone_time(value)
            if iso:
                return key, value, iso, encoding
    return *_pick(row, aliases), "", ""


def _text(value: object, limit: int | None = 512) -> str:
    if value is None or isinstance(value, (bytes, bytearray)):
        return ""
    return str(value).strip()[:limit]


def _int(value: object) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _raw_sample(row: Mapping[str, object], limit: int = 24, text_limit: int = 200) -> dict[str, object]:
    sample: dict[str, object] = {}
    for key, value in row.items():
        if len(sample) >= limit:
            break
        if any(marker in str(key).lower() for marker in _SECRET_MARKERS):
            continue
        if isinstance(value, (bytes, bytearray)):
            sample[key] = f"<{len(value)} bytes>"
        elif isinstance(value, str):
            sample[key] = value[:text_limit]
        elif isinstance(value, (int, float)) or value is None:
            sample[key] = value
    return sample


@dataclass
class _DeviceRun:
    user: str
    device_dir: Path
    rows: list[ArtifactRecord] = field(default_factory=list)
    errors: list[ArtifactRecord] = field(default_factory=list)
    databases: list[dict[str, object]] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    device_fields: dict[str, str] = field(default_factory=dict)
    capped: list[str] = field(default_factory=list)

    def cap(self, reason: str) -> None:
        if reason not in self.capped:
            self.capped.append(reason)

    @property
    def device_id(self) -> str:
        return self.device_dir.name


class WindowsPhoneLinkProvider:
    name = "windows-phone-link"
    collector_kind = "windows-phone-link"
    description = "Phone Link / Your Phone (휴대폰과 연결): synced messages, calls, contacts, photos and device folders"
    target_platform = "windows"

    def __init__(self) -> None:
        self.collection_notes: list[str] = []

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = []
        found = False
        for record in collect_user_homes(self.name, root, self._collect_user):
            found = True
            yield record
        if not found:
            self.collection_notes.append("휴대폰과 연결(Phone Link/Your Phone) 기기 폴더(LocalCache\\Indexed\\<GUID>)가 사용자 프로필에서 발견되지 않았습니다.")

    def _collect_user(self, user_home: Path) -> Iterable[ArtifactRecord]:
        for package in PACKAGE_DIRS:
            indexed = user_home / "AppData" / "Local" / "Packages" / package / "LocalCache" / "Indexed"
            yield from isolated_rows(
                self.name, indexed, lambda path=indexed: self._collect_package(user_home, path), subject_ko="휴대폰과 연결 폴더를"
            )

    def _collect_package(self, user_home: Path, indexed: Path) -> Iterable[ArtifactRecord]:
        if not indexed.is_dir():
            return
        for device_dir in sorted((item for item in indexed.iterdir() if item.is_dir()), key=lambda item: item.name.lower()):
            run = _DeviceRun(user=user_home.name, device_dir=device_dir)
            self._collect_device(run)
            yield self._device_row(run)
            yield from run.rows
            yield from run.errors
            if run.capped:
                self.collection_notes.append(f"휴대폰과 연결({run.user}, {run.device_id}): 상한 도달 — {', '.join(run.capped)}")

    # -- one device folder -------------------------------------------------------------------

    def _collect_device(self, run: _DeviceRun) -> None:
        candidates: list[Path] = []
        for pattern in ("System/Database/*.db", "System/*.db", "*.db"):
            try:
                candidates.extend(item for item in run.device_dir.glob(pattern) if item.is_file())
            except OSError:
                continue
        seen: set[str] = set()
        ordered = []
        for path in sorted(candidates, key=lambda item: str(item).lower()):
            if str(path).lower() not in seen:
                seen.add(str(path).lower())
                ordered.append(path)
        if len(ordered) > MAX_DBS_PER_DEVICE:
            run.cap("database-count-cap")
            ordered = ordered[:MAX_DBS_PER_DEVICE]
        for path in ordered:
            try:
                self._database(run, path)
            except Exception as exc:  # a damaged database never stops the device
                run.databases.append({"path": str(path), "name": path.name, "status": "parse-error"})
                run.errors.append(
                    ArtifactRecord(
                        provider=self.name,
                        artifact_type="phone-link-parse-error",
                        path=str(path),
                        supported=True,
                        details={
                            **self._base(run, path, "none", table=""),
                            "parser_error": True,
                            "coverage_status": "parser-error",
                            "error_type": type(exc).__name__,
                            "error": str(exc)[:500],
                            "reason_ko": f"휴대폰과 연결 DB({path.name})를 읽지 못해 건너뜀({type(exc).__name__}); 다른 DB는 계속 처리",
                            "timestamp": "",
                            "timestamp_source": "none-parse-error",
                        },
                    )
                )

    def _base(self, run: _DeviceRun, path: Path, recovery_method: str, *, table: str) -> dict[str, object]:
        return {
            "parser": PARSER,
            "parser_version": PARSER_VERSION,
            "app": "Phone Link",
            "app_label_ko": "휴대폰과 연결",
            "user": run.user,
            "device_id": run.device_id,
            "recovery_method": recovery_method,
            "source_path": str(path),
            "source_table": table,
            "source_format": "sqlite",
            "reportability": "triage",
            "validation_required": True,
        }

    def _add(self, run: _DeviceRun, artifact_type: str, path: Path, details: dict[str, object]) -> bool:
        data_rows = sum(run.counts.values())
        if data_rows >= MAX_ROWS_PER_DEVICE:
            run.cap("device-row-cap")
            return False
        run.rows.append(ArtifactRecord(provider=self.name, artifact_type=artifact_type, path=str(path), supported=True, details=details))
        run.counts[artifact_type] = run.counts.get(artifact_type, 0) + 1
        return True

    def _database(self, run: _DeviceRun, path: Path) -> None:
        size = path.stat().st_size
        with path.open("rb") as handle:
            header = handle.read(16)
        entry: dict[str, object] = {"path": str(path), "name": path.name, "bytes": size}
        if header != SQLITE_HEADER:
            entry["status"] = "not-sqlite" if header else "empty"
            run.databases.append(entry)
            note_damaged_start(path)
            return
        if size > MAX_DB_BYTES:
            entry["status"] = "skipped-size-cap"
            run.cap("database-size-cap")
            run.databases.append(entry)
            return
        with open_sqlite_snapshot(path) as connection:
            connection.execute("SELECT name FROM sqlite_master LIMIT 1").fetchall()
            names = [str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()]
            total_tables = len(names)
            if total_tables > MAX_TABLES:
                run.cap("table-count-cap")
                known = (MESSAGE_TABLES | MMS_TABLES | MMS_PART_TABLES | CONVERSATION_TABLES | CONTACT_TABLES
                         | PHONE_TABLES | EMAIL_TABLES | PHOTO_TABLES)
                names.sort(key=lambda name: 0 if name.lower() in known else 1 if re.search("call|device", name, re.IGNORECASE) else 2)
                names = names[:MAX_TABLES]
            tables = {name.lower(): name for name in names if re.fullmatch(r"[A-Za-z0-9_]+", name)}
            table_rows: dict[str, list[dict[str, object]]] = {}

            def rows_of(lowered: str) -> list[dict[str, object]]:
                if lowered not in table_rows:
                    table_rows[lowered] = self._select(run, connection, tables[lowered])
                return table_rows[lowered]

            unlinked: dict[str, dict[tuple[str, int], dict[str, object] | None]] = {}

            def linked_rows(parent, children, references, label):
                """``(parent row index, child row)`` for every parent row that a child row names; no pair when its keys disagree."""
                indexes: dict[str, dict[str, set[int]]] = {}
                primary = [str(col[1]).lower() for col in connection.execute(f'PRAGMA table_info("{parent}")') if col[5]]

                def index_of(alias):
                    if alias not in indexes:
                        lookup = indexes[alias] = {}
                        for index, record in enumerate(rows_of(parent)):
                            if record.get(alias) not in (None, ""):
                                lookup.setdefault(str(record[alias]), set()).add(index)
                    return indexes[alias]

                pending = unlinked.setdefault(label, {})
                for child in tables:
                    if child not in children:
                        continue
                    targets, elsewhere = {}, set()
                    for fk in connection.execute(f'PRAGMA foreign_key_list("{child}")'):
                        if fk[2].lower() == parent:
                            targets[fk[3].lower()] = (fk[4].lower(),) if fk[4] else tuple(primary[fk[1]:fk[1] + 1])
                        elif fk[2].lower() in tables:
                            elsewhere.add(fk[3].lower())
                    # WHY: schema: a column of the same name in both tables is the shared key; other id columns only guess at it.
                    named = targets or {
                        key: (key,) if index_of(key) else aliases for key, aliases in references.items() if key not in elsewhere
                    }
                    for position, row in enumerate(rows_of(child)):
                        groups = []
                        for key, aliases in named.items():
                            if row.get(key) not in (None, ""):
                                groups += [found for alias in aliases if (found := index_of(alias).get(str(row[key])))]
                        if groups and all(group == groups[0] for group in groups):
                            pending[child, position] = None
                            for index in sorted(groups[0]):
                                yield index, row
                        else:
                            pending.setdefault((child, position), row)

            threads = self._thread_names(rows_of, tables)
            read_tables: list[str] = []
            for lowered, original in tables.items():
                columns = {str(item[1]).lower() for item in connection.execute(f'PRAGMA table_info("{original}")').fetchall()}
                if lowered in MESSAGE_TABLES and columns & set(BODY_ALIASES):
                    self._messages(run, path, original, rows_of(lowered), threads, {}, mms=False)
                elif lowered in MMS_TABLES:
                    references = dict.fromkeys(("message_id", "mms_id", "msg_id", "mid"), ID_ALIASES)
                    parts = self._mms_parts(linked_rows(lowered, MMS_PART_TABLES, references, "unlinked_parts"))
                    self._messages(run, path, original, rows_of(lowered), threads, parts, mms=True)
                elif "call" in lowered and columns.intersection(CALL_NUMBER_ALIASES) and (
                    lowered in {"calls", "call_log", "calllog", "call_history", "callhistory"}
                    or columns.intersection(DURATION_ALIASES)
                    or (not NUMBER_LIST_TABLE.search(lowered) and columns.intersection(CALL_EVENT_COLUMNS))
                ):
                    self._calls(run, path, original, rows_of(lowered))
                elif lowered in CONTACT_TABLES and columns & set(CONTACT_NAME_ALIASES):
                    references = {"contact_id": CONTACT_ID_ALIASES, "raw_contact_id": ("raw_contact_id",)}
                    phones = self._contact_values(linked_rows(lowered, PHONE_TABLES, references, "unlinked_contact_values"), PHONE_VALUE_ALIASES)
                    emails = self._contact_values(linked_rows(lowered, EMAIL_TABLES, references, "unlinked_contact_values"), EMAIL_VALUE_ALIASES)
                    self._contacts(run, path, original, rows_of(lowered), phones, emails)
                elif lowered in PHOTO_TABLES and columns & set(PHOTO_NAME_ALIASES + PHOTO_URI_ALIASES):
                    self._photos(run, path, original, rows_of(lowered))
                elif "device" in lowered and columns & set(DEVICE_FIELD_ALIASES) and rows_of(lowered):
                    for key in DEVICE_FIELD_ALIASES:
                        value = _text(rows_of(lowered)[0].get(key), 200)
                        if value and key not in run.device_fields:
                            run.device_fields[key] = value
                else:
                    continue
                read_tables.append(original)
            for label, pending in unlinked.items():
                loose = [(child, row) for (child, _position), row in pending.items() if row is not None]
                if loose:
                    entry[label] = [
                        {"table": child, "fields": _raw_sample(row, text_limit=MAX_TEXT_CHARS)} for child, row in loose[:MAX_UNLINKED_ROWS]
                    ]
                    entry[f"{label}_count"] = len(loose)
                    if len(loose) > MAX_UNLINKED_ROWS:
                        run.cap(f"{label.replace('_', '-')}-cap")
            entry.update(
                {
                    "status": "read",
                    "tables": names[:60],
                    "table_count": total_tables,
                    "tables_mapped": read_tables,
                    "rows_read": {tables[key]: len(value) for key, value in table_rows.items()},
                }
            )
        run.databases.append(entry)

    def _select(self, run: _DeviceRun, connection: sqlite3.Connection, table: str) -> list[dict[str, object]]:
        cursor = connection.execute(f'SELECT * FROM "{table}" LIMIT ?', (MAX_ROWS_PER_TABLE + 1,))
        names = [str(item[0]).lower() for item in cursor.description or ()]
        rows = [dict(zip(names, row, strict=False)) for row in cursor.fetchall()]
        if len(rows) > MAX_ROWS_PER_TABLE:
            run.cap(f"table-row-cap:{table}")
            rows = rows[:MAX_ROWS_PER_TABLE]
        return rows

    @staticmethod
    def _thread_names(rows_of, tables: Mapping[str, str]) -> dict[str, tuple[str, str]]:
        """Thread id → participant list and display title."""
        threads: dict[str, tuple[str, str]] = {}
        for lowered in tables:
            if lowered not in CONVERSATION_TABLES:
                continue
            for row in rows_of(lowered):
                _tk, thread = _pick(row, THREAD_ALIASES + ("id", "_id"))
                _rk, recipients = _pick(row, TO_ALIASES)
                _nk, title = _pick(row, ("display_name", "name"))
                if thread is not None:
                    people, name = threads.get(str(thread), ("", ""))
                    threads[str(thread)] = _text(recipients) or people, _text(title) or name
        return threads

    @staticmethod
    def _mms_parts(rows) -> dict[int, dict[str, list]]:
        """MMS row index → what its slides say, its attached file names and the text that those files hold."""
        messages: dict[int, list[Mapping[str, object]]] = {}

        def sequence(item):
            value = _int(item[1].get("seq"))
            return (0, value) if value is not None and value >= 0 else (1, 0)

        for index, row in sorted(rows, key=sequence):
            messages.setdefault(index, []).append(row)
        name_columns = ("name", "file_name", "filename", "cl", "fn")
        parts: dict[int, dict[str, list]] = {}
        for index, own in messages.items():
            slides: set[str] = set()
            read = []
            for row in own:
                content_type = _text(row.get("content_type") or row.get("ct"))
                mime = content_type.partition(";")[0].strip().lower()
                text = _text(_pick(row, ("text", "body", "content"))[1], None)
                if mime == "application/smil":
                    slides.update(SMIL_TEXT.findall(text))
                    continue
                names = [name for key in name_columns if (name := _text(row.get(key)))]
                read.append((mime in {"", "text/plain", "text/html"}, names, content_type, text, _text(row.get("cid")).strip("<>"), _text(row.get("cd"))))

            def typed(part, slides=slides) -> bool:
                plain, names, _type, _said, content_id, disposition = part
                return plain and not disposition.lower().startswith("attachment") and (
                    not names or not slides.isdisjoint((*names, content_id)) or all(SLIDE_TEXT_NAME.fullmatch(name) for name in names)
                )

            # WHY: format: as in an EML, a named text is an attached file unless the message has no other text.
            only_named = not any(typed(part) and part[3] for part in read)
            bucket = parts[index] = {"text": [], "files": [], "file_texts": []}
            for part in read:
                plain, names, content_type, text, _content_id, disposition = part
                if typed(part) or (only_named and plain and text and not disposition.lower().startswith("attachment")):
                    bucket["text"].append(text)
                elif names or content_type:
                    bucket["files"].append(names[0] if names else content_type)
                    if text:
                        bucket["file_texts"].append({"name": names[0] if names else content_type, "text": text[:MAX_TEXT_CHARS],
                                                     **({"truncated": True} if len(text) > MAX_TEXT_CHARS else {})})
        return parts

    @staticmethod
    def _contact_values(rows, aliases: Sequence[str]) -> dict[int, list[str]]:
        values: dict[int, list[str]] = {}
        for index, row in rows:
            _vk, value = _pick(row, aliases)
            if value is not None:
                bucket = values.setdefault(index, [])
                if _text(value) not in bucket and len(bucket) < 20:
                    bucket.append(_text(value))
        return values

    # -- row mappers -------------------------------------------------------------------------

    def _messages(self, run: _DeviceRun, path: Path, table: str, rows: list[dict[str, object]], threads: Mapping[str, tuple[str, str]],
                  parts: Mapping[int, Mapping[str, list[str]]], *, mms: bool) -> None:
        for index, row in enumerate(rows):
            _id_key, message_id = _pick(row, ID_ALIASES)
            body_key, body = _pick(row, BODY_ALIASES)
            part = parts.get(index)
            text = _text(body, None)
            if part and part.get("text"):
                text = " ".join([text, *part["text"]]).strip()
            truncated = len(text) > MAX_TEXT_CHARS
            if truncated:
                run.cap("message-text-cap")
            attachments = list(part.get("files", [])) if part else []
            attachment_texts = list(part.get("file_texts", [])) if part else []
            time_key, time_value, iso, encoding = _pick_time(row, TIME_ALIASES)
            type_key, type_value = _pick(row, TYPE_ALIASES)
            code = _int(type_value)
            direction, direction_ko = SMS_TYPE_LABELS.get(code, ("unknown", "불명")) if code is not None else ("unknown", "불명")
            _tk, thread = _pick(row, THREAD_ALIASES)
            _fk, sender = _pick(row, FROM_ALIASES)
            _rk, recipients = _pick(row, TO_ALIASES)
            _ak, address = _pick(row, ("address",))
            participants, title = threads.get(str(thread), ("", "")) if thread is not None else ("", "")
            author = _text(sender)
            # WHY: schema: a message to a group has one address in its own row; the conversation lists every recipient.
            counterpart = _text(recipients) or participants or _text(address) or author
            if direction == "outgoing":
                author = ""
            elif direction == "incoming":
                counterpart = author or _text(address) or participants
                author = author or _text(address) or ("" if re.search(r"[,;|\n]", participants) else participants)
            _sk, status = _pick(row, STATUS_ALIASES)
            _rd, read = _pick(row, READ_ALIASES)
            details = {
                **self._base(run, path, "sqlite-table", table=table),
                "source_row": index,
                "message_kind": "mms" if mms else "sms",
                "message_id": _text(message_id, 120),
                "thread_id": _text(thread, 120),
                "conversation_title": title or participants,
                "counterpart": counterpart,
                "sender": author,
                "recipient": counterpart if direction == "outgoing" else _text(recipients),
                "direction": direction,
                "direction_ko": direction_ko,
                "direction_code": code,
                "direction_source": f"column:{type_key} (Android Telephony.Sms 상수)" if type_key else "",
                "message_text": text[:MAX_TEXT_CHARS],
                "message_text_length": len(text),
                "message_text_truncated": truncated,
                "message_text_preview": text[:500],
                "body_column": body_key,
                "attachments": attachments,
                **({"attachment_texts": attachment_texts} if attachment_texts else {}),
                "attachment_count": len(attachments),
                "status": _text(status, 60),
                "read_state": {"1": "읽음", "true": "읽음", "0": "읽지 않음", "false": "읽지 않음"}.get(_text(read).casefold(), ""),
                "timestamp": iso,
                "timestamp_kind": "message" if iso else "",
                "timestamp_source": f"column:{time_key}" if iso else ("unparsed:" + time_key if time_key else "none"),
                "timestamp_encoding": encoding,
                "timestamp_raw": _text(time_value, 60),
                "deleted_state": "live",
                "coverage_status": "partial" if truncated else "mapped",
                "raw_fields": _raw_sample(row),
            }
            if not self._add(run, "phone-link-message", path, details):
                return

    def _calls(self, run: _DeviceRun, path: Path, table: str, rows: list[dict[str, object]]) -> None:
        for index, row in enumerate(rows):
            _nk, number = _pick(row, CALL_NUMBER_ALIASES)
            _dk, name = _pick(row, CALL_NAME_ALIASES)
            time_key, time_value, iso, encoding = _pick_time(row, CALL_TIME_ALIASES)
            type_key, type_value = _pick(row, CALL_TYPE_ALIASES)
            code = _int(type_value)
            _durk, duration = _pick(row, DURATION_ALIASES)
            details = {
                **self._base(run, path, "sqlite-table", table=table),
                "source_row": index,
                "phone_number": _text(number, 80),
                "contact_name": _text(name, 200),
                "call_type": CALL_TYPE_LABELS.get(code, "불명") if code is not None else "불명",
                "call_type_code": code,
                "call_type_source": f"column:{type_key} (Android CallLog.Calls 상수)" if type_key else "",
                "duration_seconds": _int(duration),
                "timestamp": iso,
                "timestamp_kind": "call-start" if iso else "",
                "timestamp_source": f"column:{time_key}" if iso else ("unparsed:" + time_key if time_key else "none"),
                "timestamp_encoding": encoding,
                "timestamp_raw": _text(time_value, 60),
                "coverage_status": "mapped",
                "raw_fields": _raw_sample(row),
            }
            if not self._add(run, "phone-link-call", path, details):
                return

    def _contacts(self, run: _DeviceRun, path: Path, table: str, rows: list[dict[str, object]],
                  phones: Mapping[int, list[str]], emails: Mapping[int, list[str]]) -> None:
        for index, row in enumerate(rows):
            _ik, contact_id = _pick(row, CONTACT_ID_ALIASES)
            _nk, name = _pick(row, CONTACT_NAME_ALIASES)
            numbers = list(phones.get(index, []))
            mails = list(emails.get(index, []))
            for key in ("phone_number", "number"):
                if not numbers and _text(row.get(key)):
                    numbers.append(_text(row.get(key)))
            for key in ("email_address", "email"):
                if not mails and _text(row.get(key)):
                    mails.append(_text(row.get(key)))
            details = {
                **self._base(run, path, "sqlite-table", table=table),
                "source_row": index,
                "contact_id": _text(contact_id, 120),
                "contact_name": _text(name, 200),
                "display_name": _text(name, 200),
                "phone": numbers[0] if numbers else "",
                "phones": numbers,
                "email": mails[0] if mails else "",
                "emails": mails,
                "timestamp": "",
                "timestamp_source": "none-contact-row",
                "coverage_status": "mapped",
                "raw_fields": _raw_sample(row),
            }
            if not self._add(run, "phone-link-contact", path, details):
                return

    def _photos(self, run: _DeviceRun, path: Path, table: str, rows: list[dict[str, object]]) -> None:
        for index, row in enumerate(rows):
            _nk, name = _pick(row, PHOTO_NAME_ALIASES)
            taken_key, taken, taken_iso, taken_encoding = _pick_time(row, PHOTO_TAKEN_ALIASES)
            updated_key, updated, updated_iso, updated_encoding = _pick_time(row, PHOTO_UPDATED_ALIASES)
            _sk, size = _pick(row, PHOTO_SIZE_ALIASES)
            _uk, uri = _pick(row, PHOTO_URI_ALIASES)
            _mk, mime = _pick(row, PHOTO_MIME_ALIASES)
            _ik, media_id = _pick(row, PHOTO_ID_ALIASES)
            if taken_iso:
                timestamp, kind, source, encoding = taken_iso, "photo-taken", f"column:{taken_key}", taken_encoding
            elif updated_iso:
                timestamp, kind, source, encoding = updated_iso, "photo-synced", f"column:{updated_key}", updated_encoding
            else:
                timestamp, kind, source, encoding = "", "", "none", ""
            details = {
                **self._base(run, path, "sqlite-table", table=table),
                "source_row": index,
                "media_id": _text(media_id, 120),
                "file_name": _text(name, 260),
                "media_uri": _text(uri, 1024),
                "mime_type": _text(mime, 80),
                "file_size": _int(size),
                "taken_at": taken_iso,
                "updated_at": updated_iso,
                "width": _int(row.get("width")),
                "height": _int(row.get("height")),
                "timestamp": timestamp,
                "timestamp_kind": kind,
                "timestamp_source": source,
                "timestamp_encoding": encoding,
                "coverage_status": "mapped",
                "raw_fields": _raw_sample(row),
            }
            if not self._add(run, "phone-link-photo", path, details):
                return

    def _device_row(self, run: _DeviceRun) -> ArtifactRecord:
        file_count, total, truncated = 0, 0, False
        try:
            for item in run.device_dir.rglob("*"):
                if file_count >= MAX_INVENTORY_FILES:
                    truncated = True
                    break
                if item.is_file():
                    file_count += 1
                    try:
                        total += item.stat().st_size
                    except OSError:
                        continue
        except OSError:
            truncated = True
        data_rows = sum(run.counts.values())
        details = {
            **self._base(run, run.device_dir, "filesystem-inventory", table=""),
            "source_format": "directory",
            "device_name": run.device_fields.get("device_name") or run.device_fields.get("friendly_name", ""),
            "device_model": run.device_fields.get("model", ""),
            "device_manufacturer": run.device_fields.get("manufacturer") or run.device_fields.get("brand", ""),
            "device_os_version": run.device_fields.get("os_version") or run.device_fields.get("android_version", ""),
            "databases": run.databases,
            "database_count": len(run.databases),
            "message_rows": run.counts.get("phone-link-message", 0),
            "call_rows": run.counts.get("phone-link-call", 0),
            "contact_rows": run.counts.get("phone-link-contact", 0),
            "photo_rows": run.counts.get("phone-link-photo", 0),
            "parse_error_count": len(run.errors),
            "file_count": file_count,
            "total_bytes": total,
            "files_truncated": truncated,
            "caps_hit": list(run.capped),
            "reason_ko": "" if data_rows else "기기 폴더는 있으나 메시지·통화·연락처·사진 행으로 해석된 표가 없습니다(동기화 안 함·삭제·미확인 스키마).",
            "coverage_status": "rows-recovered" if data_rows else "inventory-only",
            "timestamp": "",
            "timestamp_source": "none-device-row",
        }
        return ArtifactRecord(provider=self.name, artifact_type="phone-link-device", path=str(run.device_dir), supported=True, details=details)

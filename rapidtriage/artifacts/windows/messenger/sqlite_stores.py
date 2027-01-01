"""SQLite stores: plaintext databases mapped by column names, plus the Viber and Facebook Messenger joins."""

from __future__ import annotations

import sqlite3
from collections import Counter
from collections.abc import Mapping
from pathlib import Path

from ....core.unread_evidence import note_unknown_start, note_zeroed_start
from ..._shared import read_prefix
from ...mobile.helpers import (
    chat_table_is_message_candidate,
    safe_sqlite_identifier,
    sqlite_columns,
    sqlite_table_names,
)
from ...mobile.messengers import chat_app_profile
from ..common import open_sqlite_snapshot
from .app_run import AppRun
from .classify import (
    Candidate,
    _looks_like_message_table,
    _lower_map,
    classify_object,
    parse_chat_time,
)
from .file_stores import read_encrypted_store
from .files import SQLITE_HEADER, _snapshot_size
from .vocabulary import CONTACT_STRONG_KEYS

VIBER_UNLINKED_KO = "이벤트 번호가 없거나 한 행으로 정해지지 않아 Events 행과 Messages 행을 연결하지 않았습니다. 원래 값은 raw_fields에 있습니다."


def read_sqlite_store(run: AppRun, path: Path) -> None:
    header = read_prefix(path, 16)
    if header != SQLITE_HEADER:
        (note_unknown_start if run.spec.encryption_state.startswith("plaintext") else note_zeroed_start)(path)
        read_encrypted_store(run, path)
        return
    provenance: dict[str, object] = {}
    run.store_path = path
    run.owner = ""  # the account owner is per database (one Skype main.db per account)
    snapshot_bytes = _snapshot_size(path)
    if not run.can_read(snapshot_bytes):
        run.stores.append({"path": str(path), "kind": "sqlite", "bytes": snapshot_bytes, "status": "skipped-app-byte-cap"})
        return
    run.bytes_read += snapshot_bytes  # the snapshot copy (database + journal/WAL) counts as bytes read
    with open_sqlite_snapshot(path, provenance=provenance) as connection:
        # Probe the schema outside the helpers (which swallow errors): a damaged DB must become a parse-error row.
        connection.execute("SELECT name FROM sqlite_master LIMIT 1").fetchall()
        tables = sqlite_table_names(connection)
        profile = chat_app_profile(run.spec.profile_service) or {}
        profile_tables = tuple(str(item) for item in profile.get("message_tables", ()))
        store = {"path": str(path), "kind": "sqlite", "encryption_state": "plaintext-sqlite", "status": "read"}
        if len(tables) > run.limits.max_sqlite_tables:
            run.cap("sqlite-table-cap")
            store["tables_skipped"] = len(tables) - run.limits.max_sqlite_tables
            priority = set(profile_tables)
            if run.spec.app_id == "skype":
                priority.update(("accounts", "transfers"))
            elif run.spec.sqlite_mapper == "viber":
                priority.update(("events", "contact", "chatinfo"))
            elif run.spec.sqlite_mapper == "fb-msys":
                priority.add("contacts")
            tables.sort(key=lambda name: name.lower() not in priority)
            tables = sorted(tables[:run.limits.max_sqlite_tables])
        store["tables"] = len(tables)
        lowered = {table.lower(): table for table in tables}
        mapper = _SQLITE_MAPPERS.get(run.spec.sqlite_mapper)
        if mapper is not None and mapper(run, path, connection, lowered, provenance):
            store["mapper"] = run.spec.sqlite_mapper
        else:
            store["tables_read"] = _generic_tables(run, path, connection, lowered, tables, profile_tables, provenance)
    run.stores.append(store)


def _generic_tables(run: AppRun, path: Path, connection: sqlite3.Connection, lowered: Mapping[str, str], tables: list[str],
                    profile_tables: tuple[str, ...], provenance: Mapping[str, object]) -> int:
    """Emit the rows of every table that looks like messages, contacts or files; returns how many were read."""
    if "accounts" in lowered:
        owner_row = _select(run, connection, lowered["accounts"], ("skypename", "fullname"), 1)
        if owner_row:
            run.owner = str(owner_row[0].get("skypename") or "")
    conversations: dict[str, str] = {}
    if "conversations" in lowered:
        for item in _select(run, connection, lowered["conversations"], ("id", "displayname", "identity"), run.limits.max_sqlite_rows):
            conversations[str(item.get("id"))] = str(item.get("displayname") or item.get("identity") or "")
    tables_read = 0
    for table in tables:
        columns = sqlite_columns(connection, table)
        if not columns or not safe_sqlite_identifier(table):
            continue
        lowered_columns = {column.lower() for column in columns}
        skype_transfer = table.lower() == "transfers" and {"filename", "partner_handle"} <= lowered_columns
        interesting = (
            skype_transfer
            or chat_table_is_message_candidate(table, columns, profile_tables)
            or _looks_like_message_table(lowered_columns)
            or bool(lowered_columns & set(CONTACT_STRONG_KEYS))
            or bool(lowered_columns & {"filename", "file_name", "filepath"})
        )
        if not interesting:
            continue
        tables_read += 1
        records = _capped_select(run, connection, table, tuple(columns))
        receivers: dict[object, list[str]] = {}
        if skype_transfer:
            for record in records:
                if record.get("parent_id") and record.get("partner_handle"):
                    receivers.setdefault(record["parent_id"], []).append(str(record["partner_handle"]))
        receiver_text = {parent: ", ".join(partners)[:512] for parent, partners in receivers.items()}
        for index, record in enumerate(records):
            if table.lower() == "messages" and record.get("body_xml") == "" and record.get("edited_timestamp"):
                record["deleted"] = True  # Skype empties body_xml and stamps edited_timestamp on delete
            if skype_transfer:
                transfer_type = str(record.get("type") or "")
                record["outgoing"] = {"1": False, "2": True}.get(transfer_type)
                record.setdefault("to", record.get("partner_handle"))
            for candidate in classify_object(record, max_text_chars=run.limits.max_text_chars, owner=run.owner):
                if run.owner and candidate.artifact_type == "chat-message":
                    candidate.fields["account_owner"] = run.owner
                if skype_transfer and candidate.artifact_type == "chat-attachment":
                    _apply_skype_transfer(candidate, record, run.owner, receiver_text.get(record.get("pk_id"), ""))
                if candidate.artifact_type in ("chat-message", "chat-attachment"):
                    title = conversations.get(str(record.get("convo_id")))
                    if title:
                        candidate.fields["conversation_title"] = title
                run.emit(
                    candidate,
                    path,
                    "sqlite",
                    recovery_method="sqlite-table",
                    offset=None,
                    extra={
                        "source_table": table,
                        "source_row": index,
                        "sqlite_snapshot": provenance.get("profile_version", ""),
                        **({"contact_role": "account-owner"} if table.lower() == "accounts" else {}),
                    },
                    raw=record,
                )
    return tables_read


def _apply_skype_transfer(candidate: Candidate, record: Mapping[str, object], owner: str, receivers: str) -> None:
    """Sides, status and start time of a Skype ``Transfers`` row; ``receivers`` are the partners of its child rows."""
    partner = str(record.get("partner_handle") or "")
    if receivers and partner.lower() == owner.lower():
        # WHY: format: the sender's own row names the sender; its receivers are in the rows whose parent_id is its pk_id.
        partner = receivers
    if candidate.fields.get("direction") == "incoming":  # type 1: the partner sent it to the owner
        candidate.fields.update({"sender": partner, "recipient": owner})
    else:  # type 2: the owner sent it to the partner
        candidate.fields["recipient"] = partner
        if candidate.fields.get("direction") == "outgoing":
            candidate.fields["sender"] = owner
    candidate.fields["transfer_status"] = str(record.get("status") or "")
    start_iso = parse_chat_time(record.get("starttime"))[0]
    if start_iso:
        candidate.fields.update({"timestamp": start_iso, "timestamp_source": "field:starttime"})


def _viber_id(value: object) -> str:
    return str(value) if value is not None and str(value).strip() else ""


def _unique_viber_rows(rows: list[dict[str, object]], column: str) -> dict[str, dict[str, object] | None]:
    """An absent ID cannot join. A repeated one remains in the index as ambiguous."""
    index: dict[str, dict[str, object] | None] = {}
    for row in rows:
        key = _viber_id(row.get(column))
        if key:
            index[key] = None if key in index else row
    return index


def _viber_contact_name(row: Mapping[str, object]) -> str:
    return str(row.get("name") or row.get("clientname") or "").strip() or str(row.get("number") or "").strip()


def _viber_store(run: AppRun, path: Path, connection: sqlite3.Connection, lowered: Mapping[str, str],
                 provenance: Mapping[str, object]) -> bool:
    """Viber PC ``viber.db``: ``Events`` (time, direction, contact, chat) joined with ``Messages`` (body, payload).

    Table/column names follow public Viber Desktop write-ups; ``Direction`` 0/1 is read as incoming/outgoing
    and kept raw (``viber_direction_raw``) because no vendor documentation confirms it.
    """
    if "events" not in lowered or "messages" not in lowered:
        return False
    owner = path.parent.name  # ViberPC\<phone number>\viber.db
    run.owner = owner
    snapshot = provenance.get("profile_version", "")
    contacts: dict[str, dict[str, object] | None] = {}
    if "contact" in lowered:
        table = lowered["contact"]
        rows = _lowered_rows(run, connection, table, ("ContactID", "Name", "ClientName", "Number"))
        contacts = _unique_viber_rows(rows, "contactid")
        for index, row in enumerate(rows):
            name = _viber_contact_name(row)
            number = str(row.get("number") or "").strip()
            if not name:
                continue
            fields = {"contact_name": name, "display_name": name, "contact_id": number or _viber_id(row.get("contactid")),
                      "email": "", "phone": number, "account": number or _viber_id(row.get("contactid"))}
            run.emit(Candidate("chat-contact", fields), path, "sqlite", recovery_method="sqlite-table", offset=None,
                     extra={"source_table": table, "source_row": index, "sqlite_snapshot": snapshot}, raw=row)
    chats = {}
    if "chatinfo" in lowered:
        chats = _unique_viber_rows(_lowered_rows(run, connection, lowered["chatinfo"], ("ChatID", "Name")), "chatid")
    message_rows = _lowered_rows(run, connection, lowered["messages"], ("EventID", "Body", "Type", "PayloadPath", "Subject"))
    messages = _unique_viber_rows(message_rows, "eventid")
    events = _lowered_rows(run, connection, lowered["events"], ("EventID", "TimeStamp", "Direction", "Type", "ContactID", "ChatID", "Number"))
    event_counts = Counter(_viber_id(row.get("eventid")) for row in events)
    for index, event in enumerate(events):
        key = _viber_id(event.get("eventid"))
        if not key or (key in messages and (event_counts[key] != 1 or messages[key] is None)):
            run.emit(Candidate("chat-unlinked-row", {}), path, "sqlite", recovery_method="sqlite-table", offset=None,
                     extra={"source_table": lowered["events"], "source_row": index, "sqlite_snapshot": snapshot,
                            "event_link_status": "unresolved", "reason_ko": VIBER_UNLINKED_KO, "raw_fields": event})
            continue
        message = messages.pop(key, None)
        if message is None:
            continue  # calls and system events have no Messages row
        direction_raw = event.get("direction")
        outgoing = {"0": False, "1": True}.get(str(direction_raw))
        contact = contacts.get(_viber_id(event.get("contactid"))) or {}
        chat = chats.get(_viber_id(event.get("chatid"))) or {}
        counterpart = _viber_contact_name(contact) or str(event.get("number") or "")
        record: dict[str, object] = {
            "id": event.get("eventid"),
            "text": message.get("body") or message.get("subject") or "",
            "timestamp": event.get("timestamp"),
            "conversationid": event.get("chatid"),
            "conversation_name": str(chat.get("name") or ""),
            "messagetype": message.get("type"),
        }
        if outgoing is not None:
            record.update(outgoing=outgoing, sender=owner if outgoing else counterpart, to=counterpart if outgoing else owner)
        payload = str(message.get("payloadpath") or "")
        if payload:
            record["files"] = [{"filepath": payload}]
        for candidate in classify_object(record, max_text_chars=run.limits.max_text_chars, owner=owner, known_message=True):
            candidate.fields["account_owner"] = owner
            run.emit(
                candidate, path, "sqlite", recovery_method="sqlite-table", offset=None,
                extra={
                    "source_table": f"{lowered['events']}+{lowered['messages']}",
                    "source_row": index,
                    "sqlite_snapshot": snapshot,
                    "viber_direction_raw": direction_raw,
                    "viber_contact_id": event.get("contactid"),
                    **({"viber_counterpart": counterpart} if outgoing is None and counterpart else {}),
                    "direction_basis": "viber-Events.Direction(0=수신·1=발신으로 해석, 공급사 문서 없음)",
                },
                raw=record,
            )
    for index, message in enumerate(message_rows):
        key = _viber_id(message.get("eventid"))
        if key and key not in messages:
            continue
        record = {"text": message.get("body") or message.get("subject"), "id": message.get("eventid"),
                  "messagetype": message.get("type"), "files": [{"filepath": message.get("payloadpath")}]}
        candidates = classify_object(record, max_text_chars=run.limits.max_text_chars, known_message=True)
        for candidate in candidates or [Candidate("chat-unlinked-row", {})]:
            candidate.fields["account_owner"] = owner
            run.emit(candidate, path, "sqlite", recovery_method="sqlite-table", offset=None,
                     extra={"source_table": lowered["messages"], "source_row": index, "sqlite_snapshot": snapshot,
                            "event_link_status": "unresolved", "reason_ko": VIBER_UNLINKED_KO, "raw_fields": message})
    return True


def _fb_msys_store(run: AppRun, path: Path, connection: sqlite3.Connection, lowered: Mapping[str, str],
                   provenance: Mapping[str, object]) -> bool:
    """Facebook Messenger desktop ``msys_*.db`` (best effort): ``messages`` + ``contacts`` + ``threads`` when present."""
    if "messages" not in lowered:
        return False
    columns = {column.lower() for column in sqlite_columns(connection, lowered["messages"])}
    text_column = next((name for name in ("text", "message_text", "snippet") if name in columns), "")
    time_column = next((name for name in ("timestamp_ms", "timestamp", "server_timestamp_ms") if name in columns), "")
    if not text_column or not time_column:
        return False
    snapshot = provenance.get("profile_version", "")
    contacts: dict[str, str] = {}
    if "contacts" in lowered:
        for row in _lowered_rows(run, connection, lowered["contacts"], ("id", "name", "contact_id")):
            key = str(row.get("id") or row.get("contact_id") or "")
            if key:
                contacts[key] = str(row.get("name") or "")
    threads: dict[str, str] = {}
    if "threads" in lowered:
        for row in _lowered_rows(run, connection, lowered["threads"], ("thread_key", "thread_name")):
            threads[str(row.get("thread_key"))] = str(row.get("thread_name") or "")
    rows = _lowered_rows(run, connection, lowered["messages"], ("message_id", "thread_key", "sender_id", text_column, time_column))
    for index, row in enumerate(rows):
        sender_id = str(row.get("sender_id") or "")
        record = {
            "id": row.get("message_id"),
            "text": row.get(text_column) or "",
            "timestamp": row.get(time_column),
            "conversationid": row.get("thread_key"),
            "conversation_name": threads.get(str(row.get("thread_key")), ""),
            "sender": contacts.get(sender_id) or sender_id,
        }
        for candidate in classify_object(record, max_text_chars=run.limits.max_text_chars):
            run.emit(
                candidate, path, "sqlite", recovery_method="sqlite-table", offset=None,
                extra={"source_table": lowered["messages"], "source_row": index, "sqlite_snapshot": snapshot,
                       "sender_id": sender_id, "schema_confidence": "best-effort-msys"},
                raw=record,
            )
    return True


_SQLITE_MAPPERS = {"viber": _viber_store, "fb-msys": _fb_msys_store}


def _lowered_rows(run: AppRun, connection: sqlite3.Connection, table: str, columns: tuple[str, ...]) -> list[dict[str, object]]:
    return [_lower_map(row) for row in _capped_select(run, connection, table, columns)]


def _capped_select(run: AppRun, connection: sqlite3.Connection, table: str, columns: tuple[str, ...]) -> list[dict[str, object]]:
    rows = _select(run, connection, table, columns, run.limits.max_sqlite_rows + 1)
    if len(rows) > run.limits.max_sqlite_rows:
        run.cap("sqlite-row-cap")
        rows = rows[: run.limits.max_sqlite_rows]
    return rows


def _select(
    run: AppRun, connection: sqlite3.Connection, table: str, columns: tuple[str, ...], limit: int
) -> list[dict[str, object]]:
    if not safe_sqlite_identifier(table):
        return []
    available = {column.lower(): column for column in sqlite_columns(connection, table)}
    chosen = [available[column.lower()] for column in columns if column.lower() in available and safe_sqlite_identifier(available[column.lower()])]
    if not chosen:
        return []
    quoted = ", ".join(f'"{column}"' for column in chosen)
    rows: list[sqlite3.Row] = []
    try:
        for row in connection.execute(f'SELECT {quoted} FROM "{table}" LIMIT ?', (int(limit),)):
            rows.append(row)
    except sqlite3.Error as exc:
        run.parse_error(
            run.store_path,
            "sqlite",
            exc,
            reason_ko=f"{run.spec.label_ko} DB의 {table} 표를 {len(rows):,}행까지 읽고 멈췄습니다({exc}). "
            "그 뒤의 기록은 확인하지 못했습니다.",
        )
    out: list[dict[str, object]] = []
    for row in rows:
        record: dict[str, object] = {}
        for column, value in zip(chosen, row):
            if isinstance(value, bytes):
                continue  # BLOBs (thumbnails, encrypted columns) are not message text
            record[column.lower()] = value
        out.append(record)
    return out

"""Collector of Thunderbird, Windows Mail and Windows Live Mail profiles."""

from __future__ import annotations

import email
import hashlib
import re
import sqlite3
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from ...core.mail_decoding import headers_end
from ...core.models import ArtifactRecord
from ...core.unread_evidence import note_damaged_start
from .._coverage import (
    cut_source_rows,
    incomplete_mail_note,
    isolated_rows,
    unread_page_rows,
    unreadable_path_record,
)
from .._mbox import MESSAGE_PARSE_ERRORS
from ..email_pst import (
    HEADER_POLICY,
    base_details,
    calendar_record,
    contact_record,
    mbox_message,
    message_records,
)
from ..windows.common import collect_user_homes, open_sqlite_snapshot
from .constants import (
    _SECRET_MARKERS,
    CALENDAR_ALL_DAY,
    CALENDAR_DELETED_RECORD,
    CLIENT_IDS,
    CLIENT_LABELS_KO,
    CREDENTIAL_STORE_FILES,
    ESE_SIGNATURE,
    LIVECOMM_PARTS,
    MAIL_STORE_DIRS,
    MAX_EML_BYTES,
    MAX_ESE_BYTES,
    MAX_ESE_ROWS_COUNTED,
    MAX_ESE_SCAN_BYTES,
    MAX_MBOX_READ_BYTES,
    MAX_MESSAGES_PER_ROOT,
    MAX_PREFS_BYTES,
    MAX_PROFILE_MBOX_BYTES,
    MAX_SQLITE_ROWS,
    MOZ_EXPUNGED,
    MOZ_MARKED,
    MOZ_READ,
    MOZ_REPLIED,
    OEACCOUNT_TAG_ALLOW,
    OEACCOUNT_TAG_RE,
    PARSER,
    PARSER_VERSION,
    THUNDERBIRD,
    WINDOWS_LIVE_MAIL,
    WINDOWS_MAIL,
)
from .mail_stores import (
    address_candidates,
    calendar_time,
    iter_mbox_messages,
    mozilla_status,
    normalize_message_id,
    parse_prefs_js,
    prtime_iso,
    thunderbird_accounts,
)
from .readers import (
    _child_dirs,
    _existing_dir,
    _folder_name,
    _gloda_texts,
    _mbox_files,
    _presence,
    _read_text,
    _rows,
    _server_directories,
    _sqlite_ok,
    _tables,
    _walk,
)

# --- provider -----------------------------------------------------------------------------------


_CAP_TEXT = {
    "profile-mbox-byte-cap": "메일함 전체 크기",
    "mbox-read-cap": "메일함 파일 크기",
    "message-cap": "메일 수",
    "sqlite-row-cap": "데이터베이스 행 수",
    "ese-row-count-cap": "데이터베이스 행 수",
    "ese-size-cap": "데이터베이스 파일 크기",
}


@dataclass
class _ClientRun:
    client: str
    user: str
    root: Path
    rows: list[ArtifactRecord] = field(default_factory=list)
    errors: list[ArtifactRecord] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    folders: list[dict[str, object]] = field(default_factory=list)
    sources: list[dict[str, object]] = field(default_factory=list)
    capped: list[str] = field(default_factory=list)
    message_ids: set[str] = field(default_factory=set)
    mbox_bytes: int = 0
    messages: int = 0
    extra: dict[str, object] = field(default_factory=dict)

    def cap(self, reason: str) -> None:
        if reason not in self.capped:
            self.capped.append(reason)


class EmailClientsProvider:
    name = "email-clients"
    collector_kind = "email-clients"
    description = "Desktop mail clients: Thunderbird (mbox, Gloda, address book, calendar, prefs), Windows Mail and Windows Live Mail"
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
            self.collection_notes.append("메일 클라이언트(Thunderbird·Windows 메일·Windows Live Mail) 폴더가 사용자 프로필에서 발견되지 않았습니다.")

    def _collect_user(self, user_home: Path) -> Iterator[ArtifactRecord]:
        profiles_dir = user_home / "AppData" / "Roaming" / "Thunderbird" / "Profiles"
        livecomm = user_home.joinpath(*LIVECOMM_PARTS)
        live_mail = user_home / "AppData" / "Local" / "Microsoft" / "Windows Live Mail"
        for client, folder, list_roots, read in (
            (THUNDERBIRD, profiles_dir, _child_dirs, self._thunderbird),
            (WINDOWS_MAIL, livecomm, _existing_dir, self._windows_mail),
            (WINDOWS_LIVE_MAIL, live_mail, _existing_dir, self._live_mail),
        ):
            yield from isolated_rows(
                self.name,
                folder,
                lambda client=client, folder=folder, list_roots=list_roots, read=read: (
                    record
                    for client_root in list_roots(folder)
                    for record in self._collect_client(_ClientRun(client, user_home.name, client_root), read)
                ),
                subject_ko=f"{CLIENT_LABELS_KO[client]} 폴더를",
            )

    def _collect_client(self, run: _ClientRun, read: Callable[[_ClientRun], _ClientRun]) -> Iterator[ArtifactRecord]:
        try:
            read(run)
        except OSError as exc:
            run.errors.append(
                unreadable_path_record(self.name, run.root, exc, subject_ko=f"{CLIENT_LABELS_KO[run.client]} 폴더를")
            )
        yield from self._finish(run)

    def _finish(self, run: _ClientRun) -> Iterator[ArtifactRecord]:
        yield self._profile_row(run)
        yield from run.rows
        yield from run.errors
        if run.capped:
            limits = ", ".join(dict.fromkeys(_CAP_TEXT[reason.partition(":")[0]] for reason in run.capped))
            self.collection_notes.append(f"{CLIENT_LABELS_KO[run.client]}({run.user})의 자료를 상한까지만 읽어 나머지는 결과에 없습니다({limits}).")

    # -- shared ------------------------------------------------------------------------------

    def _attribution(self, run: _ClientRun, *, account: str, store: Path, recovery_method: str) -> dict[str, object]:
        return {
            "parser": PARSER,
            "parser_version": PARSER_VERSION,
            "mail_client": run.client,
            "mail_client_id": CLIENT_IDS[run.client],
            "mail_client_label_ko": CLIENT_LABELS_KO[run.client],
            "account": account,
            "mailbox_store": str(store),
            "client_root": str(run.root),
            "user": run.user,
            "recovery_method": recovery_method,
            "reportability": "triage",
        }

    def _store_base(self, run: _ClientRun, path: Path, source_format: str, recovery_method: str) -> dict[str, object]:
        """Fields shared by the rows of one client database, which has no per-row account or file digest."""
        return {
            **base_details(source_path=path, source_sha256="", source_format=source_format,
                           recovery_method=recovery_method, parser_version=PARSER_VERSION),
            **self._attribution(run, account="", store=path, recovery_method=recovery_method),
        }

    def _guarded(self, run: _ClientRun, path: Path, source_format: str, action: Callable[[], None]) -> None:
        try:
            action()
        except Exception as exc:  # one unreadable source never stops the client
            run.sources.append({"path": str(path), "format": source_format, "status": "parse-error"})
            run.errors.append(self._parse_error(
                run, path, source_format, exc,
                f"{CLIENT_LABELS_KO[run.client]} 원본({path.name})을 읽지 못해 건너뜀({type(exc).__name__}); 나머지는 계속 처리",
            ))

    def _parse_error(self, run: _ClientRun, path: Path, source_format: str, exc: BaseException, reason_ko: str,
                     **extra: object) -> ArtifactRecord:
        return ArtifactRecord(
            provider=self.name,
            artifact_type="email-client-parse-error",
            path=str(path),
            supported=True,
            details={
                **self._attribution(run, account="", store=path, recovery_method="none"),
                "source_path": str(path),
                "source_format": source_format,
                **extra,
                "parser_error": True,
                "coverage_status": "parser-error",
                "error_type": type(exc).__name__,
                "error": str(exc)[:500],
                "reason_ko": reason_ko,
                "timestamp": "",
                "timestamp_source": "none-parse-error",
            },
        )

    def _add(self, run: _ClientRun, record: ArtifactRecord) -> ArtifactRecord:
        kept = ArtifactRecord(provider=self.name, artifact_type=record.artifact_type, path=record.path,
                              supported=True, details=record.details)
        run.rows.append(kept)
        run.counts[record.artifact_type] = run.counts.get(record.artifact_type, 0) + 1
        return kept

    def _message(self, run: _ClientRun, raw: bytes, *, store: Path, source_format: str, folder: str, account: str,
                 recovery_method: str, offset: int | None, index: int, truncated: bool, source_sha256: str,
                 extra: dict[str, object] | None = None) -> list[ArtifactRecord]:
        """Keeps the normalised rows of one RFC 5322 message (``email_pst.mbox_message`` + client attribution)."""
        from ...core.triage_rules.email import folder_is_deleted

        parsed = email.message_from_bytes(raw, policy=HEADER_POLICY)
        status = mozilla_status(parsed)
        deleted = "deleted-folder" if folder_is_deleted(folder) else ""
        if status is not None:
            # Only Mozilla's status flags say whether a message is live; without them the state stays empty.
            deleted = "deleted-or-recovered-candidate" if status & MOZ_EXPUNGED else (deleted or "live")
        message = mbox_message(parsed, folder=folder, deleted=deleted, raw=raw)  # type: ignore[arg-type]
        if status is not None:
            message["read_state"] = "읽음" if status & MOZ_READ else "읽지 않음"
            message["x_mozilla_status"] = f"{status:04x}"
            message["mozilla_flags"] = [name for bit, name in ((MOZ_READ, "read"), (MOZ_REPLIED, "replied"),
                                                               (MOZ_MARKED, "flagged"), (MOZ_EXPUNGED, "expunged")) if status & bit]
        base = base_details(source_path=store, source_sha256=source_sha256, source_format=source_format,
                            recovery_method=recovery_method, parser_version=PARSER_VERSION)
        base.update(self._attribution(run, account=account, store=store, recovery_method=recovery_method))
        if truncated:
            base["message_bytes_truncated"] = True
        base.update({"source_offset": offset, "source_index": index, "message_truncated": truncated, **(extra or {})})
        kept = [self._add(run, record) for record in message_records(message, base=base)]
        # WHY: the Gloda pass (global-messages-db.sqlite) skips every message ID in this set as already parsed, so an ID enters it only with its kept rows.
        message_id = normalize_message_id(message.get("message_id"))
        if message_id:
            run.message_ids.add(message_id)
        return kept

    def _note_cut_end(self, run: _ClientRun, path: Path, records: list[ArtifactRecord], *, whole_headers: bool = True) -> None:
        """Name ``path`` when the last message in it stops before its end, and how many others do."""
        messages = [record for record in records if record.artifact_type == "email-message"]
        last = messages[-1] if messages else None
        cut = last is not None and (bool(last.details.get("message_incomplete")) or not whole_headers)
        if others := sum(bool(record.details.get("message_incomplete")) for record in messages) - bool(cut and last.details.get("message_incomplete")):
            self.collection_notes.append(incomplete_mail_note(path, others))
        if cut:
            run.errors.extend(
                cut_source_rows(
                    self.name,
                    path,
                    f"{CLIENT_LABELS_KO[run.client]}의 {path.name} 파일은 마지막 메일이 중간에서 끝납니다. 파일이 잘린 것으로 보이며, "
                    "그 뒤에 있던 본문, 첨부, 메일은 결과에 없습니다. 마지막 메일의 첨부 크기와 해시는 남아 있는 부분의 값입니다.",
                )
            )

    # -- Thunderbird ---------------------------------------------------------------------------

    def _thunderbird(self, run: _ClientRun) -> _ClientRun:
        profile = run.root
        run.extra["client_version"] = ""
        compat = profile / "compatibility.ini"
        if compat.is_file():
            def read_version() -> None:
                match = re.search(r"^LastVersion=([^\r\n_]+)", _read_text(compat, 64 * 1024), re.MULTILINE)
                run.extra["client_version"] = match.group(1) if match else ""
            self._guarded(run, compat, "compatibility-ini", read_version)
        run.extra["credential_store_files"] = _presence(profile, CREDENTIAL_STORE_FILES)
        accounts: list[dict[str, object]] = []
        prefs = profile / "prefs.js"
        if prefs.is_file():
            def read_prefs() -> None:
                accounts.extend(thunderbird_accounts(parse_prefs_js(_read_text(prefs, MAX_PREFS_BYTES))))
                for account in accounts:
                    details = {
                        **self._attribution(run, account=str(account["account"]), store=prefs, recovery_method="prefs-js"),
                        **account,
                        "source_path": str(prefs),
                        "source_format": "prefs-js",
                        "validation_required": True,
                        "timestamp": "",
                        "timestamp_source": "none-account-row",
                    }
                    self._add(run, ArtifactRecord(self.name, "email-client-account", str(prefs), True, details))
                run.sources.append({"path": str(prefs), "format": "prefs-js", "status": "read", "accounts": len(accounts)})
            self._guarded(run, prefs, "prefs-js", read_prefs)
        directories = _server_directories(accounts)
        for store_dir in MAIL_STORE_DIRS:
            base_dir = profile / store_dir
            for server_dir in _child_dirs(base_dir):
                account = directories.get(f"{store_dir}/{server_dir.name}".lower(), server_dir.name)
                for mbox in _mbox_files(server_dir):
                    folder = _folder_name(server_dir, mbox)
                    self._guarded(run, mbox, "thunderbird-mbox",
                                  lambda p=mbox, f=folder, a=account: self._thunderbird_mbox(run, p, f, a))
        gloda = profile / "global-messages-db.sqlite"
        if gloda.is_file():
            self._guarded(run, gloda, "thunderbird-gloda", lambda: self._gloda(run, gloda))
        for name, label in (("abook.sqlite", "개인 주소록(abook)"), ("history.sqlite", "수집된 주소(history)")):
            book = profile / name
            if book.is_file():
                self._guarded(run, book, "thunderbird-addressbook", lambda p=book, lb=label: self._address_book(run, p, lb))
        for name in ("abook.mab", "history.mab"):
            if (profile / name).is_file():
                run.sources.append({"path": str(profile / name), "format": "mork-mab", "status": "not-parsed-legacy-mork"})
        calendar = profile / "calendar-data" / "local.sqlite"
        if calendar.is_file():
            self._guarded(run, calendar, "thunderbird-calendar", lambda: self._calendar(run, calendar))
        return run

    def _thunderbird_mbox(self, run: _ClientRun, path: Path, folder: str, account: str) -> None:
        size = path.stat().st_size
        budget = min(MAX_MBOX_READ_BYTES, max(0, MAX_PROFILE_MBOX_BYTES - run.mbox_bytes))
        if budget <= 0:
            run.cap("profile-mbox-byte-cap")
            run.folders.append({"folder": folder, "path": str(path), "bytes": size, "status": "skipped-byte-cap"})
            return
        digest = hashlib.sha256()
        kept: list[ArtifactRecord] = []
        parsed = 0
        complete = False
        try:
            for index, (offset, raw, truncated) in enumerate(iter_mbox_messages(path, read_limit=budget, digest=digest)):
                if run.messages >= MAX_MESSAGES_PER_ROOT:
                    run.cap("message-cap")
                    break
                run.messages += 1
                parsed += 1
                try:
                    kept += self._message(run, raw, store=path, source_format="thunderbird-mbox", folder=folder,
                                          account=account, recovery_method="mbox-parse", offset=offset, index=index,
                                          truncated=truncated, source_sha256="")
                except MESSAGE_PARSE_ERRORS as exc:
                    # WHY: one damaged message used to drop every artifact row of the folder; like email/sources.py message_rows,
                    # it becomes its own row and the next message is still read.
                    run.errors.append(self._parse_error(
                        run, path, "thunderbird-mbox", exc,
                        f"{CLIENT_LABELS_KO[run.client]} {folder} 폴더의 {index + 1:,}번째 메일을 해석하지 못해 건너뜀"
                        f"({type(exc).__name__}); 다음 메일은 계속 처리",
                        source_index=index, source_offset=offset,
                    ))
            read = min(size, budget)
            run.mbox_bytes += read
            complete = read >= size and run.messages < MAX_MESSAGES_PER_ROOT
            if complete:
                self._note_cut_end(run, path, kept, whole_headers=not parsed or headers_end(raw))
            else:
                run.cap("mbox-read-cap")
            run.folders.append({"folder": folder, "account": account, "path": str(path), "bytes": size, "messages": parsed,
                                "msf_present": path.with_name(path.name + ".msf").is_file(), "complete": complete})
        finally:
            # WHY: rows kept before a read error stay in the output; only a fully read file has a whole-file digest.
            sha256 = digest.hexdigest() if complete else ""
            for record in kept:
                record.details["source_sha256"] = sha256
                record.details["source_sha256_status"] = "full-file" if sha256 else "not-computed-partial-read"

    @staticmethod
    def _table_rows(run: _ClientRun, connection: sqlite3.Connection, table: str) -> list[dict[str, object]]:
        """Rows of a client table up to the cap; a table that holds more says so in the row of the profile."""
        rows = _rows(connection, table, MAX_SQLITE_ROWS + 1)
        if len(rows) > MAX_SQLITE_ROWS:
            run.cap(f"sqlite-row-cap:{table}")
        return rows[:MAX_SQLITE_ROWS]

    def _gloda(self, run: _ClientRun, path: Path) -> None:
        if not _sqlite_ok(path):
            run.sources.append({"path": str(path), "format": "thunderbird-gloda", "status": "not-sqlite-or-too-large"})
            return
        indexed = matched = emitted = 0
        with open_sqlite_snapshot(path) as connection:
            tables = _tables(connection)
            folders: dict[str, str] = {}
            if "folderlocations" in tables:
                for row in self._table_rows(run, connection, tables["folderlocations"]):
                    folders[str(row.get("id"))] = str(row.get("name") or row.get("folderuri") or "")
            texts: dict[str, dict[str, object]] = {}
            if "messages" in tables:
                messages = self._table_rows(run, connection, tables["messages"])
                if "messagestext_content" in tables:
                    texts = _gloda_texts(connection, tables["messagestext_content"], [row["id"] for row in messages if row.get("id") is not None])
                for index, row in enumerate(messages):
                    indexed += 1
                    header_id = normalize_message_id(row.get("headermessageid"))
                    if header_id and header_id in run.message_ids:
                        matched += 1
                        continue
                    text = texts.get(str(row.get("id")), {})
                    body = str(text.get("c0body") or "")
                    body_complete = int(text.get("body_length") or 0) <= len(body)
                    folder = folders.get(str(row.get("folderid")), "")
                    date = prtime_iso(row.get("date"))
                    attachment_names = [name for name in str(text.get("c2attachmentnames") or "").split("\n") if name][:50]
                    details = {
                        **self._store_base(run, path, "thunderbird-gloda", "sqlite-index"),
                        "source_table": tables["messages"],
                        "source_row": index,
                        "from": str(text.get("c3author") or ""),
                        "to": str(text.get("c4recipients") or ""),
                        "subject": str(text.get("c1subject") or ""),
                        "date": date,
                        "submit_time": date,
                        "sent_at": date,
                        "folder": folder,
                        "message_id": str(row.get("headermessageid") or ""),
                        "thread_id": str(row.get("conversationid") or ""),
                        "body_preview": " ".join(body.split())[:500],
                        "body_sha256": hashlib.sha256(body.encode("utf-8", "replace")).hexdigest() if body and body_complete else "",
                        "body_length": text.get("body_length"),
                        "attachment_names": attachment_names,
                        "attachment_count": len(attachment_names),
                        "deleted_state": "deleted-or-recovered-candidate" if str(row.get("deleted") or "0") not in ("0", "", "None") else "index-only",
                        "index_only_reason_ko": "Gloda 색인에만 있고 파싱한 mbox에는 없는 메시지(삭제·압축됨·IMAP 본문 미다운로드 가능)",
                        "validation_required": True,
                    }
                    self._add(run, ArtifactRecord(self.name, "email-message", str(path), True, details))
                    emitted += 1
            people = 0
            if "identities" in tables and "contacts" in tables:
                names = {str(row.get("id")): str(row.get("name") or "") for row in self._table_rows(run, connection, tables["contacts"])}
                for row in self._table_rows(run, connection, tables["identities"]):
                    if str(row.get("kind") or "") != "email" or not row.get("value"):
                        continue
                    card = {"display_name": names.get(str(row.get("contactid")), ""), "emails": [str(row.get("value"))]}
                    base = self._store_base(run, path, "thunderbird-gloda", "sqlite-index")
                    self._add(run, contact_record(card, base=base, folder="메일에 등장한 사람(Gloda)"))
                    people += 1
        run.extra.update({"gloda_indexed_messages": indexed, "gloda_matched_mbox": matched, "gloda_index_only_rows": emitted})
        run.sources.append({"path": str(path), "format": "thunderbird-gloda", "status": "read", "indexed": indexed,
                            "matched": matched, "index_only": emitted, "people": people})

    def _address_book(self, run: _ClientRun, path: Path, label: str) -> None:
        if not _sqlite_ok(path):
            run.sources.append({"path": str(path), "format": "thunderbird-addressbook", "status": "not-sqlite-or-too-large"})
            return
        cards: dict[str, dict[str, str]] = {}
        with open_sqlite_snapshot(path) as connection:
            tables = _tables(connection)
            if "properties" in tables:
                for row in self._table_rows(run, connection, tables["properties"]):
                    card = cards.setdefault(str(row.get("card")), {})
                    name = str(row.get("name") or "")
                    if name and len(card) < 64:
                        card[name] = str(row.get("value") or "")
        base = self._store_base(run, path, "thunderbird-addressbook", "sqlite-table")
        for card_id, values in cards.items():
            display = values.get("DisplayName") or " ".join(part for part in (values.get("FirstName"), values.get("LastName")) if part)
            emails = [values[key] for key in ("PrimaryEmail", "SecondEmail") if values.get(key)]
            phones = [values[key] for key in ("CellularNumber", "WorkPhone", "HomePhone", "FaxNumber", "PagerNumber") if values.get(key)]
            if not (display or emails or phones):
                continue
            record = contact_record({"display_name": display, "emails": emails, "phones": phones,
                                     "organization": values.get("Company", ""), "title": values.get("JobTitle", "")},
                                    base=base, folder=label)
            record.details["card_id"] = card_id
            record.details["nickname"] = values.get("NickName", "")
            self._add(run, record)
        run.sources.append({"path": str(path), "format": "thunderbird-addressbook", "status": "read", "cards": len(cards)})

    def _calendar(self, run: _ClientRun, path: Path) -> None:
        if not _sqlite_ok(path):
            run.sources.append({"path": str(path), "format": "thunderbird-calendar", "status": "not-sqlite-or-too-large"})
            return

        # WHY: SQLite rows for copies in different calendars and exceptions to a series share the event UID.
        def event_key(row: dict[str, object], column: str) -> tuple[object, str, object]:
            uid = row.get(column)
            return row.get("cal_id"), str(uid) if uid is not None else "", row.get("recurrence_id")

        events = 0
        with open_sqlite_snapshot(path) as connection:
            tables = _tables(connection)
            properties: dict[tuple[object, str, object], dict[str, str]] = {}
            if "cal_properties" in tables:
                for row in self._table_rows(run, connection, tables["cal_properties"]):
                    key = event_key(row, "item_id")
                    if key[1]:
                        properties.setdefault(key, {})[str(row.get("key") or "").upper()] = str(row.get("value") or "")
            attendees: dict[tuple[object, str, object], list[str]] = {}
            if "cal_attendees" in tables:
                for row in self._table_rows(run, connection, tables["cal_attendees"]):
                    key = event_key(row, "item_id")
                    if not key[1]:
                        continue
                    text = str(row.get("icalstring") or row.get("attendee_id") or "")
                    # WHY: In the vCard format a colon inside a quoted parameter belongs to the parameter.
                    text = re.sub(r"\r?\n[ \t]", "", text)
                    if text.lower().startswith("attendee"):
                        quoted = False
                        for index, char in enumerate(text):
                            if char == '"':
                                quoted = not quoted
                            elif char == ":" and not quoted:
                                text = text[index + 1 :]
                                break
                    attendees.setdefault(key, []).append(re.sub("^mailto:", "", text, flags=re.IGNORECASE).strip())
            base = self._store_base(run, path, "thunderbird-calendar", "sqlite-table")
            if "cal_events" in tables:
                for row in self._table_rows(run, connection, tables["cal_events"]):
                    key = event_key(row, "id")
                    extra = properties.get(key, {})
                    zones = {name: str(row[name] or "") if name in row else None for name in ("event_start_tz", "event_end_tz")}
                    zone = zones["event_start_tz"] or ""
                    floating = zones["event_start_tz"] in ("", "floating")
                    flags = row.get("flags")
                    all_day = isinstance(flags, int) and bool(flags & CALENDAR_ALL_DAY)
                    start = calendar_time(row.get("event_start"), zones["event_start_tz"], all_day=all_day)
                    end = calendar_time(row.get("event_end"), zones["event_end_tz"], all_day=all_day)
                    event = {
                        "summary": str(row.get("title") or ""),
                        "dtstart": start["time"],
                        "dtstart_timezone": start.get("zone"),
                        "dtend": end["time"],
                        "dtend_timezone": end.get("zone"),
                        "all_day": all_day,
                        "timezone": zone,
                        "timezone_status": "all-day" if all_day else "floating-local" if floating else ("zoned" if zone else ""),
                        "deleted_state": "deleted-or-recovered-candidate" if row.get("offline_journal") == CALENDAR_DELETED_RECORD else "",
                        "location": extra.get("LOCATION", ""),
                        "description": extra.get("DESCRIPTION", ""),
                        "organizer": extra.get("ORGANIZER", ""),
                        "attendees": attendees.get(key, []),
                        "uid": key[1],
                        "status": str(row.get("ical_status") or ""),
                        "created": prtime_iso(row.get("time_created")),
                        "last_modified": prtime_iso(row.get("last_modified")),
                    }
                    record = calendar_record(event, base=base, folder=str(row.get("cal_id") or ""))
                    self._add(run, record)
                    events += 1
        run.sources.append({"path": str(path), "format": "thunderbird-calendar", "status": "read", "events": events})

    # -- Windows Mail / Live Mail ------------------------------------------------------------------

    def _windows_mail(self, run: _ClientRun) -> _ClientRun:
        for account_dir in _child_dirs(run.root):
            emls: list[Path] = []
            attachments = 0
            stores: list[Path] = []
            for path in _walk(account_dir):
                lowered_parts = [part.lower() for part in path.relative_to(account_dir).parts]
                if path.suffix.lower() == ".eml":
                    emls.append(path)  # same order as windows_mail_eml_paths (the email provider skips the ones read here)
                elif path.name.lower() == "store.vol":
                    stores.append(path)
                elif "att" in lowered_parts[:-1]:
                    attachments += 1
            account = account_dir.name
            details = {
                **self._attribution(run, account=account, store=account_dir, recovery_method="filesystem-inventory"),
                "account_key": account,
                "source_path": str(account_dir),
                "source_format": "directory",
                "eml_file_count": len(emls),
                "attachment_file_count": attachments,
                "store_files": [str(item) for item in stores],
                "validation_required": True,
                "timestamp": "",
                "timestamp_source": "none-account-row",
            }
            self._add(run, ArtifactRecord(self.name, "email-client-account", str(account_dir), True, details))
            for path in emls:
                # LiveComm\<account>\<store version>\Mail\…: the folder starts at "Mail" (the version is kept apart).
                parents = list(path.relative_to(account_dir).parts[:-1])
                lowered = [part.lower() for part in parents]
                start = lowered.index("mail") if "mail" in lowered else 0
                folder = "/".join(parents[start:])
                self._guarded(run, path, "windows-mail-eml",
                              lambda p=path, f=folder, a=account: self._eml(run, p, f, a, "windows-mail-eml"))
            for store in stores:
                self._guarded(run, store, "ese-store", lambda s=store, a=account: self._ese_store(run, s, a))
        return run

    def _live_mail(self, run: _ClientRun) -> _ClientRun:
        for store in sorted(run.root.glob("*.MSMessageStore"), key=lambda item: item.name.lower()):
            self._guarded(run, store, "ese-store", lambda s=store: self._ese_store(run, s, ""))
        for path in sorted(run.root.glob("*.eml"), key=lambda item: item.name.lower()):
            self._guarded(run, path, "live-mail-eml", lambda p=path: self._eml(run, p, "", "", "live-mail-eml"))
        for account_dir in _child_dirs(run.root):
            for oeaccount in sorted(account_dir.glob("*.oeaccount"), key=lambda item: item.name.lower())[:20]:
                self._guarded(run, oeaccount, "oeaccount-xml", lambda p=oeaccount, a=account_dir.name: self._oeaccount(run, p, a))
            # The account's e-mail address (from its .oeaccount) labels its messages; else the folder name.
            account = str(run.extra.get("oeaccount_emails", {}).get(account_dir.name) or account_dir.name)  # type: ignore[union-attr]
            for path in _walk(account_dir):
                if path.suffix.lower() == ".eml":
                    folder = "/".join(path.relative_to(account_dir).parts[:-1])
                    self._guarded(run, path, "live-mail-eml", lambda p=path, f=folder, a=account: self._eml(run, p, f, a, "live-mail-eml"))
        return run

    def _eml(self, run: _ClientRun, path: Path, folder: str, account: str, source_format: str) -> None:
        if run.messages >= MAX_MESSAGES_PER_ROOT:
            run.cap("message-cap")
            return
        size = path.stat().st_size
        with path.open("rb") as handle:
            raw = handle.read(MAX_EML_BYTES + 1)
        truncated = len(raw) > MAX_EML_BYTES
        raw = raw[:MAX_EML_BYTES]
        sha256 = hashlib.sha256(raw).hexdigest() if not truncated else ""
        run.messages += 1
        records = self._message(run, raw, store=path, source_format=source_format, folder=folder, account=account,
                      recovery_method="eml-parse", offset=0, index=0, truncated=truncated, source_sha256=sha256,
                      extra={"source_size": size})
        if not truncated:
            self._note_cut_end(run, path, records)

    def _oeaccount(self, run: _ClientRun, path: Path, account: str) -> None:
        text = _read_text(path, 1024 * 1024)
        fields: dict[str, str] = {}
        for tag, value in OEACCOUNT_TAG_RE.findall(text):
            if "password" in tag.lower() or any(marker in tag.lower() for marker in _SECRET_MARKERS):
                continue
            if OEACCOUNT_TAG_ALLOW.search(tag) and value.strip():
                fields.setdefault(tag, value.strip()[:256])
        email_value = next((value for tag, value in fields.items() if "email_address" in tag.lower()), "")
        if email_value:
            run.extra.setdefault("oeaccount_emails", {})[account] = email_value  # type: ignore[index]
        details = {
            **self._attribution(run, account=email_value or account, store=path, recovery_method="xml-tags"),
            "account_key": account,
            "account_fields": fields,
            "identity_emails": [email_value] if email_value else [],
            "server_hostname": next((value for tag, value in fields.items() if tag.lower().endswith("_server")), ""),
            "server_username": next((value for tag, value in fields.items() if "user_name" in tag.lower()), ""),
            "source_path": str(path),
            "source_format": "oeaccount-xml",
            "secret_tags_skipped": True,
            "validation_required": True,
            "timestamp": "",
            "timestamp_source": "none-account-row",
        }
        self._add(run, ArtifactRecord(self.name, "email-client-account", str(path), True, details))

    def _ese_store(self, run: _ClientRun, path: Path, account: str) -> None:
        from ..windows.ese_native import EseDatabase

        size = path.stat().st_size
        with path.open("rb") as handle:
            head = handle.read(MAX_ESE_SCAN_BYTES)
        signature_ok = head[4:8] == ESE_SIGNATURE
        tables: list[dict[str, object]] = []
        decode_status = "not-attempted"
        decode_error = ""
        page_states: dict[str, object] = {}
        if signature_ok and size <= MAX_ESE_BYTES:
            try:
                with path.open("rb") as handle:
                    database = EseDatabase(handle.read(MAX_ESE_BYTES))
                counted = 0
                for table in database.tables[:200]:
                    rows = 0
                    failure_start = len(database.record_failures)
                    for _ in database.iter_table_rows(table):
                        rows += 1
                        counted += 1
                        if counted >= MAX_ESE_ROWS_COUNTED:
                            run.cap("ese-row-count-cap")
                            break
                    tables.append(
                        {
                            "name": table.name,
                            "columns": len(table.columns),
                            "rows_counted": rows,
                            # Structurally corrupt records, also included in rows_counted.
                            "records_undecodable": len(database.record_failures) - failure_start,
                        }
                    )
                    if counted >= MAX_ESE_ROWS_COUNTED:
                        break
                decode_status = "catalog-decoded" if database.tables else "no-tables"
                decode_error = "; ".join(str(item) for item in database.errors[:5])
                page_states = {
                    "ese_unreadable_page_count": len({number for number, _reason in database.page_failures} - database.damaged_pages),
                    "ese_damaged_page_count": len(database.damaged_pages),
                    "ese_unchecked_page_count": len(database.unchecked_pages),
                    "ese_cut_page_count": database.cut_page_count,
                }
            except Exception as exc:  # the ESE decoder is bounded but a crafted file may still fail
                decode_status = "decode-failed"
                decode_error = f"{type(exc).__name__}: {exc}"[:300]
        elif signature_ok:
            decode_status = "skipped-size-cap"
            run.cap("ese-size-cap")
        candidates = address_candidates(head)
        details = {
            **self._attribution(run, account=account, store=path, recovery_method="ese-bounded-candidates"),
            "source_path": str(path),
            "source_format": "ese",
            "store_name": path.name,
            "store_bytes": size,
            "ese_signature_valid": signature_ok,
            "ese_decode_status": decode_status,
            "ese_decode_error": decode_error,
            "ese_tables": tables,
            "ese_table_count": len(tables),
            # WHY: evidence: rows of a page that could not be read, or was written over, are missing from the counts.
            **page_states,
            "address_candidates": candidates,
            "address_candidate_count": len(candidates),
            "address_scan_bytes": len(head),
            "confidence": "low",
            "coverage_status": "inventory-and-candidates",
            "note_ko": "ESE 저장소는 표 목록·행 수와 앞부분의 메일 주소 문자열 후보만 냅니다(메시지 행으로 해석하지 않음, 로그 재생 없음).",
            "validation_required": True,
            "timestamp": "",
            "timestamp_source": "none-store-row",
        }
        self._add(run, ArtifactRecord(self.name, "email-client-store", str(path), True, details))
        if not signature_ok:
            note_damaged_start(path)
        unreadable, cut, damaged = (int(str(page_states.get(f"ese_{state}_page_count") or 0)) for state in ("unreadable", "cut", "damaged"))
        run.errors.extend(unread_page_rows(self.name, path, unreadable, cut_pages=cut, damaged_pages=damaged))
        run.sources.append({"path": str(path), "format": "ese-store", "status": decode_status})

    # -- profile row ----------------------------------------------------------------------------

    def _profile_row(self, run: _ClientRun) -> ArtifactRecord:
        messages = run.counts.get("email-message", 0)
        data_rows = sum(count for kind, count in run.counts.items() if kind != "email-client-account")
        details = {
            **self._attribution(run, account="", store=run.root, recovery_method="filesystem-inventory"),
            "source_path": str(run.root),
            "source_format": "directory",
            "profile_name": run.root.name,
            "client_version": run.extra.get("client_version", ""),
            "credential_store_files": run.extra.get("credential_store_files", []),
            "credential_store_note_ko": "자격 증명 저장소(logins.json·key4.db 등)는 열지 않고 존재·크기·시각만 적습니다(정책)."
            if run.client == THUNDERBIRD else "",
            "mail_folders": run.folders[:200],
            "mail_folder_count": len(run.folders),
            "sources": run.sources[:100],
            "message_rows": messages,
            "attachment_rows": run.counts.get("email-attachment", 0),
            "contact_rows": run.counts.get("contact", 0),
            "calendar_rows": run.counts.get("calendar-event", 0),
            "account_rows": run.counts.get("email-client-account", 0),
            "store_rows": run.counts.get("email-client-store", 0),
            "parse_error_count": len(run.errors),
            "mbox_bytes_read": run.mbox_bytes,
            "gloda_indexed_messages": run.extra.get("gloda_indexed_messages"),
            "gloda_matched_mbox": run.extra.get("gloda_matched_mbox"),
            "gloda_index_only_rows": run.extra.get("gloda_index_only_rows"),
            "caps_hit": list(run.capped),
            "reason_ko": "" if data_rows else f"{CLIENT_LABELS_KO[run.client]} 폴더는 있으나 메일·연락처·일정 행으로 해석된 원본이 없습니다.",
            "coverage_status": "rows-recovered" if data_rows else "inventory-only",
            "validation_required": True,
            "timestamp": "",
            "timestamp_source": "none-profile-row",
        }
        return ArtifactRecord(self.name, "email-client-profile", str(run.root), True, details)

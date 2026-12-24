"""Stores inventoried or read as files: encrypted databases, saved attachments and Zoom chat logs."""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

from ....core import collection_index
from ..._shared import changed_source_record, read_prefix, sha256_text
from ..common import isoformat_from_timestamp
from .app_run import PARSER, AppRun
from .classify import Candidate, clean_message_text
from .files import SQLITE_HEADER, _signature, _walk_files
from .zoom import _zoom_folder_start, parse_zoom_chat_log


def read_encrypted_store(run: AppRun, path: Path) -> None:
    if path.is_dir():
        count, total, truncated = 0, 0, False
        names: set[str] = set()
        for file_path in _walk_files(path, run.limits.max_inventory_files):
            count += 1
            try:
                total += file_path.stat().st_size
            except OSError:
                continue
            if file_path.parent == path:
                names.add(file_path.name)
        if count >= run.limits.max_inventory_files:
            truncated = True
        account_dirs = sorted(
            item.name for item in path.iterdir() if item.is_dir() and re.fullmatch(r"[0-9A-F]{16}", item.name)
        )[:20]
        run.stores.append(
            {
                "path": str(path),
                "kind": "encrypted-directory",
                "encryption_state": run.spec.encryption_state,
                "files": count,
                "bytes": total,
                "files_truncated": truncated,
                "key_file_present": "key_datas" in names,
                "account_dir_candidates": account_dirs,
                "status": "inventory-only",
            }
        )
        return
    sha256, header = run.charged_sha256(path)
    if not sha256:
        # WHY: a file that cannot be opened has no header bytes either; it must fail here, not be listed as an empty database.
        with path.open("rb") as handle:
            header = handle.read(16)
    try:
        size = path.stat().st_size
    except OSError:
        size = None
    state = "plaintext-sqlite" if header == SQLITE_HEADER else (
        "encrypted-sqlcipher" if run.spec.encryption_state == "encrypted-sqlcipher" else "encrypted-or-unknown"
    )
    if not header:
        state = "empty"
    run.stores.append(
        {
            "path": str(path),
            "kind": "database",
            "encryption_state": state,
            "bytes": size,
            "header_hex": header[:16].hex(),
            "sha256": sha256,
            "status": "inventory-only",
        }
    )


def read_file_store(run: AppRun, directory: Path, *, saved_by_user: bool = False) -> None:
    listed = 0
    for path in _walk_files(directory, run.limits.max_inventory_files):
        if run.attachment_files >= run.limits.max_attachment_files:
            run.cap("attachment-file-cap")
            break
        run.attachment_files += 1
        listed += 1
        try:
            stat_result = path.stat()
        except OSError:
            continue
        cache_entry = "user_data" in {part.lower() for part in path.parts}
        head = read_prefix(path, 16) if cache_entry else b""
        if cache_entry and _signature(head) == "unknown":
            # Telegram cache entries are encrypted: counted on the store, not listed as attachments.
            continue
        try:
            sha256, hashed_head = run.charged_sha256(path)
        except collection_index.ChangedDuringCollectionError:
            run.add(changed_source_record(PARSER, path))
            continue
        if sha256:
            head = hashed_head
        elif not cache_entry:
            head = read_prefix(path, 16)
        signature = _signature(head)
        candidate = Candidate(
            "chat-attachment",
            {
                "file_name": path.name,
                "attachment_name": path.name,
                "file_size": stat_result.st_size,
                "file_path": str(path),
                "url": "",
                "mime_type": "",
                "signature_type": signature,
                "sha256": sha256,
                "direction": "incoming" if saved_by_user else "unknown",
                "direction_basis": "saved-to-downloads-by-app" if saved_by_user else "app-file-store-mixed-sent-and-received",
                "sender": "",
                "recipient": "",
                "conversation_id": "",
                "timestamp": "",
                "timestamp_source": "none-file-store-mtime-is-not-transfer-time",
                "source_file_mtime": isoformat_from_timestamp(stat_result.st_mtime),
            },
        )
        run.emit(candidate, path, "file", recovery_method="app-file-store", offset=None)
    run.stores.append({"path": str(directory), "kind": "file-store", "files": listed, "status": "read"})


def read_zoom_chat_logs(run: AppRun, directory: Path) -> None:
    logs = [
        path
        for path in _walk_files(directory, run.limits.max_inventory_files)
        if path.name.lower() in ("meeting_saved_chat.txt", "chat.txt")
    ][: run.limits.max_store_files]
    for path in logs:
        data = run.read_bounded(path, "text")
        if data is None:
            continue
        text = data.decode("utf-8", errors="surrogateescape")
        meeting_date, previous_seconds = _zoom_folder_start(path.parent.name)
        day_offset = 0
        for message in parse_zoom_chat_log(text):
            hours, minutes, seconds = (int(part) for part in str(message["time"]).split(":"))
            clock = hours * 3600 + minutes * 60 + seconds
            if previous_seconds is not None and clock < previous_seconds - 12 * 3600:
                day_offset += 1  # the clock went back past midnight: the meeting ran into the next day
            previous_seconds = clock
            if meeting_date:
                day = meeting_date + dt.timedelta(days=day_offset)
                local_time = f"{day.isoformat()}T{message['time']}"
            else:
                local_time = str(message["time"])
            body, _fmt, truncated = clean_message_text(message["text"], run.limits.max_text_chars)
            sender = message["sender"]
            candidate = Candidate(
                "chat-message",
                {
                    # Saved chat logs carry local wall-clock time without an offset: never stored as an instant.
                    "timestamp": "",
                    "local_timestamp": local_time,
                    "timestamp_source": "zoom-chat-log-local-time-no-offset",
                    "timezone": "local-unknown",
                    "local_day_offset": day_offset,
                    "conversation_id": path.parent.name,
                    "conversation_title": path.parent.name,
                    "sender": sender,
                    "recipient": message["recipient"],
                    "direction": "outgoing" if sender.lower() in ("me", "나") else "unknown",
                    "message_text": body,
                    "message_text_preview": body[:240],
                    "message_text_sha256": sha256_text(body) if body else "",
                    "message_text_truncated": truncated,
                    "message_format": "text",
                    "message_id": f"line-{message['line']}",
                    "message_type": "zoom-meeting-chat",
                    "attachment_name": "",
                    "attachment_count": 0,
                    "edited_at": "",
                    "deleted_state": "live",
                },
            )
            run.emit(candidate, path, "text", recovery_method="text-log", offset=message["offset"], extra={"source_line": message["line"]})
        run.stores.append({"path": str(path), "kind": "zoom-chat-log", "status": "read"})

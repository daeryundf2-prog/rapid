"""Events of ``sync_log.log``, the log of Google Drive for the desktop up to Backup and Sync (retired in 2021).

A line starts with the local time and its UTC offset, the level, the process, the thread and the Python module that
wrote it. Four messages of known modules give rows: a deletion seen in the local folder, a transfer, deletion or change of
sharing that a worker completed, the sharing menu, and the account the client loaded or signed out. Every other line is only
counted. What the user did and what the worker then completed are one row: ``timestamp`` is the first of the two, and
``completed_at`` the second. A change that came from the drive has no ``actor``: the log does not say who made it. The names are Python 2 literals (``u'\\uac00.txt'``). The later client (DriveFS) keeps other logs in another folder.
"""

from __future__ import annotations

import ast
import datetime as dt
import re
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING

from ...core.models import ArtifactRecord
from .clients import ClientInstance
from .constants import (
    EMAIL_RE,
    MAX_EVENT_ROWS_PER_SOURCE,
    MAX_LOG_FILE_BYTES,
    OPERATION_LABELS,
)
from .values import CloudSyncParseError, as_int, epoch_to_iso

if TYPE_CHECKING:
    from .collector import CloudSyncCollector

LINE = re.compile(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),(\d{3}) ([+-]\d{4}) [A-Z]+ +pid=\d+ +\d+:\S+ +([\w.]+):\d+ (.*)")
LITERAL = r"""u?'(?:[^'\\]|\\.)*'|u?"(?:[^"\\]|\\.)*\""""
RAW_EVENT = re.compile(rf"-+> Received event RawEvent\(([A-Z_]+), path=({LITERAL}), (.*)")
CHANGE = re.compile(r"ImmutableChange\(Direction\.([A-Z]+), Action\.([A-Z_]+), ")
PATH, NAME = re.compile(rf"\bpath=({LITERAL})"), re.compile(rf"\bname=(?:({LITERAL})|(.+?)(?=, [a-z_]+=|\)?\]?$))")
SHARE_JOIN_LIMIT = dt.timedelta(minutes=10)
ACCOUNT_LOADED = "Initializing User instance with new credentials. "
SHARE_MENU = "Share Google document: "
OPERATIONS = {
    ("UPLOAD", "CREATE"): "upload", ("UPLOAD", "MODIFY"): "upload",
    ("DOWNLOAD", "CREATE"): "download", ("DOWNLOAD", "MODIFY"): "download",
    ("UPLOAD", "DELETE"): "delete", ("DOWNLOAD", "DELETE"): "delete",
    ("DOWNLOAD", "CHANGE_ACL"): "share",
}
LABELS = {
    "local-folder-event": "PC에서 삭제(드라이브에 반영한 기록 없음)",
    "local-folder-event+worker-completed": "PC에서 삭제하고 드라이브에 반영",
    "worker-completed:upload-delete": "드라이브에 삭제 반영",
    "worker-completed:download-delete": "드라이브의 삭제를 PC에 반영",
    "share-menu": "공유 메뉴 사용(공유됐는지는 기록 없음)",
}


def _text(literal: str) -> str:
    try:
        return str(ast.literal_eval(literal)).removeprefix("\\\\?\\")
    except (ValueError, SyntaxError):
        return ""


def _field(name: str, text: str) -> str:
    found = re.search(rf"\b{name}=([^,()\]]+)", text)
    return found[1].rstrip("L") if found else ""


def _size_and_time(text: str, time_field: str) -> tuple[int | None, str | None]:
    return as_int(_field("size", text)), epoch_to_iso(_field(time_field, text))


def _changes(message: str) -> Iterator[dict[str, object]]:
    """The changes of one "Worker successfully completed" line; a batch holds several."""
    found = list(CHANGE.finditer(message))
    for index, match in enumerate(found):
        operation = OPERATIONS.get((match[1], match[2]))
        text = message[match.end() : found[index + 1].start() if index + 1 < len(found) else None]
        name = NAME.search(text)
        if operation is None or name is None:
            continue
        folder = PATH.search(text)
        file_name = _text(name[1]) if name[1] else name[2]
        size, modified = _size_and_time(text, "modified")
        shared = {"True": True, "False": False}.get(_field("shared", text)) if operation == "share" else None
        if operation == "share" and shared is None:
            continue
        yield {
            "operation": "unshare" if shared is False else operation,
            "operation_basis": f"worker-completed:{match[1].lower()}-{match[2].lower()}",
            "item_path": f"{_text(folder[1])}\\{file_name}" if folder else file_name,
            "file_name": file_name,
            "size": size,
            "modified_at": modified,
            "item_id": _field("rid", text) or None,
            "shared": shared,
        }


class _Events:
    """Rows of one log in line order, a completed change joined to the user's own action it follows."""

    def __init__(self) -> None:
        self.rows: list[dict[str, object]] = []
        self.waiting: dict[tuple[str, str], dict[str, object]] = {}

    def add(self, fields: dict[str, object], *, line: int, moment: str, account: str) -> None:
        basis = str(fields["operation_basis"])
        local_action = {"local-folder-event": "delete", "share-menu": "share"}.get(basis)
        completed = {"worker-completed:upload-delete": "delete"}.get(basis) or ("share" if fields["operation"] in ("share", "unshare") else "")
        # WHY: format: a completed change of sharing has the name of the file only, a completed deletion its whole path.
        name = str(fields["file_name"] if "share" in (local_action, completed) else fields["item_path"]).casefold()
        first = self.waiting.pop((completed, name), None) if completed and not local_action else None
        if first is not None and completed == "share":
            # WHY: timestamp: a menu opened and left without sharing must not date a later change of sharing.
            waited = dt.datetime.fromisoformat(moment) - dt.datetime.fromisoformat(str(first["timestamp"]))
            if fields["operation"] == "unshare" or not dt.timedelta(0) <= waited <= SHARE_JOIN_LIMIT:
                first = None
        if first is not None:
            first.update(
                {key: value for key, value in fields.items() if value is not None and key not in ("item_path", "operation_basis")},
                operation_basis=f"{first['operation_basis']}+worker-completed", completed_at=moment, completed_line=line,
            )
            return
        actor = None if basis.startswith("worker-completed:download-") else account or None
        row = {**fields, "timestamp": moment, "locator": f"line={line}", "account": account or None, "actor": actor}
        self.rows.append(row)
        if local_action:
            self.waiting[local_action, name] = row


def sync_log_rows(collector: CloudSyncCollector, instance: ClientInstance, path: Path) -> Iterator[ArtifactRecord]:
    try:
        content = collector.read_bounded(path, MAX_LOG_FILE_BYTES)
    except CloudSyncParseError as exc:
        instance.error(path, exc)
        return
    accounts: dict[str, dict[str, object]] = {}
    account = ""
    size_and_time: dict[str, tuple[int | None, str | None]] = {}
    lines: Counter[str] = Counter()
    events = _Events()
    for number, line in enumerate(content.decode("utf-8", "replace").splitlines(), start=1):
        header = LINE.fullmatch(line)
        if header is None:
            lines["other"] += bool(line.strip())
            continue
        try:
            moment = dt.datetime.strptime(f"{header[1]}.{header[2]} {header[3]}", "%Y-%m-%d %H:%M:%S.%f %z").astimezone(dt.timezone.utc).isoformat()
        except (ValueError, OverflowError):
            lines["other"] += 1
            continue
        module, message = header[4], header[5]
        found: list[dict[str, object]] = []
        if module == "common.aggregator" and (raw := RAW_EVENT.match(message)):
            local = _text(raw[2])
            if raw[1] == "DELETE":
                size, modified = size_and_time.get(local, (None, None))
                found = [
                    {
                        "operation": "delete", "operation_basis": "local-folder-event", "item_path": local,
                        "file_name": local.rpartition("\\")[2], "size": size, "modified_at": modified,
                        "modified_at_basis": "earlier line of the same log" if modified else None,
                    }
                ]
            else:
                size_and_time[local] = _size_and_time(raw[3], "mtime")
        elif module == "common.workers" and message.startswith("Worker successfully completed ["):
            found = list(_changes(message))
            if not found:
                lines["unread"] += 1
                continue
        elif module == "common.contextmenu_action_controller" and message.startswith(SHARE_MENU):
            local = message.removeprefix(SHARE_MENU)
            found = [{"operation": "share", "operation_basis": "share-menu", "item_path": local, "file_name": local.rpartition("\\")[2]}]
        elif module == "common.service.user" and message.startswith(ACCOUNT_LOADED):
            if email := EMAIL_RE.fullmatch(message.removeprefix(ACCOUNT_LOADED).strip()):
                account = email[0]
                accounts.setdefault(account, {"line": number, "account_first_loaded_at": moment})["account_last_loaded_at"] = moment
        elif module == "common.sync_app" and message == "Signing Out" and account:
            accounts[account]["signed_out_at"] = moment
            account = ""
        else:
            lines["unread"] += 1
            continue
        lines["read"] += 1
        for fields in found:
            events.add(fields, line=number, moment=moment, account=account)
        if len(events.rows) >= MAX_EVENT_ROWS_PER_SOURCE:
            instance.unparsed.append(f"{path.name}: 이벤트 {len(events.rows):,}건에서 중단(상한). {number:,}번째 줄 뒤는 읽지 않음")
            break
    for fields in events.rows:
        operation = str(fields["operation"])
        row = collector.record(
            instance, path, artifact_type="cloud-sync-event", recovery_method="log-line", source_format="google-backup-and-sync-log",
            timestamp_kind=f"cloud-{operation}", operation_label=LABELS.get(str(fields["operation_basis"]), OPERATION_LABELS[operation]),
            risk_flags=[f"cloud-sync-{operation}"], **fields,
        )
        if row is None:
            return
        instance.bump("events")
        yield row
    for email, times in accounts.items():
        row = collector.account_row(
            instance, path, locator=f"line={times.pop('line')}", recovery_method="log-line", source_format="google-backup-and-sync-log",
            account=email, account_email=email, account_type="backup-and-sync", **times,
        )
        if row is not None:
            yield row
    instance.unparsed.append(
        f"{path.name}: 형식을 아는 {lines['read']:,}줄에서 이벤트 {len(events.rows):,}건, 계정 {len(accounts):,}개를 읽음. "
        f"해석하지 않은 줄 {lines['unread'] + lines['other']:,}개는 원문에서 확인"
    )

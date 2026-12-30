"""Dropbox info.json, host.db and sync history rows."""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from ...core.evidence_json import evidence_json
from ...core.models import ArtifactRecord
from ...core.unread_evidence import note_unknown_start
from .._shared import JSON_READ_ERRORS
from .clients import (
    ClientInstance,
)
from .constants import (
    MAX_CONFIG_BYTES,
    MAX_EVENT_ROWS_PER_SOURCE,
    MAX_SQLITE_BYTES,
    OPERATION_LABELS,
)
from .sqlite_schema import (
    find_column,
    find_table,
    record_table_inventory,
    select_cells,
)
from .values import (
    CloudSyncParseError,
    as_flag,
    as_int,
    decode_text,
    epoch_to_iso,
    file_size,
    is_sqlite,
    scalar,
)

if TYPE_CHECKING:
    from .collector import CloudSyncCollector


def dropbox_host_root(data: bytes) -> str | None:
    lines = [line.strip() for line in decode_text(data).splitlines() if line.strip()]
    for line in lines[1:3]:
        try:
            decoded = base64.b64decode(line, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if re.match(r"^(?:[A-Za-z]:\\|\\\\|/)", decoded):
            return decoded
    return None


def dropbox_operation(event: str, direction: str) -> str | None:
    text = f"{event} {direction}".lower()
    if "delete" in text or "remove" in text:
        return "delete"
    if "rename" in text or "move" in text:
        return "rename"
    if "share" in text:
        return "share"
    if "upload" in text:
        return "upload"
    if "download" in text:
        return "download"
    if event.lower() in ("add", "edit", "create", "modify") and direction:
        return "upload" if "up" in direction.lower() or direction.lower() in ("local", "out") else "download"
    return None


def dropbox_rows(collector: CloudSyncCollector, instance: ClientInstance) -> Iterator[ArtifactRecord]:
    order = {"info-json": 0, "host-db": 1}
    for path, role in sorted(instance.files, key=lambda item: (order.get(item[1], 2), str(item[0]).lower())):
        try:
            if role == "info-json":
                yield from dropbox_info(collector, instance, path)
            elif role == "host-db":
                data = collector.read_bounded(path, MAX_CONFIG_BYTES)
                root = dropbox_host_root(data)
                if data.strip(b"\xef\xbb\xbf\r\n \0") and root is None and not instance.sync_roots:
                    note_unknown_start(path)
                if root and root not in instance.sync_roots:
                    # Older clients without info.json: host.db is the only sync-root source.
                    row = collector.account_row(
                        instance,
                        path,
                        locator=f"{path.name}: line 2 (base64)",
                        recovery_method="config-file",
                        source_format="dropbox-host-db",
                        account=None,
                        account_type="dropbox-host",
                        sync_roots=[root],
                    )
                    if row is not None:
                        yield row
            elif role == "dbx":
                instance.encrypted.append(str(path))
            elif role == "sqlite":
                if not is_sqlite(path):
                    note_unknown_start(path)
                    instance.encrypted.append(str(path))
                    continue
                yield from dropbox_sqlite(collector, instance, path)
        except Exception as exc:  # isolation: one source never drops the others
            instance.error(path, exc)
    if instance.encrypted:
        instance.unparsed.append(
            f"암호화된 Dropbox 저장소 {len(instance.encrypted)}개(.dbx 등): 복호하지 않음 — 인벤토리만"
        )


def dropbox_info(collector: CloudSyncCollector, instance: ClientInstance, path: Path) -> Iterator[ArtifactRecord]:
    try:
        payload = evidence_json(decode_text(collector.read_bounded(path, MAX_CONFIG_BYTES)))
    except JSON_READ_ERRORS as exc:
        raise CloudSyncParseError(f"info.json JSON 오류: {exc}") from exc
    if not isinstance(payload, Mapping):
        raise CloudSyncParseError("info.json 최상위가 객체가 아님")
    for section, value in payload.items():
        if not isinstance(value, Mapping):
            continue
        root = str(value.get("path") or "")
        row = collector.account_row(
            instance,
            path,
            locator=f"info.json: {section}",
            recovery_method="config-file",
            source_format="dropbox-info-json",
            account=None,  # info.json names no e-mail; the host id is the account key
            account_id=str(value.get("host")) if value.get("host") is not None else None,
            account_type=str(section),
            tenant=str(value.get("team_name") or value.get("team") or "") or None,
            subscription_type=str(value.get("subscription_type") or "") or None,
            is_team=value.get("is_team") if isinstance(value.get("is_team"), bool) else None,
            sync_roots=[root] if root else [],
        )
        if row is not None:
            yield row


def dropbox_sqlite(collector: CloudSyncCollector, instance: ClientInstance, path: Path) -> Iterator[ArtifactRecord]:
    if file_size(path) > MAX_SQLITE_BYTES:
        raise CloudSyncParseError(f"SQLite 크기 상한 초과({file_size(path)} bytes)")
    with collector.open_database(path) as connection:
        tables = record_table_inventory(connection, instance, path)
        table = find_table(tables, "sync_history", exact=("sync_history",))
        if table is None:
            return
        columns = tables[table]
        col = {
            "event": find_column(columns, "file_event_type", "event_type", "type", "action"),
            "direction": find_column(columns, "direction"),
            "path": find_column(columns, "local_path", "path", "file_path", "relative_path"),
            "time": find_column(columns, "timestamp", "time", "event_time", "server_time"),
            "actor": find_column(columns, "other_user", "user", "actor"),
            "size": find_column(columns, "size", "bytes", "file_size"),
            "id": find_column(columns, "file_id", "id", "file_identifier"),
            "is_dir": find_column(columns, "is_dir", "is_folder"),
        }
        if not col["path"] or not (col["event"] or col["direction"]):
            instance.unparsed.append(f"{path.name}/{table}: 경로·이벤트 열을 찾지 못함")
            return
        account = instance.primary_account
        emitted = 0
        unknown: dict[str, int] = {}
        for rowid, cells in select_cells(connection, table, col, MAX_EVENT_ROWS_PER_SOURCE + 1):
            if emitted >= MAX_EVENT_ROWS_PER_SOURCE:
                instance.unparsed.append(f"{path.name}/{table}: 이벤트 행 상한 {MAX_EVENT_ROWS_PER_SOURCE:,}건에서 중단")
                break
            event = str(cells["event"] or "")
            direction = str(cells["direction"] or "")
            operation = dropbox_operation(event, direction)
            if operation is None:
                name = " / ".join(part for part in (event, direction) if part) or "이름 없음"
                unknown[name] = unknown.get(name, 0) + 1
            moment = epoch_to_iso(cells["time"])
            item = str(cells["path"] or "") or None
            is_dir = as_flag(cells["is_dir"])
            other = str(cells["actor"] or "")
            record = collector.record(
                instance,
                path,
                artifact_type="cloud-sync-event",
                recovery_method="sqlite-row",
                source_format="dropbox-sync-history",
                locator=f"table={table} rowid={rowid}",
                actor=other or account or None,
                account=account or None,
                operation=operation,
                operation_label=OPERATION_LABELS[operation] if operation else "알 수 없는 동작",
                operation_basis="sqlite-event-columns" if operation else "unknown-event-name",
                event_type_raw=event or None,
                direction_raw=direction or None,
                timestamp=moment,
                timestamp_kind=(f"cloud-{operation}" if operation else "event") if moment else None,
                item_path=item,
                is_folder=is_dir,
                size=as_int(cells["size"]),
                item_id=scalar(cells["id"]),
                other_user=other or None,
                source_table=table,
                source_rowid=rowid,
                bulk_rule_eligible=bool(item) and not is_dir and operation is not None,
                risk_flags=[f"cloud-sync-{operation}"] if operation else [],
            )
            if record is None:
                break
            emitted += 1
            instance.bump("events")
            yield record
        if unknown:
            names = ", ".join(f"{name[:80]} {count:,}건" for name, count in list(unknown.items())[:10])
            instance.unparsed.append(
                f"{path.name}/{table}: 동작 이름을 해석하지 못한 이벤트 {sum(unknown.values()):,}건은 '알 수 없는 동작'으로 남김({names})"
            )

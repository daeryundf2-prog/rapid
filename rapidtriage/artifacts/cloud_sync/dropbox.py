"""Dropbox info.json, host.db and sync history rows."""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from ...core.models import ArtifactRecord
from ...core.sqlite_snapshot import open_sqlite_snapshot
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
    quote_identifier,
    sqlite_tables,
    table_inventory,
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
                root = dropbox_host_root(collector.read_bounded(path, MAX_CONFIG_BYTES))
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
        payload = json.loads(decode_text(collector.read_bounded(path, MAX_CONFIG_BYTES)))
    except json.JSONDecodeError as exc:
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
    with open_sqlite_snapshot(path) as connection:
        tables = sqlite_tables(connection)
        instance.sqlite_inventory.append({"source": str(path), "tables": table_inventory(connection, tables)})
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
        selected = list(dict.fromkeys(name for name in col.values() if name))
        sql = f"SELECT rowid AS __rowid, {', '.join(quote_identifier(name) for name in selected)} FROM {quote_identifier(table)} LIMIT ?"
        account = instance.primary_account
        emitted = 0
        for row in connection.execute(sql, (MAX_EVENT_ROWS_PER_SOURCE + 1,)):
            if emitted >= MAX_EVENT_ROWS_PER_SOURCE:
                instance.unparsed.append(f"{path.name}/{table}: 이벤트 행 상한 {MAX_EVENT_ROWS_PER_SOURCE:,}건에서 중단")
                break
            values = {name: row[index + 1] for index, name in enumerate(selected)}
            event = str(values.get(col["event"]) or "") if col["event"] else ""
            direction = str(values.get(col["direction"]) or "") if col["direction"] else ""
            operation = dropbox_operation(event, direction)
            if operation is None:
                continue
            moment = epoch_to_iso(values.get(col["time"])) if col["time"] else None
            item = str(values.get(col["path"]) or "") or None
            is_dir = as_flag(values.get(col["is_dir"])) if col["is_dir"] else None
            other = str(values.get(col["actor"]) or "") if col["actor"] else ""
            record = collector.record(
                instance,
                path,
                artifact_type="cloud-sync-event",
                recovery_method="sqlite-row",
                source_format="dropbox-sync-history",
                locator=f"table={table} rowid={row[0]}",
                actor=other or account or None,
                account=account or None,
                operation=operation,
                operation_label=OPERATION_LABELS[operation],
                operation_basis="sqlite-event-columns",
                event_type_raw=event or None,
                direction_raw=direction or None,
                timestamp=moment,
                timestamp_kind=f"cloud-{operation}" if moment else None,
                item_path=item,
                is_folder=is_dir,
                size=as_int(values.get(col["size"])) if col["size"] else None,
                item_id=scalar(values.get(col["id"])) if col["id"] else None,
                other_user=other or None,
                source_table=table,
                source_rowid=row[0],
                bulk_rule_eligible=bool(item) and not is_dir,
                risk_flags=[f"cloud-sync-{operation}"],
            )
            if record is None:
                return
            emitted += 1
            instance.bump("events")
            yield record

"""OneDrive settings, sync database and log rows."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from ...core.models import ArtifactRecord
from ...core.sqlite_snapshot import open_sqlite_snapshot
from .clients import (
    ClientInstance,
)
from .constants import (
    EMAIL_RE,
    GUID_RE,
    MAX_CONFIG_BYTES,
    MAX_FILE_ROWS_PER_SOURCE,
    MAX_LOG_EVENTS_PER_FILE,
    MAX_LOG_FILE_BYTES,
    MAX_LOG_FILES,
    MAX_LOG_INFLATED_BYTES,
    MAX_LOG_RECORD_BYTES,
    MAX_LOG_RECORDS_SCANNED,
    MAX_LOG_STRINGS_PER_RECORD,
    MAX_LOG_TOTAL_BYTES,
    MAX_OBFUSCATION_ENTRIES,
    MAX_OBFUSCATION_MAP_BYTES,
    MAX_SQLITE_BYTES,
    MAX_TREE_NODES,
    MIB,
    OPERATION_LABELS,
    QUOTED_WINDOWS_PATH_RE,
)
from .odl import (
    LogKeywordScan,
    load_odl_body,
    odl_record_spans,
    parse_odl_record,
    parsed_time,
)
from .sqlite_schema import (
    ChainCache,
    chain_from_parent,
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


def onedrive_rows(collector: CloudSyncCollector, instance: ClientInstance) -> Iterator[ArtifactRecord]:
    if instance.key.endswith("|client"):
        instance.unparsed.append("OneDrive 설치·업데이트 파일: 경로 서명 인벤토리만")
        return
    if any(role in ("ini", "sqlite") for _path, role in instance.files):
        try:
            account_info = onedrive_account(collector, instance)
        except Exception as exc:  # isolation: a broken settings folder never drops the DB / logs
            instance.error(Path(instance.root), f"설정 해석 실패: {exc}")
        else:
            row = collector.account_row(instance, account_info.pop("_source"), **account_info)
            if row is not None:
                yield row
    for path, role in instance.files:
        if role != "sqlite":
            continue
        if not is_sqlite(path):
            if path.suffix.lower() == ".dat":
                instance.unparsed.append(f"{path.name}: 구형 OneDrive 바이너리 .dat — 해석하지 않음(인벤토리만)")
            continue
        try:
            yield from onedrive_sync_db(collector, instance, path)
        except Exception as exc:  # isolation: one poisoned database never drops the other sources
            instance.error(path, exc)
    account, borrowed = instance.primary_account, False
    if not account and instance.key.endswith("|logs"):
        account = sibling_onedrive_account(collector, instance)
        borrowed = bool(account)
    yield from onedrive_logs(collector, instance, account, borrowed=borrowed)


def sibling_onedrive_account(collector: CloudSyncCollector, instance: ClientInstance) -> str:
    """The account e-mail of the same profile's OneDrive account folders when there is exactly one (Common logs name none)."""
    accounts = {
        other.primary_account
        for other in collector.instances.values()
        if other.client == "onedrive" and other is not instance and other.user_profile == instance.user_profile and other.primary_account
    }
    if len(accounts) == 1:
        return accounts.pop()
    if accounts:
        instance.notes.append(f"공통 로그: 같은 프로필의 OneDrive 계정이 {len(accounts)}개라 이벤트 계정을 정하지 않음")
    return ""


def onedrive_account(collector: CloudSyncCollector, instance: ClientInstance) -> dict[str, object]:
    ini_files = [path for path, role in instance.files if role == "ini"]
    folder = instance.account_folder
    emails: list[str] = []
    preferred = 0
    roots: list[str] = []
    cid = tenant = tenant_name = site_url = ""
    source: Path | None = None
    locator = ""
    for path in ini_files:
        try:
            text = decode_text(collector.read_bounded(path, MAX_CONFIG_BYTES))
        except CloudSyncParseError as exc:
            instance.error(path, exc)
            continue
        for line in text.splitlines():
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key_lower = key.strip().lower()
            value = value.strip()
            if key_lower.startswith("library") or any(term in key_lower for term in ("folder", "rootpath", "localpath", "mountpoint")):
                for found in QUOTED_WINDOWS_PATH_RE.findall(line) or ([value] if re.match(r"^[A-Za-z]:\\", value) else []):
                    cleaned = found.rstrip("\\") or found
                    if cleaned not in roots:
                        roots.append(cleaned)
                        source, locator = path, f"{path.name}: {key.strip()}"
            if key_lower == "cid" and value and not cid:
                cid = value.strip('"')
                source = source or path
            if key_lower in ("tenantid", "configuredtenantid", "tenant_id") and value and not tenant:
                tenant = value.strip('"')
            if key_lower in ("tenantname", "tenantdisplayname") and value and not tenant_name:
                tenant_name = value.strip('"')
            if key_lower in ("siteurl", "weburl", "davurlnamespace", "spositeurl") and value.startswith(("http", '"http')) and not site_url:
                site_url = value.strip('"')
            for email in EMAIL_RE.findall(line):
                if email.lower() not in (item.lower() for item in emails):
                    # An e-mail under an e-mail / UPN key names the account; others (support
                    # addresses in policy files) only follow it.
                    if any(term in key_lower for term in ("email", "upn", "username")):
                        emails.insert(preferred, email)
                        preferred += 1
                    else:
                        emails.append(email)
        if not tenant:
            guid = GUID_RE.search(path.stem)
            if guid and folder.startswith("business"):
                tenant = guid.group(0)
    anchor = source or (ini_files[0] if ini_files else next(path for path, role in instance.files if role == "sqlite"))
    account_type = "business" if folder.startswith("business") else "personal" if folder == "personal" else folder
    return {
        "_source": anchor,
        "locator": locator or (f"{anchor.name}" if ini_files else "settings folder"),
        "recovery_method": "config-file" if ini_files else "path-signature",
        "source_format": "onedrive-settings-ini" if ini_files else "onedrive-settings-folder",
        "account": emails[0] if emails else (cid or None),
        "account_email": emails[0] if emails else None,
        "account_emails": emails[1:6] or None,
        "account_id": cid or None,
        "account_type": account_type,
        "tenant": tenant_name or tenant or None,
        "tenant_id": tenant or None,
        "site_url": site_url or None,
        "sync_roots": roots,
    }


def onedrive_sync_db(collector: CloudSyncCollector, instance: ClientInstance, path: Path) -> Iterator[ArtifactRecord]:
    if file_size(path) > MAX_SQLITE_BYTES:
        raise CloudSyncParseError(f"SQLite 크기 상한 초과({file_size(path)} bytes)")
    with open_sqlite_snapshot(path) as connection:
        tables = sqlite_tables(connection)
        instance.sqlite_inventory.append({"source": str(path), "tables": table_inventory(connection, tables)})
        file_table = find_table(tables, "clientfile")
        folder_table = find_table(tables, "clientfolder")
        scope_table = find_table(tables, "scopeinfo")
        if file_table is None:
            instance.unparsed.append(f"{path.name}: 파일 레코드 표(od_ClientFile_Records) 없음 — 표 인벤토리만")
            return
        folders: dict[object, object] = {}
        folder_names: dict[object, str] = {}
        if folder_table is not None:
            columns = tables[folder_table]
            id_col = find_column(columns, "resourceID", "resource_id", "id")
            parent_col = find_column(columns, "parentResourceID", "parent_resource_id", "parentID")
            name_col = find_column(columns, "folderName", "name", "folder_name")
            if id_col and parent_col and name_col:
                cursor = connection.execute(
                    f"SELECT {quote_identifier(id_col)}, {quote_identifier(parent_col)}, {quote_identifier(name_col)} "
                    f"FROM {quote_identifier(folder_table)} LIMIT ?",
                    (MAX_TREE_NODES,),
                )
                for resource, parent, name in cursor:
                    folders[resource] = parent
                    folder_names[resource] = str(name or "")
        scopes: dict[object, dict[str, object]] = {}
        if scope_table is not None:
            columns = tables[scope_table]
            scope_id = find_column(columns, "scopeID", "scope_id", "id")
            url_col = find_column(columns, "webURL", "siteURL", "web_url", "url")
            remote_col = find_column(columns, "remotePath", "remote_path")
            tenant_col = find_column(columns, "tenantID", "tenant_id")
            if scope_id:
                selected = [col for col in (scope_id, url_col, remote_col, tenant_col) if col]
                cursor = connection.execute(
                    f"SELECT {', '.join(quote_identifier(col) for col in selected)} FROM {quote_identifier(scope_table)} LIMIT 1000"
                )
                for row in cursor:
                    values = dict(zip(selected, row))
                    scopes[values[scope_id]] = {
                        "url": values.get(url_col) if url_col else None,
                        "remote_path": values.get(remote_col) if remote_col else None,
                        "tenant": values.get(tenant_col) if tenant_col else None,
                    }
        yield from onedrive_file_rows(collector, instance, path, connection, file_table, tables[file_table], folders, folder_names, scopes)


def onedrive_file_rows(
    collector: CloudSyncCollector,
    instance: ClientInstance,
    path: Path,
    connection: sqlite3.Connection,
    table: str,
    columns: Sequence[str],
    folders: Mapping[object, object],
    folder_names: Mapping[object, str],
    scopes: Mapping[object, Mapping[str, object]],
) -> Iterator[ArtifactRecord]:
    col = {
        "id": find_column(columns, "resourceID", "resource_id"),
        "parent": find_column(columns, "parentResourceID", "parent_resource_id"),
        "name": find_column(columns, "fileName", "file_name", "name"),
        "size": find_column(columns, "size", "fileSize"),
        "modified": find_column(columns, "lastChange", "lastModified", "modifiedTime", "lastWriteTime"),
        "status": find_column(columns, "fileStatus", "status", "syncStatus"),
        "shared": find_column(columns, "sharedItem", "shared", "isShared"),
        "hash": find_column(columns, "localHashDigest", "hash", "quickXorHash", "sha1Hash"),
        "etag": find_column(columns, "eTag", "etag"),
        "perms": find_column(columns, "spoPermissions"),
        "created": find_column(columns, "diskCreationTime"),
        "accessed": find_column(columns, "diskLastAccessTime"),
    }
    if not col["name"]:
        instance.unparsed.append(f"{path.name}/{table}: 파일 이름 열 없음")
        return
    selected = [name for name in col.values() if name]
    selected = list(dict.fromkeys(selected))
    sql = f"SELECT rowid AS __rowid, {', '.join(quote_identifier(name) for name in selected)} FROM {quote_identifier(table)} LIMIT ?"
    root = instance.sync_roots[0] if len(instance.sync_roots) == 1 else ""
    chains: ChainCache = {}
    emitted = 0
    for row in connection.execute(sql, (MAX_FILE_ROWS_PER_SOURCE + 1,)):
        if emitted >= MAX_FILE_ROWS_PER_SOURCE:
            instance.unparsed.append(f"{path.name}/{table}: 파일 행 상한 {MAX_FILE_ROWS_PER_SOURCE:,}건에서 중단")
            break
        values = {name: row[index + 1] for index, name in enumerate(selected)}
        rowid = row[0]
        name = str(values.get(col["name"]) or "")
        parent = values.get(col["parent"]) if col["parent"] else None
        segments, top, cut = chain_from_parent(parent, folders, folder_names, chains)
        relative = "\\".join([*segments, name]) if name else "\\".join(segments)
        item_path = f"{root}\\{relative}" if root and relative and not cut else relative
        scope = scopes.get(top) if top is not None else None
        shared = as_flag(values.get(col["shared"])) if col["shared"] else None
        modified = epoch_to_iso(values.get(col["modified"])) if col["modified"] else None
        status = values.get(col["status"]) if col["status"] else None
        record = collector.record(
            instance,
            path,
            artifact_type="cloud-sync-file",
            recovery_method="sqlite-row",
            source_format="onedrive-syncenginedatabase",
            locator=f"table={table} rowid={rowid}",
            actor=instance.primary_account or None,
            account=instance.primary_account or None,
            item_path=item_path or None,
            path_basis="sync-root" if root and relative and not cut else "relative-to-sync-root",
            path_truncated=cut or None,
            file_name=name or None,
            item_id=scalar(values.get(col["id"])) if col["id"] else None,
            parent_item_id=scalar(parent),
            size=as_int(values.get(col["size"])) if col["size"] else None,
            timestamp=modified,
            timestamp_kind="cloud-modified" if modified else None,
            modified_at=modified,
            sync_state=None if status is None else str(status),
            sync_state_semantics="unvalidated-raw-value" if status is not None else None,
            shared=shared,
            content_hash=scalar(values.get(col["hash"])) if col["hash"] else None,
            etag=scalar(values.get(col["etag"])) if col["etag"] else None,
            spo_permissions=scalar(values.get(col["perms"])) if col["perms"] else None,
            disk_created_at=epoch_to_iso(values.get(col["created"])) if col["created"] else None,
            disk_accessed_at=epoch_to_iso(values.get(col["accessed"])) if col["accessed"] else None,
            site_url=str(scope.get("url")) if scope and scope.get("url") else None,
            tenant=str(scope.get("tenant")) if scope and scope.get("tenant") else None,
            source_table=table,
            source_rowid=rowid,
            risk_flags=["cloud-sync-shared-item"] if shared else None,
        )
        if record is None:
            return
        emitted += 1
        instance.bump("files")
        yield record


def load_obfuscation_map(collector: CloudSyncCollector, instance: ClientInstance) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for path, role in instance.files:
        if role != "obfuscation-map":
            continue
        try:
            text = decode_text(collector.read_bounded(path, MAX_OBFUSCATION_MAP_BYTES))
        except CloudSyncParseError as exc:
            instance.error(path, exc)
            continue
        for line in text.splitlines():
            key, sep, value = line.partition("\t")
            if sep and key and value:
                mapping.setdefault(key.strip(), value.strip())
                if len(mapping) >= MAX_OBFUSCATION_ENTRIES:
                    break
    return mapping


def onedrive_logs(collector: CloudSyncCollector, instance: ClientInstance, account: str, *, borrowed: bool = False) -> Iterator[ArtifactRecord]:
    logs = [path for path, role in instance.files if role == "odl"]
    if not logs:
        return
    if any(role == "keystore" for _path, role in instance.files):
        instance.notes.append(
            "general.keystore 있음: 최신 OneDrive 로그 매개변수는 이 키로 암호화되어 있으며 복호하지 않음(정책) — 경로·파일 이름이 비어 있을 수 있음"
        )
    mapping = load_obfuscation_map(collector, instance)
    if mapping:
        instance.notes.append(f"ObfuscationStringMap.txt 적용({len(mapping):,}개 항목)")
    else:
        instance.notes.append("난독화 문자열 맵 없음: 로그 매개변수의 난독화 문자열은 해석하지 않음")
    if borrowed:
        instance.notes.append(f"공통 로그 이벤트 계정: 같은 프로필의 유일한 OneDrive 계정({account})을 차용 — account_basis=sibling-account-folder")
    for path in sorted(logs, key=lambda item: str(item).lower()):
        remaining = MAX_LOG_TOTAL_BYTES - collector.log_bytes
        if collector.log_files >= MAX_LOG_FILES or remaining <= 0:
            instance.unparsed.append(f"로그 상한(파일 {MAX_LOG_FILES}개 / {MAX_LOG_TOTAL_BYTES // MIB} MB) 도달: {path.name} 이후 미처리")
            break
        collector.log_files += 1
        limit = min(MAX_LOG_INFLATED_BYTES, remaining)
        try:
            data = collector.read_bounded(path, MAX_LOG_FILE_BYTES)
            # The run-wide budget bounds what this file may contribute (inflated or plain): no overshoot.
            version, body, base_offset, inflated, truncated = load_odl_body(data, limit)
        except Exception as exc:  # isolation: one unreadable log never drops the others
            instance.error(path, exc)
            continue
        if truncated:
            instance.unparsed.append(
                f"{path.name}: 로그 읽기 상한 {limit:,} bytes 도달(파일당 {MAX_LOG_INFLATED_BYTES // MIB} MB·실행 전체 "
                f"{MAX_LOG_TOTAL_BYTES // MIB} MB) — 이후 레코드 미처리"
            )
        collector.log_bytes += len(body)
        instance.bump("log_files")
        try:
            yield from odl_events(collector, instance, path, body, base_offset, inflated, version, account, mapping, borrowed=borrowed)
        except Exception as exc:  # corrupt record layout: isolate this file
            instance.error(path, f"ODL 레코드 해석 실패: {exc}")


def odl_events(
    collector: CloudSyncCollector,
    instance: ClientInstance,
    path: Path,
    body: bytes,
    base_offset: int,
    inflated: bool,
    version: int | None,
    account: str,
    mapping: Mapping[str, str],
    *,
    borrowed: bool = False,
) -> Iterator[ArtifactRecord]:
    emitted = 0
    scanned = 0
    seen: set[tuple[str, str, str]] = set()
    keywords = LogKeywordScan(body)
    for start, end in odl_record_spans(body):
        scanned += 1
        if scanned > MAX_LOG_RECORDS_SCANNED:
            instance.unparsed.append(f"{path.name}: 로그 레코드 탐색 상한 {MAX_LOG_RECORDS_SCANNED:,}건에서 중단")
            break
        instance.bump("log_records")
        limit = min(end, start + MAX_LOG_RECORD_BYTES)
        if not keywords.hit(start, limit):
            continue
        record = body[start:limit]
        parsed = parse_odl_record(record, mapping)
        if parsed is None:
            continue
        operation, basis, function, code_file, strings, item = parsed
        moment = parsed_time(record)
        dedupe = (operation, item or function, moment or "")
        if dedupe in seen:
            continue
        seen.add(dedupe)
        if emitted >= MAX_LOG_EVENTS_PER_FILE:
            instance.unparsed.append(f"{path.name}: 로그 이벤트 상한 {MAX_LOG_EVENTS_PER_FILE:,}건에서 중단")
            return
        row = collector.record(
            instance,
            path,
            artifact_type="cloud-sync-event",
            recovery_method="log-record-carved",
            source_format=f"onedrive-odl-v{version}" if version else "onedrive-odl",
            locator=f"offset={base_offset + start:#x}" + (" (gzip 해제 후)" if inflated else ""),
            offset=base_offset + start,
            confidence="low",
            actor=account or None,
            account=account or None,
            account_basis="sibling-account-folder" if borrowed and account else None,
            operation=operation,
            operation_label=OPERATION_LABELS[operation],
            operation_basis=basis,
            timestamp=moment,
            timestamp_kind=f"cloud-{operation}" if moment else None,
            item_path=item,
            log_function=function or None,
            log_code_file=code_file or None,
            log_strings=strings[:MAX_LOG_STRINGS_PER_RECORD],
            source_offset_space="inflated-stream" if inflated else "file",
            bulk_rule_eligible=bool(item) and basis == "log-function-name",
            risk_flags=[f"cloud-sync-{operation}"],
        )
        if row is None:
            return
        emitted += 1
        instance.bump("events")
        yield row
    if not scanned:
        instance.unparsed.append(f"{path.name}: ODL 레코드 서명 없음 — 처리하지 않음")

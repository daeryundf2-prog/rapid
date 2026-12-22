"""Google Drive (DriveFS, Backup and Sync) and Google Docs stub rows."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from ...core.models import ArtifactRecord
from ...core.sqlite_snapshot import open_sqlite_snapshot
from ..url_redaction import redact_url
from .clients import (
    ClientInstance,
    profile_for,
)
from .constants import (
    BARE_DRIVE_RE,
    EMAIL_RE,
    GOOGLE_APPS_MIME_PREFIX,
    GOOGLE_DOC_ID_RE,
    GOOGLE_DOC_LABELS,
    GOOGLE_DOC_URL_PATHS,
    GOOGLE_STUB_TYPES,
    MAX_FILE_ROWS_PER_SOURCE,
    MAX_GOOGLE_STUB_BYTES,
    MAX_GOOGLE_STUBS,
    MAX_SQLITE_BYTES,
    MAX_TREE_NODES,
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


def google_doc_fields(mime_type: object = None, item_id: object = None, *, doc_type: str = "") -> dict[str, object]:
    """``google_doc_type`` / label / document URL of a Google-native item (R5 L3); empty for other items."""
    kind = doc_type
    if not kind and isinstance(mime_type, str) and mime_type.startswith(GOOGLE_APPS_MIME_PREFIX):
        kind = mime_type[len(GOOGLE_APPS_MIME_PREFIX) :].strip()
    if not kind:
        return {}
    fields: dict[str, object] = {"google_doc_type": kind, "google_doc_type_label": GOOGLE_DOC_LABELS.get(kind, kind)}
    path = GOOGLE_DOC_URL_PATHS.get(kind)
    if path and isinstance(item_id, str) and GOOGLE_DOC_ID_RE.fullmatch(item_id):
        fields["google_doc_url"] = f"https://docs.google.com/{path}/d/{item_id}"
    return fields


def parse_google_stub(data: bytes) -> dict[str, object]:
    """Fields of a Google Docs stub JSON (``url``, ``doc_id``, ``email``, ``resource_id``); never ``resource_key``."""
    try:
        payload = json.loads(decode_text(data))
    except ValueError as exc:
        raise CloudSyncParseError(f"Google 문서 바로가기 JSON이 아닙니다: {exc}") from exc
    if not isinstance(payload, Mapping):
        raise CloudSyncParseError("Google 문서 바로가기 JSON이 객체가 아닙니다")
    doc_id = payload.get("doc_id")
    resource_id = payload.get("resource_id")
    if not isinstance(doc_id, str) and isinstance(resource_id, str) and ":" in resource_id:
        doc_id = resource_id.split(":", 1)[1]
    url = payload.get("url")
    email = payload.get("email")
    return {
        "doc_id": doc_id if isinstance(doc_id, str) and GOOGLE_DOC_ID_RE.fullmatch(doc_id) else None,
        # R5 review: ``resourcekey`` / token query values and userinfo never leave the stub (any stub type).
        "stub_url": redact_url(url) if isinstance(url, str) and url.startswith("https://") else None,
        "email": email if isinstance(email, str) and EMAIL_RE.fullmatch(email) else None,
        "resource_key_present": bool(payload.get("resource_key")),
    }


def google_account_hints(connection: sqlite3.Connection, tables: Mapping[str, Sequence[str]]) -> tuple[list[str], list[str]]:
    """E-mail addresses and sync-root paths from DriveFS / Backup and Sync key-value and root tables (bounded)."""
    emails: list[str] = []
    roots: list[str] = []
    for table, columns in tables.items():
        lowered = table.lower()
        # Backup and Sync ``data``: ``entry_key`` names the setting, ``data_key`` is the literal "value".
        key_col = find_column(columns, "entry_key", "data_key", "property", "key", "name")
        value_col = find_column(columns, "data_value", "value")
        if lowered in ("data", "properties", "property", "preferences", "settings") and key_col and value_col:
            for key, value in connection.execute(
                f"SELECT {quote_identifier(key_col)}, {quote_identifier(value_col)} FROM {quote_identifier(table)} LIMIT 2000"
            ):
                text = str(scalar(value) or "")
                key_text = str(key or "").lower()
                if "email" in key_text or "account" in key_text:
                    emails.extend(email for email in EMAIL_RE.findall(text) if email not in emails)
                if ("root" in key_text or "path" in key_text) and re.match(r"^(?:[A-Za-z]:\\|\\\\\?\\|/)", text):
                    cleaned = text.removeprefix("\\\\?\\")
                    if cleaned not in roots and not BARE_DRIVE_RE.match(cleaned):
                        roots.append(cleaned)
        if lowered == "roots":
            path_cols = [column for column in columns if "path" in column.lower()]
            account_cols = [column for column in columns if "account" in column.lower() or "email" in column.lower()]
            selected = path_cols + account_cols
            if selected:
                for row in connection.execute(
                    f"SELECT {', '.join(quote_identifier(name) for name in selected)} FROM {quote_identifier(table)} LIMIT 200"
                ):
                    for name, value in zip(selected, row):
                        text = str(scalar(value) or "")
                        if name in account_cols:
                            emails.extend(email for email in EMAIL_RE.findall(text) if email not in emails)
                        elif re.match(r"^(?:[A-Za-z]:\\|\\\\\?\\|/)", text):
                            cleaned = text.removeprefix("\\\\?\\")
                            if cleaned not in roots and not BARE_DRIVE_RE.match(cleaned):
                                roots.append(cleaned)
    return emails[:10], roots[:10]


def google_stub_rows(collector: CloudSyncCollector) -> Iterator[ArtifactRecord]:
    stubs = sorted(collector.google_stubs, key=lambda item: str(item).lower())
    first = stubs[0]
    instance = ClientInstance(
        client="google-drive",
        key="google-drive|doc-stubs",
        root=str(first.parent),
        user_profile=profile_for(first, collector.root),
    )
    instance.notes.append("Google 문서 바로가기(.gdoc 등) 파일: 문서 내용은 클라우드에만 있음(바로가기의 문서 ID·계정·URL만)")
    if collector.google_stubs_truncated:
        instance.notes.append(f"Google 문서 바로가기 상한 {MAX_GOOGLE_STUBS:,}개 초과: 이후 파일은 읽지 않음")
    for path in stubs:
        instance.add(path, "google-doc-stub")
        try:
            if file_size(path) > MAX_GOOGLE_STUB_BYTES:
                raise CloudSyncParseError("Google 문서 바로가기가 크기 상한을 넘습니다")
            fields = parse_google_stub(collector.read_bounded(path, MAX_GOOGLE_STUB_BYTES))
        except (CloudSyncParseError, OSError) as exc:
            instance.error(path, exc)
            continue
        doc_type = GOOGLE_STUB_TYPES[path.suffix.lower()]
        if fields["email"] and fields["email"] not in instance.accounts:
            instance.accounts.append(str(fields["email"]))
        google = google_doc_fields(item_id=fields["doc_id"], doc_type=doc_type)
        row = collector.record(
            instance,
            path,
            artifact_type="cloud-sync-file",
            recovery_method="stub-json",
            source_format="google-docs-stub",
            locator="json",
            item_path=str(path),
            path_basis="local-stub-file",
            file_name=path.name,
            item_id=fields["doc_id"],
            actor=fields["email"],
            url=google.get("google_doc_url") or fields["stub_url"],
            resource_key_present=fields["resource_key_present"] or None,
            sync_state="metadata",
            sync_state_semantics="google-docs-stub",
            **google,
        )
        if row is None:
            break
        instance.bump("files")
        yield row
    yield collector.inventory_row(instance)


def google_drive_rows(collector: CloudSyncCollector, instance: ClientInstance) -> Iterator[ArtifactRecord]:
    content_cache = [path for path, role in instance.files if role == "content-cache"]
    if content_cache:
        instance.bump("content_cache_files", len(content_cache))
        total = 0
        for path in content_cache:
            size = file_size(path)
            total += max(size, 0)
        instance.counts["content_cache_bytes"] = total
        instance.unparsed.append(
            f"content_cache 파일 {len(content_cache):,}개: 캐시 본문은 읽지 않고 개수·크기만 기록"
        )
    sqlite_paths = [path for path, role in instance.files if role == "sqlite"]
    account_id = instance.account_folder if instance.account_folder not in ("drivefs", "backup-and-sync") else ""
    emails: list[str] = []
    roots: list[str] = []
    parsed_rows: list[ArtifactRecord] = []
    for path in sorted(sqlite_paths, key=lambda item: item.name.lower()):
        if not is_sqlite(path):
            instance.unparsed.append(f"{path.name}: SQLite 헤더 아님 — 인벤토리만")
            continue
        if file_size(path) > MAX_SQLITE_BYTES:
            instance.error(path, f"SQLite 크기 상한 초과({file_size(path)} bytes)")
            continue
        try:
            with open_sqlite_snapshot(path) as connection:
                tables = sqlite_tables(connection)
                instance.sqlite_inventory.append({"source": str(path), "tables": table_inventory(connection, tables)})
                found_emails, found_roots = google_account_hints(connection, tables)
                emails.extend(email for email in found_emails if email not in emails)
                roots.extend(root for root in found_roots if root not in roots)
                name = path.name.lower()
                if name == "metadata_sqlite_db" or (find_table(tables, exact=("items",)) and find_table(tables, exact=("stable_parents",))):
                    parsed_rows.extend(drivefs_items(collector, instance, path, connection, tables))
                elif name == "mirror_sqlite_db" or find_table(tables, exact=("mirror_item",)):
                    parsed_rows.extend(drivefs_mirror(collector, instance, path, connection, tables))
                elif name == "snapshot.db" or find_table(tables, exact=("cloud_entry",)):
                    parsed_rows.extend(backup_sync_snapshot(collector, instance, path, connection, tables))
        except Exception as exc:  # isolation: one source never drops the others
            instance.error(path, exc)
    if emails or roots or account_id:
        anchor = sqlite_paths[0] if sqlite_paths else Path(instance.root)
        row = collector.account_row(
            instance,
            anchor,
            locator="DriveFS 계정 폴더 이름·SQLite 키/값" if account_id else "SQLite 키/값·roots 표",
            recovery_method="sqlite-row" if emails or roots else "path-signature",
            source_format="google-drivefs" if instance.account_folder != "backup-and-sync" else "google-backup-and-sync",
            account=emails[0] if emails else account_id or None,
            account_email=emails[0] if emails else None,
            account_emails=emails[1:6] or None,
            account_id=account_id or None,
            account_type="drivefs" if instance.account_folder != "backup-and-sync" else "backup-and-sync",
            sync_roots=roots,
        )
        if row is not None:
            yield row
    account = instance.primary_account
    for row in parsed_rows:
        if account and not row.details.get("account"):
            row.details["account"] = account
            row.details["actor"] = account
        yield row


def drivefs_items(collector: CloudSyncCollector, instance: ClientInstance, path: Path, connection: sqlite3.Connection, tables: Mapping[str, Sequence[str]]) -> list[ArtifactRecord]:
    table = find_table(tables, exact=("items",))
    if table is None:
        instance.unparsed.append(f"{path.name}: items 표 없음")
        return []
    columns = tables[table]
    col = {
        "stable": find_column(columns, "stable_id"),
        "id": find_column(columns, "id", "cloud_id"),
        "title": find_column(columns, "local_title", "title", "name"),
        "folder": find_column(columns, "is_folder"),
        "trashed": find_column(columns, "trashed", "is_trashed"),
        "size": find_column(columns, "file_size", "size"),
        "modified": find_column(columns, "modified_date", "modified_time", "mtime"),
        "viewed": find_column(columns, "viewed_by_me_date"),
        "shared_date": find_column(columns, "shared_with_me_date"),
        "shared": find_column(columns, "shared", "is_shared"),
        "owner": find_column(columns, "is_owner", "owned_by_me"),
        "mime": find_column(columns, "mime_type"),
    }
    if not col["stable"] or not col["title"]:
        instance.unparsed.append(f"{path.name}/items: stable_id·title 열 없음(구형 protobuf 스키마일 수 있음)")
        return []
    parents: dict[object, object] = {}
    relation = find_table(tables, exact=("stable_parents",))
    if relation is not None:
        rel_cols = tables[relation]
        child = find_column(rel_cols, "item_stable_id", "child_stable_id")
        parent = find_column(rel_cols, "parent_stable_id")
        if child and parent:
            for item, owner in connection.execute(
                f"SELECT {quote_identifier(child)}, {quote_identifier(parent)} FROM {quote_identifier(relation)} LIMIT ?",
                (MAX_TREE_NODES,),
            ):
                parents.setdefault(item, owner)
    names: dict[object, str] = {}
    folder_filter = f" WHERE {quote_identifier(col['folder'])} = 1" if col["folder"] else ""
    for stable, title in connection.execute(
        f"SELECT {quote_identifier(col['stable'])}, {quote_identifier(col['title'])} FROM {quote_identifier(table)}{folder_filter} LIMIT ?",
        (MAX_TREE_NODES,),
    ):
        names[stable] = str(title or "")
    selected = list(dict.fromkeys(name for name in col.values() if name))
    where = f" WHERE {quote_identifier(col['folder'])} = 0 OR {quote_identifier(col['folder'])} IS NULL" if col["folder"] else ""
    sql = f"SELECT rowid AS __rowid, {', '.join(quote_identifier(name) for name in selected)} FROM {quote_identifier(table)}{where} LIMIT ?"
    rows: list[ArtifactRecord] = []
    chains: ChainCache = {}
    for row in connection.execute(sql, (MAX_FILE_ROWS_PER_SOURCE + 1,)):
        if len(rows) >= MAX_FILE_ROWS_PER_SOURCE:
            instance.unparsed.append(f"{path.name}/items: 파일 행 상한 {MAX_FILE_ROWS_PER_SOURCE:,}건에서 중단")
            break
        values = {name: row[index + 1] for index, name in enumerate(selected)}
        stable = values.get(col["stable"])
        title = str(values.get(col["title"]) or "")
        segments, _top, cut = chain_from_parent(parents.get(stable), parents, names, chains)
        trashed = as_flag(values.get(col["trashed"])) if col["trashed"] else None
        shared_date = epoch_to_iso(values.get(col["shared_date"])) if col["shared_date"] else None
        shared_flag = as_flag(values.get(col["shared"])) if col["shared"] else None
        owner = as_flag(values.get(col["owner"])) if col["owner"] else None
        shared = True if shared_flag or shared_date or owner is False else (False if shared_flag is False else None)
        modified = epoch_to_iso(values.get(col["modified"])) if col["modified"] else None
        record = collector.record(
            instance,
            path,
            artifact_type="cloud-sync-file",
            recovery_method="sqlite-row",
            source_format="google-drivefs-metadata",
            locator=f"table={table} rowid={row[0]}",
            item_path="/".join([*segments, title]) if title else None,
            path_basis="cloud-relative",
            path_truncated=cut or None,
            file_name=title or None,
            item_id=scalar(values.get(col["id"])) if col["id"] else scalar(stable),
            stable_id=scalar(stable),
            size=as_int(values.get(col["size"])) if col["size"] else None,
            timestamp=modified,
            timestamp_kind="cloud-modified" if modified else None,
            modified_at=modified,
            viewed_at=epoch_to_iso(values.get(col["viewed"])) if col["viewed"] else None,
            shared_with_me_at=shared_date,
            shared=shared,
            is_owner=owner,
            mime_type=values.get(col["mime"]) if col["mime"] else None,
            **google_doc_fields(
                values.get(col["mime"]) if col["mime"] else None,
                scalar(values.get(col["id"])) if col["id"] else None,
            ),
            sync_state="trashed" if trashed else "metadata",
            sync_state_semantics="drivefs-items-trashed-flag",
            deleted=trashed,
            source_table=table,
            source_rowid=row[0],
            risk_flags=[flag for flag in ("cloud-sync-shared-item" if shared else "", "cloud-sync-deleted" if trashed else "") if flag] or None,
        )
        if record is None:
            break
        instance.bump("files")
        rows.append(record)
    return rows


def drivefs_mirror(collector: CloudSyncCollector, instance: ClientInstance, path: Path, connection: sqlite3.Connection, tables: Mapping[str, Sequence[str]]) -> list[ArtifactRecord]:
    table = find_table(tables, "mirror_item", exact=("mirror_item",))
    if table is None:
        return []
    columns = tables[table]
    col = {
        "name": find_column(columns, "local_filename", "filename", "local_title", "name", "title"),
        "id": find_column(columns, "cloud_id", "cloud_stable_id", "local_stable_id", "id"),
        "size": find_column(columns, "size", "file_size", "local_size"),
        "modified": find_column(columns, "local_mtime", "mtime", "modified_time", "cloud_mtime"),
        "folder": find_column(columns, "is_folder", "is_directory"),
    }
    if not col["name"]:
        instance.unparsed.append(f"{path.name}/{table}: 파일 이름 열 없음")
        return []
    selected = list(dict.fromkeys(name for name in col.values() if name))
    sql = f"SELECT rowid AS __rowid, {', '.join(quote_identifier(name) for name in selected)} FROM {quote_identifier(table)} LIMIT ?"
    rows: list[ArtifactRecord] = []
    for row in connection.execute(sql, (MAX_FILE_ROWS_PER_SOURCE + 1,)):
        if len(rows) >= MAX_FILE_ROWS_PER_SOURCE:
            instance.unparsed.append(f"{path.name}/{table}: 파일 행 상한 {MAX_FILE_ROWS_PER_SOURCE:,}건에서 중단")
            break
        values = {name: row[index + 1] for index, name in enumerate(selected)}
        if col["folder"] and as_flag(values.get(col["folder"])):
            continue
        name = str(values.get(col["name"]) or "")
        modified = epoch_to_iso(values.get(col["modified"])) if col["modified"] else None
        record = collector.record(
            instance,
            path,
            artifact_type="cloud-sync-file",
            recovery_method="sqlite-row",
            source_format="google-drivefs-mirror",
            locator=f"table={table} rowid={row[0]}",
            item_path=name or None,
            path_basis="file-name-only",
            file_name=name or None,
            item_id=scalar(values.get(col["id"])) if col["id"] else None,
            size=as_int(values.get(col["size"])) if col["size"] else None,
            timestamp=modified,
            timestamp_kind="cloud-modified" if modified else None,
            modified_at=modified,
            sync_state="mirror",
            sync_state_semantics="drivefs-mirror-local-copy",
            source_table=table,
            source_rowid=row[0],
        )
        if record is None:
            break
        instance.bump("files")
        rows.append(record)
    return rows


def backup_sync_snapshot(collector: CloudSyncCollector, instance: ClientInstance, path: Path, connection: sqlite3.Connection, tables: Mapping[str, Sequence[str]]) -> list[ArtifactRecord]:
    table = find_table(tables, exact=("cloud_entry",))
    if table is None:
        return []
    columns = tables[table]
    col = {
        "id": find_column(columns, "doc_id"),
        "name": find_column(columns, "filename", "title"),
        "modified": find_column(columns, "modified"),
        "size": find_column(columns, "size"),
        "removed": find_column(columns, "removed"),
        "shared": find_column(columns, "shared"),
        "type": find_column(columns, "doc_type"),
        "checksum": find_column(columns, "checksum"),
    }
    if not col["name"]:
        return []
    parents: dict[object, object] = {}
    names: dict[object, str] = {}
    relation = find_table(tables, exact=("cloud_relations",))
    if relation is not None and col["id"]:
        rel_cols = tables[relation]
        child = find_column(rel_cols, "child_doc_id")
        parent = find_column(rel_cols, "parent_doc_id")
        if child and parent:
            for item, owner in connection.execute(
                f"SELECT {quote_identifier(child)}, {quote_identifier(parent)} FROM {quote_identifier(relation)} LIMIT ?",
                (MAX_TREE_NODES,),
            ):
                parents.setdefault(item, owner)
        for doc, name in connection.execute(
            f"SELECT {quote_identifier(col['id'])}, {quote_identifier(col['name'])} FROM {quote_identifier(table)} LIMIT ?",
            (MAX_TREE_NODES,),
        ):
            names[doc] = str(name or "")
    selected = list(dict.fromkeys(name for name in col.values() if name))
    sql = f"SELECT rowid AS __rowid, {', '.join(quote_identifier(name) for name in selected)} FROM {quote_identifier(table)} LIMIT ?"
    rows: list[ArtifactRecord] = []
    chains: ChainCache = {}
    for row in connection.execute(sql, (MAX_FILE_ROWS_PER_SOURCE + 1,)):
        if len(rows) >= MAX_FILE_ROWS_PER_SOURCE:
            instance.unparsed.append(f"{path.name}/{table}: 파일 행 상한 {MAX_FILE_ROWS_PER_SOURCE:,}건에서 중단")
            break
        values = {name: row[index + 1] for index, name in enumerate(selected)}
        if col["type"] and as_int(values.get(col["type"])) == 0:
            continue  # doc_type 0 = folder in Backup and Sync snapshots
        name = str(values.get(col["name"]) or "")
        segments, _top, cut = chain_from_parent(parents.get(values.get(col["id"])) if col["id"] else None, parents, names, chains)
        removed = as_flag(values.get(col["removed"])) if col["removed"] else None
        shared = as_flag(values.get(col["shared"])) if col["shared"] else None
        modified = epoch_to_iso(values.get(col["modified"])) if col["modified"] else None
        record = collector.record(
            instance,
            path,
            artifact_type="cloud-sync-file",
            recovery_method="sqlite-row",
            source_format="google-backup-and-sync-snapshot",
            locator=f"table={table} rowid={row[0]}",
            item_path="/".join([*segments, name]) if name else None,
            path_basis="cloud-relative",
            path_truncated=cut or None,
            file_name=name or None,
            item_id=scalar(values.get(col["id"])) if col["id"] else None,
            size=as_int(values.get(col["size"])) if col["size"] else None,
            timestamp=modified,
            timestamp_kind="cloud-modified" if modified else None,
            modified_at=modified,
            shared=shared,
            deleted=removed,
            content_hash=scalar(values.get(col["checksum"])) if col["checksum"] else None,
            sync_state="removed" if removed else "cloud-entry",
            sync_state_semantics="backup-and-sync-removed-flag",
            source_table=table,
            source_rowid=row[0],
        )
        if record is None:
            break
        instance.bump("files")
        rows.append(record)
    return rows

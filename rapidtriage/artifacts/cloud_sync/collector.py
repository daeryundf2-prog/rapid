"""Collection of cloud sync rows from discovered client installations."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from functools import partial
from pathlib import Path

from ...core import collection_index
from ...core.models import ArtifactRecord
from ...core.sqlite_snapshot import (
    DatabaseCopy,
    SqliteSourceChangedError,
    open_sqlite_snapshot,
)
from ...core.submission import compute_hashes
from ...core.unread_evidence import note_unknown_start
from .._shared import changed_source_record, open_zone_labels, read_hashed_source
from .._walk import iter_evidence_paths
from .clients import (
    ClientInstance,
    _parts,
    classify_client_path,
    executable_trace_client,
    icloud_sync_root,
    profile_for,
)
from .constants import (
    CLIENT_LABELS,
    GOOGLE_STUB_TYPES,
    MAX_CLIENT_FILES,
    MAX_GOOGLE_STUBS,
    MAX_HASH_BYTES,
    MAX_INVENTORY_SAMPLES,
    MAX_ROWS_TOTAL,
    MAX_SQLITE_BYTES,
    MAX_SQLITE_TABLES_LISTED,
    NO_CLIENT_NOTICE,
    PARSER,
    PARSER_VERSION,
    PATH_PREFILTER_TERMS,
)
from .dropbox import dropbox_rows
from .google_drive import (
    google_drive_rows,
    google_stub_rows,
)
from .onedrive import onedrive_rows
from .sqlite_schema import (
    record_table_inventory,
)
from .values import (
    CloudSyncParseError,
    file_size,
    is_sqlite,
    redact_row_urls,
)

# --- provider ----------------------------------------------------------------------


class RowBudget:
    def __init__(self, limit: int | None = None) -> None:
        self.limit = MAX_ROWS_TOTAL if limit is None else limit
        self.used = 0
        self.truncated = False

    def take(self) -> bool:
        if self.used >= self.limit:
            self.truncated = True
            return False
        self.used += 1
        return True


class CloudSyncCollector:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.instances: dict[str, ClientInstance] = {}
        self.traces: dict[str, list[str]] = {}
        self.budget = RowBudget()
        self.hash_cache: dict[str, dict[str, str]] = {}
        self.snapshot_citations: dict[str, dict[str, object]] = {}
        self.log_files = 0
        self.log_bytes = 0
        self.google_stubs: list[Path] = []
        self.google_stubs_truncated = False
        self.changed_sources: list[ArtifactRecord] = []

    # -- walk --
    def discover(self) -> None:
        for path in iter_evidence_paths(self.root, "*"):
            if path.suffix.lower() in GOOGLE_STUB_TYPES:
                self.add_google_stub(path)
                continue
            lowered = str(path).lower()
            if not any(term in lowered for term in PATH_PREFILTER_TERMS):
                continue
            trace = executable_trace_client(path)
            classified = None if trace is not None else classify_client_path(path, self.root)
            if trace is None and classified is None:
                continue
            try:
                if not path.is_file():
                    continue
            except OSError:
                continue
            if trace is not None:
                self.traces.setdefault(trace, []).append(str(path))
                continue
            assert classified is not None
            client, key, instance_root, role = classified
            instance = self.instances.get(key)
            if instance is not None and "settings" in _parts(Path(instance_root)) and "settings" not in _parts(Path(instance.root)):
                instance.root = instance_root  # an account's settings folder names it, not its logs folder
            if instance is None:
                instance = ClientInstance(
                    client=client,
                    key=key,
                    root=instance_root,
                    user_profile=profile_for(path, self.root),
                    account_folder=key.rsplit("|", 1)[-1] if client in ("onedrive", "google-drive") else "",
                )
                self.instances[key] = instance
            instance.add(path, role)

    def run(self) -> Iterator[ArtifactRecord]:
        self.discover()
        handlers = {
            "onedrive": partial(onedrive_rows, self),
            "dropbox": partial(dropbox_rows, self),
            "google-drive": partial(google_drive_rows, self),
            "naver-mybox": self.inventory_only,
            "icloud": self.icloud,
        }
        # OneDrive accounts first so log instances can borrow the account e-mail.
        ordered = sorted(self.instances.values(), key=lambda item: (item.client, item.key.endswith("|logs"), item.key))
        for instance in ordered:
            rows: list[ArtifactRecord] = []
            try:
                rows.extend(handlers[instance.client](instance))
            except Exception as exc:  # isolation: one client never stops the others
                instance.error(Path(instance.root), f"클라이언트 처리 실패: {exc}")
            yield from rows
            yield self.inventory_row(instance)
        if self.google_stubs:
            yield from google_stub_rows(self)
        for client, paths in sorted(self.traces.items()):
            if any(instance.client == client for instance in self.instances.values()):
                continue
            yield self.trace_row(client, paths)
        yield from self.changed_sources

    # -- Google Docs stubs (R5 L3) --
    def add_google_stub(self, path: Path) -> None:
        try:
            if not path.is_file():
                return
        except OSError:
            return
        if len(self.google_stubs) >= MAX_GOOGLE_STUBS:
            self.google_stubs_truncated = True
            return
        self.google_stubs.append(path)

    def notes(self) -> list[str]:
        notes: list[str] = []
        if not self.instances:
            notes.append(NO_CLIENT_NOTICE)
            traced = sorted(CLIENT_LABELS[client] for client in self.traces)
            if traced:
                notes.append(
                    "실행 흔적(Prefetch)만 있음: " + ", ".join(traced) + " — 클라이언트 설정·DB·로그가 입력에 없음"
                )
        if self.budget.truncated:
            notes.append(f"행 상한 {MAX_ROWS_TOTAL:,}건에 도달해 이후 클라우드 동기화 행을 만들지 않음")
        return notes

    # -- row helpers --
    def hashes(self, path: Path) -> dict[str, str]:
        key = str(path)
        cached = self.hash_cache.get(key)
        if cached is not None:
            return cached
        result: dict[str, str] = {}
        size = file_size(path)
        if 0 <= size <= MAX_HASH_BYTES:
            try:
                result = dict(compute_hashes(path))
            except OSError:
                result = {}
        self.hash_cache[key] = result
        return result

    @contextmanager
    def open_database(self, path: Path) -> Iterator[sqlite3.Connection]:
        """Private copy of a client database; rows citing ``path`` carry the digest of that copy."""
        database_copy = DatabaseCopy()
        try:
            with open_sqlite_snapshot(path, database_copy=database_copy) as connection:
                key = str(path)
                self.hash_cache[key] = database_copy.hashes if database_copy.size <= MAX_HASH_BYTES else {}
                self.snapshot_citations[key] = database_copy.citation()
                yield connection
        except SqliteSourceChangedError:
            self.changed_sources.append(changed_source_record(PARSER, path))
            raise

    def read_bounded(self, path: Path, limit: int) -> bytes:
        """Whole file up to ``limit`` bytes; rows citing ``path`` carry the digest of these bytes."""
        size = file_size(path)
        if size < 0:
            raise CloudSyncParseError("읽기 실패")
        if size > limit:
            raise CloudSyncParseError(f"크기 상한 초과({size} > {limit} bytes)")
        try:
            data, hashes = read_hashed_source(path, retain=limit + 1)
        except collection_index.ChangedDuringCollectionError as exc:
            self.changed_sources.append(changed_source_record(PARSER, path))
            raise CloudSyncParseError(f"읽기 실패: {exc}") from exc
        except OSError as exc:
            raise CloudSyncParseError(f"읽기 실패: {exc}") from exc
        if len(data) > limit:
            raise CloudSyncParseError(f"크기 상한 초과({len(data)} > {limit} bytes)")
        self.hash_cache[str(path)] = hashes
        return data

    def record(
        self,
        instance: ClientInstance,
        source: Path,
        *,
        artifact_type: str,
        recovery_method: str,
        source_format: str,
        locator: str,
        offset: int | None = None,
        confidence: str = "medium",
        **values: object,
    ) -> ArtifactRecord | None:
        if not self.budget.take():
            return None
        details: dict[str, object] = {
            "parser": PARSER,
            "parser_version": PARSER_VERSION,
            "client": instance.client,
            "client_label": CLIENT_LABELS[instance.client],
            "recovery_method": recovery_method,
            "source_path": str(source),
            "source_offset": offset,
            "source_locator": locator,
            "source_format": source_format,
            "source_hashes": self.hashes(source) if source.is_file() else {},
            **self.snapshot_citations.get(str(source), {}),
            "user_profile": instance.user_profile or None,
            "client_instance_root": instance.root,
            "coverage_status": f"{artifact_type}-bounded",
            "reportability": "triage",
            "parser_confidence": confidence,
            "validation_required": True,
            "validation_guidance": (
                "동기화 클라이언트 DB·로그의 열 의미는 공급사 문서가 없어 검증이 필요합니다. 클라이언트 버전, 계정 범위, "
                "삭제·공유 상태를 MFT/USN·브라우저·감사 로그와 대조한 뒤 보고하십시오."
            ),
        }
        for name, value in values.items():
            if value is not None and value != "" and value != []:
                details[name] = value
        details.update(open_zone_labels(details, [name for name in details if name == "timestamp" or name.endswith("_at")]))
        redact_row_urls(details)
        return ArtifactRecord(provider=PARSER, artifact_type=artifact_type, path=str(source), supported=True, details=details)

    def account_row(self, instance: ClientInstance, source: Path, *, locator: str, recovery_method: str, source_format: str, **values: object) -> ArtifactRecord | None:
        account = values.get("account")
        if isinstance(account, str) and account and account not in instance.accounts:
            instance.accounts.append(account)
        for root in values.get("sync_roots") or []:
            if root not in instance.sync_roots:
                instance.sync_roots.append(str(root))
        roots = [str(item) for item in values.get("sync_roots") or []]
        row = self.record(
            instance,
            source,
            artifact_type="cloud-sync-account",
            recovery_method=recovery_method,
            source_format=source_format,
            locator=locator,
            actor=values.get("account"),
            sync_root=roots[0] if roots else None,
            **values,
        )
        if row is not None:
            instance.bump("accounts")
        return row

    # -- inventory-only clients --
    def inventory_only(self, instance: ClientInstance) -> Iterator[ArtifactRecord]:
        for path, role in instance.files:
            if role != "sqlite":
                continue
            if not is_sqlite(path):
                if path.suffix.lower() in (".db", ".sqlite"):
                    note_unknown_start(path)
                continue
            if file_size(path) > MAX_SQLITE_BYTES:
                instance.error(path, f"SQLite 크기 상한 초과({file_size(path)} bytes)")
                continue
            try:
                with self.open_database(path) as connection:
                    record_table_inventory(connection, instance, path)
            except Exception as exc:  # isolation: one source never drops the others
                instance.error(path, exc)
        instance.unparsed.append(
            f"{CLIENT_LABELS[instance.client]}: 공개된 DB 스키마가 없어 경로 서명·SQLite 표 인벤토리만(행 해석 없음)"
        )
        return iter(())

    def icloud(self, instance: ClientInstance) -> Iterator[ArtifactRecord]:
        sync_root_files = [path for path, role in instance.files if role == "sync-root"]
        yield from self.inventory_only(instance)
        if sync_root_files:
            sample = sync_root_files[0]
            parts = _parts(sample)
            index = next(i for i, part in enumerate(parts) if part in ("iclouddrive", "icloud drive"))
            folder = Path(*sample.parts[: index + 1])
            root, basis = icloud_sync_root(folder, self.root)
            row = self.account_row(
                instance,
                sample,
                locator="iCloudDrive 폴더 경로 서명",
                recovery_method="path-signature",
                source_format="icloud-drive-folder",
                account=None,
                account_type="icloud-drive",
                sync_roots=[root],
                synced_file_count=instance.role_counts.get("sync-root", 0),
                synced_file_count_basis="files-under-iclouddrive-in-evidence",
                path_basis=basis,
            )
            if row is not None:
                yield row

    # -- summary rows --
    def inventory_row(self, instance: ClientInstance) -> ArtifactRecord:
        parsed = {name: instance.counts.get(name, 0) for name in ("accounts", "files", "events")}
        if instance.source_errors:
            status = "partial-errors"
        elif any(parsed.values()):
            status = "parsed"
        else:
            status = "inventory-only"
        reasons = list(dict.fromkeys([*instance.unparsed, *instance.notes]))
        if instance.files_truncated:
            reasons.append(f"클라이언트 파일 목록 상한 {MAX_CLIENT_FILES:,}개 초과: 이후 파일은 개수만 셈")
        if status == "inventory-only" and not reasons:
            reasons.append("해석 가능한 계정·파일·이벤트 원본이 없음(경로 서명 인벤토리만)")
        roles: dict[str, int] = {}
        for _path, role in instance.files:
            roles[role] = roles.get(role, 0) + 1
        instance_root = Path(instance.root)
        details: dict[str, object] = {
            "parser": PARSER,
            "parser_version": PARSER_VERSION,
            "client": instance.client,
            "client_label": CLIENT_LABELS[instance.client],
            "recovery_method": "path-signature",
            "source_path": instance.root,
            "source_offset": None,
            "source_locator": "client folder",
            "source_format": "cloud-sync-client-folder",
            "user_profile": instance.user_profile or None,
            "account_folder": instance.account_folder or None,
            "actor": instance.primary_account or None,
            "account": instance.primary_account or None,
            "sync_root": instance.sync_roots[0] if instance.sync_roots else None,
            "sync_roots": instance.sync_roots or None,
            "inventory_status": status,
            "sync_state": status,
            "inventory_reason": "; ".join(reasons) if reasons else None,
            "inventory_reasons": reasons or None,
            "file_count": instance.file_count,
            "total_bytes": instance.total_bytes,
            "size": instance.total_bytes,
            "file_roles": roles,
            "sample_files": [str(path) for path, _role in instance.files[:MAX_INVENTORY_SAMPLES]],
            "files_truncated": instance.files_truncated or None,
            "sqlite_databases": instance.sqlite_inventory[:MAX_SQLITE_TABLES_LISTED] or None,
            "encrypted_stores": instance.encrypted[:MAX_INVENTORY_SAMPLES] or None,
            "encrypted_store_count": len(instance.encrypted) or None,
            "source_errors": instance.source_errors or None,
            "parsed_counts": parsed,
            "extra_counts": {name: value for name, value in instance.counts.items() if name not in parsed} or None,
            "coverage_status": "cloud-sync-inventory",
            "reportability": "inventory-triage",
            "parser_confidence": "medium" if status == "parsed" else "low",
            "validation_required": True,
            "risk_flags": [f"cloud-sync-client:{instance.client}"] + (["cloud-sync-source-errors"] if instance.source_errors else []),
        }
        details = {key: value for key, value in details.items() if value is not None or key == "source_offset"}
        return ArtifactRecord(provider=PARSER, artifact_type="cloud-sync-inventory", path=str(instance_root), supported=True, details=details)

    def trace_row(self, client: str, paths: list[str]) -> ArtifactRecord:
        reason = f"{CLIENT_LABELS[client]} 실행 흔적(Prefetch)만 있음 — 클라이언트 설정·DB·로그가 입력에 없음"
        return ArtifactRecord(
            provider=PARSER,
            artifact_type="cloud-sync-inventory",
            path=paths[0],
            supported=True,
            details={
                "parser": PARSER,
                "parser_version": PARSER_VERSION,
                "client": client,
                "client_label": CLIENT_LABELS[client],
                "recovery_method": "path-signature",
                "source_path": paths[0],
                "source_offset": None,
                "source_locator": "Windows\\Prefetch file name",
                "source_format": "prefetch-file-name",
                "inventory_status": "executable-trace-only",
                "sync_state": "executable-trace-only",
                "inventory_reason": reason,
                "inventory_reasons": [reason],
                "file_count": len(paths),
                "sample_files": paths[:MAX_INVENTORY_SAMPLES],
                "parsed_counts": {"accounts": 0, "files": 0, "events": 0},
                "coverage_status": "cloud-sync-inventory",
                "reportability": "inventory-triage",
                "parser_confidence": "low",
                "validation_required": True,
                "risk_flags": [f"cloud-sync-client:{client}", "cloud-sync-executable-trace-only"],
            },
        )

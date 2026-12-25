"""Phone databases read directly from an extraction (``mobile-native``)."""

from __future__ import annotations

import hashlib
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from ...core.collection_index import ChangedDuringCollectionError
from ...core.models import ArtifactRecord
from ...core.sqlite_snapshot import SqliteSourceChangedError
from .._coverage import (
    failed_source_record,
    truncated_source_record,
    unreadable_path_record,
)
from .._shared import changed_source_record
from .._walk import sorted_evidence_files
from .android_apps import (
    android_accounts,
    installed_packages,
    package_restrictions,
    play_store_apps,
)
from .android_calls import android_calls, call_rows
from .android_contacts import android_contacts
from .android_messages import android_messages
from .android_network import android_bluetooth, android_wifi
from .browsers import chromium_history, safari_history
from .constants import (
    KIND,
    MAX_FILE_BYTES,
    MAX_ROWS_PER_TABLE,
    NO_SOURCE_NOTICE,
    PARSER,
)
from .duplicates import LINKING_ROLES, DuplicateIndex, store_of
from .facebook import messenger_msys, messenger_threads
from .google_messages import google_messages
from .ios_calls import ios_calls
from .ios_contacts import ios_contacts
from .ios_media import ios_photos
from .ios_messages import ios_messages
from .ios_system import (
    ios_accounts,
    ios_bluetooth,
    ios_bluetooth_le,
    ios_install_log,
    ios_wifi,
)
from .reader import Database, SourceFile, UnknownSchemaError
from .samsung import samsung_gallery_trash, samsung_messages, samsung_trash
from .sources import NativeSource, SourceList, find_sources
from .whatsapp import whatsapp_android, whatsapp_contacts, whatsapp_ios


def samsung_logs(db: Database) -> Iterator[ArtifactRecord]:
    """``logs.db`` of Samsung phones up to Android 6: calls and message copies in one table."""
    db.require("logs")
    yield from call_rows(db, "logs")


DATABASE_READERS: dict[str, Callable[[Database], Iterator[ArtifactRecord]]] = {
    "android-contacts": android_contacts,
    "android-telephony": android_messages,
    "android-calls": android_calls,
    "android-google-messages": google_messages,
    "android-samsung-messages": samsung_messages,
    "android-samsung-logs": samsung_logs,
    "android-samsung-gallery": samsung_gallery_trash,
    "android-samsung-trash": samsung_trash,
    "android-play-store": play_store_apps,
    "android-accounts": android_accounts,
    "android-chromium": chromium_history,
    "android-whatsapp-contacts": whatsapp_contacts,
    "android-whatsapp": whatsapp_android,
    "android-messenger": messenger_threads,
    "android-messenger-msys": messenger_msys,
    "ios-contacts": ios_contacts,
    "ios-messages": ios_messages,
    "ios-calls": ios_calls,
    "ios-photos": ios_photos,
    "ios-safari": safari_history,
    "ios-chromium": chromium_history,
    "ios-bluetooth-le": ios_bluetooth_le,
    "ios-accounts": ios_accounts,
    "ios-whatsapp": whatsapp_ios,
}
FILE_READERS: dict[str, Callable[[SourceFile], Iterator[ArtifactRecord]]] = {
    "android-packages": installed_packages,
    "android-package-restrictions": package_restrictions,
    "android-wifi": android_wifi,
    "android-bluetooth": android_bluetooth,
    "ios-wifi": ios_wifi,
    "ios-bluetooth": ios_bluetooth,
    "ios-install-log": ios_install_log,
}


_SOURCE_FIELDS = frozenset({"source_path", "source_hashes", "source_snapshot", "source_logical_path", "source_row_id", "mobile_acquisition_root"})


def _signature(record: ArtifactRecord) -> bytes:
    """What a row says, without where it was read (SQLite gives a rewritten row a new row id)."""
    said = {key: value for key, value in record.details.items() if key not in _SOURCE_FIELDS}
    return hashlib.blake2b(f"{record.artifact_type}{sorted(said.items())!r}".encode("utf-8", "replace"), digest_size=16).digest()


class _Run:
    """What the sources of one collection share."""

    def __init__(self, duplicates: DuplicateIndex, sources: Iterable[NativeSource]) -> None:
        self.duplicates = duplicates
        self.shared: dict[tuple[str, Path], object] = {}
        self.copies: dict[tuple[str, str, str], NativeSource] = {}
        self.mirrored = {source.mirror_of for source in sources if source.mirror_of is not None}
        self.signatures: dict[Path, set[bytes]] = {}

    def first_copy(self, reader: SourceFile) -> NativeSource | None:
        """The source read before with the same bytes (and WAL), or None when this one is the first."""
        hashes, snapshot = reader.base["source_hashes"], reader.base.get("source_snapshot")
        identity = (reader.source.role, str(hashes["sha256"]), str(snapshot["snapshot_id"]) if snapshot else "")  # type: ignore[index]
        first = self.copies.setdefault(identity, reader.source)
        return None if first is reader.source else first

    def new_rows(self, reader: SourceFile, rows: Iterable[ArtifactRecord]) -> Iterator[ArtifactRecord]:
        """All rows of a source; of a second view of a file already read, only the rows that differ from it."""
        path, original = reader.source.path, reader.source.mirror_of
        if original is None and path not in self.mirrored:
            yield from rows
            return
        seen = self.signatures.get(original, set()) if original is not None else self.signatures.setdefault(path, set())
        for record in rows:
            signature = _signature(record)
            if original is None:
                seen.add(signature)
            elif signature in seen:
                reader.mirrored_count += 1
                continue
            yield record


class MobileNativeProvider:
    collector_kind = KIND
    name = PARSER
    description = "Phone databases of full file system extractions and unencrypted iTunes backups, read directly"
    target_platform = "mobile"

    def __init__(self) -> None:
        self.collection_notes: list[str] = []
        self.read_sources: list[str] = []

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes, self.read_sources = [], []
        files = sorted_evidence_files(root)
        found = find_sources(root, files)
        yield from self._backup_problems(root, found)
        if not found.sources:
            if not (found.encrypted_backups or found.unreadable_backups):
                self.collection_notes.append(NO_SOURCE_NOTICE)
            return
        duplicates = DuplicateIndex()
        duplicates.add_exports(root, files)
        run = _Run(duplicates, found.sources)
        repeated = 0
        # WHY: evidence identity: a copy read later can contradict a row of the telephony provider, which then needs a note itself; its rows wait.
        last_link = {store_of(source): index for index, source in enumerate(found.sources) if source.role in LINKING_ROLES}
        held: dict[tuple[object, ...], list[ArtifactRecord]] = {}
        for index, source in enumerate(found.sources):
            store = store_of(source)
            if source.role == "android-telephony":
                duplicates.unread_providers[store].add(source.path)
            duplicates.links_expected = index < last_link.get(store, -1)
            if source.role == "android-telephony" and duplicates.links_expected:
                held.setdefault(store, []).extend(self._read(root, source, run))
                continue
            for record in self._read(root, source, run):
                repeated += record.details.get("is_duplicate") is True
                yield record
            if index == last_link.get(store):
                duplicates.forget_provider_rows(store)
                for record in held.pop(store, ()):
                    repeated += record.details.get("is_duplicate") is True
                    yield record
        self._duplicate_notes(duplicates, repeated)

    def _backup_problems(self, root: Path, found: SourceList) -> Iterator[ArtifactRecord]:
        for manifest in found.encrypted_backups:
            self.collection_notes.append(
                f"암호가 걸린 iTunes 백업이라 문자·통화·연락처 등을 읽지 못함: {_shown(manifest.parent, root)}. "
                "암호를 푼 백업이나 전체 파일시스템 추출본이 필요합니다."
            )
        for manifest, error in found.unreadable_backups:
            yield failed_source_record(PARSER, manifest, f"iTunes 백업 목록(Manifest.db)을 읽지 못해 백업 속 데이터베이스를 찾지 못했습니다({error[:200]}).")
        for manifest, logical in found.missing_backup_files:
            yield failed_source_record(PARSER, manifest, f"백업 목록에는 {logical}이(가) 있으나 백업 폴더에 그 파일이 없습니다. 백업이 온전한지 확인하세요.")

    def _read(self, root: Path, source: NativeSource, run: _Run) -> Iterator[ArtifactRecord]:
        path = source.path
        reader: SourceFile = (Database if source.role in DATABASE_READERS else SourceFile)(source, root, run.shared)
        try:
            yield from self._database_rows(reader, run) if isinstance(reader, Database) else self._file_rows(reader, run)
        except UnknownSchemaError as exc:
            yield failed_source_record(
                PARSER, path, f"{source.logical_path}: 아는 표가 없어 읽지 않았습니다(없는 표: {exc}). 새 버전이거나 다른 앱의 파일일 수 있습니다.", reason="unknown-schema"
            )
        except (SqliteSourceChangedError, ChangedDuringCollectionError):
            yield changed_source_record(PARSER, path)
        except sqlite3.Error as exc:
            yield failed_source_record(
                PARSER, path, f"{source.logical_path}: 데이터베이스를 끝까지 읽지 못했습니다({exc}). 암호화됐거나 손상된 파일일 수 있습니다.", error_type=type(exc).__name__
            )
        except OSError as exc:
            yield unreadable_path_record(PARSER, path, exc, subject_ko="휴대폰 원본 파일을")
        except ValueError as exc:
            yield failed_source_record(
                PARSER, path, f"{source.logical_path}: 형식이 맞지 않아 끝까지 읽지 못했습니다({str(exc)[:200]}). 손상된 파일일 수 있습니다.", error_type=type(exc).__name__
            )
        else:
            # WHY: evidence completeness: a source read only in part stays in the report's list of what was not read.
            if not (reader.missing_columns or reader.wal_problem):
                self.read_sources.append(str(path.absolute()))

    def _file_rows(self, reader: SourceFile, run: _Run) -> Iterator[ArtifactRecord]:
        source = reader.source
        if source.path.stat().st_size > MAX_FILE_BYTES:
            raise ValueError(f"크기 상한 {MAX_FILE_BYTES:,}바이트 초과")
        reader.read_bytes("")
        if (first := run.first_copy(reader)) is not None:
            yield self._source_row(reader, "duplicate-file", duplicate_of_source=str(first.path))
            return
        yield from self._counted(reader, run.new_rows(reader, FILE_READERS[source.role](reader)), run.duplicates)
        yield self._source_row(reader, "read")

    def _database_rows(self, db: Database, run: _Run) -> Iterator[ArtifactRecord]:
        source = db.source
        with db.opened():
            if (first := run.first_copy(db)) is not None:
                if store_of(first) == store_of(source):
                    run.duplicates.unread_providers[store_of(source)].discard(source.path)
                yield self._source_row(db, "duplicate-file", duplicate_of_source=str(first.path))
                return
            yield from self._counted(db, run.new_rows(db, DATABASE_READERS[source.role](db)), run.duplicates)
            if source.role == "android-telephony" and not (db.truncated or db.missing_columns or db.wal_problem):
                store = store_of(source)
                run.duplicates.unread_providers[store].discard(source.path)
                run.duplicates.provider_tables.update((*store, name) for name, table in (("sms", "sms"), ("mms", "pdu")) if db.has(table))
            for table, total in db.truncated.items():
                yield truncated_source_record(
                    PARSER, source.path, f"{source.logical_path}의 {table} 표가 {total:,}행이라 최근 {MAX_ROWS_PER_TABLE:,}행만 읽었습니다.",
                    rows_read=MAX_ROWS_PER_TABLE, rows_total=total,
                )  # fmt: skip
            for table, count in db.unread_tables.items():
                lost = " 삼성 메시지의 RCS 대화가 빠졌을 수 있습니다." if source.role == "android-telephony" else ""
                self.collection_notes.append(f"{source.logical_path}의 {table} 표 {count:,}행은 열의 뜻이 공개돼 있지 않아 읽지 않았습니다.{lost}")
            yield from self._partial_reads(db)
            yield self._source_row(db, "partial" if db.missing_columns or db.wal_problem else "read")

    @staticmethod
    def _partial_reads(db: Database) -> Iterator[ArtifactRecord]:
        source = db.source
        if db.missing_columns:
            listed = "; ".join(f"{table} 표의 {', '.join(columns)}" for table, columns in db.missing_columns.items())
            yield failed_source_record(
                PARSER, source.path, f"{source.logical_path}: 꼭 있어야 할 열이 없습니다({listed}). 모르는 버전이라 시각·상대·본문 등이 비거나 빠졌을 수 있으니 원본에서 직접 확인하세요.",
                reason="missing-columns", missing_columns=db.missing_columns,
            )  # fmt: skip
        if db.wal_problem:
            yield failed_source_record(
                PARSER, source.path, f"{source.logical_path}: 아직 본 DB에 합쳐지지 않은 최근 변경 {db.wal_problem}(-wal 파일). 최근에 추가하거나 지운 기록이 결과와 다를 수 있습니다.",
                reason="wal-damaged",
            )  # fmt: skip

    @staticmethod
    def _counted(reader: SourceFile, rows: Iterable[ArtifactRecord], duplicates: DuplicateIndex) -> Iterator[ArtifactRecord]:
        for record in rows:
            reader.counts[record.artifact_type] += 1
            if direction := record.details.get("direction"):
                reader.direction_counts[f"{record.artifact_type}:{direction}"] += 1
            reader.duplicate_count += duplicates.mark(reader.source, record.artifact_type, record.details)
            yield record

    @staticmethod
    def _source_row(reader: SourceFile, status: str, **values: object) -> ArtifactRecord:
        rows: Counter[str] = reader.counts
        return reader.row(
            "mobile-native-source",
            table="",
            row_id=None,
            event_type="source",
            read_status=status,
            row_counts=dict(rows),
            row_total=sum(rows.values()),
            direction_counts=dict(reader.direction_counts),
            duplicate_row_count=reader.duplicate_count,
            mirror_of=str(reader.source.mirror_of) if reader.source.mirror_of else None,
            mirrored_row_count=reader.mirrored_count or None,
            unread_tables=reader.unread_tables or None,
            skipped_rows=dict(reader.skipped) or None,
            missing_columns=reader.missing_columns or None,
            wal_problem_ko=reader.wal_problem or None,
            **values,
        )

    def _duplicate_notes(self, duplicates: DuplicateIndex, repeated: int) -> None:
        if repeated:
            self.collection_notes.append(f"문자·통화·계정 {repeated:,}행은 같은 휴대폰의 다른 DB가 복사해 둔 같은 기록입니다(is_duplicate). 건수를 셀 때 빼야 합니다.")
        if duplicates.differing_rows:
            self.collection_notes.append(
                f"행 번호로 이어진 두 DB의 메시지 가운데 {duplicates.differing_rows:,}건은 내용이 서로 다릅니다(content_differs). 고친 흔적일 수 있으나 단정할 수 없으니 두 행을 함께 확인하세요."
            )
        if len(duplicates.devices) > 1:
            self.collection_notes.append(
                f"문자·통화가 든 휴대폰(또는 추출본) {len(duplicates.devices):,}개가 한 증거에 있습니다. 서로 다른 기기의 기록에는 중복 표시를 붙이지 않습니다. "
                "같은 휴대폰을 두 번 추출한 것이면 건수가 겹칩니다."
            )
        if duplicates.export_files:
            self.collection_notes.append(
                f"내보내기 표 {len(duplicates.export_files):,}개가 함께 있습니다. 원본 {duplicates.marked_exports:,}행이 표와 같은 기록이라 표시했습니다"
                f"(also_in_export). 시각이나 본문이 없어 대조하지 못한 표의 행은 {duplicates.unmatched_export_rows:,}개입니다."
            )


def _shown(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix() or "."
    except ValueError:
        return str(path)

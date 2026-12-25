"""Phone databases read directly from an extraction (``mobile-native``)."""

from __future__ import annotations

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
from .android_calls import android_calls
from .android_contacts import android_contacts
from .android_messages import android_messages
from .constants import KIND, MAX_ROWS_PER_TABLE, NO_SOURCE_NOTICE, PARSER
from .duplicates import DuplicateIndex
from .ios_calls import ios_calls
from .ios_contacts import ios_contacts
from .ios_messages import ios_messages
from .reader import Database, SourceFile, UnknownSchemaError
from .sources import NativeSource, SourceList, find_sources

DATABASE_READERS: dict[str, Callable[[Database], Iterator[ArtifactRecord]]] = {
    "android-contacts": android_contacts,
    "android-telephony": android_messages,
    "android-calls": android_calls,
    "ios-contacts": ios_contacts,
    "ios-messages": ios_messages,
    "ios-calls": ios_calls,
}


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
        copies: dict[tuple[str, str, str], NativeSource] = {}
        repeated = 0
        for source in found.sources:
            for record in self._read(root, source, duplicates, copies):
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

    def _read(
        self, root: Path, source: NativeSource, duplicates: DuplicateIndex, copies: dict[tuple[str, str, str], NativeSource]
    ) -> Iterator[ArtifactRecord]:
        path = source.path
        reader = Database(source, root)
        try:
            yield from self._database_rows(reader, duplicates, copies)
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
            yield unreadable_path_record(PARSER, path, exc, subject_ko="휴대폰 데이터베이스를")
        else:
            self.read_sources.append(str(path.absolute()))

    def _database_rows(
        self, db: Database, duplicates: DuplicateIndex, copies: dict[tuple[str, str, str], NativeSource]
    ) -> Iterator[ArtifactRecord]:
        source = db.source
        with db.opened():
            hashes = db.base["source_hashes"]
            snapshot = db.base.get("source_snapshot")
            identity = (source.role, str(hashes.get("sha256")), str(snapshot.get("snapshot_id") if isinstance(snapshot, dict) else ""))
            first = copies.setdefault(identity, source)
            if first is not source:
                yield self._source_row(db, "duplicate-file", duplicate_of_source=str(first.path))
                return
            yield from self._counted(db, DATABASE_READERS[source.role](db), duplicates)
            for table, total in db.truncated.items():
                yield truncated_source_record(
                    PARSER, source.path, f"{source.logical_path}의 {table} 표가 {total:,}행이라 최근 {MAX_ROWS_PER_TABLE:,}행만 읽었습니다.",
                    rows_read=MAX_ROWS_PER_TABLE, rows_total=total,
                )  # fmt: skip
            for table, count in db.unread_tables.items():
                self.collection_notes.append(f"{source.logical_path}의 {table} 표 {count:,}행은 열의 뜻이 공개돼 있지 않아 읽지 않았습니다. 삼성 메시지 등 RCS 대화가 빠졌을 수 있습니다.")
            yield self._source_row(db, "read")

    @staticmethod
    def _counted(reader: SourceFile, rows: Iterable[ArtifactRecord], duplicates: DuplicateIndex) -> Iterator[ArtifactRecord]:
        for record in rows:
            reader.counts[record.artifact_type] += 1
            if direction := record.details.get("direction"):
                reader.direction_counts[f"{record.artifact_type}:{direction}"] += 1
            reader.duplicate_count += duplicates.mark(record.artifact_type, record.details)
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
            unread_tables=reader.unread_tables or None,
            **values,
        )

    def _duplicate_notes(self, duplicates: DuplicateIndex, repeated: int) -> None:
        if repeated:
            self.collection_notes.append(f"문자·통화 {repeated:,}행은 다른 원본에도 있는 같은 기록입니다(is_duplicate). 건수를 셀 때 빼야 합니다.")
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

"""State of one messenger app root: its budgets, rows, duplicates and error rows."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from ....core import collection_index
from ....core.models import ArtifactRecord
from ..._shared import hashed_snapshot
from ...url_redaction import redact_url_fields
from .apps import AppSpec, MessengerLimits
from .classify import Candidate, raw_field_sample
from .vocabulary import FILE_URL_KEYS

PARSER = "windows-messenger"
PARSER_VERSION = "windows-messenger-v9"
# URL-like emitted fields: token query values are redacted, the raw URL's sha256 is kept beside them.
URL_FIELDS = ("url", "leveldb_key_preview")


@dataclass
class AppRun:
    """Per app-root state: rows, dedupe, budgets and counts."""

    spec: AppSpec
    user: str
    root: Path
    limits: MessengerLimits
    owner: str = ""
    store_path: Path = Path()
    rows: list[ArtifactRecord] = field(default_factory=list)
    seen: dict[str, int] = field(default_factory=dict)
    message_ids: dict[str, dict[str, str]] = field(default_factory=dict)
    first_messages: dict[str, str] = field(default_factory=dict)
    table_rows: Counter[str] = field(default_factory=Counter)
    bytes_read: int = 0
    attachment_files: int = 0
    capped: list[str] = field(default_factory=list)
    stores: list[dict[str, object]] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    parse_errors: int = 0
    duplicates: int = 0

    def cap(self, reason: str) -> None:
        if reason not in self.capped:
            self.capped.append(reason)

    def can_read(self, size: int) -> bool:
        if self.bytes_read + size > self.limits.max_app_bytes:
            self.cap("app-byte-cap")
            return False
        return True

    def add(self, record: ArtifactRecord, fingerprint: str | None = None) -> bool:
        if fingerprint is not None:
            if fingerprint in self.seen:
                self.duplicates += 1
                index = self.seen[fingerprint]
                details = self.rows[index].details
                details["duplicate_count"] = int(details.get("duplicate_count") or 0) + 1
                return True
        data_rows = sum(self.counts.get(kind, 0) for kind in ("chat-message", "chat-attachment", "chat-contact", "chat-unlinked-row"))
        if record.artifact_type != "chat-parse-error" and data_rows >= self.limits.max_rows_per_app:
            self.cap("row-cap")
            return False
        if fingerprint is not None:
            self.seen[fingerprint] = len(self.rows)
        self.rows.append(record)
        self.counts[record.artifact_type] = self.counts.get(record.artifact_type, 0) + 1
        return True

    def base_details(self, path: Path, source_format: str, *, recovery_method: str, offset: int | None) -> dict[str, object]:
        return {
            "parser": PARSER,
            "parser_version": PARSER_VERSION,
            "service": self.spec.service,
            "app": self.spec.service,
            "app_id": self.spec.app_id,
            "app_label_ko": self.spec.label_ko,
            "user": self.user,
            "recovery_method": recovery_method,
            "source_path": str(path),
            "source_offset": offset,
            "source_format": source_format,
            "store_path": str(path),
            "reportability": "triage",
            "validation_required": True,
        }

    def emit(self, candidate: Candidate, path: Path, source_format: str, *, recovery_method: str,
             offset: int | None, extra: Mapping[str, object] | None = None,
             raw: Mapping[object, object] | None = None) -> ArtifactRecord | None:
        """Add one row; returns it, or ``None`` when it merged into a duplicate or hit the row cap."""
        details = {
            **self.base_details(path, source_format, recovery_method=recovery_method, offset=offset),
            **candidate.fields,
            **(dict(extra) if extra else {}),
        }
        details.setdefault("deleted_state", "")
        if candidate.artifact_type == "chat-message" and not details.get("deleted_state"):
            details["deleted_state"] = "unknown" if recovery_method == "carved" else "live"
        details["coverage_status"] = "carved-candidate" if recovery_method == "carved" else "mapped"
        details["confidence"] = "low" if recovery_method == "carved" else "medium"
        if raw is not None:
            sample = raw_field_sample(raw)
            redact_url_fields(sample, [key for key in sample if key.lower() in FILE_URL_KEYS])
            if sample.pop("url_tokens_redacted", False):
                details["url_tokens_redacted"] = True
            details["raw_fields"] = sample
        redact_url_fields(details, URL_FIELDS)
        if source_format in ("leveldb-log", "leveldb-table", "leveldb-raw", "chromium-cache"):
            details["store_path"] = str(path.parent)
        fingerprint = None if candidate.artifact_type == "chat-unlinked-row" else _fingerprint(self.spec.app_id, self.user, candidate, extra)
        if candidate.artifact_type == "chat-message":
            fingerprint = self._message_fingerprint(fingerprint, candidate, path, extra or {})
        record = ArtifactRecord(provider=PARSER, artifact_type=candidate.artifact_type, path=str(path), supported=True, details=details)
        before = len(self.rows)
        self.add(record, fingerprint)
        return record if len(self.rows) > before else None

    def _message_fingerprint(self, content: str, candidate: Candidate, path: Path, extra: Mapping[str, object]) -> str:
        """Identity of a message: two rows of one table, or two message ids, are two messages however alike they read.

        ``content`` is the hash of what both say. The same record found again (a copy of the database, the log and the
        table of one LevelDB, a cached page, a SQLite table beside the LevelDB) has the same id, or the same place in
        the source when it has neither id nor time.
        """
        fields = candidate.fields
        message_id = str(fields.get("message_id") or "")
        table = extra.get("source_table")
        if table is not None:
            place = f"{path}|{table}|{content}|{message_id}"
            self.table_rows[place] += 1
            if not message_id or self.table_rows[place] > 1:
                message_id = f"{message_id}#{self.table_rows[place]}"
        elif extra.get("deleted_basis") == "leveldb-tombstone-newer-than-value" or not (
            message_id or fields.get("timestamp") or fields.get("local_timestamp")
        ):
            # WHY: A key can be deleted repeatedly. Only matching versions in the log and table confirm the same artifact.
            sequence = extra.get("leveldb_sequence")
            key = extra.get("leveldb_key_sha256", extra.get("leveldb_key_preview"))
            source = (str(path.parent), key, sequence) if sequence is not None else (str(path),)
            return json.dumps([content, message_id, source, extra.get("carve_value_offset"), extra.get("carve_object_index", 0)])
        known = self.message_ids.setdefault(content, {})
        # WHY: a fragment of a carved record can lack the id; the same text, sender and timestamp name the record.
        if table is None and known and not message_id:
            return self.first_messages[content]
        if table is None and "" in known:
            known[message_id] = known.pop("")
        fingerprint = known.setdefault(message_id, f"{content}|{message_id}")
        self.first_messages.setdefault(content, fingerprint)
        return fingerprint

    def guard(self, path: Path, store_kind: str, reader: Callable[..., None], **options: object) -> None:
        """Run one store reader; any exception becomes a ``chat-parse-error`` row (the collect continues)."""
        try:
            reader(self, path, **options)
        except Exception as exc:
            self.stores.append({"path": str(path), "kind": store_kind, "status": "parse-error"})
            self.parse_error(
                Path(exc.filename) if isinstance(exc, OSError) and isinstance(exc.filename, str) else path,
                store_kind,
                exc,
                reason_ko=f"{self.spec.label_ko} 저장소를 읽지 못해 건너뜀({type(exc).__name__}); 나머지 저장소는 계속 처리",
            )

    def parse_error(self, path: Path, source_format: str, exc: BaseException, *,
                    reason_ko: str = "LevelDB 구조가 손상되어 레코드 단위로 읽지 못함 — 원시 바이트에서 문자열 후보만 복구") -> None:
        self.parse_errors += 1
        self.add(
            ArtifactRecord(
                provider=PARSER,
                artifact_type="chat-parse-error",
                path=str(path),
                supported=True,
                details={
                    **self.base_details(path, source_format, recovery_method="none", offset=None),
                    "parser_error": True,
                    "coverage_status": "parser-error",
                    "error_type": type(exc).__name__,
                    "error": str(exc)[:500],
                    "reason_ko": reason_ko,
                    "timestamp": "",
                    "timestamp_source": "none-parse-error",
                },
            )
        )

    def read_bounded(self, path: Path, source_format: str) -> bytes | None:
        try:
            size = path.stat().st_size
            to_read = min(size, self.limits.max_file_bytes)
            if size > self.limits.max_file_bytes:
                self.cap("file-byte-cap")
            if not self.can_read(to_read):
                return None
            with path.open("rb") as handle:
                data = handle.read(to_read)
        except OSError as exc:
            self.parse_error(path, source_format, exc, reason_ko="이 파일을 읽지 못했습니다. 나머지 파일은 계속 처리합니다.")
            return None
        self.bytes_read += len(data)
        return data

    def charged_sha256(self, path: Path) -> tuple[str, bytes]:
        """sha256 within ``max_hash_bytes`` and the first 16 bytes of that same read.

        Hashed bytes are charged to the app byte budget; ``("", b"")`` when over a limit or unreadable.
        Raises ``ChangedDuringCollectionError`` when an indexed collection sees the file change.
        """
        try:
            size = path.stat().st_size
        except OSError:
            return "", b""
        if size > self.limits.max_hash_bytes or not self.can_read(size):
            return "", b""
        self.bytes_read += size
        try:
            with hashed_snapshot(path, algorithms=("sha256",), retain=16, memory_limit=None) as snapshot:
                if snapshot.size > self.limits.max_hash_bytes:
                    return "", b""
                return snapshot.hashes["sha256"], snapshot.read()
        except collection_index.ChangedDuringCollectionError:
            raise
        except OSError:
            return "", b""


def _fingerprint(app_id: str, user: str, candidate: Candidate, extra: Mapping[str, object] | None = None) -> str:
    fields = candidate.fields
    extra = extra or {}
    if candidate.artifact_type == "chat-message":
        parts = (fields.get("conversation_id"), fields.get("timestamp") or fields.get("local_timestamp"), fields.get("sender"),
                 fields.get("recipient"), fields.get("message_text_sha256"), fields.get("account_owner"))
    elif candidate.artifact_type == "chat-attachment":
        # The same file sent to two people (or at two times, or received back) is two transfers.
        parts = (fields.get("file_name"), fields.get("file_size"), fields.get("url"), fields.get("file_path"),
                 fields.get("recipient"), fields.get("conversation_id"), fields.get("direction"),
                 fields.get("timestamp") or fields.get("local_timestamp"), extra.get("source_table"), extra.get("source_row"))
    else:
        parts = (fields.get("contact_id"), fields.get("email"), fields.get("contact_name"))
    material = json.dumps([app_id, user, candidate.artifact_type, *[str(item or "") for item in parts]], ensure_ascii=False)
    return hashlib.sha256(material.encode("utf-8", "backslashreplace")).hexdigest()

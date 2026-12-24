from __future__ import annotations

import hashlib
import io
import os
import sqlite3
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
from typing import BinaryIO

from ...core import collection_index
from ...core.files import inner_dir_pruned_below, path_is_within
from ...core.models import ArtifactRecord
from ...core.sqlite_snapshot import open_sqlite_snapshot
from ...core.submission import compute_hashes
from .._walk import sorted_evidence_files
from .adb_backup import (
    InnerBudget,
    adb_backup_error_record,
    collect_adb_backup,
    write_inner_index,
)
from .constants import (
    MAX_IOS_BACKUP_FILES,
    MAX_ROWS_PER_SOURCE,
    MAX_SQLITE_TABLES,
    MOBILE_EXPORT_SUFFIXES,
    PARSER_VERSION,
    VENDOR_HINTS,
)
from .correlation import (
    build_mobile_correlation_summary,
)
from .detect import (
    build_mobile_analyst_review_profile,
    chat_profile_message_tables,
    detect_artifact_type,
    detect_chat_service,
    detect_source_tool,
    is_chat_app_database_candidate,
    service_family,
)
from .gates import (
    build_mobile_export_source_profile,
    build_mobile_forensic_review,
    mobile_commercial_uplift_evidence,
    mobile_core_accuracy_gates,
    mobile_native_capabilities,
    mobile_report_grade_assessment,
)
from .helpers import (
    chat_app_blockers,
    chat_app_gap_ids,
    chat_table_is_message_candidate,
    mobile_commercial_gap_ids,
    mobile_correlation_core_accuracy_gates,
    mobile_export_blockers,
    mobile_validation_matrix,
    normalize_keys,
    normalize_timestamp,
    optional_text,
    probe_sqlite,
    source_format_for,
    source_record_id,
    source_validation_checks,
    sqlite_columns,
    sqlite_row_count,
    sqlite_table_names,
)
from .ios import (
    build_ios_backup_deep_parser_manifest,
    build_ios_backup_parser_manifest,
    build_ios_backup_report_grade_validation_plan,
    build_ios_backup_root_profile,
    build_ios_backup_scope_profile,
    build_ios_keychain_authority_gate,
    build_ios_keychain_deep_inventory_manifest,
    build_ios_keychain_report_grade_validation_plan,
    build_ios_keychain_scope_profile,
    build_ios_keychain_table_profile,
    ios_backup_root_file_profile,
    is_ios_backup_metadata_file,
    is_ios_keychain_candidate,
    read_ios_plist,
    sanitize_ios_plist,
)
from .loaders import (
    load_rows,
)
from .messengers import (
    build_extended_messenger_parser_manifest,
    build_extended_messenger_report_grade_validation_plan,
    build_kakaotalk_parser_manifest,
    build_kakaotalk_report_grade_validation_plan,
    build_messenger_export_framework_manifest,
    build_signal_parser_manifest,
    build_signal_report_grade_validation_plan,
    build_telegram_parser_manifest,
    build_telegram_report_grade_validation_plan,
    build_whatsapp_parser_manifest,
    build_whatsapp_report_grade_validation_plan,
    chat_app_core_accuracy_gates,
    chat_app_issue_matrix,
    chat_app_native_capabilities,
    chat_app_report_grade_assessment,
    chat_app_review_payload,
    chat_app_scope_profile,
    chat_app_strategy_profile,
    extended_messenger_database_review_payload,
    kakaotalk_compatibility_payload,
    kakaotalk_database_review_payload,
    signal_database_review_payload,
    telegram_database_review_payload,
    whatsapp_database_review_payload,
)
from .normalize import (
    normalize_ios_backup_file,
    normalize_mobile_row,
)
from .roots import (
    NO_MOBILE_ACQUISITION_NOTICE,
    MobileAcquisitionRoot,
    detect_mobile_acquisition_roots,
    root_for_path,
)
from .vendor import (
    build_mobile_schema_compatibility_matrix,
    build_mobile_vendor_export_report_grade_validation_plan,
    build_mobile_vendor_import_manifest,
    build_mobile_vendor_schema_mapper_manifest,
    build_vendor_export_manifest_profile,
)


class MobileExportProvider:
    collector_kind = "mobile-export"
    name = "mobile-export-artifacts"
    description = "Cellebrite/XRY/GrayKey/AXIOM-style mobile export CSV/JSON normalization"
    target_platform = "mobile"

    def supported(self) -> bool:
        return True

    def __init__(self, *, inner_dir: Path | str | None = None) -> None:
        self.collection_notes: list[str] = []
        self.acquisition_roots: list[dict[str, object]] = []
        # R6 S2: where adb backup inner databases are copied (run output ``mobile-inner/``);
        # ``None`` keeps the in-memory member inventory only (nothing is written).
        self.inner_dir = Path(inner_dir) if inner_dir else None
        if self.inner_dir is not None:
            self.options_key = "inner:" + str(self.inner_dir)

    def with_options(self, *, inner_dir: Path | str | None = None, **_ignored: object) -> MobileExportProvider:
        """Collector options from the run / CLI (``inner_dir``)."""
        return MobileExportProvider(inner_dir=inner_dir)

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        files = sorted_evidence_files(root)
        roots = detect_mobile_acquisition_roots(root, files)
        self.acquisition_roots = [item.to_details(root) for item in roots]
        if not roots:
            # No acquisition signature: no rows at all (never a placeholder row).
            self.collection_notes = [NO_MOBILE_ACQUISITION_NOTICE]
            return
        self.collection_notes = []
        inner_copies: list[dict[str, object]] = []
        inner_dir = self.inner_dir
        if inner_dir is not None and root.is_dir() and path_is_within(inner_dir, root) and not inner_dir_pruned_below(root, inner_dir):
            # R6 S2 review: never write copies into the evidence tree being scanned.
            self.collection_notes.append(
                f"adb 해제 사본 폴더({inner_dir})가 증거 폴더 안이라 내부 DB 해제를 건너뜀(구성원 목록만 기록)"
            )
            inner_dir = None
        inner_budget = InnerBudget()
        for path in files:
            acquisition_root = root_for_path(path, roots)
            if acquisition_root is not None and acquisition_root.kind == "android-adb-backup" and acquisition_root.single_file:
                # R5 L3: the backup's tar members (android-backup / android-backup-member rows);
                # R6 S2: plus its inner databases handed to the app parsers (inner_dir set).
                root_details = acquisition_root.to_details(root)
                try:
                    if inner_dir is not None:
                        backup_records = list(
                            collect_adb_backup(path, inner_root=inner_dir, inner_copies=inner_copies, inner_budget=inner_budget)
                        )
                    else:
                        backup_records = list(collect_adb_backup(path))
                except Exception as exc:  # one broken backup never stops the mobile provider
                    self.collection_notes.append(f"adb 백업 해제 실패({path.name}): {type(exc).__name__}")
                    backup_records = [adb_backup_error_record(path, exc)]
                for record in backup_records:
                    record.details.update(root_details)
                    yield record
                continue
            if acquisition_root is None or acquisition_root.single_file:
                continue
            hint = acquisition_root.relative_hint(path)
            root_details = acquisition_root.to_details(root)
            try:
                for record in self._collect_file(path, hint, acquisition_root):
                    record.details.update(root_details)
                    yield record
            except OSError as exc:
                name = str(path.absolute())
                reason = exc.strerror or str(exc)
                if isinstance(exc, collection_index.ChangedDuringCollectionError):
                    reason = "changed during collection"
                yield ArtifactRecord(
                    provider=self.name,
                    artifact_type="collection-error",
                    path=name,
                    supported=True,
                    details={
                        **root_details,
                        "source_path": name,
                        "parser_error": True,
                        "reason": reason,
                        "errno": exc.errno,
                        "collection_status": "unreadable-partial",
                    },
                )
        if inner_dir is not None and inner_copies:
            try:
                write_inner_index(inner_dir, inner_copies)
            except OSError as exc:
                self.collection_notes.append(f"adb 해제 사본 목록 기록 실패: {type(exc).__name__}")

    @staticmethod
    def _collect_file(path: Path, hint: Path, acquisition_root: MobileAcquisitionRoot) -> Iterable[ArtifactRecord]:
        if is_ios_keychain_candidate(hint):
            yield collect_ios_keychain_inventory(path)
        elif (
            acquisition_root.kind == "ios-backup"
            and path.parent == acquisition_root.path
            and is_ios_backup_metadata_file(path)
        ):
            yield from collect_ios_backup_metadata(path)
        elif is_chat_app_database_candidate(hint):
            yield collect_chat_app_database_inventory(path, hint=hint)
        elif path.suffix.lower() in MOBILE_EXPORT_SUFFIXES:
            rows_found = False
            for record in collect_mobile_export(
                path,
                hint=hint,
                source_tool=acquisition_root.source_tool if acquisition_root.source_tool in VENDOR_HINTS else "",
            ):
                if (
                    record.artifact_type == "collection-error"
                    and not rows_found
                    and acquisition_root.kind in {"android-data-tree", "ios-backup"}
                ):
                    # WHY: App data and backups hold private .json/.csv files that were never in an export format.
                    continue
                rows_found = True
                yield record


class _SourcePath(type(Path())):  # type: ignore[misc]
    """Memoize the export path's non-strict ``resolve()`` while building one record.

    Every row of the file carries its resolved path about a dozen times, and each ``resolve``
    costs a getcwd plus an lstat per path component.
    """

    def resolve(self, strict: bool = False) -> Path:
        if strict:
            return super().resolve(strict=True)
        resolved = getattr(self, "_resolved", None)
        if resolved is None:
            resolved = super().resolve()
            self._resolved = resolved
        return resolved


class _HashingReader(io.RawIOBase):
    """Hash the raw bytes consumed by the text decoder, including BOMs and newlines."""

    def __init__(self, stream: BinaryIO) -> None:
        self.stream = stream
        self.head = b""
        self.hashers = (hashlib.md5(usedforsecurity=False), hashlib.sha1(usedforsecurity=False), hashlib.sha256())

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        count = self.stream.readinto(buffer)
        chunk = memoryview(buffer)[:count]
        if len(self.head) < 2:
            self.head += bytes(chunk[: 2 - len(self.head)])
        for hasher in self.hashers:
            hasher.update(chunk)
        return count


def _export_version(info: os.stat_result) -> tuple[int, ...]:
    identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    # WHY: On Windows, stat and fstat can return different st_ctime timestamps for the same export.
    return identity if os.name == "nt" else (*identity, info.st_ctime_ns)


@contextmanager
def _open_export(path: Path, target: Path) -> Iterator[tuple[BinaryIO, tuple[int, ...]]]:
    version = _export_version(target.stat())
    with collection_index.open_content(path) as stream:
        if _export_version(os.fstat(stream.fileno())) != version:
            raise collection_index.ChangedDuringCollectionError(path)
        yield stream, version
        if _export_version(os.fstat(stream.fileno())) != version or _export_version(target.stat()) != version:
            raise collection_index.ChangedDuringCollectionError(path)


class _ExportSnapshot:
    def __init__(self, path: Path) -> None:
        self.path = path
        # WHY: A run-scoped evidence path can cache its resolved target even after the link changes.
        self.target = Path(path).resolve()
        attempts = [("utf-8-sig", "strict")]
        while attempts:
            encoding, errors = attempts.pop(0)
            self.issues: list[str] = []
            with _open_export(path, self.target) as (stream, self.version):
                reader = _HashingReader(stream)
                newline = "" if path.suffix.lower() == ".csv" else None
                with io.TextIOWrapper(io.BufferedReader(reader), encoding=encoding, errors=errors, newline=newline) as text:
                    try:
                        self.rows = load_rows(path, stream=text, issues=self.issues)
                    except UnicodeDecodeError:
                        # WHY: Excel on Korean Windows uses the cp949 encoding for "CSV" and UTF-16 for "Unicode text".
                        attempts = attempts or (
                            [("utf-16", "replace")]
                            if reader.head in (b"\xff\xfe", b"\xfe\xff")
                            else [("cp949", "strict"), ("utf-8-sig", "replace")]
                        )
                        continue
                    # WHY: A parse error stops the reader early; the digest must cover the whole file.
                    while text.buffer.read(1024 * 1024):
                        pass
                self.hashes = {hasher.name: hasher.hexdigest() for hasher in reader.hashers}
            break
        self.decoding_notes: list[str] = []
        if encoding == "cp949":
            self.decoding_notes.append("Export is not valid UTF-8; decoded as cp949 (Korean ANSI). Confirm names and message text.")
        elif encoding == "utf-8-sig" and errors == "replace":
            self.decoding_notes.append("Export encoding is unknown; undecodable bytes were replaced with U+FFFD.")
        self.checked_version = self.version
        self.matches = True

    def citation(self) -> Path:
        current = _SourcePath(self.path)
        try:
            target = current.resolve()
            version = _export_version(target.stat())
            if version != self.checked_version:
                matches = version == self.version
                if not matches and version[2] == self.version[2]:
                    # WHY: A replacement with the same bytes can still support the original citation.
                    digest = hashlib.sha256()
                    with _open_export(self.path, target) as (stream, version):
                        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                            digest.update(chunk)
                    matches = digest.hexdigest() == self.hashes["sha256"]
                self.checked_version, self.matches = version, matches
            if self.matches:
                return current
        except (OSError, RuntimeError):
            # WHY: The original evidence file may still be reachable after its link breaks.
            pass

        original = _SourcePath(self.target)
        try:
            if original.resolve() == self.target and _export_version(self.target.stat()) == self.version:
                return original
        except (OSError, RuntimeError) as exc:
            raise collection_index.ChangedDuringCollectionError(self.path) from exc
        raise collection_index.ChangedDuringCollectionError(self.path)


def collect_mobile_export(path: Path, *, hint: Path | None = None, source_tool: str = "") -> Iterable[ArtifactRecord]:
    hint_path = hint if hint is not None else Path(path.name)
    try:
        snapshot = _ExportSnapshot(path)
    except collection_index.ChangedDuringCollectionError:
        if collection_index.index_for(path) is not None:
            raise
        # WHY: No published row cites the old digest yet, so the replacement can supply the whole export.
        snapshot = _ExportSnapshot(path)
    source_hashes = snapshot.hashes
    source_tool = source_tool or detect_source_tool(hint_path)
    rows = snapshot.rows
    source_format = source_format_for(path)
    vendor_manifest_profile = build_vendor_export_manifest_profile(
        path,
        source_hashes=source_hashes,
        source_tool=source_tool,
        rows=rows,
    )
    emitted = 0
    detected_types: set[str] = set()
    detected_type_counts: dict[str, int] = {}
    normalized_details: list[Mapping[str, object]] = []
    schema_matrix_cache: dict[object, tuple[dict[str, object], tuple[object, bytes] | None]] = {}
    unread_rows = 0
    for index, row in enumerate(rows):
        if emitted >= MAX_ROWS_PER_SOURCE:
            unread_rows = len(rows) - index
            break
        normalized = normalize_keys(row)
        artifact_type = detect_artifact_type(normalized, hint_path)
        if not artifact_type:
            continue
        detected_types.add(artifact_type)
        detected_type_counts[artifact_type] = detected_type_counts.get(artifact_type, 0) + 1
        emitted += 1
        details = normalize_mobile_row(artifact_type, normalized, hint_path)
        normalized_details.append(
            {
                "artifact_type": artifact_type,
                "source_index": index,
                "source_record_id": source_record_id(details, index),
                **details,
            }
        )
        yield build_record(
            snapshot.citation(),
            artifact_type=artifact_type,
            source_index=index,
            source_hashes=source_hashes,
            source_format=source_format,
            source_tool=source_tool,
            details=details,
            schema_matrix_cache=schema_matrix_cache,
        )
    if emitted:
        path = snapshot.citation()
        source_profile = build_mobile_export_source_profile(
            path=path,
            source_format=source_format,
            source_tool=source_tool,
            rows=rows,
            emitted=emitted,
            detected_types=detected_types,
            vendor_manifest_profile=vendor_manifest_profile,
            unread_rows=unread_rows,
        )
        source_profile["warnings"].extend(snapshot.decoding_notes)
        mapper_manifest = build_mobile_vendor_schema_mapper_manifest(
            path=path,
            source_format=source_format,
            source_tool=source_tool,
            source_hashes=source_hashes,
            rows=rows,
            detected_type_counts=detected_type_counts,
            source_profile=source_profile,
            vendor_manifest_profile=vendor_manifest_profile,
        )
        validation_plan = build_mobile_vendor_export_report_grade_validation_plan(
            path=path,
            source_format=source_format,
            source_tool=source_tool,
            source_hashes=source_hashes,
            rows=rows,
            detected_type_counts=detected_type_counts,
            source_profile=source_profile,
            vendor_manifest_profile=vendor_manifest_profile,
            mapper_manifest=mapper_manifest,
        )
        yield build_record(
            path,
            artifact_type="mobile-export-source",
            source_index=0,
            source_hashes=source_hashes,
            source_format=source_format,
            source_tool=source_tool,
            details={
                "event_type": "export-source",
                "timestamp": "",
                "row_count": emitted,
                "input_row_count": len(rows),
                "artifact_types": sorted(detected_types),
                "coverage_status": "vendor-export-import",
                "commercial_grade_ready": False,
                "mobile_export_source_profile": source_profile,
                "mobile_vendor_schema_mapper_manifest": mapper_manifest,
                "mobile_vendor_schema_mapper_manifest_hash": mapper_manifest["manifest_sha256"],
                "mobile_vendor_export_validation_plan": validation_plan,
                "mobile_vendor_export_validation_plan_hash": validation_plan["manifest_sha256"],
                "validation_checks": source_validation_checks(
                    source_format,
                    source_tool,
                    emitted,
                    detected_types,
                    input_rows=len(rows),
                    vendor_manifest_profile=vendor_manifest_profile,
                ),
                "vendor_export_manifest_profile": vendor_manifest_profile,
                "commercial_grade_blockers": mobile_export_blockers(source_tool),
                "reporting_guidance": "Validate source export settings and original device/acquisition hashes before final reporting.",
                "legal_warning": "Import only exports produced from authorized mobile acquisitions. RapidTriage preserves row text for review but does not validate proprietary extraction fidelity.",
                "risk_flags": ["mobile-export"],
            },
        )
        yield build_record(
            snapshot.citation(),
            artifact_type="mobile-correlation-summary",
            source_index=0,
            source_hashes=source_hashes,
            source_format=source_format,
            source_tool=source_tool,
            details=build_mobile_correlation_summary(normalized_details),
        )
    if snapshot.issues:
        yield ArtifactRecord(
            provider=MobileExportProvider.name,
            artifact_type="collection-error",
            path=str(snapshot.path.absolute()),
            supported=True,
            details={
                "source_path": str(snapshot.path.absolute()),
                "source_hashes": dict(source_hashes),
                "parser_error": True,
                "reason": "; ".join(snapshot.issues),
                "rows_read": len(rows),
                "collection_status": "unreadable-partial",
            },
        )


def build_record(
    path: Path,
    *,
    artifact_type: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_format: str,
    source_tool: str,
    details: Mapping[str, object],
    schema_matrix_cache: dict[object, tuple[dict[str, object], tuple[object, bytes] | None]] | None = None,
) -> ArtifactRecord:
    detail_payload = dict(details)
    detail_payload.setdefault("source_path", str(path.resolve()))
    service = optional_text(detail_payload.get("service"))
    if artifact_type in {"mobile-message", "mobile-chat-database"} and service:
        detail_payload.setdefault(
            "chat_app_strategy_profile",
            chat_app_strategy_profile(
                service,
                artifact_type=artifact_type,
                details=detail_payload,
            ),
        )
        if service == "KakaoTalk":
            detail_payload.setdefault(
                "kakaotalk_parser_manifest",
                build_kakaotalk_parser_manifest(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "kakaotalk_parser_manifest_hash",
                detail_payload["kakaotalk_parser_manifest"]["manifest_sha256"],
            )
        if service == "WhatsApp":
            detail_payload.setdefault(
                "whatsapp_parser_manifest",
                build_whatsapp_parser_manifest(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "whatsapp_parser_manifest_hash",
                detail_payload["whatsapp_parser_manifest"]["manifest_sha256"],
            )
            detail_payload.setdefault(
                "whatsapp_report_grade_validation_plan",
                build_whatsapp_report_grade_validation_plan(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "whatsapp_report_grade_validation_plan_hash",
                detail_payload["whatsapp_report_grade_validation_plan"]["manifest_sha256"],
            )
        if service == "Telegram":
            detail_payload.setdefault(
                "telegram_parser_manifest",
                build_telegram_parser_manifest(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "telegram_parser_manifest_hash",
                detail_payload["telegram_parser_manifest"]["manifest_sha256"],
            )
            detail_payload.setdefault(
                "telegram_report_grade_validation_plan",
                build_telegram_report_grade_validation_plan(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "telegram_report_grade_validation_plan_hash",
                detail_payload["telegram_report_grade_validation_plan"]["manifest_sha256"],
            )
        if service == "Signal":
            detail_payload.setdefault(
                "signal_parser_manifest",
                build_signal_parser_manifest(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "signal_parser_manifest_hash",
                detail_payload["signal_parser_manifest"]["manifest_sha256"],
            )
            detail_payload.setdefault(
                "signal_report_grade_validation_plan",
                build_signal_report_grade_validation_plan(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "signal_report_grade_validation_plan_hash",
                detail_payload["signal_report_grade_validation_plan"]["manifest_sha256"],
            )
        if chat_app_gap_ids(service) == ["#35"]:
            detail_payload.setdefault(
                "extended_messenger_parser_manifest",
                build_extended_messenger_parser_manifest(
                    artifact_type=artifact_type,
                    service=service,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "extended_messenger_parser_manifest_hash",
                detail_payload["extended_messenger_parser_manifest"]["manifest_sha256"],
            )
            detail_payload.setdefault(
                "extended_messenger_report_grade_validation_plan",
                build_extended_messenger_report_grade_validation_plan(
                    artifact_type=artifact_type,
                    service=service,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "extended_messenger_report_grade_validation_plan_hash",
                detail_payload["extended_messenger_report_grade_validation_plan"]["manifest_sha256"],
            )
        detail_payload.setdefault(
            "messenger_export_framework_manifest",
            build_messenger_export_framework_manifest(
                artifact_type=artifact_type,
                service=service,
                source_tool=source_tool,
                source_format=source_format,
                source_index=source_index,
                source_hashes=source_hashes,
                source_path=path,
                details=detail_payload,
            ),
        )
        detail_payload.setdefault(
            "messenger_export_framework_manifest_hash",
            detail_payload["messenger_export_framework_manifest"]["manifest_sha256"],
        )
        if service == "KakaoTalk":
            detail_payload.setdefault(
                "kakaotalk_report_grade_validation_plan",
                build_kakaotalk_report_grade_validation_plan(
                    artifact_type=artifact_type,
                    source_tool=source_tool,
                    source_format=source_format,
                    source_index=source_index,
                    source_hashes=source_hashes,
                    source_path=path,
                    details=detail_payload,
                ),
            )
            detail_payload.setdefault(
                "kakaotalk_report_grade_validation_plan_hash",
                detail_payload["kakaotalk_report_grade_validation_plan"]["manifest_sha256"],
            )
    gap_ids = mobile_commercial_gap_ids(artifact_type, source_tool)
    if "#26" in gap_ids:
        detail_payload.setdefault(
            "mobile_vendor_import_manifest",
            build_mobile_vendor_import_manifest(
                artifact_type=artifact_type,
                source_tool=source_tool,
                source_format=source_format,
                source_index=source_index,
                source_hashes=source_hashes,
                source_path=path,
                details=detail_payload,
            ),
        )
        detail_payload.setdefault(
            "mobile_vendor_import_manifest_hash",
            detail_payload["mobile_vendor_import_manifest"]["manifest_sha256"],
        )
    if artifact_type in {"ios-backup-file", "ios-backup-source", "ios-backup-metadata", "ios-keychain-inventory"}:
        detail_payload.setdefault(
            "ios_backup_parser_manifest",
            build_ios_backup_parser_manifest(
                artifact_type=artifact_type,
                source_tool=source_tool,
                source_format=source_format,
                source_index=source_index,
                source_hashes=source_hashes,
                source_path=path,
                details=detail_payload,
            ),
        )
        detail_payload.setdefault(
            "ios_backup_parser_manifest_hash",
            detail_payload["ios_backup_parser_manifest"]["manifest_sha256"],
        )
    schema_gap_ids = list(dict.fromkeys([*gap_ids, *(chat_app_gap_ids(service) if service else [])]))
    schema_compatibility_matrix = build_mobile_schema_compatibility_matrix(
        artifact_type=artifact_type,
        source_tool=source_tool,
        source_format=source_format,
        source_index=source_index,
        source_hashes=source_hashes,
        source_path=path,
        details=detail_payload,
        gap_ids=schema_gap_ids,
        source_cache=schema_matrix_cache,
    )
    if schema_matrix_cache is not None:
        # WHY: Editing one row’s nested schema fields must leave the cached matrix intact.
        schema_compatibility_matrix = deepcopy(schema_compatibility_matrix)
    detail_payload.setdefault("mobile_schema_compatibility_matrix", schema_compatibility_matrix)
    detail_payload.setdefault(
        "mobile_schema_compatibility_matrix_hash",
        schema_compatibility_matrix["manifest_sha256"],
    )
    if "#26" in schema_gap_ids:
        detail_payload.setdefault("mobile_vendor_schema_compatibility_matrix", schema_compatibility_matrix)
        detail_payload.setdefault(
            "mobile_vendor_schema_compatibility_matrix_hash",
            schema_compatibility_matrix["manifest_sha256"],
        )
    if service:
        detail_payload.setdefault("messenger_schema_compatibility_matrix", schema_compatibility_matrix)
        detail_payload.setdefault(
            "messenger_schema_compatibility_matrix_hash",
            schema_compatibility_matrix["manifest_sha256"],
        )
    if any(gap_id in schema_gap_ids for gap_id in ("#27", "#28")):
        detail_payload.setdefault("mobile_backup_schema_compatibility_matrix", schema_compatibility_matrix)
        detail_payload.setdefault(
            "mobile_backup_schema_compatibility_matrix_hash",
            schema_compatibility_matrix["manifest_sha256"],
        )
    validation_checks = detail_payload.get("validation_checks")
    if not isinstance(validation_checks, Mapping):
        validation_checks = {}
    report_grade = mobile_report_grade_assessment(
        artifact_type=artifact_type,
        source_tool=source_tool,
        gap_ids=gap_ids,
        validation_checks=validation_checks,
    )
    core_accuracy_gates = [
        *mobile_core_accuracy_gates(
            artifact_type=artifact_type,
            source_tool=source_tool,
            source_format=source_format,
            source_index=source_index,
            source_hashes=source_hashes,
            details=detail_payload,
        ),
        *chat_app_core_accuracy_gates(
            artifact_type=artifact_type,
            source_tool=source_tool,
            source_format=source_format,
            source_index=source_index,
            source_hashes=source_hashes,
            details=detail_payload,
        ),
        *mobile_correlation_core_accuracy_gates(
            artifact_type=artifact_type,
            source_tool=source_tool,
            source_format=source_format,
            source_index=source_index,
            source_hashes=source_hashes,
            details=detail_payload,
        ),
    ]
    return ArtifactRecord(
        provider=MobileExportProvider.name,
        artifact_type=artifact_type,
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "mobile-export",
            "parser_version": PARSER_VERSION,
            "source_path": str(path.resolve()),
            "source_format": source_format,
            "source_tool": source_tool,
            "source_index": source_index,
            "source_hashes": dict(source_hashes),
            "source_record_id": source_record_id(details, source_index),
            "commercial_grade_ready": False,
            "commercial_gap_ids": gap_ids,
            "mobile_validation_matrix": mobile_validation_matrix(
                artifact_type=artifact_type,
                source_tool=source_tool,
                validation_checks=validation_checks,
            ),
            "mobile_report_grade_assessment": report_grade,
            "commercial_uplift_evidence": mobile_commercial_uplift_evidence(
                artifact_type=artifact_type,
                source_tool=source_tool,
                source_format=source_format,
                source_index=source_index,
                source_hashes=source_hashes,
                gap_ids=gap_ids,
                validation_checks=validation_checks,
                report_grade=report_grade,
                details=detail_payload,
            ),
            "mobile_native_capabilities": mobile_native_capabilities(artifact_type),
            "core_accuracy_gates": core_accuracy_gates,
            "forensic_review": build_mobile_forensic_review(
                artifact_type=artifact_type,
                source_tool=source_tool,
                gap_ids=gap_ids,
                report_grade=report_grade,
                details=detail_payload,
            ),
            "mobile_analyst_review_profile": build_mobile_analyst_review_profile(
                artifact_type=artifact_type,
                source_tool=source_tool,
                source_format=source_format,
                source_index=source_index,
                source_hashes=source_hashes,
                gap_ids=gap_ids,
                report_grade=report_grade,
                details=detail_payload,
            ),
            **chat_app_review_payload(
                artifact_type,
                detail_payload,
                source_tool=source_tool,
                source_format=source_format,
                source_index=source_index,
                source_hashes=source_hashes,
            ),
            "legal_warning": "Use only with authorized mobile exports. Correlate with original acquisition logs and hashes before testimony.",
            **detail_payload,
        },
    )


def collect_chat_app_database_inventory(path: Path, *, hint: Path | None = None) -> ArtifactRecord:
    service = detect_chat_service({}, hint if hint is not None else Path(path.name)) or "Mobile chat app"
    source_hashes = compute_hashes(path)
    table_summaries: list[dict[str, object]] = []
    table_count = 0
    validation: dict[str, object] = {
        "chat_database_candidate": True,
        "opened_readonly": False,
        "message_table_candidate_count": 0,
        "sample_values_redacted": True,
        "decryption_attempted": False,
        "app_schema_validated": False,
    }
    snapshot_provenance: dict[str, object] = {}
    try:
        # Private working copy: evidence is never opened in place (no -wal/-shm).
        with open_sqlite_snapshot(path, provenance=snapshot_provenance) as connection:
            probe_sqlite(connection)
            validation["opened_readonly"] = True
            profile_tables = chat_profile_message_tables(service)
            table_names = sqlite_table_names(connection)
            table_count = len(table_names)
            for table_name in table_names[:MAX_SQLITE_TABLES]:
                columns = sqlite_columns(connection, table_name)
                is_message_candidate = chat_table_is_message_candidate(table_name, columns, profile_tables)
                if is_message_candidate:
                    validation["message_table_candidate_count"] = int(validation["message_table_candidate_count"]) + 1
                table_summaries.append(
                    {
                        "table": table_name,
                        "row_count": sqlite_row_count(connection, table_name),
                        "columns": columns[:50],
                        "message_table_candidate": is_message_candidate,
                        "timestamp_column_candidates": [column for column in columns if "time" in column.lower() or "date" in column.lower()][:10],
                        "participant_column_candidates": [
                            column
                            for column in columns
                            if any(token in column.lower() for token in ("sender", "author", "from", "user", "contact", "jid"))
                        ][:10],
                        "media_column_candidates": [
                            column
                            for column in columns
                            if any(token in column.lower() for token in ("media", "attach", "file", "path", "thumb"))
                        ][:10],
                    }
                )
    except sqlite3.Error as error:
        validation["sqlite_error"] = str(error)[:240]
    return build_record(
        path,
        artifact_type="mobile-chat-database",
        source_index=0,
        source_hashes=source_hashes,
        source_format="sqlite-chat-database",
        source_tool="authorized-app-backup",
        details={
            "event_type": "mobile-chat-database",
            "timestamp": "",
            "service": service,
            "service_family": service_family(service),
            "database_name": path.name,
            "sqlite_snapshot_provenance": snapshot_provenance,
            "table_count": table_count,
            "tables_truncated": table_count > len(table_summaries),
            "table_summaries": table_summaries,
            **kakaotalk_database_review_payload(service, table_summaries),
            **whatsapp_database_review_payload(service, table_summaries),
            **telegram_database_review_payload(service, table_summaries),
            **signal_database_review_payload(service, table_summaries),
            **extended_messenger_database_review_payload(service, table_summaries),
            "validation_checks": validation,
            "chat_app_gap_ids": chat_app_gap_ids(service),
            "chat_app_report_grade_assessment": chat_app_report_grade_assessment(service),
            "chat_app_native_capabilities": chat_app_native_capabilities(service),
            "chat_app_scope_profile": chat_app_scope_profile(service),
            "chat_app_issue_matrix": chat_app_issue_matrix(service, artifact_type="mobile-chat-database", app_version=""),
            **kakaotalk_compatibility_payload(service, ""),
            "commercial_grade_blockers": chat_app_blockers(service),
            "legal_warning": (
                "Authorized export/backup inventory only. RapidTriage does not bypass app encryption, decrypt protected stores, "
                "or expose secret material from chat databases."
            ),
            "risk_flags": ["mobile-chat-database", f"{service_family(service)}-candidate"],
            "reporting_guidance": "Use this row to decide which authorized export/database needs app-specific validation before report-grade conclusions.",
        },
    )


def collect_ios_backup_metadata(path: Path) -> Iterable[ArtifactRecord]:
    if path.name == "Manifest.db":
        yield from collect_ios_manifest_db(path)
        return
    yield collect_ios_plist_metadata(path)


def collect_ios_manifest_db(path: Path) -> Iterable[ArtifactRecord]:
    source_hashes = compute_hashes(path)
    emitted = 0
    manifest_rows: list[dict[str, object]] = []
    validation = {
        "manifest_db_present": True,
        "opened_readonly": False,
        "files_table_present": False,
        "row_limit": MAX_IOS_BACKUP_FILES,
    }
    snapshot_provenance: dict[str, object] = {}
    try:
        # Private working copy: evidence is never opened in place (no -wal/-shm).
        with open_sqlite_snapshot(path, provenance=snapshot_provenance) as connection:
            probe_sqlite(connection)
            validation["opened_readonly"] = True
            columns = sqlite_columns(connection, "Files")
            validation["files_table_present"] = bool(columns)
            if columns:
                selected = [name for name in ("fileID", "domain", "relativePath", "flags") if name in columns]
                if selected:
                    validation["total_row_count"] = sqlite_row_count(connection, "Files")
                    query = f"SELECT {', '.join(selected)} FROM Files LIMIT ?"
                    for index, row in enumerate(connection.execute(query, (MAX_IOS_BACKUP_FILES,))):
                        row_dict = {key: row[key] for key in selected}
                        manifest_rows.append(row_dict)
                        emitted += 1
                        yield build_record(
                            path,
                            artifact_type="ios-backup-file",
                            source_index=index,
                            source_hashes=source_hashes,
                            source_format="ios-manifest-db",
                            source_tool="ios-backup",
                            details=normalize_ios_backup_file(row_dict, validation),
                        )
    except sqlite3.Error as error:
        validation["sqlite_error"] = str(error)[:240]
    root_profile = build_ios_backup_root_profile(path, manifest_rows, validation)
    scope_profile = build_ios_backup_scope_profile(manifest_rows, validation)
    deep_parser_manifest = build_ios_backup_deep_parser_manifest(
        manifest_path=path,
        source_hashes=source_hashes,
        manifest_rows=manifest_rows,
        validation=validation,
        scope_profile=scope_profile,
        root_profile=root_profile,
    )
    validation["backup_root_profile_emitted"] = True
    validation["info_plist_present"] = bool(root_profile["required_files"].get("Info.plist", {}).get("present"))
    validation["status_plist_present"] = bool(root_profile["required_files"].get("Status.plist", {}).get("present"))
    validation["required_backup_files_present"] = bool(root_profile.get("required_files_present"))
    validation["ios_backup_deep_parser_manifest_emitted"] = True
    report_grade_validation_plan = build_ios_backup_report_grade_validation_plan(
        manifest_path=path,
        source_hashes=source_hashes,
        manifest_rows=manifest_rows,
        validation=validation,
        scope_profile=scope_profile,
        root_profile=root_profile,
        deep_parser_manifest=deep_parser_manifest,
    )
    yield build_record(
        path,
        artifact_type="ios-backup-source",
        source_index=0,
        source_hashes=source_hashes,
        source_format="ios-manifest-db",
        source_tool="ios-backup",
        details={
            "event_type": "ios-backup-source",
            "timestamp": "",
            "row_count": emitted,
            "sqlite_snapshot_provenance": snapshot_provenance,
            "ios_backup_scope_profile": scope_profile,
            "ios_backup_root_profile": root_profile,
            "ios_backup_deep_parser_manifest": deep_parser_manifest,
            "ios_backup_deep_parser_manifest_hash": deep_parser_manifest["manifest_sha256"],
            "ios_backup_report_grade_validation_plan": report_grade_validation_plan,
            "ios_backup_report_grade_validation_plan_hash": report_grade_validation_plan["manifest_sha256"],
            "validation_checks": validation,
            "commercial_grade_blockers": [
                "Requires known-answer validation across encrypted/unencrypted backup variants.",
                "Does not decrypt protected files or parse application databases in-place.",
                "Must be correlated with acquisition logs and original backup hash manifests.",
            ],
            "risk_flags": ["ios-backup-inventory"],
            "reporting_guidance": "Use as an authorized backup inventory and pivot list, not as final app-artifact testimony.",
        },
    )


def collect_ios_plist_metadata(path: Path) -> ArtifactRecord:
    source_hashes = compute_hashes(path)
    metadata: dict[str, object] = {}
    validation = {"plist_present": True, "plist_parseable": False, "secret_values_redacted": True}
    payload = read_ios_plist(path)
    if isinstance(payload, Mapping):
        validation["plist_parseable"] = True
        metadata = sanitize_ios_plist(payload)
    return build_record(
        path,
        artifact_type="ios-backup-metadata",
        source_index=0,
        source_hashes=source_hashes,
        source_format="ios-plist",
        source_tool="ios-backup",
        details={
            "event_type": "ios-backup-metadata",
            "timestamp": normalize_timestamp(metadata.get("last_backup_date", "")),
            "plist_name": path.name,
            "metadata": metadata,
            "ios_backup_root_file_profile": ios_backup_root_file_profile(path),
            "validation_checks": validation,
            "commercial_grade_blockers": [
                "Selected plist fields only; full backup/application semantic decoding is not implemented.",
                "Requires independent validation against known iOS backup fixtures before testimony.",
            ],
            "risk_flags": ["ios-backup-metadata"],
            "reporting_guidance": "Review device identifiers and backup status against the acquisition worksheet before reporting.",
        },
    )


def collect_ios_keychain_inventory(path: Path) -> ArtifactRecord:
    source_hashes = compute_hashes(path)
    table_summaries: list[dict[str, object]] = []
    validation: dict[str, object] = {
        "keychain_candidate": True,
        "opened_readonly": False,
        "secrets_extracted": False,
        "values_redacted": True,
    }
    snapshot_provenance: dict[str, object] = {}
    try:
        # Private working copy: evidence is never opened in place (no -wal/-shm).
        with open_sqlite_snapshot(path, provenance=snapshot_provenance) as connection:
            probe_sqlite(connection)
            validation["opened_readonly"] = True
            table_names = sqlite_table_names(connection)
            validation.update({"table_count": len(table_names), "tables_truncated": len(table_names) > MAX_SQLITE_TABLES})
            for table_name in table_names[:MAX_SQLITE_TABLES]:
                columns = sqlite_columns(connection, table_name)[:50]
                keychain_table_profile = build_ios_keychain_table_profile(table_name, columns)
                table_summaries.append(
                    {
                        "table": table_name,
                        "row_count": sqlite_row_count(connection, table_name),
                        "columns": columns,
                        "table_class": keychain_table_profile["table_class"],
                        "sensitive_columns": keychain_table_profile["sensitive_columns"],
                        "protected_value_column_count": keychain_table_profile["protected_value_column_count"],
                        "row_sample_policy": "redacted-schema-only-no-values-read",
                    }
                )
    except sqlite3.Error as error:
        validation["sqlite_error"] = str(error)[:240]
    keychain_scope_profile = build_ios_keychain_scope_profile(table_summaries, validation)
    keychain_authority_gate = build_ios_keychain_authority_gate(table_summaries, validation)
    keychain_deep_manifest = build_ios_keychain_deep_inventory_manifest(
        source_path=path,
        source_hashes=source_hashes,
        table_summaries=table_summaries,
        validation=validation,
        scope_profile=keychain_scope_profile,
        authority_gate=keychain_authority_gate,
    )
    keychain_report_grade_validation_plan = build_ios_keychain_report_grade_validation_plan(
        source_path=path,
        source_hashes=source_hashes,
        table_summaries=table_summaries,
        validation=validation,
        scope_profile=keychain_scope_profile,
        authority_gate=keychain_authority_gate,
        deep_inventory_manifest=keychain_deep_manifest,
    )
    return build_record(
        path,
        artifact_type="ios-keychain-inventory",
        source_index=0,
        source_hashes=source_hashes,
        source_format="ios-keychain-db",
        source_tool="ios-backup",
        details={
            "event_type": "ios-keychain-inventory",
            "timestamp": "",
            "sqlite_snapshot_provenance": snapshot_provenance,
            "table_summaries": table_summaries,
            "ios_keychain_scope_profile": keychain_scope_profile,
            "ios_keychain_authority_gate": keychain_authority_gate,
            "ios_keychain_deep_inventory_manifest": keychain_deep_manifest,
            "ios_keychain_deep_inventory_manifest_hash": keychain_deep_manifest["manifest_sha256"],
            "ios_keychain_report_grade_validation_plan": keychain_report_grade_validation_plan,
            "ios_keychain_report_grade_validation_plan_hash": keychain_report_grade_validation_plan[
                "manifest_sha256"
            ],
            "protected_data_class_handling": {
                "status": "redacted-inventory-only",
                "default_label": "protected-data-redacted",
                "class_values_revealed": False,
                "column_values_revealed": False,
                "class_semantics_status": "requires-specialized-keybag-validation",
            },
            "controlled_reveal_audit": {
                "required_before_reveal": True,
                "reveal_performed": False,
                "audit_event_recorded": "not-applicable-no-secret-reveal",
            },
            "validation_checks": validation,
            "commercial_grade_blockers": [
                "Inventory only: RapidTriage does not decrypt or expose keychain secret values.",
                "Requires explicit legal authority and specialized validation before any protected-data analysis.",
            ],
            "legal_warning": "Do not use this row to infer passwords, tokens, or secrets. It records table/column inventory only.",
            "risk_flags": ["ios-keychain-inventory", "sensitive-artifact-redacted"],
            "reporting_guidance": "Document authorization and preserve original keychain database hash; use dedicated validated tooling for protected-data conclusions.",
        },
    )

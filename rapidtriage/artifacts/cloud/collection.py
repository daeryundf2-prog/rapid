"""Collection of artifact records from export files and archives."""

from __future__ import annotations

import hashlib
import io
import ipaddress
import re
import zipfile
from collections import Counter
from collections.abc import Generator, Iterable, Mapping
from dataclasses import dataclass, field
from itertools import chain
from pathlib import Path
from typing import Any

from ...core.doc_text.inflate import ZIP_MEMBER_ERRORS
from ...core.models import ArtifactRecord
from ...core.submission import compute_hashes
from .._coverage import (
    cut_source_rows,
    failed_source_record,
    truncated_source_record,
    unreadable_path_record,
)
from .._export_tables import TABLE_SUFFIXES
from .._json_prefix import CUT_MARK
from .._mbox import MESSAGE_PARSE_ERRORS, MboxReader
from .._shared import (
    CSV_EXTRA_FIELDS_KEY,
    SNAPSHOT_HASH_ALGORITHMS,
    SNAPSHOT_MEMORY_LIMIT,
    hashed_source_or_refusal,
    normalize_key,
)
from .._text_encoding import REPLACED_UTF8
from .._written_time import UNPARSED, DayMonthOrder, read_time
from ..email.message_parts import INCOMPLETE_MESSAGE
from .activity import (
    normalize_account,
    normalize_activity,
    normalize_cloud_audit,
    normalize_cloud_iaas_audit,
    normalize_google_location,
)
from .archive import cloud_archive_row_context, normalize_cloud_archive
from .classification import (
    CLOUD_AUDIT_ACTOR_KEYS,
    CLOUD_AUDIT_TIME_KEYS,
    detect_export_type,
    detect_row_export_type,
    extract_google_location_rows,
    extract_list_or_single_rows,
    has_audit_field,
    has_audit_name,
    in_provider_content_folder,
    whole_cloud_records,
)
from .constants import (
    CLOUD_ARCHIVE_JSON_MAX_BYTES,
    CLOUD_ARCHIVE_MAX_RATIO,
    CLOUD_ARCHIVE_PARSE_ENTRY_LIMIT,
    CLOUD_ARCHIVE_PARSED_SUFFIXES,
    CLOUD_ARCHIVE_RATIO_FREE_BYTES,
    CLOUD_ARCHIVE_TOTAL_FREE_BYTES,
    CLOUD_ARCHIVE_UNPARSED_MAIL_SUFFIXES,
    CLOUD_ROW_LIMIT,
    PROVIDER_NAME,
    TAKEOUT_SPLIT_ARCHIVE_RE,
)
from .files import normalize_cloud_file
from .mail import mbox_message_row, normalize_cloud_mail
from .messages import normalize_cloud_message
from .records import build_record
from .scope import (
    CloudExportScope,
    _relative_hint,
    cloud_archive_signature,
    scoped_cloud_service,
    self_describing_cloud_scope,
    with_cloud_scope,
)
from .values import (
    JSON_HEAD_BYTES,
    CsvExportRows,
    csv_header,
    json_export_head,
    parse_json_export,
)

AUDIT_HEAD_LIMIT = 8 * 1024 * 1024
AUDIT_TYPES = {"cloud-audit", "cloud-iaas-audit"}
# WHY: format: every audit schema read here names one of these members.
AUDIT_MEMBER_NAME = re.compile(rb'"(?:event[ _-]?source|operation[ _-]?name|proto[ _-]?payload|creation[ _-]?(?:time|date))"', re.IGNORECASE)
ZIP_ENCRYPTED_FLAG = 0x1
ZIP_STREAM_BUFFER_BYTES = 64 * 1024

ROW_NORMALIZERS = {
    "cloud-mail": normalize_cloud_mail,
    "cloud-file": normalize_cloud_file,
    "cloud-message": normalize_cloud_message,
    "cloud-audit": normalize_cloud_audit,
    "cloud-iaas-audit": normalize_cloud_iaas_audit,
}


@dataclass
class CloudSkips:
    """Files of an export that gave no rows although nothing went wrong, for the collection notes."""

    unrecognized: list[str] = field(default_factory=list)
    unparsed_mail: Counter[str] = field(default_factory=Counter)

    def notes(self) -> list[str]:
        notes: list[str] = []
        if self.unrecognized:
            examples = ", ".join(self.unrecognized[:3])
            notes.append(
                f"내보내기 안의 JSON/CSV {len(self.unrecognized):,}개는 아는 형식이 아니어서 행으로 만들지 않았습니다"
                f"(예: {examples}). 필요하면 원본 파일을 직접 여세요."
            )
        if self.unparsed_mail:
            counts = ", ".join(f"{suffix} {count:,}개" for suffix, count in sorted(self.unparsed_mail.items()))
            notes.append(
                f"압축 파일 안의 메일·일정 파일({counts})은 풀지 않았습니다. 압축을 푼 폴더를 입력으로 다시 분석하세요."
            )
        return notes


def collect_cloud_archive(
    path: Path,
    *,
    skips: CloudSkips,
    scope: CloudExportScope | None = None,
    walk_root: Path | None = None,
) -> Iterable[ArtifactRecord]:
    """Inventory a provider archive or a stored ZIP whose own audit records identify it."""
    archive_scope: CloudExportScope | None = None
    names: list[str] | None = None
    try:
        with zipfile.ZipFile(path) as archive:
            names = [info.filename for info in archive.infolist() if not info.is_dir()]
            archive_scope = cloud_archive_signature(path, archive, names)
    except ZIP_MEMBER_ERRORS as exc:
        if scope is None and TAKEOUT_SPLIT_ARCHIVE_RE.match(path.name):
            yield _unreadable_archive_record(path, exc)
    if archive_scope is None:
        if scope is None:
            return
        if in_provider_content_folder(scope.hint_for(path)):
            if names is not None and not any(name.lower().endswith((".json", ".csv")) for name in names):
                return
            # WHY: evidence identity: a stored ZIP has no provider of its own until an audit member proves one.
            archive_scope = CloudExportScope(path, "", "audit", "audit:record-schema")
        else:
            archive_scope = CloudExportScope(path, scope.family, scope.service, f"inherited:{scope.signature}")
    source_hashes = compute_hashes(path)
    rows = collect_cloud_archive_embedded_rows(path, source_hashes=source_hashes, scope=archive_scope, skips=skips)
    if archive_scope.standalone_audit:
        for record in rows:
            if record.artifact_type in AUDIT_TYPES:
                rows = chain((record,), rows)
                break
            record.details.setdefault("source_hashes", dict(source_hashes))
            yield record
        else:
            return
    yield with_cloud_scope(
        build_record(
            path,
            artifact_type="cloud-export-archive",
            source_index=0,
            source_hashes=source_hashes,
            details=normalize_cloud_archive(path, source_hashes=source_hashes, scope=archive_scope),
        ),
        archive_scope,
        walk_root,
    )
    for record in rows:
        record.details.setdefault("source_hashes", dict(source_hashes))
        yield with_cloud_scope(record, archive_scope, walk_root)


def _unreadable_archive_record(path: Path, exc: Exception) -> ArtifactRecord:
    return failed_source_record(
        PROVIDER_NAME,
        path,
        f"내보내기 압축 파일을 열지 못해 안의 항목을 읽지 못했습니다({type(exc).__name__}: {exc}). "
        "내려받기가 끝난 파일인지, 분할 파일이 모두 있는지 확인하고 원본을 다시 확보하세요.",
        error_type=type(exc).__name__,
    )


def collect_cloud_archive_embedded_rows(
    path: Path,
    *,
    source_hashes: Mapping[str, str],
    scope: CloudExportScope,
    skips: CloudSkips,
) -> Iterable[ArtifactRecord]:
    """Rows of the mbox, JSON and CSV members, read without extracting the ZIP; every member left out is disclosed."""

    encrypted: list[str] = []
    candidates = attempted = expanded_bytes = 0
    try:
        with zipfile.ZipFile(path) as archive:
            expanded_limit = max(CLOUD_ARCHIVE_TOTAL_FREE_BYTES, path.stat().st_size * CLOUD_ARCHIVE_MAX_RATIO)
            entries = [info for info in sorted(archive.infolist(), key=lambda item: item.filename.lower()) if not info.is_dir()]
            for archive_index, info in enumerate(entries):
                suffix = Path(info.filename).suffix.lower()
                if suffix in CLOUD_ARCHIVE_UNPARSED_MAIL_SUFFIXES or (scope.standalone_audit and suffix == ".mbox"):
                    skips.unparsed_mail[suffix] += 1
                    continue
                if suffix not in CLOUD_ARCHIVE_PARSED_SUFFIXES:
                    continue
                candidates += 1
                if info.flag_bits & ZIP_ENCRYPTED_FLAG:
                    encrypted.append(info.filename)
                    continue
                if attempted >= CLOUD_ARCHIVE_PARSE_ENTRY_LIMIT:
                    continue
                attempted += 1
                refusal = archive_entry_refusal(info, suffix, expanded_left=expanded_limit - expanded_bytes)
                if refusal:
                    yield truncated_source_record(
                        PROVIDER_NAME, path, refusal, rows_read=0, **_entry_fields(info)
                    )
                    continue
                expanded_bytes += info.file_size
                try:
                    recognized = yield from _archive_entry_rows(
                        path, archive, info, archive_index=archive_index, source_hashes=source_hashes, scope=scope
                    )
                except ZIP_MEMBER_ERRORS as exc:
                    yield _broken_entry_record(path, info, exc)
                    continue
                if not recognized:
                    skips.unrecognized.append(f"{path.name}/{info.filename}")
    except ZIP_MEMBER_ERRORS as exc:
        yield _unreadable_archive_record(path, exc)
    if encrypted:
        yield failed_source_record(
            PROVIDER_NAME,
            path,
            f"암호로 잠긴 항목 {len(encrypted):,}개를 읽지 못했습니다(예: {', '.join(encrypted[:3])}). "
            "암호를 받아 압축을 푼 폴더를 입력으로 다시 분석하세요.",
            encrypted_entry_count=len(encrypted),
        )
    readable = candidates - len(encrypted)
    if readable > attempted:
        yield truncated_source_record(
            PROVIDER_NAME,
            path,
            f"압축 파일 안의 메일·JSON·CSV {readable:,}개 중 상한인 {attempted:,}개까지만 읽었습니다. "
            "압축을 푼 폴더를 입력으로 다시 분석하세요.",
            rows_read=attempted,
            rows_total=readable,
        )


def archive_entry_refusal(info: zipfile.ZipInfo, suffix: str, *, expanded_left: int) -> str:
    """Why a member is not read (``""`` when it is): the zip-bomb limits and the whole-document JSON size."""
    size_mib = info.file_size / 1024**2
    if info.file_size > CLOUD_ARCHIVE_RATIO_FREE_BYTES and info.file_size > info.compress_size * CLOUD_ARCHIVE_MAX_RATIO:
        cause = f"압축률이 비정상적으로 높아(풀면 {size_mib:,.0f} MiB) 압축 폭탄일 수 있으므로"
    elif info.file_size > expanded_left:
        cause = "압축 파일 전체를 푼 크기가 안전 상한을 넘어"
    elif suffix == ".json" and info.file_size > CLOUD_ARCHIVE_JSON_MAX_BYTES:
        cause = f"크기가 {size_mib:,.0f} MiB로 상한({CLOUD_ARCHIVE_JSON_MAX_BYTES // 1024**2} MiB)을 넘어"
    else:
        return ""
    return f"압축 파일 안의 {info.filename} 항목은 {cause} 읽지 않았습니다. 이 항목만 따로 풀어 폴더 입력으로 다시 분석하세요."


def _entry_fields(info: zipfile.ZipInfo) -> dict[str, object]:
    return {"archive_entry_name": info.filename, "archive_entry_size": int(info.file_size)}


def _broken_entry_record(path: Path, info: zipfile.ZipInfo, exc: Exception, **counts: object) -> ArtifactRecord:
    return failed_source_record(
        PROVIDER_NAME,
        path,
        f"압축 파일 안의 {info.filename} 항목을 끝까지 읽지 못했습니다({type(exc).__name__}: {exc}). "
        "원본 압축 파일이 손상됐는지 확인하고 다시 확보하세요.",
        error_type=type(exc).__name__,
        **_entry_fields(info),
        **counts,
    )


def _archive_entry_rows(
    path: Path,
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    archive_index: int,
    source_hashes: Mapping[str, str],
    scope: CloudExportScope,
) -> Generator[ArtifactRecord, None, bool]:
    """Rows of one member; returns whether its format was recognized."""
    suffix = Path(info.filename).suffix.lower()
    entry_hint = scope.hint_for(info.filename)
    source_index_base = archive_index * CLOUD_ROW_LIMIT + 1
    if suffix == ".mbox":
        yield from collect_mbox_rows(
            path,
            archive,
            info,
            archive_index=archive_index,
            source_hashes=source_hashes,
            source_path=entry_hint,
            scope=scope,
        )
        return True
    if suffix == ".csv":
        rows = CsvExportRows(lambda: archive.open(info), limit=CLOUD_ROW_LIMIT)
        recognized = yield from collect_cloud_tabular_rows(
            path,
            rows,
            source_hashes=source_hashes,
            source_path=entry_hint,
            scope=scope,
            source_index_base=source_index_base,
            row_context=cloud_archive_row_context(
                info,
                archive_index=archive_index,
                row_index=0,
                source_format="zip-csv-entry",
                row_index_key="archive_csv_row_index",
            ),
        )
        if recognized:
            yield from _csv_disclosures(path, rows, f"압축 파일 안의 {info.filename}", _entry_fields(info))
        return recognized
    return (
        yield from _json_document_rows(
            path,
            parse_json_export(archive.read(info)),
            f"압축 파일 안의 {info.filename}",
            _entry_fields(info),
            source_hashes=source_hashes,
            source_path=entry_hint,
            scope=scope,
            source_index_base=source_index_base,
            archive_context=cloud_archive_row_context(
                info,
                archive_index=archive_index,
                row_index=0,
                source_format="zip-json-entry",
                row_index_key="archive_json_row_index",
            ),
        )
    )


def _json_document_rows(
    path: Path,
    document: tuple[object | None, str, str],
    label_ko: str,
    fields: Mapping[str, object],
    **options: Any,
) -> Generator[ArtifactRecord, None, bool]:
    """Rows of a :func:`parse_json_export` result, then what of it did not become rows; returns whether its
    format was recognized. Of a damaged document only the records whole before the break become rows."""
    payload, encoding, error = document
    payload = whole_cloud_records(payload)
    row_count = None
    if payload is not None:
        row_count = yield from collect_cloud_json_payload(path, payload, encoding=encoding, **options)
    if error:
        yield failed_source_record(
            PROVIDER_NAME,
            path,
            f"{label_ko} 항목은 JSON이 중간에 깨져 {row_count or 0:,}행까지만 읽었습니다({error}). "
            "파일이 손상됐거나 내려받기가 중간에 끊겼는지 원본에서 확인하세요.",
            rows_read=row_count or 0,
            source_encoding=encoding,
            **fields,
        )
    if row_count is not None and encoding == REPLACED_UTF8:
        yield _undecodable_record(path, label_ko, encoding, fields)
    return row_count is not None or bool(error)


def _undecodable_record(path: Path, label_ko: str, encoding: str, fields: Mapping[str, object]) -> ArtifactRecord:
    return failed_source_record(
        PROVIDER_NAME,
        path,
        f"{label_ko} 항목에 UTF-8, CP949, UTF-16 어느 것으로도 읽히지 않는 글자가 있어 �로 표시했습니다. "
        "해당 값은 원본 파일에서 확인하세요.",
        source_encoding=encoding,
        **fields,
    )


def _csv_disclosures(
    path: Path, rows: CsvExportRows, label_ko: str, fields: Mapping[str, object]
) -> Iterable[ArtifactRecord]:
    """What of a CSV did not become rows: a broken tail, undecodable characters, rows past the limit."""
    if rows.error:
        yield failed_source_record(
            PROVIDER_NAME,
            path,
            f"{label_ko} 항목은 {rows.read:,}행까지 읽고 멈췄습니다({rows.error}). 그 뒤의 행은 원본 {rows.suffix[1:].upper()}에서 직접 확인하세요.",
            rows_read=rows.read,
            source_encoding=rows.encoding,
            **fields,
        )
    if rows.encoding == REPLACED_UTF8:
        yield _undecodable_record(path, label_ko, rows.encoding, fields)
    if rows.total > rows.read:
        yield truncated_source_record(
            PROVIDER_NAME,
            path,
            f"{label_ko} 항목의 {rows.total:,}행 중 상한인 {rows.read:,}행까지만 읽었습니다. "
            f"{rows.suffix[1:].upper()}를 나누어 다시 분석하세요.",
            rows_read=rows.read,
            rows_total=rows.total,
            source_encoding=rows.encoding,
            **fields,
        )


def collect_mbox_rows(
    path: Path,
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    archive_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    scope: CloudExportScope,
) -> Iterable[ArtifactRecord]:
    """Messages of an mbox member, decompressed as a stream."""
    with io.BufferedReader(archive.open(info), ZIP_STREAM_BUFFER_BYTES) as stream:
        reader = MboxReader(stream, message_limit=CLOUD_ROW_LIMIT)
        end_missing = False
        try:
            for message_index, message in enumerate(reader):
                end_missing = False
                try:
                    message_row = mbox_message_row(message.raw)
                    end_missing = bool(message_row.pop("endMissing"))
                except MESSAGE_PARSE_ERRORS as exc:
                    yield failed_source_record(
                        PROVIDER_NAME,
                        path,
                        f"압축 파일 안의 {info.filename} 항목의 {message_index + 1:,}번째 메일을 해석하지 못해 건너뛰었습니다"
                        f"({type(exc).__name__}). 항목을 풀어 메일 프로그램에서 확인하세요.",
                        error_type=type(exc).__name__,
                        archive_message_index=message_index,
                        source_offset=message.offset,
                        **_entry_fields(info),
                    )
                    continue
                row = {
                    **message_row,
                    **cloud_archive_row_context(
                        info,
                        archive_index=archive_index,
                        row_index=message_index,
                        source_format="zip-mbox-entry",
                        row_index_key="archive_message_index",
                    ),
                }
                record = build_record(
                    path,
                    artifact_type="cloud-mail",
                    source_index=archive_index * CLOUD_ROW_LIMIT + message_index + 1,
                    source_hashes=source_hashes,
                    details=normalize_scoped_row("cloud-mail", row, source_path=source_path, scope=scope),
                )
                if end_missing:
                    record.details.update(INCOMPLETE_MESSAGE)
                if message.truncated:
                    end_missing = False
                    record.details.update({"message_bytes_truncated": True, "message_size": message.size})
                yield record
        except ZIP_MEMBER_ERRORS as exc:
            yield _broken_entry_record(path, info, exc, rows_read=reader.read)
            end_missing = False
        if end_missing and reader.total == reader.read:
            yield from cut_source_rows(
                PROVIDER_NAME,
                path,
                f"압축 파일 안의 {info.filename} 항목은 마지막 메일이 중간에서 끝납니다. 메일함이 잘린 것으로 보이며, 그 뒤에 있던 본문, 첨부, 메일은 "
                "결과에 없습니다.",
                **_entry_fields(info),
            )
        if reader.total > reader.read:
            yield truncated_source_record(
                PROVIDER_NAME,
                path,
                f"압축 파일 안의 {info.filename} 항목의 메일 {reader.total:,}통 중 상한인 {reader.read:,}통까지만 읽었습니다. "
                "mbox를 나누어 다시 분석하세요.",
                rows_read=reader.read,
                rows_total=reader.total,
                **_entry_fields(info),
            )


def with_cloud_archive_context(
    details: Mapping[str, object],
    *,
    archive_context: Mapping[str, object],
    row_index: int,
) -> dict[str, object]:
    detail_payload = dict(details)
    context = dict(archive_context)
    if "archive_json_row_index" in context:
        context["archive_json_row_index"] = row_index
    if "archive_csv_row_index" in context:
        context["archive_csv_row_index"] = row_index
    detail_payload.update(context)
    checks = dict(detail_payload.get("validation_checks") or {})
    checks.update(
        {
            "archive_embedded_row": True,
            "archive_entry_name_present": bool(context.get("archive_entry_name")),
            "archive_entry_crc32_present": bool(context.get("archive_entry_crc32")),
            "bounded_archive_entry_parse": True,
            "archive_json_row_index_present": "archive_json_row_index" in context,
            "archive_csv_row_index_present": "archive_csv_row_index" in context,
        }
    )
    detail_payload["validation_checks"] = checks
    risk_flags = list(detail_payload.get("risk_flags") or [])
    risk_flags.append("provider-archive-embedded-json")
    detail_payload["risk_flags"] = sorted(set(map(str, risk_flags)))
    return detail_payload


def with_cloud_row_context(
    details: Mapping[str, object],
    *,
    row_context: Mapping[str, object],
    row_index: int,
) -> dict[str, object]:
    if any(str(key).startswith("archive_") for key in row_context):
        return with_cloud_archive_context(details, archive_context=row_context, row_index=row_index)
    detail_payload = dict(details)
    context = dict(row_context)
    if "csv_row_index" not in context:
        return {**detail_payload, **context, "table_row_index": row_index}
    context["csv_row_index"] = row_index
    detail_payload.update(context)
    checks = dict(detail_payload.get("validation_checks") or {})
    checks.update(
        {
            "bounded_csv_row_parse": True,
            "csv_row_index_present": "csv_row_index" in context,
        }
    )
    detail_payload["validation_checks"] = checks
    risk_flags = list(detail_payload.get("risk_flags") or [])
    risk_flags.append("provider-csv-row")
    detail_payload["risk_flags"] = sorted(set(map(str, risk_flags)))
    return detail_payload


def normalize_scoped_row(
    artifact_type: str,
    row: Mapping[str, object],
    *,
    source_path: str,
    scope: CloudExportScope | None,
    order: DayMonthOrder | None = None,
) -> dict[str, object]:
    """Details of one export row, its service kept inside the detected provider family."""
    details = ROW_NORMALIZERS[artifact_type](row, source_path=source_path, order=order)
    details["service"] = scoped_cloud_service(str(details.get("service") or ""), scope, row)
    return details


# WHY: evidence completeness: a row whose cells have an unforeseen type is named, and the rows after it are still read.
ROW_ERRORS = (ValueError, TypeError, LookupError, AttributeError, OverflowError)


class RowFailures:
    """Rows of one export document that could not be normalized, reported together at its end."""

    def __init__(self) -> None:
        self.indexes: list[int] = []
        self.error = ""

    def add(self, index: int, exc: Exception) -> None:
        self.error = self.error or f"{type(exc).__name__}: {str(exc)[:200]}"
        self.indexes.append(index)

    def records(self, path: Path, source_path: str, source_hashes: Mapping[str, str]) -> Iterable[ArtifactRecord]:
        if self.indexes:
            yield failed_source_record(
                PROVIDER_NAME,
                path,
                f"{source_path} 항목의 {len(self.indexes):,}행을 해석하지 못해 건너뛰었습니다(첫 번째는 {self.indexes[0] + 1:,}번째 행, "
                f"{self.error}). 해당 행은 원본에서 직접 확인하세요.",
                failed_row_count=len(self.indexes),
                failed_row_indexes=self.indexes[:100],
                source_hashes=dict(source_hashes),
            )


CSV_TIME_COLUMNS = CLOUD_AUDIT_TIME_KEYS | {"eventtime", "eventtimestamp", "date"}
CSV_ADDRESS_COLUMNS = {"ipaddress", "clientip", "clientipaddress", "sourceipaddress", "calleripaddress"}
OBJECT_URL = re.compile(r"https?://[^\s/?#@]+(?:[/?#]\S*)?", re.IGNORECASE)
CSV_IDENTITY_COLUMNS = (CLOUD_AUDIT_ACTOR_KEYS | {"username", "caller", "principal"}) - CSV_ADDRESS_COLUMNS


def short_row_aligned(row: Mapping[str, object], *, audit: bool) -> bool:
    """Whether only the end of a short CSV row is missing, as spreadsheet programs leave out empty cells there.

    A cell lost before the end moves the later ones, so a time, address or account must hold what its column says, and
    an audit account needs a later address, audit object or object URL to establish its position."""
    anchor, last_identity = -1, -1
    for index, (column, value) in enumerate(row.items()):
        if not isinstance(value, str) or not value.strip():
            continue
        key, text = normalize_key(column), value.strip()
        if key in CSV_ADDRESS_COLUMNS or key == "auditdata":
            if not (is_address(text) if key != "auditdata" else text.startswith("{")):
                return False
            anchor = index
        elif key == "objectid" and OBJECT_URL.fullmatch(text):
            anchor = index
        elif key in CSV_TIME_COLUMNS:
            if read_time(text)[1] == UNPARSED:
                return False
        elif key in CSV_IDENTITY_COLUMNS:
            if is_address(text) or OBJECT_URL.fullmatch(text):
                return False
            last_identity = index
    if all(value is None for column, value in row.items() if column != CSV_EXTRA_FIELDS_KEY):
        return False
    return not audit or anchor > last_identity


def is_address(text: str) -> bool:
    """An IPv4 or IPv6 address, with or without the port that Microsoft 365 writes behind it, or the AWS service that
    CloudTrail names in its place."""
    if text == "AWS Internal" or text.endswith(".amazonaws.com"):
        return True
    host = re.sub(r"^\[([^\]]+)\](?::\d+)?$", r"\1", text)
    if host.count(":") == 1:
        host = host.partition(":")[0]
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def collect_cloud_tabular_rows(
    path: Path,
    rows: CsvExportRows,
    *,
    source_hashes: Mapping[str, str],
    source_path: str,
    source_index_base: int,
    row_context: Mapping[str, object],
    scope: CloudExportScope | None = None,
) -> Generator[ArtifactRecord, None, bool]:
    """Records of the rows of a known export; returns False when the format is not known."""
    remaining = iter(rows)
    first = next(remaining, None)
    if first is None:
        return True
    detected = detect_row_export_type(source_path.lower(), first, family=scope.family if scope else "")
    if detected not in ROW_NORMALIZERS and rows.suffix == ".csv":
        return False
    failures = RowFailures()
    audit = detected in AUDIT_TYPES
    order = DayMonthOrder(lambda: (
        row for row in rows.reread()
        if None not in row.values() or (rows.suffix == ".csv" and short_row_aligned(row, audit=audit))
    ))
    for index, row in enumerate(chain((first,), remaining)):
        missing: list[str] = []
        if rows.suffix in TABLE_SUFFIXES:
            detected = detect_row_export_type(source_path.lower(), row, family=scope.family if scope else "")
            if detected not in ROW_NORMALIZERS:
                continue
        else:
            missing = [key for key, value in row.items() if value is None]
        if missing and not short_row_aligned(row, audit=audit):
            yield failed_source_record(
                PROVIDER_NAME, path,
                f"{source_path} CSV의 {index + 1:,}번째 데이터 행은 열이 부족하거나 따옴표가 어긋나 값의 위치를 확정할 수 없습니다.",
                source_index=source_index_base + index, source_hashes=dict(source_hashes), source_encoding=rows.encoding,
                failed_row_count=1, raw=dict(row), **with_cloud_row_context({}, row_context=row_context, row_index=index),
            )
            continue
        try:
            details = normalize_scoped_row(detected, row, source_path=source_path, scope=scope, order=order)
            details = with_cloud_row_context(details, row_context=row_context, row_index=index)
            if missing:
                details["csv_missing_columns"] = missing
            record = build_record(
                path,
                artifact_type=detected,
                source_index=source_index_base + index,
                source_hashes=source_hashes,
                details=details,
            )
        except ROW_ERRORS as exc:
            failures.add(index, exc)
            continue
        record.details["source_encoding"] = rows.encoding
        yield record
    yield from failures.records(path, source_path, source_hashes)
    return True


def collect_cloud_json_payload(
    path: Path,
    payload: object,
    *,
    encoding: str,
    source_hashes: Mapping[str, str],
    source_path: str,
    source_index_base: int = 0,
    archive_context: Mapping[str, object] | None = None,
    scope: CloudExportScope | None = None,
) -> Generator[ArtifactRecord, None, int | None]:
    """Records of a known export document; returns their number, or None when the format is not known."""
    family = scope.family if scope and not scope.standalone_audit else ""
    detected = detect_export_type(source_path, payload, family=family)
    if not detected:
        return None
    if detected == "google-location":
        rows = extract_google_location_rows(payload)
    elif detected == "cloud-account":
        rows = [payload]
    else:
        rows = extract_list_or_single_rows(payload)
    order = DayMonthOrder(lambda: (row for row in rows if isinstance(row, Mapping)))
    row_limit = CLOUD_ROW_LIMIT if archive_context else None
    count = 0
    failures = RowFailures()
    for index, row in enumerate(rows[:row_limit]):
        try:
            if not isinstance(row, Mapping):
                raise ValueError("JSON 배열 원소가 객체가 아닙니다")
            if detected == "google-location":
                artifact_type = "cloud-location"
                details = normalize_google_location(row, order=order)
            elif detected == "google-activity":
                artifact_type = "cloud-activity"
                details = normalize_activity(row, order=order)
            elif detected == "cloud-account":
                artifact_type = detected
                details = normalize_account(row, source_path=source_path)
                details["service"] = scoped_cloud_service(str(details.get("service") or ""), scope)
            else:
                artifact_type = detected
                if detected in AUDIT_TYPES:
                    artifact_type = detect_row_export_type(source_path, row, family=family)
                    if artifact_type not in AUDIT_TYPES:
                        if not has_audit_field(row):
                            raise ValueError("감사 형식을 확인할 수 없습니다")
                        artifact_type = detected
                details = normalize_scoped_row(artifact_type, row, source_path=source_path, scope=scope, order=order)
            if archive_context:
                details = with_cloud_archive_context(details, archive_context=archive_context, row_index=index)
            record = build_record(
                path,
                artifact_type=artifact_type,
                source_index=source_index_base + index,
                source_hashes=source_hashes,
                details=details,
            )
        except ROW_ERRORS as exc:
            failures.add(index, exc)
            continue
        count += 1
        record.details["source_encoding"] = encoding
        yield record
    yield from failures.records(path, source_path, source_hashes)
    if archive_context and len(rows) > CLOUD_ROW_LIMIT:
        entry_name = str(archive_context.get("archive_entry_name") or "")
        yield truncated_source_record(
            PROVIDER_NAME,
            path,
            f"압축 파일 안의 {entry_name} 항목의 {len(rows):,}행 중 상한인 {CLOUD_ROW_LIMIT:,}행까지만 읽었습니다. "
            "이 항목만 따로 풀어 폴더 입력으로 다시 분석하세요.",
            rows_read=CLOUD_ROW_LIMIT,
            rows_total=len(rows),
            archive_entry_name=entry_name,
        )
    return count


def _audit_row(hint: str, head: object) -> tuple[Mapping[str, object] | None, str]:
    """The first row of ``head`` with an audit schema and its type, or without a type a row that the cut left undecided."""
    for index, row in enumerate(extract_list_or_single_rows(head)):
        if not isinstance(row, Mapping):
            continue
        detected = detect_row_export_type(hint, row)
        # WHY: format: a long member may stand before the ones that complete the schema of a cut row.
        if detected or (CUT_MARK in row and (index == 0 or has_audit_name(row))):
            return row, detected
    return None, ""


def _names_audit_member(path: Path) -> bool:
    """Whether the part of a JSON file that may be parsed names an audit member at all; most large files do not."""
    with path.open("rb") as handle:
        return AUDIT_MEMBER_NAME.search(handle.read(AUDIT_HEAD_LIMIT).replace(b"\0", b"")) is not None


def collect_cloud_json(
    path: Path,
    *,
    skips: CloudSkips,
    scope: CloudExportScope | None = None,
    walk_root: Path | None = None,
) -> Iterable[ArtifactRecord]:
    if scope is None:
        # WHY: outside an export root only self-describing audit-log schemas count, told from the head.
        hint = _relative_hint(path, walk_root)
        size = path.stat().st_size
        limit = JSON_HEAD_BYTES
        while True:
            head = json_export_head(path, limit)
            row, detected = _audit_row(hint, head)
            if row is None:
                return
            cut = CUT_MARK in row and size > limit
            if not cut or limit == AUDIT_HEAD_LIMIT or not (detected or _names_audit_member(path)):
                break
            limit = AUDIT_HEAD_LIMIT
        if cut and size > AUDIT_HEAD_LIMIT and (detected or (isinstance(head, Mapping) and "Records" in head)):
            yield truncated_source_record(
                PROVIDER_NAME, path, f"{hint}의 첫 행이 {AUDIT_HEAD_LIMIT:,}바이트 안에 끝나지 않아 감사 기록인지 판별하지 못했습니다.",
                bytes_read=AUDIT_HEAD_LIMIT, rows_read=0,
            )
            return
        if not detected:
            return
        scope = self_describing_cloud_scope(path, detected, row, hint)
        source_path = hint
    else:
        source_path = scope.hint_for(path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        yield with_cloud_scope(unreadable_path_record(PROVIDER_NAME, path, exc), scope, walk_root)
        return
    document = parse_json_export(data)
    source_hashes = {name: hashlib.new(name, data).hexdigest() for name in SNAPSHOT_HASH_ALGORITHMS}
    recognized = yield from _scoped(
        _json_document_rows(
            path,
            document,
            f"내보내기의 {path.name}",
            {"source_hashes": source_hashes},
            source_hashes=source_hashes,
            source_path=source_path,
            scope=scope,
        ),
        scope,
        walk_root,
    )
    if not recognized:
        skips.unrecognized.append(_relative_hint(path, walk_root))


def collect_cloud_csv(
    path: Path,
    *,
    skips: CloudSkips,
    scope: CloudExportScope | None = None,
    walk_root: Path | None = None,
) -> Iterable[ArtifactRecord]:
    suffix = path.suffix.lower()
    if scope is None:
        if suffix in TABLE_SUFFIXES:
            return
        first = csv_header(path)
        if not first:
            return
        hint = _relative_hint(path, walk_root)
        detected = detect_row_export_type(hint.lower(), first, family="")
        if not detected:
            return
        scope = self_describing_cloud_scope(path, detected, first, hint)
        source_path = hint
    else:
        source_path = scope.hint_for(path)
    source = hashed_source_or_refusal(PROVIDER_NAME, path, memory_limit=SNAPSHOT_MEMORY_LIMIT)
    if isinstance(source, ArtifactRecord):
        yield with_cloud_scope(source, scope, walk_root)
        return
    with source:
        rows = CsvExportRows(source.open, limit=CLOUD_ROW_LIMIT, suffix=suffix)
        recognized = yield from _scoped(
            collect_cloud_tabular_rows(
                path,
                rows,
                source_hashes=source.hashes,
                source_path=source_path,
                source_index_base=0,
                row_context={"source_format": suffix[1:]} if suffix in TABLE_SUFFIXES else {"source_format": "csv", "csv_row_index": 0},
                scope=scope,
            ),
            scope,
            walk_root,
        )
    if recognized:
        for record in _csv_disclosures(path, rows, f"내보내기의 {path.name}", {"source_hashes": source.hashes}):
            yield with_cloud_scope(record, scope, walk_root)
    else:
        skips.unrecognized.append(_relative_hint(path, walk_root))


def _scoped(
    records: Generator[ArtifactRecord, None, bool], scope: CloudExportScope, walk_root: Path | None
) -> Generator[ArtifactRecord, None, bool]:
    while True:
        try:
            record = next(records)
        except StopIteration as done:
            return bool(done.value)
        yield with_cloud_scope(record, scope, walk_root)

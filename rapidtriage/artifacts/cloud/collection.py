"""Collection of artifact records from export files and archives."""

from __future__ import annotations

import zipfile
import zlib
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ...core.models import ArtifactRecord
from ...core.submission import compute_hashes
from ...core.zip_names import ZIP_DIRECTORY_ERRORS
from .activity import (
    normalize_account,
    normalize_activity,
    normalize_cloud_audit,
    normalize_cloud_iaas_audit,
    normalize_google_location,
)
from .archive import (
    cloud_archive_row_context,
    infer_cloud_archive_product,
    normalize_cloud_archive,
)
from .classification import (
    detect_export_type,
    detect_row_export_type,
    extract_google_location_rows,
    extract_list_or_single_rows,
    whole_cloud_records,
)
from .constants import (
    CLOUD_ARCHIVE_CSV_ROW_LIMIT,
    CLOUD_ARCHIVE_JSON_ROW_LIMIT,
    CLOUD_ARCHIVE_MBOX_MESSAGE_LIMIT,
    CLOUD_ARCHIVE_PARSE_ENTRY_LIMIT,
    CLOUD_ARCHIVE_PARSE_ENTRY_MAX_BYTES,
    CLOUD_CSV_ROW_LIMIT,
    PROVIDER_NAME,
)
from .files import normalize_cloud_file
from .mail import extract_mbox_message_rows, normalize_cloud_mail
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
from .values import load_csv_rows, load_csv_rows_bytes, load_json, load_json_bytes

ROW_NORMALIZERS = {
    "cloud-mail": normalize_cloud_mail,
    "cloud-file": normalize_cloud_file,
    "cloud-message": normalize_cloud_message,
    "cloud-audit": normalize_cloud_audit,
    "cloud-iaas-audit": normalize_cloud_iaas_audit,
}


def collect_cloud_archive(
    path: Path,
    *,
    scope: CloudExportScope | None = None,
    walk_root: Path | None = None,
) -> Iterable[ArtifactRecord]:
    """Inventory a ZIP only when it carries a provider export signature.

    Unknown-provider ZIPs (payslips, scanned documents, certificate bundles)
    produce no row at all.
    """

    archive_scope: CloudExportScope | None = None
    try:
        with zipfile.ZipFile(path) as archive:
            names = [info.filename for info in archive.infolist() if not info.is_dir()]
            archive_scope = cloud_archive_signature(path, archive, names)
    except (OSError, RuntimeError, *ZIP_DIRECTORY_ERRORS):
        archive_scope = None
    if archive_scope is None and scope is not None:
        archive_scope = CloudExportScope(path, scope.family, scope.service, f"inherited:{scope.signature}")
    if archive_scope is None:
        return
    source_hashes = compute_hashes(path)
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
    for record in collect_cloud_archive_embedded_rows(path, source_hashes=source_hashes, scope=archive_scope):
        yield with_cloud_scope(record, archive_scope, walk_root)


def collect_cloud_archive_embedded_rows(
    path: Path,
    *,
    source_hashes: Mapping[str, str],
    scope: CloudExportScope,
) -> Iterable[ArtifactRecord]:
    """Parse small, reviewable provider-export rows without extracting the ZIP."""

    try:
        with zipfile.ZipFile(path) as archive:
            entries = [info for info in sorted(archive.infolist(), key=lambda item: item.filename.lower()) if not info.is_dir()]
            parsed_entries = 0
            for archive_index, info in enumerate(entries):
                if parsed_entries >= CLOUD_ARCHIVE_PARSE_ENTRY_LIMIT:
                    return
                product = infer_cloud_archive_product(info.filename)
                suffix = Path(info.filename).suffix.lower()
                if suffix not in {".mbox", ".json", ".csv"}:
                    continue
                if info.file_size > CLOUD_ARCHIVE_PARSE_ENTRY_MAX_BYTES:
                    continue
                try:
                    data = archive.read(info)
                except (RuntimeError, OSError, EOFError, zipfile.BadZipFile, zlib.error) as exc:
                    yield broken_export_record(path, [f"zip: {exc}"], 0, source_hashes=source_hashes, entry_name=info.filename)
                    continue
                entry_hint = scope.hint_for(info.filename)
                if product == "gmail" and suffix == ".mbox" and scope.family == "google":
                    parsed_entries += 1
                    yield from collect_mbox_rows(
                        path,
                        data,
                        info,
                        archive_index=archive_index,
                        source_hashes=source_hashes,
                        source_path=entry_hint,
                        scope=scope,
                    )
                    continue
                if suffix == ".csv":
                    errors: list[str] = []
                    rows = load_csv_rows_bytes(data, limit=CLOUD_ARCHIVE_CSV_ROW_LIMIT, errors=errors)
                    if errors:
                        yield broken_export_record(path, errors, len(rows), source_hashes=source_hashes, entry_name=info.filename)
                    if not rows:
                        continue
                    parsed_entries += 1
                    yield from collect_cloud_tabular_rows(
                        path,
                        rows,
                        source_hashes=source_hashes,
                        source_path=entry_hint,
                        scope=scope,
                        source_index_base=(archive_index * CLOUD_ARCHIVE_CSV_ROW_LIMIT) + 1,
                        row_context=cloud_archive_row_context(
                            info,
                            archive_index=archive_index,
                            row_index=0,
                            source_format="zip-csv-entry",
                            row_index_key="archive_csv_row_index",
                        ),
                    )
                    continue
                errors = []
                payload = whole_cloud_records(load_json_bytes(data, errors=errors))
                if errors:
                    yield broken_export_record(
                        path, errors, cloud_json_row_count(payload), source_hashes=source_hashes, entry_name=info.filename
                    )
                if payload is None:
                    continue
                parsed_entries += 1
                yield from collect_cloud_json_payload(
                    path,
                    payload,
                    source_hashes=source_hashes,
                    source_path=entry_hint,
                    scope=scope,
                    source_index_base=(archive_index * CLOUD_ARCHIVE_JSON_ROW_LIMIT) + 1,
                    archive_context=cloud_archive_row_context(
                        info,
                        archive_index=archive_index,
                        row_index=0,
                        source_format="zip-json-entry",
                        row_index_key="archive_json_row_index",
                    ),
                )
    except (OSError, RuntimeError, *ZIP_DIRECTORY_ERRORS):
        return


def collect_mbox_rows(
    path: Path,
    data: bytes,
    info: zipfile.ZipInfo,
    *,
    archive_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    scope: CloudExportScope,
) -> Iterable[ArtifactRecord]:
    for message_index, message in enumerate(extract_mbox_message_rows(data)):
        row = {
            **message,
            **cloud_archive_row_context(
                info,
                archive_index=archive_index,
                row_index=message_index,
                source_format="zip-mbox-entry",
                row_index_key="archive_message_index",
            ),
        }
        yield build_record(
            path,
            artifact_type="cloud-mail",
            source_index=(archive_index * CLOUD_ARCHIVE_MBOX_MESSAGE_LIMIT) + message_index + 1,
            source_hashes=source_hashes,
            details=normalize_scoped_row("cloud-mail", row, source_path=source_path, scope=scope),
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
    if "csv_row_index" in context:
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
) -> dict[str, object]:
    """Details of one export row, its service kept inside the detected provider family."""
    details = ROW_NORMALIZERS[artifact_type](row, source_path=source_path)
    details["service"] = scoped_cloud_service(str(details.get("service") or ""), scope, row)
    return details


def collect_cloud_tabular_rows(
    path: Path,
    rows: Sequence[Mapping[str, object]],
    *,
    source_hashes: Mapping[str, str],
    source_path: str,
    source_index_base: int,
    row_context: Mapping[str, object],
    scope: CloudExportScope | None = None,
) -> Iterable[ArtifactRecord]:
    if not rows:
        return
    detected = detect_row_export_type(source_path.lower(), rows[0], family=scope.family if scope else "")
    if detected not in ROW_NORMALIZERS:
        return
    for index, row in enumerate(rows):
        details = normalize_scoped_row(detected, row, source_path=source_path, scope=scope)
        details = with_cloud_row_context(details, row_context=row_context, row_index=index)
        yield build_record(
            path,
            artifact_type=detected,
            source_index=source_index_base + index,
            source_hashes=source_hashes,
            details=details,
        )


def collect_cloud_json_payload(
    path: Path,
    payload: object,
    *,
    source_hashes: Mapping[str, str],
    source_path: str,
    source_index_base: int = 0,
    archive_context: Mapping[str, object] | None = None,
    scope: CloudExportScope | None = None,
) -> Iterable[ArtifactRecord]:
    detected = detect_export_type(source_path, payload, family=scope.family if scope else "")
    row_limit = CLOUD_ARCHIVE_JSON_ROW_LIMIT if archive_context else None
    normalized: Iterable[dict[str, object]]
    if detected == "google-location":
        artifact_type = "cloud-location"
        normalized = map(normalize_google_location, extract_google_location_rows(payload)[:row_limit])
    elif detected == "google-activity":
        artifact_type = "cloud-activity"
        normalized = map(normalize_activity, extract_list_or_single_rows(payload)[:row_limit])
    elif detected == "cloud-account":
        artifact_type = "cloud-account"
        account = normalize_account(payload if isinstance(payload, Mapping) else {}, source_path=source_path)
        account["service"] = scoped_cloud_service(str(account.get("service") or ""), scope)
        normalized = [account]
    elif detected in ROW_NORMALIZERS:
        artifact_type = detected
        normalized = (
            normalize_scoped_row(detected, row, source_path=source_path, scope=scope)
            for row in extract_list_or_single_rows(payload)[:row_limit]
        )
    else:
        return
    for index, details in enumerate(normalized):
        if archive_context:
            details = with_cloud_archive_context(details, archive_context=archive_context, row_index=index)
        yield build_record(
            path,
            artifact_type=artifact_type,
            source_index=source_index_base + index,
            source_hashes=source_hashes,
            details=details,
        )


def collect_cloud_json(
    path: Path,
    *,
    scope: CloudExportScope | None = None,
    walk_root: Path | None = None,
) -> Iterable[ArtifactRecord]:
    errors: list[str] = []
    payload = whole_cloud_records(load_json(path, errors=errors))
    if payload is None and (not errors or scope is None):
        return
    if scope is None:
        # Outside an export root only self-describing audit-log schemas count.
        hint = _relative_hint(path, walk_root)
        detected = detect_export_type(hint, payload, family="")
        rows = extract_list_or_single_rows(payload)
        if not detected or not rows:
            return
        scope = self_describing_cloud_scope(path, detected, rows[0], hint)
        source_path = hint
    else:
        source_path = scope.hint_for(path)
    try:
        source_hashes = compute_hashes(path)
    except OSError:
        if payload is not None:
            raise
        source_hashes = {}
    if errors:
        report = broken_export_record(path, errors, cloud_json_row_count(payload), source_hashes=source_hashes)
        yield with_cloud_scope(report, scope, walk_root)
    for record in collect_cloud_json_payload(
        path, payload, source_hashes=source_hashes, source_path=source_path, scope=scope
    ):
        yield with_cloud_scope(record, scope, walk_root)


def cloud_json_row_count(payload: object) -> int:
    return len(extract_google_location_rows(payload) or extract_list_or_single_rows(payload))


def broken_export_record(
    path: Path,
    errors: Sequence[str],
    row_count: int,
    *,
    source_hashes: Mapping[str, str],
    entry_name: str = "",
) -> ArtifactRecord:
    """The report that an export stopped being readable after ``row_count`` rows, which are kept."""
    name = str(path.absolute())
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="collection-error",
        path=name,
        supported=True,
        details={
            "source_path": name,
            **({"archive_entry_name": entry_name} if entry_name else {}),
            "source_hashes": dict(source_hashes),
            "parser_error": True,
            "reason": "unreadable export: " + "; ".join(errors),
            "source_read_errors": list(errors),
            "rows_before_break": row_count,
            "collection_status": "unreadable-partial",
        },
    )


def collect_cloud_csv(
    path: Path,
    *,
    scope: CloudExportScope | None = None,
    walk_root: Path | None = None,
) -> Iterable[ArtifactRecord]:
    errors: list[str] = []
    rows = load_csv_rows(path, limit=CLOUD_CSV_ROW_LIMIT, errors=errors)
    if not rows and (not errors or scope is None):
        return
    if scope is None:
        hint = _relative_hint(path, walk_root)
        detected = detect_row_export_type(hint.lower(), rows[0], family="")
        if not detected:
            return
        scope = self_describing_cloud_scope(path, detected, rows[0], hint)
        source_path = hint
    else:
        source_path = scope.hint_for(path)
    try:
        source_hashes = compute_hashes(path)
    except OSError:
        if rows:
            raise
        source_hashes = {}
    if errors:
        yield with_cloud_scope(broken_export_record(path, errors, len(rows), source_hashes=source_hashes), scope, walk_root)
    for record in collect_cloud_tabular_rows(
        path,
        rows,
        source_hashes=source_hashes,
        source_path=source_path,
        source_index_base=0,
        row_context={"source_format": "csv", "csv_row_index": 0},
        scope=scope,
    ):
        yield with_cloud_scope(record, scope, walk_root)

from __future__ import annotations

import csv
import datetime as dt
import email
import hashlib
import io
import json
import re
import zipfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import BinaryIO

from ..core.doc_text import detect_and_decode_text
from ..core.filetime import unix_to_iso
from ..core.forensic_accuracy import build_accuracy_gate
from ..core.models import ArtifactRecord
from ..core.submission import compute_hashes
from ._shared import (
    ZIP_READ_ERRORS,
    changed_source_record,
    file_signature,
    hashed_snapshot,
    read_hashed_source,
    scan_limit_record,
    unparsed_source_record,
    unreadable_source_record,
)
from ._walk import iter_evidence_paths
from .email_charset import MAIL_POLICY, mail_part_text
from .review import build_forensic_review
from .windows.browser import collect_ai_service_export_artifacts

PARSER_VERSION = "cloud-export-v3"
FUNCTIONAL_EXPANSION_BATCH_ID = "commercial-uplift-051-055"
CLOUD_JSON_SUFFIXES = {".json"}
CLOUD_CSV_SUFFIXES = {".csv"}
CLOUD_ARCHIVE_SUFFIXES = {".zip"}
CLOUD_ARCHIVE_ENTRY_LIMIT = 1000
CLOUD_ARCHIVE_PARSE_ENTRY_LIMIT = 25
CLOUD_ARCHIVE_PARSE_ENTRY_MAX_BYTES = 8 * 1024 * 1024
CLOUD_ARCHIVE_JSON_ROW_LIMIT = 100
CLOUD_ARCHIVE_CSV_ROW_LIMIT = 100
CLOUD_CSV_ROW_LIMIT = 1000
CLOUD_ARCHIVE_MBOX_MESSAGE_LIMIT = 50
CLOUD_CSV_FIELD_LIMIT = CLOUD_ARCHIVE_PARSE_ENTRY_MAX_BYTES
CloudGap = tuple[list[str], str]
CLOUD_NATIVE_CAPABILITIES = {
    "google_takeout_location_activity_import": True,
    "gmail_json_export_import": True,
    "icloud_account_file_export_import": True,
    "microsoft_365_onedrive_teams_audit_import": True,
    "provider_archive_manifest_inventory": True,
    "source_hashing": True,
    "provider_api_native_acquisition": False,
    "provider_export_scope_verification": False,
    "deleted_cloud_object_recovery": False,
    "tenant_wide_permission_graph": False,
    "known_answer_cloud_corpus": False,
}
CLOUD_REPORT_GRADE_BLOCKERS = [
    "provider-export-scope-and-settings-not-verified",
    "provider-native-api-acquisition-not-complete",
    "deleted-cloud-object-recovery-not-implemented",
    "tenant-permission-sharing-graph-not-complete",
    "known-answer-cloud-export-corpus-required",
]
CLOUD_TRUSTED_DIFF_BLOCKERS = {
    37: "google-takeout-provider-diff-required",
    38: "icloud-provider-export-diff-required",
    39: "m365-ediscovery-provider-diff-required",
}
CLOUD_TRUSTED_DIFF_CHECKS = {
    37: "trusted Google Takeout/provider diff pass",
    38: "trusted iCloud/provider export diff pass",
    39: "trusted M365/eDiscovery export diff pass",
}
CLOUD_TRUSTED_DIFF_TOOLS = {
    37: {
        "google-takeout-native",
        "google-admin-export",
        "google-provider-api",
        "gmail-native-export",
        "provider-known-answer",
    },
    38: {
        "apple-privacy-export",
        "icloud-web-export",
        "apple-native-export",
        "provider-known-answer",
    },
    39: {
        "microsoft-purview-ediscovery",
        "microsoft-graph-api",
        "exchange-ediscovery-export",
        "teams-admin-export",
        "provider-known-answer",
    },
}
GOOGLE_TAKEOUT_REPORT_GRADE_VALIDATION_PLAN_VERSION = "google-takeout-report-grade-validation-plan-v1"
GOOGLE_TAKEOUT_REPORT_GRADE_VALIDATION_BLOCKERS = [
    "google-takeout-selected-products-manifest-required",
    "original-takeout-archive-completeness-required",
    "provider-native-google-row-diff-required",
    "gmail-duplicate-thread-timezone-corpus-required",
    "drive-photos-sidecar-exif-merge-validation-required",
    "deleted-retention-sharing-semantics-required",
    "google-provider-schema-version-tracking-required",
    "independent-google-export-review-required",
]
ICLOUD_EXPORT_REPORT_GRADE_VALIDATION_PLAN_VERSION = "icloud-export-report-grade-validation-plan-v1"
ICLOUD_EXPORT_REPORT_GRADE_VALIDATION_BLOCKERS = [
    "apple-export-scope-and-account-proof-required",
    "original-apple-export-hash-required",
    "adp-shared-album-third-party-container-validation-required",
    "icloud-photo-sidecar-exif-merge-required",
    "icloud-album-share-comments-likes-validation-required",
    "icloud-device-inventory-association-required",
    "icloud-provider-native-diff-required",
    "apple-provider-schema-version-tracking-required",
    "independent-icloud-export-review-required",
]
M365_EXPORT_REPORT_GRADE_VALIDATION_PLAN_VERSION = "m365-export-report-grade-validation-plan-v1"
M365_EXPORT_REPORT_GRADE_VALIDATION_BLOCKERS = [
    "m365-purview-ediscovery-export-scope-required",
    "m365-tenant-custodian-query-original-package-hash-required",
    "m365-graph-scope-pagination-validation-required",
    "teams-exchange-compliance-record-reconciliation-required",
    "teams-attachment-reaction-provider-diff-required",
    "sharepoint-onedrive-permission-graph-required",
    "retention-hold-deleted-version-history-validation-required",
    "m365-audit-retention-completeness-validation-required",
    "m365-provider-native-diff-required",
    "microsoft-provider-schema-version-tracking-required",
    "independent-m365-export-review-required",
]
CLOUD_QC_PREP_ITEMS = {
    "google": 43,
    "apple-icloud": 44,
    "microsoft-365": 45,
}
CLOUD_QC_PREP_GOALS = {
    43: "Add Google Takeout product matrix for Gmail, Drive, Photos, Activity, Location, account, and device attribution.",
    44: "Add iCloud export parser for Photos, albums, shares, devices, EXIF, and account context.",
    45: "Add M365/Teams/OneDrive/eDiscovery parser for permissions, reactions, attachments, SharePoint, and audit exports.",
}
CLOUD_QC_PREP_CONTRACTS = {
    43: {
        "item_number": 43,
        "goal": CLOUD_QC_PREP_GOALS[43],
        "implemented_outputs": [
            "Google Takeout/Gmail/Drive/Photos/Activity/Location row normalization",
            "bounded ZIP provider archive manifest inventory with original archive hash",
            "product-family review profile, row pivots, parser manifest, and source viewer locator",
            "selected-products, sidecar, timezone, and provider-diff blockers",
        ],
        "commercial_blockers": [
            "selected Takeout product manifest and original archive hash",
            "Drive/Photos/Gmail sidecar and timezone validation",
            "provider-native/API or known-answer diff",
            "deleted/retention/sharing scope validation",
        ],
    },
    44: {
        "item_number": 44,
        "goal": CLOUD_QC_PREP_GOALS[44],
        "implemented_outputs": [
            "iCloud account, file, photo, and mail export row normalization",
            "bounded ZIP provider archive manifest inventory with original archive hash",
            "ADP/shared-album/container review profile, parser manifest, and source viewer locator",
            "Photos sidecar/EXIF/album/share blocker metadata",
        ],
        "commercial_blockers": [
            "Apple export scope and original archive hash",
            "Advanced Data Protection and shared album validation",
            "photo sidecar/EXIF merge validation",
            "Apple/iCloud provider-native diff",
        ],
    },
    45: {
        "item_number": 45,
        "goal": CLOUD_QC_PREP_GOALS[45],
        "implemented_outputs": [
            "M365/Teams/OneDrive/SharePoint/eDiscovery/audit row normalization",
            "bounded ZIP provider archive manifest inventory with original archive hash",
            "workload review profile, parser manifest, source viewer locator, and row pivots",
            "Teams, SharePoint permission, retention, deleted/version-state blocker metadata",
        ],
        "commercial_blockers": [
            "Purview/eDiscovery export manifest, tenant/custodian/query scope, and package hash",
            "Graph API scope/pagination/throttling validation",
            "Teams compliance record and SharePoint permission graph reconciliation",
            "retention/deleted/version history validation and provider diff",
        ],
    },
}
CLOUD_PROVIDER_PROFILES = {
    "iaas-cloud": {
        "services": ("aws-cloudtrail", "azure-activity-log", "gcp-audit-log"),
        "collection_modes": ("provider audit export", "SIEM export", "cloud API collector"),
        "known_gaps": (
            "organization-or-subscription-scope-not-verified",
            "retention-window-and-log-integrity-not-attached",
            "cross-account-resource-graph-not-complete",
            "provider-native-console-diff-required",
        ),
    },
    "google": {
        "services": ("google-takeout", "gmail-takeout", "google-drive", "google-photos", "google-activity"),
        "collection_modes": ("Takeout archive", "provider API", "admin export"),
        "known_gaps": (
            "selected-products-and-export-time-window",
            "archive-splitting-expiration",
            "photos-json-sidecar-exif-merge",
            "location-timeline-on-device-vs-cloud-drift",
        ),
    },
    "apple-icloud": {
        "services": ("apple-export", "apple-icloud-export", "icloud-drive", "icloud-photos", "icloud-mail"),
        "collection_modes": ("privacy export", "iCloud.com copy", "device/mac synchronized cache"),
        "known_gaps": (
            "advanced-data-protection-limits",
            "shared-album-resolution-comments-likes-loss",
            "third-party-icloud-container-visibility",
            "mail-calendar-contact-client-export-differences",
        ),
    },
    "microsoft-365": {
        "services": ("microsoft-365", "microsoft-teams", "microsoft-onedrive", "exchange-online", "sharepoint"),
        "collection_modes": ("Purview eDiscovery export", "Graph API", "audit log export"),
        "known_gaps": (
            "teams-cosmosdb-vs-exchange-compliance-records",
            "pst-packaging-and-items-csv-source-mapping",
            "retention-hold-policy-and-audit-retention",
            "sharepoint-onedrive-permission-graph",
        ),
    },
    "collaboration-saas": {
        "services": ("slack", "dropbox", "box", "zoom", "notion", "atlassian", "github"),
        "collection_modes": ("workspace export", "admin API", "custodian export"),
        "known_gaps": (
            "workspace-plan-dependent-export-scope",
            "threads-reactions-edits-deletes",
            "file-version-and-sharing-state",
            "legal-hold-and-admin-audit-scope",
        ),
    },
}


CLOUD_NO_EXPORT_ROOT_NOTICE = "클라우드 내보내기 루트 없음"
# Browser profiles, extension trees and application caches are never a
# provider export, whatever their JSON keys look like.
CLOUD_EXCLUDED_SEGMENTS = {"appdata", "user data"}
CLOUD_ZIP_DOS_TIMEZONE = "local-unknown"
CLOUD_SIGNATURE_HEAD_BYTES = 64 * 1024
CLOUD_DIRECTORY_SIGNATURE_NAMES = {"archive_browser.html", "manifest.xml", "users.json", "channels.json"}
TAKEOUT_SPLIT_ARCHIVE_RE = re.compile(r"^takeout-\d{8}t\d{6}z-\d+\.zip$", re.IGNORECASE)
ICLOUD_EXPORT_SEGMENT_RE = re.compile(
    r"^(icloud photos part \d+ of \d+|apple id account and device information"
    r"|icloud (contacts|calendars and reminders|notes|drive|mail)( part \d+ of \d+)?)$",
    re.IGNORECASE,
)
CLOUD_COLLECT_PROVIDER_FAMILY = {
    "google": ("google", "google-takeout"),
    "gmail": ("google", "gmail-takeout"),
    "microsoft": ("microsoft-365", "microsoft-365"),
    "m365": ("microsoft-365", "microsoft-365"),
    "microsoft-365": ("microsoft-365", "microsoft-365"),
    "apple": ("apple-icloud", "apple-icloud-export"),
    "icloud": ("apple-icloud", "apple-icloud-export"),
    "slack": ("collaboration-saas", "slack"),
    "dropbox": ("collaboration-saas", "dropbox"),
}


@dataclass(frozen=True)
class CloudExportScope:
    """A detected provider export root (directory, archive, or self-describing file)."""

    path: Path
    family: str
    service: str
    signature: str

    def hint_for(self, candidate: Path | str) -> str:
        """Root-relative hint prefixed by the export service (never absolute)."""

        if isinstance(candidate, str):
            return f"{self.service}/{candidate}"
        try:
            relative = candidate.relative_to(self.path)
        except ValueError:
            return f"{self.service}/{candidate.name}"
        return f"{self.service}/{self.path.name}/{relative.as_posix()}"

    def contains(self, candidate: Path) -> bool:
        try:
            candidate.relative_to(self.path)
        except ValueError:
            return False
        return True

    def to_details(self, walk_root: Path | None) -> dict[str, object]:
        relative = str(self.path)
        if walk_root is not None:
            try:
                relative = self.path.relative_to(walk_root).as_posix() or "."
            except ValueError:
                relative = str(self.path)
        return {
            "cloud_export_root": relative,
            "cloud_export_root_signature": self.signature,
            "cloud_export_provider_family": self.family,
        }


class CloudExportProvider:
    collector_kind = "cloud-export"
    name = "cloud-export-artifacts"
    description = "Cloud account export normalization for Google Takeout-style activity/location and account JSON"
    target_platform = "cloud"

    def __init__(self) -> None:
        self.collection_notes: list[str] = []
        self.export_roots: list[dict[str, object]] = []

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        wanted_suffixes = CLOUD_JSON_SUFFIXES | CLOUD_CSV_SUFFIXES | CLOUD_ARCHIVE_SUFFIXES
        files = sorted(
            (
                path
                for path in iter_evidence_paths(root, "*")
                if (path.suffix.lower() in wanted_suffixes or path.name.lower() in CLOUD_DIRECTORY_SIGNATURE_NAMES)
                and path.is_file()
                and not cloud_path_excluded(root, path)
            ),
            key=lambda item: str(item).lower(),
        )
        roots = detect_cloud_export_roots(root, files)
        self.export_roots = [scope.to_details(root) for scope in roots]
        self.collection_notes = [] if roots else [CLOUD_NO_EXPORT_ROOT_NOTICE]
        for path in files:
            suffix = path.suffix.lower()
            scope = cloud_scope_for_path(path, roots)
            if suffix in CLOUD_JSON_SUFFIXES:
                yield from collect_cloud_json(path, scope=scope, walk_root=root)
            elif suffix in CLOUD_CSV_SUFFIXES:
                yield from collect_cloud_csv(path, scope=scope, walk_root=root)
            elif suffix in CLOUD_ARCHIVE_SUFFIXES:
                yield from collect_cloud_archive(path, scope=scope, walk_root=root)
        yield from collect_ai_service_export_artifacts(
            root,
            provider=self.name,
            parser_version=PARSER_VERSION,
        )


def cloud_path_excluded(walk_root: Path, path: Path) -> bool:
    try:
        parts = path.relative_to(walk_root).parts
    except ValueError:
        parts = path.parts
    return any(part.lower() in CLOUD_EXCLUDED_SEGMENTS for part in parts[:-1])


def _read_head_bytes(path: Path, size: int = CLOUD_SIGNATURE_HEAD_BYTES) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(size)
    except OSError:
        return b""


def is_edrm_manifest_bytes(head: bytes) -> bool:
    lowered = head.lower()
    return b"edrm" in lowered or b"datainterchangetype" in lowered


def is_purview_results_header(head: bytes) -> bool:
    first_line = head.split(b"\n", 1)[0].decode("utf-8-sig", errors="replace").lower()
    return "location" in first_line and any(
        token in first_line for token in ("original path", "item identity", "document id", "immutable id")
    )


def _rapidtriage_cloud_collect_scope(path: Path) -> CloudExportScope | None:
    responses_dir = path.parent
    if responses_dir.name.lower() != "responses":
        return None
    manifest = responses_dir.parent / "rapidtriage-cloud-collect.json"
    if not manifest.is_file():
        return None
    payload = load_json(manifest)
    provider = ""
    if isinstance(payload, Mapping):
        scope_profile = payload.get("cloud_api_provider_scope_profile")
        provider = str(
            payload.get("provider")
            or (scope_profile.get("provider") if isinstance(scope_profile, Mapping) else "")
            or ""
        ).strip().lower()
    family, service = CLOUD_COLLECT_PROVIDER_FAMILY.get(provider, ("cloud-export", "cloud-api-collect"))
    return CloudExportScope(responses_dir, family, service, "rapidtriage-cloud-collect:rapidtriage-cloud-collect.json")


def _directory_signature(walk_root: Path, path: Path) -> CloudExportScope | None:
    name = path.name.lower()
    parent = path.parent
    if name == "archive_browser.html":
        return CloudExportScope(parent, "google", "google-takeout", "google-takeout:archive_browser.html")
    if name == "manifest.xml":
        if is_edrm_manifest_bytes(_read_head_bytes(path)):
            return CloudExportScope(parent, "microsoft-365", "microsoft-365", "m365-purview-export:Manifest.xml")
        return None
    if name.endswith(".csv") and name.startswith(("export summary", "export_summary")):
        return CloudExportScope(parent, "microsoft-365", "microsoft-365", f"m365-purview-export:{path.name}")
    if name.endswith(".csv") and (name in {"results.csv", "items.csv"} or name.startswith("items_0")):
        if is_purview_results_header(_read_head_bytes(path, 8192)):
            return CloudExportScope(parent, "microsoft-365", "microsoft-365", f"m365-purview-export:{path.name}")
    if name == "users.json" and (parent / "channels.json").is_file():
        return CloudExportScope(parent, "collaboration-saas", "slack", "slack-workspace-export:users.json+channels.json")
    if name.endswith(".json"):
        scope = _rapidtriage_cloud_collect_scope(path)
        if scope is not None:
            return scope
    try:
        parts = path.relative_to(walk_root).parts
    except ValueError:
        parts = path.parts
    for index, part in enumerate(parts[:-1]):
        if ICLOUD_EXPORT_SEGMENT_RE.match(part):
            export_root = walk_root.joinpath(*parts[:index]) if index else walk_root
            return CloudExportScope(export_root, "apple-icloud", "apple-icloud-export", f"apple-privacy-export:{part}")
    return None


def detect_cloud_export_roots(walk_root: Path, files: Iterable[Path]) -> list[CloudExportScope]:
    scopes: dict[str, CloudExportScope] = {}
    for path in files:
        scope = _directory_signature(walk_root, path)
        if scope is not None:
            scopes.setdefault(str(scope.path).lower(), scope)
    return sorted(scopes.values(), key=lambda item: (len(item.path.parts), str(item.path).lower()))


def cloud_scope_for_path(path: Path, scopes: Sequence[CloudExportScope]) -> CloudExportScope | None:
    best: CloudExportScope | None = None
    for scope in scopes:
        if scope.contains(path) and (best is None or len(scope.path.parts) >= len(best.path.parts)):
            best = scope
    return best


def _read_zip_head(archive: zipfile.ZipFile, name: str, size: int = CLOUD_SIGNATURE_HEAD_BYTES) -> bytes:
    try:
        with archive.open(name) as handle:
            return handle.read(size)
    except ZIP_READ_ERRORS:
        return b""


def _zip_json_rows_have_key(archive: zipfile.ZipFile, name: str, key: str) -> bool:
    try:
        info = archive.getinfo(name)
    except KeyError:
        return False
    if info.file_size > CLOUD_ARCHIVE_PARSE_ENTRY_MAX_BYTES:
        return False
    payload = load_json_bytes(_read_zip_head(archive, name, CLOUD_ARCHIVE_PARSE_ENTRY_MAX_BYTES))
    rows = payload if isinstance(payload, list) else []
    return any(isinstance(row, Mapping) and key in row for row in rows[:5])


def cloud_archive_signature(path: Path, archive: zipfile.ZipFile, names: Sequence[str]) -> CloudExportScope | None:
    """Return the provider export signature found inside a ZIP, if any."""

    normalized = [name.replace("\\", "/") for name in names]
    root_level = {name.lower(): name for name in normalized if "/" not in name}
    if any(name.lower().rsplit("/", 1)[-1] == "archive_browser.html" for name in normalized):
        return CloudExportScope(path, "google", "google-takeout", "google-takeout:archive_browser.html")
    if TAKEOUT_SPLIT_ARCHIVE_RE.match(path.name) and any(name.startswith("Takeout/") for name in normalized):
        return CloudExportScope(path, "google", "google-takeout", "google-takeout:split-archive-name")
    for name in normalized:
        base = name.rsplit("/", 1)[-1].lower()
        if base == "manifest.xml":
            if is_edrm_manifest_bytes(_read_zip_head(archive, name)):
                return CloudExportScope(path, "microsoft-365", "microsoft-365", "m365-purview-export:Manifest.xml")
        elif base.endswith(".csv") and base.startswith(("export summary", "export_summary")):
            return CloudExportScope(path, "microsoft-365", "microsoft-365", f"m365-purview-export:{base}")
        elif base in {"results.csv", "items.csv"} or (base.startswith("items_0") and base.endswith(".csv")):
            if is_purview_results_header(_read_zip_head(archive, name, 8192)):
                return CloudExportScope(path, "microsoft-365", "microsoft-365", f"m365-purview-export:{base}")
    for name in normalized:
        for part in name.split("/")[:-1]:
            if ICLOUD_EXPORT_SEGMENT_RE.match(part):
                return CloudExportScope(path, "apple-icloud", "apple-icloud-export", f"apple-privacy-export:{part}")
    if {"users.json", "channels.json"} <= set(root_level):
        return CloudExportScope(path, "collaboration-saas", "slack", "slack-workspace-export:users.json+channels.json")
    if "conversations.json" in root_level and (
        set(root_level) & {"chat.html", "user.json", "message_feedback.json"}
        or _zip_json_rows_have_key(archive, root_level["conversations.json"], "mapping")
    ):
        return CloudExportScope(path, "ai-service", "openai-chatgpt-export", "openai-chatgpt-export:conversations.json")
    return None


def scoped_cloud_service(
    service: str,
    scope: CloudExportScope | None,
    row: Mapping[str, object] | None = None,
) -> str:
    """Keep a row's service inside the detected provider family."""

    if scope is None or scope.family == "iaas-cloud":
        return service
    if row is not None:
        keys = {normalize_key(key) for key in row}
        if is_iaas_audit_row("", keys, row) or is_m365_unified_audit_row(keys):
            # Rows identified by their own audit schema keep their provider.
            return service
    lowered = service.lower()
    if scope.family == "google":
        return service if lowered.startswith(("google", "gmail")) else scope.service
    if scope.family == "microsoft-365":
        return service if lowered.startswith("microsoft") or lowered in {"sharepoint", "exchange-online"} else scope.service
    if scope.family == "apple-icloud":
        return service if lowered.startswith(("apple", "icloud")) else scope.service
    return scope.service


def with_cloud_scope(record: ArtifactRecord, scope: CloudExportScope, walk_root: Path | None) -> ArtifactRecord:
    record.details.update(scope.to_details(walk_root))
    return record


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
    except ZIP_READ_ERRORS:
        archive_scope = None
    if archive_scope is None and scope is not None:
        archive_scope = CloudExportScope(path, scope.family, scope.service, f"inherited:{scope.signature}")
    if archive_scope is None:
        return
    signature = file_signature(path)
    try:
        source_hashes = compute_hashes(path)
    except OSError as exc:
        yield unreadable_source_record(CloudExportProvider.name, path, exc)
        return
    records = [
        build_record(
            path,
            artifact_type="cloud-export-archive",
            source_index=0,
            source_hashes=source_hashes,
            details=normalize_cloud_archive(path, source_hashes=source_hashes, scope=archive_scope),
        ),
        *collect_cloud_archive_embedded_rows(path, source_hashes=source_hashes, scope=archive_scope),
    ]
    # WHY: an export ZIP can be tens of gigabytes, too large to copy, so the digest and the rows come from separate
    # reads; a file replaced between them would pair rows with another file's digest.
    if signature is None or signature != file_signature(path):
        yield changed_source_record(CloudExportProvider.name, path)
        return
    for record in records:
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
            oversized: list[str] = []
            for archive_index, info in enumerate(entries):
                product = infer_cloud_archive_product(info.filename)
                suffix = Path(info.filename).suffix.lower()
                if suffix not in {".mbox", ".json", ".csv"}:
                    continue
                if parsed_entries >= CLOUD_ARCHIVE_PARSE_ENTRY_LIMIT:
                    yield cloud_row_limit_record(
                        path, CLOUD_ARCHIVE_PARSE_ENTRY_LIMIT, source_hashes=source_hashes, entry=info.filename,
                        limit_kind="archive-entries",
                    )
                    break
                if info.file_size > CLOUD_ARCHIVE_PARSE_ENTRY_MAX_BYTES:
                    oversized.append(info.filename)
                    continue
                try:
                    data = archive.read(info)
                except ZIP_READ_ERRORS as exc:
                    yield unparsed_source_record(
                        CloudExportProvider.name, path, error=f"{type(exc).__name__}: {exc}",
                        source_hashes=source_hashes, archive_entry_name=info.filename,
                    )
                    continue
                entry_hint = scope.hint_for(info.filename)
                if product == "gmail" and suffix == ".mbox" and scope.family == "google":
                    parsed_entries += 1
                    messages, more_messages = extract_mbox_message_rows(data)
                    for message_index, row in enumerate(messages):
                        row = {
                            **row,
                            **cloud_archive_row_context(
                                info,
                                archive_index=archive_index,
                                row_index=message_index,
                                source_format="zip-mbox-entry",
                                row_index_key="archive_message_index",
                            ),
                        }
                        details = normalize_cloud_mail(row, source_path=entry_hint)
                        details["service"] = scoped_cloud_service(str(details.get("service") or ""), scope, row)
                        yield build_record(
                            path,
                            artifact_type="cloud-mail",
                            source_index=(archive_index * CLOUD_ARCHIVE_MBOX_MESSAGE_LIMIT) + message_index + 1,
                            source_hashes=source_hashes,
                            details=details,
                        )
                    if more_messages:
                        yield cloud_row_limit_record(
                            path, CLOUD_ARCHIVE_MBOX_MESSAGE_LIMIT, source_hashes=source_hashes, entry=info.filename
                        )
                    continue
                if suffix == ".csv":
                    rows = load_csv_rows_bytes(data, limit=CLOUD_ARCHIVE_CSV_ROW_LIMIT + 1)
                    if not rows:
                        continue
                    parsed_entries += 1
                    yield from collect_cloud_tabular_rows(
                        path,
                        rows[:CLOUD_ARCHIVE_CSV_ROW_LIMIT],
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
                    if len(rows) > CLOUD_ARCHIVE_CSV_ROW_LIMIT:
                        yield cloud_row_limit_record(
                            path, CLOUD_ARCHIVE_CSV_ROW_LIMIT, source_hashes=source_hashes, entry=info.filename
                        )
                    continue
                payload = load_json_bytes(data)
                if payload is None:
                    yield unparsed_source_record(
                        CloudExportProvider.name, path, error="invalid JSON", source_hashes=source_hashes,
                        archive_entry_name=info.filename,
                    )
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
            if oversized:
                yield scan_limit_record(
                    CloudExportProvider.name, path, source_hashes=source_hashes, limit_kind="archive-entry-bytes",
                    entry_byte_limit=CLOUD_ARCHIVE_PARSE_ENTRY_MAX_BYTES, skipped_entry_count=len(oversized),
                    skipped_entries=oversized[:50],
                )
    except ZIP_READ_ERRORS:
        return


def cloud_row_limit_record(
    path: Path, limit: int, *, source_hashes: Mapping[str, str], entry: str = "", limit_kind: str = "rows"
) -> ArtifactRecord:
    """Row saying that ``path`` (or its archive ``entry``) holds more records than were read."""
    fields = {"archive_entry_name": entry} if entry else {}
    return scan_limit_record(
        CloudExportProvider.name, path, source_hashes=source_hashes, row_limit=limit, limit_kind=limit_kind, **fields
    )


def cloud_archive_row_context(
    info: zipfile.ZipInfo,
    *,
    archive_index: int,
    row_index: int,
    source_format: str,
    row_index_key: str,
) -> dict[str, object]:
    return {
        "source_format": source_format,
        "archive_entry_name": info.filename,
        "archive_entry_index": archive_index,
        "archive_entry_crc32": f"{info.CRC:08x}",
        "archive_entry_size": int(info.file_size),
        "archive_entry_modified_at": zip_datetime_iso(info),
        "archive_entry_modified_at_timezone": CLOUD_ZIP_DOS_TIMEZONE,
        row_index_key: row_index,
    }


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
    normalizers = {
        "cloud-mail": ("cloud-mail", normalize_cloud_mail),
        "cloud-file": ("cloud-file", normalize_cloud_file),
        "cloud-message": ("cloud-message", normalize_cloud_message),
        "cloud-audit": ("cloud-audit", normalize_cloud_audit),
        "cloud-iaas-audit": ("cloud-iaas-audit", normalize_cloud_iaas_audit),
    }
    if detected not in normalizers:
        return
    artifact_type, normalizer = normalizers[detected]
    for index, row in enumerate(rows):
        details = normalizer(row, source_path=source_path)
        details["service"] = scoped_cloud_service(str(details.get("service") or ""), scope, row)
        details = with_cloud_row_context(details, row_context=row_context, row_index=index)
        yield build_record(
            path,
            artifact_type=artifact_type,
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
    limit = CLOUD_ARCHIVE_JSON_ROW_LIMIT if archive_context else None

    def limit_notice(total: int) -> Iterable[ArtifactRecord]:
        if limit is not None and total > limit:
            entry = str((archive_context or {}).get("archive_entry_name") or "")
            yield cloud_row_limit_record(path, limit, source_hashes=source_hashes, entry=entry)

    if detected == "google-location":
        found = extract_google_location_rows(payload)
        rows = found[:limit]
        for index, row in enumerate(rows):
            details = normalize_google_location(row)
            if archive_context:
                details = with_cloud_archive_context(details, archive_context=archive_context, row_index=index)
            yield build_record(
                path,
                artifact_type="cloud-location",
                source_index=source_index_base + index,
                source_hashes=source_hashes,
                details=details,
            )
        yield from limit_notice(len(found))
        return
    if detected == "google-activity":
        found = extract_list_or_single_rows(payload)
        rows = found[:limit]
        for index, row in enumerate(rows):
            details = normalize_activity(row)
            if archive_context:
                details = with_cloud_archive_context(details, archive_context=archive_context, row_index=index)
            yield build_record(
                path,
                artifact_type="cloud-activity",
                source_index=source_index_base + index,
                source_hashes=source_hashes,
                details=details,
            )
        yield from limit_notice(len(found))
        return
    if detected == "cloud-account":
        details = normalize_account(payload if isinstance(payload, Mapping) else {}, source_path=source_path)
        details["service"] = scoped_cloud_service(str(details.get("service") or ""), scope)
        if archive_context:
            details = with_cloud_archive_context(details, archive_context=archive_context, row_index=0)
        yield build_record(
            path,
            artifact_type="cloud-account",
            source_index=source_index_base,
            source_hashes=source_hashes,
            details=details,
        )
        return
    normalizers = {
        "cloud-mail": ("cloud-mail", normalize_cloud_mail),
        "cloud-file": ("cloud-file", normalize_cloud_file),
        "cloud-message": ("cloud-message", normalize_cloud_message),
        "cloud-audit": ("cloud-audit", normalize_cloud_audit),
        "cloud-iaas-audit": ("cloud-iaas-audit", normalize_cloud_iaas_audit),
    }
    if detected not in normalizers:
        return
    artifact_type, normalizer = normalizers[detected]
    found = extract_list_or_single_rows(payload)
    rows = found[:limit]
    for index, row in enumerate(rows):
        details = normalizer(row, source_path=source_path)
        details["service"] = scoped_cloud_service(str(details.get("service") or ""), scope, row)
        if archive_context:
            details = with_cloud_archive_context(details, archive_context=archive_context, row_index=index)
        yield build_record(
            path,
            artifact_type=artifact_type,
            source_index=source_index_base + index,
            source_hashes=source_hashes,
            details=details,
        )
    yield from limit_notice(len(found))


def self_describing_cloud_scope(path: Path, artifact_type: str, row: Mapping[str, object], hint: str) -> CloudExportScope:
    """Scope for a standalone audit log identified by its own record schema."""

    if artifact_type == "cloud-iaas-audit":
        provider = infer_iaas_provider(hint, row)
        return CloudExportScope(path, "iaas-cloud", provider, f"{provider}:record-schema")
    return CloudExportScope(path, "microsoft-365", "microsoft-365-audit", "m365-unified-audit-log:record-schema")


def _relative_hint(path: Path, walk_root: Path | None) -> str:
    if walk_root is not None:
        try:
            return path.relative_to(walk_root).as_posix()
        except ValueError:
            pass
    return path.name


def collect_cloud_json(
    path: Path,
    *,
    scope: CloudExportScope | None = None,
    walk_root: Path | None = None,
) -> Iterable[ArtifactRecord]:
    try:
        data, source_hashes = read_hashed_source(path)
    except OSError as exc:
        if scope is not None:
            yield unreadable_source_record(CloudExportProvider.name, path, exc)
        return
    payload = load_json_bytes(data)
    del data
    if payload is None:
        if scope is not None:
            yield unparsed_source_record(
                CloudExportProvider.name, path, error="invalid JSON", source_hashes=source_hashes
            )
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
    for record in collect_cloud_json_payload(
        path, payload, source_hashes=source_hashes, source_path=source_path, scope=scope
    ):
        yield with_cloud_scope(record, scope, walk_root)


def collect_cloud_csv(
    path: Path,
    *,
    scope: CloudExportScope | None = None,
    walk_root: Path | None = None,
) -> Iterable[ArtifactRecord]:
    rows = load_csv_rows(path, limit=1)
    if not rows:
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
        with hashed_snapshot(path) as snapshot, snapshot.open() as stream:
            rows, source_hashes = read_csv_stream(stream, limit=CLOUD_CSV_ROW_LIMIT + 1), snapshot.hashes
    except OSError as exc:
        yield unreadable_source_record(CloudExportProvider.name, path, exc)
        return
    for record in collect_cloud_tabular_rows(
        path,
        rows[:CLOUD_CSV_ROW_LIMIT],
        source_hashes=source_hashes,
        source_path=source_path,
        source_index_base=0,
        row_context={"source_format": "csv", "csv_row_index": 0},
        scope=scope,
    ):
        yield with_cloud_scope(record, scope, walk_root)
    if len(rows) > CLOUD_CSV_ROW_LIMIT:
        yield cloud_row_limit_record(path, CLOUD_CSV_ROW_LIMIT, source_hashes=source_hashes)


def normalize_cloud_archive(
    path: Path,
    *,
    source_hashes: Mapping[str, str],
    scope: CloudExportScope,
) -> dict[str, object]:
    source_path = str(path.resolve())
    entry_manifest: list[dict[str, object]] = []
    product_counts: dict[str, int] = {}
    provider_counts: dict[str, int] = {}
    suffix_counts: dict[str, int] = {}
    total_uncompressed = 0
    total_compressed = 0
    truncated = False
    archive_opened = False
    archive_error = ""

    try:
        with zipfile.ZipFile(path) as archive:
            archive_opened = True
            entries = [info for info in archive.infolist() if not info.is_dir()]
            for index, info in enumerate(sorted(entries, key=lambda item: item.filename.lower())):
                product = infer_cloud_archive_product(info.filename)
                provider = cloud_archive_provider_for_product(product, info.filename)
                suffix = Path(info.filename).suffix.lower() or "(none)"
                product_counts[product] = product_counts.get(product, 0) + 1
                provider_counts[provider] = provider_counts.get(provider, 0) + 1
                suffix_counts[suffix] = suffix_counts.get(suffix, 0) + 1
                total_uncompressed += int(info.file_size)
                total_compressed += int(info.compress_size)
                if len(entry_manifest) >= CLOUD_ARCHIVE_ENTRY_LIMIT:
                    truncated = True
                    continue
                entry_manifest.append(
                    {
                        "index": index,
                        "name": info.filename,
                        "suffix": suffix,
                        "product_family": product,
                        "provider_family": provider,
                        "uncompressed_size": int(info.file_size),
                        "compressed_size": int(info.compress_size),
                        "crc32": f"{info.CRC:08x}",
                        "modified_at": zip_datetime_iso(info),
                        "modified_at_timezone": CLOUD_ZIP_DOS_TIMEZONE,
                        "json_candidate": suffix == ".json",
                        "csv_candidate": suffix == ".csv",
                    }
                )
    except ZIP_READ_ERRORS as exc:
        archive_error = str(exc)

    service = scope.service
    entry_count = sum(product_counts.values())
    embedded_candidate_count = sum(suffix_counts.get(item, 0) for item in (".mbox", ".json", ".csv"))
    json_entry_count = suffix_counts.get(".json", 0)
    csv_entry_count = suffix_counts.get(".csv", 0)
    archive_manifest = build_cloud_archive_manifest(
        source_path=source_path,
        source_hashes=source_hashes,
        service=service,
        entry_count=entry_count,
        json_entry_count=json_entry_count,
        csv_entry_count=csv_entry_count,
        product_counts=product_counts,
        provider_counts=provider_counts,
        suffix_counts=suffix_counts,
        total_uncompressed=total_uncompressed,
        total_compressed=total_compressed,
        entry_manifest=entry_manifest,
        truncated=truncated,
        archive_opened=archive_opened,
        archive_error=archive_error,
    )
    risk_flags = ["provider-export-archive"]
    if total_uncompressed >= 10 * 1024 * 1024 * 1024:
        risk_flags.append("large-cloud-export-archive")
    if product_counts.get("gmail") or product_counts.get("icloud-mail") or product_counts.get("exchange"):
        risk_flags.append("contains-mail-export")
    if product_counts.get("location-history"):
        risk_flags.append("contains-location-export")
    if product_counts.get("teams"):
        risk_flags.append("contains-team-chat-export")

    return {
        "service": service,
        "event_type": "cloud-export-archive",
        "timestamp": "",
        "archive_entry_count": entry_count,
        "archive_json_entry_count": json_entry_count,
        "archive_csv_entry_count": csv_entry_count,
        "archive_total_uncompressed_size": total_uncompressed,
        "archive_total_compressed_size": total_compressed,
        "archive_manifest_truncated": truncated,
        "archive_entry_manifest_limit": CLOUD_ARCHIVE_ENTRY_LIMIT,
        "archive_embedded_parse_candidate_count": embedded_candidate_count,
        "archive_embedded_parse_entry_limit": CLOUD_ARCHIVE_PARSE_ENTRY_LIMIT,
        "archive_embedded_parse_truncated": embedded_candidate_count > CLOUD_ARCHIVE_PARSE_ENTRY_LIMIT,
        "archive_entry_time_basis": "zip-dos-local-time",
        "archive_entry_timezone": CLOUD_ZIP_DOS_TIMEZONE,
        "archive_error": archive_error,
        "product_counts": dict(sorted(product_counts.items())),
        "provider_counts": dict(sorted(provider_counts.items())),
        "suffix_counts": dict(sorted(suffix_counts.items())),
        "cloud_archive_manifest": archive_manifest,
        "cloud_archive_manifest_hash": archive_manifest["manifest_sha256"],
        "risk_flags": risk_flags,
        "validation_checks": {
            "archive_opened": archive_opened,
            "archive_entry_manifest_emitted": True,
            "has_required_field_candidate": archive_opened and entry_count > 0,
            "provider_export_schema_validated": False,
            "provider_scope_verified": False,
            "provider_known_answer_validated": False,
            "original_export_hash_verified": bool(source_hashes.get("sha256")),
            "timezone_semantics_verified": False,
            "json_entry_count": json_entry_count,
            "csv_entry_count": csv_entry_count,
            "product_family_count": len(product_counts),
        },
        "commercial_grade_blockers": cloud_blockers(service)
        + [
            "provider-selected-products-or-workload-scope-manifest-required",
            "split-archive-completeness-and-password-state-required",
            "provider-native-export-or-api-diff-required",
        ],
        "legal_warning": "Provider export archives may contain broad account, tenant, mail, file, and location data. Preserve the original archive hash and verify export scope before reporting.",
        "raw": {
            "archive_name": path.name,
            "entry_manifest_sample": entry_manifest,
            "entry_manifest_truncated": truncated,
        },
    }


def build_record(
    path: Path,
    *,
    artifact_type: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
) -> ArtifactRecord:
    resolved_source_path = str(path.resolve())
    detail_payload = dict(details)
    service = str(detail_payload.get("service") or "")
    gap_ids, family = cloud_gap_ids(service, artifact_type)
    detail_payload.setdefault(
        "cloud_provider_strategy_profile",
        cloud_provider_strategy_profile(
            family=family,
            service=service,
            artifact_type=artifact_type,
            details=detail_payload,
        ),
    )
    google_review_profile = google_takeout_review_profile(
        family=family,
        service=service,
        artifact_type=artifact_type,
        source_path=resolved_source_path,
        details=detail_payload,
    )
    if google_review_profile:
        detail_payload["google_takeout_review_profile"] = google_review_profile
        checks = dict(detail_payload.get("validation_checks") or {})
        checks.update(
            {
                "google_takeout_review_profile_emitted": True,
                "google_takeout_product_inferred": bool(google_review_profile.get("product_family")),
                "google_takeout_row_pivot_present": bool(google_review_profile.get("primary_pivot_present")),
            }
        )
        detail_payload["validation_checks"] = checks
    icloud_review_profile = icloud_export_review_profile(
        family=family,
        service=service,
        artifact_type=artifact_type,
        source_path=resolved_source_path,
        details=detail_payload,
    )
    if icloud_review_profile:
        detail_payload["icloud_export_review_profile"] = icloud_review_profile
        checks = dict(detail_payload.get("validation_checks") or {})
        checks.update(
            {
                "icloud_export_review_profile_emitted": True,
                "icloud_product_inferred": bool(icloud_review_profile.get("product_family")),
                "icloud_row_pivot_present": bool(icloud_review_profile.get("primary_pivot_present")),
            }
        )
        detail_payload["validation_checks"] = checks
    m365_review_profile = m365_export_review_profile(
        family=family,
        service=service,
        artifact_type=artifact_type,
        source_path=resolved_source_path,
        details=detail_payload,
    )
    if m365_review_profile:
        detail_payload["m365_export_review_profile"] = m365_review_profile
        checks = dict(detail_payload.get("validation_checks") or {})
        checks.update(
            {
                "m365_export_review_profile_emitted": True,
                "m365_workload_inferred": bool(m365_review_profile.get("workload_family")),
                "m365_row_pivot_present": bool(m365_review_profile.get("primary_pivot_present")),
            }
        )
        detail_payload["validation_checks"] = checks
    detail_payload["cloud_export_import_manifest"] = build_cloud_export_import_manifest(
        artifact_type=artifact_type,
        family=family,
        service=service,
        source_index=source_index,
        source_hashes=source_hashes,
        source_path=resolved_source_path,
        details=detail_payload,
    )
    detail_payload["cloud_export_import_manifest_hash"] = detail_payload["cloud_export_import_manifest"]["manifest_sha256"]
    if family == "google":
        detail_payload["google_takeout_parser_manifest"] = build_google_takeout_parser_manifest(
            artifact_type=artifact_type,
            service=service,
            source_index=source_index,
            source_hashes=source_hashes,
            source_path=resolved_source_path,
            details=detail_payload,
        )
        detail_payload["google_takeout_parser_manifest_hash"] = detail_payload["google_takeout_parser_manifest"][
            "manifest_sha256"
        ]
        detail_payload["google_takeout_report_grade_validation_plan"] = (
            build_google_takeout_report_grade_validation_plan(
                artifact_type=artifact_type,
                service=service,
                source_index=source_index,
                source_hashes=source_hashes,
                source_path=resolved_source_path,
                details=detail_payload,
            )
        )
        detail_payload["google_takeout_report_grade_validation_plan_hash"] = detail_payload[
            "google_takeout_report_grade_validation_plan"
        ]["manifest_sha256"]
        checks = dict(detail_payload.get("validation_checks") or {})
        checks.update(
            {
                "google_takeout_report_grade_validation_plan_emitted": True,
                "google_takeout_report_grade_ready_slots": detail_payload[
                    "google_takeout_report_grade_validation_plan"
                ].get("ready_slot_count", 0),
            }
        )
        detail_payload["validation_checks"] = checks
    if family == "apple-icloud":
        detail_payload["icloud_export_parser_manifest"] = build_icloud_export_parser_manifest(
            artifact_type=artifact_type,
            service=service,
            source_index=source_index,
            source_hashes=source_hashes,
            source_path=resolved_source_path,
            details=detail_payload,
        )
        detail_payload["icloud_export_parser_manifest_hash"] = detail_payload["icloud_export_parser_manifest"][
            "manifest_sha256"
        ]
        detail_payload["icloud_export_report_grade_validation_plan"] = (
            build_icloud_export_report_grade_validation_plan(
                artifact_type=artifact_type,
                service=service,
                source_index=source_index,
                source_hashes=source_hashes,
                source_path=resolved_source_path,
                details=detail_payload,
            )
        )
        detail_payload["icloud_export_report_grade_validation_plan_hash"] = detail_payload[
            "icloud_export_report_grade_validation_plan"
        ]["manifest_sha256"]
        checks = dict(detail_payload.get("validation_checks") or {})
        checks.update(
            {
                "icloud_export_report_grade_validation_plan_emitted": True,
                "icloud_export_report_grade_ready_slots": detail_payload[
                    "icloud_export_report_grade_validation_plan"
                ].get("ready_slot_count", 0),
            }
        )
        detail_payload["validation_checks"] = checks
    if family == "microsoft-365":
        detail_payload["m365_export_parser_manifest"] = build_m365_export_parser_manifest(
            artifact_type=artifact_type,
            service=service,
            source_index=source_index,
            source_hashes=source_hashes,
            source_path=resolved_source_path,
            details=detail_payload,
        )
        detail_payload["m365_export_parser_manifest_hash"] = detail_payload["m365_export_parser_manifest"][
            "manifest_sha256"
        ]
        detail_payload["m365_export_report_grade_validation_plan"] = (
            build_m365_export_report_grade_validation_plan(
                artifact_type=artifact_type,
                service=service,
                source_index=source_index,
                source_hashes=source_hashes,
                source_path=resolved_source_path,
                details=detail_payload,
            )
        )
        detail_payload["m365_export_report_grade_validation_plan_hash"] = detail_payload[
            "m365_export_report_grade_validation_plan"
        ]["manifest_sha256"]
        checks = dict(detail_payload.get("validation_checks") or {})
        checks.update(
            {
                "m365_export_report_grade_validation_plan_emitted": True,
                "m365_export_report_grade_ready_slots": detail_payload[
                    "m365_export_report_grade_validation_plan"
                ].get("ready_slot_count", 0),
            }
        )
        detail_payload["validation_checks"] = checks
    validation_checks = detail_payload.get("validation_checks")
    if not isinstance(validation_checks, Mapping):
        validation_checks = {}
    report_grade = cloud_report_grade_assessment(gap_ids, family, service)
    return ArtifactRecord(
        provider=CloudExportProvider.name,
        artifact_type=artifact_type,
        path=resolved_source_path,
        supported=True,
        details={
            "parser": "cloud-export",
            "parser_version": PARSER_VERSION,
            "source_path": resolved_source_path,
            "source_format": str(detail_payload.get("source_format") or ("zip" if artifact_type == "cloud-export-archive" else "json")),
            "source_index": source_index,
            "source_hashes": dict(source_hashes),
            "commercial_grade_ready": False,
            "commercial_gap_ids": gap_ids,
            "cloud_family": family,
            "cloud_validation_matrix": cloud_validation_matrix(validation_checks),
            "cloud_report_grade_assessment": report_grade,
            "commercial_uplift_evidence": cloud_commercial_uplift_evidence(
                gap_ids=gap_ids,
                family=family,
                service=service,
                artifact_type=artifact_type,
                source_index=source_index,
                source_hashes=source_hashes,
                validation_checks=validation_checks,
                issue_matrix=cloud_issue_matrix(family, artifact_type),
                report_grade=report_grade,
                details=detail_payload,
                source_path=resolved_source_path,
            ),
            "cloud_native_capabilities": dict(CLOUD_NATIVE_CAPABILITIES),
            "cloud_provider_profile": cloud_provider_profile(family, service),
            "cloud_issue_matrix": cloud_issue_matrix(family, artifact_type),
            "core_accuracy_gates": cloud_core_accuracy_gates(
                gap_ids=gap_ids,
                family=family,
                service=service,
                artifact_type=artifact_type,
                source_hashes=source_hashes,
                details=detail_payload,
                source_index=source_index,
                source_path=resolved_source_path,
            ),
            "forensic_review": cloud_forensic_review(
                gap_ids=gap_ids,
                family=family,
                service=service,
                artifact_type=artifact_type,
                report_grade=report_grade,
                details=detail_payload,
            ),
            "cloud_analyst_review_profile": cloud_analyst_review_profile(
                gap_ids=gap_ids,
                family=family,
                service=service,
                artifact_type=artifact_type,
                source_index=source_index,
                source_hashes=source_hashes,
                source_path=resolved_source_path,
                report_grade=report_grade,
                details=detail_payload,
            ),
            **detail_payload,
        },
    )


def load_json(path: Path) -> object | None:
    try:
        return load_json_bytes(path.read_bytes())
    except OSError:
        return None


def load_json_bytes(data: bytes) -> object | None:
    try:
        # WHY: PowerShell writes audit exports as UTF-16 or UTF-8 with a byte order mark; json.loads reads both from bytes.
        return json.loads(data)
    except (ValueError, RecursionError):
        return None


def load_csv_rows(path: Path, *, limit: int) -> list[Mapping[str, object]]:
    try:
        with path.open("rb") as stream:
            return read_csv_stream(stream, limit=limit)
    except OSError:
        return []


def read_csv_stream(stream: BinaryIO, *, limit: int) -> list[Mapping[str, object]]:
    _text, codec = detect_and_decode_text(stream.read(64 * 1024), final=False)
    stream.seek(0)
    text = io.TextIOWrapper(stream, encoding=codec, errors="replace", newline="")
    try:
        return read_csv_rows(text, limit=limit)
    finally:
        text.detach()


def load_csv_rows_bytes(data: bytes, *, limit: int) -> list[Mapping[str, object]]:
    return read_csv_rows(io.StringIO(detect_and_decode_text(data)[0], newline=""), limit=limit)


def read_csv_rows(stream: Iterable[str], *, limit: int) -> list[Mapping[str, object]]:
    # WHY: one AuditData cell of an M365 audit export can pass the csv module's default field limit of 131,072 bytes.
    csv.field_size_limit(max(csv.field_size_limit(), CLOUD_CSV_FIELD_LIMIT))
    rows: list[Mapping[str, object]] = []
    try:
        for index, row in enumerate(csv.DictReader(stream)):
            if index >= limit:
                break
            rows.append({str(key): value for key, value in row.items() if key is not None})
    except csv.Error:
        return rows
    return rows


CLOUD_HINT_WORD_RE = re.compile(r"[^0-9a-z]+")
CLOUD_MAIL_SENDER_KEYS = {"from", "sender", "senderemailaddress", "fromaddress", "senderaddress", "fromemail"}
CLOUD_MAIL_RECIPIENT_KEYS = {"to", "torecipients", "recipients", "cc", "bcc", "ccrecipients", "bccrecipients", "toaddress"}
CLOUD_MAIL_TIME_KEYS = {"date", "sentdatetime", "receiveddatetime", "senttime", "receivedtime", "internaldate"}
CLOUD_MAIL_ID_KEYS = {"messageid", "internetmessageid"}
CLOUD_MESSAGE_CONTAINER_KEYS = {"chatid", "channelid", "teamid", "conversationid", "threadts", "roomid"}
CLOUD_MESSAGE_TEXT_KEYS = {"messagetext", "body", "bodycontent", "text", "content"}
CLOUD_FILE_ID_KEYS = {
    "fileid",
    "weburl",
    "downloadurl",
    "mimetype",
    "driveitemid",
    "alternatelink",
    "parentreference",
    "webviewlink",
    "md5checksum",
}
CLOUD_FILE_NAME_KEYS = {"name", "filename", "title", "displayname"}
CLOUD_FILE_STATE_KEYS = {"id", "size", "modifiedtime", "createdtime", "lastmodifieddatetime", "createddatetime"}
CLOUD_AUDIT_OPERATION_KEYS = {"operation", "operations", "activity", "action", "activitydisplayname"}
CLOUD_AUDIT_TIME_KEYS = {"creationtime", "creationdate", "time", "timestamp", "createddatetime", "activitydatetime"}
CLOUD_AUDIT_ACTOR_KEYS = {"userid", "userids", "actor", "user", "userprincipalname", "initiatedby", "ipaddress", "clientip"}
M365_UAL_DETAIL_KEYS = {
    "auditdata",
    "recordtype",
    "workload",
    "clientip",
    "objectid",
    "resultstatus",
    "organizationid",
    "userkey",
    "recordid",
}
CLOUD_ACCOUNT_IDENTITY_KEYS = {"email", "emailaddress", "primaryemail", "appleid", "accountid", "accountemail"}
CLOUD_ACCOUNT_PROFILE_KEYS = {
    "name",
    "fullname",
    "displayname",
    "firstname",
    "lastname",
    "phone",
    "phonenumber",
    "created",
    "creationtime",
    "createdtime",
    "birthday",
}


def cloud_hint_words(source_hint: str) -> set[str]:
    return {word for word in CLOUD_HINT_WORD_RE.split(str(source_hint).lower()) if word}


def is_m365_unified_audit_row(keys: set[str]) -> bool:
    """Microsoft 365 unified audit log export record (self-describing schema)."""

    return bool(
        keys & {"creationtime", "creationdate"}
        and keys & {"operation", "operations"}
        and keys & {"userid", "userids"}
        and keys & M365_UAL_DETAIL_KEYS
    )


def detect_export_type(source_hint: str | Path, payload: object, *, family: str = "") -> str:
    """Classify a provider-export JSON payload by structural keys.

    ``family`` is the detected export-root family. Without one only
    self-describing audit-log schemas are accepted; generic keys such as
    ``name``/``message`` never classify a file on their own.
    """

    hint = str(source_hint).lower()
    words = cloud_hint_words(hint)
    if isinstance(payload, Mapping):
        locations = payload.get("locations")
        if family == "google" and isinstance(locations, list):
            sample = [item for item in locations[:5] if isinstance(item, Mapping)]
            if any({normalize_key(key) for key in item} & {"latitudee7", "timestampms", "timestamp"} for item in sample):
                return "google-location"
        rows = extract_list_or_single_rows(payload)
        if rows:
            row_type = detect_row_export_type(hint, rows[0], family=family)
            if row_type:
                return row_type
            if family == "google" and is_takeout_activity_rows(rows, words):
                return "google-activity"
        if family and is_cloud_account_payload(payload):
            return "cloud-account"
    if isinstance(payload, list) and payload and all(isinstance(item, Mapping) for item in payload[:5]):
        row_type = detect_row_export_type(hint, payload[0], family=family)
        if row_type:
            return row_type
        if family == "google" and is_takeout_activity_rows(payload, words):
            return "google-activity"
    return ""


def is_takeout_activity_rows(rows: Sequence[object], words: set[str]) -> bool:
    """Google My Activity rows: time + title + (products/header/titleUrl)."""

    for item in rows[:5]:
        if not isinstance(item, Mapping):
            continue
        keys = {normalize_key(key) for key in item}
        if "time" in keys and "title" in keys and keys & {"products", "header", "titleurl"}:
            return True
        if "activity" in words and keys & {"time", "timestamp"} and "title" in keys:
            return True
    return False


def is_cloud_account_payload(payload: Mapping[str, object]) -> bool:
    keys = {normalize_key(key) for key in payload}
    identity = keys & CLOUD_ACCOUNT_IDENTITY_KEYS
    if not identity or not keys & CLOUD_ACCOUNT_PROFILE_KEYS:
        return False
    if identity & {"appleid", "accountid"}:
        return True
    return any("@" in optional_text(value) for key, value in payload.items() if normalize_key(key) in identity)


def detect_row_export_type(source_hint: str, row: Mapping[str, object], *, family: str = "") -> str:
    keys = {normalize_key(key) for key in row}
    if is_iaas_audit_row(source_hint, keys, row):
        return "cloud-iaas-audit"
    if is_m365_unified_audit_row(keys):
        return "cloud-audit"
    if not family:
        return ""
    words = cloud_hint_words(source_hint)
    has_subject = "subject" in keys
    sender = keys & CLOUD_MAIL_SENDER_KEYS
    recipients = keys & CLOUD_MAIL_RECIPIENT_KEYS
    if (has_subject and (sender or recipients) and (keys & CLOUD_MAIL_TIME_KEYS or keys & CLOUD_MAIL_ID_KEYS or (sender and recipients))) or (
        keys & CLOUD_MAIL_ID_KEYS and (has_subject or sender)
    ):
        return "cloud-mail"
    if has_subject and words & {"mail", "gmail", "mailbox", "exchange"}:
        return "cloud-mail"
    if (keys & CLOUD_MESSAGE_CONTAINER_KEYS and keys & CLOUD_MESSAGE_TEXT_KEYS) or keys & {"messagetext", "bodycontent"}:
        return "cloud-message"
    if family == "collaboration-saas" and "ts" in keys and "text" in keys and keys & {"user", "userprofile", "botid"}:
        return "cloud-message"
    name_keys = keys & CLOUD_FILE_NAME_KEYS
    if name_keys and keys & CLOUD_FILE_ID_KEYS:
        return "cloud-file"
    if name_keys and keys & CLOUD_FILE_STATE_KEYS and words & {"drive", "onedrive", "photos", "sharepoint", "files"}:
        return "cloud-file"
    if keys & CLOUD_AUDIT_OPERATION_KEYS and keys & CLOUD_AUDIT_TIME_KEYS and keys & CLOUD_AUDIT_ACTOR_KEYS:
        return "cloud-audit"
    return ""


def extract_google_location_rows(payload: object) -> list[Mapping[str, object]]:
    if isinstance(payload, Mapping) and isinstance(payload.get("locations"), list):
        return [item for item in payload["locations"] if isinstance(item, Mapping)]
    return []


def extract_list_or_single_rows(payload: object) -> list[Mapping[str, object]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, Mapping)]
    if isinstance(payload, Mapping):
        for key in ("messages", "mail", "files", "items", "events", "auditRecords", "records", "Records", "value"):
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, Mapping)]
        return [payload]
    return []


def extract_mbox_message_rows(data: bytes) -> tuple[list[Mapping[str, object]], bool]:
    """Rows of the first ``CLOUD_ARCHIVE_MBOX_MESSAGE_LIMIT`` messages, and whether the mailbox holds more."""
    rows: list[Mapping[str, object]] = []
    chunks = re.split(rb"\n(?=From [^\n]+\n)", data)
    for chunk in chunks[:CLOUD_ARCHIVE_MBOX_MESSAGE_LIMIT]:
        if chunk.startswith(b"From "):
            chunk = chunk.split(b"\n", 1)[1] if b"\n" in chunk else b""
        if not chunk.strip():
            continue
        message = email.message_from_bytes(chunk, policy=MAIL_POLICY)
        rows.append(
            {
                "subject": optional_text(message.get("subject", "")),
                "from": optional_text(message.get("from", "")),
                "to": optional_text(message.get("to", "")),
                "date": optional_text(message.get("date", "")),
                "messageId": optional_text(message.get("message-id", "")),
                "inReplyTo": optional_text(message.get("in-reply-to", "")),
                "references": optional_text(message.get("references", "")),
                "gmailThreadProfile": gmail_thread_profile(message),
                "body": extract_email_text_body(message),
                "attachmentCount": count_email_attachments(message),
            }
        )
    return rows, len(chunks) > CLOUD_ARCHIVE_MBOX_MESSAGE_LIMIT


def extract_email_text_body(message: email.message.Message) -> str:
    if message.is_multipart():
        for part in message.walk():
            content_disposition = str(part.get("content-disposition", "")).lower()
            if "attachment" in content_disposition:
                continue
            if part.get_content_type() != "text/plain":
                continue
            return mail_part_text(part)
        return ""
    return mail_part_text(message) if message.get_content_maintype() == "text" else ""


def count_email_attachments(message: email.message.Message) -> int:
    count = 0
    for part in message.walk():
        content_disposition = str(part.get("content-disposition", "")).lower()
        filename = part.get_filename()
        if "attachment" in content_disposition or filename:
            count += 1
    return count


def gmail_thread_profile(message: email.message.Message) -> dict[str, object]:
    message_id = optional_text(message.get("message-id", ""))
    in_reply_to = optional_text(message.get("in-reply-to", ""))
    references = parse_message_references(optional_text(message.get("references", "")))
    thread_root_id = references[0] if references else in_reply_to or message_id
    normalized_subject = normalize_mail_thread_subject(optional_text(message.get("subject", "")))
    return {
        "profile_version": "gmail-takeout-thread-profile-v1",
        "message_id": message_id,
        "thread_root_id": thread_root_id,
        "thread_parent_id": in_reply_to,
        "reference_count": len(references),
        "references": references[:10],
        "normalized_subject": normalized_subject,
        "thread_link_status": "reply-linked" if in_reply_to or references else "single-message-or-root",
        "thread_validation_status": "provider-export-or-known-answer-required",
        "required_before_report": [
            "compare thread_root_id and references against Gmail native export or provider API where available",
            "validate duplicate suppression and timezone semantics before reporting a complete conversation",
        ],
    }


def parse_message_references(value: str) -> list[str]:
    return re.findall(r"<[^>\s]+>", value or "")


def normalize_mail_thread_subject(subject: str) -> str:
    text = optional_text(subject)
    while True:
        next_text = re.sub(r"^\s*(?:re|fw|fwd)\s*:\s*", "", text, flags=re.IGNORECASE)
        if next_text == text:
            return next_text.strip()
        text = next_text


def normalize_google_location(row: Mapping[str, object]) -> dict[str, object]:
    latitude = e7_to_decimal(first_value(row, ("latitudeE7", "latitude_e7")))
    longitude = e7_to_decimal(first_value(row, ("longitudeE7", "longitude_e7")))
    timestamp = normalize_timestamp(row.get("timestamp") or row.get("timestampMs") or row.get("time"))
    accuracy = optional_text(row.get("accuracy") or row.get("accuracyMeters"))
    return {
        "service": "google-takeout",
        "event_type": "location",
        "timestamp": timestamp,
        "latitude": latitude,
        "longitude": longitude,
        "accuracy_meters": accuracy,
        "source": optional_text(row.get("source") or row.get("deviceTag")),
        "risk_flags": ["precise-location"] if latitude is not None and longitude is not None else [],
        "validation_checks": cloud_validation_checks(row, required=("timestamp", "timestampMs", "latitudeE7", "longitudeE7")),
        "commercial_grade_blockers": cloud_blockers("google-location"),
        "raw": dict(row),
    }


def normalize_activity(row: Mapping[str, object]) -> dict[str, object]:
    title = optional_text(row.get("title"))
    products = normalize_products(row.get("products"))
    details = row.get("details") if isinstance(row.get("details"), list) else []
    timestamp = normalize_timestamp(row.get("time") or row.get("timestamp") or row.get("timestampMs"))
    risk_flags = []
    lowered = " ".join([title, " ".join(products)]).lower()
    if any(token in lowered for token in ("search", "chrome", "youtube", "maps")):
        risk_flags.append("user-activity")
    if any(token in lowered for token in ("login", "password", "security")):
        risk_flags.append("security-related")
    return {
        "service": "google-takeout",
        "event_type": "activity",
        "timestamp": timestamp,
        "title": title,
        "products": products,
        "details": details,
        "risk_flags": risk_flags,
        "validation_checks": cloud_validation_checks(row, required=("time", "timestamp", "title")),
        "commercial_grade_blockers": cloud_blockers("google-activity"),
        "raw": dict(row),
    }


def normalize_account(payload: Mapping[str, object], *, source_path: str) -> dict[str, object]:
    email = optional_text(payload.get("email") or payload.get("Email") or payload.get("account"))
    name = optional_text(payload.get("name") or payload.get("full_name") or payload.get("Full Name"))
    created = normalize_timestamp(payload.get("created") or payload.get("creation_time") or payload.get("Created"))
    service = "apple-export" if "apple" in source_path.lower() else "cloud-export"
    return {
        "service": service,
        "event_type": "account",
        "timestamp": created,
        "account_email": email,
        "account_name": name,
        "field_count": len(payload),
        "risk_flags": ["account-profile"] if email or name else [],
        "validation_checks": cloud_validation_checks(payload, required=("email", "account", "name")),
        "commercial_grade_blockers": cloud_blockers(service),
        "legal_warning": "Cloud account exports may contain personal or privileged data. Verify authorization, export scope, and provider timestamp semantics.",
        "raw": dict(payload),
    }


def normalize_cloud_mail(row: Mapping[str, object], *, source_path: str) -> dict[str, object]:
    subject = optional_text(first_value(row, ("subject", "Subject", "title")))
    body = optional_text(first_value(row, ("body", "snippet", "text", "plainText", "bodyPreview")))
    thread_profile = row.get("gmailThreadProfile") if isinstance(row.get("gmailThreadProfile"), Mapping) else {}
    archive_fields = {
        key: row[key]
        for key in (
            "source_format",
            "archive_entry_name",
            "archive_entry_index",
            "archive_entry_crc32",
            "archive_entry_size",
            "archive_entry_modified_at",
            "archive_message_index",
        )
        if key in row
    }
    validation_checks = cloud_validation_checks(row, required=("subject", "from", "date", "receivedDateTime"))
    if thread_profile:
        validation_checks.update(
            {
                "gmail_thread_profile_emitted": True,
                "gmail_thread_root_present": bool(thread_profile.get("thread_root_id")),
                "gmail_thread_subject_normalized": bool(thread_profile.get("normalized_subject")),
            }
        )
    if archive_fields:
        validation_checks.update(
            {
                "archive_embedded_row": True,
                "archive_entry_name_present": bool(archive_fields.get("archive_entry_name")),
                "archive_entry_crc32_present": bool(archive_fields.get("archive_entry_crc32")),
                "bounded_archive_entry_parse": True,
            }
        )
    return {
        "service": service_from_path(source_path, default="gmail-takeout" if "takeout" in source_path.lower() else "cloud-mail"),
        "event_type": "mail",
        "timestamp": normalize_timestamp(first_value(row, ("date", "time", "timestamp", "createdDateTime", "receivedDateTime", "sentDateTime"))),
        "subject": subject,
        "from": optional_text(first_value(row, ("from", "sender", "senderEmailAddress"))),
        "to": optional_text(first_value(row, ("to", "recipients", "toRecipients"))),
        "message_id": optional_text(first_value(row, ("messageId", "messageid", "id", "internetMessageId"))),
        "thread_root_id": optional_text(thread_profile.get("thread_root_id")),
        "thread_parent_id": optional_text(thread_profile.get("thread_parent_id")),
        "normalized_thread_subject": optional_text(thread_profile.get("normalized_subject")),
        "gmail_thread_profile": dict(thread_profile),
        "body_preview": body[:1000],
        "body_sha256": sha256_text(body) if body else "",
        "attachment_count": optional_text(first_value(row, ("attachmentCount", "attachments", "hasAttachments"))),
        "risk_flags": cloud_text_risk_flags(subject, body) + (["provider-archive-embedded-mail"] if archive_fields else []),
        "validation_checks": validation_checks,
        "commercial_grade_blockers": cloud_blockers("cloud-mail"),
        **archive_fields,
        "raw": dict(row),
    }


def m365_file_permission_review_profile(row: Mapping[str, object]) -> dict[str, object]:
    permissions = sequence_value(
        row,
        (
            "permissions",
            "permission",
            "sharedWith",
            "grantedToIdentities",
            "grantedToIdentitiesV2",
            "sharingPermissions",
        ),
    )
    roles: list[str] = []
    principal_hashes: list[str] = []
    sharing_link_hashes: list[str] = []
    for item in permissions:
        if not isinstance(item, Mapping):
            principal = optional_text(item)
            if principal:
                principal_hashes.append(sha256_text(principal))
            continue
        role_value = first_value(item, ("roles", "role", "permission", "access"))
        role_items = role_value if isinstance(role_value, list) else [role_value]
        roles.extend(optional_text(role) for role in role_items if optional_text(role))
        link_value = first_value(item, ("link", "sharingLink", "webUrl", "url", "linkUrl"))
        if isinstance(link_value, Mapping):
            link_value = first_value(link_value, ("webUrl", "url", "scope", "type"))
        if optional_text(link_value):
            sharing_link_hashes.append(sha256_text(optional_text(link_value)))
        granted_value = first_value(
            item,
            (
                "grantedTo",
                "grantedToV2",
                "grantedToIdentities",
                "grantedToIdentitiesV2",
                "user",
                "group",
                "siteUser",
                "invitation",
            ),
        )
        granted_items = granted_value if isinstance(granted_value, list) else [granted_value]
        for granted_item in granted_items:
            principal = normalize_cloud_actor(granted_item)
            if principal:
                principal_hashes.append(sha256_text(principal))
    return {
        "profile_version": "m365-file-permission-review-profile-v1",
        "permission_count": len(permissions),
        "permission_roles": sorted(set(roles))[:20],
        "permission_principal_sha256": sorted(set(principal_hashes))[:50],
        "sharing_link_count": len(sharing_link_hashes),
        "sharing_link_sha256": sorted(set(sharing_link_hashes))[:20],
        "permission_source_fields": [
            key
            for key in (
                "permissions",
                "permission",
                "sharedWith",
                "grantedToIdentities",
                "grantedToIdentitiesV2",
                "sharingPermissions",
            )
            if first_value(row, (key,))
        ],
        "metadata_collapsed_by_default": True,
        "commercial_blockers": [
            "sharepoint-permission-graph-provider-diff-required",
            "sharing-link-expiration-and-scope-validation-required",
        ],
    }


def m365_file_state_review_profile(row: Mapping[str, object]) -> dict[str, object]:
    versions = sequence_value(row, ("versions", "versionHistory", "driveItemVersions"))
    deleted_value = first_value(row, ("deletedDateTime", "deletedAt", "deleted", "recycleBinDeletedDateTime"))
    version_id = optional_text(first_value(row, ("versionId", "eTag", "cTag", "listItemUniqueId")))
    if not version_id:
        version_id = optional_text(nested_value(row, ("sharepointIds", "listItemUniqueId")))
    deleted_status = "deleted-hint-present" if deleted_value else "not-observed"
    deleted_at = ""
    if isinstance(deleted_value, Mapping):
        deleted_at = normalize_timestamp(first_value(deleted_value, ("dateTime", "deletedDateTime", "time")))
    elif deleted_value not in (None, "", False):
        deleted_at = normalize_timestamp(deleted_value)
    return {
        "profile_version": "m365-file-state-review-profile-v1",
        "version_id": version_id,
        "version_count": len(versions),
        "deleted_status": deleted_status,
        "deleted_at": deleted_at,
        "retention_label": optional_text(first_value(row, ("retentionLabel", "complianceTag", "sensitivityLabel"))),
        "state_source_fields": [
            key
            for key in (
                "versions",
                "versionHistory",
                "driveItemVersions",
                "versionId",
                "eTag",
                "cTag",
                "deletedDateTime",
                "deleted",
                "retentionLabel",
                "complianceTag",
            )
            if first_value(row, (key,))
        ],
        "metadata_collapsed_by_default": True,
        "commercial_blockers": [
            "sharepoint-version-history-provider-diff-required",
            "deleted-recycle-bin-retention-state-validation-required",
        ],
    }


def normalize_cloud_file(row: Mapping[str, object], *, source_path: str) -> dict[str, object]:
    name = optional_text(first_value(row, ("name", "fileName", "filename", "title", "displayName")))
    url = optional_text(first_value(row, ("url", "webUrl", "downloadUrl", "alternateLink")))
    service = service_from_path(source_path, default="cloud-files")
    is_m365_file = service in {"microsoft-onedrive", "sharepoint", "microsoft-365"} or any(
        token in source_path.lower() for token in ("onedrive", "sharepoint", "microsoft 365", "m365")
    )
    permission_profile = m365_file_permission_review_profile(row)
    state_profile = m365_file_state_review_profile(row)
    validation_checks = cloud_validation_checks(row, required=("name", "fileName", "id", "webUrl"))
    validation_checks.update(
        {
            "m365_file_permission_review_profile_emitted": is_m365_file,
            "m365_permission_pivot_present": is_m365_file and bool(permission_profile.get("permission_count")),
            "m365_file_state_review_profile_emitted": is_m365_file,
            "m365_version_or_deleted_state_pivot_present": is_m365_file
            and bool(state_profile.get("version_id") or state_profile.get("version_count") or state_profile.get("deleted_at")),
        }
    )
    m365_file_fields = (
        {
            "permission_count": int(permission_profile.get("permission_count") or 0),
            "permission_roles": list(permission_profile.get("permission_roles") or []),
            "sharing_link_count": int(permission_profile.get("sharing_link_count") or 0),
            "version_id": optional_text(state_profile.get("version_id")),
            "version_count": int(state_profile.get("version_count") or 0),
            "deleted_status": optional_text(state_profile.get("deleted_status")),
            "deleted_at": optional_text(state_profile.get("deleted_at")),
            "retention_label": optional_text(state_profile.get("retention_label")),
            "m365_file_permission_review_profile": permission_profile,
            "m365_file_state_review_profile": state_profile,
        }
        if is_m365_file
        else {}
    )
    return {
        "service": service,
        "event_type": "file",
        "timestamp": normalize_timestamp(first_value(row, ("modifiedTime", "createdTime", "lastModifiedDateTime", "dateCreated", "time"))),
        "file_id": optional_text(first_value(row, ("id", "fileId", "docId"))),
        "file_name": name,
        "mime_type": optional_text(first_value(row, ("mimeType", "mime", "contentType"))),
        "size": optional_text(first_value(row, ("size", "fileSize", "quotaBytesUsed"))),
        "owner": normalize_cloud_actor(first_value(row, ("owner", "owners", "createdBy", "lastModifiedBy"))),
        "url": url,
        "url_sha256": sha256_text(url) if url else "",
        "risk_flags": cloud_file_risk_flags(name, url),
        "validation_checks": validation_checks,
        "commercial_grade_blockers": cloud_blockers("cloud-file"),
        **m365_file_fields,
        "raw": dict(row),
    }


def normalize_cloud_actor(value: object) -> str:
    """Return the most useful review label from Graph/Purview-style actor objects."""
    if isinstance(value, Mapping):
        user = value.get("user") if isinstance(value.get("user"), Mapping) else value
        email_value = first_value(
            user,
            (
                "userPrincipalName",
                "email",
                "mail",
                "address",
                "id",
                "displayName",
            ),
        )
        if email_value:
            return optional_text(email_value)
        application = value.get("application") if isinstance(value.get("application"), Mapping) else {}
        app_value = first_value(application, ("displayName", "id"))
        if app_value:
            return optional_text(app_value)
        return preview_json(value, limit=300)
    return optional_text(value)


def normalize_cloud_message_text(value: object) -> str:
    if isinstance(value, Mapping):
        content = first_value(value, ("content", "text", "plainText", "body"))
        if content:
            return optional_text(content)
        return preview_json(value)
    return optional_text(value)


def sequence_value(row: Mapping[str, object], keys: Iterable[str]) -> list[object]:
    value = first_value(row, keys)
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if value in (None, ""):
        return []
    return [value]


def teams_attachment_review_profile(row: Mapping[str, object]) -> dict[str, object]:
    attachments = sequence_value(row, ("attachments", "files", "hostedContents", "hostedContent", "attachments@odata.bind"))
    names: list[str] = []
    ids: list[str] = []
    url_hashes: list[str] = []
    content_type_counts: dict[str, int] = {}
    for item in attachments:
        if isinstance(item, Mapping):
            name = optional_text(first_value(item, ("name", "fileName", "filename", "displayName", "title")))
            attachment_id = optional_text(first_value(item, ("id", "attachmentId", "contentId")))
            content_url = optional_text(first_value(item, ("contentUrl", "url", "webUrl", "downloadUrl")))
            content_type = optional_text(first_value(item, ("contentType", "mimeType", "mediaType")))
        else:
            name = optional_text(item)
            attachment_id = ""
            content_url = optional_text(item) if optional_text(item).lower().startswith(("http://", "https://")) else ""
            content_type = ""
        if name:
            names.append(name)
        if attachment_id:
            ids.append(attachment_id)
        if content_url:
            url_hashes.append(sha256_text(content_url))
        if content_type:
            content_type_counts[content_type] = content_type_counts.get(content_type, 0) + 1
    return {
        "profile_version": "teams-attachment-review-profile-v1",
        "attachment_count": len(attachments),
        "attachment_names": names[:20],
        "attachment_ids": ids[:20],
        "attachment_content_url_sha256": url_hashes[:20],
        "content_type_counts": content_type_counts,
        "attachment_source_fields": [
            key
            for key in ("attachments", "files", "hostedContents", "hostedContent", "attachments@odata.bind")
            if first_value(row, (key,))
        ],
        "metadata_collapsed_by_default": True,
        "commercial_blockers": [
            "teams-attachment-file-content-export-required",
            "sharepoint-onedrive-file-permission-diff-required",
        ],
    }


def teams_reaction_review_profile(row: Mapping[str, object]) -> dict[str, object]:
    reactions = sequence_value(row, ("reactions", "reactionSummary", "likes"))
    types: list[str] = []
    actors: list[str] = []
    for item in reactions:
        if isinstance(item, Mapping):
            reaction_type = optional_text(first_value(item, ("reactionType", "type", "emoji", "name")))
            actor = normalize_cloud_actor(first_value(item, ("user", "actor", "from", "createdBy")))
        else:
            reaction_type = optional_text(item)
            actor = ""
        if reaction_type:
            types.append(reaction_type)
        if actor:
            actors.append(actor)
    return {
        "profile_version": "teams-reaction-review-profile-v1",
        "reaction_count": len(reactions),
        "reaction_types": sorted(set(types))[:20],
        "reaction_actor_count": len(set(actors)),
        "reaction_actor_sha256": [sha256_text(actor) for actor in sorted(set(actors))[:20]],
        "reaction_source_fields": [
            key for key in ("reactions", "reactionSummary", "likes") if first_value(row, (key,))
        ],
        "metadata_collapsed_by_default": True,
        "commercial_blockers": [
            "teams-reaction-provider-diff-required",
            "teams-reaction-actor-attribution-validation-required",
        ],
    }


def teams_message_review_profile(row: Mapping[str, object], *, source_path: str) -> dict[str, object]:
    last_modified = optional_text(first_value(row, ("lastModifiedDateTime", "modifiedDateTime", "editedDateTime")))
    deleted_at = optional_text(first_value(row, ("deletedDateTime", "deletedAt", "softDeletedDateTime")))
    return {
        "profile_version": "teams-message-review-profile-v1",
        "source_track": "m365-teams-export-row",
        "chat_id": optional_text(first_value(row, ("chatId", "chatid", "conversationId"))),
        "channel_id": optional_text(first_value(row, ("channelId", "channelid"))),
        "team_id": optional_text(first_value(row, ("teamId", "teamid"))),
        "message_id": optional_text(first_value(row, ("id", "messageId", "messageid"))),
        "reply_to_message_id": optional_text(
            first_value(row, ("replyToId", "replyToMessageId", "parentMessageId", "rootMessageId"))
        ),
        "importance": optional_text(first_value(row, ("importance", "priority"))),
        "edited_status": "edited-hint-present" if last_modified else "not-observed",
        "deleted_status": "deleted-hint-present" if deleted_at else "not-observed",
        "last_modified_at": normalize_timestamp(last_modified),
        "deleted_at": normalize_timestamp(deleted_at),
        "source_path_hints": {
            "teams_path": "teams" in source_path.lower(),
            "purview_or_ediscovery_path": "purview" in source_path.lower() or "ediscovery" in source_path.lower(),
        },
        "metadata_collapsed_by_default": True,
        "commercial_blockers": [
            "teams-exchange-compliance-record-reconciliation-required",
            "teams-edited-deleted-state-provider-diff-required",
        ],
    }


COLLABORATION_MESSAGE_SERVICES = {
    "slack",
    "discord",
    "dropbox",
    "box",
    "zoom",
    "notion",
    "atlassian",
    "github",
}


def is_collaboration_saas_message_service(service: str) -> bool:
    return service in COLLABORATION_MESSAGE_SERVICES


def collaboration_message_review_profile(
    row: Mapping[str, object],
    *,
    service: str,
    source_path: str,
) -> dict[str, object]:
    attachments = sequence_value(row, ("attachments", "files", "file", "media", "sharedFiles"))
    reactions = sequence_value(row, ("reactions", "reactionSummary", "likes", "emoji_reactions"))
    attachment_names: list[str] = []
    attachment_url_hashes: list[str] = []
    attachment_ids: list[str] = []
    for item in attachments:
        if isinstance(item, Mapping):
            name = optional_text(first_value(item, ("name", "fileName", "filename", "title", "displayName")))
            attachment_id = optional_text(first_value(item, ("id", "fileId", "file_id", "url_private")))
            url = optional_text(first_value(item, ("url", "url_private", "permalink", "downloadUrl", "webUrl")))
        else:
            name = optional_text(item)
            attachment_id = ""
            url = optional_text(item) if optional_text(item).lower().startswith(("http://", "https://")) else ""
        if name:
            attachment_names.append(name)
        if attachment_id:
            attachment_ids.append(attachment_id)
        if url:
            attachment_url_hashes.append(sha256_text(url))

    reaction_types: list[str] = []
    reaction_actors: list[str] = []
    for item in reactions:
        if isinstance(item, Mapping):
            reaction_type = optional_text(first_value(item, ("name", "type", "emoji", "reactionType")))
            users = sequence_value(item, ("users", "user", "actors", "actor"))
            for user in users:
                actor = normalize_cloud_actor(user)
                if actor:
                    reaction_actors.append(actor)
        else:
            reaction_type = optional_text(item)
        if reaction_type:
            reaction_types.append(reaction_type)

    edited_value = first_value(row, ("edited", "editedAt", "edited_at", "lastEdited", "lastModified", "updated"))
    deleted_value = first_value(row, ("deleted", "deletedAt", "deleted_at", "is_deleted", "isDeleted"))
    thread_root_id = optional_text(
        first_value(row, ("thread_ts", "threadId", "thread_id", "rootMessageId", "parentMessageId", "conversationId"))
    )
    parent_id = optional_text(first_value(row, ("parent_id", "parentId", "replyToId", "reply_to", "replyToMessageId")))
    pivots = {
        "workspace_id": optional_text(first_value(row, ("workspaceId", "workspace_id", "teamId", "team_id", "enterprise_id"))),
        "channel_id": optional_text(first_value(row, ("channelId", "channel_id", "channel", "roomId", "room_id"))),
        "thread_root_id": thread_root_id,
        "message_id": optional_text(first_value(row, ("id", "messageId", "message_id", "client_msg_id", "ts", "event_ts"))),
        "attachment_count": str(len(attachments)) if attachments else "",
        "reaction_count": str(len(reactions)) if reactions else "",
    }
    expected_pivots = ["workspace_id", "channel_id", "thread_root_id", "message_id", "attachment_count", "reaction_count"]
    present_pivots = [key for key in expected_pivots if optional_text(pivots.get(key))]
    return {
        "profile_version": "collaboration-message-review-profile-v1",
        "source_track": "collaboration-saas-export-row",
        "service": service,
        "workspace_id": pivots["workspace_id"],
        "channel_id": pivots["channel_id"],
        "thread_root_id": thread_root_id,
        "parent_message_id": parent_id,
        "message_id": pivots["message_id"],
        "expected_primary_pivots": expected_pivots,
        "present_primary_pivots": present_pivots,
        "primary_pivot_present": bool(present_pivots),
        "review_display_mode": "collaboration-thread-row-with-metadata-collapsed",
        "edited_status": "edited-hint-present" if edited_value not in (None, "", False) else "not-observed",
        "deleted_status": "deleted-hint-present" if deleted_value not in (None, "", False) else "not-observed",
        "attachment_count": len(attachments),
        "attachment_names": attachment_names[:20],
        "attachment_ids": attachment_ids[:20],
        "attachment_url_sha256": attachment_url_hashes[:20],
        "reaction_count": len(reactions),
        "reaction_types": sorted(set(reaction_types))[:20],
        "reaction_actor_count": len(set(reaction_actors)),
        "reaction_actor_sha256": [sha256_text(actor) for actor in sorted(set(reaction_actors))[:20]],
        "source_path_hints": {
            "slack_path": "slack" in source_path.lower(),
            "discord_path": "discord" in source_path.lower(),
            "collaboration_export_path": any(
                token in source_path.lower()
                for token in ("slack", "discord", "dropbox", "box", "zoom", "notion", "atlassian", "github")
            ),
        },
        "metadata_collapsed_by_default": True,
        "commercial_blockers": [
            "workspace-export-scope-validation-required",
            "thread-reaction-edit-delete-provider-diff-required",
            "file-sharing-version-state-provider-diff-required",
            "known-answer-collaboration-export-corpus-required",
        ],
    }


def normalize_cloud_message(row: Mapping[str, object], *, source_path: str) -> dict[str, object]:
    text = normalize_cloud_message_text(first_value(row, ("messageText", "messagetext", "body", "bodyContent", "content", "text")))
    service = service_from_path(source_path, default="microsoft-teams" if "teams" in source_path.lower() else "cloud-message")
    is_microsoft_teams = service == "microsoft-teams"
    is_collaboration_saas = is_collaboration_saas_message_service(service)
    attachment_profile = teams_attachment_review_profile(row)
    reaction_profile = teams_reaction_review_profile(row)
    message_profile = teams_message_review_profile(row, source_path=source_path)
    collaboration_profile = collaboration_message_review_profile(row, service=service, source_path=source_path)
    archive_fields = {
        key: row[key]
        for key in (
            "source_format",
            "archive_entry_name",
            "archive_entry_index",
            "archive_entry_crc32",
            "archive_entry_size",
            "archive_entry_modified_at",
            "archive_json_row_index",
            "archive_csv_row_index",
        )
        if key in row
    }
    validation_checks = cloud_validation_checks(row, required=("createdDateTime", "messageText", "body", "id"))
    validation_checks.update(
        {
            "teams_message_review_profile_emitted": is_microsoft_teams,
            "teams_reply_pivot_present": is_microsoft_teams and bool(message_profile.get("reply_to_message_id")),
            "teams_attachment_inventory_emitted": is_microsoft_teams and bool(attachment_profile.get("attachment_count")),
            "teams_reaction_inventory_emitted": is_microsoft_teams and bool(reaction_profile.get("reaction_count")),
            "collaboration_message_review_profile_emitted": is_collaboration_saas,
            "collaboration_thread_or_channel_pivot_present": is_collaboration_saas
            and bool(collaboration_profile.get("thread_root_id") or collaboration_profile.get("channel_id")),
            "collaboration_attachment_inventory_emitted": is_collaboration_saas
            and bool(collaboration_profile.get("attachment_count")),
            "collaboration_reaction_inventory_emitted": is_collaboration_saas
            and bool(collaboration_profile.get("reaction_count")),
        }
    )
    if archive_fields:
        validation_checks.update(
            {
                "archive_embedded_row": True,
                "archive_entry_name_present": bool(archive_fields.get("archive_entry_name")),
                "bounded_archive_entry_parse": True,
            }
        )
    teams_fields = (
        {
            "reply_to_message_id": optional_text(message_profile.get("reply_to_message_id")),
            "attachment_count": int(attachment_profile.get("attachment_count") or 0),
            "attachment_names": list(attachment_profile.get("attachment_names") or []),
            "attachment_content_url_sha256": list(attachment_profile.get("attachment_content_url_sha256") or []),
            "reaction_count": int(reaction_profile.get("reaction_count") or 0),
            "reaction_types": list(reaction_profile.get("reaction_types") or []),
            "teams_message_review_profile": message_profile,
            "teams_attachment_review_profile": attachment_profile,
            "teams_reaction_review_profile": reaction_profile,
        }
        if is_microsoft_teams
        else {}
    )
    collaboration_fields = (
        {
            "thread_root_id": optional_text(collaboration_profile.get("thread_root_id")),
            "reply_to_message_id": optional_text(collaboration_profile.get("parent_message_id")),
            "attachment_count": int(collaboration_profile.get("attachment_count") or 0),
            "attachment_names": list(collaboration_profile.get("attachment_names") or []),
            "attachment_content_url_sha256": list(collaboration_profile.get("attachment_url_sha256") or []),
            "reaction_count": int(collaboration_profile.get("reaction_count") or 0),
            "reaction_types": list(collaboration_profile.get("reaction_types") or []),
            "collaboration_message_review_profile": collaboration_profile,
        }
        if is_collaboration_saas
        else {}
    )
    return {
        "service": service,
        "event_type": "message",
        "timestamp": normalize_timestamp(
            # WHY: Slack export rows carry their timestamp only as "ts" (epoch seconds with a six-digit fraction).
            first_value(row, ("createdDateTime", "lastModifiedDateTime", "time", "timestamp", "date", "ts", "event_ts"))
        ),
        "team_id": optional_text(first_value(row, ("teamId", "teamid", "team_id"))),
        "channel_id": optional_text(first_value(row, ("channelId", "channelid", "channel_id", "channel", "roomId", "room_id"))),
        "chat_id": optional_text(first_value(row, ("chatId", "chatid", "conversationId"))),
        "message_id": optional_text(first_value(row, ("id", "messageId", "messageid", "message_id", "client_msg_id", "ts", "event_ts"))),
        "sender": normalize_cloud_actor(first_value(row, ("from", "sender", "user", "actor"))),
        "message_text_preview": text[:1000],
        "message_text_sha256": sha256_text(text) if text else "",
        **teams_fields,
        **collaboration_fields,
        "risk_flags": ["cloud-message"] + cloud_text_risk_flags("", text),
        "validation_checks": validation_checks,
        "commercial_grade_blockers": cloud_blockers("cloud-message"),
        **archive_fields,
        "raw": dict(row),
    }


def normalize_cloud_audit(row: Mapping[str, object], *, source_path: str) -> dict[str, object]:
    operation = optional_text(first_value(row, ("operation", "activity", "eventName", "action", "Operation", "operations")))
    service = service_from_path(
        source_path,
        default="microsoft-365-audit" if "microsoft" in source_path.lower() or "m365" in source_path.lower() else "cloud-audit",
    )
    if is_m365_unified_audit_row({normalize_key(key) for key in row}) and not service.startswith("microsoft"):
        service = "microsoft-365-audit"
    return {
        "service": service,
        "event_type": "audit",
        "timestamp": normalize_timestamp(
            first_value(row, ("creationTime", "createdDateTime", "time", "timestamp", "date", "creationDate"))
        ),
        "operation": operation,
        "actor": optional_text(first_value(row, ("actor", "userId", "user", "userPrincipalName", "Actor", "userIds"))),
        "ip_address": optional_text(first_value(row, ("ipAddress", "clientIP", "clientIp", "ClientIP"))),
        "user_agent": optional_text(first_value(row, ("userAgent", "UserAgent"))),
        "object_id": optional_text(first_value(row, ("objectId", "itemName", "target", "resource"))),
        "risk_flags": cloud_audit_risk_flags(operation, row),
        "validation_checks": cloud_validation_checks(
            row,
            required=("operation", "operations", "activity", "creationTime", "creationDate", "actor", "userId", "userIds"),
        ),
        "commercial_grade_blockers": cloud_blockers("cloud-audit"),
        "raw": dict(row),
    }


def normalize_cloud_iaas_audit(row: Mapping[str, object], *, source_path: str) -> dict[str, object]:
    provider = infer_iaas_provider(source_path, row)
    operation = optional_text(
        first_value(row, ("eventName", "operationName", "methodName", "protoPayload.methodName", "action", "operation"))
        or nested_value(row, ("protoPayload", "methodName"))
    )
    principal = optional_text(
        nested_value(row, ("userIdentity", "arn"))
        or nested_value(row, ("userIdentity", "principalId"))
        or nested_value(row, ("protoPayload", "authenticationInfo", "principalEmail"))
        or first_value(row, ("caller", "callerIpAddress", "identity", "principal", "user", "actor"))
    )
    ip_address = optional_text(
        first_value(row, ("sourceIPAddress", "callerIpAddress", "ipAddress", "clientIP", "clientIp"))
        or nested_value(row, ("protoPayload", "requestMetadata", "callerIp"))
    )
    resource_id = optional_text(
        first_value(row, ("resourceId", "resourceName", "resource", "objectId"))
        or nested_value(row, ("resource", "labels", "project_id"))
        or nested_value(row, ("responseElements", "instancesSet"))
    )
    return {
        "service": provider,
        "event_type": "iaas-audit",
        "timestamp": normalize_timestamp(
            first_value(row, ("eventTime", "time", "timestamp", "creationTime", "eventTimestamp"))
            or nested_value(row, ("protoPayload", "metadata", "eventTimestamp"))
        ),
        "operation": operation,
        "principal": principal,
        "actor": principal,
        "ip_address": ip_address,
        "region": optional_text(first_value(row, ("awsRegion", "region", "location"))),
        "event_source": optional_text(first_value(row, ("eventSource", "category", "serviceName"))),
        "account_id": optional_text(
            first_value(row, ("recipientAccountId", "accountId", "subscriptionId"))
            or nested_value(row, ("userIdentity", "accountId"))
            or nested_value(row, ("resource", "labels", "project_id"))
        ),
        "resource_id": resource_id,
        "request_parameters_preview": preview_json(
            first_value(row, ("requestParameters", "authorization", "properties"))
            or nested_value(row, ("protoPayload", "request"))
        ),
        "response_preview": preview_json(
            first_value(row, ("responseElements", "status", "properties"))
            or nested_value(row, ("protoPayload", "response"))
        ),
        "risk_flags": cloud_iaas_risk_flags(provider, operation, row),
        "validation_checks": {
            **cloud_validation_checks(row, required=("eventName", "operationName", "methodName", "eventTime", "time")),
            "iaas_provider_inferred": bool(provider),
            "provider_scope_verified": False,
            "provider_known_answer_validated": False,
        },
        "commercial_grade_blockers": [
            "provider-audit-export-scope-not-verified",
            "organization-subscription-project-scope-not-attached",
            "provider-native-console-or-siem-diff-required",
            "retention-log-integrity-chain-not-validated",
        ],
        "raw": dict(row),
    }


def is_iaas_audit_row(source_hint: str, keys: set[str], row: Mapping[str, object]) -> bool:
    """IaaS audit records are identified by their own schema, never by path tokens."""

    del source_hint  # path tokens ("aws", "azure", ...) are not evidence of a schema
    if {"eventsource", "eventname", "eventtime"} <= keys:
        return True
    if "operationname" in keys and keys & {"resourceid", "subscriptionid", "calleripaddress", "caller"} and keys & {
        "time",
        "eventtimestamp",
        "submissiontimestamp",
    }:
        return True
    proto = row.get("protoPayload") if isinstance(row.get("protoPayload"), Mapping) else None
    if proto is None:
        proto = next((value for key, value in row.items() if normalize_key(key) == "protopayload"), None)
    if isinstance(proto, Mapping) and proto.get("methodName") and proto.get("serviceName"):
        return True
    return False


def infer_iaas_provider(source_path: str, row: Mapping[str, object]) -> str:
    keys = {normalize_key(key) for key in row}
    if keys.intersection({"eventsource", "awsregion", "recipientaccountid"}):
        return "aws-cloudtrail"
    if "operationname" in keys:
        return "azure-activity-log"
    if nested_value(row, ("protoPayload", "methodName")):
        return "gcp-audit-log"
    lowered = source_path.lower().replace("_", "-")
    if "cloudtrail" in lowered:
        return "aws-cloudtrail"
    return "iaas-cloud-audit"


def nested_value(row: Mapping[str, object], path: Sequence[str]) -> object:
    current: object = row
    for key in path:
        if not isinstance(current, Mapping):
            return ""
        if key in current:
            current = current[key]
            continue
        normalized_key = normalize_key(key)
        match = next((value for candidate, value in current.items() if normalize_key(candidate) == normalized_key), "")
        current = match
    return current


def preview_json(value: object, *, limit: int = 1000) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        return value[:limit]
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)[:limit]
    except TypeError:
        return str(value)[:limit]


def cloud_iaas_risk_flags(provider: str, operation: str, row: Mapping[str, object]) -> list[str]:
    lowered_operation = operation.lower()
    lowered_row = json.dumps(row, ensure_ascii=False, default=str).lower()
    flags = ["iaas-audit-row"]
    if any(term in lowered_operation for term in ("delete", "disable", "detach", "revoke", "remove")):
        flags.append("destructive-cloud-action")
    if any(term in lowered_operation for term in ("createaccesskey", "putuserpolicy", "assumerole", "setiampolicy")):
        flags.append("identity-privilege-action")
    if any(term in lowered_row for term in ("accessdenied", "unauthorized", "denied")):
        flags.append("failed-or-denied-cloud-action")
    if provider == "aws-cloudtrail" and "root" in lowered_row:
        flags.append("aws-root-identity-reference")
    return flags


def first_value(row: Mapping[str, object], keys: Iterable[str]) -> object:
    normalized = {normalize_key(key): value for key, value in row.items()}
    for key in keys:
        for candidate in (key, normalize_key(key)):
            if candidate in row and row[candidate] not in (None, ""):
                return row[candidate]
            if candidate in normalized and normalized[candidate] not in (None, ""):
                return normalized[candidate]
    return ""


def infer_cloud_archive_product(name: str) -> str:
    lowered = name.lower().replace("\\", "/")
    if "gmail" in lowered or "/mail/" in lowered or lowered.endswith(".mbox"):
        return "gmail"
    if "location history" in lowered or "semantic location" in lowered or "records.json" in lowered:
        return "location-history"
    if "my activity" in lowered or "/activity/" in lowered:
        return "my-activity"
    if "google photos" in lowered or "/photos/" in lowered:
        return "photos"
    if "/drive/" in lowered or "my drive" in lowered or "google drive" in lowered:
        return "drive"
    if "teams" in lowered or "team chat" in lowered:
        return "teams"
    if "onedrive" in lowered:
        return "onedrive"
    if "sharepoint" in lowered:
        return "sharepoint"
    if "exchange" in lowered or "purview" in lowered or "ediscovery" in lowered:
        return "exchange"
    if "audit" in lowered or "unified audit" in lowered:
        return "m365-audit"
    if "icloud" in lowered and ("photo" in lowered or "album" in lowered):
        return "icloud-photos"
    if "icloud" in lowered and "mail" in lowered:
        return "icloud-mail"
    if "icloud" in lowered or "apple" in lowered:
        return "icloud-drive"
    if "account" in lowered or "profile" in lowered:
        return "account"
    return "unknown"


def cloud_archive_provider_for_product(product: str, name: str) -> str:
    lowered = name.lower()
    if product in {"gmail", "location-history", "my-activity", "photos", "drive"} or "takeout" in lowered:
        return "google"
    if product in {"teams", "onedrive", "sharepoint", "exchange", "m365-audit"} or any(
        token in lowered for token in ("m365", "microsoft", "office 365", "purview", "ediscovery")
    ):
        return "microsoft-365"
    if product in {"icloud-photos", "icloud-mail", "icloud-drive"} or any(token in lowered for token in ("icloud", "apple")):
        return "apple-icloud"
    return "unknown"


def zip_datetime_iso(info: zipfile.ZipInfo) -> str:
    """ZIP DOS times are writer-local wall-clock time: emit naive ISO only.

    Callers publish ``*_timezone: "local-unknown"`` next to the value; the
    value is never presented as UTC.
    """

    try:
        return dt.datetime(*info.date_time).isoformat()
    except (TypeError, ValueError):
        return ""


def build_cloud_archive_manifest(
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    service: str,
    entry_count: int,
    json_entry_count: int,
    csv_entry_count: int,
    product_counts: Mapping[str, int],
    provider_counts: Mapping[str, int],
    suffix_counts: Mapping[str, int],
    total_uncompressed: int,
    total_compressed: int,
    entry_manifest: Sequence[Mapping[str, object]],
    truncated: bool,
    archive_opened: bool,
    archive_error: str,
) -> dict[str, object]:
    manifest: dict[str, object] = {
        "manifest_version": "cloud-export-archive-manifest-v1",
        "source_path": source_path,
        "source_sha256": source_hashes.get("sha256", ""),
        "service": service,
        "archive_opened": archive_opened,
        "archive_error": archive_error,
        "entry_count": entry_count,
        "json_entry_count": json_entry_count,
        "csv_entry_count": csv_entry_count,
        "product_counts": dict(sorted(product_counts.items())),
        "provider_counts": dict(sorted(provider_counts.items())),
        "suffix_counts": dict(sorted(suffix_counts.items())),
        "total_uncompressed_size": total_uncompressed,
        "total_compressed_size": total_compressed,
        "entry_manifest_limit": CLOUD_ARCHIVE_ENTRY_LIMIT,
        "entry_manifest_truncated": truncated,
        "entry_manifest": [dict(item) for item in entry_manifest],
        "source_viewer_locator": {
            "viewer": "cloud-provider-archive-manifest",
            "source_path": source_path,
            "service": service,
            "entry_manifest_limit": CLOUD_ARCHIVE_ENTRY_LIMIT,
        },
        "validation_status": "archive-inventoried-scope-validation-required",
        "commercial_blockers": [
            "provider-selected-products-or-workload-scope-manifest-required",
            "split-archive-completeness-and-password-state-required",
            "provider-native-export-or-api-diff-required",
            "known-answer-cloud-export-corpus-required",
        ],
    }
    manifest["manifest_sha256"] = stable_cloud_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def normalize_key(value: object) -> str:
    return "".join(character for character in str(value).lower() if character.isalnum())


def service_from_path(source_path: str, *, default: str) -> str:
    lowered = source_path.lower()
    if "cloudtrail" in lowered or "/aws" in lowered or "\\aws" in lowered or "aws-" in lowered:
        return "aws-cloudtrail"
    if "azure" in lowered or "entra" in lowered:
        return "azure-activity-log"
    if "gcp" in lowered or "google cloud" in lowered or "googlecloud" in lowered:
        return "gcp-audit-log"
    if "gmail" in lowered or "/mail/" in lowered or "\\mail\\" in lowered:
        return "gmail-takeout"
    if "slack" in lowered:
        return "slack"
    if "discord" in lowered:
        return "discord"
    if "dropbox" in lowered:
        return "dropbox"
    if "/box/" in lowered or "\\box\\" in lowered or "box export" in lowered:
        return "box"
    if "zoom" in lowered:
        return "zoom"
    if "notion" in lowered:
        return "notion"
    if "atlassian" in lowered or "confluence" in lowered or "jira" in lowered:
        return "atlassian"
    if "github" in lowered:
        return "github"
    if "icloud" in lowered or "apple" in lowered:
        return "apple-icloud-export"
    if "teams" in lowered:
        return "microsoft-teams"
    if "onedrive" in lowered:
        return "microsoft-onedrive"
    if "m365" in lowered or "microsoft" in lowered or "office" in lowered:
        return "microsoft-365"
    if "takeout" in lowered or "google" in lowered or "drive" in lowered:
        return "google-takeout"
    return default


def cloud_gap_ids(service: str, artifact_type: str) -> CloudGap:
    lowered = f"{service} {artifact_type}".lower()
    if any(token in lowered for token in ("iaas", "cloudtrail", "aws", "azure", "entra", "gcp-audit", "google cloud")):
        return ["#40"], "iaas-cloud"
    if any(token in lowered for token in ("slack", "discord", "dropbox", "box", "zoom", "notion", "atlassian", "github")):
        return ["#37", "#38", "#39"], "collaboration-saas"
    if any(token in lowered for token in ("microsoft", "m365", "office", "onedrive", "teams")):
        return ["#39"], "microsoft-365"
    if any(token in lowered for token in ("icloud", "apple")):
        return ["#38"], "apple-icloud"
    if any(token in lowered for token in ("gmail", "google", "takeout", "google-drive")):
        return ["#37"], "google"
    return ["#37", "#38", "#39"], "cloud-export"


def _gap_numbers(gap_ids: Iterable[str]) -> list[int]:
    numbers: list[int] = []
    for gap_id in gap_ids:
        text = str(gap_id).lstrip("#")
        if text.isdigit():
            numbers.append(int(text))
    return numbers


def cloud_validation_matrix(checks: Mapping[str, object]) -> list[dict[str, object]]:
    return [
        {
            "id": "source-hash-present",
            "label": "Cloud export source is hashed",
            "passed": True,
            "severity": "critical",
        },
        {
            "id": "core-fields-normalized",
            "label": "Core timestamp/account/content fields are normalized",
            "passed": bool(checks.get("has_required_field_candidate", True)),
            "severity": "high",
        },
        {
            "id": "provider-scope-verified",
            "label": "Provider export scope, API scope, and tenant/account ownership are verified",
            "passed": bool(checks.get("provider_scope_verified")),
            "severity": "critical",
        },
        {
            "id": "deleted-and-sharing-state",
            "label": "Deleted object state, sharing/permission graph, and retention semantics are validated",
            "passed": False,
            "severity": "critical",
        },
        {
            "id": "known-answer-cloud-validation",
            "label": "Parser behavior is validated against provider known-answer exports",
            "passed": False,
            "severity": "critical",
        },
    ]


def cloud_report_grade_assessment(gap_ids: list[str], family: str, service: str) -> dict[str, object]:
    trusted_diff_blockers = [
        CLOUD_TRUSTED_DIFF_BLOCKERS[number]
        for number in _gap_numbers(gap_ids)
        if number in CLOUD_TRUSTED_DIFF_BLOCKERS
    ]
    return {
        "status": "validation-required",
        "commercial_gap_ids": list(gap_ids),
        "cloud_family": family,
        "service": service,
        "blockers": [*CLOUD_REPORT_GRADE_BLOCKERS, *trusted_diff_blockers],
        "ready_for_court_report": False,
        "recommended_validation": [
            "Preserve provider export/API scope, account ownership proof, timestamps/timezone notes, and original export hashes.",
            "Validate key mail/file/message/audit rows against provider-native views or known-answer exports before testimony.",
        ],
    }


def cloud_export_import_functional_profile(
    *,
    family: str,
    service: str,
    artifact_type: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    validation_checks: Mapping[str, object],
    details: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    export_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    google_manifest = (
        details.get("google_takeout_parser_manifest")
        if isinstance(details.get("google_takeout_parser_manifest"), Mapping)
        else {}
    )
    google_report_plan = (
        details.get("google_takeout_report_grade_validation_plan")
        if isinstance(details.get("google_takeout_report_grade_validation_plan"), Mapping)
        else {}
    )
    icloud_manifest = (
        details.get("icloud_export_parser_manifest")
        if isinstance(details.get("icloud_export_parser_manifest"), Mapping)
        else {}
    )
    icloud_report_plan = (
        details.get("icloud_export_report_grade_validation_plan")
        if isinstance(details.get("icloud_export_report_grade_validation_plan"), Mapping)
        else {}
    )
    m365_manifest = (
        details.get("m365_export_parser_manifest")
        if isinstance(details.get("m365_export_parser_manifest"), Mapping)
        else {}
    )
    m365_report_plan = (
        details.get("m365_export_report_grade_validation_plan")
        if isinstance(details.get("m365_export_report_grade_validation_plan"), Mapping)
        else {}
    )
    archive_manifest = (
        details.get("cloud_archive_manifest")
        if isinstance(details.get("cloud_archive_manifest"), Mapping)
        else {}
    )
    failed_checks = [
        check
        for check, failed in {
            "provider-export-scope-not-verified": not validation_checks.get("provider_scope_verified"),
            "original-cloud-export-hash-not-verified": not validation_checks.get("original_export_hash_verified"),
            "provider-known-answer-corpus-required": not validation_checks.get("provider_known_answer_validated"),
            "cloud-export-import-manifest-not-emitted": not export_manifest,
            "google-takeout-parser-manifest-not-emitted": family == "google" and not google_manifest,
            "google-takeout-report-grade-validation-plan-not-emitted": family == "google"
            and not google_report_plan,
            "icloud-export-parser-manifest-not-emitted": family == "apple-icloud" and not icloud_manifest,
            "icloud-export-report-grade-validation-plan-not-emitted": family == "apple-icloud"
            and not icloud_report_plan,
            "m365-export-parser-manifest-not-emitted": family == "microsoft-365" and not m365_manifest,
            "m365-export-report-grade-validation-plan-not-emitted": family == "microsoft-365"
            and not m365_report_plan,
            "trusted-provider-export-diff-required": trusted_diff.get("status") != "pass",
        }.items()
        if failed
    ]
    return {
        "batch_id": FUNCTIONAL_EXPANSION_BATCH_ID,
        "item_number": 55,
        "qc_prep_item_numbers": cloud_qc_prep_item_numbers(family),
        "qc_prep_contracts": cloud_qc_prep_contracts(family),
        "implementation_track": "cloud-export-import-provider-matrix",
        "status": "usable-internal-triage-not-provider-complete",
        "family": family,
        "service": service,
        "artifact_type": artifact_type,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "implemented_controls": {
            "google_takeout_gmail_drive_photos_location_inventory": family == "google",
            "icloud_photos_files_account_inventory": family == "apple-icloud",
            "m365_teams_onedrive_sharepoint_inventory": family == "microsoft-365",
            "provider_specific_schema_warning": True,
            "source_hash_preserved": bool(source_hashes.get("sha256")),
            "provider_export_scope_verified": bool(validation_checks.get("provider_scope_verified")),
            "deleted_cloud_object_recovery": False,
            "tenant_permission_graph_complete": False,
            "strategy_track": optional_text(
                details.get("cloud_provider_strategy_profile", {}).get("selected_track")
                if isinstance(details.get("cloud_provider_strategy_profile"), Mapping)
                else ""
            ),
            "cloud_export_import_manifest_hash": optional_text(export_manifest.get("manifest_sha256")),
            "cloud_export_import_manifest_emitted": bool(export_manifest),
            "source_viewer_locator_emitted": isinstance(export_manifest.get("source_viewer_locator"), Mapping),
            "google_takeout_parser_manifest_hash": optional_text(google_manifest.get("manifest_sha256")),
            "google_takeout_report_grade_validation_plan_hash": optional_text(
                google_report_plan.get("manifest_sha256")
            ),
            "google_takeout_report_grade_ready_slot_count": int(google_report_plan.get("ready_slot_count") or 0),
            "google_takeout_report_grade_blocking_slot_count": int(
                google_report_plan.get("blocking_slot_count") or 0
            ),
            "google_takeout_source_row_citation_present": bool(
                isinstance(google_manifest.get("row_citation"), Mapping)
                and google_manifest.get("row_citation", {}).get("row_hash")
            ),
            "icloud_export_parser_manifest_hash": optional_text(icloud_manifest.get("manifest_sha256")),
            "icloud_export_report_grade_validation_plan_hash": optional_text(
                icloud_report_plan.get("manifest_sha256")
            ),
            "icloud_export_report_grade_ready_slot_count": int(icloud_report_plan.get("ready_slot_count") or 0),
            "icloud_export_report_grade_blocking_slot_count": int(
                icloud_report_plan.get("blocking_slot_count") or 0
            ),
            "icloud_export_source_row_citation_present": bool(
                isinstance(icloud_manifest.get("row_citation"), Mapping)
                and icloud_manifest.get("row_citation", {}).get("row_hash")
            ),
            "m365_export_parser_manifest_hash": optional_text(m365_manifest.get("manifest_sha256")),
            "m365_export_report_grade_validation_plan_hash": optional_text(
                m365_report_plan.get("manifest_sha256")
            ),
            "m365_export_report_grade_ready_slot_count": int(m365_report_plan.get("ready_slot_count") or 0),
            "m365_export_report_grade_blocking_slot_count": int(
                m365_report_plan.get("blocking_slot_count") or 0
            ),
            "m365_export_source_row_citation_present": bool(
                isinstance(m365_manifest.get("row_citation"), Mapping)
                and m365_manifest.get("row_citation", {}).get("row_hash")
            ),
            "cloud_archive_manifest_hash": optional_text(archive_manifest.get("manifest_sha256")),
            "cloud_archive_manifest_emitted": bool(archive_manifest),
            "cloud_archive_entry_count": int(details.get("archive_entry_count") or 0),
            "cloud_archive_json_entry_count": int(details.get("archive_json_entry_count") or 0),
        },
        "source_subject_or_object": optional_text(
            details.get("subject") or details.get("file_name") or details.get("chat_id") or details.get("account_email")
        ),
        "trusted_diff_status": str(trusted_diff.get("status") or "not-attached"),
        "passed_validation_check_ids": [
            check
            for check, passed in {
                "cloud-export-import-manifest-emitted": bool(export_manifest),
                "cloud-export-source-locator-emitted": isinstance(export_manifest.get("source_viewer_locator"), Mapping),
                "google-takeout-parser-manifest-emitted": family == "google" and bool(google_manifest),
                "google-takeout-report-grade-validation-plan-emitted": family == "google"
                and bool(google_report_plan),
                "google-takeout-source-locator-emitted": family == "google"
                and isinstance(google_manifest.get("row_citation"), Mapping)
                and isinstance(google_manifest.get("row_citation", {}).get("source_viewer_locator"), Mapping),
                "icloud-export-parser-manifest-emitted": family == "apple-icloud" and bool(icloud_manifest),
                "icloud-export-report-grade-validation-plan-emitted": family == "apple-icloud"
                and bool(icloud_report_plan),
                "icloud-export-source-locator-emitted": family == "apple-icloud"
                and isinstance(icloud_manifest.get("row_citation"), Mapping)
                and isinstance(icloud_manifest.get("row_citation", {}).get("source_viewer_locator"), Mapping),
                "m365-export-parser-manifest-emitted": family == "microsoft-365" and bool(m365_manifest),
                "m365-export-report-grade-validation-plan-emitted": family == "microsoft-365"
                and bool(m365_report_plan),
                "m365-export-source-locator-emitted": family == "microsoft-365"
                and isinstance(m365_manifest.get("row_citation"), Mapping)
                and isinstance(m365_manifest.get("row_citation", {}).get("source_viewer_locator"), Mapping),
                "cloud-provider-archive-manifest-emitted": bool(archive_manifest),
                "cloud-source-hash-preserved": bool(source_hashes.get("sha256")),
            }.items()
            if passed
        ],
        "failed_validation_check_ids": failed_checks,
        "ready_for_court_report": False,
        "next_internal_step": "Attach provider export manifest/scope proof and known-answer exports for each claimed provider family.",
    }


def cloud_commercial_uplift_evidence(
    *,
    gap_ids: list[str],
    family: str,
    service: str,
    artifact_type: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    validation_checks: Mapping[str, object],
    issue_matrix: list[dict[str, object]],
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
    source_path: str,
) -> dict[str, object]:
    matrix = cloud_validation_matrix(validation_checks)
    trusted_diff = details.get("cloud_trusted_diff") if isinstance(details.get("cloud_trusted_diff"), Mapping) else {}
    item_numbers = sorted(
        int(gap_id.lstrip("#"))
        for gap_id in gap_ids
        if gap_id.startswith("#") and gap_id.lstrip("#").isdigit()
    )
    objectives = {
        37: "Expose Google Takeout/Gmail/Drive/Activity export evidence and selected-products/export-scope blockers.",
        38: "Expose iCloud account/file/photo export evidence and ADP/shared-album/container blockers.",
        39: "Expose Microsoft 365/Teams/OneDrive/SharePoint export evidence and eDiscovery/permissions/retention blockers.",
    }
    source_refs = [
        f"source_path:{source_path}",
        f"source_index:{source_index}",
        f"source_sha256:{source_hashes.get('sha256', '')}",
        f"family:{family}",
        f"service:{service}",
        f"artifact_type:{artifact_type}",
    ]
    export_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    if export_manifest.get("manifest_sha256"):
        source_refs.append(f"cloud_export_manifest_sha256:{export_manifest['manifest_sha256']}")
    google_manifest = (
        details.get("google_takeout_parser_manifest")
        if isinstance(details.get("google_takeout_parser_manifest"), Mapping)
        else {}
    )
    if google_manifest.get("manifest_sha256"):
        source_refs.append(f"google_takeout_parser_manifest_sha256:{google_manifest['manifest_sha256']}")
    google_report_plan = (
        details.get("google_takeout_report_grade_validation_plan")
        if isinstance(details.get("google_takeout_report_grade_validation_plan"), Mapping)
        else {}
    )
    if google_report_plan.get("manifest_sha256"):
        source_refs.append(
            f"google_takeout_report_grade_validation_plan_sha256:{google_report_plan['manifest_sha256']}"
        )
    icloud_manifest = (
        details.get("icloud_export_parser_manifest")
        if isinstance(details.get("icloud_export_parser_manifest"), Mapping)
        else {}
    )
    if icloud_manifest.get("manifest_sha256"):
        source_refs.append(f"icloud_export_parser_manifest_sha256:{icloud_manifest['manifest_sha256']}")
    icloud_report_plan = (
        details.get("icloud_export_report_grade_validation_plan")
        if isinstance(details.get("icloud_export_report_grade_validation_plan"), Mapping)
        else {}
    )
    if icloud_report_plan.get("manifest_sha256"):
        source_refs.append(
            f"icloud_export_report_grade_validation_plan_sha256:{icloud_report_plan['manifest_sha256']}"
        )
    m365_manifest = (
        details.get("m365_export_parser_manifest")
        if isinstance(details.get("m365_export_parser_manifest"), Mapping)
        else {}
    )
    if m365_manifest.get("manifest_sha256"):
        source_refs.append(f"m365_export_parser_manifest_sha256:{m365_manifest['manifest_sha256']}")
    m365_report_plan = (
        details.get("m365_export_report_grade_validation_plan")
        if isinstance(details.get("m365_export_report_grade_validation_plan"), Mapping)
        else {}
    )
    if m365_report_plan.get("manifest_sha256"):
        source_refs.append(
            f"m365_export_report_grade_validation_plan_sha256:{m365_report_plan['manifest_sha256']}"
        )
    archive_manifest = (
        details.get("cloud_archive_manifest")
        if isinstance(details.get("cloud_archive_manifest"), Mapping)
        else {}
    )
    if archive_manifest.get("manifest_sha256"):
        source_refs.append(f"cloud_archive_manifest_sha256:{archive_manifest['manifest_sha256']}")
    for key in ("subject", "file_name", "chat_id", "operation", "account_email", "message_id", "file_id"):
        value = optional_text(details.get(key))
        if value:
            source_refs.append(f"{key}:{value}")
    passed_validation_matrix_ids = [str(item.get("id")) for item in matrix if item.get("passed")]
    failed_validation_matrix_ids = [str(item.get("id")) for item in matrix if not item.get("passed")]
    passed_issue_matrix_ids = [str(item.get("id")) for item in issue_matrix if item.get("passed")]
    failed_issue_matrix_ids = [str(item.get("id")) for item in issue_matrix if not item.get("passed")]
    return {
        "batch_id": "commercial-uplift-036-040",
        "item_numbers": item_numbers,
        "qc_prep_item_numbers": cloud_qc_prep_item_numbers(family),
        "qc_prep_contracts": cloud_qc_prep_contracts(family),
        "implementation_track": "cloud-export-provider-validation",
        "objective": " ".join(objectives[number] for number in item_numbers if number in objectives),
        "reportability_decision": cloud_reportability_decision(
            item_numbers=item_numbers,
            family=family,
            service=service,
            validation_checks=validation_checks,
            failed_validation_matrix_ids=failed_validation_matrix_ids,
            failed_issue_matrix_ids=failed_issue_matrix_ids,
            report_grade=report_grade,
            details=details,
            trusted_diff=trusted_diff,
        ),
        "source_refs": source_refs,
        "cloud_provider_strategy_profile": (
            dict(details["cloud_provider_strategy_profile"])
            if isinstance(details.get("cloud_provider_strategy_profile"), Mapping)
            else {}
        ),
        "functional_priority_profile": cloud_export_import_functional_profile(
            family=family,
            service=service,
            artifact_type=artifact_type,
            source_index=source_index,
            source_hashes=source_hashes,
            validation_checks=validation_checks,
            details=details,
            trusted_diff=trusted_diff,
        ),
        "passed_validation_matrix_ids": passed_validation_matrix_ids,
        "failed_validation_matrix_ids": failed_validation_matrix_ids,
        "passed_issue_matrix_ids": passed_issue_matrix_ids,
        "failed_issue_matrix_ids": failed_issue_matrix_ids,
        "trusted_diff": dict(trusted_diff) if trusted_diff else {
            "status": "missing",
            "blocker_ids": [
                CLOUD_TRUSTED_DIFF_BLOCKERS[number]
                for number in item_numbers
                if number in CLOUD_TRUSTED_DIFF_BLOCKERS
            ],
            "required_tools": {
                str(number): sorted(CLOUD_TRUSTED_DIFF_TOOLS[number])
                for number in item_numbers
                if number in CLOUD_TRUSTED_DIFF_TOOLS
            },
        },
        "report_grade_status": str(report_grade.get("status") or ""),
        "commercial_blockers": list(report_grade.get("blockers") or CLOUD_REPORT_GRADE_BLOCKERS),
        "large_data_controls": {
            "provider_export_scope_verified": bool(validation_checks.get("provider_scope_verified")),
            "original_export_hash_verified": bool(validation_checks.get("original_export_hash_verified")),
            "google_takeout_review_profile_present": bool(details.get("google_takeout_review_profile")),
            "icloud_export_review_profile_present": bool(details.get("icloud_export_review_profile")),
            "m365_export_review_profile_present": bool(details.get("m365_export_review_profile")),
            "collaboration_message_review_profile_present": bool(details.get("collaboration_message_review_profile")),
            "cloud_export_import_manifest_hash": optional_text(export_manifest.get("manifest_sha256")),
            "cloud_export_source_locator_present": isinstance(export_manifest.get("source_viewer_locator"), Mapping),
            "google_takeout_parser_manifest_hash": optional_text(google_manifest.get("manifest_sha256")),
            "google_takeout_report_grade_validation_plan_hash": optional_text(
                google_report_plan.get("manifest_sha256")
            ),
            "google_takeout_report_grade_ready_slot_count": int(google_report_plan.get("ready_slot_count") or 0),
            "google_takeout_report_grade_blocking_slot_count": int(
                google_report_plan.get("blocking_slot_count") or 0
            ),
            "google_takeout_source_row_citation_present": bool(
                isinstance(google_manifest.get("row_citation"), Mapping)
                and google_manifest.get("row_citation", {}).get("row_hash")
            ),
            "google_takeout_viewer_controls_present": bool(
                isinstance(google_manifest.get("large_data_controls"), Mapping)
                and google_manifest.get("large_data_controls", {}).get("viewer_default")
            ),
            "icloud_export_parser_manifest_hash": optional_text(icloud_manifest.get("manifest_sha256")),
            "icloud_export_report_grade_validation_plan_hash": optional_text(
                icloud_report_plan.get("manifest_sha256")
            ),
            "icloud_export_report_grade_ready_slot_count": int(icloud_report_plan.get("ready_slot_count") or 0),
            "icloud_export_report_grade_blocking_slot_count": int(
                icloud_report_plan.get("blocking_slot_count") or 0
            ),
            "icloud_export_source_row_citation_present": bool(
                isinstance(icloud_manifest.get("row_citation"), Mapping)
                and icloud_manifest.get("row_citation", {}).get("row_hash")
            ),
            "icloud_export_viewer_controls_present": bool(
                isinstance(icloud_manifest.get("large_data_controls"), Mapping)
                and icloud_manifest.get("large_data_controls", {}).get("viewer_default")
            ),
            "m365_export_parser_manifest_hash": optional_text(m365_manifest.get("manifest_sha256")),
            "m365_export_report_grade_validation_plan_hash": optional_text(
                m365_report_plan.get("manifest_sha256")
            ),
            "m365_export_report_grade_ready_slot_count": int(m365_report_plan.get("ready_slot_count") or 0),
            "m365_export_report_grade_blocking_slot_count": int(
                m365_report_plan.get("blocking_slot_count") or 0
            ),
            "m365_export_source_row_citation_present": bool(
                isinstance(m365_manifest.get("row_citation"), Mapping)
                and m365_manifest.get("row_citation", {}).get("row_hash")
            ),
            "m365_export_viewer_controls_present": bool(
                isinstance(m365_manifest.get("large_data_controls"), Mapping)
                and m365_manifest.get("large_data_controls", {}).get("viewer_default")
            ),
            "deleted_cloud_object_recovery": False,
            "tenant_permission_graph_complete": False,
            "known_answer_cloud_corpus_required": True,
        },
        "next_internal_step": "Add provider-specific export manifests, sidecar merge validation, sharing/retention graph capture, and provider known-answer corpora.",
        "external_evidence_required": True,
    }


def build_cloud_export_import_manifest(
    *,
    artifact_type: str,
    family: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    strategy = (
        details.get("cloud_provider_strategy_profile")
        if isinstance(details.get("cloud_provider_strategy_profile"), Mapping)
        else {}
    )
    google_profile = (
        details.get("google_takeout_review_profile")
        if isinstance(details.get("google_takeout_review_profile"), Mapping)
        else {}
    )
    icloud_profile = (
        details.get("icloud_export_review_profile")
        if isinstance(details.get("icloud_export_review_profile"), Mapping)
        else {}
    )
    m365_profile = (
        details.get("m365_export_review_profile")
        if isinstance(details.get("m365_export_review_profile"), Mapping)
        else {}
    )
    collaboration_profile = (
        details.get("collaboration_message_review_profile")
        if isinstance(details.get("collaboration_message_review_profile"), Mapping)
        else {}
    )
    primary_profile = google_profile or icloud_profile or m365_profile or collaboration_profile
    row_pivots = {
        key: optional_text(details.get(key))
        for key in (
            "message_id",
            "thread_root_id",
            "thread_parent_id",
            "normalized_thread_subject",
            "reply_to_message_id",
            "channel_id",
            "file_id",
            "subject",
            "file_name",
            "permission_count",
            "sharing_link_count",
            "version_id",
            "deleted_status",
            "chat_id",
            "attachment_count",
            "reaction_count",
            "operation",
            "account_email",
            "timestamp",
            "archive_entry_name",
            "archive_message_index",
            "archive_json_row_index",
            "archive_csv_row_index",
            "csv_row_index",
        )
        if optional_text(details.get(key))
    }
    manifest: dict[str, object] = {
        "manifest_version": "cloud-export-import-manifest-v1",
        "item_number": 55,
        "batch_id": FUNCTIONAL_EXPANSION_BATCH_ID,
        "artifact_type": artifact_type,
        "family": family,
        "service": service,
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "source_record_id": str(source_index),
        "source_viewer_locator": {
            "viewer": "cloud-provider-export-row",
            "source_path": source_path,
            "source_index": source_index,
            "family": family,
            "service": service,
            "artifact_type": artifact_type,
            "row_pivots": row_pivots,
        },
        "provider_strategy": {
            "selected_track": optional_text(strategy.get("selected_track")),
            "provider_product_matrix": strategy.get("provider_product_matrix", []),
            "expected_source_pivots": strategy.get("expected_source_pivots", []),
            "source_scope_blockers": strategy.get("source_scope_blockers", []),
        },
        "provider_review": {
            "profile_version": optional_text(primary_profile.get("profile_version")),
            "product_or_workload_family": optional_text(
                primary_profile.get("product_family")
                or primary_profile.get("workload_family")
                or primary_profile.get("source_track")
            ),
            "present_primary_pivots": primary_profile.get("present_primary_pivots", []),
            "primary_pivot_present": bool(primary_profile.get("primary_pivot_present")),
            "review_display_mode": optional_text(primary_profile.get("review_display_mode")),
        },
        "row_pivots": row_pivots,
        "large_data_controls": {
            "raw_values_redacted_by_default": True,
            "deleted_cloud_object_recovery": False,
            "tenant_permission_graph_complete": False,
        },
        "commercial_blockers": [
            "provider-export-scope-proof-required",
            "provider-known-answer-export-required",
            "deleted-state-and-share-permission-validation-required",
            "provider-native-export-or-api-diff-required",
        ],
        "validation_status": "implemented-usable-validation-required",
    }
    manifest["manifest_sha256"] = stable_cloud_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_google_takeout_parser_manifest(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """#37 Google Takeout/Gmail/Drive/Activity source manifest."""
    review_profile = (
        details.get("google_takeout_review_profile")
        if isinstance(details.get("google_takeout_review_profile"), Mapping)
        else {}
    )
    import_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    product_family = optional_text(review_profile.get("product_family")) or google_takeout_product_family(
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
    )
    row_pivots = {
        key: optional_text(details.get(key))
        for key in (
            "message_id",
            "thread_root_id",
            "thread_parent_id",
            "normalized_thread_subject",
            "subject",
            "file_id",
            "file_name",
            "timestamp",
            "latitude",
            "longitude",
            "title",
            "account_email",
            "archive_entry_name",
            "archive_message_index",
            "archive_json_row_index",
            "archive_csv_row_index",
            "csv_row_index",
        )
        if optional_text(details.get(key))
    }
    row_payload = {
        "artifact_type": artifact_type,
        "service": service,
        "product_family": product_family,
        "source_index": source_index,
        "source_path": source_path,
        "source_sha256": source_hashes.get("sha256", ""),
        "row_pivots": row_pivots,
        "body_sha256": optional_text(details.get("body_sha256")),
        "url_sha256": optional_text(details.get("url_sha256")),
    }
    manifest: dict[str, object] = {
        "manifest_version": "google-takeout-parser-manifest-v1",
        "item_number": 37,
        "batch_id": "commercial-uplift-036-040",
        "gap_id": "#37",
        "qc_prep_item_number": 43,
        "qc_prep_item_goal": CLOUD_QC_PREP_GOALS[43],
        "qc_prep_contract": dict(CLOUD_QC_PREP_CONTRACTS[43]),
        "artifact_type": artifact_type,
        "service": service or "unknown",
        "product_family": product_family,
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "row_citation": {
            **row_payload,
            "row_hash": stable_cloud_json_sha256(row_payload),
            "source_viewer_locator": {
                "viewer": "google-takeout-product-row",
                "source_path": source_path,
                "source_index": source_index,
                "product_family": product_family,
                "row_pivots": row_pivots,
            },
        },
        "parser_tracks": [
            {
                "track": "gmail-drive-photos-activity-location-json-import",
                "status": "implemented",
                "reportable_as": "google-export-triage-pivot",
            },
            {
                "track": "takeout-archive-selected-products-scope-proof",
                "status": "operator-supplied-evidence-required",
                "reportable_as": "not-product-matrix-complete",
            },
            {
                "track": "sidecar-exif-sharing-retention-provider-diff",
                "status": "known-answer-and-provider-diff-required",
                "reportable_as": "not-provider-complete",
            },
        ],
        "product_review": {
            "profile_version": optional_text(review_profile.get("profile_version")),
            "expected_primary_pivots": list(review_profile.get("expected_primary_pivots") or []),
            "present_primary_pivots": list(review_profile.get("present_primary_pivots") or []),
            "primary_pivot_present": bool(review_profile.get("primary_pivot_present")),
            "source_path_hints": dict(review_profile.get("source_path_hints") or {}),
            "sidecar_merge_status": optional_text(review_profile.get("sidecar_merge_status")),
            "timezone_semantics_status": optional_text(review_profile.get("timezone_semantics_status")),
            "provider_native_diff_status": optional_text(review_profile.get("provider_native_diff_status")),
        },
        "import_manifest_ref": {
            "manifest_sha256": optional_text(import_manifest.get("manifest_sha256")),
            "source_viewer_locator_present": isinstance(import_manifest.get("source_viewer_locator"), Mapping),
        },
        "validation": {
            "source_hash_present": bool(source_hashes.get("sha256")),
            "primary_pivot_present": bool(review_profile.get("primary_pivot_present")),
            "selected_products_manifest_attached": False,
            "original_takeout_archive_hash_verified": False,
            "provider_native_diff_attached": False,
            "sidecar_merge_validated": False,
            "commercial_grade": False,
        },
        "large_data_controls": {
            "metadata_collapsed_by_default": True,
            "viewer_default": "google-product-matrix-virtualized-row-review",
            "raw_values_redacted_by_default": True,
            "row_pivot_count": len(row_pivots),
        },
        "commercial_blockers": [
            "google-takeout-selected-products-manifest-required",
            "original-takeout-archive-hash-required",
            "gmail-drive-photos-sidecar-timezone-validation-required",
            "google-provider-native-diff-required",
        ],
        "required_before_report": [
            "attach selected Takeout products, account owner, export timestamp, and original archive hash",
            "merge and validate Gmail/Drive/Photos sidecars and timezone semantics for the product family",
            "diff selected rows against Google native export/admin/API or known-answer provider output",
            "document deleted, retention, sharing, and export-scope limitations",
        ],
        "reporting_status": "google-takeout-review-ready-not-commercial-grade",
    }
    manifest["manifest_sha256"] = stable_cloud_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_google_takeout_report_grade_validation_plan(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """#37 report-grade evidence slots for Google Takeout/Gmail rows."""

    review_profile = (
        details.get("google_takeout_review_profile")
        if isinstance(details.get("google_takeout_review_profile"), Mapping)
        else {}
    )
    parser_manifest = (
        details.get("google_takeout_parser_manifest")
        if isinstance(details.get("google_takeout_parser_manifest"), Mapping)
        else {}
    )
    import_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    thread_profile = (
        details.get("gmail_thread_profile")
        if isinstance(details.get("gmail_thread_profile"), Mapping)
        else {}
    )
    validation_checks = (
        details.get("validation_checks")
        if isinstance(details.get("validation_checks"), Mapping)
        else {}
    )
    product_family = optional_text(review_profile.get("product_family")) or google_takeout_product_family(
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
    )
    row_citation = (
        parser_manifest.get("row_citation")
        if isinstance(parser_manifest.get("row_citation"), Mapping)
        else {}
    )
    row_pivots = row_citation.get("row_pivots") if isinstance(row_citation.get("row_pivots"), Mapping) else {}
    has_source_hash = bool(source_hashes.get("sha256"))
    has_row_citation = bool(row_citation.get("row_hash"))
    has_source_viewer = isinstance(row_citation.get("source_viewer_locator"), Mapping)
    has_product_pivot = bool(review_profile.get("primary_pivot_present") or row_pivots)
    is_gmail = product_family == "gmail"
    is_drive_or_photos = product_family in {"drive", "photos"}
    is_location_or_activity = product_family in {"location", "activity"}
    has_body_policy = bool(details.get("body_sha256") or details.get("body_preview") or details.get("subject"))
    has_location_activity_timestamp = bool(details.get("timestamp"))

    def slot(
        slot_id: str,
        status: str,
        *,
        blocking: bool,
        evidence: Mapping[str, object] | None = None,
        required_before_report: Sequence[str] | None = None,
    ) -> dict[str, object]:
        return {
            "id": slot_id,
            "status": status,
            "blocking": blocking,
            "evidence": dict(evidence or {}),
            "required_before_report": list(required_before_report or []),
        }

    slots = [
        slot(
            "source-takeout-hash-integrity",
            "complete" if has_source_hash else "missing",
            blocking=not has_source_hash,
            evidence={"source_sha256": source_hashes.get("sha256", "")},
            required_before_report=["preserve the original Takeout archive/file hash"],
        ),
        slot(
            "google-row-citation",
            "complete" if has_row_citation else "missing",
            blocking=not has_row_citation,
            evidence={
                "row_hash": optional_text(row_citation.get("row_hash")),
                "source_index": source_index,
                "artifact_type": artifact_type,
            },
            required_before_report=["cite row hash, source index, product family, and source path"],
        ),
        slot(
            "google-product-pivot-inventory",
            "complete" if has_product_pivot else "missing",
            blocking=not has_product_pivot,
            evidence={
                "product_family": product_family,
                "present_primary_pivots": list(review_profile.get("present_primary_pivots") or []),
                "row_pivot_keys": sorted(str(key) for key in row_pivots.keys()),
            },
            required_before_report=["verify that product-specific pivot fields identify the row"],
        ),
        slot(
            "google-source-viewer-locator",
            "complete" if has_source_viewer else "missing",
            blocking=not has_source_viewer,
            evidence={"viewer": "google-takeout-product-row" if has_source_viewer else ""},
            required_before_report=["open the Google product-row viewer before report selection"],
        ),
        slot(
            "gmail-thread-profile",
            "complete" if is_gmail and thread_profile else ("not-applicable" if not is_gmail else "pending-validation"),
            blocking=is_gmail and not thread_profile,
            evidence={
                "thread_root_id": optional_text(details.get("thread_root_id")),
                "thread_parent_id": optional_text(details.get("thread_parent_id")),
                "normalized_thread_subject": optional_text(details.get("normalized_thread_subject")),
                "thread_profile_hash": stable_cloud_json_sha256(thread_profile) if thread_profile else "",
            },
            required_before_report=[
                "diff Gmail Message-ID, References, and In-Reply-To against native/provider export"
            ],
        ),
        slot(
            "gmail-body-hash-preview-policy",
            "complete" if is_gmail and has_body_policy else ("not-applicable" if not is_gmail else "missing"),
            blocking=is_gmail and not has_body_policy,
            evidence={
                "body_sha256": optional_text(details.get("body_sha256")),
                "subject_present": bool(details.get("subject")),
                "body_preview_present": bool(details.get("body_preview")),
            },
            required_before_report=["use body hash/preview as a review aid, not standalone mailbox proof"],
        ),
        slot(
            "drive-photos-sidecar-exif-merge",
            "pending-provider-sidecar-validate" if is_drive_or_photos else "not-applicable",
            blocking=is_drive_or_photos,
            evidence={
                "product_family": product_family,
                "sidecar_merge_status": optional_text(review_profile.get("sidecar_merge_status")),
            },
            required_before_report=["merge Drive/Photos metadata sidecars and validate EXIF/timezone semantics"],
        ),
        slot(
            "location-activity-timezone-source",
            "complete" if is_location_or_activity and has_location_activity_timestamp else (
                "not-applicable" if not is_location_or_activity else "pending-validation"
            ),
            blocking=is_location_or_activity and not has_location_activity_timestamp,
            evidence={
                "product_family": product_family,
                "timestamp": optional_text(details.get("timestamp")),
                "timezone_semantics_status": optional_text(review_profile.get("timezone_semantics_status")),
            },
            required_before_report=["document source timezone and cloud-vs-device timeline semantics"],
        ),
        slot(
            "selected-products-export-scope",
            "external-scope-manifest-required",
            blocking=True,
            evidence={
                "selected_products_manifest_attached": bool(review_profile.get("selected_products_manifest_attached")),
                "provider_scope_verified": bool(validation_checks.get("provider_scope_verified")),
            },
            required_before_report=["attach selected Takeout products, account owner, and export timestamp"],
        ),
        slot(
            "original-takeout-archive-completeness",
            "external-archive-proof-required",
            blocking=True,
            evidence={
                "archive_entry_name": optional_text(details.get("archive_entry_name")),
                "archive_embedded_row": bool(validation_checks.get("archive_embedded_row")),
                "original_archive_hash_verified": bool(review_profile.get("original_takeout_archive_hash_verified")),
            },
            required_before_report=["prove split archive completeness, password state, and original archive SHA256"],
        ),
        slot(
            "provider-native-row-diff",
            "pending-cross-tool-validate",
            blocking=True,
            evidence={"provider_native_diff_status": optional_text(review_profile.get("provider_native_diff_status"))},
            required_before_report=["diff selected rows against Google Takeout index/admin/API/native output"],
        ),
        slot(
            "duplicate-thread-timezone-corpus",
            "external-corpus-required",
            blocking=True,
            evidence={"product_family": product_family},
            required_before_report=["validate duplicate suppression, Gmail threading, and timezone semantics on known-answer exports"],
        ),
        slot(
            "deleted-retention-sharing-semantics",
            "external-provider-policy-required",
            blocking=True,
            evidence={
                "deleted_or_retention_state_status": optional_text(
                    review_profile.get("deleted_or_retention_state_status")
                )
            },
            required_before_report=["document deleted-state, retention, sharing, and export-scope limitations"],
        ),
        slot(
            "provider-schema-version-tracking",
            "external-schema-matrix-required",
            blocking=True,
            evidence={"parser_version": PARSER_VERSION, "source_format": optional_text(details.get("source_format"))},
            required_before_report=["track Google product schema versions and parser compatibility for the export date"],
        ),
        slot(
            "independent-google-export-review",
            "independent-review-required",
            blocking=True,
            evidence={"gap_id": "#37"},
            required_before_report=["attach independent reviewer signoff before commercial/report-grade wording"],
        ),
    ]
    ready_slot_count = sum(1 for item in slots if item["status"] == "complete")
    blocking_slot_count = sum(1 for item in slots if item["blocking"])
    plan: dict[str, object] = {
        "profile_version": GOOGLE_TAKEOUT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 37,
        "gap_id": "#37",
        "batch_id": "commercial-uplift-036-040",
        "qc_prep_item_number": 43,
        "artifact_type": artifact_type,
        "service": service or "unknown",
        "product_family": product_family,
        "source_format": optional_text(details.get("source_format")),
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "cloud_export_import_manifest_sha256": optional_text(import_manifest.get("manifest_sha256")),
        "google_takeout_parser_manifest_sha256": optional_text(parser_manifest.get("manifest_sha256")),
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "validation_commands": [
            "source-google-takeout-manifest",
            "google-provider-native-export-or-api-diff",
            "google-takeout-known-answer-run",
            "google-product-sidecar-timezone-validation",
            "independent-google-export-review",
        ],
        "evidence_slots": slots,
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": blocking_slot_count,
        "blockers": list(GOOGLE_TAKEOUT_REPORT_GRADE_VALIDATION_BLOCKERS),
        "required_before_report": [
            "attach selected products/export-scope manifest and original archive hash/completeness proof",
            "diff high-value Gmail/Drive/Photos/Activity/Location rows against Google native/provider/API evidence",
            "validate Gmail threading, duplicate suppression, timezone semantics, sidecars, deleted/retention/sharing state, and schema versions",
            "attach independent review before commercial-grade or testimony-grade claims",
        ],
    }
    plan["manifest_sha256"] = stable_cloud_json_sha256(
        {key: value for key, value in plan.items() if key != "manifest_sha256"}
    )
    return plan


def build_icloud_export_parser_manifest(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """#38 Apple/iCloud export source manifest."""
    review_profile = (
        details.get("icloud_export_review_profile")
        if isinstance(details.get("icloud_export_review_profile"), Mapping)
        else {}
    )
    import_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    product_family = optional_text(review_profile.get("product_family")) or icloud_product_family(
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
    )
    row_pivots = {
        key: optional_text(details.get(key))
        for key in (
            "account_email",
            "account_name",
            "file_id",
            "file_name",
            "message_id",
            "subject",
            "timestamp",
            "mime_type",
            "owner",
            "url_sha256",
            "archive_entry_name",
            "archive_json_row_index",
            "archive_csv_row_index",
            "csv_row_index",
        )
        if optional_text(details.get(key))
    }
    row_payload = {
        "artifact_type": artifact_type,
        "service": service,
        "product_family": product_family,
        "source_index": source_index,
        "source_path": source_path,
        "source_sha256": source_hashes.get("sha256", ""),
        "row_pivots": row_pivots,
        "body_sha256": optional_text(details.get("body_sha256")),
        "url_sha256": optional_text(details.get("url_sha256")),
    }
    manifest: dict[str, object] = {
        "manifest_version": "icloud-export-parser-manifest-v1",
        "item_number": 38,
        "batch_id": "commercial-uplift-036-040",
        "gap_id": "#38",
        "qc_prep_item_number": 44,
        "qc_prep_item_goal": CLOUD_QC_PREP_GOALS[44],
        "qc_prep_contract": dict(CLOUD_QC_PREP_CONTRACTS[44]),
        "artifact_type": artifact_type,
        "service": service or "unknown",
        "product_family": product_family,
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "row_citation": {
            **row_payload,
            "row_hash": stable_cloud_json_sha256(row_payload),
            "source_viewer_locator": {
                "viewer": "icloud-export-product-row",
                "source_path": source_path,
                "source_index": source_index,
                "product_family": product_family,
                "row_pivots": row_pivots,
            },
        },
        "parser_tracks": [
            {
                "track": "apple-privacy-icloud-account-drive-photos-mail-json-import",
                "status": "implemented",
                "reportable_as": "icloud-export-triage-pivot",
            },
            {
                "track": "adp-shared-album-third-party-container-scope-proof",
                "status": "operator-supplied-evidence-required",
                "reportable_as": "not-icloud-scope-complete",
            },
            {
                "track": "photo-sidecar-exif-native-provider-diff",
                "status": "known-answer-and-provider-diff-required",
                "reportable_as": "not-provider-complete",
            },
        ],
        "product_review": {
            "profile_version": optional_text(review_profile.get("profile_version")),
            "expected_primary_pivots": list(review_profile.get("expected_primary_pivots") or []),
            "present_primary_pivots": list(review_profile.get("present_primary_pivots") or []),
            "primary_pivot_present": bool(review_profile.get("primary_pivot_present")),
            "source_path_hints": dict(review_profile.get("source_path_hints") or {}),
            "advanced_data_protection_status": optional_text(review_profile.get("advanced_data_protection_status")),
            "shared_album_semantics_status": optional_text(review_profile.get("shared_album_semantics_status")),
            "photo_sidecar_exif_merge_status": optional_text(review_profile.get("photo_sidecar_exif_merge_status")),
            "third_party_container_visibility_status": optional_text(
                review_profile.get("third_party_container_visibility_status")
            ),
            "provider_native_diff_status": optional_text(review_profile.get("provider_native_diff_status")),
        },
        "import_manifest_ref": {
            "manifest_sha256": optional_text(import_manifest.get("manifest_sha256")),
            "source_viewer_locator_present": isinstance(import_manifest.get("source_viewer_locator"), Mapping),
        },
        "validation": {
            "source_hash_present": bool(source_hashes.get("sha256")),
            "primary_pivot_present": bool(review_profile.get("primary_pivot_present")),
            "apple_export_scope_attached": False,
            "original_apple_export_hash_verified": False,
            "adp_shared_album_scope_validated": False,
            "photo_sidecar_exif_merge_validated": False,
            "provider_native_diff_attached": False,
            "commercial_grade": False,
        },
        "large_data_controls": {
            "metadata_collapsed_by_default": True,
            "viewer_default": "icloud-product-matrix-virtualized-row-review",
            "raw_values_redacted_by_default": True,
            "row_pivot_count": len(row_pivots),
        },
        "commercial_blockers": [
            "apple-export-scope-and-account-proof-required",
            "original-apple-export-hash-required",
            "adp-shared-album-third-party-container-validation-required",
            "icloud-photo-sidecar-exif-merge-required",
            "icloud-provider-native-diff-required",
        ],
        "required_before_report": [
            "attach Apple privacy/iCloud export scope, account owner, export timestamp, and original archive hash",
            "validate Advanced Data Protection, shared albums, and third-party container visibility for the acquisition context",
            "merge and validate iCloud Photos sidecars/EXIF/album/share metadata where applicable",
            "diff selected rows against Apple/iCloud native export, iCloud web export, or provider known-answer output",
        ],
        "reporting_status": "icloud-export-review-ready-not-commercial-grade",
    }
    manifest["manifest_sha256"] = stable_cloud_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_icloud_export_report_grade_validation_plan(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """#38 report-grade evidence slots for Apple/iCloud export rows."""

    review_profile = (
        details.get("icloud_export_review_profile")
        if isinstance(details.get("icloud_export_review_profile"), Mapping)
        else {}
    )
    parser_manifest = (
        details.get("icloud_export_parser_manifest")
        if isinstance(details.get("icloud_export_parser_manifest"), Mapping)
        else {}
    )
    import_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    validation_checks = (
        details.get("validation_checks")
        if isinstance(details.get("validation_checks"), Mapping)
        else {}
    )
    product_family = optional_text(review_profile.get("product_family")) or icloud_product_family(
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
    )
    row_citation = (
        parser_manifest.get("row_citation")
        if isinstance(parser_manifest.get("row_citation"), Mapping)
        else {}
    )
    row_pivots = row_citation.get("row_pivots") if isinstance(row_citation.get("row_pivots"), Mapping) else {}
    has_source_hash = bool(source_hashes.get("sha256"))
    has_row_citation = bool(row_citation.get("row_hash"))
    has_source_viewer = isinstance(row_citation.get("source_viewer_locator"), Mapping)
    has_product_pivot = bool(review_profile.get("primary_pivot_present") or row_pivots)
    is_account = product_family == "account"
    is_drive_or_photo = product_family in {"icloud-drive", "icloud-photos"}
    is_photo = product_family == "icloud-photos"
    is_mail = product_family == "icloud-mail"
    is_device = product_family == "device-association"
    has_account_identity = bool(details.get("account_email") or details.get("account_name"))
    has_file_reference = bool(details.get("file_id") or details.get("file_name") or details.get("url_sha256"))
    has_mail_reference = bool(
        details.get("message_id") or details.get("subject") or details.get("body_sha256") or details.get("body_preview")
    )

    def slot(
        slot_id: str,
        status: str,
        *,
        blocking: bool,
        evidence: Mapping[str, object] | None = None,
        required_before_report: Sequence[str] | None = None,
    ) -> dict[str, object]:
        return {
            "id": slot_id,
            "status": status,
            "blocking": blocking,
            "evidence": dict(evidence or {}),
            "required_before_report": list(required_before_report or []),
        }

    slots = [
        slot(
            "source-apple-export-hash-integrity",
            "complete" if has_source_hash else "missing",
            blocking=not has_source_hash,
            evidence={"source_sha256": source_hashes.get("sha256", "")},
            required_before_report=["preserve the original Apple/iCloud export or copied source hash"],
        ),
        slot(
            "icloud-row-citation",
            "complete" if has_row_citation else "missing",
            blocking=not has_row_citation,
            evidence={
                "row_hash": optional_text(row_citation.get("row_hash")),
                "source_index": source_index,
                "artifact_type": artifact_type,
            },
            required_before_report=["cite row hash, source index, product family, and source path"],
        ),
        slot(
            "icloud-product-pivot-inventory",
            "complete" if has_product_pivot else "missing",
            blocking=not has_product_pivot,
            evidence={
                "product_family": product_family,
                "present_primary_pivots": list(review_profile.get("present_primary_pivots") or []),
                "row_pivot_keys": sorted(str(key) for key in row_pivots.keys()),
            },
            required_before_report=["verify that iCloud product-specific pivot fields identify the row"],
        ),
        slot(
            "icloud-source-viewer-locator",
            "complete" if has_source_viewer else "missing",
            blocking=not has_source_viewer,
            evidence={"viewer": "icloud-export-product-row" if has_source_viewer else ""},
            required_before_report=["open the iCloud product-row viewer before report selection"],
        ),
        slot(
            "apple-account-identity-pivot",
            "complete" if is_account and has_account_identity else ("not-applicable" if not is_account else "missing"),
            blocking=is_account and not has_account_identity,
            evidence={
                "account_email_present": bool(details.get("account_email")),
                "account_name_present": bool(details.get("account_name")),
            },
            required_before_report=["tie Apple ID/account rows to the legal acquisition scope and owner proof"],
        ),
        slot(
            "icloud-drive-photo-file-reference",
            "complete" if is_drive_or_photo and has_file_reference else (
                "not-applicable" if not is_drive_or_photo else "missing"
            ),
            blocking=is_drive_or_photo and not has_file_reference,
            evidence={
                "file_id": optional_text(details.get("file_id")),
                "file_name": optional_text(details.get("file_name")),
                "url_hash_present": bool(details.get("url_sha256")),
            },
            required_before_report=["verify iCloud Drive/Photos file identity and source locator before report use"],
        ),
        slot(
            "icloud-mail-message-policy",
            "complete" if is_mail and has_mail_reference else ("not-applicable" if not is_mail else "missing"),
            blocking=is_mail and not has_mail_reference,
            evidence={
                "message_id": optional_text(details.get("message_id")),
                "subject_present": bool(details.get("subject")),
                "body_sha256": optional_text(details.get("body_sha256")),
                "body_preview_present": bool(details.get("body_preview")),
            },
            required_before_report=["use mail hashes/previews as review aids until Apple Mail/native diff passes"],
        ),
        slot(
            "icloud-photo-sidecar-exif-album-share",
            "pending-provider-sidecar-validate" if is_photo else "not-applicable",
            blocking=is_photo,
            evidence={
                "product_family": product_family,
                "photo_sidecar_exif_merge_status": optional_text(
                    review_profile.get("photo_sidecar_exif_merge_status")
                ),
                "shared_album_semantics_status": optional_text(
                    review_profile.get("shared_album_semantics_status")
                ),
            },
            required_before_report=["merge Photos sidecars, EXIF, album/share metadata, comments, and likes"],
        ),
        slot(
            "apple-export-scope-account-proof",
            "external-scope-manifest-required",
            blocking=True,
            evidence={
                "provider_scope_verified": bool(validation_checks.get("provider_scope_verified")),
                "apple_export_path_hint": bool(
                    isinstance(review_profile.get("source_path_hints"), Mapping)
                    and review_profile.get("source_path_hints", {}).get("apple_export_path")
                ),
            },
            required_before_report=["attach Apple privacy/iCloud export scope, account owner, and export timestamp"],
        ),
        slot(
            "original-apple-export-completeness",
            "external-archive-proof-required",
            blocking=True,
            evidence={
                "archive_entry_name": optional_text(details.get("archive_entry_name")),
                "archive_embedded_row": bool(validation_checks.get("archive_embedded_row")),
                "original_export_hash_verified": bool(review_profile.get("original_export_hash_verified")),
            },
            required_before_report=["prove original Apple export/copy completeness and SHA256 for split archives/folders"],
        ),
        slot(
            "adp-shared-album-third-party-container-scope",
            "external-acquisition-context-required",
            blocking=True,
            evidence={
                "advanced_data_protection_status": optional_text(
                    review_profile.get("advanced_data_protection_status")
                ),
                "shared_album_semantics_status": optional_text(
                    review_profile.get("shared_album_semantics_status")
                ),
                "third_party_container_visibility_status": optional_text(
                    review_profile.get("third_party_container_visibility_status")
                ),
            },
            required_before_report=[
                "document ADP state, shared album fidelity, and third-party iCloud container visibility"
            ],
        ),
        slot(
            "icloud-provider-native-row-diff",
            "pending-cross-tool-validate",
            blocking=True,
            evidence={"provider_native_diff_status": optional_text(review_profile.get("provider_native_diff_status"))},
            required_before_report=["diff selected rows against Apple privacy export, iCloud web export, or known-answer evidence"],
        ),
        slot(
            "icloud-device-inventory-association",
            "external-device-corpus-required" if is_account or is_device else "not-applicable",
            blocking=is_account or is_device,
            evidence={"product_family": product_family},
            required_before_report=["validate device inventory/account association on known-answer Apple exports"],
        ),
        slot(
            "apple-provider-schema-version-tracking",
            "external-schema-matrix-required",
            blocking=True,
            evidence={"parser_version": PARSER_VERSION, "source_format": optional_text(details.get("source_format"))},
            required_before_report=["track Apple/iCloud export schema versions and parser compatibility by export date"],
        ),
        slot(
            "independent-icloud-export-review",
            "independent-review-required",
            blocking=True,
            evidence={"gap_id": "#38"},
            required_before_report=["attach independent reviewer signoff before commercial/report-grade wording"],
        ),
    ]
    ready_slot_count = sum(1 for item in slots if item["status"] == "complete")
    blocking_slot_count = sum(1 for item in slots if item["blocking"])
    plan: dict[str, object] = {
        "profile_version": ICLOUD_EXPORT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 38,
        "gap_id": "#38",
        "batch_id": "commercial-uplift-036-040",
        "qc_prep_item_number": 44,
        "artifact_type": artifact_type,
        "service": service or "unknown",
        "product_family": product_family,
        "source_format": optional_text(details.get("source_format")),
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "cloud_export_import_manifest_sha256": optional_text(import_manifest.get("manifest_sha256")),
        "icloud_export_parser_manifest_sha256": optional_text(parser_manifest.get("manifest_sha256")),
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "validation_commands": [
            "source-apple-export-scope-manifest",
            "apple-icloud-provider-native-export-or-web-diff",
            "icloud-known-answer-run",
            "icloud-photos-sidecar-exif-album-share-validation",
            "independent-icloud-export-review",
        ],
        "evidence_slots": slots,
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": blocking_slot_count,
        "blockers": list(ICLOUD_EXPORT_REPORT_GRADE_VALIDATION_BLOCKERS),
        "required_before_report": [
            "attach Apple privacy/iCloud export scope, account owner proof, export timestamp, and original source hash/completeness proof",
            "diff high-value account, iCloud Drive, Photos, Mail, and device rows against Apple/iCloud native/provider evidence",
            "validate ADP, shared album, EXIF/sidecar, album/share/comment/like, third-party container, and schema-version semantics",
            "attach independent review before commercial-grade or testimony-grade claims",
        ],
    }
    plan["manifest_sha256"] = stable_cloud_json_sha256(
        {key: value for key, value in plan.items() if key != "manifest_sha256"}
    )
    return plan


def build_m365_export_parser_manifest(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """#39 Microsoft 365/Teams/OneDrive/SharePoint export source manifest."""
    review_profile = (
        details.get("m365_export_review_profile")
        if isinstance(details.get("m365_export_review_profile"), Mapping)
        else {}
    )
    import_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    workload_family = optional_text(review_profile.get("workload_family")) or m365_workload_family(
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
    )
    row_pivots = {
        key: optional_text(details.get(key))
        for key in (
            "message_id",
            "reply_to_message_id",
            "chat_id",
            "channel_id",
            "team_id",
            "sender",
            "attachment_count",
            "reaction_count",
            "file_id",
            "file_name",
            "owner",
            "permission_count",
            "sharing_link_count",
            "version_id",
            "deleted_status",
            "operation",
            "actor",
            "ip_address",
            "object_id",
            "timestamp",
            "url_sha256",
            "message_text_sha256",
            "archive_entry_name",
            "archive_json_row_index",
            "archive_csv_row_index",
            "csv_row_index",
        )
        if optional_text(details.get(key))
    }
    row_payload = {
        "artifact_type": artifact_type,
        "service": service,
        "workload_family": workload_family,
        "source_index": source_index,
        "source_path": source_path,
        "source_sha256": source_hashes.get("sha256", ""),
        "row_pivots": row_pivots,
        "message_text_sha256": optional_text(details.get("message_text_sha256")),
        "url_sha256": optional_text(details.get("url_sha256")),
    }
    manifest: dict[str, object] = {
        "manifest_version": "m365-export-parser-manifest-v1",
        "item_number": 39,
        "batch_id": "commercial-uplift-036-040",
        "gap_id": "#39",
        "qc_prep_item_number": 45,
        "qc_prep_item_goal": CLOUD_QC_PREP_GOALS[45],
        "qc_prep_contract": dict(CLOUD_QC_PREP_CONTRACTS[45]),
        "artifact_type": artifact_type,
        "service": service or "unknown",
        "workload_family": workload_family,
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "row_citation": {
            **row_payload,
            "row_hash": stable_cloud_json_sha256(row_payload),
            "source_viewer_locator": {
                "viewer": "m365-export-workload-row",
                "source_path": source_path,
                "source_index": source_index,
                "workload_family": workload_family,
                "row_pivots": row_pivots,
            },
        },
        "parser_tracks": [
            {
                "track": "purview-graph-exchange-teams-onedrive-audit-json-import",
                "status": "implemented",
                "reportable_as": "m365-export-triage-pivot",
            },
            {
                "track": "tenant-custodian-query-scope-retention-proof",
                "status": "operator-supplied-evidence-required",
                "reportable_as": "not-tenant-or-scope-complete",
            },
            {
                "track": "teams-compliance-sharepoint-permission-provider-diff",
                "status": "known-answer-and-provider-diff-required",
                "reportable_as": "not-provider-complete",
            },
        ],
        "workload_review": {
            "profile_version": optional_text(review_profile.get("profile_version")),
            "expected_primary_pivots": list(review_profile.get("expected_primary_pivots") or []),
            "present_primary_pivots": list(review_profile.get("present_primary_pivots") or []),
            "primary_pivot_present": bool(review_profile.get("primary_pivot_present")),
            "source_path_hints": dict(review_profile.get("source_path_hints") or {}),
            "graph_api_scope_status": optional_text(review_profile.get("graph_api_scope_status")),
            "teams_compliance_record_status": optional_text(review_profile.get("teams_compliance_record_status")),
            "sharepoint_permission_graph_status": optional_text(review_profile.get("sharepoint_permission_graph_status")),
            "retention_hold_policy_status": optional_text(review_profile.get("retention_hold_policy_status")),
            "deleted_or_version_history_status": optional_text(review_profile.get("deleted_or_version_history_status")),
            "provider_native_diff_status": optional_text(review_profile.get("provider_native_diff_status")),
        },
        "import_manifest_ref": {
            "manifest_sha256": optional_text(import_manifest.get("manifest_sha256")),
            "source_viewer_locator_present": isinstance(import_manifest.get("source_viewer_locator"), Mapping),
        },
        "validation": {
            "source_hash_present": bool(source_hashes.get("sha256")),
            "primary_pivot_present": bool(review_profile.get("primary_pivot_present")),
            "purview_export_manifest_attached": False,
            "tenant_scope_verified": False,
            "teams_compliance_record_reconciled": False,
            "sharepoint_permission_graph_built": False,
            "retention_deleted_version_state_validated": False,
            "provider_native_diff_attached": False,
            "commercial_grade": False,
        },
        "large_data_controls": {
            "metadata_collapsed_by_default": True,
            "viewer_default": "m365-workload-virtualized-row-review",
            "raw_values_redacted_by_default": True,
            "row_pivot_count": len(row_pivots),
        },
        "commercial_blockers": [
            "m365-purview-ediscovery-export-scope-required",
            "m365-tenant-custodian-query-original-package-hash-required",
            "teams-compliance-record-reconciliation-required",
            "sharepoint-onedrive-permission-graph-required",
            "retention-hold-deleted-version-history-validation-required",
            "m365-provider-native-diff-required",
        ],
        "required_before_report": [
            "attach Purview/eDiscovery export manifest, tenant/custodian scope, query, export timestamp, and original package hash",
            "validate Graph API scopes, pagination, throttling, and workload coverage when Graph/API collection is used",
            "reconcile Teams messages with Exchange compliance records, attachments, reactions, edits, and deletes",
            "validate OneDrive/SharePoint permissions, file versions, retention holds, deleted state, and audit retention",
            "diff selected rows against Purview, Graph, Exchange eDiscovery, Teams admin, or provider known-answer output",
        ],
        "reporting_status": "m365-export-review-ready-not-commercial-grade",
    }
    manifest["manifest_sha256"] = stable_cloud_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_m365_export_report_grade_validation_plan(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """#39 report-grade evidence slots for M365/Teams/OneDrive/SharePoint rows."""

    review_profile = (
        details.get("m365_export_review_profile")
        if isinstance(details.get("m365_export_review_profile"), Mapping)
        else {}
    )
    parser_manifest = (
        details.get("m365_export_parser_manifest")
        if isinstance(details.get("m365_export_parser_manifest"), Mapping)
        else {}
    )
    import_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    validation_checks = (
        details.get("validation_checks")
        if isinstance(details.get("validation_checks"), Mapping)
        else {}
    )
    row_citation = (
        parser_manifest.get("row_citation")
        if isinstance(parser_manifest.get("row_citation"), Mapping)
        else {}
    )
    row_pivots = row_citation.get("row_pivots") if isinstance(row_citation.get("row_pivots"), Mapping) else {}
    workload_family = optional_text(review_profile.get("workload_family")) or m365_workload_family(
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
    )
    is_teams = workload_family == "teams"
    is_file = workload_family == "onedrive-sharepoint"
    is_audit = workload_family == "audit"
    has_source_hash = bool(source_hashes.get("sha256"))
    has_row_citation = bool(row_citation.get("row_hash"))
    has_source_viewer = isinstance(row_citation.get("source_viewer_locator"), Mapping)
    has_workload_pivot = bool(review_profile.get("primary_pivot_present") or row_pivots)
    has_teams_message_pivot = bool(
        details.get("message_id")
        or details.get("chat_id")
        or details.get("channel_id")
        or details.get("team_id")
        or details.get("message_text_sha256")
    )
    has_teams_inventory = bool(
        validation_checks.get("teams_message_review_profile_emitted")
        or validation_checks.get("teams_attachment_inventory_emitted")
        or validation_checks.get("teams_reaction_inventory_emitted")
    )
    has_file_identity = bool(details.get("file_id") or details.get("file_name") or details.get("url_sha256"))
    has_permission_inventory = bool(
        validation_checks.get("m365_file_permission_review_profile_emitted")
        or isinstance(details.get("m365_file_permission_review_profile"), Mapping)
    )
    has_file_state_inventory = bool(
        validation_checks.get("m365_file_state_review_profile_emitted")
        or isinstance(details.get("m365_file_state_review_profile"), Mapping)
    )
    has_audit_pivot = bool(
        details.get("operation") or details.get("actor") or details.get("ip_address") or details.get("object_id")
    )

    def slot(
        slot_id: str,
        status: str,
        *,
        blocking: bool,
        evidence: Mapping[str, object] | None = None,
        required_before_report: Sequence[str] | None = None,
    ) -> dict[str, object]:
        return {
            "id": slot_id,
            "status": status,
            "blocking": blocking,
            "evidence": dict(evidence or {}),
            "required_before_report": list(required_before_report or []),
        }

    slots = [
        slot(
            "source-m365-export-hash-integrity",
            "complete" if has_source_hash else "missing",
            blocking=not has_source_hash,
            evidence={"source_sha256": source_hashes.get("sha256", "")},
            required_before_report=["preserve the original M365/Purview/Graph export or copied source hash"],
        ),
        slot(
            "m365-row-citation",
            "complete" if has_row_citation else "missing",
            blocking=not has_row_citation,
            evidence={
                "row_hash": optional_text(row_citation.get("row_hash")),
                "source_index": source_index,
                "artifact_type": artifact_type,
            },
            required_before_report=["cite row hash, source index, workload family, and source path"],
        ),
        slot(
            "m365-workload-pivot-inventory",
            "complete" if has_workload_pivot else "missing",
            blocking=not has_workload_pivot,
            evidence={
                "workload_family": workload_family,
                "present_primary_pivots": list(review_profile.get("present_primary_pivots") or []),
                "row_pivot_keys": sorted(str(key) for key in row_pivots.keys()),
            },
            required_before_report=["verify workload-specific pivots identify the mail/message/file/audit row"],
        ),
        slot(
            "m365-source-viewer-locator",
            "complete" if has_source_viewer else "missing",
            blocking=not has_source_viewer,
            evidence={"viewer": "m365-export-workload-row" if has_source_viewer else ""},
            required_before_report=["open the M365 workload-row viewer before report selection"],
        ),
        slot(
            "teams-message-thread-pivot",
            "complete" if is_teams and has_teams_message_pivot else ("not-applicable" if not is_teams else "missing"),
            blocking=is_teams and not has_teams_message_pivot,
            evidence={
                "message_id": optional_text(details.get("message_id")),
                "chat_id": optional_text(details.get("chat_id")),
                "channel_id": optional_text(details.get("channel_id")),
                "team_id": optional_text(details.get("team_id")),
                "reply_to_message_id": optional_text(details.get("reply_to_message_id")),
            },
            required_before_report=["tie Teams rows to chat/channel/thread/message identifiers before report use"],
        ),
        slot(
            "teams-attachment-reaction-inventory",
            "complete" if is_teams and has_teams_inventory else ("not-applicable" if not is_teams else "missing"),
            blocking=is_teams and not has_teams_inventory,
            evidence={
                "attachment_count": int(details.get("attachment_count") or 0),
                "reaction_count": int(details.get("reaction_count") or 0),
                "attachment_profile_present": isinstance(details.get("teams_attachment_review_profile"), Mapping),
                "reaction_profile_present": isinstance(details.get("teams_reaction_review_profile"), Mapping),
            },
            required_before_report=["validate Teams attachment bytes, hosted content, reactions, edits, and deletes against provider evidence"],
        ),
        slot(
            "onedrive-sharepoint-file-permission-pivot",
            "complete" if is_file and has_file_identity and has_permission_inventory else (
                "not-applicable" if not is_file else "missing"
            ),
            blocking=is_file and not (has_file_identity and has_permission_inventory),
            evidence={
                "file_id": optional_text(details.get("file_id")),
                "file_name": optional_text(details.get("file_name")),
                "permission_count": int(details.get("permission_count") or 0),
                "sharing_link_count": int(details.get("sharing_link_count") or 0),
            },
            required_before_report=["validate SharePoint/OneDrive permission graph and sharing link scope"],
        ),
        slot(
            "onedrive-sharepoint-version-deleted-retention-pivot",
            "complete" if is_file and has_file_state_inventory else ("not-applicable" if not is_file else "missing"),
            blocking=is_file and not has_file_state_inventory,
            evidence={
                "version_id": optional_text(details.get("version_id")),
                "version_count": int(details.get("version_count") or 0),
                "deleted_status": optional_text(details.get("deleted_status")),
                "retention_label": optional_text(details.get("retention_label")),
            },
            required_before_report=["validate version history, retention hold, recycle-bin, and deleted-state semantics"],
        ),
        slot(
            "m365-audit-operation-pivot",
            "complete" if is_audit and has_audit_pivot else ("not-applicable" if not is_audit else "missing"),
            blocking=is_audit and not has_audit_pivot,
            evidence={
                "operation": optional_text(details.get("operation")),
                "actor_present": bool(details.get("actor")),
                "ip_address_present": bool(details.get("ip_address")),
                "object_id": optional_text(details.get("object_id")),
            },
            required_before_report=["validate audit workload, retention window, actor/object attribution, and provider completeness"],
        ),
        slot(
            "m365-ediscovery-scope-manifest",
            "external-scope-manifest-required",
            blocking=True,
            evidence={
                "purview_export_manifest_attached": bool(review_profile.get("purview_export_manifest_attached")),
                "provider_scope_verified": bool(validation_checks.get("provider_scope_verified")),
            },
            required_before_report=["attach Purview/eDiscovery export manifest, tenant, custodian, query, and export timestamp"],
        ),
        slot(
            "m365-original-export-package-hash",
            "external-package-proof-required",
            blocking=True,
            evidence={
                "archive_entry_name": optional_text(details.get("archive_entry_name")),
                "archive_embedded_row": bool(validation_checks.get("archive_embedded_row")),
                "original_export_hash_verified": bool(validation_checks.get("original_export_hash_verified")),
            },
            required_before_report=["prove original eDiscovery/Graph export package completeness and SHA256"],
        ),
        slot(
            "m365-graph-scope-pagination-throttle",
            "external-api-run-required",
            blocking=True,
            evidence={"graph_api_scope_status": optional_text(review_profile.get("graph_api_scope_status"))},
            required_before_report=["validate Graph scopes, pagination cursors, throttling/backoff, and workload coverage"],
        ),
        slot(
            "teams-exchange-compliance-reconciliation",
            "pending-provider-reconcile" if is_teams else "not-applicable",
            blocking=is_teams,
            evidence={
                "teams_compliance_record_status": optional_text(
                    review_profile.get("teams_compliance_record_status")
                )
            },
            required_before_report=["reconcile Teams rows with Exchange compliance records and provider-native exports"],
        ),
        slot(
            "sharepoint-permission-graph-reconciliation",
            "pending-provider-graph" if is_file else "not-applicable",
            blocking=is_file,
            evidence={
                "sharepoint_permission_graph_status": optional_text(
                    review_profile.get("sharepoint_permission_graph_status")
                )
            },
            required_before_report=["build and validate SharePoint/OneDrive permission and sharing graph"],
        ),
        slot(
            "m365-retention-deleted-version-validation",
            "pending-retention-diff" if is_file or is_audit else "not-applicable",
            blocking=is_file or is_audit,
            evidence={
                "retention_hold_policy_status": optional_text(review_profile.get("retention_hold_policy_status")),
                "deleted_or_version_history_status": optional_text(
                    review_profile.get("deleted_or_version_history_status")
                ),
            },
            required_before_report=["validate retention holds, deleted items, recycle-bin state, and version history against provider evidence"],
        ),
        slot(
            "m365-provider-native-row-diff",
            "pending-cross-tool-validate",
            blocking=True,
            evidence={"provider_native_diff_status": optional_text(review_profile.get("provider_native_diff_status"))},
            required_before_report=["diff selected rows against Purview, Graph, Exchange eDiscovery, Teams admin, or known-answer output"],
        ),
        slot(
            "microsoft-provider-schema-version-tracking",
            "external-schema-matrix-required",
            blocking=True,
            evidence={"parser_version": PARSER_VERSION, "source_format": optional_text(details.get("source_format"))},
            required_before_report=["track M365/Purview/Graph export schema versions and parser compatibility by export date"],
        ),
        slot(
            "independent-m365-export-review",
            "independent-review-required",
            blocking=True,
            evidence={"gap_id": "#39"},
            required_before_report=["attach independent reviewer signoff before commercial/report-grade wording"],
        ),
    ]
    ready_slot_count = sum(1 for item in slots if item["status"] == "complete")
    blocking_slot_count = sum(1 for item in slots if item["blocking"])
    plan: dict[str, object] = {
        "profile_version": M365_EXPORT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 39,
        "gap_id": "#39",
        "batch_id": "commercial-uplift-036-040",
        "qc_prep_item_number": 45,
        "artifact_type": artifact_type,
        "service": service or "unknown",
        "workload_family": workload_family,
        "source_format": optional_text(details.get("source_format")),
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "cloud_export_import_manifest_sha256": optional_text(import_manifest.get("manifest_sha256")),
        "m365_export_parser_manifest_sha256": optional_text(parser_manifest.get("manifest_sha256")),
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "validation_commands": [
            "source-m365-purview-ediscovery-scope-manifest",
            "m365-provider-native-purview-graph-exchange-teams-diff",
            "m365-known-answer-run",
            "teams-compliance-attachment-reaction-reconciliation",
            "sharepoint-onedrive-permission-retention-version-validation",
            "independent-m365-export-review",
        ],
        "evidence_slots": slots,
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": blocking_slot_count,
        "blockers": list(M365_EXPORT_REPORT_GRADE_VALIDATION_BLOCKERS),
        "required_before_report": [
            "attach Purview/eDiscovery/Graph export scope, tenant/custodian/query proof, export timestamp, and original package hash",
            "diff high-value mail, Teams, OneDrive, SharePoint, and audit rows against Microsoft provider-native evidence",
            "validate Teams compliance records, attachments, reactions, edit/delete state, SharePoint permission graph, retention, deleted-state, version history, audit retention, and schema-version semantics",
            "attach independent review before commercial-grade or testimony-grade claims",
        ],
    }
    plan["manifest_sha256"] = stable_cloud_json_sha256(
        {key: value for key, value in plan.items() if key != "manifest_sha256"}
    )
    return plan


def stable_cloud_json_sha256(value: Mapping[str, object] | list[object] | str) -> str:
    if isinstance(value, str):
        payload = value
    else:
        payload = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()


def cloud_reportability_decision(
    *,
    item_numbers: list[int],
    family: str,
    service: str,
    validation_checks: Mapping[str, object],
    failed_validation_matrix_ids: list[str],
    failed_issue_matrix_ids: list[str],
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = {str(item) for item in report_grade.get("blockers") or CLOUD_REPORT_GRADE_BLOCKERS if str(item)}
    blockers.update(f"matrix:{item}" for item in failed_validation_matrix_ids)
    blockers.update(f"issue:{item}" for item in failed_issue_matrix_ids)
    if not validation_checks.get("provider_scope_verified"):
        blockers.add("provider-export-scope-not-verified")
    if not validation_checks.get("original_export_hash_verified"):
        blockers.add("original-cloud-export-hash-not-verified")
    if not validation_checks.get("provider_known_answer_validated"):
        blockers.add("provider-known-answer-corpus-not-attached")
    trusted_diff = trusted_diff or {}
    if trusted_diff.get("status") != "pass":
        for number in item_numbers:
            blocker = CLOUD_TRUSTED_DIFF_BLOCKERS.get(number)
            if blocker:
                blockers.add(blocker)
    primary = item_numbers[0] if item_numbers else 37
    decisions = {
        37: ("do-not-report-google-takeout-as-product-matrix-complete", "google-export-triage-pivot"),
        38: ("do-not-report-icloud-export-as-account-or-photo-complete", "icloud-export-triage-pivot"),
        39: ("do-not-report-m365-export-as-tenant-or-permission-complete", "m365-export-triage-pivot"),
    }
    decision, allowed_use = decisions.get(primary, ("do-not-report-cloud-export-as-commercial-grade", "cloud-export-triage-pivot"))
    return {
        "profile_version": "cloud-export-reportability-decision-v1",
        "commercial_gap_ids": [f"#{number}" for number in item_numbers],
        "qc_prep_item_numbers": cloud_qc_prep_item_numbers(family),
        "qc_prep_contracts": cloud_qc_prep_contracts(family),
        "decision": decision,
        "allowed_use": allowed_use,
        "family": family,
        "service": service,
        "blockers": sorted(blockers),
        "failed_validation_matrix_ids": list(failed_validation_matrix_ids),
        "failed_issue_matrix_ids": list(failed_issue_matrix_ids),
        "source_subject_or_object": optional_text(
            details.get("subject") or details.get("file_name") or details.get("chat_id") or details.get("account_email")
        ),
        "ready_for_court_report": False,
        "required_before_report": [
            "attach provider export/API scope, account ownership proof, timestamps/timezone notes, and original export hashes",
            "validate rows against provider-native views or known-answer exports",
            "attach a passing trusted provider/export diff for every claimed Google, iCloud, or Microsoft row family",
            "document retention/deleted-state, sharing/permission, sidecar, and product-scope limitations",
        ],
    }


def cloud_qc_prep_item_numbers(family: str) -> list[int]:
    item_number = CLOUD_QC_PREP_ITEMS.get(family)
    return [item_number] if item_number else []


def cloud_qc_prep_contracts(family: str) -> list[dict[str, object]]:
    return [dict(CLOUD_QC_PREP_CONTRACTS[number]) for number in cloud_qc_prep_item_numbers(family)]


def cloud_core_accuracy_gates(
    *,
    gap_ids: list[str],
    family: str,
    service: str,
    artifact_type: str,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
    source_index: int,
    source_path: str,
) -> list[dict[str, object]]:
    validation = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    evidence_refs = [
        f"source_path:{source_path}",
        f"source_index:{source_index}",
        f"service:{service}",
        f"artifact_type:{artifact_type}",
    ]
    if source_hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{source_hashes['sha256']}")
    export_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    if export_manifest.get("manifest_sha256"):
        evidence_refs.append(f"cloud_export_manifest_sha256:{export_manifest['manifest_sha256']}")
    google_manifest = (
        details.get("google_takeout_parser_manifest")
        if isinstance(details.get("google_takeout_parser_manifest"), Mapping)
        else {}
    )
    if google_manifest.get("manifest_sha256"):
        evidence_refs.append(f"google_takeout_parser_manifest_sha256:{google_manifest['manifest_sha256']}")
    google_report_plan = (
        details.get("google_takeout_report_grade_validation_plan")
        if isinstance(details.get("google_takeout_report_grade_validation_plan"), Mapping)
        else {}
    )
    if google_report_plan.get("manifest_sha256"):
        evidence_refs.append(
            f"google_takeout_report_grade_validation_plan_sha256:{google_report_plan['manifest_sha256']}"
        )
    icloud_manifest = (
        details.get("icloud_export_parser_manifest")
        if isinstance(details.get("icloud_export_parser_manifest"), Mapping)
        else {}
    )
    if icloud_manifest.get("manifest_sha256"):
        evidence_refs.append(f"icloud_export_parser_manifest_sha256:{icloud_manifest['manifest_sha256']}")
    icloud_report_plan = (
        details.get("icloud_export_report_grade_validation_plan")
        if isinstance(details.get("icloud_export_report_grade_validation_plan"), Mapping)
        else {}
    )
    if icloud_report_plan.get("manifest_sha256"):
        evidence_refs.append(
            f"icloud_export_report_grade_validation_plan_sha256:{icloud_report_plan['manifest_sha256']}"
        )
    m365_manifest = (
        details.get("m365_export_parser_manifest")
        if isinstance(details.get("m365_export_parser_manifest"), Mapping)
        else {}
    )
    if m365_manifest.get("manifest_sha256"):
        evidence_refs.append(f"m365_export_parser_manifest_sha256:{m365_manifest['manifest_sha256']}")
    m365_report_plan = (
        details.get("m365_export_report_grade_validation_plan")
        if isinstance(details.get("m365_export_report_grade_validation_plan"), Mapping)
        else {}
    )
    if m365_report_plan.get("manifest_sha256"):
        evidence_refs.append(
            f"m365_export_report_grade_validation_plan_sha256:{m365_report_plan['manifest_sha256']}"
        )
    archive_manifest = (
        details.get("cloud_archive_manifest")
        if isinstance(details.get("cloud_archive_manifest"), Mapping)
        else {}
    )
    if archive_manifest.get("manifest_sha256"):
        evidence_refs.append(f"cloud_archive_manifest_sha256:{archive_manifest['manifest_sha256']}")
    trusted_diff = details.get("cloud_trusted_diff") if isinstance(details.get("cloud_trusted_diff"), Mapping) else {}
    if trusted_diff:
        evidence_refs.append(f"trusted_diff_status:{trusted_diff.get('status', '')}")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    gates: list[dict[str, object]] = []
    for gap_id in gap_ids:
        number = int(gap_id.strip("#"))
        satisfied: list[str] = []
        if number == 37:
            if family == "google" or "google" in service or "gmail" in service:
                satisfied.append("Google service/profile detection")
            if details.get("cloud_provider_strategy_profile"):
                satisfied.append("Google Takeout product matrix strategy")
            if details.get("google_takeout_review_profile"):
                satisfied.append("Google Takeout product review profile")
            if validation.get("google_takeout_row_pivot_present"):
                satisfied.append("Google Takeout row pivot inventory")
            if artifact_type in {"cloud-mail", "cloud-file", "cloud-activity", "cloud-location"}:
                satisfied.append("Gmail/Drive/Activity/Location normalization")
            if source_hashes.get("sha256") and not validation.get("provider_scope_verified"):
                satisfied.append("source hash and export-scope warning")
            if details.get("commercial_grade_blockers"):
                satisfied.append("sidecar/media/linkage limitation")
                satisfied.append("provider schema/timezone warning")
            if export_manifest:
                satisfied.append("cloud export import manifest")
                if isinstance(export_manifest.get("source_viewer_locator"), Mapping):
                    satisfied.append("cloud export source locator")
            if archive_manifest:
                satisfied.append("cloud provider archive manifest")
            if google_manifest:
                satisfied.append("Google Takeout parser manifest")
                if isinstance(google_manifest.get("row_citation"), Mapping) and google_manifest.get("row_citation", {}).get("row_hash"):
                    satisfied.append("Google Takeout source row citation")
                if isinstance(google_manifest.get("large_data_controls"), Mapping) and google_manifest.get("large_data_controls", {}).get("viewer_default"):
                    satisfied.append("Google Takeout review viewer controls")
            if google_report_plan:
                satisfied.append("Google Takeout report-grade validation plan")
                if int(google_report_plan.get("ready_slot_count") or 0) >= 4:
                    satisfied.append("Google Takeout report-grade ready slots")
            if trusted_diff.get("status") == "pass" and int(trusted_diff.get("gap_number") or 0) == 37:
                satisfied.append("trusted Google Takeout/provider diff pass")
        elif number == 38:
            if family == "apple-icloud" or "icloud" in service or "apple" in service:
                satisfied.append("Apple/iCloud service profile detection")
            if details.get("cloud_provider_strategy_profile"):
                satisfied.append("iCloud export scope strategy")
            if details.get("icloud_export_review_profile"):
                satisfied.append("iCloud account/file/photo review profile")
            if validation.get("icloud_row_pivot_present"):
                satisfied.append("iCloud row pivot inventory")
            if artifact_type in {"cloud-account", "cloud-file", "cloud-mail"}:
                satisfied.append("account/file/photo metadata normalization")
            if source_hashes.get("sha256") and not validation.get("provider_scope_verified"):
                satisfied.append("source hash and export-scope warning")
            if details.get("commercial_grade_blockers"):
                satisfied.append("ADP/shared-album limitation warning")
                satisfied.append("provider retention/schema warning")
            if export_manifest:
                satisfied.append("cloud export import manifest")
                if isinstance(export_manifest.get("source_viewer_locator"), Mapping):
                    satisfied.append("cloud export source locator")
            if archive_manifest:
                satisfied.append("cloud provider archive manifest")
            if icloud_manifest:
                satisfied.append("iCloud export parser manifest")
                if isinstance(icloud_manifest.get("row_citation"), Mapping) and icloud_manifest.get("row_citation", {}).get("row_hash"):
                    satisfied.append("iCloud export source row citation")
                if isinstance(icloud_manifest.get("large_data_controls"), Mapping) and icloud_manifest.get("large_data_controls", {}).get("viewer_default"):
                    satisfied.append("iCloud export review viewer controls")
            if icloud_report_plan:
                satisfied.append("iCloud export report-grade validation plan")
                if int(icloud_report_plan.get("ready_slot_count") or 0) >= 4:
                    satisfied.append("iCloud export report-grade ready slots")
            if trusted_diff.get("status") == "pass" and int(trusted_diff.get("gap_number") or 0) == 38:
                satisfied.append("trusted iCloud/provider export diff pass")
        elif number == 39:
            if family == "microsoft-365" or "microsoft" in service or "teams" in service or "onedrive" in service:
                satisfied.append("Microsoft 365 service profile detection")
            if details.get("cloud_provider_strategy_profile"):
                satisfied.append("M365/Teams eDiscovery strategy")
            if details.get("m365_export_review_profile"):
                satisfied.append("M365 workload review profile")
            if validation.get("m365_row_pivot_present"):
                satisfied.append("M365 row pivot inventory")
            if artifact_type in {"cloud-mail", "cloud-file", "cloud-message", "cloud-audit"}:
                satisfied.append("mail/file/message/audit normalization")
            if source_hashes.get("sha256") and not validation.get("provider_scope_verified"):
                satisfied.append("source hash and eDiscovery/export warning")
            if details.get("commercial_grade_blockers"):
                satisfied.append("permissions/retention/deleted limitation")
                satisfied.append("provider schema/timestamp warning")
            if export_manifest:
                satisfied.append("cloud export import manifest")
                if isinstance(export_manifest.get("source_viewer_locator"), Mapping):
                    satisfied.append("cloud export source locator")
            if archive_manifest:
                satisfied.append("cloud provider archive manifest")
            if m365_manifest:
                satisfied.append("M365 export parser manifest")
                if isinstance(m365_manifest.get("row_citation"), Mapping) and m365_manifest.get("row_citation", {}).get("row_hash"):
                    satisfied.append("M365 export source row citation")
                if isinstance(m365_manifest.get("large_data_controls"), Mapping) and m365_manifest.get("large_data_controls", {}).get("viewer_default"):
                    satisfied.append("M365 export review viewer controls")
            if m365_report_plan:
                satisfied.append("M365 export report-grade validation plan")
                if int(m365_report_plan.get("ready_slot_count") or 0) >= 4:
                    satisfied.append("M365 export report-grade ready slots")
            if trusted_diff.get("status") == "pass" and int(trusted_diff.get("gap_number") or 0) == 39:
                satisfied.append("trusted M365/eDiscovery export diff pass")
        gates.append(build_accuracy_gate(number, satisfied_checks=satisfied, evidence_refs=evidence_refs))
    return gates


def build_cloud_export_trusted_diff(
    gap_number: int,
    rapid_rows: Iterable[Mapping[str, object]],
    trusted_rows: Iterable[Mapping[str, object]],
    *,
    trusted_tool: str,
    comparison_id: str = "cloud-export-trusted-diff",
) -> dict[str, object]:
    accepted_tools = CLOUD_TRUSTED_DIFF_TOOLS.get(gap_number, set())
    rapid_index = {_cloud_diff_key(row): _cloud_diff_values(row) for row in rapid_rows}
    trusted_index = {_cloud_diff_key(row): _cloud_diff_values(row) for row in trusted_rows}
    rapid_index.pop("", None)
    trusted_index.pop("", None)
    missing_in_trusted = sorted(key for key in rapid_index if key not in trusted_index)
    unexpected_in_trusted = sorted(key for key in trusted_index if key not in rapid_index)
    mismatches: list[dict[str, object]] = []
    for key in sorted(set(rapid_index).intersection(trusted_index)):
        rapid = rapid_index[key]
        trusted = trusted_index[key]
        for field in (
            "service",
            "event_type",
            "timestamp",
            "subject",
            "message_id",
            "file_id",
            "file_name",
            "chat_id",
            "operation",
            "account_email",
            "body_sha256",
            "message_text_sha256",
            "url_sha256",
        ):
            left = rapid.get(field)
            right = trusted.get(field)
            if left not in (None, "") and right not in (None, "") and str(left) != str(right):
                mismatches.append({"row_key": key, "field": field, "rapid": str(left), "trusted": str(right)})
    tool_key = trusted_tool.strip().lower()
    tool_accepted = tool_key in accepted_tools
    status = (
        "pass"
        if tool_accepted
        and rapid_index
        and trusted_index
        and not missing_in_trusted
        and not unexpected_in_trusted
        and not mismatches
        else "fail"
    )
    return {
        "profile_version": "cloud-export-trusted-diff-v1",
        "comparison_id": comparison_id,
        "gap_number": gap_number,
        "status": status,
        "blocker_id": "" if status == "pass" else CLOUD_TRUSTED_DIFF_BLOCKERS.get(gap_number, "cloud-provider-diff-required"),
        "trusted_tool": trusted_tool,
        "trusted_tool_accepted": tool_accepted,
        "accepted_trusted_tools": sorted(accepted_tools),
        "rapid_row_count": len(rapid_index),
        "trusted_row_count": len(trusted_index),
        "matched_row_count": len(set(rapid_index).intersection(trusted_index)),
        "missing_in_trusted": missing_in_trusted[:200],
        "unexpected_in_trusted": unexpected_in_trusted[:200],
        "mismatched_fields": mismatches[:200],
        "evidence_summary": "Rapid cloud rows match trusted provider/export rows" if status == "pass" else "Trusted provider/export diff is missing or mismatched",
    }


def _cloud_diff_key(row: Mapping[str, object]) -> str:
    values = _cloud_diff_values(row)
    for field in ("message_id", "file_id", "chat_id", "account_email"):
        if values.get(field):
            return f"{field}:{values[field]}"
    parts = [
        str(values.get("service") or ""),
        str(values.get("event_type") or ""),
        str(values.get("timestamp") or ""),
        str(values.get("subject") or values.get("file_name") or values.get("operation") or ""),
        str(values.get("source_index") or ""),
    ]
    return "cloud-fingerprint:" + sha256_text("|".join(parts))


def _cloud_diff_values(row: Mapping[str, object]) -> dict[str, object]:
    source = row.get("details") if isinstance(row.get("details"), Mapping) else row
    return {
        "source_index": source.get("source_index"),
        "service": source.get("service"),
        "event_type": source.get("event_type"),
        "timestamp": source.get("timestamp"),
        "subject": source.get("subject"),
        "message_id": source.get("message_id"),
        "file_id": source.get("file_id"),
        "file_name": source.get("file_name"),
        "chat_id": source.get("chat_id"),
        "operation": source.get("operation"),
        "account_email": source.get("account_email"),
        "body_sha256": source.get("body_sha256"),
        "message_text_sha256": source.get("message_text_sha256"),
        "url_sha256": source.get("url_sha256"),
    }


def cloud_provider_profile(family: str, service: str) -> dict[str, object]:
    profile = CLOUD_PROVIDER_PROFILES.get(family, {})
    return {
        "family": family,
        "service": service or "unknown",
        "known_profile": bool(profile),
        "service_candidates": list(profile.get("services", ())),
        "collection_modes": list(profile.get("collection_modes", ("export", "api"))),
        "known_gaps": list(profile.get("known_gaps", ("provider-schema-version-validation",))),
        "reporting_boundary": "provider-export-scoped-until-source-scope-and-retention-validated",
    }


def cloud_provider_strategy_profile(
    *,
    family: str,
    service: str,
    artifact_type: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    tracks = {
        "google": "google-takeout-product-matrix-validation",
        "apple-icloud": "icloud-export-account-photo-file-scope-validation",
        "microsoft-365": "m365-purview-graph-ediscovery-validation",
        "collaboration-saas": "collaboration-saas-admin-export-scope-validation",
    }
    product_matrix = {
        "google": [
            "Gmail messages/MBOX or JSON exports",
            "Drive file metadata and file bytes",
            "Photos media plus JSON sidecars/EXIF",
            "My Activity products and browser/search history",
            "Location History timeline records",
        ],
        "apple-icloud": [
            "Apple ID account export",
            "iCloud Drive file inventory",
            "iCloud Photos EXIF/album/share metadata",
            "Mail/Contacts/Calendar client-export differences",
            "device/account association metadata",
        ],
        "microsoft-365": [
            "Purview/eDiscovery mail and Teams exports",
            "Graph API messages/files/audit rows",
            "OneDrive and SharePoint file metadata",
            "Teams reactions/attachments/compliance records",
            "tenant audit, retention, hold, and permission context",
        ],
        "collaboration-saas": [
            "workspace export scope",
            "threads/reactions/edits/deletes where available",
            "file sharing/version state",
            "admin audit and legal-hold scope",
        ],
    }
    expected_pivots = {
        "cloud-mail": ["message_id", "subject", "sender/recipient", "body hash", "attachment count"],
        "cloud-file": ["file_id", "file_name", "web/download URL hash", "owner", "size"],
        "cloud-message": ["chat/channel/team id", "message id", "sender", "message hash", "attachment/reaction fields"],
        "cloud-audit": ["operation", "actor", "IP address", "user agent", "object id"],
        "cloud-account": ["account email", "account name", "created timestamp", "device/account relation"],
        "cloud-location": ["timestamp", "latitude", "longitude", "accuracy", "source device"],
        "cloud-activity": ["timestamp", "title", "products", "detail rows", "source device"],
    }
    blockers = [
        "provider-export-scope-not-verified",
        "original-cloud-export-hash-not-verified",
        "provider-known-answer-corpus-not-attached",
    ]
    if family == "google":
        blockers.append("takeout-selected-products-and-sidecars-not-fully-merged")
    elif family == "apple-icloud":
        blockers.append("icloud-adp-shared-album-third-party-container-limits-not-validated")
    elif family == "microsoft-365":
        blockers.append("m365-retention-hold-permission-graph-not-validated")
    else:
        blockers.append("workspace-plan-admin-export-scope-not-validated")
    return {
        "profile_version": "cloud-provider-strategy-v1",
        "family": family,
        "service": service or "unknown",
        "artifact_type": artifact_type,
        "selected_track": tracks.get(family, "generic-cloud-export-scope-validation"),
        "provider_product_matrix": product_matrix.get(family, ["provider export/API rows", "source hashes", "scope record"]),
        "expected_row_pivots": expected_pivots.get(artifact_type, ["timestamp", "source hash", "provider row id"]),
        "provider_scope_verified": bool(
            details.get("validation_checks", {}).get("provider_scope_verified")
            if isinstance(details.get("validation_checks"), Mapping)
            else False
        ),
        "message_or_object_reportable": False,
        "deleted_retention_permission_graph_complete": False,
        "trusted_provider_diff_required": True,
        "blockers": blockers,
        "required_before_report": [
            "attach original export/API manifest, selected products/scopes, account or tenant owner, and export timestamp",
            "hash and preserve the original provider archive or response set",
            "diff important rows against provider-native export/admin/eDiscovery views",
            "document deleted-state, retention/hold, sharing/permission, sidecar, and timezone semantics",
        ],
    }


def google_takeout_review_profile(
    *,
    family: str,
    service: str,
    artifact_type: str,
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    if family != "google":
        return {}
    product_family = google_takeout_product_family(service=service, artifact_type=artifact_type, source_path=source_path)
    primary_pivots = {
        "gmail": [
            "message_id",
            "thread_root_id",
            "normalized_thread_subject",
            "subject",
            "from",
            "to",
            "body_sha256",
            "attachment_count",
        ],
        "drive": ["file_id", "file_name", "mime_type", "owner", "url_sha256", "size"],
        "activity": ["timestamp", "title", "products"],
        "location": ["timestamp", "latitude", "longitude", "accuracy_meters", "source"],
        "photos": ["file_id", "file_name", "timestamp", "url_sha256"],
        "account": ["account_email", "account_name", "timestamp"],
    }
    expected = primary_pivots.get(product_family, ["timestamp", "source_hashes"])
    present = [pivot for pivot in expected if optional_text(details.get(pivot)) or details.get(pivot) not in (None, "", [])]
    source_lower = source_path.lower()
    return {
        "profile_version": "google-takeout-review-v1",
        "product_family": product_family,
        "service": service or "unknown",
        "artifact_type": artifact_type,
        "source_track": "google-takeout-product-matrix-review",
        "source_path_hints": {
            "takeout_path": "takeout" in source_lower,
            "gmail_path": "mail" in source_lower or "gmail" in source_lower,
            "drive_path": "drive" in source_lower,
            "activity_path": "my activity" in source_lower,
            "location_path": "location history" in source_lower,
            "photos_path": "photos" in source_lower,
        },
        "expected_primary_pivots": expected,
        "present_primary_pivots": present,
        "primary_pivot_present": bool(present),
        "selected_products_manifest_attached": False,
        "original_takeout_archive_hash_verified": False,
        "sidecar_merge_status": "not-performed",
        "timezone_semantics_status": "not-validated",
        "deleted_or_retention_state_status": "not-validated",
        "provider_native_diff_status": "not-attached",
        "review_display_mode": "product-matrix-row-with-scope-sidecar-metadata-collapsed",
        "required_before_report": [
            "attach Google Takeout archive manifest, selected products, account owner, export time, and original archive hash",
            "merge product sidecars such as Drive/Photos metadata JSON before file/photo conclusions",
            "validate Gmail threading, Drive sharing, My Activity product semantics, and Location timezone/source fields with known-answer exports",
            "diff important rows against Google native export/admin/API evidence before report-grade claims",
        ],
    }


def google_takeout_product_family(*, service: str, artifact_type: str, source_path: str) -> str:
    lowered = f"{service} {artifact_type} {source_path}".lower()
    if "gmail" in lowered or "mail" in lowered:
        return "gmail"
    if "drive" in lowered or artifact_type == "cloud-file":
        return "drive"
    if "photos" in lowered or "photo" in lowered:
        return "photos"
    if "activity" in lowered or artifact_type == "cloud-activity":
        return "activity"
    if "location" in lowered or artifact_type == "cloud-location":
        return "location"
    if artifact_type == "cloud-account":
        return "account"
    return "google-export"


def icloud_export_review_profile(
    *,
    family: str,
    service: str,
    artifact_type: str,
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    if family != "apple-icloud":
        return {}
    product_family = icloud_product_family(service=service, artifact_type=artifact_type, source_path=source_path)
    primary_pivots = {
        "account": ["account_email", "account_name", "timestamp"],
        "icloud-drive": ["file_id", "file_name", "mime_type", "owner", "url_sha256", "size"],
        "icloud-photos": ["file_id", "file_name", "mime_type", "timestamp", "url_sha256"],
        "icloud-mail": ["message_id", "subject", "from", "to", "body_sha256"],
        "device-association": ["account_email", "timestamp"],
    }
    expected = primary_pivots.get(product_family, ["timestamp", "source_hashes"])
    present = [pivot for pivot in expected if optional_text(details.get(pivot)) or details.get(pivot) not in (None, "", [])]
    source_lower = source_path.lower()
    return {
        "profile_version": "icloud-export-review-v1",
        "product_family": product_family,
        "service": service or "unknown",
        "artifact_type": artifact_type,
        "source_track": "icloud-export-account-photo-file-scope-review",
        "source_path_hints": {
            "apple_export_path": "apple" in source_lower,
            "icloud_path": "icloud" in source_lower,
            "photos_path": "photo" in source_lower,
            "drive_path": "drive" in source_lower,
            "mail_path": "mail" in source_lower,
        },
        "expected_primary_pivots": expected,
        "present_primary_pivots": present,
        "primary_pivot_present": bool(present),
        "advanced_data_protection_status": "not-validated",
        "shared_album_semantics_status": "not-validated",
        "photo_sidecar_exif_merge_status": "not-performed",
        "third_party_container_visibility_status": "not-validated",
        "original_export_hash_verified": False,
        "provider_native_diff_status": "not-attached",
        "review_display_mode": "icloud-product-row-with-scope-adp-sidecar-metadata-collapsed",
        "required_before_report": [
            "attach Apple privacy export/iCloud copy scope, account owner proof, export timestamp, and original archive hash",
            "validate Advanced Data Protection and third-party iCloud container visibility for the acquisition context",
            "merge photo sidecars, EXIF, album/share metadata, comments, and likes before photo timeline conclusions",
            "diff key account/file/photo/mail rows against Apple/iCloud native export or known-answer provider evidence",
        ],
    }


def icloud_product_family(*, service: str, artifact_type: str, source_path: str) -> str:
    lowered = f"{service} {artifact_type} {source_path}".lower()
    if "photo" in lowered:
        return "icloud-photos"
    if "drive" in lowered or artifact_type == "cloud-file":
        return "icloud-drive"
    if "mail" in lowered or artifact_type == "cloud-mail":
        return "icloud-mail"
    if "device" in lowered:
        return "device-association"
    if artifact_type == "cloud-account":
        return "account"
    return "icloud-export"


def m365_export_review_profile(
    *,
    family: str,
    service: str,
    artifact_type: str,
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    if family != "microsoft-365":
        return {}
    workload_family = m365_workload_family(service=service, artifact_type=artifact_type, source_path=source_path)
    primary_pivots = {
        "exchange": ["message_id", "subject", "from", "to", "body_sha256"],
        "teams": [
            "chat_id",
            "channel_id",
            "team_id",
            "message_id",
            "reply_to_message_id",
            "sender",
            "attachment_count",
            "reaction_count",
            "message_text_sha256",
        ],
        "onedrive-sharepoint": [
            "file_id",
            "file_name",
            "owner",
            "url_sha256",
            "size",
            "permission_count",
            "sharing_link_count",
            "version_id",
            "deleted_status",
        ],
        "audit": ["operation", "actor", "ip_address", "user_agent", "object_id"],
        "tenant-account": ["account_email", "account_name", "timestamp"],
    }
    expected = primary_pivots.get(workload_family, ["timestamp", "source_hashes"])
    present = [pivot for pivot in expected if optional_text(details.get(pivot)) or details.get(pivot) not in (None, "", [])]
    source_lower = source_path.lower()
    return {
        "profile_version": "m365-export-review-v1",
        "workload_family": workload_family,
        "service": service or "unknown",
        "artifact_type": artifact_type,
        "source_track": "m365-purview-graph-ediscovery-review",
        "source_path_hints": {
            "purview_or_ediscovery_path": "purview" in source_lower or "ediscovery" in source_lower,
            "teams_path": "teams" in source_lower,
            "onedrive_path": "onedrive" in source_lower,
            "sharepoint_path": "sharepoint" in source_lower,
            "exchange_path": "exchange" in source_lower or "mail" in source_lower,
            "audit_path": "audit" in source_lower,
        },
        "expected_primary_pivots": expected,
        "present_primary_pivots": present,
        "primary_pivot_present": bool(present),
        "purview_export_manifest_attached": False,
        "graph_api_scope_status": "not-validated",
        "teams_compliance_record_status": "not-validated",
        "sharepoint_permission_graph_status": "not-built",
        "retention_hold_policy_status": "not-validated",
        "deleted_or_version_history_status": "not-validated",
        "provider_native_diff_status": "not-attached",
        "review_display_mode": "m365-workload-row-with-ediscovery-retention-permission-metadata-collapsed",
        "required_before_report": [
            "attach Purview/eDiscovery export manifest, tenant/custodian scope, search query, export time, and original package hash",
            "validate Graph API scopes, pagination, throttling, and selected workload coverage when API collection is used",
            "reconcile Teams messages with Exchange compliance records, attachments, reactions, edits, and deletes",
            "validate OneDrive/SharePoint permissions, file versions, retention holds, deleted state, and audit retention before report-grade claims",
        ],
    }


def m365_workload_family(*, service: str, artifact_type: str, source_path: str) -> str:
    lowered = f"{service} {artifact_type} {source_path}".lower()
    if "teams" in lowered or artifact_type == "cloud-message":
        return "teams"
    if "onedrive" in lowered or "sharepoint" in lowered or artifact_type == "cloud-file":
        return "onedrive-sharepoint"
    if "audit" in lowered or artifact_type == "cloud-audit":
        return "audit"
    if "exchange" in lowered or "mail" in lowered or artifact_type == "cloud-mail":
        return "exchange"
    if artifact_type == "cloud-account":
        return "tenant-account"
    return "m365-export"


def cloud_issue_matrix(family: str, artifact_type: str) -> list[dict[str, object]]:
    is_microsoft = family == "microsoft-365"
    is_google = family == "google"
    is_apple = family == "apple-icloud"
    is_message = artifact_type in {"cloud-message", "cloud-mail"}
    is_file = artifact_type == "cloud-file"
    return [
        {
            "id": "export-scope-captured",
            "label": "Provider export/API scope, selected products, tenant/account owner, and request time are captured",
            "passed": False,
            "severity": "critical",
        },
        {
            "id": "retention-hold-and-deleted-state",
            "label": "Retention policy, hold state, deleted object state, and audit retention are validated",
            "passed": False,
            "severity": "critical",
        },
        {
            "id": "provider-storage-model",
            "label": "Provider-specific storage model is understood for this artifact type",
            "passed": False,
            "severity": "critical" if is_microsoft and is_message else "high",
        },
        {
            "id": "sidecar-and-metadata-merge",
            "label": "Sidecar JSON/CSV metadata is merged back to files/messages where needed",
            "passed": False,
            "severity": "high" if (is_google or is_file) else "medium",
        },
        {
            "id": "shared-item-permissions",
            "label": "Sharing, membership, permissions, reactions, edits, and comments are preserved",
            "passed": False,
            "severity": "high" if is_file or is_message else "medium",
        },
        {
            "id": "icloud-copy-limitations",
            "label": "iCloud copy/export limitations such as shared album fidelity and third-party containers are disclosed",
            "passed": not is_apple,
            "severity": "high" if is_apple else "low",
        },
        {
            "id": "known-answer-provider-corpus",
            "label": "Output is diffed against provider-native view and known-answer export corpus",
            "passed": False,
            "severity": "critical",
        },
    ]


def cloud_forensic_review(
    *,
    gap_ids: list[str],
    family: str,
    service: str,
    artifact_type: str,
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
) -> dict[str, object]:
    primary = [
        f"artifact_type={artifact_type}",
        f"family={family}",
        f"service={service or optional_text(details.get('service'))}",
        f"event_type={optional_text(details.get('event_type'))}",
    ]
    for key in ("timestamp", "subject", "file_name", "chat_id", "operation", "account_email", "url"):
        value = optional_text(details.get(key))
        if value:
            primary.append(f"{key}={value}")
    return build_forensic_review(
        gap_id=gap_ids[0] if gap_ids else "#37",
        artifact_goal="Cloud provider export mail/file/message/audit/account normalization and validation",
        primary_evidence=primary,
        validation_required=True,
        report_grade_assessment=report_grade,
        blockers=CLOUD_REPORT_GRADE_BLOCKERS,
        caveats=[
            "Cloud export rows are provider-export scoped; preserve export/API scope, account ownership, and original hashes.",
            "Deleted state, retention/eDiscovery semantics, sharing graph, and provider-native completeness remain validation-gated.",
        ],
    )


def cloud_analyst_review_profile(
    *,
    gap_ids: list[str],
    family: str,
    service: str,
    artifact_type: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
) -> dict[str, object]:
    manifest = details.get("cloud_export_import_manifest") if isinstance(details.get("cloud_export_import_manifest"), Mapping) else {}
    viewer_locator = manifest.get("source_viewer_locator") if isinstance(manifest.get("source_viewer_locator"), Mapping) else {}
    validation_checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    risk_flags = details.get("risk_flags") if isinstance(details.get("risk_flags"), list) else []
    row_pivots_value = manifest.get("row_pivots")
    if isinstance(row_pivots_value, Mapping):
        row_pivots = [f"{key}={value}" for key, value in row_pivots_value.items()]
    elif isinstance(row_pivots_value, list):
        row_pivots = [optional_text(value) for value in row_pivots_value if optional_text(value)]
    else:
        row_pivots = []
    profile_names = [
        key
        for key in (
            "google_takeout_review_profile",
            "icloud_export_review_profile",
            "m365_export_review_profile",
            "collaboration_message_review_profile",
        )
        if isinstance(details.get(key), Mapping)
    ]
    return {
        "profile_version": "cloud-analyst-review-profile-v1",
        "gap_ids": list(gap_ids),
        "artifact_type": artifact_type,
        "cloud_family": family,
        "service": service or optional_text(details.get("service")),
        "source_index": source_index,
        "severity": "high" if risk_flags else "medium",
        "summary": f"{artifact_type} / {family} / {service or optional_text(details.get('service')) or 'unknown-service'}",
        "evidence_interpretation": "Provider export/API row normalization and source-scoped cloud review pivot",
        "not_proof_of": [
            "complete provider account export",
            "deleted object recovery",
            "tenant-wide permission graph",
            "provider-native API equivalence",
            "retention/eDiscovery completeness",
        ],
        "analyst_questions": [
            "Does this row match the provider-native export or admin/eDiscovery view?",
            "Are export scope, account ownership, timezone, retention, and source hash preserved?",
            "Do attachments, shared permissions, reactions, or deleted/version history need a provider-specific diff?",
            "Should this row be correlated with email, browser, mobile, timeline, or entity views?",
        ],
        "primary_pivots": [
            value
            for value in (
                optional_text(details.get("message_id")),
                optional_text(details.get("thread_root_id")),
                optional_text(details.get("normalized_thread_subject")),
                optional_text(details.get("reply_to_message_id")),
                optional_text(details.get("file_id")),
                optional_text(details.get("file_name")),
                optional_text(details.get("version_id")),
                optional_text(details.get("chat_id")),
                optional_text(details.get("operation")),
                optional_text(details.get("account_email")),
                optional_text(details.get("url")),
            )
            if value
        ][:8],
        "source_field_values": {
            "source_path": source_path,
            "source_sha256": source_hashes.get("sha256", ""),
            "source_index": source_index,
            "event_type": optional_text(details.get("event_type")),
            "timestamp": optional_text(details.get("timestamp")),
            "subject": optional_text(details.get("subject")),
            "thread_root_id": optional_text(details.get("thread_root_id")),
            "normalized_thread_subject": optional_text(details.get("normalized_thread_subject")),
            "reply_to_message_id": optional_text(details.get("reply_to_message_id")),
            "attachment_count": optional_text(details.get("attachment_count")),
            "reaction_count": optional_text(details.get("reaction_count")),
            "file_name": optional_text(details.get("file_name")),
            "permission_count": optional_text(details.get("permission_count")),
            "sharing_link_count": optional_text(details.get("sharing_link_count")),
            "version_id": optional_text(details.get("version_id")),
            "deleted_status": optional_text(details.get("deleted_status")),
            "operation": optional_text(details.get("operation")),
            "manifest_sha256": optional_text(manifest.get("manifest_sha256")),
            "viewer": optional_text(viewer_locator.get("viewer")),
        },
        "provider_profiles_present": profile_names,
        "row_pivots": list(row_pivots),
        "correlation_targets": [
            "provider-native export/API diff",
            "account ownership and legal scope",
            "email/mobile/browser/timeline correlation",
            "sharing and permission review",
            "retention/deleted-state validation",
        ],
        "risk_tags": sorted(set(map(str, risk_flags)) | {"cloud-validation-required"}),
        "validation_required": True,
        "report_grade_ready": False,
        "validation_snapshot": dict(validation_checks),
        "commercial_blockers": list(report_grade.get("blockers", CLOUD_REPORT_GRADE_BLOCKERS)),
        "report_guidance": "Use as a provider-export review pivot until source scope, native provider diff, and known-answer corpus evidence are attached.",
    }


def cloud_validation_checks(row: Mapping[str, object], *, required: Iterable[str]) -> dict[str, object]:
    normalized_keys = {normalize_key(key) for key in row}
    return {
        "has_required_field_candidate": any(normalize_key(key) in normalized_keys for key in required),
        "normalized_key_count": len(normalized_keys),
        "provider_export_schema_validated": False,
        "original_export_hash_verified": False,
        "timezone_semantics_verified": False,
    }


def cloud_blockers(scope: str) -> list[str]:
    return [
        f"{scope} import is heuristic and fixture-backed; provider schema versions and export settings must be recorded.",
        "Deleted items, retention/eDiscovery semantics, timezone normalization, and provider-side audit completeness require independent validation.",
        "Use authorized provider exports/API collections only and preserve original export hashes before reporting.",
    ]


def cloud_text_risk_flags(subject: str, body: str) -> list[str]:
    lowered = f"{subject} {body}".lower()
    flags: list[str] = []
    if any(token in lowered for token in ("password", "otp", "credential", "wire", "invoice", "payment")):
        flags.append("sensitive-cloud-content")
    if any(token in lowered for token in ("incident", "malware", "phishing", "ransomware")):
        flags.append("incident-keyword")
    return flags


def cloud_file_risk_flags(name: str, url: str) -> list[str]:
    lowered = f"{name} {url}".lower()
    flags = ["cloud-file"]
    if any(token in lowered for token in ("share", "download", "public", "anonymous")):
        flags.append("sharing-or-download-context")
    if any(lowered.endswith(suffix) for suffix in (".pst", ".ost", ".zip", ".7z", ".docx", ".xlsx", ".pdf")):
        flags.append("reviewable-document-or-archive")
    return flags


def cloud_audit_risk_flags(operation: str, row: Mapping[str, object]) -> list[str]:
    lowered = f"{operation} {' '.join(optional_text(value) for value in row.values())}".lower()
    flags = ["cloud-audit"]
    if any(token in lowered for token in ("login", "loggedin", "signin", "sign-in", "failed", "mfa", "password")):
        flags.append("identity-security-event")
    if any(token in lowered for token in ("sharing", "download", "delete", "external")):
        flags.append("data-access-event")
    return flags


def sha256_text(value: str) -> str:
    import hashlib

    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def e7_to_decimal(value: object) -> float | None:
    try:
        return round(float(value) / 10_000_000, 7)
    except (TypeError, ValueError):
        return None


def normalize_timestamp(value: object) -> str:
    text = optional_text(value)
    if not text:
        return ""
    number = re.fullmatch(r"(\d{1,18})(?:\.(\d+))?", text)
    if number:
        whole = int(number[1])
        if number[2] and whole <= 10_000_000_000:
            moment = unix_to_iso(whole * 1_000_000 + int(number[2][:6].ljust(6, "0")), unit="us")
        else:
            moment = unix_to_iso(whole, unit="ms" if whole > 10_000_000_000 else "s")
        # WHY: an out-of-range epoch timestamp keeps its evidence row, verbatim, and the rest of the export.
        return moment or text
    try:
        return dt.datetime.fromisoformat(text.replace("Z", "+00:00")).isoformat()
    except ValueError:
        pass
    try:
        # WHY: mbox "Date" headers are RFC 5322 text, which no timeline or grid sort reads as a time.
        mail_date = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError, OverflowError):
        return text
    return mail_date.isoformat() if mail_date.tzinfo is not None else text


def normalize_products(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    if value:
        return [str(value)]
    return []


def optional_text(value: object) -> str:
    if value in (None, ""):
        return ""
    return str(value)

"""Detection of provider export roots and the scope of each file."""

from __future__ import annotations

import zipfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from ...core.doc_text.inflate import ZIP_MEMBER_ERRORS
from ...core.models import ArtifactRecord
from .._shared import normalize_key
from .classification import (
    detect_row_export_type,
    infer_iaas_provider,
    is_iaas_audit_row,
    is_m365_unified_audit_row,
)
from .constants import (
    CLOUD_ARCHIVE_JSON_MAX_BYTES,
    CLOUD_COLLECT_PROVIDER_FAMILY,
    CLOUD_EXCLUDED_SEGMENTS,
    CLOUD_SIGNATURE_HEAD_BYTES,
    ICLOUD_EXPORT_SEGMENT_RE,
    TAKEOUT_SPLIT_ARCHIVE_RE,
)
from .values import load_json, parse_json_export


@dataclass(frozen=True)
class CloudExportScope:
    """A detected provider export root (directory, archive, or self-describing file)."""

    path: Path
    family: str
    service: str
    signature: str

    @property
    def standalone_audit(self) -> bool:
        return self.signature.endswith(":record-schema")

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
    except ZIP_MEMBER_ERRORS:
        return b""


def _zip_json_rows_have_key(archive: zipfile.ZipFile, name: str, key: str) -> bool:
    try:
        info = archive.getinfo(name)
    except KeyError:
        return False
    if info.file_size > CLOUD_ARCHIVE_JSON_MAX_BYTES:
        return f'"{key}"'.encode() in _read_zip_head(archive, name)
    payload, _encoding, _error = parse_json_export(_read_zip_head(archive, name, CLOUD_ARCHIVE_JSON_MAX_BYTES))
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
    raw = record.details.get("raw")
    if scope.standalone_audit and isinstance(raw, Mapping) and detect_row_export_type("", raw) == record.artifact_type:
        scope = self_describing_cloud_scope(scope.path, record.artifact_type, raw, _relative_hint(scope.path, walk_root))
    record.details.update(scope.to_details(walk_root))
    return record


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

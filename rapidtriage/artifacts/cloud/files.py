"""Cloud file row normalization with permission and version state."""

from __future__ import annotations

from collections.abc import Mapping

from .._shared import optional_text, sha256_text
from .._written_time import DayMonthOrder
from .classification import service_from_path
from .row_checks import cloud_blockers, cloud_file_risk_flags, cloud_validation_checks
from .values import (
    cloud_columns,
    cloud_time_fields,
    first_value,
    flag_value,
    nested_value,
    normalize_cloud_actor,
    sequence_value,
)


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


def m365_file_state_review_profile(row: Mapping[str, object], order: DayMonthOrder | None = None) -> dict[str, object]:
    versions = sequence_value(row, ("versions", "versionHistory", "driveItemVersions"))
    deleted_value = first_value(row, ("deletedDateTime", "deletedAt", "deleted", "recycleBinDeletedDateTime"))
    version_id = optional_text(first_value(row, ("versionId", "eTag", "cTag", "listItemUniqueId")))
    if not version_id:
        version_id = optional_text(nested_value(row, ("sharepointIds", "listItemUniqueId")))
    deleted_flag = flag_value(deleted_value)
    deleted_status = "deleted-hint-present" if deleted_value and deleted_flag is not False else "not-observed"
    deleted_cell = (
        first_value(deleted_value, ("dateTime", "deletedDateTime", "time")) if isinstance(deleted_value, Mapping) else deleted_value
    )
    deleted_time = cloud_time_fields(deleted_cell if deleted_flag is None else None, order)
    return {
        "profile_version": "m365-file-state-review-profile-v1",
        "version_id": version_id,
        "version_count": len(versions),
        "deleted_status": deleted_status,
        "deleted_at": deleted_time["timestamp"],
        **({"deleted_at_timezone": deleted_time["timestamp_timezone"]} if "timestamp_timezone" in deleted_time else {}),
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


def normalize_cloud_file(row: Mapping[str, object], *, source_path: str, order: DayMonthOrder | None = None) -> dict[str, object]:
    source_row = row
    row = cloud_columns(row, "file")
    name = optional_text(first_value(row, ("name", "fileName", "filename", "title", "displayName")))
    url = optional_text(first_value(row, ("url", "webUrl", "downloadUrl", "alternateLink")))
    service = service_from_path(source_path, default="cloud-files")
    is_m365_file = service in {"microsoft-onedrive", "sharepoint", "microsoft-365"} or any(
        token in source_path.lower() for token in ("onedrive", "sharepoint", "microsoft 365", "m365")
    )
    permission_profile = m365_file_permission_review_profile(row)
    state_profile = m365_file_state_review_profile(row, order)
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
            **{key: optional_text(state_profile[key]) for key in ("deleted_at", "deleted_at_timezone") if key in state_profile},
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
        **cloud_time_fields(first_value(row, ("modifiedTime", "createdTime", "lastModifiedDateTime", "dateCreated", "time")), order),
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
        "raw": dict(source_row),
    }

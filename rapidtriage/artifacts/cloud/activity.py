"""Location, activity, account and audit row normalization."""

from __future__ import annotations

from collections.abc import Mapping

from .._shared import normalize_key, optional_text
from .classification import (
    infer_iaas_provider,
    is_m365_unified_audit_row,
    service_from_path,
)
from .row_checks import (
    cloud_audit_risk_flags,
    cloud_blockers,
    cloud_iaas_risk_flags,
    cloud_validation_checks,
)
from .values import (
    e7_to_decimal,
    first_value,
    nested_value,
    normalize_products,
    normalize_timestamp,
    preview_json,
)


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

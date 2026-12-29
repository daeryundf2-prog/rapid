"""Location, activity, account and audit row normalization."""

from __future__ import annotations

from collections.abc import Mapping

from ...core.evidence_json import evidence_json
from .._shared import JSON_READ_ERRORS, mapping_field, normalize_key, optional_text
from .._written_time import DayMonthOrder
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
    cloud_columns,
    cloud_time_fields,
    e7_to_decimal,
    first_value,
    nested_value,
    normalize_cloud_actor,
    normalize_products,
    preview_json,
    scalar_text,
)

# WHY: format of the Azure activity log: the signed-in account is a claim of the token, under the URI of its claim type.
AZURE_ACCOUNT_CLAIMS = (
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
    "name",
    "appid",
)


def normalize_google_location(row: Mapping[str, object], order: DayMonthOrder | None = None) -> dict[str, object]:
    latitude = e7_to_decimal(first_value(row, ("latitudeE7", "latitude_e7")))
    longitude = e7_to_decimal(first_value(row, ("longitudeE7", "longitude_e7")))
    accuracy = optional_text(first_value(row, ("accuracy", "accuracyMeters")))
    return {
        "service": "google-takeout",
        "event_type": "location",
        **cloud_time_fields(row.get("timestamp") or row.get("timestampMs") or row.get("time"), order),
        "latitude": latitude,
        "longitude": longitude,
        "accuracy_meters": accuracy,
        "source": optional_text(row.get("source") or row.get("deviceTag")),
        "risk_flags": ["precise-location"] if latitude is not None and longitude is not None else [],
        "validation_checks": cloud_validation_checks(row, required=("timestamp", "timestampMs", "latitudeE7", "longitudeE7")),
        "commercial_grade_blockers": cloud_blockers("google-location"),
        "raw": dict(row),
    }


def normalize_activity(row: Mapping[str, object], order: DayMonthOrder | None = None) -> dict[str, object]:
    title = optional_text(row.get("title"))
    products = normalize_products(row.get("products"))
    details = row.get("details") if isinstance(row.get("details"), list) else []
    risk_flags = []
    lowered = " ".join([title, " ".join(products)]).lower()
    if any(token in lowered for token in ("search", "chrome", "youtube", "maps")):
        risk_flags.append("user-activity")
    if any(token in lowered for token in ("login", "password", "security")):
        risk_flags.append("security-related")
    return {
        "service": "google-takeout",
        "event_type": "activity",
        **cloud_time_fields(row.get("time") or row.get("timestamp") or row.get("timestampMs"), order),
        "title": title,
        "products": products,
        "details": details,
        "risk_flags": risk_flags,
        "validation_checks": cloud_validation_checks(row, required=("time", "timestamp", "title")),
        "commercial_grade_blockers": cloud_blockers("google-activity"),
        "raw": dict(row),
    }


def normalize_account(payload: Mapping[str, object], *, source_path: str) -> dict[str, object]:
    source = payload
    payload = cloud_columns(payload, "account")
    email = optional_text(payload.get("email") or payload.get("Email") or payload.get("account"))
    name = optional_text(payload.get("name") or payload.get("full_name") or payload.get("Full Name"))
    service = "apple-export" if "apple" in source_path.lower() else "cloud-export"
    return {
        "service": service,
        "event_type": "account",
        **cloud_time_fields(payload.get("created") or payload.get("creation_time") or payload.get("Created")),
        "account_email": email,
        "account_name": name,
        "field_count": len(source),
        "risk_flags": ["account-profile"] if email or name else [],
        "validation_checks": cloud_validation_checks(payload, required=("email", "account", "name")),
        "commercial_grade_blockers": cloud_blockers(service),
        "legal_warning": "Cloud account exports may contain personal or privileged data. Verify authorization, export scope, and provider timestamp semantics.",
        "raw": dict(source),
    }


def normalize_cloud_audit(row: Mapping[str, object], *, source_path: str, order: DayMonthOrder | None = None) -> dict[str, object]:
    service = service_from_path(
        source_path,
        default="microsoft-365-audit" if "microsoft" in source_path.lower() or "m365" in source_path.lower() else "cloud-audit",
    )
    unified_audit = is_m365_unified_audit_row({normalize_key(key) for key in row})
    data = first_value(row, ("auditData",)) if unified_audit else None
    if isinstance(data, str):
        try:
            data = evidence_json(data)
        except JSON_READ_ERRORS:
            data = None
    nested = data if isinstance(data, Mapping) else {}

    def field(*keys: str) -> str:
        return scalar_text(row, keys) or scalar_text(nested, keys)

    operation = field("operation", "activity", "eventName", "action", "Operation", "operations", "activityDisplayName")
    if unified_audit and not service.startswith("microsoft"):
        service = "microsoft-365-audit"
    # WHY: format: CreationTime and CreationDate are UTC by the audit schema; an export may leave out its other columns.
    audit_time = first_value(row, ("creationTime", "creationDate"))
    named_audit = service.startswith("microsoft") and first_value(row, ("operation", "operations")) and first_value(row, ("userId", "userIds"))
    return {
        "service": service,
        "event_type": "audit",
        # WHY: the unified audit schema documents CreationTime as UTC and writes the timestamp without an offset.
        **cloud_time_fields(
            first_value(row, ("creationTime", "createdDateTime", "time", "timestamp", "date", "creationDate", "activityDateTime"))
            or first_value(nested, ("creationTime", "creationDate")),
            order,
            utc_by_format=unified_audit or bool(named_audit and audit_time and not first_value(row, ("createdDateTime", "time", "timestamp", "date"))),
        ),
        "operation": operation,
        # WHY: format: the unified audit schema also has an "Actor" list of coded identities beside UserId.
        "actor": scalar_text(row, ("actor", "userId", "user", "userPrincipalName", "Actor", "userIds"))
        or normalize_cloud_actor(first_value(row, ("actor", "user", "initiatedBy")))
        or normalize_cloud_actor(first_value(nested, ("userId", "actor", "user"))),
        "ip_address": scalar_text(row, ("ipAddress", "clientIP", "clientIp", "ClientIP"))
        or optional_text(nested_value(row, ("initiatedBy", "user", "ipAddress")))
        or scalar_text(nested, ("ipAddress", "clientIP")),
        "user_agent": field("userAgent", "UserAgent"),
        "object_id": field("objectId", "itemName", "target", "resource"),
        "risk_flags": cloud_audit_risk_flags(operation, row),
        "validation_checks": cloud_validation_checks(
            row,
            required=("operation", "operations", "activity", "creationTime", "creationDate", "actor", "userId", "userIds"),
        ),
        "commercial_grade_blockers": cloud_blockers("cloud-audit"),
        "raw": dict(row),
    }


def azure_account(row: Mapping[str, object]) -> str:
    """The account of an Azure activity or sign-in log row that has no ``caller``."""
    identity = first_value(row, ("identity",))
    claims = mapping_field(identity, "claims") if isinstance(identity, Mapping) else mapping_field(row, "claims")
    candidates = (
        *(claims.get(name) for name in AZURE_ACCOUNT_CLAIMS[:2]),
        nested_value(row, ("properties", "userPrincipalName")),
        *(claims.get(name) for name in AZURE_ACCOUNT_CLAIMS[2:]),
        identity,
    )
    return next((text.strip() for text in candidates if isinstance(text, str) and text.strip()), "")


def normalize_cloud_iaas_audit(row: Mapping[str, object], *, source_path: str, order: DayMonthOrder | None = None) -> dict[str, object]:
    provider = infer_iaas_provider(source_path, row)
    # WHY: format of the Azure activity log: eventName is a phase ("EndRequest"), operationName what was done.
    names = ("operationName", "eventName") if provider == "azure-activity-log" else ("eventName", "operationName")
    operation = scalar_text(row, (*names, "methodName", "protoPayload.methodName", "action", "operation")) or optional_text(
        nested_value(row, ("protoPayload", "methodName"))
    )
    principal = optional_text(
        nested_value(row, ("userIdentity", "arn"))
        or nested_value(row, ("userIdentity", "principalId"))
        or (provider == "aws-cloudtrail" and (nested_value(row, ("userIdentity", "userName")) or scalar_text(row, ("userName",))))
        or nested_value(row, ("protoPayload", "authenticationInfo", "principalEmail"))
        or nested_value(row, ("protoPayload", "authenticationInfo", "principalSubject"))
        or scalar_text(row, ("caller",))
        or azure_account(row)
        or scalar_text(row, ("principal", "user", "actor"))
        or normalize_cloud_actor(first_value(row, ("principal", "user", "actor")))
    )
    ip_address = optional_text(
        first_value(row, ("sourceIPAddress", "callerIpAddress", "ipAddress", "clientIP", "clientIp"))
        or nested_value(row, ("protoPayload", "requestMetadata", "callerIp"))
        or nested_value(row, ("httpRequest", "clientIpAddress"))
    )
    if not ip_address and provider == "azure-activity-log" and (
        operation.casefold() == "sign-in activity" or scalar_text(row, ("category",)).casefold().endswith("signinlogs")
    ):
        ip_address = optional_text(nested_value(row, ("properties", "ipAddress")))
    resource_id = optional_text(
        scalar_text(row, ("resourceId", "resourceName", "resource", "objectId"))
        or nested_value(row, ("protoPayload", "resourceName"))
        or nested_value(row, ("resource", "labels", "project_id"))
        or nested_value(row, ("responseElements", "instancesSet"))
    )
    return {
        "service": provider,
        "event_type": "iaas-audit",
        **cloud_time_fields(
            first_value(row, ("eventTime", "time", "timestamp", "creationTime", "eventTimestamp"))
            or nested_value(row, ("protoPayload", "metadata", "eventTimestamp")),
            order,
        ),
        "operation": operation,
        "principal": principal,
        "actor": principal,
        "ip_address": ip_address,
        "region": optional_text(first_value(row, ("awsRegion", "region", "location"))),
        "event_source": scalar_text(row, ("eventSource", "category", "serviceName")),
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

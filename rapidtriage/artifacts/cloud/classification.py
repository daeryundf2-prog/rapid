"""Classification of cloud export payloads and rows by their structural keys."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from pathlib import Path

from .._json_prefix import CUT_MARK
from .._shared import normalize_key, optional_text
from .values import cloud_columns, nested_value

CLOUD_RECORD_LIST_KEYS = ("messages", "mail", "files", "items", "events", "auditRecords", "records", "Records", "value")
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
IAAS_AUDIT_KEYS = {"eventsource", "eventname", "eventtime", "eventtimestamp", "operationname", "protopayload", "useridentity"}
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
# WHY: only the Google Photos per-item sidecar format (``IMG_0001.jpg.json``) carries these keys.
GOOGLE_PHOTOS_SIDECAR_KEYS = {"phototakentime", "geodataexif"}


def cloud_hint_words(source_hint: str) -> set[str]:
    return {word for word in CLOUD_HINT_WORD_RE.split(str(source_hint).lower()) if word}


def in_provider_content_folder(source_hint: str | Path) -> bool:
    """Whether ``source_hint`` lies below a folder of the user's own stored files (``Takeout/Drive/``, ``iCloud Drive/``).

    Such a file becomes a row only by a self-describing audit schema or Drive API file keys
    (:data:`CLOUD_FILE_ID_KEYS`), never by generic keys or path words."""
    parts = [part.lower() for part in re.split(r"[\\/]", str(source_hint)) if part]
    # WHY: these export folders hold the user's own files, so a products.csv with id/name/size there is
    # content stored in Drive, not export metadata; reading its keys as a provider schema forges evidence rows.
    return "icloud drive" in parts[:-1] or any(
        first == "takeout" and second == "drive" for first, second in zip(parts[:-2], parts[1:-1])
    )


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
    content = in_provider_content_folder(hint)
    if not content and family == "google" and isinstance(payload, Mapping):
        locations = extract_google_location_rows(payload)
        if any({normalize_key(key) for key in item} & {"latitudee7", "timestampms", "timestamp"}
               for item in locations[:5] if isinstance(item, Mapping)):
            return "google-location"
    rows = extract_list_or_single_rows(payload)
    # WHY: evidence completeness: generic keys such as "subject" in one later row do not say what the whole file is.
    if (first := next((row for row in rows if row and isinstance(row, Mapping)), None)) is None:
        return ""
    if kind := detect_row_export_type(hint, first, family=family):
        return kind
    if not content:
        if family == "google" and is_takeout_activity_rows(rows, words):
            return "google-activity"
        if family and isinstance(payload, Mapping) and is_cloud_account_payload(payload):
            return "cloud-account"
    return next((kind for row in rows if isinstance(row, Mapping) and (kind := detect_row_export_type(hint, row))), "")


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


def has_audit_name(row: Mapping[str, object]) -> bool:
    """Whether a row that a cut left unfinished holds a member name that only audit records use."""
    return any(normalize_key(key) in IAAS_AUDIT_KEYS | {"creationtime", "auditdata", "additionaleventdata"} for key in row)


def has_audit_field(row: Mapping[str, object]) -> bool:
    """Whether a row without the full schema of its audit file still holds a time, an action or an account."""
    known = CLOUD_AUDIT_OPERATION_KEYS | CLOUD_AUDIT_TIME_KEYS | CLOUD_AUDIT_ACTOR_KEYS | IAAS_AUDIT_KEYS
    return any(normalize_key(key) in known for key in row)


def is_cloud_account_payload(payload: Mapping[str, object]) -> bool:
    payload = cloud_columns(payload, "account")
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
    keys.update(normalize_key(key) for key in cloud_columns(row))
    name_keys = keys & CLOUD_FILE_NAME_KEYS
    if in_provider_content_folder(source_hint):
        return "cloud-file" if name_keys and keys & CLOUD_FILE_ID_KEYS else ""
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
    # WHY: a Takeout photo sidecar has no Drive id key, yet its photoTakenTime/geoDataExif are the evidence the photo rules read.
    if family == "google" and name_keys and keys & GOOGLE_PHOTOS_SIDECAR_KEYS:
        return "cloud-file"
    if name_keys and keys & CLOUD_FILE_ID_KEYS:
        return "cloud-file"
    if name_keys and keys & CLOUD_FILE_STATE_KEYS and words & {"drive", "onedrive", "photos", "sharepoint", "files"}:
        return "cloud-file"
    if keys & CLOUD_AUDIT_OPERATION_KEYS and keys & CLOUD_AUDIT_TIME_KEYS and keys & CLOUD_AUDIT_ACTOR_KEYS:
        return "cloud-audit"
    return ""


def extract_google_location_rows(payload: object) -> list[object]:
    if isinstance(payload, Mapping) and isinstance(payload.get("locations"), list):
        return payload["locations"]
    return []


def whole_cloud_records(payload: object) -> object | None:
    """``payload`` without the records that a break left half read; None when nothing whole remains."""
    if isinstance(payload, list):
        return [item for item in payload if not (isinstance(item, Mapping) and CUT_MARK in item)]
    if not isinstance(payload, Mapping) or CUT_MARK not in payload:
        return payload
    # WHY: an object that evidence cut is no record itself; only the record lists it had opened can be used.
    lists = {key: whole_cloud_records(payload[key]) for key in ("locations", *CLOUD_RECORD_LIST_KEYS) if isinstance(payload.get(key), list)}
    return {key: records for key, records in lists.items() if records} or None


def extract_list_or_single_rows(payload: object) -> list[object]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, Mapping):
        for key in CLOUD_RECORD_LIST_KEYS:
            value = payload.get(key)
            if isinstance(value, list):
                return value
        return [payload]
    return []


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

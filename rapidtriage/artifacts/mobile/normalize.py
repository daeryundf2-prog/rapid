from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

from .._shared import normalize_key, optional_text
from .constants import (
    COUNTERPART_KEYS,
    MEDIA_REFERENCE_KEYS,
    MESSAGE_ID_KEYS,
    MESSAGE_TEXT_KEYS,
    REACTION_KEYS,
    RECIPIENT_KEYS,
    SENDER_KEYS,
)
from .detect import (
    detect_chat_service,
    message_risk_flags,
    mobile_decimal_location,
    service_family,
)
from .helpers import (
    app_risk_flags,
    browser_risk_flags,
    chat_app_blockers,
    chat_app_gap_ids,
    duration_fields,
    file_risk_flags,
    first_present_health_metric,
    first_value,
    ios_backup_file_risk_flags,
    media_risk_flags,
    message_direction,
    mobile_export_blockers,
    mobile_health_review_profile,
    mobile_location_review_profile,
    mobile_location_risk_flags,
    mobile_screen_time_review_profile,
    number_and_name,
    row_validation_checks,
    sha256_text,
    split_participants,
    split_party,
    unique_non_empty,
    without_owner,
)
from .ios import (
    build_ios_backup_file_profile,
)
from .messengers import (
    chat_app_issue_matrix,
    chat_app_native_capabilities,
    chat_app_report_grade_assessment,
    chat_app_scope_profile,
    extended_messenger_message_review_profile,
    kakaotalk_compatibility_payload,
    kakaotalk_message_review_profile,
    signal_message_review_profile,
    telegram_message_review_profile,
    whatsapp_message_review_profile,
)
from .times import (
    EDIT_KEYS,
    END_KEYS,
    INSTALL_KEYS,
    SERVER_TIMESTAMP_KEYS,
    START_KEYS,
    VISIT_KEYS,
    ExportTimes,
)


def normalize_mobile_row(
    artifact_type: str, row: Mapping[str, object], path: Path | None = None, times: ExportTimes | None = None
) -> dict[str, object]:
    path = path or Path("")
    times = times or ExportTimes(path)
    if artifact_type == "mobile-message":
        return normalize_message(row, path, times)
    normalize = _ROW_NORMALIZERS.get(artifact_type)
    if normalize is None:
        return {"event_type": "mobile-row", **times.row(row), "raw": dict(row)}
    return normalize(row, times)


DISAPPEARING_TIMER_KEYS = ("expiresin", "expiretimer", "ephemeralduration", "disappearing", "disappearingtimer", "ttl")


# WHY: "Date,User,Message" is the whole header of the CSV KakaoTalk for macOS and iOS exports; User is who wrote the message
# (https://github.com/jutalik/kakao-ourchat/blob/main/docs/FORMATS.md). In other formats "user" can be the account owner.
KAKAOTALK_EXPORT_COLUMNS = {"date", "user", "message"}


_PARTY_KEYS = ("party", "parties")


def normalize_message(row: Mapping[str, object], path: Path, times: ExportTimes | None = None) -> dict[str, object]:
    times = times or ExportTimes(path)
    text = optional_text(first_value(row, MESSAGE_TEXT_KEYS))
    # Participant lists establish membership, not who sent or received this record.
    party_senders, party_recipients, party_others = split_party(first_value(row, _PARTY_KEYS))
    sender = optional_text(first_value(row, SENDER_KEYS)) or "; ".join(party_senders)
    if not sender and set(row) == KAKAOTALK_EXPORT_COLUMNS:
        sender = optional_text(row["user"])
    recipient = optional_text(first_value(row, RECIPIENT_KEYS)) or "; ".join(party_recipients)
    counterpart = "" if sender or recipient else "; ".join(party_others) or optional_text(first_value(row, COUNTERPART_KEYS))
    members, comma_open = split_participants(first_value(row, ("participants", "members", "contacts", "users")))
    if party_senders or party_recipients:
        participants = unique_non_empty([*party_senders, *party_recipients, *party_others, *members])
    else:
        participants = unique_non_empty([sender, recipient, *party_others, *members])
    server_time = times.named("server_timestamp", first_value(row, SERVER_TIMESTAMP_KEYS))
    disappearing_timer = optional_text(first_value(row, DISAPPEARING_TIMER_KEYS))
    declared_service = optional_text(row.get("service")).strip()
    if declared_service:
        # WHY: The source record identifies the service even when the message mentions another app.
        service = detect_chat_service({"service": declared_service}, Path("")) or declared_service
    else:
        service = detect_chat_service(row, path) or optional_text(first_value(row, ("platform", "app", "appname", "application", "source")))
    message_id = optional_text(first_value(row, MESSAGE_ID_KEYS))
    edited = first_value(row, EDIT_KEYS)
    app_version = optional_text(first_value(row, ("appversion", "version", "clientversion", "kakaotalkversion")))
    media_reference = optional_text(first_value(row, MEDIA_REFERENCE_KEYS))
    reaction = optional_text(first_value(row, REACTION_KEYS))
    deleted_state = optional_text(first_value(row, ("deleted", "deletedstate", "isdeleted", "deletionstatus")))
    review_row = {
        "service": service,
        "row": row,
        "app_version": app_version,
        "text": text,
        "media_reference": media_reference,
        "reaction": reaction,
        "deleted_state": deleted_state,
    }
    kakaotalk_profile = kakaotalk_message_review_profile(**review_row)
    whatsapp_profile = whatsapp_message_review_profile(**review_row)
    telegram_profile = telegram_message_review_profile(**review_row)
    signal_profile = signal_message_review_profile(**review_row)
    extended_messenger_profile = extended_messenger_message_review_profile(**review_row)
    return {
        "event_type": "message",
        **times.row(row),
        **(server_time if server_time["server_timestamp"] else {}),
        **({"disappearing_timer": disappearing_timer} if disappearing_timer else {}),
        "service": service,
        "service_family": service_family(service),
        "schema_version": optional_text(first_value(row, ("schemaversion", "dbversion", "exportversion", "appversion"))),
        "app_version": app_version,
        "conversation_id": optional_text(first_value(row, ("conversationid", "chatid", "threadid", "groupid", "roomid"))),
        "conversation_title": optional_text(first_value(row, ("conversationname", "chatname", "chattitle", "roomname", "groupname"))),
        "message_id": message_id,
        "message_id_sha256": sha256_text(message_id) if message_id else "",
        "direction": message_direction(row),
        "message_role_basis": "explicit-export-fields",
        "timestamp_kind": "recorded-message-time",
        "sender": sender,
        "recipient": recipient,
        # WHY: format of the Android SMS table: "address" is the other side, whichever way the source record went.
        # A Party cell without From/To and "Other Participant" of ALEAPP say no more than that either.
        **({"counterpart": counterpart} if counterpart else {}),
        "participants": participants,
        "participant_count": len(participants),
        **({"participants_status": "comma-in-name-or-between-people"} if comma_open else {}),
        "message_text": text,
        "message_text_preview": text[:240],
        "message_text_sha256": sha256_text(text) if text else "",
        "attachment_name": optional_text(first_value(row, ("attachment", "attachmentname", "filename", "mediafilename"))),
        "media_reference": media_reference,
        "media_reference_sha256": sha256_text(media_reference) if media_reference else "",
        "reaction": reaction,
        "reply_to_message_id": optional_text(first_value(row, ("replyto", "replytomessageid", "quotedmessageid", "parentmessageid"))),
        # WHY: an export may write a yes/no flag in this column; 1 is no timestamp one second after the epoch.
        **times.named("edited_at", "" if optional_text(edited).strip() in ("0", "1") else edited),
        "deleted_state": deleted_state,
        "risk_flags": message_risk_flags(text, service),
        "validation_checks": {
            **row_validation_checks(row, required=("timestamp",), content_present=bool(text)),
            "service_detected": bool(service),
            "participants_detected": bool(participants or counterpart),
            "message_id_present": bool(message_id),
            "media_reference_present": bool(media_reference),
            "reaction_present": bool(reaction),
            "app_schema_validated": False,
            "kakaotalk_review_profile_emitted": bool(kakaotalk_profile),
            "kakaotalk_message_hash_present": bool(kakaotalk_profile.get("message_text_sha256_present")),
            "kakaotalk_attachment_metadata_present": bool(kakaotalk_profile.get("attachment_metadata_present")),
            "kakaotalk_read_or_deleted_state_tracked": bool(
                kakaotalk_profile.get("read_state_present") or kakaotalk_profile.get("deleted_state_present")
            ),
            "whatsapp_review_profile_emitted": bool(whatsapp_profile),
            "whatsapp_message_hash_present": bool(whatsapp_profile.get("message_text_sha256_present")),
            "whatsapp_media_metadata_present": bool(whatsapp_profile.get("media_metadata_present")),
            "whatsapp_jid_attribution_present": bool(whatsapp_profile.get("jid_attribution_present")),
            "telegram_review_profile_emitted": bool(telegram_profile),
            "telegram_message_hash_present": bool(telegram_profile.get("message_text_sha256_present")),
            "telegram_account_or_dialog_attribution_present": bool(telegram_profile.get("account_or_dialog_attribution_present")),
            "telegram_media_cache_metadata_present": bool(telegram_profile.get("media_cache_metadata_present")),
            "signal_review_profile_emitted": bool(signal_profile),
            "signal_message_hash_present": bool(signal_profile.get("message_text_sha256_present")),
            "signal_thread_or_recipient_attribution_present": bool(signal_profile.get("thread_or_recipient_attribution_present")),
            "signal_attachment_metadata_present": bool(signal_profile.get("attachment_metadata_present")),
            "extended_messenger_review_profile_emitted": bool(extended_messenger_profile),
            "extended_messenger_service_attribution_present": bool(extended_messenger_profile.get("service_attribution_present")),
            "extended_messenger_thread_or_channel_present": bool(extended_messenger_profile.get("thread_or_channel_attribution_present")),
            "extended_messenger_attachment_metadata_present": bool(extended_messenger_profile.get("attachment_metadata_present")),
        },
        **({"kakaotalk_message_review_profile": kakaotalk_profile} if kakaotalk_profile else {}),
        **({"whatsapp_message_review_profile": whatsapp_profile} if whatsapp_profile else {}),
        **({"telegram_message_review_profile": telegram_profile} if telegram_profile else {}),
        **({"signal_message_review_profile": signal_profile} if signal_profile else {}),
        **({"extended_messenger_message_review_profile": extended_messenger_profile} if extended_messenger_profile else {}),
        "chat_app_gap_ids": chat_app_gap_ids(service),
        "chat_app_report_grade_assessment": chat_app_report_grade_assessment(service),
        "chat_app_native_capabilities": chat_app_native_capabilities(service),
        "chat_app_scope_profile": chat_app_scope_profile(service),
        "chat_app_issue_matrix": chat_app_issue_matrix(service, artifact_type="mobile-message", app_version=app_version),
        **kakaotalk_compatibility_payload(service, app_version),
        "commercial_grade_blockers": chat_app_blockers(service),
        "raw": dict(row),
    }


_INCOMING_RE = re.compile(r"\bin(?:coming|bound)?\b|received|missed|reject|수신|받은|부재")
_OUTGOING_RE = re.compile(r"\bout(?:going|bound)?\b|dialed|발신|보낸")


def _call_other_side(row: Mapping[str, object]) -> tuple[str, list[str], bool]:
    """The other side of a call from its From and To, everyone named, and whether the sides stay open.

    WHY: the owner of the phone may stand on either side. One side, or a stated direction, settles who the other is.
    """
    senders, recipients, others = split_party(first_value(row, _PARTY_KEYS))
    senders = senders or [text] if (text := optional_text(first_value(row, ("from", "fromid", "caller")))) else senders
    recipients = recipients or [text] if (text := optional_text(first_value(row, ("to", "toid", "callee")))) else recipients
    people = unique_non_empty([*senders, *recipients, *others])
    senders, recipients = without_owner(senders), without_owner(recipients)
    direction = " ".join(optional_text(first_value(row, (key,))) for key in ("direction", "calldirection", "calltype", "type", "status")).lower()
    incoming, outgoing = bool(_INCOMING_RE.search(direction)), bool(_OUTGOING_RE.search(direction))
    if senders and recipients and incoming != outgoing:
        senders, recipients = (senders, []) if incoming else ([], recipients)
    other = [*senders, *recipients] or without_owner(others)
    return ("" if senders and recipients else "; ".join(other)), people, bool(senders and recipients)


def normalize_call(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    phone = optional_text(
        first_value(row, ("phone", "phonenumber", "number", "remote", "remotephone", "address", "partner", "normalizednumber", "rawnumber"))
    )
    call_type = optional_text(first_value(row, ("calltype", "type", "direction", "calldirection", "status")))
    name = optional_text(first_value(row, ("name", "contact", "contactname", "displayname", "partyname")))
    other, people, open_sides = _call_other_side(row)
    if other and ";" not in other:
        number, written_name = number_and_name(other)
        phone, name = phone or number, name or written_name
    phone = phone or (other if not name else "")
    return {
        "event_type": "call",
        **times.row(row),
        "contact_name": name,
        "phone_number": phone,
        "call_type": call_type,
        **({"participants": people} if people else {}),
        **({"participants_status": "direction-unrecorded"} if open_sides and not phone else {}),
        **duration_fields(row, ("durationseconds", "duration", "callduration", "durationinsecs")),
        "risk_flags": ["missed-call"] if "miss" in call_type.lower() or "부재" in call_type else [],
        "validation_checks": row_validation_checks(row, required=("timestamp", "phone", "phonenumber", "number", "party", "parties")),
        "commercial_grade_blockers": mobile_export_blockers("vendor-call-export"),
        "raw": dict(row),
    }


def normalize_contact(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    # WHY: format of Cellebrite reports: the numbers and addresses of a contact stand together, "Phone-Mobile: ..." a line.
    entries = optional_text(row.get("entries")).replace("_x000D_", "\n")
    email = optional_text(first_value(row, ("email", "emailaddress", "mail"))) or "; ".join(re.findall(r"(?im)^\s*e-?mail[^:\n]*:\s*(\S+@\S+)", entries))
    phone = optional_text(first_value(row, ("phone", "phonenumber", "mobile", "number"))) or "; ".join(
        found.strip() for found in re.findall(r"(?im)^\s*phone[^:\n]*:[ \t]*([+\d(][^\n]*)", entries)
    )
    return {
        "event_type": "contact",
        **times.row(row),
        "contact_name": optional_text(first_value(row, ("displayname", "fullname", "name", "contact", "contactname"))),
        "phone_number": phone,
        "email": email,
        "organization": optional_text(first_value(row, ("organization", "company"))),
        "risk_flags": ["contact-identity"] if phone or email else [],
        "validation_checks": row_validation_checks(row, required=("phone", "phonenumber", "email", "displayname", "fullname")),
        "commercial_grade_blockers": mobile_export_blockers("vendor-contact-export"),
        "raw": dict(row),
    }


def normalize_app(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    package = optional_text(first_value(row, ("packagename", "package", "bundleid", "bundleidentifier", "identifier")))
    app_name = optional_text(first_value(row, ("appname", "app", "application", "name", "displayname")))
    return {
        "event_type": "installed-app",
        **times.row(row),
        "app_name": app_name,
        "package": package,
        "version": optional_text(first_value(row, ("version", "versionname", "bundleversion", "appversion"))),
        **times.named("installed_at", first_value(row, INSTALL_KEYS)),
        "risk_flags": app_risk_flags(app_name, package),
        "source_app_identifier": package or app_name,
        "validation_checks": row_validation_checks(row, required=("packagename", "package", "bundleid", "bundleidentifier")),
        "commercial_grade_blockers": mobile_export_blockers("vendor-app-export"),
        "raw": dict(row),
    }


def normalize_file(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    file_path = optional_text(first_value(row, ("filepath", "originalpath", "logicalpath", "path", "filename")))
    return {
        "event_type": "file",
        **times.row(row),
        "file_path": file_path,
        "file_name": Path(file_path).name if file_path else optional_text(first_value(row, ("filename", "name"))),
        "size": optional_text(first_value(row, ("size", "filesize", "length"))),
        "mime_type": optional_text(first_value(row, ("mime", "mimetype", "contenttype"))),
        "md5": optional_text(first_value(row, ("md5", "hashmd5"))),
        "sha1": optional_text(first_value(row, ("sha1", "hashsha1"))),
        "sha256": optional_text(first_value(row, ("sha256", "hashsha256"))),
        "risk_flags": file_risk_flags(file_path),
        "validation_checks": row_validation_checks(row, required=("filepath", "originalpath", "logicalpath", "path", "filename")),
        "commercial_grade_blockers": mobile_export_blockers("vendor-file-export"),
        "raw": dict(row),
    }


def normalize_account(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    identifier = optional_text(first_value(row, ("accountid", "userid", "profileid", "handle", "email", "username", "account")))
    account_name = optional_text(first_value(row, ("accountname", "username", "displayname", "fullname", "name", "email")))
    service = optional_text(first_value(row, ("service", "platform", "app", "appname", "application", "source")))
    identifier = identifier or optional_text(row.get("content"))
    status = optional_text(row.get("status"))
    return {
        "event_type": "account",
        **({"deleted_state": status} if status in ("삭제", "Deleted") else {}),
        **times.row(row),
        "service": service,
        "account_identifier": identifier,
        "account_identifier_sha256": sha256_text(identifier) if identifier else "",
        "account_name": account_name,
        "risk_flags": ["mobile-account"] + (["ai-service-account"] if "chatgpt" in f"{service} {account_name}".lower() else []),
        "validation_checks": row_validation_checks(row, required=("accountid", "userid", "profileid", "email", "username")),
        "commercial_grade_blockers": mobile_export_blockers("vendor-account-export"),
        "raw": dict(row),
    }


def normalize_media(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    media_path = optional_text(first_value(row, ("mediapath", "filepath", "originalpath", "logicalpath", "path", "filename")))
    mime_type = optional_text(first_value(row, ("mime", "mimetype", "contenttype")))
    return {
        "event_type": "media",
        **times.row(row),
        "media_path": media_path,
        "file_name": Path(media_path).name if media_path else optional_text(first_value(row, ("mediafilename", "filename", "name"))),
        "mime_type": mime_type,
        "size": optional_text(first_value(row, ("size", "filesize", "length"))),
        "width": optional_text(first_value(row, ("width", "pixelwidth"))),
        "height": optional_text(first_value(row, ("height", "pixelheight"))),
        "duration": optional_text(first_value(row, ("duration", "durationseconds"))),
        "md5": optional_text(first_value(row, ("md5", "hashmd5"))),
        "sha1": optional_text(first_value(row, ("sha1", "hashsha1"))),
        "sha256": optional_text(first_value(row, ("sha256", "hashsha256"))),
        "risk_flags": media_risk_flags(media_path, mime_type),
        "validation_checks": row_validation_checks(row, required=("mediapath", "filepath", "mime", "mimetype", "sha256")),
        "commercial_grade_blockers": mobile_export_blockers("vendor-media-export"),
        "raw": dict(row),
    }


def normalize_browser(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    url = optional_text(first_value(row, ("url", "uri", "downloadurl")))
    title = optional_text(first_value(row, ("title", "pagetitle", "name")))
    return {
        "event_type": "mobile-browser",
        **times.row(row, (*VISIT_KEYS, "lastvisittime", "visittimestamp")),
        "browser": optional_text(first_value(row, ("browser", "app", "appname", "application"))),
        "url": url,
        "url_sha256": sha256_text(url) if url else "",
        "title": title,
        "visit_count": optional_text(first_value(row, ("visitcount", "visits", "typedcount"))),
        "risk_flags": browser_risk_flags(url, title),
        "validation_checks": row_validation_checks(row, required=("url", "uri", "timestamp", "lastvisited")),
        "commercial_grade_blockers": mobile_export_blockers("vendor-browser-export"),
        "raw": dict(row),
    }


def normalize_location(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    latitude = mobile_decimal_location(first_value(row, ("latitude", "lat")), limit=90)
    if latitude is None:
        latitude = mobile_decimal_location(row.get("latitudee7"), limit=90, e7=True)
    longitude = mobile_decimal_location(first_value(row, ("longitude", "lon", "lng")))
    if longitude is None:
        longitude = mobile_decimal_location(row.get("longitudee7"), e7=True)
    label = optional_text(first_value(row, ("placename", "address", "location", "name", "label")))
    source_device = optional_text(first_value(row, ("sourcedevice", "device", "devicename", "account", "source")))
    return {
        "event_type": "mobile-location",
        **times.row(row),
        "latitude": latitude,
        "longitude": longitude,
        "accuracy_meters": optional_text(first_value(row, ("accuracy", "horizontalaccuracy", "radius"))),
        "altitude": optional_text(first_value(row, ("altitude", "elevation"))),
        "location_label": label,
        "source_device": source_device,
        "map_review_profile": mobile_location_review_profile(latitude, longitude, label, source_device),
        "risk_flags": mobile_location_risk_flags(latitude, longitude),
        "validation_checks": {
            **row_validation_checks(row, required=("latitude", "longitude", "latitudee7", "longitudee7")),
            "coordinate_pair_present": latitude is not None and longitude is not None,
            "map_review_profile_emitted": True,
        },
        "commercial_grade_blockers": mobile_export_blockers("vendor-location-export"),
        "raw": dict(row),
    }


def normalize_health(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    metric_type = optional_text(first_value(row, ("metric", "type", "activitytype", "workout", "category")))
    metric_value = optional_text(first_value(row, ("value", "steps", "stepcount", "heartrate", "calories", "distance", "duration")))
    if not metric_type:
        metric_type = first_present_health_metric(row)
    return {
        "event_type": "mobile-health",
        **times.row(row),
        "metric_type": metric_type,
        "metric_value": metric_value,
        "unit": optional_text(first_value(row, ("unit", "units"))),
        "source_device": optional_text(first_value(row, ("sourcedevice", "device", "devicename", "source"))),
        **times.named("start_time", first_value(row, START_KEYS)),
        **times.named("end_time", first_value(row, END_KEYS)),
        "health_review_profile": mobile_health_review_profile(metric_type, metric_value),
        "risk_flags": ["mobile-health-fitness-candidate"] + ([f"health-metric:{normalize_key(metric_type)}"] if metric_type else []),
        "validation_checks": {
            **row_validation_checks(row, required=("steps", "stepcount", "heartrate", "sleep", "workout")),
            "metric_present": bool(metric_type or metric_value),
            "health_review_profile_emitted": True,
        },
        "commercial_grade_blockers": mobile_export_blockers("vendor-health-export"),
        "raw": dict(row),
    }


def normalize_screen_time(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    app_name = optional_text(first_value(row, ("app", "appname", "application", "bundleid", "package", "name")))
    duration = duration_fields(row, ("durationseconds", "duration"), ("foregroundtime", "screentime", "appusage"))
    duration_present = any(duration.values())
    screen_event = optional_text(first_value(row, ("event", "screenon", "screenoff", "unlockcount", "notificationcount")))
    return {
        "event_type": "mobile-screen-time",
        **times.row(row),
        "app_name": app_name,
        **duration,
        "screen_event": screen_event,
        "source_device": optional_text(first_value(row, ("sourcedevice", "device", "devicename", "source"))),
        "screen_time_review_profile": mobile_screen_time_review_profile(app_name, duration_present, screen_event),
        "risk_flags": ["mobile-screen-time-candidate"] + (["app-usage-duration-candidate"] if duration_present else []),
        "validation_checks": {
            **row_validation_checks(row, required=("screentime", "digitalwellbeing", "appusage", "duration")),
            "app_or_event_present": bool(app_name or screen_event),
            "duration_present": duration_present,
            "screen_time_review_profile_emitted": True,
        },
        "commercial_grade_blockers": mobile_export_blockers("vendor-screen-time-export"),
        "raw": dict(row),
    }


def normalize_ios_backup_file(row: Mapping[str, object], validation: Mapping[str, object]) -> dict[str, object]:
    domain = optional_text(row.get("domain"))
    relative_path = optional_text(row.get("relativePath"))
    file_id = optional_text(row.get("fileID"))
    return {
        "event_type": "ios-backup-file",
        "timestamp": "",
        "file_id": file_id,
        "file_id_sha256": sha256_text(file_id) if file_id else "",
        "domain": domain,
        "relative_path": relative_path,
        "logical_path": f"{domain}/{relative_path}".strip("/"),
        "flags": optional_text(row.get("flags")),
        "ios_backup_file_profile": build_ios_backup_file_profile(domain, relative_path, file_id, row.get("flags")),
        "risk_flags": ios_backup_file_risk_flags(domain, relative_path),
        "validation_checks": dict(validation),
        "commercial_grade_blockers": [
            "Manifest inventory only; file payload decoding and application schema parsing are not complete.",
            "Encrypted/protected backup handling and deleted-record recovery require external validation.",
        ],
        "raw": dict(row),
    }


_ROW_NORMALIZERS = {
    "mobile-call": normalize_call,
    "mobile-app": normalize_app,
    "mobile-contact": normalize_contact,
    "mobile-file": normalize_file,
    "mobile-account": normalize_account,
    "mobile-media": normalize_media,
    "mobile-browser": normalize_browser,
    "mobile-location": normalize_location,
    "mobile-health": normalize_health,
    "mobile-screen-time": normalize_screen_time,
}

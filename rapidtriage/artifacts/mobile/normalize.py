from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path, PureWindowsPath

from ...core.triage_rules.mobile import outgoing_direction
from .._export_columns import CALL_TYPES, DIRECTIONS, ExportFields
from .._shared import normalize_key, optional_text
from .constants import (
    CONTACT_EMAILS,
    CONTACT_FIELDS,
    CONTACT_KEYS,
    CONTACT_NAME_PARTS,
    CONTACT_NAMES,
    CONTACT_PHONES,
    HEART_RATE_KEYS,
    MEDIA_REFERENCE_KEYS,
    MESSAGE_ID_KEYS,
    MESSAGE_TEXT_KEYS,
    REACTION_KEYS,
    RECEIVED_KEYS,
    SENT_KEYS,
)
from .detect import (
    contact_service,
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
    is_phone_number,
    media_risk_flags,
    message_direction,
    mobile_export_blockers,
    mobile_health_review_profile,
    mobile_location_review_profile,
    mobile_location_risk_flags,
    mobile_screen_time_review_profile,
    row_validation_checks,
    sha256_text,
    split_participants,
    unique_non_empty,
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


def _mobile_number(value: str) -> str:
    compact = re.sub(r"[\s.-]", "", value)
    match = re.fullmatch(r"(?:0|(?:\+?82|0082)(?:0|\(0\))?)(10[0-9]{8})", compact)
    return f"+82{match[1]}" if match else ""


def normalize_mobile_row(
    artifact_type: str, row: Mapping[str, object], path: Path | None = None, times: ExportTimes | None = None
) -> dict[str, object]:
    path = path or Path("")
    times = times or ExportTimes(path)
    if artifact_type == "mobile-message":
        details = normalize_message(row, path, times)
    elif normalize := _ROW_NORMALIZERS.get(artifact_type):
        details = normalize(row, times)
    else:
        details = {"event_type": "mobile-row", **times.row(row), "raw": dict(row)}
    if artifact_type == "mobile-contact" and (user_id := optional_text(row.get("userid")).strip()):
        if contact_service(row, path) == "Telegram":
            details["contact_account"] = f"Telegram:user{user_id.removeprefix('user')}"
    if isinstance(row, ExportFields):
        details["raw"] = dict(row.source)
        if number := _mobile_number(optional_text(details.get("phone_number") or details.get("counterpart"))):
            details["phone_number_e164"] = number
    return details


DISAPPEARING_TIMER_KEYS = ("expiresin", "expiretimer", "ephemeralduration", "disappearing", "disappearingtimer", "ttl")


# WHY: "Date,User,Message" is the whole header of the CSV KakaoTalk for macOS and iOS exports; User is who wrote the message
# (https://github.com/jutalik/kakao-ourchat/blob/main/docs/FORMATS.md). In other formats "user" can be the account owner.
KAKAOTALK_EXPORT_COLUMNS = {"date", "user", "message"}


def _parties(row: Mapping[str, object]) -> dict[str, str]:
    sender = optional_text(first_value(row, ("sender", "from", "author")))
    recipient = optional_text(first_value(row, ("recipient", "to", "destination")))
    source = optional_text(first_value(row, ("fromphone", "senderphone")))
    target = optional_text(first_value(row, ("tophone", "recipientphone")))
    return {
        "sender": sender or source,
        "recipient": recipient or target,
        **({"sender_phone": source} if source and sender and sender != source else {}),
        **({"recipient_phone": target} if target and recipient and recipient != target else {}),
    }


def normalize_message(row: Mapping[str, object], path: Path, times: ExportTimes | None = None) -> dict[str, object]:
    times = times or ExportTimes(path)
    text = optional_text(first_value(row, MESSAGE_TEXT_KEYS))
    parties = _parties(row)
    if set(row) == KAKAOTALK_EXPORT_COLUMNS:
        parties["sender"] = optional_text(row["user"])
    direction = message_direction(row)
    if isinstance(row, ExportFields):
        direction = DIRECTIONS.get(direction.strip(), direction)
    members, comma_open = split_participants(first_value(row, ("participants", "members", "contacts", "users")))
    server_time = times.named("server_timestamp", first_value(row, SERVER_TIMESTAMP_KEYS))
    disappearing_timer = optional_text(first_value(row, DISAPPEARING_TIMER_KEYS))
    declared_service = optional_text(row.get("service")).strip()
    if declared_service:
        # WHY: The source record identifies the service even when the message mentions another app.
        service = detect_chat_service({"service": declared_service}, Path("")) or declared_service
    else:
        service = detect_chat_service(row, path) or optional_text(first_value(row, ("platform", "app", "appname", "application", "source")))
    sender_id = optional_text(row.get("fromid")) if service == "Telegram" else ""
    address = optional_text(row.get("remotephone")).strip()
    listed = optional_text(first_value(row, (*CONTACT_PHONES, *(("address",) if isinstance(row, ExportFields) else ()))))
    if not address and not (parties["sender"] or sender_id or parties["recipient"]):
        address = optional_text(row.get("address"))
    other = optional_text(row.get("remotename")).strip()
    if (address or other) and (outgoing := outgoing_direction(direction)) is not None:
        role = "recipient" if outgoing else "sender"
        if not parties[role]:
            parties[role] = other or address
        if address and address != parties[role]:
            parties.setdefault(f"{role}_phone", address)
    participants = unique_non_empty([parties["sender"] or sender_id, parties["recipient"], address, *members])
    # WHY: Telegram Desktop export format (export_output_json.cpp, pushReplyToMsgId("message_id")): a service message
    # (pin_message, game_score, payment_sent, …) names the message it acts on in "message_id"; its own number is "id".
    service_message = row.get("type") == "service" and row.get("action") and row.get("id") not in (None, "")
    service_target = optional_text(row.get("messageid")) if service_message else ""
    message_id = optional_text(row["id"]) if service_target else optional_text(first_value(row, MESSAGE_ID_KEYS))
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
        **times.communication(row, mail=False),
        **(server_time if server_time["server_timestamp"] else {}),
        **({"disappearing_timer": disappearing_timer} if disappearing_timer else {}),
        "service": service,
        "service_family": service_family(service),
        "schema_version": optional_text(first_value(row, ("schemaversion", "dbversion", "exportversion", "appversion"))),
        "app_version": app_version,
        "conversation_id": optional_text(first_value(row, ("conversationid", "chatid", "threadid", "groupid", "roomid"))),
        "conversation_title": optional_text(first_value(row, ("conversationname", "chatname", "chattitle", "roomname", "groupname"))),
        "message_id": message_id,
        **({"service_action": row["action"], "actor": optional_text(row.get("actor"))} if service_message else {}),
        "message_id_sha256": sha256_text(message_id) if message_id else "",
        "direction": direction,
        "message_role_basis": "explicit-export-fields",
        **parties,
        **({"sender_id": sender_id} if sender_id else {}),
        # WHY: format of the Android SMS table: "address" is the other side, whichever way the source record went.
        **({"counterpart": address} if address else {}),
        **({"counterpart_name": other} if other else {}),
        # WHY: evidence: the export does not say whose number stands beside a named sender; the owner's phone is one possibility.
        **({"listed_phone": listed} if listed and listed not in (address, *parties.values()) else {}),
        "participants": participants,
        "participant_count": len(participants),
        **({"participants_status": "comma-in-name-or-between-people"} if comma_open else {}),
        **({"subject": row["subject"]} if row.get("subject") else {}),
        "message_text": text,
        "message_text_preview": text[:240],
        "message_text_sha256": sha256_text(text) if text else "",
        "attachment_name": optional_text(first_value(row, ("attachment", "attachmentname", "filename", "mediafilename"))),
        "media_reference": media_reference,
        "media_reference_sha256": sha256_text(media_reference) if media_reference else "",
        "reaction": reaction,
        "reply_to_message_id": optional_text(first_value(row, ("replyto", "replytomessageid", "quotedmessageid", "parentmessageid"))) or service_target,
        # WHY: an export may write a yes/no flag in this column; 1 is no timestamp one second after the epoch.
        **times.named("edited_at", "" if optional_text(edited).strip() in ("0", "1") else edited),
        "deleted_state": deleted_state,
        "risk_flags": message_risk_flags(text, service),
        "validation_checks": {
            **row_validation_checks(row, required=("timestamp",), content_present=bool(text)),
            "service_detected": bool(service),
            "participants_detected": bool(participants),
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


def normalize_call(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    phone = optional_text(row.get("remotephone")).strip() or optional_text(first_value(row, ("remote", "phone", "phonenumber", "number", "address")))
    call_type = optional_text(first_value(row, ("calltype", "type", "direction", "status")))
    direction = message_direction(row).strip() if isinstance(row, ExportFields) and row.get("direction") else ""
    if isinstance(row, ExportFields):
        call_type = CALL_TYPES.get("".join(call_type.split()), call_type)
    parties = _parties(row)
    name = optional_text(first_value(row, ("name", "contact", "contactname", "displayname", "remotename")))
    if not phone and (outgoing := outgoing_direction(direction or call_type)) is not None:
        role = "recipient" if outgoing else "sender"
        other = parties[role]
        phone = parties.get(f"{role}_phone", "") or (other if is_phone_number(other) else "")
        name = name or (other if other != phone else "")
    return {
        "event_type": "call",
        **times.row(row),
        "contact_name": name,
        "phone_number": phone,
        "call_type": call_type,
        **({"direction": DIRECTIONS.get(direction, direction)} if direction else {}),
        **{key: value for key, value in parties.items() if value},
        **duration_fields(row, ("durationseconds", "duration", "callduration")),
        **({"media_path": recording} if (recording := optional_text(first_value(row, ("mediapath", "mediafilename")))) else {}),
        "risk_flags": ["missed-call"] if "miss" in call_type.lower() else [],
        "validation_checks": row_validation_checks(row, required=("timestamp", "phone", "phonenumber", "number")),
        "commercial_grade_blockers": mobile_export_blockers("vendor-call-export"),
        "raw": dict(row),
    }


_EAST_ASIAN_NAME = re.compile("[\u1100-\u11ff\u3005\u3040-\u30ff\u3400-\u9fff\uac00-\ud7a3\uff66-\uff9f\U00020000-\U0003ffff]+")
_KATAKANA = re.compile("[\u30a0-\u30ff\uff66-\uff9f]+")


def person_name(row: Mapping[str, object], keys: tuple[str, ...]) -> str:
    name = optional_text(first_value(row, keys))
    if not name:
        parts = [part for keys in CONTACT_NAME_PARTS if (part := optional_text(first_value(row, keys)))]
        # WHY: evidence: Korean, Chinese and Japanese names are written family name first and without a space; an examiner looks for that form.
        # A name in katakana alone is a foreign one, which keeps its order.
        whole = "".join(parts)
        name = "".join(reversed(parts)) if _EAST_ASIAN_NAME.fullmatch(whole) and not _KATAKANA.fullmatch(whole) else " ".join(parts)
    return name


def normalize_contact(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    fields = {key: optional_text(row[key]).strip() for key in row.keys() & CONTACT_KEYS}
    email = optional_text(first_value(fields, CONTACT_EMAILS))
    phone = optional_text(first_value(fields, CONTACT_PHONES))
    name = person_name(fields, CONTACT_NAMES)
    return {
        "event_type": "contact",
        **times.row(row),
        "contact_name": name,
        "phone_number": phone,
        "email": email,
        "organization": optional_text(first_value(row, ("organization", "company"))),
        **{key: optional_text(row[name]) for key, name in (("account_name", "accountname"), ("account_number", "accountnumber")) if row.get(name)},
        "risk_flags": ["contact-identity"] if phone or email else [],
        "validation_checks": row_validation_checks(row, required=CONTACT_FIELDS),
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
        "file_name": PureWindowsPath(optional_text(row.get("filename")) or file_path).name or optional_text(row.get("name")),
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
    account_name = person_name(row, ("accountname", "username", "displayname", "fullname", "name", "email"))
    service = optional_text(first_value(row, ("service", "platform", "app", "appname", "application", "source")))
    phone = optional_text(first_value(row, ("phonenumber", "phone", "mobile")))
    return {
        "event_type": "account",
        **times.row(row),
        "service": service,
        "account_identifier": identifier,
        "account_identifier_sha256": sha256_text(identifier) if identifier else "",
        "account_name": account_name,
        **({"phone_number": phone} if phone else {}),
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
        **(times.communication(row, mail=False) if row.keys() & {*SENT_KEYS, *RECEIVED_KEYS} else times.row(row)),
        **{key: value for key, value in {
            **_parties(row), "contact_name": optional_text(row.get("remotename")),
            "phone_number": optional_text(first_value(row, ("remotephone", *CONTACT_PHONES))),
        }.items() if value},
        "media_path": media_path,
        "file_name": PureWindowsPath(optional_text(first_value(row, ("mediafilename", "filename"))) or media_path).name or optional_text(row.get("name")),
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
        **times.row(row, VISIT_KEYS),
        "browser": optional_text(first_value(row, ("browser", "app", "appname", "application"))),
        "url": url,
        "url_sha256": sha256_text(url) if url else "",
        "title": title,
        "visit_count": optional_text(first_value(row, ("visitcount", "visits"))),
        "typed_count": optional_text(row.get("typedcount")),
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
    metric_value = optional_text(first_value(row, ("value", "steps", "stepcount", *HEART_RATE_KEYS, "calories", "distance", "duration")))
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
            **row_validation_checks(row, required=("steps", "stepcount", *HEART_RATE_KEYS, "sleep", "workout")),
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


def normalize_mail(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    return {
        "event_type": "mail",
        **times.communication(row, mail=True),
        "subject": optional_text(row.get("subject")),
        **_parties(row),
        "body": optional_text(row.get("messagetext")),
        "message_id": optional_text(row.get("messageid")),
        "attachment_name": optional_text(row.get("attachmentname")),
        **{key: row[key] for key in ("cc", "bcc") if key in row},
        **({"deleted_state": optional_text(row["deleted"])} if row.get("deleted") else {}),
    }


def normalize_calendar(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    start = times.row({key: row[key] for key in ("startdate", "starttime") if key in row}, ("startdate",))
    end = times.row({"date": row.get("enddate"), "time": row.get("endtime")})
    return {
        "event_type": "calendar",
        **start,
        "start_time": start["timestamp"],
        "end_time": end["timestamp"],
        **{f"{name}_timezone": cell["timestamp_timezone"] for name, cell in (("start_time", start), ("end_time", end)) if "timestamp_timezone" in cell},
        **{key: optional_text(row.get(key)) for key in ("title", "location", "description")},
        **{key: optional_text(row[key]) for key in ("organizer", "attendees") if row.get(key)},
    }


def normalize_bank(row: Mapping[str, object], times: ExportTimes) -> dict[str, object]:
    return {
        "event_type": "bank",
        **times.row(row),
        "account_number": optional_text(row.get("accountnumber")),
        **{key: row[key] for key in ("bank", "holder", "deposit", "withdrawal", "balance", "amount") if key in row},
        **{name: row[key] for key, name in (
            ("transactiontype", "transaction_type"), ("counterparty", "counterparty"), ("counterpartyaccount", "counterparty_account"), ("memo", "memo"),
        ) if row.get(key)},
        **{key: value for key, value in _parties(row).items() if value},
    }


_ROW_NORMALIZERS = {
    "mobile-mail": normalize_mail,
    "mobile-calendar": normalize_calendar,
    "mobile-bank": normalize_bank,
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

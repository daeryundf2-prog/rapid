from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import shlex
import sqlite3
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ...core.evidence_json import evidence_json
from ...core.stream_digest import update_digests
from .._shared import (
    JSON_READ_ERRORS,
    LINE_APP_NAME_RE,
    normalize_key,
    normalize_timestamp,
    optional_text,
    sha256_text,
)
from .constants import (
    CHAT_APP_GAP_IDS,
)


def discover_vendor_export_manifest(path: Path) -> Path | None:
    candidates = [
        path.with_suffix(path.suffix + ".export-metadata.json"),
        path.with_suffix(path.suffix + ".manifest.json"),
        path.with_suffix(path.suffix + ".export-manifest.json"),
        path.with_name(path.stem + "-export-metadata.json"),
        path.with_name(path.stem + "-manifest.json"),
        path.parent / "export-metadata.json",
        path.parent / "export_manifest.json",
        path.parent / "manifest.json",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _mobile_vendor_export_validation_command(
    command_id: str,
    argv: Sequence[object],
    *,
    purpose: str,
    expected_output: str,
    trusted_tool: bool = False,
    status: str = "pending-run",
) -> dict[str, object]:
    clean_argv = [str(item) for item in argv if str(item) != ""]
    return {
        "id": command_id,
        "argv": clean_argv,
        "command": shlex.join(clean_argv),
        "purpose": purpose,
        "expected_output": expected_output,
        "status": status,
        "trusted_tool_required": trusted_tool,
    }


def _gap_item_numbers(gap_ids: Sequence[str]) -> list[int]:
    numbers: list[int] = []
    for gap_id in gap_ids:
        value = str(gap_id).strip().removeprefix("#")
        if value.isdigit():
            number = int(value)
            if number not in numbers:
                numbers.append(number)
    return numbers


def _matrix_item_numbers(rows: Sequence[Mapping[str, object]], fallback: Sequence[int]) -> list[int]:
    numbers = set(fallback)
    for row in rows:
        item_number = row.get("item_number")
        if isinstance(item_number, int):
            numbers.add(item_number)
        row_numbers = row.get("item_numbers")
        if isinstance(row_numbers, Sequence) and not isinstance(row_numbers, (str, bytes)):
            numbers.update(int(number) for number in row_numbers if isinstance(number, int))
    return sorted(numbers)


def _mobile_matrix_status(observed: bool) -> str:
    if observed:
        return "observed-validation-required"
    return "supported-not-observed"


# WHY: format: only words with one meaning in a phone report. Reports of UFED in Korean and of MD-RED were not at hand, so a table
# with other column names is named as unread instead of guessed at.
_KOREAN_COLUMNS = {
    "당사자": "party", "참가자": "participants", "참여자": "participants",
    "발신자": "sender", "보낸사람": "sender", "수신자": "recipient", "받는사람": "recipient", "받은사람": "recipient",
    "메시지": "message", "메시지내용": "message", "문자내용": "message", "본문": "body", "내용": "content",
    "날짜": "date", "일자": "date", "시간": "time", "시각": "time", "일시": "timestamp", "날짜시간": "timestamp", "타임스탬프": "timestamp",
    "방향": "direction", "상태": "status", "폴더": "folder", "삭제됨": "deleted", "삭제여부": "deleted",
    "전화번호": "phonenumber", "이름": "name", "이메일": "email",
    "통화유형": "calltype", "통화종류": "calltype", "통화구분": "calltype", "통화시간": "callduration",
    "대화방": "chatname", "채팅방": "chatname", "첨부파일": "attachment",
    "앱": "app", "앱이름": "appname", "애플리케이션": "app", "어플리케이션": "app", "패키지명": "packagename", "패키지이름": "packagename", "버전": "version",
    "제목": "title", "방문횟수": "visitcount", "위도": "latitude", "경도": "longitude",
    "파일이름": "filename", "파일명": "filename", "경로": "path", "파일경로": "filepath", "크기": "size",
}  # fmt: skip


def normalize_keys(row: Mapping[str, object]) -> dict[str, object]:
    """The row under compact lower-case names; a Korean column also under its English name."""
    normalized: dict[str, object] = {}
    korean: list[tuple[str, object]] = []
    for key, value in row.items():
        canonical = normalize_key(key)
        normalized[canonical] = value
        if not canonical.isascii() and (english := _KOREAN_COLUMNS.get(unicodedata.normalize("NFC", canonical))):
            korean.append((english, value))
    for english, value in korean:
        normalized.setdefault(english, value)
    return normalized


def classify_kakaotalk_export_attachment(media_reference: str, attachment_name: str, message_type: str) -> str:
    lowered = f"{media_reference} {attachment_name} {message_type}".lower()
    if any(token in lowered for token in (".jpg", ".jpeg", ".png", ".gif", "image", "photo", "thumbnail")):
        return "image"
    if any(token in lowered for token in (".mp4", ".mov", ".avi", ".3gp", "video")):
        return "video"
    if any(token in lowered for token in (".m4a", ".mp3", ".wav", "audio", "voice")):
        return "audio"
    if any(token in lowered for token in ("file", "attach", ".pdf", ".doc", ".xls", ".zip")):
        return "file"
    if media_reference or attachment_name:
        return "metadata-only"
    return "none"


def is_whatsapp_jid(value: str) -> bool:
    lowered = value.lower()
    return lowered.endswith("@s.whatsapp.net") or lowered.endswith("@g.us") or lowered.endswith("@broadcast")


def whatsapp_actor_shape(value: str) -> str:
    if not value:
        return "missing"
    if value.endswith("@g.us"):
        return "group-jid"
    if value.endswith("@s.whatsapp.net"):
        return "user-jid"
    if value.endswith("@broadcast"):
        return "broadcast-jid"
    if any(character.isdigit() for character in value):
        return "phone-or-export-actor"
    return "display-name-or-export-actor"


def classify_whatsapp_media(media_reference: str, attachment_name: str) -> str:
    lowered = f"{media_reference} {attachment_name}".lower()
    if any(token in lowered for token in (".jpg", ".jpeg", ".png", ".webp", ".gif", "image", "photo")):
        return "image"
    if any(token in lowered for token in (".mp4", ".mov", ".3gp", "video")):
        return "video"
    if any(token in lowered for token in (".opus", ".ogg", ".m4a", ".mp3", ".wav", "audio", "ptt", "voice")):
        return "audio"
    if any(token in lowered for token in (".pdf", ".doc", ".xls", ".zip", "document", "file")):
        return "document"
    if media_reference or attachment_name:
        return "metadata-only"
    return "none"


def classify_telegram_media(media_reference: str, attachment_name: str) -> str:
    lowered = f"{media_reference} {attachment_name}".lower()
    if any(token in lowered for token in (".jpg", ".jpeg", ".png", ".webp", ".gif", "image", "photo")):
        return "image"
    if any(token in lowered for token in (".mp4", ".mov", ".mkv", ".webm", "video")):
        return "video"
    if any(token in lowered for token in (".ogg", ".opus", ".m4a", ".mp3", ".wav", "audio", "voice")):
        return "audio"
    if any(token in lowered for token in (".pdf", ".doc", ".xls", ".zip", "document", "file")):
        return "document"
    if media_reference or attachment_name:
        return "metadata-only"
    return "none"


def classify_signal_attachment(media_reference: str, attachment_name: str) -> str:
    lowered = f"{media_reference} {attachment_name}".lower()
    if any(token in lowered for token in (".jpg", ".jpeg", ".png", ".webp", ".gif", "image", "photo")):
        return "image"
    if any(token in lowered for token in (".mp4", ".mov", ".webm", ".3gp", "video")):
        return "video"
    if any(token in lowered for token in (".m4a", ".mp3", ".wav", ".ogg", "audio", "voice")):
        return "audio"
    if any(token in lowered for token in (".pdf", ".doc", ".xls", ".zip", "document", "file")):
        return "document"
    if media_reference or attachment_name:
        return "metadata-only"
    return "none"


def extended_messenger_source_track(service: str) -> str:
    tracks = {
        "WeChat": "wechat-export-wcdb-authority-gated-schema-review",
        "LINE": "line-export-database-schema-review",
        "Discord": "discord-data-package-channel-message-review",
        "Instagram": "instagram-data-download-thread-message-review",
    }
    return tracks.get(service, "extended-service-export-schema-validation")


def classify_extended_messenger_attachment(media_reference: str, attachment_name: str) -> str:
    lowered = f"{media_reference} {attachment_name}".lower()
    if any(token in lowered for token in (".jpg", ".jpeg", ".png", ".webp", ".gif", "image", "photo", "sticker")):
        return "image"
    if any(token in lowered for token in (".mp4", ".mov", ".mkv", ".webm", ".3gp", "video", "reel")):
        return "video"
    if any(token in lowered for token in (".m4a", ".mp3", ".wav", ".ogg", ".opus", "audio", "voice")):
        return "audio"
    if any(token in lowered for token in (".pdf", ".doc", ".xls", ".ppt", ".zip", "document", "file")):
        return "document"
    if media_reference or attachment_name:
        return "metadata-only"
    return "none"


def mobile_location_review_profile(
    latitude: float | None,
    longitude: float | None,
    label: str,
    source_device: str,
) -> dict[str, object]:
    return {
        "profile_version": "mobile-location-map-review-profile-v1",
        "coordinate_pair_present": latitude is not None and longitude is not None,
        "latitude": latitude,
        "longitude": longitude,
        "label_present": bool(label),
        "source_device_present": bool(source_device),
        "values_are_candidates": True,
        "source_viewer_hint": "Use the map/timeline view to correlate this coordinate with media EXIF, Wi-Fi, app, and cloud location rows.",
        "not_proof_of": [
            "person-physically-present",
            "device-owner-present",
            "continuous-route",
        ],
        "report_blockers": [
            "source-app-schema-fixture-required",
            "timezone-and-clock-skew-validation-required",
            "map-provider-independent-review-required",
        ],
    }


def mobile_location_risk_flags(latitude: float | None, longitude: float | None) -> list[str]:
    flags = ["mobile-location-candidate"]
    if latitude is not None and longitude is not None:
        flags.extend(["precise-location", "map-review-candidate"])
    return flags


def first_present_health_metric(row: Mapping[str, object]) -> str:
    for key in ("steps", "stepcount", "heartrate", "sleep", "sleepstart", "workout", "calories", "distance"):
        if optional_text(first_value(row, (key,))):
            return key
    return ""


def mobile_health_review_profile(metric_type: str, metric_value: str) -> dict[str, object]:
    return {
        "profile_version": "mobile-health-review-profile-v1",
        "metric_type": metric_type,
        "metric_value_present": bool(metric_value),
        "values_are_candidates": True,
        "source_viewer_hint": "Correlate health/fitness rows with device unlocks, app usage, location, and acquisition timestamps.",
        "not_proof_of": [
            "device-holder-identity",
            "medical-grade-measurement",
            "continuous-activity",
        ],
        "report_blockers": [
            "health-app-schema-version-required",
            "device-timezone-validation-required",
            "source-device-attribution-required",
        ],
    }


def mobile_screen_time_review_profile(app_name: str, duration_present: bool, screen_event: str) -> dict[str, object]:
    return {
        "profile_version": "mobile-screen-time-review-profile-v1",
        "app_name_present": bool(app_name),
        "duration_present": duration_present,
        "screen_event_present": bool(screen_event),
        "values_are_candidates": True,
        "source_viewer_hint": "Correlate screen/app usage with notifications, app databases, and device lock/unlock events.",
        "not_proof_of": [
            "specific-person-using-device",
            "foreground-app-content-viewed",
            "complete-screen-time-history",
        ],
        "report_blockers": [
            "digital-wellbeing-screen-time-schema-fixture-required",
            "timezone-and-device-clock-validation-required",
            "app-identity-corroboration-required",
        ],
    }


def chat_table_is_message_candidate(table_name: str, columns: Iterable[str], profile_tables: Iterable[str]) -> bool:
    lowered_table = table_name.lower()
    lowered_columns = {column.lower() for column in columns}
    if any(candidate in lowered_table for candidate in profile_tables):
        return True
    return bool(
        lowered_columns.intersection({"message", "text", "body", "content", "timestamp", "date", "sender", "author"})
        and lowered_columns.intersection({"chat_id", "thread_id", "conversation_id", "from_jid", "recipient", "remote_jid"})
    )


# WHY: exports write "Kim, Minsu; Lee, Young" and mail clients the format "Kim, Minsu" <address>: a quoted start is one
# name, and beside another separator a comma followed by a space may belong to the name.
_PARTICIPANT_IN_LIST_RE = re.compile(r'\s*(?:"[^"\r\n]*")?(?:[^,;|\r\n]|, )*')
_PARTICIPANT_RE = re.compile(r'\s*(?:"[^"\r\n]*")?[^,]*')
_QUOTED_NAME_RE = re.compile(r'"[^"\r\n]*"')
_BRACKETED_RE = re.compile(r".*(?:<(?P<angle>[^<>]+)>|[(（](?P<round>[^()（）]+)[)）])\s*")


def _is_address(text: str) -> bool:
    return is_email_address(text) or is_whatsapp_jid(text) or is_phone_number(text)


def _names_nobody_else(part: str) -> bool:
    """Whether ``part`` ends a person: an address, a quoted name, or a name with its address or number in brackets."""
    bracketed = _BRACKETED_RE.fullmatch(part)
    return (
        _is_address(part)
        or _QUOTED_NAME_RE.fullmatch(part) is not None
        or bracketed is not None and (bracketed["angle"] is not None or _is_address(bracketed["round"].strip()))
    )


def _comma_runs(item: str) -> list[list[str]]:
    """The parts of an item of a ``;`` list between its commas; bare names stay in one run up to the part that ends a person."""
    runs: list[list[str]] = []
    open_run = False
    for part in (part.strip() for part in _PARTICIPANT_RE.findall(item)):
        if not part:
            continue
        if open_run and not _is_address(part):
            runs[-1].append(part)
        else:
            runs.append([part])
        open_run = not _names_nobody_else(part)
    return runs


def split_participants(value: object) -> tuple[list[str], bool]:
    """The people of a participant cell, and whether the cell leaves open if a comma stands in a name or between two people.

    In a ``;`` list, "Kim, Minsu" is one person when every bare name of the list is written with one comma. A bare name
    without one ("Alice, Bob; Carol") shows that commas part people. Neither proves it, so both are reported as open.
    """
    parsed = value
    text = "" if isinstance(value, (list, Mapping)) else optional_text(value).strip()
    if text.startswith(("[", "{")):
        try:
            parsed = evidence_json(text)
        except JSON_READ_ERRORS:
            parsed = None
    if isinstance(parsed, (list, Mapping)):
        members = parsed.values() if isinstance(parsed, Mapping) else parsed
        return [optional_text(item) for item in members if optional_text(item)], False
    text = text.strip(" ,;|\t\r\n")
    if not re.search(r"[;|\r\n]", _QUOTED_NAME_RE.sub("", text)):
        return [item.strip() for item in _PARTICIPANT_RE.findall(text) if item.strip()], False
    runs = [run for item in _PARTICIPANT_IN_LIST_RE.findall(text) for run in _comma_runs(item)]
    single_name = any(len(run) == 1 and not _names_nobody_else(run[0]) for run in runs)
    people: list[str] = []
    comma_open = False
    for run in runs:
        one_name = len(run) == 2 and not single_name
        people += [", ".join(run)] if one_name else run
        # WHY: format of mail clients: Kim, Minsu <address>; the address ends the one person the item names.
        comma_open = comma_open or (len(run) > 1 and not (one_name and _names_nobody_else(run[-1])))
    return people, comma_open


# WHY: format of the Party column of Cellebrite reports: "From: <number> <name>" and "To: ..." on lines of their own, a line
# break stored as _x000D_ in XLSX, and one more line for each further person.
_PARTY_LABEL_RE = re.compile(r"(?:^|(?<=\s))(From|To|보낸 사람|발신자?|받는 사람|수신자?)\s*[:：]")
_PARTY_SENDER_LABELS = {"From", "보낸 사람", "발신", "발신자"}
_OWNER_MARK_RE = re.compile(r"\s*\(owner\)\s*$", re.IGNORECASE)
_NUMBER_AND_NAME_RE = re.compile(r"(\+?[\d(][\d\s().-]{1,22}\d|\S+@\S+)\s+(\D.*)")


def split_party(value: object) -> tuple[list[str], list[str], list[str]]:
    """The senders, the recipients and the people without a stated role of a ``Party`` cell."""
    text = re.sub(r"_x000[dD]_", "\n", optional_text(value))
    senders: list[str] = []
    recipients: list[str] = []
    others: list[str] = []
    pieces = _PARTY_LABEL_RE.split(text)
    for people, listed in [(others, pieces[0])] + [
        (senders if label in _PARTY_SENDER_LABELS else recipients, listed) for label, listed in zip(pieces[1::2], pieces[2::2], strict=True)
    ]:
        people.extend(line.strip() for line in listed.splitlines() if line.strip())
    return senders, recipients, others


def without_owner(people: Iterable[str]) -> list[str]:
    """The people a report does not mark as the owner of the phone."""
    return [person for person in people if not _OWNER_MARK_RE.search(person)]


def number_and_name(person: str) -> tuple[str, str]:
    """``+8210 Kim`` as its number and its name; one that is only a name has no number."""
    both = _NUMBER_AND_NAME_RE.fullmatch(person)
    if both:
        return both[1], both[2].strip()
    return (person, "") if _is_address(person) else ("", person)


def first_value(row: Mapping[str, object], keys: Iterable[str]) -> object:
    for key in keys:
        if key in row and row[key] not in (None, ""):
            return row[key]
        normalized_key = normalize_key(key)
        if normalized_key in row and row[normalized_key] not in (None, ""):
            return row[normalized_key]
    return ""


_PHONE_NUMBER_RE = re.compile(r"\+?[\d\s().-]{3,24}")


def is_phone_number(value: str) -> bool:
    return bool(_PHONE_NUMBER_RE.fullmatch(value)) and sum(character.isdigit() for character in value) >= 3


def is_email_address(value: str) -> bool:
    """An address of a person's mail account; a WhatsApp JID has the same shape but is no mail address."""
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value)) and not is_whatsapp_jid(value)


def timestamp_order(value: str) -> float | None:
    """Sort key of an ISO time (one without a zone counts as UTC); ``None`` for text that is no ISO time.

    WHY: rows of the evidence carry different offsets and unparsed vendor text, whose spelling does not sort by time.
    """
    try:
        moment = dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    return (moment if moment.tzinfo else moment.replace(tzinfo=dt.timezone.utc)).timestamp()


def first_truthy(*values: object) -> object:
    for value in values:
        if value:
            return value
    return None


def csv_message_timestamp(value: object) -> dict[str, str]:
    """Read compact wall-clock dates used in message CSV exports, without guessing a zone.

    A 14-digit value in the 19xx/20xx calendar shape is ambiguous with an old
    microsecond epoch; this CSV adapter treats the shape as a calendar field.
    Non-calendar-shaped numeric inputs retain the existing epoch interpretation.
    """
    text = optional_text(value)
    if len(text) != 14 or not text.isascii() or not text.isdigit() or not text.startswith(("19", "20")):
        return {"timestamp": normalize_timestamp(value)}
    try:
        parsed = dt.datetime.strptime(text, "%Y%m%d%H%M%S")
        if parsed.strftime("%Y%m%d%H%M%S") != text:
            raise ValueError("noncanonical compact timestamp")
    except ValueError:
        # Never reinterpret a malformed calendar candidate as a plausible Unix epoch.
        return {"timestamp": "", "timestamp_raw": text, "timestamp_status": "invalid-compact-calendar"}
    return {
        "timestamp": parsed.isoformat(),
        "timestamp_raw": text,
        "timestamp_status": "compact-calendar-zone-unrecorded",
        "timestamp_timezone": "local-unknown",
    }


def duration_fields(row: Mapping[str, object], keys: Iterable[str], unitless_keys: Iterable[str] = ()) -> dict[str, str]:
    """``duration_seconds`` of a number under ``keys`` or of any ``H:MM:SS`` text; other text only as ``duration_raw``.

    A number under ``unitless_keys`` has no recorded unit (Android's UsageStats counts milliseconds), so it is not called seconds.
    """
    unitless = tuple(unitless_keys)
    for key in (*keys, *unitless):
        text = optional_text(first_value(row, (key,))).strip()
        if not text:
            continue
        clock = re.fullmatch(r"(\d{1,4}):([0-5]\d):([0-5]\d)(\.\d{1,9})?", text)
        if clock:
            seconds = int(clock[1]) * 3600 + int(clock[2]) * 60 + int(clock[3])
            return {"duration_seconds": f"{seconds}{(clock[4] or '').rstrip('0').rstrip('.')}", "duration_raw": text}
        if key not in unitless and re.fullmatch(r"\d+(\.\d+)?", text):
            return {"duration_seconds": text}
        return {"duration_seconds": "", "duration_raw": text, "duration_status": "unit-unrecorded"}
    return {"duration_seconds": ""}


_DIRECTION_RE = re.compile(
    r"\b(?:in|out|incoming|outgoing|inbound|outbound|inbox|outbox|sent|received|draft)\b|수신|발신|받은|보낸"
)


def message_direction(row: Mapping[str, object]) -> str:
    """The direction column, else a type or status that states one (``Status: Sent``); ``Read`` or ``message`` does not."""
    direction = optional_text(first_value(row, ("direction", "messagedirection")))
    if direction:
        return direction
    values = (optional_text(first_value(row, (key,))) for key in ("type", "messagetype", "status", "folder", "box", "messagebox"))
    return next((text for text in values if _DIRECTION_RE.search(text.lower())), "")


def source_format_for(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in {".csv", ".tsv", ".xlsx"}:
        return suffix[1:]
    if suffix in {".jsonl", ".ndjson"}:
        return "jsonl"
    return "json"


# WHY: evidence names Tor Browser "org.torproject.torbrowser"; "store", "editor" and "storage" only contain the letters.
TOR_APP_NAME_RE = re.compile(r"(?<![a-z])tor(?:browser|project)?(?![a-z])")


def app_risk_flags(app_name: str, package: str) -> list[str]:
    lowered = f"{app_name} {package}".lower()
    flags: list[str] = []
    if any(token in lowered for token in ("vpn", "proxy", "secure", "vault", "signal", "telegram")) or TOR_APP_NAME_RE.search(lowered):
        flags.append("privacy-or-evasion-app")
    if any(token in lowered for token in ("chatgpt", "claude", "gemini", "perplexity", "copilot")):
        flags.append("ai-service-app")
    return flags


def file_risk_flags(file_path: str) -> list[str]:
    lowered = file_path.lower()
    flags: list[str] = []
    if any(token in lowered for token in ("/dcim/", "/pictures/", "/download/", "/documents/")):
        flags.append("user-file")
    if any(lowered.endswith(suffix) for suffix in (".db", ".sqlite", ".sqlite3", ".plist", ".xml", ".json")):
        flags.append("structured-data-file")
    return flags


def media_risk_flags(media_path: str, mime_type: str) -> list[str]:
    lowered = f"{media_path} {mime_type}".lower()
    flags = ["mobile-media"]
    if any(token in lowered for token in ("image", ".jpg", ".jpeg", ".png", "/dcim/", "camera")):
        flags.append("image-media")
    if any(token in lowered for token in ("video", ".mp4", ".mov", ".3gp")):
        flags.append("video-media")
    if any(token in lowered for token in ("audio", ".m4a", ".wav", ".mp3")):
        flags.append("audio-media")
    return flags


def browser_risk_flags(url: str, title: str) -> list[str]:
    lowered = f"{url} {title}".lower()
    flags = ["mobile-browser-history"]
    if any(token in lowered for token in ("chatgpt", "claude", "gemini", "perplexity", "copilot")):
        flags.append("ai-service-usage")
    if any(token in lowered for token in ("login", "account", "password", "otp")):
        flags.append("credential-context")
    return flags


def is_message_store_name(lowered: str) -> bool:
    """Whether a lower-case ``domain/path`` of an iOS backup names a message or messenger store."""
    return any(
        token in lowered for token in ("sms", "message", "chat", "whatsapp", "telegram", "kakao")
    ) or bool(LINE_APP_NAME_RE.search(lowered))


def ios_backup_file_risk_flags(domain: str, relative_path: str) -> list[str]:
    lowered = f"{domain}/{relative_path}".lower()
    flags = ["ios-backup-file"]
    if is_message_store_name(lowered):
        flags.append("message-store-candidate")
    if any(token in lowered for token in ("camera", "dcim", "photo", "media", ".jpg", ".mov", ".mp4")):
        flags.append("media-candidate")
    if any(token in lowered for token in ("account", "profile", "keychain", "credential", "cookie")):
        flags.append("sensitive-artifact-candidate")
    return flags


def row_validation_checks(
    row: Mapping[str, object],
    *,
    required: Iterable[str],
    content_present: bool | None = None,
) -> dict[str, object]:
    keys = set(row)
    checks: dict[str, object] = {
        "has_required_field_candidate": any(key in keys and row[key] not in (None, "") for key in required),
        "normalized_key_count": len(keys),
        "row_hash_algorithm": "sha256-json-normalized",
        "vendor_schema_validated": False,
    }
    if content_present is not None:
        checks["content_present"] = content_present
    return checks


def mobile_commercial_gap_ids(artifact_type: str, source_tool: str) -> list[str]:
    if artifact_type in {"ios-backup-file", "ios-backup-source", "ios-backup-metadata"}:
        return ["#27"]
    if artifact_type == "ios-keychain-inventory":
        return ["#28"]
    if source_tool in {"cellebrite", "xry", "graykey", "axiom"} or artifact_type.startswith("mobile-"):
        return ["#26"]
    return ["#26"]


def mobile_validation_matrix(
    *,
    artifact_type: str,
    source_tool: str,
    validation_checks: Mapping[str, object],
    source_hashes: Mapping[str, object],
) -> list[dict[str, object]]:
    return [
        {
            "id": "source-hash-present",
            "label": "Source export or database hash is recorded",
            "passed": bool(source_hashes.get("sha256")),
            "severity": "critical",
        },
        {
            "id": "source-tool-detected",
            "label": "Source tool or acquisition family is identified",
            "passed": bool(source_tool),
            "severity": "medium",
        },
        {
            "id": "core-fields-normalized",
            "label": "Core artifact fields are normalized into reviewable output",
            "passed": bool(validation_checks.get("has_required_field_candidate")),
            "severity": "high",
        },
        {
            "id": "vendor-settings-verified",
            "label": "Vendor export settings, parser version, and original acquisition hash are verified",
            "passed": bool(validation_checks.get("vendor_export_settings_verified"))
            and bool(validation_checks.get("original_acquisition_hash_verified")),
            "severity": "critical",
        },
        {
            "id": "protected-data-boundary",
            "label": "Protected/encrypted secrets are not exposed without explicit validated workflow",
            "passed": not bool(validation_checks.get("secrets_extracted")),
            "severity": "critical",
        },
        {
            "id": "known-answer-mobile-validation",
            "label": "Parser behavior is validated against mobile known-answer corpora",
            "passed": False,
            "severity": "critical",
        },
    ]


def mobile_artifact_goal(artifact_type: str) -> str:
    if artifact_type.startswith("ios-backup"):
        return "iOS backup Manifest.db/plist inventory and authorized backup pivot evidence"
    if artifact_type == "ios-keychain-inventory":
        return "iOS keychain redacted inventory with strict protected-data boundary"
    if artifact_type.startswith("mobile-"):
        return "Vendor mobile export row normalization for messages, apps, contacts, calls, files, media and browser data"
    return "Mobile export artifact review"


def source_validation_checks(
    source_format: str,
    source_tool: str,
    emitted: int,
    detected_types: set[str],
    *,
    input_rows: int | None = None,
    vendor_manifest_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    manifest = vendor_manifest_profile or {}
    return {
        "source_format": source_format,
        "source_tool_detected": source_tool,
        "row_count_nonzero": emitted > 0,
        "input_row_count_recorded": input_rows is not None,
        "unclassified_rows_recorded": input_rows is not None and input_rows >= emitted,
        "row_cap_recorded": True,
        "schema_profile_emitted": True,
        "detected_artifact_type_count": len(detected_types),
        "vendor_export_settings_verified": bool(manifest.get("export_settings_present"))
        and bool(manifest.get("vendor_tool_version"))
        and bool(manifest.get("source_hash_matches_manifest")),
        "original_acquisition_hash_verified": bool(manifest.get("original_acquisition_hash_present")),
        "vendor_schema_validated": bool(manifest.get("schema_version")) and manifest.get("validation_status") == "metadata-linked",
    }


def compute_file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        update_digests(handle, digest)
    return digest.hexdigest()


def mobile_export_blockers(source_tool: str) -> list[str]:
    return [
        f"{source_tool} schema coverage is heuristic and fixture-backed only for common CSV/JSON exports.",
        "Original device/acquisition hashes, extraction settings, and vendor parser version must be independently recorded.",
        "Deleted records, encrypted app stores, and proprietary package semantics are not fully validated.",
    ]


def chat_app_blockers(service: str) -> list[str]:
    label = service or "chat app"
    return [
        f"{label} parsing is limited to authorized exports/backups and heuristic CSV/JSON/SQLite inventory.",
        "App-specific encrypted stores, deleted records, schema-version drift, and attachment recovery are not fully validated.",
        "Original device/acquisition hashes, export settings, app version, timezone, and account ownership must be independently verified.",
    ]


def chat_app_gap_ids(service: str) -> list[str]:
    gap = CHAT_APP_GAP_IDS.get(service)
    return [gap] if gap else ["#31", "#32", "#33", "#34", "#35"]


def version_at_least(value: str, minimum: str) -> bool:
    return version_tuple(value) >= version_tuple(minimum)


def version_tuple(value: str) -> tuple[int, ...]:
    parts: list[int] = []
    for item in value.replace("-", ".").split("."):
        digits = "".join(character for character in item if character.isdigit())
        if digits:
            parts.append(int(digits))
        if len(parts) >= 4:
            break
    return tuple(parts or [0])


def source_record_id(details: Mapping[str, object], source_index: int) -> str:
    raw = details.get("raw")
    if isinstance(raw, Mapping):
        for key in ("id", "recordid", "sourceid", "guid", "messageid", "fileid"):
            value = raw.get(key)
            if value not in (None, ""):
                return optional_text(value)
        return sha256_text(json.dumps(raw, ensure_ascii=False, sort_keys=True, default=str))
    return str(source_index)


def stable_mobile_sha256(value: Mapping[str, object] | Sequence[object] | str) -> str:
    if isinstance(value, str):
        return sha256_text(value)
    return sha256_text(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str))


def looks_like_ios_backup_path(path: Path) -> bool:
    lowered = str(path).lower()
    if any(token in lowered for token in ("ios", "iphone", "ipad", "mobilebackup", "backup")):
        return True
    return path.name in {"Manifest.db", "Info.plist", "Status.plist", "keychain-2.db"}


def sqlite_table_names(connection: sqlite3.Connection) -> list[str]:
    try:
        return [
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name"
            )
        ]
    except sqlite3.Error:
        return []


def sqlite_columns(connection: sqlite3.Connection, table_name: str) -> list[str]:
    if not safe_sqlite_identifier(table_name):
        return []
    try:
        return [str(row[1]) for row in connection.execute(f'PRAGMA table_info("{table_name}")')]
    except sqlite3.Error:
        return []


def sqlite_row_count(connection: sqlite3.Connection, table_name: str) -> int | None:
    if not safe_sqlite_identifier(table_name):
        return None
    try:
        row = connection.execute(f'SELECT COUNT(*) FROM "{table_name}"').fetchone()
    except sqlite3.Error:
        return None
    return int(row[0]) if row else None


def safe_sqlite_identifier(value: str) -> bool:
    return bool(value) and all(character.isalnum() or character in {"_", "-"} for character in value)


def unique_non_empty(values: Iterable[str]) -> list[str]:
    result: list[str] = []
    for value in values:
        if value and value not in result:
            result.append(value)
    return result

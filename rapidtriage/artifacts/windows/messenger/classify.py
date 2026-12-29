"""Turn one recovered object into message, attachment and contact candidates."""

from __future__ import annotations

import datetime as dt
import html
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from ....core.filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from ..._markup import strip_certain_tags
from ..._shared import portable_iso_text, sha256_text
from .carving import _maybe_json
from .vocabulary import (
    _KNOWN_KEYS,
    CONTACT_ID_KEYS,
    CONTACT_NAME_KEYS,
    CONTACT_STRONG_KEYS,
    CONVERSATION_KEYS,
    CONVERSATION_TITLE_KEYS,
    DELETE_KEYS,
    EDIT_KEYS,
    EMAIL_KEYS,
    FILE_LIST_KEYS,
    FILE_MIME_KEYS,
    FILE_NAME_KEYS,
    FILE_PATH_KEYS,
    FILE_SIZE_KEYS,
    FILE_URL_KEYS,
    MESSAGE_ID_KEYS,
    MESSAGE_TYPE_KEYS,
    OUTGOING_FLAG_KEYS,
    PHONE_KEYS,
    RECIPIENT_KEYS,
    SENDER_KEYS,
    TEXT_KEYS,
    TIME_KEYS,
)

MAX_CLASSIFY_DEPTH = 8  # nested ``properties`` objects followed by classify_object
_SECRET_MARKERS = ("token", "password", "passwd", "secret", "cookie", "authorization", "credential", "session_key", "private_key")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_WS_RE = re.compile(r"\s+")
_WHATSAPP_MSG_ID = re.compile(r"^(true|false)_([^_\s]+@[a-z.]+)_")

SECONDS_2000 = 946_684_800
SECONDS_2100 = 4_102_444_800


# --- value helpers ---------------------------------------------------------------------------


def parse_chat_time(value: object) -> tuple[str, str]:
    """``(ISO-8601 UTC, raw text)`` of an epoch (s/ms/µs, Slack ``"1700000000.000100"``) or ISO value; ``("", raw)`` when unusable."""
    if value is None or isinstance(value, bool):
        return "", ""
    raw = str(value).strip()
    number: float | None = None
    if isinstance(value, (int, float)):
        if not SECONDS_2000 <= value <= SECONDS_2100 * 1_000_000:
            return "", raw
        number = float(value)
    elif re.fullmatch(r"\d{9,17}(?:\.\d+)?", raw):
        number = float(raw)
    if number is not None:
        if number > 1e14:
            number /= 1e6
        elif number > 1e11:
            number /= 1e3
        if not SECONDS_2000 <= number <= SECONDS_2100:
            return "", raw
        return dt.datetime.fromtimestamp(number, dt.timezone.utc).isoformat(), raw
    text = raw.replace("Z", "+00:00").replace(" ", "T", 1) if raw else ""
    try:
        moment = dt.datetime.fromisoformat(portable_iso_text(text))
    except ValueError:
        return "", raw
    if moment.tzinfo is None:
        return "", raw  # no offset: never guess an instant
    if not 2000 <= moment.year < 2100:
        return "", raw
    return moment.astimezone(dt.timezone.utc).isoformat(), raw


def _lower_map(record: Mapping[object, object]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in record.items():
        if isinstance(key, str):
            out.setdefault(key.lower(), value)
    return out


def _is_secret_key(key: str) -> bool:
    lowered = key.lower()
    return any(marker in lowered for marker in _SECRET_MARKERS)


def _first(lower: Mapping[str, object], keys: Iterable[str]) -> tuple[str, object]:
    for key in keys:
        value = lower.get(key)
        if value not in (None, "", [], {}):
            return key, value
    return "", None


def _scalar_text(value: object, *, limit: int = 512) -> str:
    if value is None or isinstance(value, (list, tuple)):
        return ""
    if isinstance(value, Mapping):
        lower = _lower_map(value)
        _key, nested = _first(lower, ("displayname", "display_name", "global_name", "username", "name", "real_name", "id"))
        return _scalar_text(nested, limit=limit) if not isinstance(nested, Mapping) else ""
    text = str(value).strip()
    return text[:limit]


def clean_message_text(value: object, limit: int) -> tuple[str, str, bool]:
    """``(plain text, format, truncated)``: HTML (Teams ``RichText/Html``, Skype ``body_xml``) reduced to text.

    Slack's ``<https://host|label>`` and ``<@U123>`` and other angle brackets that are no tag stay verbatim."""
    text, marked_up = strip_certain_tags(str(value))
    text = _WS_RE.sub(" ", html.unescape(text)).strip()
    return text[:limit], "html" if marked_up else "text", len(text) > limit


def _bool_flag(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value or "").strip().lower()
    if text in {"true", "1", "yes", "y", "out", "outgoing", "sent"}:
        return True
    if text in {"false", "0", "no", "n", "in", "incoming", "received"}:
        return False
    return None


def _email_of(*values: object) -> str:
    for value in values:
        match = _EMAIL_RE.search(str(value or ""))
        if match:
            return match.group(0).lower()
    return ""


# --- classification -------------------------------------------------------------------------


@dataclass
class Candidate:
    """A message/attachment/contact recovered from one source object."""

    artifact_type: str
    fields: dict[str, object]


def _file_fields(lower: Mapping[str, object]) -> dict[str, object] | None:
    _name_key, name = _first(lower, FILE_NAME_KEYS)
    _size_key, size = _first(lower, FILE_SIZE_KEYS)
    _url_key, url = _first(lower, FILE_URL_KEYS)
    _path_key, local_path = _first(lower, FILE_PATH_KEYS)
    name_text = _scalar_text(name, limit=300)
    if not name_text and local_path:
        name_text = re.split(r"[\\/]", str(local_path))[-1][:300]
    if not name_text or not (size not in (None, "") or url or local_path or _first(lower, FILE_MIME_KEYS)[1]):
        return None
    if "." not in name_text and not size:
        return None  # a bare "name" with a URL is usually a channel/link, not a file
    try:
        size_value: int | None = int(float(str(size))) if size not in (None, "") else None
    except (ValueError, OverflowError):
        size_value = None
    url_text = _scalar_text(url, limit=1000)
    return {
        "file_name": name_text,
        "attachment_name": name_text,
        "file_size": size_value,
        "url": url_text if url_text.lower().startswith(("http://", "https://")) else "",
        "file_path": _scalar_text(local_path, limit=1000),
        "mime_type": _scalar_text(_first(lower, FILE_MIME_KEYS)[1], limit=120),
    }


def _listed_files(lower: Mapping[str, object]) -> list[dict[str, object]]:
    files: list[dict[str, object]] = []
    for key in FILE_LIST_KEYS:
        value = lower.get(key)
        if isinstance(value, str) and value[:1] in ("[", "{"):
            value = _maybe_json(value)
        items = value if isinstance(value, list) else [value] if isinstance(value, dict) else []
        for item in items[:200]:
            if isinstance(item, Mapping):
                found = _file_fields(_lower_map(item))
                if found:
                    files.append(found)
    return files


def wall_clock(value: object) -> str:
    """ISO text of a written date and time that names no offset, else ``""``."""
    raw = str(value).strip() if isinstance(value, str) else ""
    if not re.match(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}", raw):
        return ""
    try:
        moment = dt.datetime.fromisoformat(portable_iso_text(raw.replace("Z", "+00:00").replace(" ", "T", 1)))
    except ValueError:
        return ""
    return moment.isoformat() if moment.tzinfo is None and 2000 <= moment.year < 2100 else ""


def _first_time(lower: Mapping[str, object]) -> tuple[str, str, str, str]:
    """``(field, ISO time, raw text, wall clock)`` of the first time field that holds an instant, else a wall clock."""
    clock = ("", "", "", "")
    for key in TIME_KEYS:
        if key in lower and lower[key] not in (None, ""):
            iso, raw_time = parse_chat_time(lower[key])
            if iso:
                return key, iso, raw_time, ""
            if not clock[0] and (local := wall_clock(lower[key])):
                clock = (key, "", raw_time, local)
    return clock


def _direction(lower: Mapping[str, object], owner: str = "") -> str:
    key, value = _first(lower, OUTGOING_FLAG_KEYS)
    if key:
        flag = _bool_flag(value)
        if flag is not None:
            return "outgoing" if flag else "incoming"
    message_id = str(lower.get("id") or lower.get("_serialized") or "")
    if message_id.startswith("true_"):
        return "outgoing"
    if message_id.startswith("false_"):
        return "incoming"
    if owner:
        sender = _scalar_text(_first(lower, ("author", "sender", "from", "creator", "user"))[1])
        if sender and sender.lower() == owner.lower():
            return "outgoing"
        if sender:
            return "incoming"
    return "unknown"


def sent_text_key(record: Mapping[object, object]) -> str:
    """The key of ``record`` that holds what its sender wrote; empty when it is not a sent message.

    A storage envelope whose ``content`` is JSON names no sender, or no conversation and time."""
    lower = _lower_map(record)
    key, value = _first(lower, TEXT_KEYS)
    if not isinstance(value, str) or not _scalar_text(_first(lower, SENDER_KEYS)[1]):
        return ""
    _time_key, iso, _raw, local_time = _first_time(lower)
    return key if iso or local_time or _scalar_text(_first(lower, CONVERSATION_KEYS)[1]) else ""


def classify_object(record: Mapping[object, object], *, max_text_chars: int, owner: str = "", known_message: bool = False, _depth: int = 0) -> list[Candidate]:
    """Message / attachment / contact candidates of one object (JSON dict, V8 run group or SQLite row).

    Nested ``properties`` objects are followed ``MAX_CLASSIFY_DEPTH`` levels deep at most.
    """
    lower = _lower_map(record)
    candidates: list[Candidate] = []
    text_key, text_value = _first(lower, TEXT_KEYS)
    text_value = text_value if isinstance(text_value, str) else None
    delete_key, delete_value = _first(lower, DELETE_KEYS)
    deleted = bool(delete_key) and (_bool_flag(delete_value) is True or bool(parse_chat_time(delete_value)[0]))
    if text_value is None and deleted:
        # A message deleted in the app keeps its row with an emptied body (Skype ``body_xml = ''``).
        text_key = next((key for key in TEXT_KEYS if isinstance(lower.get(key), str)), "")
        text_value = "" if text_key else None
    time_key, iso, raw_time, local_time = _first_time(lower)
    open_zone = {"local_timestamp": local_time, "timezone": UNDECLARED_WALL_CLOCK_TIMEZONE} if local_time else {}
    sender_key, sender_value = _first(lower, SENDER_KEYS)
    sender = _scalar_text(sender_value)
    conversation = _scalar_text(_first(lower, CONVERSATION_KEYS)[1])
    if not conversation:
        whatsapp_id = _WHATSAPP_MSG_ID.match(str(lower.get("id") or ""))
        if whatsapp_id:
            conversation = whatsapp_id.group(2)  # WhatsApp Web ids: ``<fromMe>_<chat jid>_<id>``
    files = _listed_files(lower)
    properties = lower.get("properties")
    if isinstance(properties, str) and properties[:1] == "{":
        properties = _maybe_json(properties)
    if isinstance(properties, Mapping) and _depth < MAX_CLASSIFY_DEPTH:
        for item in classify_object(properties, max_text_chars=max_text_chars, owner=owner, _depth=_depth + 1):
            if item.artifact_type == "chat-attachment":
                files.append(item.fields)
    message_like = text_value is not None and (bool(text_value.strip()) or deleted) and bool(known_message or iso or local_time or sender or conversation)
    if not message_like or _first(lower, ("filename", "file_name", "original_name", "fullname_file", *FILE_PATH_KEYS))[0]:
        own_file = _file_fields(lower)
        if own_file and own_file not in files:
            files.append(own_file)
    if message_like and text_value is not None:
        text, text_format, truncated = clean_message_text(text_value, max_text_chars)
        direction = _direction(lower, owner)
        recipient = _scalar_text(_first(lower, RECIPIENT_KEYS)[1])
        if owner and direction == "incoming" and (not recipient or recipient == sender):
            recipient = owner  # 1:1 partner field names the other side; an incoming message was sent to the owner
        message_id = _scalar_text(_first(lower, MESSAGE_ID_KEYS)[1], limit=200)
        edit_iso = parse_chat_time(_first(lower, EDIT_KEYS)[1])[0]
        fields: dict[str, object] = {
            "timestamp": iso,
            **open_zone,
            "timestamp_raw": raw_time,
            "timestamp_source": f"field:{time_key}" if time_key else "none-no-message-time",
            "timestamp_kind": "sent" if time_key else "",
            "conversation_id": conversation,
            "conversation_title": _scalar_text(_first(lower, CONVERSATION_TITLE_KEYS)[1]),
            "sender": sender,
            "sender_field": sender_key,
            "recipient": recipient,
            "direction": direction,
            "message_text": text,
            "message_text_preview": text[:240],
            "message_text_sha256": sha256_text(text) if text else "",
            "message_text_truncated": truncated,
            "message_format": text_format,
            "message_id": message_id,
            "message_type": _scalar_text(_first(lower, MESSAGE_TYPE_KEYS)[1], limit=120),
            "attachment_name": str(files[0]["file_name"]) if files else "",
            "attachment_count": len(files),
            "edited_at": edit_iso,
            "deleted_state": "deleted-in-app" if deleted else "",
            "text_field": text_key,
        }
        candidates.append(Candidate("chat-message", fields))
    for item in files:
        candidates.append(
            Candidate(
                "chat-attachment",
                {
                    **item,
                    "timestamp": iso,
                    **open_zone,
                    "timestamp_raw": raw_time,
                    "timestamp_source": f"field:{time_key}" if time_key else "none-no-transfer-time",
                    "sender": sender,
                    "recipient": _scalar_text(_first(lower, RECIPIENT_KEYS)[1]),
                    "conversation_id": conversation,
                    "direction": _direction(lower, owner),
                },
            )
        )
    if not message_like and not files:
        contact = _contact_fields(lower)
        if contact:
            candidates.append(Candidate("chat-contact", contact))
    return candidates


def _looks_like_message_table(columns: set[str]) -> bool:
    return bool(columns & set(TEXT_KEYS)) and bool(columns & (set(TIME_KEYS) | set(SENDER_KEYS)))


def _contact_fields(lower: Mapping[str, object]) -> dict[str, object] | None:
    if not CONTACT_STRONG_KEYS.intersection(key for key, value in lower.items() if value not in (None, "", [], {})):
        profile = lower.get("profile")
        if not isinstance(profile, Mapping) or not _email_of(*_lower_map(profile).values()):
            return None
    _name_key, name = _first(lower, CONTACT_NAME_KEYS)
    _id_key, contact_id = _first(lower, CONTACT_ID_KEYS)
    profile = lower.get("profile")
    profile_lower = _lower_map(profile) if isinstance(profile, Mapping) else {}
    email = _email_of(*(lower.get(key) for key in EMAIL_KEYS), *(profile_lower.get(key) for key in EMAIL_KEYS))
    name_text = _scalar_text(name, limit=200) or _scalar_text(profile_lower.get("real_name") or profile_lower.get("display_name"), limit=200)
    id_text = _scalar_text(contact_id, limit=200)
    if not name_text or not (id_text or email):
        return None
    phone = _scalar_text(_first(lower, PHONE_KEYS)[1] or profile_lower.get("phone"), limit=60)
    return {
        "contact_name": name_text,
        "display_name": name_text,
        "contact_id": id_text,
        "email": email,
        "phone": phone,
        "account": email or id_text,
    }


def raw_field_sample(record: Mapping[object, object], limit: int = 24) -> dict[str, object]:
    """Known, non-secret scalar fields of the source object (provenance; values ≤ 200 chars)."""
    sample: dict[str, object] = {}
    for key, value in record.items():
        if len(sample) >= limit:
            break
        if not isinstance(key, str) or _is_secret_key(key) or key.lower() not in _KNOWN_KEYS:
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            sample[key] = value[:200] if isinstance(value, str) else value
    return sample

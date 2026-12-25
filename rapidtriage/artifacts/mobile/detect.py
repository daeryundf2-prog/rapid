from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from .._shared import optional_text
from .constants import (
    ACCOUNT_KEYS,
    APP_KEYS,
    BROWSER_KEYS,
    CALL_KEYS,
    CHAT_APP_PROFILES,
    CHAT_KEYS,
    CONTACT_KEYS,
    FILE_KEYS,
    HEALTH_KEYS,
    LOCATION_KEYS,
    MEDIA_KEYS,
    MESSAGE_KEYS,
    MESSAGE_TEXT_KEYS,
    SCREEN_TIME_KEYS,
    VENDOR_HINTS,
)
from .helpers import is_whatsapp_jid

_HINT_WORD_RE = re.compile(r"[^0-9a-z]+")


def _hint_words(path: Path) -> set[str]:
    """Split a (root-relative) hint path into lowercase word tokens.

    Tokens are matched as whole words (or their plural) so ``app`` never
    matches ``AppData`` and ``message`` never matches arbitrary substrings.
    """

    return {word for word in _HINT_WORD_RE.split(str(path).lower()) if word}


def _hint_has(words: set[str], tokens: Iterable[str]) -> bool:
    return any(token in words or f"{token}s" in words for token in tokens)


def detect_artifact_type(row: Mapping[str, object], path: Path) -> str:
    """Classify a normalized row.

    ``path`` must be a hint path relative to the detected acquisition root;
    path tokens are matched as whole words, never as absolute-path substrings.
    """

    words = _hint_words(path)
    keys = set(row)
    # WHY: format: a JSON log names every field of its schema on every line; a null party, conversation or URL is no evidence
    # of a message or page. In a CSV row None is a cell that a short line lacks.
    filled = keys if path.suffix.lower() == ".csv" else {key for key, value in row.items() if value is not None}
    if keys.intersection(MESSAGE_KEYS) and (
        filled.intersection({"sender", "from", "fromphone", "recipient", "to", "tophone", "direction"})
        or filled.intersection(CHAT_KEYS)
        or _hint_has(words, ("sms", "message", "chat", "conversation", "imessage", "whatsapp"))
        or detect_chat_service(row, path)
    ):
        return "mobile-message"
    # Screen-time classification runs before the generic app branch.
    if keys.intersection(SCREEN_TIME_KEYS) and (
        _hint_has(words, ("screentime", "digital", "wellbeing", "appusage"))
        or {"screen", "time"} <= words
        or {"app", "usage"} <= words
    ):
        return "mobile-screen-time"
    if keys.intersection(APP_KEYS) and (
        keys.intersection({"package", "packagename", "bundleid", "bundleidentifier"})
        or _hint_has(words, ("app", "application", "installed"))
    ):
        return "mobile-app"
    if keys.intersection(BROWSER_KEYS) and (
        any(key in filled for key in ("url", "uri", "downloadurl"))
        or _hint_has(words, ("browser", "history", "safari", "chrome", "edge", "firefox"))
    ):
        return "mobile-browser"
    if keys.intersection(LOCATION_KEYS) and (
        keys.intersection({"latitude", "longitude", "latitudee7", "longitudee7", "lat", "lon", "lng"})
        or _hint_has(words, ("location", "gps", "geofence", "map"))
    ):
        return "mobile-location"
    if keys.intersection(HEALTH_KEYS) and _hint_has(words, ("health", "fitness", "steps", "workout", "activity", "sleep")):
        return "mobile-health"
    if keys.intersection(CALL_KEYS):
        return "mobile-call"
    if keys.intersection(CONTACT_KEYS) and any(key in keys for key in ("phone", "phonenumber", "email", "displayname", "fullname")):
        return "mobile-contact"
    if _hint_has(words, ("call",)) and any(key in keys for key in ("phone", "phonenumber", "number", "date", "timestamp")):
        return "mobile-call"
    if keys.intersection(ACCOUNT_KEYS) and _hint_has(words, ("account", "profile", "user", "owner", "identity")):
        return "mobile-account"
    if keys.intersection(MEDIA_KEYS) and (
        any(key in keys for key in ("mediapath", "mediafilename", "attachment", "mime", "mimetype"))
        or _hint_has(words, ("media", "photo", "image", "video", "camera", "dcim"))
    ):
        return "mobile-media"
    if keys.intersection(FILE_KEYS) and any(key in keys for key in ("filepath", "path", "originalpath", "logicalpath", "filename")):
        return "mobile-file"
    return ""


def mobile_decimal_location(value: object, *, limit: int = 180, e7: bool = False) -> float | None:
    """Degrees of a coordinate no larger than ``limit``; ``e7`` names a field that stores degrees times 10**7."""
    text = optional_text(value).strip()
    if not text:
        return None
    try:
        number = float(text)
    except ValueError:
        return None
    if e7 or (abs(number) > 180 and number.is_integer()):
        number = number / 10_000_000
    if -limit <= number <= limit:
        return number
    return None


def _chat_alias_patterns() -> list[tuple[str, re.Pattern[str]]]:
    patterns: list[tuple[str, re.Pattern[str]]] = []
    for profile in CHAT_APP_PROFILES:
        aliases = [str(alias).lower() for alias in profile.get("aliases", ()) if str(alias)]
        if not aliases:
            continue
        # Whole-token matching: "line" must not match "online"/"deadline".
        alternation = "|".join(re.escape(alias) for alias in aliases)
        patterns.append((str(profile["service"]), re.compile(rf"(?<![0-9a-z])(?:{alternation})(?![0-9a-z])")))
    return patterns


_CHAT_ALIAS_PATTERNS = _chat_alias_patterns()
# WHY: a text message about WhatsApp, or a login code whose sender is "Telegram", is no evidence of that app: what people
# wrote and the names of people and conversations never name the service a record belongs to.
_NOT_SERVICE_KEYS = frozenset({
    *MESSAGE_TEXT_KEYS, "textentities", "subject", "caption", "title", "description", "note", "notes", "summary",
    "chatname", "chattitle", "conversationname", "conversationtitle", "groupname", "roomname", "threadname",
    "sender", "sendername", "from", "fromname", "fromphone", "author", "recipient", "recipientname", "to", "toname", "tophone",
    "destination", "participants", "members", "contacts", "users", "contact", "contactname", "displayname", "fullname", "name",
    "username",
})  # fmt: skip


def detect_chat_service(row: Mapping[str, object], path: Path) -> str:
    haystack_parts = [str(path).lower()]
    for key, value in row.items():
        if value in (None, "") or (key in _NOT_SERVICE_KEYS and not is_whatsapp_jid(optional_text(value))):
            continue
        haystack_parts.append(optional_text(value).lower())
    haystack = " ".join(haystack_parts)
    for service, pattern in _CHAT_ALIAS_PATTERNS:
        if pattern.search(haystack):
            return service
    return ""


def service_family(service: str) -> str:
    text = service.lower().replace(" ", "-")
    if not text:
        return "unknown-chat"
    for profile in CHAT_APP_PROFILES:
        if str(profile["service"]).lower() == service.lower():
            return str(profile["service"]).lower().replace(" ", "-")
    return text


def chat_profile_message_tables(service: str) -> tuple[str, ...]:
    for profile in CHAT_APP_PROFILES:
        if str(profile["service"]).lower() == service.lower():
            return tuple(str(value).lower() for value in profile.get("message_tables", ()))
    return ("message", "messages", "chat", "chat_history")


def detect_source_tool(path: Path) -> str:
    lowered = str(path).lower()
    for vendor, hints in VENDOR_HINTS.items():
        if any(hint in lowered for hint in hints):
            return vendor
    return "mobile-export"


def message_risk_flags(text: str, service: str) -> list[str]:
    lowered = f"{service} {text}".lower()
    flags: list[str] = []
    if any(token in lowered for token in ("password", "otp", "2fa", "인증", "비밀번호")):
        flags.append("credential-or-otp")
    if any(token in lowered for token in ("chatgpt", "claude", "gemini", "perplexity", "copilot")):
        flags.append("ai-service-conversation")
    if detect_chat_service({"service": service}, Path("")):
        flags.append("messenger-app-conversation")
    if text:
        flags.append("message-content")
    return flags


def is_chat_app_database_candidate(path: Path) -> bool:
    if path.suffix.lower() not in {".db", ".sqlite", ".sqlite3"}:
        return False
    return bool(detect_chat_service({}, path))

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ...core.report_grade import as_list, as_mapping
from .._shared import optional_text
from .columns import call_side
from .constants import (
    ACCOUNT_KEYS,
    APP_KEYS,
    BROWSER_KEYS,
    CALL_KEYS,
    CHAT_APP_PROFILES,
    CHAT_KEYS,
    CONTACT_FIELDS,
    CONTACT_IDENTIFIERS,
    CONTACT_KEYS,
    CONTACT_MOBILE_KEYS,
    CONTACT_NAME_KEYS,
    CONTACT_PHONE_KEYS,
    FILE_KEYS,
    HEALTH_KEYS,
    LOCATION_KEYS,
    MEDIA_KEYS,
    MESSAGE_KEYS,
    MESSAGE_TEXT_KEYS,
    MOBILE_REPORT_GRADE_BLOCKERS,
    SCREEN_TIME_KEYS,
    VENDOR_HINTS,
)
from .helpers import TelegramMessage, is_whatsapp_jid, mobile_artifact_goal

_HINT_WORD_RE = re.compile(r"[^0-9a-z]+")


def _hint_words(path: Path) -> set[str]:
    """Split a (root-relative) hint path into lowercase word tokens.

    Tokens are matched as whole words (or their plural) so ``app`` never
    matches ``AppData`` and ``message`` never matches arbitrary substrings.
    """

    return {word for word in _HINT_WORD_RE.split(str(path).lower()) if word}


def _hint_has(words: set[str], tokens: Iterable[str]) -> bool:
    return any(token in words or f"{token}s" in words for token in tokens)


def _may_be_phone_number(value: object) -> bool:
    text = optional_text(value)
    return not text or sum(char.isdigit() for char in text) >= 3


def detect_artifact_type(row: Mapping[str, object], path: Path) -> str:
    """Classify a normalized row.

    ``path`` must be a hint path relative to the detected acquisition root;
    path tokens are matched as whole words, never as absolute-path substrings.
    """

    if isinstance(row, TelegramMessage):
        if row.get("type") == "service" and row.get("action") == "phone_call":
            return "mobile-call"
        return "mobile-message"
    words = _hint_words(path)
    keys = set(row)
    # WHY: format: a JSON log names every field of its schema on every line; an empty party, conversation or URL is no evidence
    # of a message or page. In a CSV row None is a cell that a short line lacks.
    filled = present = keys
    if path.suffix.lower() != ".csv":
        present = {key for key, value in row.items() if value is not None}
        filled = {key for key in present if not isinstance(row[key], str) or row[key].strip()}
    message_fields = present if filled.intersection(MESSAGE_KEYS) else filled
    if keys.intersection(MESSAGE_KEYS) and (
        message_fields.intersection({"sender", "from", "fromphone", "recipient", "to", "tophone", "direction"})
        or message_fields.intersection(CHAT_KEYS)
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
        filled.intersection({"latitude", "longitude", "latitudee7", "longitudee7", "lat", "lon", "lng"})
        or _hint_has(words, ("location", "gps", "geofence", "map"))
    ):
        return "mobile-location"
    if keys.intersection(HEALTH_KEYS) and _hint_has(words, ("health", "fitness", "steps", "workout", "activity", "sleep")):
        return "mobile-health"
    call_hint = _hint_has(words, ("call",)) and bool(keys.intersection({"phone", "phonenumber", "number", "date", "timestamp"}))
    if filled.intersection(CALL_KEYS):
        return "mobile-call"
    # A missed call can have no duration. Mixed contact/call exports share those empty columns.
    call_columns = keys.intersection(CALL_KEYS)
    if (call_hint or call_columns) and any(call_side(optional_text(row.get(key))) for key in ("type", "direction")):
        return "mobile-call"
    if call_columns:
        if filled.intersection({"date", "timestamp", "datetime", "starttime"}):
            return "mobile-call"
        number_only = filled.intersection(CONTACT_PHONE_KEYS) and not filled.intersection(CONTACT_NAME_KEYS)
        if (call_hint or number_only) and not _hint_has(_hint_words(Path(path.name)), ("contact", "addressbook")):
            return "mobile-call"
    if filled.intersection(CONTACT_IDENTIFIERS):
        return "mobile-contact"
    if call_hint:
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
    # WHY: format: this rule comes last, because calls, accounts and files also have columns such as Number and Mail or
    # lie below Contacts. A column Cell alone can hold the number of a radio cell.
    if present.intersection(CONTACT_IDENTIFIERS) and filled.intersection(CONTACT_KEYS):
        return "mobile-contact"
    if filled.intersection(CONTACT_NAME_KEYS) and (
        any(_may_be_phone_number(row[key]) for key in present.intersection(CONTACT_MOBILE_KEYS) - {"cell"})
        or (_hint_has(words, ("contact", "addressbook")) and keys.intersection(CONTACT_FIELDS))
    ):
        return "mobile-contact"
    return "mobile-call" if call_columns else ""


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


def build_mobile_analyst_review_profile(
    *,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    gap_ids: Sequence[str],
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
) -> dict[str, object]:
    manifest = details.get("mobile_vendor_import_manifest")
    if not isinstance(manifest, Mapping):
        manifest = details.get("ios_backup_parser_manifest")
    if not isinstance(manifest, Mapping):
        manifest = {}
    viewer_locator = as_mapping(manifest.get("source_viewer_locator"))
    validation_checks = as_mapping(details.get("validation_checks"))
    failed_checks = as_list(report_grade.get("failed_check_ids"))
    risk_flags = as_list(details.get("risk_flags"))
    summary_parts = [artifact_type, source_tool or "unknown-tool"]
    service = optional_text(details.get("service"))
    if service:
        summary_parts.append(service)
    domain = optional_text(details.get("domain"))
    if domain:
        summary_parts.append(domain)
    table = optional_text(details.get("table"))
    if table:
        summary_parts.append(table)
    package = optional_text(details.get("package"))
    if package:
        summary_parts.append(package)
    not_proof_of = [
        "complete device extraction",
        "vendor parser equivalence",
        "deleted record recovery",
        "protected or encrypted value decryption",
    ]
    if "#28" in gap_ids:
        not_proof_of.append("keychain secret values or access semantics")
    if "#27" in gap_ids:
        not_proof_of.append("decrypted iOS protected file contents")
    if "#26" in gap_ids:
        not_proof_of.append("source-complete vendor export coverage")
    return {
        "profile_version": "mobile-analyst-review-profile-v1",
        "gap_ids": list(gap_ids),
        "artifact_type": artifact_type,
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "severity": "high" if {"credential-or-otp", "sensitive-artifact-redacted"} & set(map(str, risk_flags)) else "medium",
        "summary": " / ".join(part for part in summary_parts if part),
        "evidence_interpretation": mobile_artifact_goal(artifact_type),
        "not_proof_of": not_proof_of,
        "analyst_questions": [
            "Does this row match the original vendor/mobile tool view?",
            "Are acquisition hash, export settings, timezone, and parser version preserved?",
            "Is the source app/schema version covered by a known-answer fixture?",
            "Should this item be correlated with messages, contacts, calls, media, browser, or cloud records?",
        ],
        "primary_pivots": [
            key
            for key in (
                optional_text(details.get("source_record_id")),
                optional_text(details.get("message_id")),
                optional_text(details.get("conversation_id")),
                optional_text(details.get("file_id")),
                optional_text(details.get("domain")),
                optional_text(details.get("logical_path")),
                optional_text(details.get("table")),
                optional_text(details.get("package")),
            )
            if key
        ][:8],
        "source_field_values": {
            "source_path": optional_text(details.get("source_path")),
            "source_sha256": source_hashes.get("sha256", ""),
            "source_record_id": optional_text(details.get("source_record_id")),
            "event_type": optional_text(details.get("event_type")),
            "service": service,
            "domain": domain,
            "logical_path": optional_text(details.get("logical_path")),
            "file_id": optional_text(details.get("file_id")),
            "table": table,
            "row_count": int(details.get("row_count") or details.get("record_count") or 0),
            "manifest_sha256": optional_text(manifest.get("manifest_sha256")),
            "viewer": optional_text(viewer_locator.get("viewer")),
        },
        "correlation_targets": [
            "vendor/mobile tool row diff",
            "acquisition hash log",
            "mobile timeline",
            "contacts/calls/SMS/media correlation",
            "app schema version registry",
        ],
        "risk_tags": sorted(set(map(str, risk_flags)) | set(map(str, failed_checks)) | {"mobile-validation-required"}),
        "validation_required": True,
        "report_grade_ready": False,
        "validation_snapshot": dict(validation_checks),
        "commercial_blockers": list(report_grade.get("blockers", MOBILE_REPORT_GRADE_BLOCKERS)),
        "report_guidance": "Use as a triage/review pivot until source export settings, acquisition hashes, known-answer fixtures, and trusted tool diffs are attached.",
    }


def is_chat_app_database_candidate(path: Path) -> bool:
    if path.suffix.lower() not in {".db", ".sqlite", ".sqlite3"}:
        return False
    return bool(detect_chat_service({}, path))

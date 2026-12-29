from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from functools import lru_cache
from pathlib import Path

from ...core.report_grade import as_list, as_mapping
from .._export_columns import ExportFields, column
from .._shared import normalize_key, optional_text
from .constants import (
    ACCOUNT_KEYS,
    APP_KEYS,
    BROWSER_KEYS,
    CALL_KEYS,
    CHAT_APP_PROFILES,
    CHAT_KEYS,
    CONTACT_EMAILS,
    CONTACT_FIELDS,
    CONTACT_IDENTIFIERS,
    CONTACT_MOBILE_KEYS,
    CONTACT_NAME_KEYS,
    CONTACT_PHONES,
    HEALTH_KEYS,
    LOCATION_KEYS,
    MEDIA_KEYS,
    MEDIA_REFERENCE_KEYS,
    MESSAGE_KEYS,
    MESSAGE_TEXT_KEYS,
    MOBILE_REPORT_GRADE_BLOCKERS,
    SCREEN_TIME_KEYS,
    TIMESTAMP_KEYS,
    VENDOR_HINTS,
)
from .helpers import (
    is_email_address,
    is_phone_number,
    is_whatsapp_jid,
    message_direction,
    mobile_artifact_goal,
    normalize_keys,
)

_HINT_WORD_RE = re.compile(r"[^0-9a-z]+")
# WHY: the section of a structured export is part of a row's provenance when it says what the row is (see loaders).
EXPORT_SECTION_KEY = "export.section"
ACCOUNT_SECTION = "personal_information"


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


_SOURCE_KINDS = (
    ("message", ("sms", "mms", "imessage"), ("문자", "메시지", "메세지", "메신저", "대화", "채팅", "카톡", "카카오톡")),
    ("call", ("call",), ("통화",)),
    ("contact", ("contact", "addressbook"), ("연락처", "주소록", "전화번호부")),
    ("mail", ("mail", "email"), ("메일", "편지함")),
    ("calendar", ("calendar",), ("일정", "캘린더")),
)


@lru_cache(maxsize=256)
def _source_kind(hint: Path) -> str:
    """The one kind of record that the file name states, else the path; "" when they name none or several."""
    for place in (Path(hint.name), hint):
        words, text = _hint_words(place), unicodedata.normalize("NFC", str(place))
        kinds = [kind for kind, tokens, spellings in _SOURCE_KINDS if _hint_has(words, tokens) or any(word in text for word in spellings)]
        if kinds:
            return kinds[0] if len(kinds) == 1 else ""
    return ""


def classify_export(row: Mapping[str, object], hint: Path) -> tuple[str, dict[str, object]]:
    source = _source_kind(hint)
    headings = {column(key) for key in row}
    dated = headings & {"startdate", "starttime"} and headings & {"subject", "title"}
    booked = headings & {"transactiontime", "accountnumber"} and headings & {"deposit", "withdrawal", "balance", "amount"}
    fields = normalize_keys(row, english=bool(dated or booked) or source in {"mail", "calendar"}, source=source)
    kind = detect_artifact_type(fields, hint)
    if not kind and not isinstance(fields, ExportFields):
        # WHY: an established English schema decides row identity before any additional export spellings.
        fields = normalize_keys(row, english=True, source=source)
        kind = detect_artifact_type(fields, hint)
    return kind, fields


def detect_artifact_type(row: Mapping[str, object], path: Path) -> str:
    """Classify a normalized row.

    ``path`` must be a hint path relative to the detected acquisition root;
    path tokens are matched as whole words, never as absolute-path substrings.
    """

    if row.get(normalize_key(EXPORT_SECTION_KEY)) == ACCOUNT_SECTION:
        return "mobile-account"
    family = row.family if isinstance(row, ExportFields) else ""
    if family and family not in {"media", "call"}:
        return "" if family == "event" else f"mobile-{family}"
    words = _hint_words(path)
    keys = set(row)
    # WHY: format: a JSON log names every field of its schema on every line; a null party, conversation or URL is no evidence
    # of a message or page. In a CSV row None is a cell that a short line lacks.
    filled = keys if path.suffix.lower() == ".csv" else {key for key, value in row.items() if value is not None}
    # WHY: format: a table export writes an empty cell for what a record does not have, so an empty URL is no visit.
    stated = {key for key, value in row.items() if value is not None and (not isinstance(value, str) or value.strip())}
    has_content = stated.intersection(MESSAGE_KEYS) or ("messageid" in stated and stated.intersection(MEDIA_REFERENCE_KEYS))
    parties = filled if has_content else stated
    chat_context = parties.intersection(CHAT_KEYS) or _hint_has(words, ("sms", "message", "chat", "conversation", "imessage", "whatsapp"))
    if chat_context and (
        (row.get("type") == "service" and row.get("action") and row.get("id") not in (None, ""))
        or (any(row.get(key) for key in MEDIA_REFERENCE_KEYS) and filled.intersection({"sender", "from", "fromphone", "author"}))
    ):
        return "mobile-message"
    if keys.intersection(MESSAGE_KEYS) and (
        parties.intersection({"sender", "from", "fromphone", "recipient", "to", "tophone", "direction"})
        or chat_context
        or detect_chat_service(row, path)
        # WHY: evidence: the path of a chat app's file marks a chat record, but not the app that the record was sent in.
        or any(_service_in(optional_text(row.get(key))) for key in filled.intersection(MEDIA_REFERENCE_KEYS))
    ):
        return "mobile-message"
    # Screen-time classification runs before the generic app branch.
    if keys.intersection(SCREEN_TIME_KEYS) and (
        _hint_has(words, ("screentime", "digital", "wellbeing", "appusage"))
        or {"screen", "time"} <= words
        or {"app", "usage"} <= words
    ):
        return "mobile-screen-time"
    named_contact = stated.intersection(CONTACT_NAME_KEYS) and stated.intersection(CONTACT_PHONES + CONTACT_EMAILS)
    if stated.intersection(APP_KEYS) and not (named_contact and "userid" in stated) and (
        stated.intersection({"package", "packagename", "bundleid", "bundleidentifier"})
        or _hint_has(words, ("app", "application", "installed"))
    ):
        return "mobile-app"
    in_contacts = _hint_has(words, ("contact", "addressbook"))
    contact = bool(filled.intersection(CONTACT_NAME_KEYS)) and (
        any(_may_be_phone_number(row[key]) for key in filled.intersection(CONTACT_MOBILE_KEYS) - {"cell"})
        or (in_contacts and bool(filled.intersection(CONTACT_FIELDS)))
    )
    if in_contacts and not contact:
        contact = any(is_phone_number(optional_text(row[key]).strip()) for key in keys.intersection(CONTACT_PHONES)) or any(
            is_email_address(optional_text(row[key]).strip()) for key in keys.intersection(CONTACT_EMAILS)
        )
    # WHY: a blank auxiliary column is no evidence against a person with a name and an address. A phone or mail column alone
    # can be the account of a media, location or browser export, whose partial record is known by its columns.
    person = contact or (stated.intersection(CONTACT_NAME_KEYS) and stated.intersection(CONTACT_IDENTIFIERS))
    named = stated if person or stated.intersection(CALL_KEYS) else filled
    listed = stated if person else keys
    if keys.intersection(BROWSER_KEYS) and (
        named.intersection({"url", "uri", "downloadurl"})
        or _hint_has(words, ("browser", "history", "safari", "chrome", "edge", "firefox"))
    ):
        return "mobile-browser"
    if keys.intersection(LOCATION_KEYS) and (
        named.intersection({"latitude", "longitude", "latitudee7", "longitudee7", "lat", "lon", "lng"})
        or _hint_has(words, ("location", "gps", "geofence", "map"))
    ):
        return "mobile-location"
    if keys.intersection(HEALTH_KEYS) and _hint_has(words, ("health", "fitness", "steps", "workout", "activity", "sleep")):
        return "mobile-health"
    filename = _hint_words(Path(path.name))
    listed_contacts = _hint_has(filename if _hint_has(filename, ("contact", "call")) else words, ("contact", "addressbook"))
    if stated.intersection({"mediapath", "mediafilename"}):
        number = stated.intersection({"number", "phone", "phonenumber", "mobilephone", "remotephone"})
        if listed_contacts and named_contact:
            return "mobile-contact"
        call = stated.intersection({"calltype", "answered", "missed", "callduration", "calltime"})
        if call or (number and (_source_kind(path) == "call" or _hint_has(words, ("call",)) or message_direction(row) or row.get("type") in ("missed", "rejected"))):
            return "mobile-call"
        return "mobile-media"
    if family == "call" or stated.intersection(CALL_KEYS):
        return "mobile-call"
    # WHY: format: a call log leaves the duration of a call without an answer empty; only a contact list has empty call columns.
    if keys.intersection(CALL_KEYS) and not listed_contacts and (
        _hint_has(words, ("call",)) or stated.intersection(TIMESTAMP_KEYS) or not stated.intersection(CONTACT_NAME_KEYS)
    ):
        return "mobile-call"
    if not listed_contacts and _hint_has(words, ("call",)) and filled.intersection({"phone", "phonenumber", "number"}) and "type" in filled:
        return "mobile-call"
    if not listed_contacts and _hint_has(words, ("account", "profile", "owner", "identity")) and filled.intersection({"accountid", "userid", "profileid"}):
        return "mobile-account"
    if keys.intersection(CONTACT_IDENTIFIERS):
        # WHY: evidence: beside a media column, an address without a name is the account of a record whose file is gone.
        return "mobile-media" if named.intersection({"mediapath", "mediafilename"}) and not person else "mobile-contact"
    if _hint_has(words, ("call",)) and any(key in keys for key in ("phone", "phonenumber", "number", "date", "timestamp")):
        return "mobile-call"
    if keys.intersection(ACCOUNT_KEYS) and _hint_has(words, ("account", "profile", "user", "owner", "identity")):
        return "mobile-account"
    if stated.intersection(MEDIA_KEYS) and (
        listed.intersection({"mediapath", "mediafilename", "attachment", "mime", "mimetype"})
        or _hint_has(words, ("media", "photo", "image", "video", "camera", "dcim"))
    ):
        return "mobile-media"
    if listed.intersection({"filepath", "path", "originalpath", "logicalpath", "filename"}):
        return "mobile-file"
    return "mobile-contact" if contact else ""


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
_SERVICE_FIELDS = ("service", "platform", "app", "appname", "application", "package", "packagename", "bundleid", "bundleidentifier")
# WHY: a text message about WhatsApp, or a login code whose sender is "Telegram", is no evidence of that app: what people
# wrote and the names of people and conversations never name the service a record belongs to.
_NOT_SERVICE_KEYS = frozenset({
    *MESSAGE_TEXT_KEYS, "textentities", "subject", "caption", "title", "description", "note", "notes", "summary",
    "chatname", "chattitle", "conversationname", "conversationtitle", "groupname", "roomname", "threadname",
    "sender", "sendername", "from", "fromname", "fromphone", "author", "recipient", "recipientname", "to", "toname", "tophone",
    "destination", "participants", "members", "contacts", "users", "contact", "contactname", "displayname", "fullname", "name",
    "username",
})  # fmt: skip
# WHY: evidence: people send files saved from one app, and forward messages of one app, in another.
_FOREIGN_KEY_STARTS = ("attachment", "forward", "media", "thumbnail")


def _service_in(text: str) -> str:
    lowered = text.lower()
    return next((service for service, pattern in _CHAT_ALIAS_PATTERNS if pattern.search(lowered)), "")


def contact_service(row: Mapping[str, object], path: Path) -> str:
    for key in _SERVICE_FIELDS:
        if declared := optional_text(row.get(key)).strip():
            return _service_in(declared) or declared
    return _service_in(str(path))


def detect_chat_service(row: Mapping[str, object], path: Path) -> str:
    """The chat app that the row's application fields name, else its path, else any field that is no text, name or file."""
    declared = " ".join(value for key in _SERVICE_FIELDS if (value := optional_text(row.get(key))))
    service = (_service_in(declared) if declared else "") or _service_in(str(path))
    if service:
        return service
    return _service_in(" ".join(
        value for key, item in row.items()
        if key.isascii() and (value := optional_text(item)) and (
            is_whatsapp_jid(value)
            or not (key in _NOT_SERVICE_KEYS or key in MEDIA_REFERENCE_KEYS or key.startswith(_FOREIGN_KEY_STARTS))
        )
    ))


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

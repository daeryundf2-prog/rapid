from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ...core.report_grade import as_list, as_mapping
from .._shared import optional_text
from .constants import (
    ACCOUNT_KEYS,
    CALL_KEYS,
    CHAT_APP_PROFILES,
    CHAT_KEYS,
    COMMON_WORD_CHAT_ALIASES,
    COUNTERPART_KEYS,
    HEALTH_KEYS,
    LOCATION_KEYS,
    MESSAGE_ID_KEYS,
    MESSAGE_KEYS,
    MESSAGE_TEXT_KEYS,
    MOBILE_REPORT_GRADE_BLOCKERS,
    RECIPIENT_KEYS,
    SCREEN_TIME_KEYS,
    SENDER_KEYS,
    TIMESTAMP_KEYS,
    UTC_TIMESTAMP_KEYS,
    VENDOR_HINTS,
)
from .helpers import is_whatsapp_jid, mobile_artifact_goal

_HINT_WORD_RE = re.compile(r"[^0-9a-z가-힣]+")
# WHY: format: MD-RED and Korean reports name their sheets and files in Korean ("통화 기록", "연락처").
_KOREAN_HINTS = {
    "통화": "call", "메시지": "message", "문자": "message", "채팅": "chat", "대화": "chat", "연락처": "contact", "계정": "account",
    "어플리케이션": "app", "애플리케이션": "app", "앱": "app", "브라우저": "browser", "사진": "photo", "동영상": "video", "위치": "location",
}  # fmt: skip


def _hint_words(path: Path) -> set[str]:
    """Split a (root-relative) hint path into lowercase word tokens.

    Tokens are matched as whole words (or their plural) so ``app`` never
    matches ``AppData`` and ``message`` never matches arbitrary substrings.
    """

    # WHY: format: macOS stores Hangul in file names as separate jamo (NFD).
    words = {word for word in _HINT_WORD_RE.split(unicodedata.normalize("NFC", str(path)).lower()) if word}
    return words | {hint for word in words for korean, hint in _KOREAN_HINTS.items() if word.startswith(korean)}


def table_names_evidence(name: Path) -> bool:
    """Whether the name of a table says that it holds messages, calls, contacts or another kind this reader knows."""
    return _hint_has(_hint_words(name), ("message", "sms", "chat", "call", "contact", "account", "app", "application", "browser", "location"))


def _hint_has(words: set[str], tokens: Iterable[str]) -> bool:
    return any(token in words or f"{token}s" in words for token in tokens)


_NUMBER_KEYS = frozenset({
    "phone", "phonenumber", "number", "remote", "remotephone", "address", "party", "parties", "partner", "caller", "callee",
    "from", "to", "fromphone", "tophone", "fromid", "toid", "fromphonenumber", "normalizednumber",
})  # fmt: skip
_MESSAGE_ROLE_KEYS = frozenset({
    *SENDER_KEYS, *RECIPIENT_KEYS, *COUNTERPART_KEYS, "party", "parties", "direction", "messagedirection",
}) - {"number"}  # fmt: skip
_TEXT_SERVICES = frozenset({"sms", "mms", "rcs", "imessage"})
_TIME_KEYS = frozenset({*TIMESTAMP_KEYS, *UTC_TIMESTAMP_KEYS, "lastvisited", "visittime", "dateunixtime", "timestamptime", "timestampdate"})
_CALL_ONLY_KEYS = frozenset({"calltype", "calldirection", "callduration", "missed", "answered"})
_PACKAGE_KEYS = frozenset({"package", "packagename", "bundleid", "bundleidentifier"})
_APP_NAME_KEYS = frozenset({"app", "appname", "application"})
_APP_FACT_KEYS = frozenset({
    "version", "versionname", "versioncode", "appversion", "bundleversion", "installed", "installedtime", "installdate",
    "firstdownload", "lastupdated", "purchasedate", "installreason", "sha256hash",
})  # fmt: skip
_VISIT_KEYS = frozenset({"visitcount", "visits", "typedcount", "lastvisited", "visittime", "lastvisittime", "visittimestamp", "browser"})
_NAME_KEYS = frozenset({"contact", "contactname", "displayname", "fullname", "name"})
_ADDRESS_KEYS = frozenset({"phone", "phonenumber", "mobile", "email", "emailaddress", "entries"})
_PATH_KEYS = frozenset({"filepath", "path", "originalpath", "logicalpath", "filename"})
_FILE_FACT_KEYS = frozenset({
    "sha1", "sha256", "md5", "hashmd5", "hashsha1", "hashsha256", "mime", "mimetype", "size", "filesize", "created", "modified", "accessed",
})  # fmt: skip
_MEDIA_FACT_KEYS = frozenset({"mime", "mimetype", "height", "width", "duration", "thumbnail"})


def detect_artifact_type(row: Mapping[str, object], path: Path) -> str:
    """Classify a normalized row.

    A kind needs columns that belong together, or a column and the name of its table: ``duration``, ``package`` or ``url``
    alone also stand in the settings of any program. ``path`` must be a hint path relative to the detected acquisition
    root; path tokens are matched as whole words, never as absolute-path substrings.
    """

    words = _hint_words(path)
    keys = set(row)
    # WHY: format: a JSON log names every field of its schema on every line; a null party, conversation or URL is no evidence
    # of a message or page. In a CSV row None is a cell that a short line lacks.
    filled = keys if path.suffix.lower() in (".csv", ".tsv") else {key for key, value in row.items() if value is not None}
    timed = not filled.isdisjoint(_TIME_KEYS)
    message_table = _hint_has(words, ("sms", "message", "chat", "conversation", "imessage", "whatsapp"))
    if keys.intersection(MESSAGE_KEYS) and (
        filled.intersection(_MESSAGE_ROLE_KEYS)
        or filled.intersection(CHAT_KEYS)
        or (timed or not filled.isdisjoint(MESSAGE_ID_KEYS))
        and (message_table or detect_chat_service(row, path))
        or message_table and _names_message_service(row.get("service"))
    ):
        return "mobile-message"
    # Screen-time classification runs before the generic app branch.
    if keys.intersection(SCREEN_TIME_KEYS) and (
        _hint_has(words, ("screentime", "digital", "wellbeing", "appusage"))
        or {"screen", "time"} <= words
        or {"app", "usage"} <= words
    ):
        return "mobile-screen-time"
    app_table = _hint_has(words, ("app", "application", "installed"))
    named, facts = keys.intersection(_APP_NAME_KEYS), keys.intersection(_APP_FACT_KEYS)
    if keys.intersection(_PACKAGE_KEYS):
        if named or facts or app_table or keys.intersection(_NAME_KEYS):
            return "mobile-app"
    elif app_table and (named or facts and keys.intersection(("name", "identifier"))):
        return "mobile-app"
    page_table = _hint_has(words, ("browser", "history", "safari", "chrome", "edge", "firefox"))
    if any(key in filled for key in ("url", "uri", "downloadurl")):
        if page_table or timed or filled.intersection(_VISIT_KEYS):
            return "mobile-browser"
    elif page_table and "title" in filled and (timed or filled.intersection(_VISIT_KEYS)):
        return "mobile-browser"
    pair = any(filled.issuperset(names) for names in (("latitude", "longitude"), ("latitudee7", "longitudee7"), ("lat", "lon"), ("lat", "lng")))
    if pair or (timed and filled.intersection(LOCATION_KEYS) and _hint_has(words, ("location", "gps", "geofence", "map"))):
        return "mobile-location"
    if keys.intersection(HEALTH_KEYS) and _hint_has(words, ("health", "fitness", "steps", "workout", "activity", "sleep")):
        return "mobile-health"
    call_table = _hint_has(words, ("call",))
    # WHY: format: a name with a duration and a time is also how programs log their own jobs.
    says_call = call_table or keys.intersection(_CALL_ONLY_KEYS)
    if keys.intersection(CALL_KEYS) and (timed or says_call) and keys.intersection(_NUMBER_KEYS | _NAME_KEYS if says_call else _NUMBER_KEYS):
        return "mobile-call"
    if keys.intersection(_ADDRESS_KEYS) and (keys.intersection(_NAME_KEYS) or _hint_has(words, ("contact", "phonebook", "addressbook"))):
        return "mobile-contact"
    if call_table and timed and keys.intersection(_NUMBER_KEYS):
        return "mobile-call"
    # WHY: format of MD-RED: the account table holds the account under "내용" (content) beside the name of its app.
    if (keys.intersection(ACCOUNT_KEYS) or keys >= {"app", "content"}) and _hint_has(words, ("account", "profile", "user", "owner", "identity")):
        return "mobile-account"
    has_path = keys.intersection(_PATH_KEYS)
    media_table = _hint_has(words, ("media", "photo", "image", "video", "camera", "dcim"))
    if keys.intersection(("mediapath", "mediafilename")) or (
        (has_path or keys.intersection(("attachment", "attachmentname", "media")))
        and (media_table or keys.intersection(_MEDIA_FACT_KEYS))
    ):
        return "mobile-media"
    if has_path and (keys.intersection(_FILE_FACT_KEYS) or timed or _hint_has(words, ("file", "document"))):
        return "mobile-file"
    return ""


# WHY: format: apps keep lists of their screens, links and versions as JSON; only people and what passed between them can be told
# from such settings by the fields of the row alone.
_APP_FILE_KINDS = frozenset({"mobile-message", "mobile-contact", "mobile-call"})


def detect_app_file_type(row: Mapping[str, object], path: Path) -> str:
    """:func:`detect_artifact_type` for a JSON row out of an app's own folder on the phone, whose names prove nothing."""
    kind = detect_artifact_type(row, Path(path.name).with_name(f"row{path.suffix}"))
    return kind if kind in _APP_FILE_KINDS else ""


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


def _chat_alias_pattern(aliases: Iterable[str]) -> re.Pattern[str]:
    # Whole-token matching: "line" must not match "online"/"deadline".
    return re.compile(rf"(?<![0-9a-z])(?:{'|'.join(re.escape(alias) for alias in sorted(aliases, key=len, reverse=True))})(?![0-9a-z])")


_SERVICE_OF_ALIAS = {
    str(alias).lower(): str(profile["service"])
    for profile in reversed(CHAT_APP_PROFILES)
    for alias in profile.get("aliases", ())  # type: ignore[attr-defined]
}
_CHAT_ALIAS_PATTERN = _chat_alias_pattern(_SERVICE_OF_ALIAS)
_DEVICE_PATH_ALIAS_PATTERN = _chat_alias_pattern(_SERVICE_OF_ALIAS.keys() - COMMON_WORD_CHAT_ALIASES)
# WHY: a text message about WhatsApp, or a login code whose sender is "Telegram", is no evidence of that app: what people
# wrote and the names of people and conversations never name the service a record belongs to.
_NOT_SERVICE_KEYS = frozenset({
    *MESSAGE_TEXT_KEYS, "textentities", "subject", "caption", "title", "description", "note", "notes", "summary",
    "chatname", "chattitle", "conversationname", "conversationtitle", "groupname", "roomname", "threadname",
    "sender", "sendername", "from", "fromname", "fromphone", "author", "recipient", "recipientname", "to", "toname", "tophone",
    "destination", "participants", "members", "contacts", "users", "contact", "contactname", "displayname", "fullname", "name",
    "username", "party", "parties", *SENDER_KEYS, *RECIPIENT_KEYS, *COUNTERPART_KEYS,
})  # fmt: skip


def detect_chat_service(row: Mapping[str, object], path: Path) -> str:
    haystack_parts = [str(path).lower()]
    for key, value in row.items():
        if value in (None, "") or (key in _NOT_SERVICE_KEYS and not is_whatsapp_jid(optional_text(value))):
            continue
        haystack_parts.append(optional_text(value).lower())
    # WHY: format: the longest name says most: the package network.loki.messenger is Session, not Messenger.
    found = max(_CHAT_ALIAS_PATTERN.findall(" ".join(haystack_parts)), key=len, default="")
    return _SERVICE_OF_ALIAS.get(found, "")


def _names_message_service(value: object) -> bool:
    service = optional_text(value).lower()
    return service in _TEXT_SERVICES or bool(service and detect_chat_service({"service": service}, Path("")))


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


def is_chat_app_database_candidate(path: Path, *, device_path: bool = False) -> bool:
    """Whether the path names a messenger database; ``device_path`` for a file of the phone itself, where a common word
    such as ``session.db`` belongs to any app."""
    if path.suffix.lower() not in {".db", ".sqlite", ".sqlite3"}:
        return False
    if device_path:
        return bool(_DEVICE_PATH_ALIAS_PATTERN.search(path.as_posix().lower()))
    return bool(detect_chat_service({}, path))

"""One flattener per run output kind."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from pathlib import Path

from ..docs.archive_members import split_member_path
from ..docs.mail_text import UNTITLED_MAIL, document_title
from ..filetime import is_date_only
from ..timeline.detail_events import iter_artifact_detail_events
from ..timeline.field_map import TIMELINE_FIELD_MAP, field_timezone
from ..timeline.times import normalize_event_time
from .row_values import (
    ACTOR_KEYS,
    CONTAINER_KINDS,
    CONTAINER_PATH_TYPES,
    CONTAINER_TYPES,
    DOCUMENT_TEXT_MAX_CHARS,
    EMPTY_VALUES,
    EVENTLOG_TEXT_MAX_CHARS,
    FILE_SUBJECT_KINDS,
    FILE_SUBJECT_TYPE_SUFFIXES,
    LIST_MAX_ITEMS,
    SID_KEYS,
    TEXT_MAX_CHARS,
    TITLE_KEYS,
    BuildContext,
    DataPair,
    Doc,
    _collect_hashes,
    _compact_fields,
    _detail_times,
    _first_text,
    _int_or_none,
    _usable_text,
    capped_value,
    doc_time,
    target_path,
    walk_values,
    whole_file_hashes,
)
from .textutil import fold, normalize_hash

EMPTY_EVENT_DATA = EMPTY_VALUES - {"0"}
MESSAGE_TYPES = frozenset({"email-message", "cloud-mail"})

ANALYSIS_DOMAINS = {
    "carve": "filesystem",
    "vsc-discover": "filesystem",
    "vsc-compare": "filesystem",
    "vsc-extract": "filesystem",
    "ntfs-meta": "filesystem",
    "ocr-batch": "media",
    "memory-import": "memory",
    "cross-case": "incident",
    "url-carve": "web",
}


# ---------------------------------------------------------------------------
# flatten_<domain>
# ---------------------------------------------------------------------------


def _add_time(doc: Doc, value: object, zone: str, label: str) -> None:
    normalized = normalize_event_time(value, stats=None, event_type=doc.artifact_type, field_path="", timezone=zone)
    time = doc_time(normalized[0], normalized[1], label, day_only=is_date_only(value)) if normalized else None
    if time and all((time.millis, time.wall) != (known.millis, known.wall) for known in doc.times):
        doc.times.append(time)


def _base_doc(ctx: BuildContext, kind: str, record_index: int, row: Mapping[str, object]) -> tuple[Doc, Mapping[str, object]]:
    details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
    artifact_type = str(row.get("artifact_type") or "artifact")
    raw_path = str(row.get("path") or details.get("source_path") or "")
    doc = Doc(
        collection="artifacts",
        kind=kind,
        locator=f"/artifacts/{record_index}",
        domain=ctx.domain_of(kind, artifact_type),
        artifact_type=artifact_type,
        path=raw_path,
        text_cap=ctx.row_text_cap,
        list_cap=ctx.row_list_cap,
    )
    doc.actor = _first_text(details, ACTOR_KEYS)
    doc.actor_sid = _first_text(details, SID_KEYS)
    computer = details.get("computer") or details.get("computer_name") or details.get("workstation_name")
    doc.computer = str(computer).strip() if isinstance(computer, str) and computer.strip() not in ("", "-") else ""
    doc.size = _int_or_none(details.get("size") if details.get("size") is not None else details.get("source_size"))
    doc.title = (
        (_first_text(details, ("subject",)) or UNTITLED_MAIL if artifact_type in MESSAGE_TYPES else "")
        or (_first_text(details, ("filename",)) if artifact_type == "email-attachment" else "")
        or _first_text(details, TITLE_KEYS)
        or Path(raw_path.replace("\\", "/")).name
        or artifact_type
    )
    doc.path2 = target_path(details)
    lowered = artifact_type.lower()
    if "deleted" in lowered or details.get("deleted") is True or details.get("is_deleted") is True:
        doc.deleted = 1
    if "signature-mismatch" in lowered:
        doc.sig_mismatch = 1
    include_source = kind in FILE_SUBJECT_KINDS or (
        lowered.endswith(FILE_SUBJECT_TYPE_SUFFIXES) and artifact_type not in CONTAINER_TYPES
    )
    _collect_hashes(details, doc, include_source=include_source)
    doc.file_hashes = whole_file_hashes(kind, details, raw_path, include_source=include_source)
    if not include_source and (kind in CONTAINER_KINDS or artifact_type in CONTAINER_PATH_TYPES):
        doc.text_path = False
    doc.times = list(ctx.timeline.get((f"artifacts_{kind}", record_index), ()))
    for field in TIMELINE_FIELD_MAP.get(artifact_type, ()):
        # WHY: evidence: the timeline shows one event for the key and lists only its first rows; each row holds the key time itself.
        if field.scope in ("inventory", "key"):
            value = details.get(field.path)
            _add_time(doc, value, field_timezone(field, details), field.label)
    if str(row.get("path") or "") in ctx.unlisted_paths:
        # WHY: evidence: a timeline event lists only its first merged rows; the others have the same time in their own details.
        for event in iter_artifact_detail_events(artifact_type, details):
            _add_time(doc, event["timestamp"], str(event.get("timezone") or ""), str(event["timestamp_kind"]))
    return doc, details


def flatten_eventlog(ctx: BuildContext, kind: str, record_index: int, row: Mapping[str, object], text: Mapping[str, object]) -> Doc:
    """Rendered message + every EventData ``Name=Value`` + channel/provider/computer/user."""
    doc, details = _base_doc(ctx, kind, record_index, row)
    doc.text_cap = EVENTLOG_TEXT_MAX_CHARS  # payload events (4104 script blocks) keep up to 64 KB
    event_id = _int_or_none(details.get("event_id"))
    provider = str(details.get("provider_name") or "")
    channel = str(details.get("channel") or "")
    label = str(details.get("event_label_ko") or details.get("event_description") or "")
    doc.title = " · ".join(part for part in (str(details.get("event_id") or ""), label or provider) if part) or doc.title
    parts: list[str] = []
    seen: set[str] = set()
    budget = doc.text_cap
    for key, value in (("event_message", details.get("event_message")), ("provider_name", provider), ("channel", channel),
                       ("computer", doc.computer), ("actor", doc.actor), ("user_name", details.get("user_name"))):
        usable = _usable_text(value) if isinstance(value, str) else None
        if usable and usable not in seen:
            seen.add(usable)
            usable = capped_value(usable, key, budget - 1, doc.cuts)
            if usable:
                parts.append(usable)
                budget -= len(usable) + 1
    event_data = details.get("event_data") if isinstance(details.get("event_data"), Mapping) else {}
    for name, value in event_data.items():
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            shown = str(value).strip()
            if shown.lower() in EMPTY_EVENT_DATA or shown.startswith("%%"):
                continue
            pair = f"{name}={shown}"
            if pair in seen and pair in parts:
                # WHY: The rendered EVTX text can exactly repeat a field and its value.
                parts[parts.index(pair)] = DataPair(pair)
                continue
            seen.add(pair)
            seen.add(shown)  # the same value under details (script_block_text, command_line) is not repeated
            kept = capped_value(shown, str(name), budget - len(str(name)) - 2, doc.cuts)
            if kept:
                parts.append(DataPair(f"{name}={kept}"))
                budget -= len(name) + len(kept) + 2
    walk_values(text, parts, seen, budget, skip=frozenset({"event_data", "event_message", "provider_name", "channel"}), list_cap=doc.list_cap, cuts=doc.cuts)
    doc.body = parts
    if event_id is not None:
        doc.search_fields.append(("eventid", str(event_id), event_id))
    if provider:
        doc.search_fields.append(("provider", fold(provider), None))
    if channel:
        doc.search_fields.append(("channel", fold(channel), None))
    doc.fields = {
        "event_id": details.get("event_id"),
        "provider": provider,
        "channel": channel,
        "record_id": details.get("record_id"),
        "computer": doc.computer,
        "user": doc.actor,
    }
    return doc


def flatten_registry(ctx: BuildContext, kind: str, record_index: int, row: Mapping[str, object], text: Mapping[str, object]) -> Doc:
    """Key path + value names + decoded values (typed rows add their decoded fields)."""
    doc, details = _base_doc(ctx, kind, record_index, row)
    key_path = str(details.get("key_path") or details.get("key") or "")
    if key_path:
        doc.title = key_path.rsplit("\\", 1)[-1] or key_path
    parts: list[str] = [key_path] if key_path else []
    seen = set(parts)
    walk_values(text, parts, seen, doc.text_cap, list_cap=doc.list_cap, cuts=doc.cuts)
    doc.body = parts
    doc.fields = _compact_fields(text, preferred=("key_path", "value_names", "vendor", "product", "serial_number", "friendly_name"))
    return doc


def flatten_paths(ctx: BuildContext, kind: str, record_index: int, row: Mapping[str, object], text: Mapping[str, object]) -> Doc:
    """ShellBags / RecentDocs / UserAssist / LNK / JumpList: restored path + target + volume serial."""
    doc, details = _base_doc(ctx, kind, record_index, row)
    target = _first_text(details, ("shell_path", "target_path", "local_base_path", "destlist_path", "item_name", "entry_name"))
    if target:
        doc.title = target
    parts: list[str] = [target] if target else []
    walk_values(text, parts, set(parts), doc.text_cap, list_cap=doc.list_cap, cuts=doc.cuts)
    doc.body = parts
    doc.fields = _compact_fields(text, preferred=("shell_path", "target_path", "key_path", "volume_serial_number", "volume_label", "user"))
    return doc


def flatten_execution(ctx: BuildContext, kind: str, record_index: int, row: Mapping[str, object], text: Mapping[str, object]) -> Doc:
    """Prefetch / Amcache / ShimCache / BAM: executable path + referenced paths (<= 200) + hashes."""
    doc, details = _base_doc(ctx, kind, record_index, row)
    executable = _first_text(details, ("executable_path", "executable_hint", "program_name", "referenced_path", "header_executable_name"))
    if executable:
        doc.title = executable
    parts: list[str] = [executable] if executable else []
    walk_values(text, parts, set(parts), doc.text_cap, list_cap=doc.list_cap, cuts=doc.cuts)
    doc.body = parts
    doc.fields = _compact_fields(text, preferred=("executable_path", "program_name", "sha1", "run_count", "publisher", "product_name"))
    return doc


def flatten_browser(ctx: BuildContext, kind: str, record_index: int, row: Mapping[str, object], text: Mapping[str, object]) -> Doc:
    """URL + title + download target path + referrer."""
    doc, details = _base_doc(ctx, kind, record_index, row)
    url = _first_text(details, ("url", "source_url", "tab_url"))
    title = _first_text(details, ("title", "page_title"))
    doc.title = title or url or doc.title
    parts = [part for part in (url, title, _first_text(details, ("target_path", "current_path")), _first_text(details, ("referrer",))) if part]
    walk_values(text, parts, set(parts), doc.text_cap, list_cap=doc.list_cap, cuts=doc.cuts)
    doc.body = parts
    doc.fields = _compact_fields(text, preferred=("url", "title", "target_path", "referrer", "browser", "profile", "user"))
    return doc


def flatten_documents(ctx: BuildContext, kind: str, record_index: int, row: Mapping[str, object], text: Mapping[str, object]) -> list[Doc]:
    """Document metadata (author / last saved by / template / company) and archive entries."""
    doc, details = _base_doc(ctx, kind, record_index, row)
    parts: list[str] = []
    walk_values(text, parts, set(), doc.text_cap, list_cap=doc.list_cap, cuts=doc.cuts)
    doc.body = parts
    meta = document_meta(details)
    for name, value in meta.items():
        doc.search_fields.append((name, fold(value), None))
    doc.fields = _compact_fields(text, preferred=("author", "last_modified_by", "template", "company", "application", "title"))
    docs = [doc]
    profile = details.get("archive_inventory_profile")
    entries = profile.get("sample_entries") if isinstance(profile, Mapping) else None
    if isinstance(entries, list):
        if len(entries) > LIST_MAX_ITEMS:
            doc.cuts["list-truncated:sample_entries"] += 1
        for entry in entries[:LIST_MAX_ITEMS]:
            if not isinstance(entry, Mapping) or not entry.get("name"):
                continue
            name = str(entry.get("name"))
            child = Doc(
                collection="artifacts",
                kind=kind,
                locator=doc.locator,
                domain=doc.domain,
                artifact_type="archive-entry",
                title=name,
                path=f"{doc.path}!{name}",
                size=_int_or_none(entry.get("uncompressed_size")),
                in_archive=1,
                body=[name],
            )
            child.search_fields.append(("archive_entry", fold(name), None))
            child.fields = {"archive": doc.path, "name": name, "crc32": entry.get("crc32") or ""}
            docs.append(child)
    return docs


def document_meta(details: Mapping[str, object]) -> dict[str, str]:
    meta: dict[str, str] = {}
    for name, keys in (
        ("author", ("author", "creator")),
        ("last_saved_by", ("last_modified_by", "last_saved_by", "last_author")),
        ("template", ("template",)),
        ("company", ("company",)),
    ):
        value = _first_text(details, keys)
        if value:
            meta[name] = value
    return meta


def flatten_messenger(ctx: BuildContext, kind: str, record_index: int, row: Mapping[str, object], text: Mapping[str, object]) -> Doc:
    """Message body + conversation partner (KakaoTalk, mobile/email exports)."""
    doc, details = _base_doc(ctx, kind, record_index, row)
    body = _first_text(details, ("message", "message_text", "body", "text", "content", "candidate_value", "subject"))
    partner = _first_text(details, ("sender", "from", "to", "partner", "chat_name", "room_name"))
    # WHY: the name of the stored evidence file in an iOS backup folder is found as an identifier, not as a hash of its content.
    stored = _first_text(details, ("file_id",)) if doc.artifact_type == "ios-backup-file" else ""
    parts = [part for part in (body, partner, stored) if part]
    walk_values(text, parts, set(parts), doc.text_cap, list_cap=doc.list_cap, cuts=doc.cuts)
    doc.body = parts
    doc.fields = _compact_fields(text, preferred=("sender", "from", "to", "subject", "filename", "message_subject", "chat_name"))
    return doc


def flatten_media(ctx: BuildContext, kind: str, record_index: int, row: Mapping[str, object], text: Mapping[str, object]) -> Doc:
    """Media: path + EXIF text fields (camera, software, description)."""
    doc, details = _base_doc(ctx, kind, record_index, row)
    parts: list[str] = []
    walk_values(text, parts, set(), doc.text_cap, list_cap=doc.list_cap, cuts=doc.cuts)
    doc.body = parts
    doc.fields = _compact_fields(text, preferred=("entry_name", "source_format", "camera_make", "camera_model", "make", "model"))
    return doc


def flatten_generic(ctx: BuildContext, kind: str, record_index: int, row: Mapping[str, object], text: Mapping[str, object]) -> Doc:
    doc, details = _base_doc(ctx, kind, record_index, row)
    parts: list[str] = []
    walk_values(text, parts, set(), doc.text_cap, list_cap=doc.list_cap, cuts=doc.cuts)
    doc.body = parts
    doc.fields = _compact_fields(text)
    return doc


KIND_FLATTENERS: dict[str, Callable[[BuildContext, str, int, Mapping[str, object], Mapping[str, object]], Doc | list[Doc]]] = {
    "eventlog": flatten_eventlog,
    "windows-registry": flatten_registry,
    "windows-shellbags": flatten_paths,
    "recent-files": flatten_paths,
    "windows-execution": flatten_execution,
    "windows-prefetch": flatten_execution,
    "browser": flatten_browser,
    "generic-documents": flatten_documents,
    "kakaotalk-windows": flatten_messenger,
    "kakaotalk-macos": flatten_messenger,
    "windows-messenger": flatten_messenger,
    "email": flatten_messenger,
    "email-clients": flatten_messenger,
    "mobile-export": flatten_messenger,
    "media-image": flatten_media,
    "synthetic-media": flatten_media,
}


def flatten_artifact_row(
    ctx: BuildContext, kind: str, record_index: int, row: Mapping[str, object], text: Mapping[str, object] | None = None
) -> list[Doc]:
    """``text``: the detail values that feed ``search_doc.text`` (default: the row's details)."""
    if text is None:
        text = row.get("details") if isinstance(row.get("details"), Mapping) else {}
    if row.get("artifact_type") == "ai-service-export-conversation" and isinstance(text.get("conversation_candidates"), list):
        doc, _ = _base_doc(ctx, kind, record_index, row)
        doc.text_cap = DOCUMENT_TEXT_MAX_CHARS
        doc.body = [item["text"] for item in text["conversation_candidates"] if isinstance(item, Mapping) and isinstance(item.get("text"), str)]
        remaining = max(0, doc.text_cap - sum(len(part) + 1 for part in doc.body))
        walk_values(text, doc.body, set(doc.body), remaining, list_cap=doc.list_cap, cuts=doc.cuts)
        doc.fields = _compact_fields(text)
        return [doc]
    flattener = KIND_FLATTENERS.get(kind, flatten_generic)
    result = flattener(ctx, kind, record_index, row, text)
    return result if isinstance(result, list) else [result]


def flatten_file(ctx: BuildContext, scope: str, index: int, row: Mapping[str, object]) -> Doc:
    """Files candidate/inventory: path + name + hashes + categories/MIME."""
    raw_path = str(row.get("path") or "")
    doc = Doc(collection="files", locator=f"/{scope}/{index}", domain="filesystem", artifact_type=f"file-{scope}", path=raw_path)
    doc.title = str(row.get("name") or Path(raw_path.replace("\\", "/")).name)
    doc.size = _int_or_none(row.get("size"))
    hashes = row.get("hashes") if isinstance(row.get("hashes"), Mapping) else {}
    _collect_hashes({"hashes": hashes}, doc, include_source=False)
    signature = row.get("file_signature") if isinstance(row.get("file_signature"), Mapping) else {}
    recovery = row.get("recovery") if isinstance(row.get("recovery"), Mapping) else {}
    if signature.get("mismatch") is True:
        doc.sig_mismatch = 1
    deletion = str(row.get("deletion_state") or recovery.get("deletion_state") or "")
    if row.get("is_deleted") is True or deletion == "deleted":
        doc.deleted = 1
    categories = row.get("categories") if isinstance(row.get("categories"), list) else []
    parts = [doc.title, *(str(category) for category in categories)]
    for value in (signature.get("detected"), row.get("mime_type"), row.get("mime")):
        if isinstance(value, str) and value:
            parts.append(value)
    parts.extend(value for _alg, value in doc.hashes)
    doc.body = parts
    for key, label in (("fs_created_at", "created"), ("fs_modified_at", "modified"), ("fs_accessed_at", "accessed"), ("fs_changed_at", "changed")):
        time = doc_time(row.get(key), str(row.get("fs_timezone") or ""), label)
        if time is not None:
            doc.times.append(time)
    doc.fields = {
        key: row.get(key)
        for key in ("name", "extension", "size", "deletion_state", "known_good_status", "time_origin")
        if row.get(key) not in (None, "")
    }
    if categories:
        doc.fields["categories"] = ", ".join(str(item) for item in categories)
    return doc


DOCUMENT_TIME_ORIGINS = frozenset({"filesystem", "listing", "zip-entry-local-time", "outlook-item-time"})
"""``modified_at_origin`` of a time the evidence holds; the others name the examined copy."""


def flatten_doc(
    ctx: BuildContext, index: int, row: Mapping[str, object], body: str | None, *, body_cut: bool = False,
    recorded: tuple[object, str] | None = None,
) -> Doc:
    """Document candidate: title + whole body + metadata (author, last saved by, template, company).

    ``recorded``: the modification time and zone the file list has from the image, for a document that was copied out of it."""
    raw_path = str(row.get("path") or "")
    doc = Doc(collection="docs", locator=f"/candidates/{index}", domain="media", artifact_type=f"document-{row.get('kind') or 'file'}", path=raw_path)
    doc.in_archive = int(split_member_path(raw_path) is not None)
    doc.title = document_title(row)
    if row.get("modified_at_origin") in DOCUMENT_TIME_ORIGINS:
        recorded = (row.get("modified_at"), str(row.get("fs_timezone") or "local-unknown"))
    if recorded is not None:
        modified = doc_time(*recorded, "modified")
        if modified is not None:
            doc.times.append(modified)
    doc.size = _int_or_none(row.get("size"))
    doc.text_cap = DOCUMENT_TEXT_MAX_CHARS
    if body_cut:
        doc.cuts["text-truncated:body"] += 1
    meta = ctx.doc_meta.get(os.path.normcase(raw_path), {})
    doc.body = [*(value for value in meta.values()), body or ""]
    for name, value in meta.items():
        doc.search_fields.append((name, fold(value), None))
    doc.fields = {key: row.get(key) for key in ("kind", "item_kind", "size", "text_status", "extraction_method", "text_length", "encrypted", "attachments_indexed") if row.get(key) not in (None, "")}
    doc.fields.update(meta)
    if row.get("text_warnings"):
        doc.fields["text_warnings"] = row["text_warnings"]
    if row.get("text_reason") or row.get("text_status") not in (None, "ok"):
        doc.fields["text_reason"] = str(row.get("text_reason") or "")[:256]
    return doc


def flatten_indicator(ctx: BuildContext, index: int, row: Mapping[str, object]) -> Doc:
    kind = str(row.get("type") or "indicator")
    value = str(row.get("value") or "")
    doc = Doc(collection="indicators", locator=f"/indicators/{index}", domain="incident", artifact_type=f"indicator-{kind}", title=f"{kind}: {value}"[:512])
    flags = row.get("risk_flags") if isinstance(row.get("risk_flags"), list) else []
    doc.body = [value, kind, str(row.get("classification") or ""), *(str(flag) for flag in flags[:20])]
    if kind in {"md5", "sha1", "sha256"}:
        normalized = normalize_hash(value)
        if normalized is not None:
            doc.hashes.append(normalized)
    doc.fields = {"type": kind, "value": value[:256], "count": row.get("count"), "severity": row.get("severity") or "", "classification": row.get("classification") or ""}
    return doc


def flatten_analysis_row(ctx: BuildContext, analysis_id: str, analysis_kind: str, index: int, row: Mapping[str, object]) -> Doc:
    details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
    raw_path = str(row.get("path") or details.get("source_path") or details.get("path") or "")
    doc = Doc(
        collection="analysis",
        kind=analysis_id,
        locator=f"/rows/{index}",
        analysis_id=analysis_id,
        domain=ANALYSIS_DOMAINS.get(analysis_kind, "incident"),
        artifact_type=str(row.get("artifact_type") or f"{analysis_kind}-row"),
        path=raw_path,
    )
    if analysis_kind == "ocr-batch":
        doc.text_cap = TEXT_MAX_CHARS
    doc.title = _first_text(details, ("path", "name", "file_name", "signature_kind", "indicator")) or Path(raw_path.replace("\\", "/")).name or doc.artifact_type
    doc.size = _int_or_none(details.get("size") if details.get("size") is not None else details.get("length"))
    if details.get("in_use") is False or details.get("status") == "deleted" or details.get("deleted") is True:
        doc.deleted = 1
    _collect_hashes(details, doc, include_source=False)
    parts: list[str] = []
    text = details.get("text")
    if isinstance(text, str) and text.strip():
        if len(text) > TEXT_MAX_CHARS // 2:
            doc.cuts["text-truncated:text"] += 1
        parts.append(text[: TEXT_MAX_CHARS // 2])
    doc.path2 = target_path(details)
    walk_values(details, parts, set(parts), doc.text_cap, skip=frozenset({"text"}), cuts=doc.cuts)
    doc.body = parts
    doc.times = _detail_times(str(row.get("artifact_type") or ""), details)
    doc.fields = _compact_fields(details)
    return doc

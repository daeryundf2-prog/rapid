"""Row comparison forms that ignore known, named format changes."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping

from ..artifact_store import (
    ARTIFACT_ID_ENGINE_PROVENANCE_PREFIXES,
    COPY_HOST_FILE_KEYS,
    evidence_details,
    without_copy_host_times,
)

# Row fields that differ between two copies of the same selection: digests the
# parsers derive over row text that includes absolute paths, and the host
# file times of the acquisition copy (icat/copy writes new ones).
DERIVED_DIGEST_KEY_RE = re.compile(r"^(artifact_id|source_row_hashes|source_rows_head_hash)$|manifest_(hash|sha256)$")
COPY_TIME_KEYS = frozenset({"source_file_atime", "source_file_ctime", "source_file_mtime"})
# WHY: older EVTX rows omit these diagnostics, and older SQLite rows the WAL identity (source_snapshot). When both runs record them they must agree.
_LEGACY_EVTX_TIME = "evtx_legacy_display_timestamp"
ADDED_PROVENANCE_DETAIL_KEYS = frozenset(
    {
        "timestamp_source", "evtx_binxml_status", "evtx_channel_hint_source", _LEGACY_EVTX_TIME,
        "record_header_filetime", "timestamp_filetime", "source_snapshot",
    }
)
EVENT_ROW_TYPES = frozenset({"eventlog-event", "eventlog-detection"})
EXPORT_SOURCE_FORMATS = frozenset({"json", "jsonl", "ndjson", "csv"})
# WHY: the XML parser's raw_preview serializes the event element (Event, System, then Provider as its first
# child), so the GUID proof reads only the source record's own Provider.
_XML_SYSTEM_PROVIDER = re.compile(
    r"\s*<(?:[\w.-]+:)?Event\b[^>]*>\s*<(?:[\w.-]+:)?System\b[^>]*>\s*<(?:[\w.-]+:)?Provider\b([^>]*)>"
)
_XML_GUID_ATTRIBUTE = re.compile(r'\sGuid="([^"]*)"')
_SHA256 = re.compile(r"[0-9a-f]{64}")
# WHY: every details key _without_keys_added_since can drop from a row identity (it also drops a poster's reason).
_COMPARISON_DETAIL_KEYS = ADDED_PROVENANCE_DETAIL_KEYS | {"provider_guid"}


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def _event_payload_field(key: str) -> bool:
    return key in ("data", "event_data", "evtx_binxml", "binxml_system_fields") or key.startswith(
        ("event_data_", "binxml_event_data_", "binxml_user_data_")
    )


def _location_bound(key: str, copy_times: bool) -> bool:
    if DERIVED_DIGEST_KEY_RE.search(key) or key in COPY_TIME_KEYS:
        return True
    return copy_times and key in ("modified_at", "modified_epoch")


_FILE_ATTRIBUTE_KEYS = ("attributes", "attributes_origin")


def _copy_time_form(row: object) -> dict[str, object] | None:
    """A row of an existing file as a run that had only the extracted copy's times recorded it."""
    # WHY: the built-in NTFS reader wrote no log of existing files at first; the verdict was on the same evidence file.
    if not isinstance(row, Mapping) or row.get("modified_at_origin") != "listing" or row.get("time_origin") != "acquisition-copy":
        return None
    form = {key: None if key.startswith("fs_") else value for key, value in row.items() if key != "mft_ref"}
    form["modified_at_origin"] = "acquisition-copy"
    if isinstance(form.get("recovery"), Mapping):
        form["recovery"] = {key: value for key, value in form["recovery"].items() if key != "mft_ref"}
    return form


def _without_keys_added_since(row: object, original: object) -> object:
    """Ignore only documented diagnostics that the original run did not record."""
    if not isinstance(row, Mapping):
        return row
    if isinstance(original, Mapping) and original.get("modified_at_origin") == "acquisition-copy":
        form = _copy_time_form(row)
        if form is not None:
            return {**form, **{key: original[key] for key in _FILE_ATTRIBUTE_KEYS if key in original}}
    details = row.get("details")
    if not isinstance(details, Mapping):
        return row
    before = original.get("details") if isinstance(original, Mapping) else None
    before = before if isinstance(before, Mapping) else {}
    added = {key for key in ADDED_PROVENANCE_DETAIL_KEYS if key in details and key not in before}
    if "provider_guid" not in before and row.get("artifact_type") in EVENT_ROW_TYPES and _proven_export_guid(details):
        added.add("provider_guid")
    if added:
        details = {key: value for key, value in details.items() if key not in added}
    if row.get("artifact_type") in ("media-video", "media-audio"):
        details = _without_added_poster_reasons(details, before)
    return row if details is row.get("details") else {**row, "details": details}


def _legacy_display_form(row: object) -> object | None:
    """The display-time comparison :func:`_legacy_evtx_comparison` builds from ``row`` for any original
    that showed the legacy time: that branch reads only ``row``. Its other branch changes only
    ``timestamp_source``, which :meth:`_Rows.comparison_digest` drops."""
    if not isinstance(row, Mapping) or row.get("artifact_type") not in EVENT_ROW_TYPES:
        return None
    details = row.get("details")
    legacy_time = details.get(_LEGACY_EVTX_TIME) if isinstance(details, Mapping) else None
    if not isinstance(legacy_time, str) or not legacy_time:
        return None
    legacy = _legacy_evtx_comparison(row, {"artifact_type": row["artifact_type"], "details": {"timestamp": legacy_time}})
    return legacy[0] if legacy else None


def _proven_export_guid(details: Mapping) -> bool:
    """Older export rows lacked the promoted ProviderGuid. For JSON/CSV the one retained source payload
    (``data`` in full rows, ``event_data`` in triage rows), complete, must hold exactly that value; for XML
    the serialized event in ``raw_preview`` (full rows only) must carry it on System/Provider."""
    guid = details.get("provider_guid")
    if not isinstance(guid, str) or not guid:
        return False
    if details.get("source_format") == "xml":
        provider = _XML_SYSTEM_PROVIDER.match(str(details.get("raw_preview") or ""))
        return bool(provider) and _XML_GUID_ATTRIBUTE.findall(provider.group(1)) == [guid]
    if details.get("source_format") not in EXPORT_SOURCE_FORMATS:
        return False
    if any(details.get(flag) for flag in ("provider_guid_truncated", "event_data_truncated", "event_data_truncated_fields")):
        return False
    payloads = [details[key] for key in ("data", "event_data") if key in details]
    if len(payloads) != 1 or not isinstance(payloads[0], Mapping):
        return False
    columns = [value for key, value in payloads[0].items() if re.sub(r"[^a-z0-9]", "", str(key).lower()) == "providerguid"]
    return columns == [guid]


def _legacy_evtx_comparison(
    row: object, original: Mapping[str, object],
) -> tuple[Mapping[str, object], str] | None:
    """Reconstruct prior display or provenance fields for the same EVTX bytes."""
    if not isinstance(row, Mapping) or row.get("artifact_type") != original.get("artifact_type"):
        return None
    details, before = row.get("details"), original.get("details")
    if not isinstance(details, Mapping) or not isinstance(before, Mapping):
        return None
    if details.get("timestamp_source") != "record-header" or type(details.get("evtx_record_offset")) is not int:
        return None
    # WHY: old EVTX decoding labeled header fallback as System time without a typed TimeCreated.
    source_only = details.get("evtx_binxml_status") == "decoded" and before.get("timestamp_source") == "System/TimeCreated"
    legacy_time = details.get(_LEGACY_EVTX_TIME)
    if not source_only and (
        not isinstance(legacy_time, str) or not legacy_time
        or _LEGACY_EVTX_TIME in before or before.get("timestamp") != legacy_time
    ):
        return None
    if row["artifact_type"] == "eventlog-event":
        digest = details.get("evtx_record_sha256")
        if type(details.get("evtx_record_size")) is not int:
            return None
    elif row["artifact_type"] == "eventlog-detection":
        # WHY: legacy EVTX detections pin bytes by source digest and offset, not record digest.
        hashes = details.get("source_hashes")
        digest = hashes.get("sha256") if isinstance(hashes, Mapping) else None
    else:
        return None
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        return None
    if source_only:
        legacy_details = {**details, "timestamp_source": "System/TimeCreated"}
        return {**row, "details": legacy_details}, "same-evtx-record-provenance-corrected"
    legacy_details = {key: value for key, value in details.items() if key != _LEGACY_EVTX_TIME}
    legacy_details["timestamp"] = legacy_time
    if "event_created_at" in details:
        legacy_details["event_created_at"] = legacy_time
        profile_key = "event_semantics_profile"
        profile = details.get(profile_key)
        fields = profile.get("source_field_values") if isinstance(profile, Mapping) else None
        if (
            isinstance(fields, Mapping) and "event_created_at" in fields
            and fields["event_created_at"] == details["event_created_at"]
        ):
            # WHY: the analyst pivot repeats the normalized timestamp for some EVTX event types.
            legacy_details[profile_key] = {
                **profile, "source_field_values": {**fields, "event_created_at": legacy_time},
            }
    manifest_key = "evtx_report_citation_manifest"
    manifest = details.get(manifest_key)
    identity = manifest.get("row_identity") if isinstance(manifest, Mapping) else None
    display_time = details.get("timestamp")
    if isinstance(display_time, str) and isinstance(identity, Mapping) and identity.get("timestamp") == display_time:
        # WHY: full-detail citations repeat the timestamp; only the comparison copy may change.
        legacy_details[manifest_key] = {**manifest, "row_identity": {**identity, "timestamp": legacy_time}}
    # WHY: whole-row equality still requires the digest and byte locator to agree.
    return {**row, "details": legacy_details}, "same-evtx-record-display-time-corrected"


def _without_added_poster_reasons(details: Mapping, before: Mapping) -> Mapping:
    # WHY: older posters lack the limit diagnostic; existing paths, order and evidence digests must match.
    sidecars = details.get("preview_sidecars")
    previous = before.get("preview_sidecars")
    if not isinstance(sidecars, list) or not isinstance(previous, list) or len(sidecars) != len(previous):
        return details
    normalized = None
    for index, (current, old) in enumerate(zip(sidecars, previous, strict=True)):
        if not isinstance(current, Mapping) or not isinstance(old, Mapping):
            continue
        profile, old_profile = current.get("image_profile"), old.get("image_profile")
        if isinstance(profile, Mapping) and isinstance(old_profile, Mapping) and "reason" in profile and "reason" not in old_profile:
            if normalized is None:
                normalized = list(sidecars)
            normalized[index] = {**current, "image_profile": {key: item for key, item in profile.items() if key != "reason"}}
    return details if normalized is None else {**details, "preview_sidecars": normalized}


_SNAPSHOT_BLOCKS = ("sqlite_snapshot", "sqlite_snapshot_provenance")


def without_copy_identity(row: object) -> object:
    """:func:`_without_engine_provenance`, also without the volume, the number and the creation time that the host gave the copy of each database file.

    WHY: evidence: they change when unchanged evidence is copied to its place again. Path, size, modification time and SHA-256 of
    the file stand beside them and keep counting."""
    kept = _without_engine_provenance(row)
    return {**kept, "details": _without_file_numbers(kept["details"])} if isinstance(kept, Mapping) and "details" in kept else kept


def _without_file_numbers(value: object, block: str = "") -> object:
    if isinstance(value, Mapping):
        return {
            name: [_without_members(item) for item in member] if block in _SNAPSHOT_BLOCKS and name == "files" and isinstance(member, list)
            else _without_file_numbers(member, str(name))
            for name, member in value.items()
        }
    return [_without_file_numbers(item) for item in value] if isinstance(value, list) else value


def _without_members(file: object) -> object:
    return {name: member for name, member in file.items() if name not in COPY_HOST_FILE_KEYS} if isinstance(file, Mapping) else file


def _without_engine_provenance(row: object) -> object:
    """``row`` without the keys of its ``details`` naming the engine that decoded it (another
    installation may run the other engine) and without the host times of the copy that was read:
    provenance, not content, left out where artifact ids leave it out. Evidence values nested deeper (EventData names) keep counting."""
    details = evidence_details(row) if isinstance(row, Mapping) and "details" in row else None
    if not isinstance(details, Mapping):
        return row
    kept = {key: value for key, value in details.items() if not str(key).startswith(ARTIFACT_ID_ENGINE_PROVENANCE_PREFIXES)}
    return {**row, "details": without_copy_host_times(kept)}

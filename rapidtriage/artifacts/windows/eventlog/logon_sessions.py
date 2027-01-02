"""Logon sessions correlated from logon, logoff and reconnect events."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import counter_items, mapping_field
from .constants import LOGON_SESSION_EVENT_IDS, PARSER_VERSION, PROVIDER_NAME
from .normalize import _identity_value
from .provider_identity import (
    SECURITY_LOGON_PROVIDERS,
    recorded_provider_identity,
    resolved_event_provider,
)
from .values import (
    event_order_ticks,
    exported_payload_fields,
    first_data_text,
    first_nonempty,
    int_text,
    is_active_event_record,
    normalize_key,
)

_LOGON_SESSION_INPUT_KEYS = (
    "event_id",
    "provider_name",
    "provider_guid",
    "logon_id",
    "user_sid",
    "event_category",
    "record_id",
    "channel",
    "computer",
    "user_name",
    "target_user_name",
    "subject_user_name",
    "target_domain_name",
    "logon_type",
    "source_ip",
    "workstation_name",
    "source_path",
    "source_index",
    "source_hashes",
    "timestamp",
    "event_created_at",
    "timestamp_utc_ticks",
    "timestamp_status",
    "timestamp_100ns",
    "evtx_record_state",
    "evtx_record_offset",
)
_SESSION_DATA_KEYS = frozenset({"logonid", "subjectdomainname"})


def logon_session_input_record(record: ArtifactRecord) -> ArtifactRecord:
    """Keep only what ``build_logon_session_records`` reads from an event."""
    details = record.details if isinstance(record.details, Mapping) else {}
    light = {key: details[key] for key in _LOGON_SESSION_INPUT_KEYS if key in details}
    data = {normalize_key(key): value for key, value in mapping_field(details, "data").items()}
    if details.get("event_id") == "4672" and "payload" in data:
        data.update((normalize_key(key), value) for key, value in exported_payload_fields(data).items())
    light["data"] = {key: data[key] for key in _SESSION_DATA_KEYS if key in data}
    return ArtifactRecord(
        provider=record.provider,
        artifact_type=record.artifact_type,
        path=record.path,
        supported=record.supported,
        details=light,
    )


def is_logon_session_event(details: Mapping[str, object]) -> bool:
    """Security-Auditing logon/logoff/privilege/reconnect events (provider-keyed)."""
    if details.get("source_format") == "evt" or str(details.get("event_id") or "") not in LOGON_SESSION_EVENT_IDS:
        return False
    guid = str(details.get("provider_guid") or "")
    provider = resolved_event_provider(str(details.get("provider_name") or ""), guid)
    if provider or recorded_provider_identity(guid):
        return provider in SECURITY_LOGON_PROVIDERS
    return str(details.get("channel") or "").strip().casefold() == "security"


_LogonSessionEntry = tuple[dict[str, object], str, str]


def build_logon_session_records(root: Path, records: Sequence[ArtifactRecord]) -> list[ArtifactRecord]:
    """Logon sessions keyed by computer, account and logon ID.

    4624 opens a session and 4634/4647 close it; 4672 (SubjectUserName,
    SubjectLogonId) and 4778/4779 (AccountName, LogonID) attach to the same
    key. Logon IDs are reused (for example 0x3e7 after every boot), so a key's
    events are split into one session per observed 4624 in UTC time order.
    Events without a logon id fall back to (computer, user, source, type).

    Only active events (live EVTX records, or exports without allocation
    state) open, close or time a session. Slack/inactive-chunk/outside-chunk
    recoveries of the same key are listed as ``recovery_candidate_events``
    (state, source file, offset) and never change status, end time or duration.
    """
    groups: dict[tuple[str, ...], list[ArtifactRecord]] = {}
    for record in records:
        if record.artifact_type != "eventlog-event" or not isinstance(record.details, Mapping):
            continue
        if is_logon_session_event(record.details):
            parts = _session_parts(record.details)
            if any(parts):
                groups.setdefault(parts, []).append(record)

    if not groups:
        return []
    source_path = str(root.resolve())
    session_records: list[ArtifactRecord] = []
    occurrences: Counter[str] = Counter()
    for records_for_key in groups.values():
        display = _session_parts(records_for_key[0].details, canonical=False)
        key = "|".join(part for part in display if part)
        key_basis = "user-and-logon-id" if display[2] else "fallback-pivots"
        for account in _account_groups(records_for_key):
            events, candidates = _session_entries(account)
            segments = split_logon_session_segments(sorted(events, key=logon_session_entry_order))
            candidates.sort(key=logon_session_entry_order)
            by_segment = assign_logon_recovery_candidates(segments, candidates) if segments else [candidates]
            for segment, recovered in zip(segments or [[]], by_segment, strict=True):
                session_records.append(
                    _build_logon_session_record(
                        source_path, key, key_basis, occurrences[key], segment, len(session_records), recovery_candidates=recovered
                    )
                )
                occurrences[key] += 1
    return session_records


def _account_groups(records: Sequence[ArtifactRecord]) -> Iterable[list[ArtifactRecord]]:
    """A SID can span domain aliases. A missing SID must not bridge two known accounts."""
    if len(records) == 1:
        return [list(records)]
    identities = []
    for record in records:
        details = record.details
        domain = str(details.get("target_domain_name") or "")
        if details.get("event_id") == "4672":
            domain = first_data_text(mapping_field(details, "data"), "SubjectDomainName") or domain
        identities.append((str(details.get("user_sid") or "").casefold(), _identity_value(domain).casefold()))

    if len(set(identities)) == 1:
        return [list(records)]

    # Only live events decide which aliases and incomplete identities are unambiguous.
    live = {identity for record, identity in zip(records, identities) if is_active_event_record(record.details)}
    known = live or set(identities)
    aliases: dict[str, set[str]] = defaultdict(set)
    for _, domain in known:
        if "." in domain:
            aliases[domain.partition(".")[0]].add(domain)

    def full_domain(domain: str) -> str:
        names = aliases.get(domain)
        return next(iter(names)) if names and len(names) == 1 else domain

    domains = {full_domain(domain) for _, domain in known if domain}
    sids = {sid for sid, _ in known if sid}
    by_domain: dict[str, set[str]] = defaultdict(set)
    for sid, domain in known:
        if sid and domain:
            by_domain[full_domain(domain)].add(sid)
    # An account with no recorded domain is still a possible match in any domain.
    unplaced = sids - {sid for sid, domain in known if sid and domain}
    # A domainless reconnect can follow one SID across all its recorded aliases.
    all_domains_identified = domains == by_domain.keys()
    groups: dict[tuple[str, str], list[ArtifactRecord]] = {}
    for record, (sid, domain) in zip(records, identities):
        if not sid:
            domain = full_domain(domain)
            if not domain and len(domains) == 1:
                domain = next(iter(domains))
            matches = by_domain.get(domain)
            if matches and len(matches) == 1 and not unplaced:
                sid = next(iter(matches))
            elif len(sids) == 1 and (not domains or domains == {domain} or (not domain and all_domains_identified)):
                sid = next(iter(sids))
        groups.setdefault((sid, "" if sid else domain), []).append(record)
    return groups.values()


def _session_entries(records: Sequence[ArtifactRecord]) -> tuple[list[_LogonSessionEntry], list[_LogonSessionEntry]]:
    counted: set[tuple[str, str, str, int]] = set()
    events: list[_LogonSessionEntry] = []
    candidates: list[_LogonSessionEntry] = []
    for record in records:
        details = record.details
        active = is_active_event_record(details)
        if active and _is_second_copy(details, counted):
            continue
        source_hashes = details.get("source_hashes")
        entry = (
            logon_session_event_ref(details),
            str(details.get("source_path") or record.path),
            str(source_hashes.get("sha256") or "") if isinstance(source_hashes, Mapping) else "",
        )
        (events if active else candidates).append(entry)
    return events, candidates


def _is_second_copy(details: Mapping[str, object], counted: set[tuple[str, str, str, int]]) -> bool:
    """The record is already in a session: a saved copy of a log repeats its logon, which would open a session of its own."""
    record_id, ticks = str(details.get("record_id") or ""), event_order_ticks(details)
    if not record_id or ticks is None:
        return False
    identity = (str(details.get("event_id") or ""), str(details.get("channel") or "").casefold(), record_id, ticks)
    if identity in counted:
        return True
    counted.add(identity)
    return False


def logon_session_entry_order(entry: _LogonSessionEntry) -> tuple[bool, int, int]:
    ticks = entry[0].get("timestamp_utc_ticks")
    return (isinstance(ticks, int), ticks if isinstance(ticks, int) else 0, int_text(entry[0].get("record_id")) or 0)


def assign_logon_recovery_candidates(
    segments: Sequence[Sequence[_LogonSessionEntry]], candidates: Sequence[_LogonSessionEntry]
) -> list[list[_LogonSessionEntry]]:
    """Each recovery candidate goes to the latest session that started at or before it (else the first)."""
    assigned: list[list[_LogonSessionEntry]] = [[] for _ in segments]
    if not segments:
        return assigned
    starts = [logon_session_entry_order(segment[0]) for segment in segments]
    for candidate in candidates:
        order = logon_session_entry_order(candidate)
        position = max((index for index, start in enumerate(starts) if start <= order), default=0)
        assigned[position].append(candidate)
    return assigned


def split_logon_session_segments(entries: Sequence[tuple[dict[str, object], str, str]]) -> list[list[tuple[dict[str, object], str, str]]]:
    segments: list[list[tuple[dict[str, object], str, str]]] = []
    current: list[tuple[dict[str, object], str, str]] = []
    closed = False
    for entry in entries:
        event_id = str(entry[0].get("event_id") or "")
        if event_id == "4624" and (current and (closed or any(str(item[0].get("event_id")) == "4624" for item in current))):
            segments.append(current)
            current = []
            closed = False
        current.append(entry)
        if event_id in {"4634", "4647"}:
            closed = True
    if current:
        segments.append(current)
    return segments


def _build_logon_session_record(
    source_path: str,
    key: str,
    key_basis: str,
    occurrence: int,
    segment: Sequence[_LogonSessionEntry],
    index: int,
    *,
    recovery_candidates: Sequence[_LogonSessionEntry] = (),
) -> ArtifactRecord:
    events = [entry[0] for entry in segment]
    candidates = [{**entry[0], "source_sha256": entry[2]} for entry in recovery_candidates]
    identity_events = events or candidates
    source_files = sorted({entry[1] for entry in segment if entry[1]})
    source_hashes = {entry[1]: entry[2] for entry in segment if entry[1] and entry[2]}
    event_ids = [str(event.get("event_id") or "") for event in events]
    logon_events = [event for event in events if event.get("event_id") == "4624"]
    logoff_events = [event for event in events if event.get("event_id") in {"4634", "4647"}]
    started = bool(logon_events)
    ended = bool(logoff_events)
    started_at = str(logon_events[0].get("timestamp") or "") if started else ""
    ended_at = str(logoff_events[-1].get("timestamp") or "") if ended else ""
    duration_seconds = logon_session_duration_seconds(logon_events[0], logoff_events[-1]) if started and ended else None
    primary = logon_events[0] if started else identity_events[0]
    user_name = str(primary.get("user_name") or "") or first_nonempty(event.get("user_name") for event in identity_events)
    logon_type = first_nonempty(event.get("logon_type") for event in logon_events) or first_nonempty(
        event.get("logon_type") for event in identity_events
    )
    source_ip = first_nonempty(event.get("source_ip") for event in logon_events) or first_nonempty(
        event.get("source_ip") for event in identity_events
    )
    risk_flags = logon_session_risk_flags(logon_type, source_ip, event_ids)
    if not events:
        risk_flags.append("recovery-candidates-only")
        session_status = "recovery-candidates-only"
    elif started and ended:
        session_status = "closed"
    else:
        session_status = "logoff-without-observed-logon" if ended else "open-or-not-observed"
    candidate_states = Counter(str(item.get("evtx_record_state") or "") for item in candidates)
    validation_checks = {
        "has_logon_event": started,
        "has_logoff_event": ended,
        "has_logon_id_or_fallback_key": bool(key),
        "keyed_by_target_user_and_logon_id": key_basis == "user-and-logon-id",
        "session_duration_available": duration_seconds is not None,
        "cross_artifact_correlation_available": False,
        "recovery_candidates_excluded": bool(candidates),
    }
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="eventlog-logon-session",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-eventlog-logon-session-builder",
            "parser_version": PARSER_VERSION,
            "coverage_status": "logon-events-correlated-by-logon-id-or-pivots",
            "reportability": "triage",
            "source_path": source_path,
            "source_format": "eventlog-session-correlation",
            "source_index": index,
            "source_files": source_files,
            "source_hashes_by_file": source_hashes,
            "session_key": key,
            "session_key_basis": key_basis,
            "session_occurrence": occurrence,
            "logon_id": first_nonempty(event.get("logon_id") for event in identity_events),
            "session_status": session_status,
            "user_name": user_name,
            "target_domain_name": first_nonempty(event.get("target_domain_name") for event in identity_events),
            "logon_type": logon_type,
            "source_ip": source_ip,
            "workstation_name": first_nonempty(event.get("workstation_name") for event in identity_events),
            "computer": first_nonempty(event.get("computer") for event in identity_events),
            "started_at": started_at,
            "ended_at": ended_at,
            "duration_seconds": duration_seconds,
            "event_ids": event_ids,
            "event_count": len(events),
            "events": events[:100],
            "events_truncated": len(events) > 100,
            "active_event_count": len(events),
            "recovery_candidate_count": len(candidates),
            "recovery_candidate_state_counts": counter_items(candidate_states),
            "recovery_candidate_source_files": sorted({entry[1] for entry in recovery_candidates if entry[1]}),
            "recovery_candidate_events": candidates[:100],
            "recovery_candidate_events_truncated": len(candidates) > 100,
            "recovery_candidate_policy": "excluded-from-session-status-time-and-duration",
            "timestamp": started_at or (str(events[0].get("timestamp") or "") if events else ""),
            "timestamp_source": (
                "logon-event" if started else "first_correlated_logon_event" if events else "recovery-candidates-only"
            ),
            "risk_flags": risk_flags,
            "validation_required": True,
            "validation_checks": validation_checks,
            "validation_guidance": (
                "Logon sessions are correlated from observed authentication events. Validate missing logoff, "
                "filtered exports, reused logon IDs, and RDP/network context before final timeline conclusions."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "complete-security-channel-export-required",
                "session-reuse-and-filtered-export-validation-required",
                "rdp-network-process-correlation-required",
            ],
        },
    )


def _session_logon_id(details: Mapping[str, object]) -> str:
    # A normalized target ID can be empty even when the caller's SubjectLogonId is present.
    value = details.get("logon_id") or first_data_text(mapping_field(details, "data"), "LogonId")
    return _identity_value(str(value))


def _session_parts(details: Mapping[str, object], *, canonical: bool = True) -> tuple[str, ...]:
    computer = str(details.get("computer") or "")
    if canonical:
        computer = computer.casefold()
    user = _session_user(details).casefold()
    logon_id = _session_logon_id(details).lower()
    if logon_id:
        if canonical and re.fullmatch(r"0x[a-f0-9]+", logon_id):
            logon_id = hex(int(logon_id, 16))
        return computer, user, logon_id, "", ""
    return computer, user, "", str(details.get("source_ip") or ""), str(details.get("logon_type") or "")


def _session_user(details: Mapping[str, object]) -> str:
    side = "subject_user_name" if details.get("event_id") == "4672" else "target_user_name"
    return str(details.get("user_name") or details.get(side) or "")


def logon_session_event_ref(details: Mapping[str, object]) -> dict[str, object]:
    return {
        "timestamp": details.get("timestamp") or details.get("event_created_at") or "",
        "event_id": details.get("event_id") or "",
        "event_category": details.get("event_category") or "",
        "record_id": details.get("record_id") or "",
        "channel": details.get("channel") or "",
        "computer": details.get("computer") or "",
        "user_name": _session_user(details),
        "target_domain_name": details.get("target_domain_name") or "",
        "logon_type": details.get("logon_type") or "",
        "logon_id": _session_logon_id(details),
        "source_ip": details.get("source_ip") or "",
        "workstation_name": details.get("workstation_name") or "",
        "source_path": details.get("source_path") or "",
        "source_index": details.get("source_index") or 0,
        "timestamp_utc_ticks": event_order_ticks(details),
        "timestamp_100ns": details.get("timestamp_100ns") or "",
        "evtx_record_state": details.get("evtx_record_state") or "",
        **({"evtx_record_offset": details["evtx_record_offset"]} if details.get("evtx_record_offset") is not None else {}),
    }


def logon_session_duration_seconds(start: Mapping[str, object], end: Mapping[str, object]) -> int | None:
    """Whole seconds between two session event refs from their UTC FILETIME ticks."""
    start_ticks = start.get("timestamp_utc_ticks")
    end_ticks = end.get("timestamp_utc_ticks")
    if not isinstance(start_ticks, int) or not isinstance(end_ticks, int) or end_ticks < start_ticks:
        return None
    return (end_ticks - start_ticks) // 10_000_000


def logon_session_risk_flags(logon_type: str, source_ip: str, event_ids: Sequence[str]) -> list[str]:
    flags = ["logon-session"]
    if logon_type == "10":
        flags.append("rdp-logon-session")
    elif logon_type == "3":
        flags.append("network-logon-session")
    if source_ip and source_ip not in {"-", "::1", "127.0.0.1"}:
        flags.append("remote-source-ip")
    if "4672" in event_ids:
        flags.append("privileged-logon-session")
    if "4778" in event_ids or "4779" in event_ids:
        flags.append("rdp-reconnect-disconnect")
    return flags

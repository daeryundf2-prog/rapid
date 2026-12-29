"""Logon sessions correlated from logon, logoff and reconnect events."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import counter_items, mapping_field
from ..._written_time import ZONE_UNRECORDED
from .constants import (
    EVTX_RECORD_STATE_UNKNOWN,
    LOGON_SESSION_EVENT_IDS,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .provider_identity import (
    PROVIDER_SECURITY_AUDITING,
    recorded_provider_identity,
    resolved_event_provider,
)
from .values import (
    event_order_ticks,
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
    "user_name_source",
    "user_sid",
    "subject_domain_name",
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
    "timestamp_utc_basis",
    "timestamp_utc_ticks",
    "timestamp_status",
    "timestamp_100ns",
    "evtx_record_state",
    "evtx_record_offset",
)
_LOGON_ID_DATA_KEYS = frozenset({"targetlogonid", "logonid", "subjectlogonid", "targetdomainname"})


def logon_session_input_record(record: ArtifactRecord) -> ArtifactRecord:
    """Keep only what ``build_logon_session_records`` reads from an event."""
    details = record.details if isinstance(record.details, Mapping) else {}
    light = {key: details[key] for key in _LOGON_SESSION_INPUT_KEYS if key in details}
    data = mapping_field(details, "data")
    light["data"] = {key: value for key, value in data.items() if normalize_key(key) in _LOGON_ID_DATA_KEYS}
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
        # WHY: export format: Event Viewer writes the display name, "Microsoft Windows security auditing."
        return normalize_key(provider) == normalize_key(PROVIDER_SECURITY_AUDITING)
    return normalize_key(details.get("channel") or "") == "security"


_LogonSessionEntry = tuple[dict[str, object], str, str]


def build_logon_session_records(root: Path, records: Sequence[ArtifactRecord]) -> list[ArtifactRecord]:
    """Logon sessions keyed by (computer, TargetUserName, TargetLogonId).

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
    groups: dict[tuple[str, ...], tuple[list[_LogonSessionEntry], list[_LogonSessionEntry]]] = {}
    counted: set[tuple[str, str, str, int, bool]] = set()
    for record in records:
        if record.artifact_type != "eventlog-event" or not isinstance(record.details, Mapping):
            continue
        details = record.details
        if not is_logon_session_event(details):
            continue
        key_basis, *parts = logon_session_key_and_basis(details)
        if not any(parts):
            continue
        if is_active_event_record(details) and _is_second_copy(details, counted):
            continue
        events, candidates = groups.setdefault((key_basis, *parts), ([], []))
        source_hashes = details.get("source_hashes")
        entry = (
            logon_session_event_ref(details),
            str(details.get("source_path") or record.path),
            str(source_hashes.get("sha256") or "") if isinstance(source_hashes, Mapping) else "",
        )
        (events if is_active_event_record(details) else candidates).append(entry)

    session_records: list[ArtifactRecord] = []

    def add_sessions(key: str, key_basis: str, events: list[_LogonSessionEntry], candidates: list[_LogonSessionEntry], domain: str) -> None:
        if domain:
            key += "|" + domain
        # WHY: A record number orders one log even when some timestamps lack the offset of the others.
        mixed = len({entry[0].get("timestamp_status") for entry in events}) > 1
        if mixed and len({entry[1] for entry in events}) == 1:
            if all(int_text(entry[0]["record_id"]) is not None for entry in events):
                events.sort(key=lambda entry: int_text(entry[0]["record_id"]))
        else:
            events.sort(key=logon_session_entry_order)
        segments = split_logon_session_segments(events)
        candidates_by_segment = assign_logon_recovery_candidates(segments, sorted(candidates, key=logon_session_entry_order))
        if not segments:
            segments, candidates_by_segment = [[]], [sorted(candidates, key=logon_session_entry_order)]
        for occurrence, segment in enumerate(segments):
            session_records.append(
                build_logon_session_record(
                    root,
                    key,
                    key_basis,
                    occurrence,
                    segment,
                    len(session_records),
                    recovery_candidates=candidates_by_segment[occurrence],
                )
            )

    for events, candidates in groups.values():
        primary = (events or candidates)[0][0]
        key_basis, *parts = logon_session_key_and_basis(primary, canonical=False)
        key = "|".join(part for part in parts if part)
        buckets = _account_buckets(events, candidates)
        labels = _account_labels(buckets) if len(buckets) > 1 else [""]
        for (active, recovered), label in zip(buckets, labels):
            add_sessions(key, key_basis, active, recovered, label)
    return session_records


def _entry_identity(entry: _LogonSessionEntry) -> tuple[str, str]:
    domain = str(entry[0]["account_domain_name"]).casefold()
    return "" if domain in {"-", "microsoftaccount"} else domain, str(entry[0]["user_sid"]).casefold()


def _account_labels(buckets: list[tuple[list[_LogonSessionEntry], list[_LogonSessionEntry]]]) -> list[str]:
    """What tells the accounts of one session key apart: the short domain name, and the SID where that is not enough."""
    accounts = []
    for active, recovered in buckets:
        identities = [_entry_identity(entry) for entry in active or recovered]
        accounts.append(tuple(next((part[side] for part in identities if part[side]), "") for side in (0, 1)))
    spellings = {domain for domain, _ in accounts}
    short = [next((label for label in domain.split(".") if label in spellings), domain.partition(".")[0]) for domain, _ in accounts]
    return [
        name if short.count(name) == 1 else "|".join(filter(None, account)) for name, account in zip(short, accounts)
    ]


def _account_names(known: set[tuple[str, str]]) -> dict[tuple[str, str], str]:
    """One name per account for every (domain, SID) of a user and logon ID.

    WHY: evidence: a SID is the account, however its domain is written (``corp.acme.test`` in a Kerberos logon, ``ACME`` in its
    logoff). A record without one belongs to a SID only when its domain, or the lack of any other account, leaves no choice.
    """
    dns: dict[str, set[str]] = {}
    for domain, _ in known:
        if "." in domain:
            for label in domain.split("."):
                dns.setdefault(label, set()).add(domain)
    aliases = {short: next(iter(names)) for short, names in dns.items() if len(names) == 1}
    for short, names in dns.items():
        own = [name for name in names if name.startswith(f"{short}.")]
        if len(own) == 1:
            aliases[short] = own[0]
    sids: dict[str, set[str]] = {}
    for domain, sid in known:
        if domain and sid:
            sids.setdefault(aliases.get(domain, domain), set()).add(sid)

    accounts: dict[tuple[str, str], str] = {}
    for domain, sid in known:
        name = aliases.get(domain, domain)
        owners = sids.get(name, set())
        accounts[domain, sid] = sid or (next(iter(owners)) if len(owners) == 1 else name)
    by_sid = {sid for _, sid in known if sid}
    by_domain = set(accounts.values()) - by_sid - {""}
    if len(by_sid) <= 1 and len(by_domain) <= 1 and not (sids and by_domain):
        accounts = dict.fromkeys(accounts, next(iter(by_sid or by_domain), ""))
    return accounts


def _account_buckets(
    events: list[_LogonSessionEntry], candidates: list[_LogonSessionEntry]
) -> list[tuple[list[_LogonSessionEntry], list[_LogonSessionEntry]]]:
    """The live and the recovered records of each account."""
    known = {_entry_identity(entry) for entry in events}
    live_names = _account_names(known)
    buckets: dict[str, tuple[list[_LogonSessionEntry], list[_LogonSessionEntry]]] = {}
    for entry in events:
        buckets.setdefault(live_names[_entry_identity(entry)], ([], []))[0].append(entry)
    if candidates:
        # WHY: Recovery evidence must never change which live records can time a session.
        names = _account_names(known | {_entry_identity(entry) for entry in candidates})
        live = {names[identity]: name for identity, name in live_names.items()}
        for entry in candidates:
            name = names[_entry_identity(entry)]
            buckets.setdefault(live.get(name, name), ([], []))[1].append(entry)
    return list(buckets.values())


def _wall_clock(details: Mapping[str, object]) -> bool:
    return details.get("timestamp_status") == ZONE_UNRECORDED or details.get("timestamp_utc_basis") == "iso-no-offset-assumed-utc"


def _is_second_copy(details: Mapping[str, object], counted: set[tuple[str, str, str, int, bool]]) -> bool:
    """The record is already in a session: a saved copy of a log repeats its logon, which would open a session of its own."""
    record_id, ticks = str(details.get("record_id") or ""), event_order_ticks(details)
    if not record_id or ticks is None:
        return False
    identity = (str(details.get("computer") or "").casefold(), str(details.get("channel") or "").casefold(), record_id, ticks, _wall_clock(details))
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


def build_logon_session_record(
    root: Path,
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
        # WHY: a record of an EVTX log with a damaged file header may be live, so its session is not called a recovered one.
        unknown = any(item.get("evtx_record_state") == EVTX_RECORD_STATE_UNKNOWN for item in candidates)
        session_status = "activity-unknown-records-only" if unknown else "recovery-candidates-only"
        risk_flags.append(session_status)
    elif started and ended:
        session_status = "closed"
    elif started:
        session_status = "open-or-not-observed"
    elif ended:
        session_status = "logoff-without-observed-logon"
    else:
        session_status = "supplementary-events-only"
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
        path=str(root.resolve()),
        supported=True,
        details={
            "parser": "windows-eventlog-logon-session-builder",
            "parser_version": PARSER_VERSION,
            "coverage_status": "logon-events-correlated-by-logon-id-or-pivots",
            "reportability": "triage",
            "source_path": str(root.resolve()),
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
            "target_domain_name": first_nonempty(event.get("account_domain_name") for event in identity_events),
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
                "logon-event" if started else "first_correlated_logon_event" if events else session_status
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


def logon_session_key_and_basis(details: Mapping[str, object], *, canonical: bool = True) -> tuple[str, ...]:
    data = mapping_field(details, "data")
    logon_id = str(details.get("logon_id") or "") or first_data_text(data, "TargetLogonId", "LogonId", "SubjectLogonId")
    computer = str(details.get("computer") or "")
    if canonical:
        computer = computer.casefold()
    if canonical and re.fullmatch(r"0[xX][a-fA-F0-9]+", logon_id):
        logon_id = hex(int(logon_id, 16))
    user = str(details.get("user_name") or details.get("target_user_name") or details.get("subject_user_name") or "")
    if logon_id:
        return "user-and-logon-id", computer, user.casefold(), logon_id.lower()
    return "fallback-pivots", computer, user.casefold(), str(details.get("source_ip") or ""), str(details.get("logon_type") or "")


def logon_session_event_ref(details: Mapping[str, object]) -> dict[str, object]:
    data = mapping_field(details, "data")
    target_domain = str(details.get("target_domain_name") or first_data_text(data, "TargetDomainName") or "")
    return {
        "timestamp": details.get("timestamp") or details.get("event_created_at") or "",
        "event_id": details.get("event_id") or "",
        "event_category": details.get("event_category") or "",
        "record_id": details.get("record_id") or "",
        "channel": details.get("channel") or "",
        "computer": details.get("computer") or "",
        "user_name": details.get("user_name") or details.get("target_user_name") or details.get("subject_user_name") or "",
        "target_domain_name": target_domain,
        "account_domain_name": (
            str(details.get("subject_domain_name") or "") if details.get("user_name_source") == "SubjectUserName" else target_domain
        ),
        "user_sid": details.get("user_sid") or "",
        "logon_type": details.get("logon_type") or "",
        "logon_id": str(details.get("logon_id") or "") or first_data_text(data, "TargetLogonId", "LogonId", "SubjectLogonId"),
        "source_ip": details.get("source_ip") or "",
        "workstation_name": details.get("workstation_name") or "",
        "source_path": details.get("source_path") or "",
        "source_index": details.get("source_index") or 0,
        "timestamp_utc_ticks": event_order_ticks(details),
        **({"timestamp_status": ZONE_UNRECORDED} if _wall_clock(details) else {}),
        "timestamp_100ns": details.get("timestamp_100ns") or "",
        "evtx_record_state": details.get("evtx_record_state") or "",
        **({"evtx_record_offset": details["evtx_record_offset"]} if details.get("evtx_record_offset") is not None else {}),
    }


def logon_session_duration_seconds(start: Mapping[str, object], end: Mapping[str, object]) -> int | None:
    """Whole seconds between comparable instants or wall clocks of the same log."""
    local = _wall_clock(start)
    if local != _wall_clock(end) or (local and start.get("source_path") != end.get("source_path")):
        return None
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

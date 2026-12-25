"""Third-party remote-control product and session hints."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Mapping, Sequence
from pathlib import Path

from .strings import IP_RE
from .values import unique_preserve_order

REMOTE_CONTROL_SCAN_LIMIT = 2 * 1024 * 1024
REMOTE_CONTROL_TIMESTAMP_RE = re.compile(
    r"(?P<clock>\d{4}[/-]\d{2}[/-]\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+|,(?:\d{6}|\d{3})(?!\d))?)"
    r"(?:"
    # WHY: evidence: " Z:\share" after a time is a drive, and "UTC+09:00" is not UTC.
    r"(?P<z>[Zz])(?![\w:])"
    r"|\s?(?:UTC|GMT)(?P<named>[+-]\d{1,2}(?::?\d{2})?|\s[+-]\d{2}:\d{2})(?![\w:]|\.\d)"
    r"|\s?(?P<offset>[+-]\d{2}:?\d{2})(?![\w:]|\.\d)"
    r"|(?P<hours>[+-]\d{2})(?![\w:]|\.\d)"
    r"|\s?(?P<utc>UTC|GMT)(?!\w|\s?[+-]\s?\d)"
    r")?"
)
REMOTE_CONTROL_ID_RE = re.compile(
    r"(?i)(?:remote\s*id|client\s*id|peer\s*id|desk\s*id|alias|id)\s*[:=#-]?\s*([A-Z0-9][A-Z0-9 _.-]{4,40})"
)


REMOTE_CONTROL_PRODUCTS = {
    "anydesk": ("anydesk", "ad_svc.trace"),
    "teamviewer": ("teamviewer", "connections_incoming", "tvnetwork"),
    "rustdesk": ("rustdesk", "rustdesk.toml", "config/rustdesk"),
    "chrome-remote-desktop": ("chrome remote desktop", "chromoting", "remoting_host"),
    # R5 L2: LogMeIn (Pro/Central, Rescue, Hamachi) -- %ProgramData%\LogMeIn\*.log, LMIGuardian, Program Files\LogMeIn.
    "logmein": ("logmein", "lmiguardian", "lmi_rescue", "lmirescue"),
}


# WHY: format of TeamViewer Connections.txt and Connections_incoming.txt: partner id, partner name (incoming only), start and
# end in UTC, local user, connection type, session id.
TEAMVIEWER_CONNECTION_RE = re.compile(
    r"^(?P<partner_id>\d+)\s+(?:(?P<partner_name>\S.*?)\s+)?"
    r"(?P<start>\d\d-\d\d-\d{4} \d\d:\d\d:\d\d)\s+(?P<end>\d\d-\d\d-\d{4} \d\d:\d\d:\d\d)\s+"
    r"(?P<local_user>\S.*?)\s+(?P<connection_type>\S+)\s+(?P<session_id>\{[0-9A-Fa-f-]+\})\s*$"
)
TEAMVIEWER_SESSION_LIMIT = 2_000


def teamviewer_connection_sessions(path: Path, blob: bytes) -> list[dict[str, object]]:
    """The sessions of a TeamViewer connection list, in file order; empty for every other file."""
    if path.name.lower() not in {"connections.txt", "connections_incoming.txt"}:
        return []
    text = blob.decode("utf-16" if blob[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", errors="replace")
    sessions: list[dict[str, object]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        match = TEAMVIEWER_CONNECTION_RE.match(line)
        if match is None or len(sessions) >= TEAMVIEWER_SESSION_LIMIT:
            continue
        try:
            started, ended = (
                dt.datetime.strptime(match[key], "%d-%m-%Y %H:%M:%S").replace(tzinfo=dt.timezone.utc).isoformat()
                for key in ("start", "end")
            )
        except ValueError:
            continue
        sessions.append(
            {
                "timestamp": started,
                "ended_at": ended,
                "direction": "incoming" if "incoming" in path.name.lower() else "outgoing",
                **{key: match[key] or "" for key in ("partner_id", "partner_name", "local_user", "connection_type", "session_id")},
                "source_line": number,
                "text_preview": line[:240],
                "ip_candidates": [],
                "url_candidates": [],
                "has_transfer_terms": match["connection_type"].lower() == "filetransfer",
                "confidence": "high",
            }
        )
    return sessions


def _log_offset(match: re.Match[str]) -> str:
    """``+00:00`` / ``+09:00`` of a log time that names its zone, else ``""``; digits that are no offset in use name none."""
    if match["z"] or match["utc"]:
        return "+00:00"
    text = (match["named"] or match["offset"] or match["hours"] or "").strip()
    if not text:
        return ""
    digits = text[1:].replace(":", "")
    hours, minutes = (int(digits), 0) if len(digits) <= 2 else (int(digits[:-2]), int(digits[-2:]))
    east = (hours * 60 + minutes) * (-1 if text[0] == "-" else 1)
    # WHY: offsets in use are UTC-12:00 to UTC+14:00 at :00, :30 or :45; " -1234" after a time is another number.
    if minutes not in (0, 30, 45) or not -12 * 60 <= east <= 14 * 60:
        return ""
    return f"{text[0]}{hours:02d}:{minutes:02d}"


def log_time_texts(text: str) -> list[str]:
    """Every time in log text as written, with the zone it names."""
    return [match.group() if _log_offset(match) else match["clock"] for match in REMOTE_CONTROL_TIMESTAMP_RE.finditer(text)]


def remote_control_log_time(product: str, path: Path, text: str) -> tuple[str, str]:
    """``(ISO time, zone label)`` of a time found in log text (:data:`REMOTE_CONTROL_TIMESTAMP_RE`); ``""`` when nothing states the zone."""
    match = REMOTE_CONTROL_TIMESTAMP_RE.fullmatch(text)
    if match is None:
        return text, ""
    # WHY: format: TeamViewer log lines write 2026/05/14, which no reader of ISO times takes for a date.
    clock = match["clock"].replace("/", "-").replace(",", ".")
    if offset := _log_offset(match):
        return clock + offset, "UTC" if offset == "+00:00" else offset
    # WHY: AnyDesk writes the times of ad.trace and ad_svc.trace in UTC without saying so. Four readers of the format
    # agree and none was found that says local time: Dissect (anydesk.py: "do not carry a time zone designator but are
    # in fact UTC"), Velociraptor (Windows.Applications.RemoteAccessTools), the RULER project ("Log Timezone: UTC") and
    # sootmark-winlogs. A test of AnyDesk 9.8.0 on a UTC+09:00 machine (zenn.dev/attack_anatomy) found the log 9 h behind.
    if product == "anydesk" and path.suffix.lower() == ".trace":
        return clock, "UTC"
    return clock, ""


def remote_control_session_profile(
    product: str,
    strings: Sequence[str],
    urls: Sequence[str],
    ips: Sequence[str],
) -> dict[str, object]:
    session_candidates: list[dict[str, object]] = []
    remote_ids: list[str] = []
    transfer_indicators: list[dict[str, object]] = []
    timestamp_candidates: list[str] = []
    product_terms = tuple(term.lower() for term in REMOTE_CONTROL_PRODUCTS.get(product, (product,)))
    transfer_terms = ("file transfer", "download", "upload", "transferred", "sent file", "received file", "clipboard")
    for value in strings[:300]:
        lowered = value.lower()
        timestamps = log_time_texts(value)
        for timestamp in timestamps:
            if timestamp not in timestamp_candidates:
                timestamp_candidates.append(timestamp)
        for match in REMOTE_CONTROL_ID_RE.finditer(value):
            candidate = " ".join(match.group(1).split()).strip(" .:-")
            candidate = re.split(r"(?i)\s+(?:from|to|via|https?|session|connected|file|transfer)\b", candidate, maxsplit=1)[0]
            if candidate and candidate.lower() not in {"session", "client", "remote", "peer"} and candidate not in remote_ids:
                remote_ids.append(candidate)
        line_ips = sorted(set(IP_RE.findall(value)))
        line_urls = [url for url in urls if url in value][:5]
        line_has_product = product in lowered or any(term and term in lowered for term in product_terms)
        line_has_session = any(term in lowered for term in ("session", "connect", "connected", "incoming", "outgoing", "accept", "relay", "remote"))
        line_has_transfer = any(term in lowered for term in transfer_terms)
        if line_has_transfer:
            transfer_indicators.append(
                {
                    "timestamp": timestamps[0] if timestamps else "",
                    "text_preview": value[:240],
                    "ip_candidates": line_ips[:5],
                    "url_candidates": line_urls,
                }
            )
        if line_has_product or line_has_session or timestamps or line_ips:
            session_candidates.append(
                {
                    "timestamp": timestamps[0] if timestamps else "",
                    "text_preview": value[:240],
                    "ip_candidates": line_ips[:5],
                    "url_candidates": line_urls,
                    "has_transfer_terms": line_has_transfer,
                    "confidence": "medium" if timestamps or line_ips else "low",
                }
            )
        if len(session_candidates) >= 40:
            break
    return {
        "profile_version": "third-party-remote-control-session-profile-v1",
        "product": product,
        "session_candidate_count": len(session_candidates),
        "session_candidates": session_candidates,
        "remote_id_candidates": remote_ids[:20],
        "timestamp_candidates": timestamp_candidates[:40],
        "ip_candidates": list(ips)[:50],
        "url_candidates": list(urls)[:50],
        "file_transfer_indicators": transfer_indicators[:20],
        "values_are_candidates": True,
        "validation_required": True,
        "validation_guidance": (
            "Session rows are string/log pivots. Validate product-specific log format, peer identity, transfer state, "
            "and account attribution before reporting remote-control activity."
        ),
    }


def remote_control_risk_flags(product: str, profile: Mapping[str, object]) -> list[str]:
    flags = [f"remote-control:{product}"]
    if profile.get("session_candidates"):
        flags.append("remote-control-session-candidate")
    if profile.get("remote_id_candidates"):
        flags.append("remote-peer-id-candidate")
    if profile.get("file_transfer_indicators"):
        flags.append("remote-control-file-transfer-candidate")
    if profile.get("ip_candidates"):
        flags.append("remote-control-ip-candidate")
    return unique_preserve_order(flags)


def remote_control_product_for_path(path: Path) -> str:
    lower = str(path).lower().replace("\\", "/")
    for product, terms in REMOTE_CONTROL_PRODUCTS.items():
        if any(term in lower for term in terms):
            return product
    return ""

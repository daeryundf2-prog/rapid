"""Web server access log parsing and request triage."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import shlex
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import unquote_plus

from ....core.audit import compute_sha256
from ....core.models import ArtifactRecord
from ..._walk import sorted_evidence_files
from ..common import isoformat_from_timestamp
from .constants import PROVIDER_NAME
from .values import preview_text, source_details


def parse_web_server_log_lines(lines: list[str], *, max_rows: int = 200) -> dict[str, object]:
    fields: list[str] = []
    rows: list[dict[str, str]] = []
    apache_rows: list[dict[str, str]] = []
    json_rows: list[dict[str, str]] = []
    key_value_rows: list[dict[str, str]] = []
    for line in lines:
        if line.startswith("#Fields:"):
            fields = line.split(":", 1)[1].strip().split()
            continue
        if line.startswith("#") or not line.strip():
            continue
        if fields:
            values = line.split()
            rows.append({field: values[index] if index < len(values) else "" for index, field in enumerate(fields)})
        else:
            json_row = parse_json_web_log_line(line)
            if json_row:
                json_rows.append(json_row)
            else:
                apache = parse_apache_combined_line(line)
                if apache:
                    apache_rows.append(apache)
                else:
                    key_value_row = parse_key_value_web_log_line(line)
                    if key_value_row:
                        key_value_rows.append(key_value_row)
        if len(rows) + len(apache_rows) + len(json_rows) + len(key_value_rows) >= max_rows:
            break
    normalized = rows or apache_rows or json_rows or key_value_rows
    status_counts: dict[str, int] = {}
    methods: dict[str, int] = {}
    uri_samples: list[str] = []
    suspicious_requests: list[dict[str, object]] = []
    timeline_samples: list[dict[str, object]] = []
    for row in normalized:
        status = row.get("sc-status") or row.get("status") or ""
        method = row.get("cs-method") or row.get("method") or ""
        uri = normalized_request_uri(row)
        time_profile = normalize_web_log_time(row)
        if status:
            status_counts[status] = status_counts.get(status, 0) + 1
        if method:
            methods[method] = methods.get(method, 0) + 1
        if uri and len(uri_samples) < 25:
            uri_samples.append(uri)
        if (time_profile["iso8601"] or time_profile.get("local_time")) and len(timeline_samples) < 50:
            timeline_samples.append(web_log_timeline_sample(row, uri, time_profile))
        suspicious_profile = web_request_suspicion_profile(row, uri, time_profile=time_profile)
        if suspicious_profile["risk_flags"] and len(suspicious_requests) < 25:
            suspicious_requests.append(suspicious_profile)
    return {
        "profile_version": "web-server-log-parse-profile-v1",
        "format": "iis-w3c" if rows else ("apache-nginx-combined" if apache_rows else ("json-lines" if json_rows else ("key-value" if key_value_rows else "unknown"))),
        "fields": fields,
        "parsed_row_count": len(normalized),
        "status_counts": status_counts,
        "method_counts": methods,
        "uri_samples": uri_samples,
        "timeline_sample_count": len(timeline_samples),
        "timeline_samples": timeline_samples,
        "suspicious_request_count": len(suspicious_requests),
        "suspicious_requests": suspicious_requests,
        "row_samples": normalized[:25],
        "field_parse_status": "parsed" if normalized else "sample-only",
    }


APACHE_COMBINED_RE = re.compile(
    r'(?P<remote>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<uri>\S+) (?P<protocol>[^"]+)" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)")?'
)


def parse_apache_combined_line(line: str) -> dict[str, str] | None:
    match = APACHE_COMBINED_RE.search(line)
    if not match:
        return None
    return match.groupdict()


def parse_json_web_log_line(line: str) -> dict[str, str] | None:
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    uri = first_json_log_value(payload, "uri", "request_uri", "path", "url", "request")
    method = first_json_log_value(payload, "method", "request_method", "http_method")
    status = first_json_log_value(payload, "status", "status_code", "response_status")
    timestamp = first_json_log_value(payload, "time", "timestamp", "@timestamp", "time_iso8601", "datetime")
    remote = first_json_log_value(payload, "remote", "remote_addr", "client_ip", "source_ip", "ip")
    user_agent = first_json_log_value(payload, "user_agent", "http_user_agent", "agent")
    referer = first_json_log_value(payload, "referer", "http_referer", "referrer")
    if not any((uri, method, status, timestamp, remote)):
        return None
    return {
        "uri": uri,
        "method": method,
        "status": status,
        "time": timestamp,
        "remote": remote,
        "user_agent": user_agent,
        "referer": referer,
        "json_log": "true",
    }


def first_json_log_value(payload: Mapping[str, object], *keys: str) -> str:
    for key in keys:
        value = payload.get(key)
        if value not in (None, ""):
            return str(value)
    return ""


def parse_key_value_web_log_line(line: str) -> dict[str, str] | None:
    if "=" not in line:
        return None
    try:
        parts = shlex.split(line, posix=True)
    except ValueError:
        parts = line.split()
    pairs: dict[str, str] = {}
    for part in parts:
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        key = key.strip().lower().replace("-", "_")
        value = value.strip().strip('"')
        if key:
            pairs[key] = value
    if len(pairs) < 2:
        return None
    uri = first_key_value_log_value(pairs, "uri", "request_uri", "path", "url", "request", "cs_uri_stem")
    method = first_key_value_log_value(pairs, "method", "request_method", "http_method", "cs_method")
    status = first_key_value_log_value(pairs, "status", "status_code", "response_status", "sc_status")
    timestamp = first_key_value_log_value(pairs, "time", "ts", "timestamp", "datetime", "time_iso8601", "@timestamp")
    remote = first_key_value_log_value(pairs, "remote", "remote_addr", "client_ip", "source_ip", "src", "ip", "c_ip")
    user_agent = first_key_value_log_value(pairs, "user_agent", "ua", "agent", "http_user_agent")
    referer = first_key_value_log_value(pairs, "referer", "referrer", "http_referer")
    query = first_key_value_log_value(pairs, "query", "cs_uri_query")
    if not any((uri, method, status, timestamp, remote)):
        return None
    return {
        "uri": uri,
        "method": method,
        "status": status,
        "time": timestamp,
        "remote": remote,
        "user_agent": user_agent,
        "referer": referer,
        "cs-uri-query": query,
        "key_value_log": "true",
        "raw_key_count": str(len(pairs)),
    }


def first_key_value_log_value(payload: Mapping[str, str], *keys: str) -> str:
    for key in keys:
        value = payload.get(key)
        if value not in (None, ""):
            return str(value)
    return ""


WEB_REQUEST_SUSPICIOUS_TOKENS = (
    "cmd=",
    "powershell",
    "whoami",
    "base64",
    "../",
    "..%2f",
    "eval",
    "upload",
    "shell",
    "passwd",
    "proc/self",
)


def normalized_request_uri(row: Mapping[str, str]) -> str:
    stem = row.get("cs-uri-stem") or row.get("uri") or row.get("request_uri") or row.get("path") or row.get("url") or ""
    query = row.get("cs-uri-query") or ""
    if query and query != "-" and "?" not in stem:
        return f"{stem}?{query}"
    return stem


def normalize_web_log_time(row: Mapping[str, str]) -> dict[str, object]:
    date_value = row.get("date") or ""
    time_value = row.get("time") or ""
    if date_value and time_value and re.fullmatch(r"\d{4}-\d{2}-\d{2}", date_value):
        raw = f"{date_value} {time_value}"
        try:
            moment = dt.datetime.strptime(raw, "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
            return {"raw": raw, "iso8601": moment.isoformat(), "parse_status": "iis-w3c-utc"}
        except ValueError:
            return {"raw": raw, "iso8601": None, "parse_status": "iis-w3c-unrecognized"}
    if time_value:
        normalized = time_value.replace("Z", "+00:00")
        try:
            moment = dt.datetime.fromisoformat(normalized)
            if moment.tzinfo is None:
                # No offset in the record and no confirmed log setting: the
                # wall clock is kept as written and never assumed to be UTC.
                return {
                    "raw": time_value,
                    "iso8601": None,
                    "local_time": moment.isoformat(),
                    "timezone": "local-unknown",
                    "parse_status": "json-iso8601-zone-undetermined",
                }
            return {"raw": time_value, "iso8601": moment.astimezone(dt.timezone.utc).isoformat(), "parse_status": "json-iso8601"}
        except ValueError:
            pass
        try:
            moment = dt.datetime.strptime(time_value, "%d/%b/%Y:%H:%M:%S %z")
            return {"raw": time_value, "iso8601": moment.astimezone(dt.timezone.utc).isoformat(), "parse_status": "apache-nginx-offset"}
        except ValueError:
            return {"raw": time_value, "iso8601": None, "parse_status": "apache-nginx-unrecognized"}
    return {"raw": "", "iso8601": None, "parse_status": "missing"}


def web_log_timeline_sample(row: Mapping[str, str], uri: str, time_profile: Mapping[str, object]) -> dict[str, object]:
    method = row.get("cs-method") or row.get("method") or ""
    status = row.get("sc-status") or row.get("status") or ""
    source_ip = row.get("c-ip") or row.get("remote") or row.get("remote_addr") or row.get("client_ip") or row.get("source_ip") or ""
    row_material = {
        "time": time_profile.get("raw"),
        "method": method,
        "uri": uri,
        "status": status,
        "source_ip": source_ip,
    }
    return {
        "timeline_type": "web-request",
        "normalized_time": time_profile.get("iso8601"),
        "time_parse_status": time_profile.get("parse_status"),
        **(
            {"local_time": time_profile["local_time"], "timezone": time_profile.get("timezone")}
            if time_profile.get("local_time")
            else {}
        ),
        "method": method,
        "status": status,
        "source_ip": source_ip,
        "uri": uri[:500],
        "uri_sha256": hashlib.sha256(uri.encode("utf-8", errors="replace")).hexdigest(),
        "row_hash": hashlib.sha256(repr(sorted(row_material.items())).encode("utf-8", errors="replace")).hexdigest(),
        "reportability": "triage-timeline-candidate",
        "validation_required": True,
    }


def web_request_suspicion_profile(row: Mapping[str, str], uri: str, *, time_profile: Mapping[str, object] | None = None) -> dict[str, object]:
    decoded_uri = decode_url_for_triage(uri)
    decoded_query = decode_url_for_triage(row.get("cs-uri-query", ""))
    haystack = " ".join(
        str(value)
        for value in [
            uri,
            decoded_uri,
            row.get("cs-uri-query", ""),
            decoded_query,
            row.get("user_agent", ""),
            row.get("referer", ""),
        ]
    ).lower()
    flags = [token for token in WEB_REQUEST_SUSPICIOUS_TOKENS if token in haystack]
    query_keys = extract_query_keys(uri)
    method = row.get("cs-method") or row.get("method") or ""
    status = row.get("sc-status") or row.get("status") or ""
    current_time_profile = time_profile or normalize_web_log_time(row)
    return {
        "method": method,
        "status": status,
        "uri": uri[:500],
        "decoded_uri_preview": decoded_uri[:500],
        "decoded_uri_sha256": hashlib.sha256(decoded_uri.encode("utf-8", errors="replace")).hexdigest(),
        "url_decode_applied": decoded_uri != uri,
        "uri_sha256": hashlib.sha256(uri.encode("utf-8", errors="replace")).hexdigest(),
        "query_keys": query_keys,
        "risk_flags": flags,
        "risk_score": min(100, len(flags) * 20 + (10 if method.upper() == "POST" else 0)),
        "source_ip": row.get("c-ip") or row.get("remote") or row.get("remote_addr") or row.get("client_ip") or row.get("source_ip") or "",
        "time": current_time_profile.get("raw"),
        "normalized_time": current_time_profile.get("iso8601"),
        "time_parse_status": current_time_profile.get("parse_status"),
        **(
            {"local_time": current_time_profile["local_time"], "timezone": current_time_profile.get("timezone")}
            if current_time_profile.get("local_time")
            else {}
        ),
    }


def decode_url_for_triage(value: str, *, rounds: int = 2, limit: int = 2000) -> str:
    decoded = str(value or "")[:limit]
    for _ in range(max(1, rounds)):
        next_decoded = unquote_plus(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded[:limit]
    return decoded


def extract_query_keys(uri: str, *, limit: int = 25) -> list[str]:
    decoded_uri = decode_url_for_triage(uri)
    query_source = uri if "?" in uri else decoded_uri
    if "?" not in query_source:
        return []
    query = query_source.split("?", 1)[1]
    keys: list[str] = []
    for pair in re.split(r"[&;]", query):
        if not pair:
            continue
        decoded_pair = decode_url_for_triage(pair)
        key = decoded_pair.split("=", 1)[0]
        if key and key not in keys:
            keys.append(key[:80])
        if len(keys) >= limit:
            break
    return keys


def correlate_web_requests_to_files(root: Path, parsed_log: Mapping[str, object]) -> dict[str, object]:
    uri_samples = parsed_log.get("uri_samples") if isinstance(parsed_log.get("uri_samples"), list) else []
    basename_sources = web_request_basename_sources(uri_samples)
    basenames = set(basename_sources)
    matches: list[dict[str, object]] = []
    if basenames:
        for candidate in sorted_evidence_files(root):
            if len(matches) >= 50:
                break
            if candidate.name.lower() not in basenames:
                continue
            basename_source = basename_sources.get(candidate.name.lower(), {})
            matches.append(
                {
                    "request_basename": candidate.name,
                    "request_basename_source": basename_source.get("source", "raw"),
                    "request_uri_sample": basename_source.get("uri", ""),
                    "request_decoded_uri_sample": basename_source.get("decoded_uri", ""),
                    "source_path": str(candidate.resolve()),
                    "source_sha256": compute_sha256(candidate),
                    "extension": candidate.suffix.lower(),
                    "webshell_extension": candidate.suffix.lower() in {".asp", ".aspx", ".ashx", ".asmx", ".php", ".jsp", ".jspx", ".cshtml"},
                }
            )
    return {
        "profile_version": "web-request-file-correlation-v1",
        "matched_source_count": len(matches),
        "matches": matches,
        "correlation_status": "matched" if matches else "no-source-match",
    }


def web_request_basename_sources(uri_samples: Sequence[object]) -> dict[str, dict[str, str]]:
    sources: dict[str, dict[str, str]] = {}
    for value in uri_samples:
        uri = str(value)
        decoded_uri = decode_url_for_triage(uri)
        for source, candidate_uri in (("raw", uri), ("decoded", decoded_uri)):
            basename = Path(candidate_uri.split("?", 1)[0]).name.lower()
            if basename and basename not in sources:
                sources[basename] = {
                    "source": source,
                    "uri": uri[:500],
                    "decoded_uri": decoded_uri[:500],
                }
    return sources


def web_log_source_ip(row: Mapping[str, str]) -> str:
    return row.get("c-ip") or row.get("remote") or row.get("remote_addr") or row.get("client_ip") or row.get("source_ip") or ""


def build_web_server_log_record(path: Path, root: Path) -> ArtifactRecord:
    text = preview_text(path, limit=20_000)
    lines = [line for line in text.splitlines() if line.strip()]
    parsed_log = parse_web_server_log_lines(lines)
    request_file_correlation = correlate_web_requests_to_files(root, parsed_log)
    suspicious_lines = [
        line
        for line in lines[:1000]
        if any(token in line.lower() for token in ("cmd=", "powershell", "../", "eval", "base64", "upload"))
    ][:25]
    stat_result = path.stat()
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="web-server-log",
        path=str(path.resolve()),
        supported=True,
        details={
            **source_details(path, "web-server-log"),
            "source_hashes": {"sha256": compute_sha256(path)},
            "line_count_sampled": len(lines),
            "parsed_log": parsed_log,
            "parsed_row_count": parsed_log.get("parsed_row_count", 0),
            "request_file_correlation": request_file_correlation,
            "correlated_source_count": request_file_correlation.get("matched_source_count", 0),
            "suspicious_line_count": len(suspicious_lines),
            "suspicious_line_samples": suspicious_lines,
            "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
            "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
            "coverage_status": "server-log-triage",
            "reportability": "triage",
            "parser_confidence": "medium",
            "validation_required": True,
            "validation_guidance": (
                "Server log is sampled for webshell and intrusion pivots. Full IIS/Apache/Nginx field parsing, "
                "timezone handling, and request-to-file correlation are required before report-grade conclusions."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "iis-apache-nginx-field-parser-required",
                "webshell-source-log-correlation-required",
            ],
        },
    )

"""Web server access log parsing and request triage."""

from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import re
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from functools import lru_cache
from io import BytesIO
from itertools import zip_longest
from pathlib import Path
from typing import BinaryIO
from urllib.parse import unquote, unquote_plus

from ....core.audit import compute_sha256
from ....core.evidence_json import evidence_json
from ....core.files.recorded_times import file_modified
from ....core.models import ArtifactRecord
from ..._shared import JSON_READ_ERRORS, unpacked_prefix
from .constants import PROVIDER_NAME
from .values import decode_text_auto, source_details

WEB_SOURCE_READ_LIMIT = 16 * 1024 * 1024
WEB_SOURCE_SUFFIXES = {".asp", ".aspx", ".ashx", ".asmx", ".php", ".jsp", ".jspx", ".cshtml"}
_GZIP_MAGIC = b"\x1f\x8b"
_MAX_REPACKED = 2


WEB_LOG_FORMATS = ("iis-w3c", "apache-nginx-combined", "json-lines", "key-value")
SUSPICIOUS_LINE_TOKENS = ("cmd=", "powershell", "../", "eval", "base64", "upload")


_CLOCK = r"(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d"
_USUAL_TIME_RE = re.compile(rf"((?:19|20)\d{{2}}-\d{{2}}-\d{{2}}) {_CLOCK}(?:\.\d{{1,6}})?| (\d{{2}}/[A-Z][a-z]{{2}}/20\d{{2}}):{_CLOCK} [+-](?:0\d|1[0-4])[0-5]\d")


@lru_cache(maxsize=1024)
def _is_day(text: str, layout: str) -> bool:
    try:
        dt.datetime.strptime(text, layout).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return False
    return True


def is_usual_time(row: Mapping[str, str]) -> bool:
    """Whether :func:`normalize_web_log_time` would read the time; each calendar day of a long log is checked once."""
    match = _USUAL_TIME_RE.fullmatch(f"{row.get('date') or ''} {row.get('time') or ''}")
    return match is not None and (_is_day(match[1], "%Y-%m-%d") if match[1] else _is_day(match[2], "%d/%b/%Y"))


class _LogTally:
    """Counts over all rows of one log format, with samples of the first ones."""

    def __init__(self) -> None:
        self.row_count = 0
        self.time_errors = 0
        self.status_counts: dict[str, int] = {}
        self.method_counts: dict[str, int] = {}
        self.uri_samples: list[str] = []
        self.timeline_samples: list[dict[str, object]] = []
        self.suspicious_request_count = 0
        self.suspicious_requests: list[dict[str, object]] = []
        self.row_samples: list[dict[str, str]] = []

    def add(self, row: dict[str, str], uri: str) -> None:
        self.row_count += 1
        status = row.get("sc-status") or row.get("status") or ""
        method = row.get("cs-method") or row.get("method") or ""
        if status:
            self.status_counts[status] = self.status_counts.get(status, 0) + 1
        if method:
            self.method_counts[method] = self.method_counts.get(method, 0) + 1
        if uri and len(self.uri_samples) < 25:
            self.uri_samples.append(uri)
        if len(self.row_samples) < 25:
            self.row_samples.append(row)
        risky = web_request_risk_flags(row, uri)
        if not risky and len(self.timeline_samples) >= 50 and is_usual_time(row):
            return
        time_profile = normalize_web_log_time(row)
        if time_profile["iso8601"] or time_profile.get("local_time"):
            if len(self.timeline_samples) < 50:
                self.timeline_samples.append(web_log_timeline_sample(row, uri, time_profile))
        elif time_profile["raw"]:
            self.time_errors += 1
        if risky:
            self.suspicious_request_count += 1
            if len(self.suspicious_requests) < 25:
                self.suspicious_requests.append(
                    web_request_suspicion_profile(row, uri, time_profile=time_profile)
                )


def iter_web_log_lines(path: Path, coverage: dict[str, object] | None = None) -> Iterator[str]:
    """Non-empty lines, retaining complete lines before a damaged or oversized gzip tail.

    The content tells whether the file is packed: a browser stores an unpacked ``.gz`` under its old name, and a log
    packed a second time by a backup is unpacked twice."""
    with path.open("rb") as handle:
        head = handle.read(4096)
        handle.seek(0)
        if not head.startswith(_GZIP_MAGIC) and not (path.suffix.lower() == ".gz" and b"\x00" in head):
            yield from _text_lines(handle)
            return
        data, error = unpacked_prefix(gzip.GzipFile(fileobj=handle), WEB_SOURCE_READ_LIMIT + 1)
    limited = len(data) > WEB_SOURCE_READ_LIMIT
    for _layer in range(_MAX_REPACKED):
        if not data.startswith(_GZIP_MAGIC):
            break
        cut = limited or bool(error)
        data, inner_error = unpacked_prefix(gzip.GzipFile(fileobj=BytesIO(data[:WEB_SOURCE_READ_LIMIT])), WEB_SOURCE_READ_LIMIT + 1)
        limited = limited or len(data) > WEB_SOURCE_READ_LIMIT
        error = error if cut else inner_error
    if data.startswith(_GZIP_MAGIC):
        data, error = b"", f"gzip packed more than {_MAX_REPACKED + 1} times"
    data = data[:WEB_SOURCE_READ_LIMIT]
    if limited or error:
        if coverage is not None:
            coverage.update(scan_truncated=True, unpacked_byte_limit=WEB_SOURCE_READ_LIMIT)
            if error:
                coverage["compression_error"] = error
        end = data.rfind(b"\n") + 1
        data = data[: end + (data[end : end + 1] == b"\x00")]
    yield from _text_lines(BytesIO(data))


def _text_lines(handle: BinaryIO) -> Iterator[str]:
    head = handle.read(4096)
    if head.startswith((b"\xff\xfe", b"\xfe\xff")) or head.count(b"\x00") * 3 >= len(head) > 0:
        yield from (line for line in decode_text_auto(head + handle.read()).splitlines() if line.strip())
        return
    handle.seek(3 if head.startswith(b"\xef\xbb\xbf") else 0)
    for raw in handle:
        if raw.strip():
            yield raw.decode("utf-8", errors="replace").rstrip("\r\n")


def parse_web_server_log_lines(
    lines: Iterable[str], *, on_request: Callable[[Mapping[str, str], str, str], None] | None = None
) -> dict[str, object]:
    """Profile of all ``lines``; ``on_request`` gets every parsed row with its URI and log format."""
    fields: list[str] = []
    tally = _LogTally()
    formats: set[str] = set()
    unparsed_count = 0
    for line in lines:
        if line.startswith("#Fields:"):
            fields = line.split(":", 1)[1].strip().split()
            continue
        if line.startswith("#") or not line.strip():
            continue
        row, log_format = parse_web_log_line(line, fields)
        if row is None:
            unparsed_count += 1
            continue
        uri = normalized_request_uri(row)
        formats.add(log_format)
        tally.add(row, uri)
        if on_request is not None:
            on_request(row, uri, log_format)
    log_format = "mixed" if len(formats) > 1 else next(iter(formats), "")
    return {
        "profile_version": "web-server-log-parse-profile-v1",
        "format": log_format or "unknown",
        "fields": fields,
        "parsed_row_count": tally.row_count,
        "unparsed_line_count": unparsed_count,
        "status_counts": tally.status_counts,
        "method_counts": tally.method_counts,
        "uri_samples": tally.uri_samples,
        "time_parse_error_count": tally.time_errors,
        "timeline_sample_count": len(tally.timeline_samples),
        "timeline_samples": tally.timeline_samples,
        "suspicious_request_count": tally.suspicious_request_count,
        "suspicious_requests": tally.suspicious_requests,
        "row_samples": tally.row_samples,
        "field_parse_status": "parsed" if tally.row_count else "sample-only",
    }


def parse_web_log_line(line: str, fields: Sequence[str]) -> tuple[dict[str, str] | None, str]:
    if line.lstrip().startswith("{"):
        return parse_json_web_log_line(line), "json-lines"
    if " [" in line and (row := parse_apache_combined_line(line)):
        return row, "apache-nginx-combined"
    if not fields:
        return parse_key_value_web_log_line(line), "key-value"
    values = line.split()
    if len(values) != len(fields):
        row = uneven_w3c_row(line, values, fields)
    elif "=" in values[0] and not _w3c_values_fit(fields, values):
        row = None
    else:
        row = dict(zip(fields, values, strict=True))
    if row:
        return row, "iis-w3c"
    if re.match(r"\s*[\w@.-]+=", line):
        return parse_key_value_web_log_line(line), "key-value"
    return None, ""


_W3C_VALUE_RES = {
    "date": re.compile(r"\d{4}-\d{2}-\d{2}"),
    "time": re.compile(r"\d{2}:\d{2}:\d{2}(?:\.\d+)?"),
    "c-ip": re.compile(r"-|(?=[^:]*:[^:]*:|\d+\.)\[?[0-9A-Fa-f:.]+(?:%\w+)?\]?"),
    "s-ip": re.compile(r"-|(?=[^:]*:[^:]*:|\d+\.)\[?[0-9A-Fa-f:.]+(?:%\w+)?\]?"),
    "cs-method": re.compile(r"-|[A-Za-z_-]+"),
    "cs-uri-stem": re.compile(r"-|\*|/.*|https?://.*", re.IGNORECASE),
    "sc-status": re.compile(r"\d{3}"),
}


def uneven_w3c_row(line: str, values: list[str], fields: Sequence[str]) -> dict[str, str] | None:
    """A W3C line with another number of words than ``#Fields`` names, when its columns can still be told.

    A server may quote text with blanks or leave the browser name unquoted, and a copied log may end inside its last line.
    A value lost in the middle puts a later one under a name it does not fit; such a line gives no request."""
    if '"' in line and len(line) <= 64 * 1024:
        quoted = re.findall(r'"[^"]*(?:""[^"]*)*"(?!\S)|\S+', line)
        if len(quoted) == len(fields):
            unquoted = (value[1:-1].replace('""', '"') if value[0] == value[-1] == '"' and len(value) > 1 else value for value in quoted)
            return dict(zip(fields, unquoted, strict=True))
    names = [field.lower() for field in fields]
    if (extra := len(values) - len(fields)) > 0 and "cs(user-agent)" in names:
        start = names.index("cs(user-agent)")
        joined = [*values[:start], " ".join(values[start : start + extra + 1]), *values[start + extra + 1 :]]
        if _w3c_values_fit(names, joined):
            values = joined
    # WHY: evidence: the end of a cut line may be half an address, so the address must have a value behind it.
    if len(values) < len(fields) and names[len(values) - 1] in {"c-ip", "date", "time"}:
        return None
    checked = [name for name in names[: len(values)] if name in _W3C_VALUE_RES]
    if not {"date", "time"} & set(checked) or not {"cs-method", "cs-uri-stem"} & set(checked) or not _w3c_values_fit(names, values):
        return None
    if len(values) < len(fields):
        last = max(index for index, name in enumerate(names[: len(values)]) if name in _W3C_VALUE_RES)
        if any(_w3c_values_fit(names, [*values[:lost], "", *values[lost:]]) for lost in range(last + 1)):
            return None
    return dict(zip_longest(fields, values[: len(fields)], fillvalue=""))


def _w3c_values_fit(names: Sequence[str], values: Sequence[str]) -> bool:
    return all(name not in _W3C_VALUE_RES or _W3C_VALUE_RES[name].fullmatch(value) for name, value in zip(names, values, strict=False))


# WHY: format: the fields up to the time stand between single blanks, so a match starts where a token does; the part from
# the "]" on is judged once per "]". One expression for the whole line read long evidence lines again and again.
APACHE_HEAD_RE = re.compile(r"(?<!\S)(?P<remote>\S+) \S+ (?P<user>\S+) \[")
# WHY: format: Apache writes a quote inside a quoted field as \" and a backslash as \\ (mod_log_config), so a field
# ends at the first quote that no backslash escapes; the field keeps the text as logged.
_QUOTED_FIELD = r'[^"\\]*(?:\\.[^"\\]*)*'
APACHE_TAIL_RE = re.compile(
    rf'\] "(?P<method>\S+) (?P<uri>\S+) (?P<protocol>(?!"){_QUOTED_FIELD})" (?P<status>\d{{3}}) (?P<size>\S+)'
    rf'(?: "(?P<referer>{_QUOTED_FIELD})" "(?P<user_agent>{_QUOTED_FIELD})")?'
)


def parse_apache_combined_line(line: str) -> dict[str, str] | None:
    end, tail = -1, None
    head = APACHE_HEAD_RE.search(line)
    while head is not None:
        if end < head.end():
            end = line.find("]", head.end())
            if end < 0:
                return None
            tail = APACHE_TAIL_RE.match(line, end)
        if tail is not None and end > head.end():
            fields = tail.groupdict()
            return {"remote": head["remote"], "user": head["user"], "time": line[head.end() : end], **fields}
        head = APACHE_HEAD_RE.search(line, head.start() + 1)
    return None


# WHY: file format: the quoting rules of the shell, as shlex.split reads them; that function builds each word one letter
# at a time and took minutes for a long evidence line.
_SHELL_PIECE_RE = re.compile(
    r"""(?P<blank>[ \t\r\n]+)|(?P<plain>[^ \t\r\n'"\\]+)|'(?P<single>[^']*)'"""
    r"""|"(?P<double>[^"\\]*(?:\\.[^"\\]*)*)"|\\(?P<escaped>.)""",
    re.DOTALL,
)
_DOUBLE_QUOTED_ESCAPE_RE = re.compile(r'\\(["\\])')


def split_shell_words(line: str) -> list[str]:
    """``shlex.split(line)``; ``ValueError`` for a quote or a backslash without its end."""
    words: list[str] = []
    word: list[str] | None = None
    position = 0
    while position < len(line):
        piece = _SHELL_PIECE_RE.match(line, position)
        if piece is None:
            raise ValueError("No closing quotation or escaped character")
        position = piece.end()
        if piece["blank"] is not None:
            if word is not None:
                words.append("".join(word))
            word = None
            continue
        text = piece[piece.lastgroup or 0]
        word = word or []
        word.append(_DOUBLE_QUOTED_ESCAPE_RE.sub(r"\1", text) if piece.lastgroup == "double" else text)
    if word is not None:
        words.append("".join(word))
    return words


def parse_json_web_log_line(line: str) -> dict[str, str] | None:
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        payload = evidence_json(stripped)
    except JSON_READ_ERRORS:
        return None
    if not isinstance(payload, dict):
        return None
    return structured_request(payload, json_log="true")


HTTP_METHODS = {
    "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
    "PROPFIND",
}
# WHY: format (RFC 3253, 3648, 3744, 4437, 4791, 4918, 5323, 5842): these names are also words of a log message, so they count only as servers write them.
WEBDAV_METHODS = {
    "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "MKCALENDAR",
    "ACL", "VERSION-CONTROL", "CHECKOUT", "CHECKIN", "UNCHECKOUT", "UPDATE", "LABEL", "MERGE",
    "MKWORKSPACE", "MKACTIVITY", "BASELINE-CONTROL", "ORDERPATCH", "BIND", "UNBIND", "REBIND",
    "MKREDIRECTREF", "UPDATEREDIRECTREF", "SEARCH",
}
REQUEST_LINE_RE = re.compile(r"(\S+)\s+(\S.*?)(\s+HTTP/[0-9]+(?:\.[0-9]+)?)?", re.DOTALL)
REQUEST_START_RE = re.compile(r"/|https?://|\*$", re.IGNORECASE)


def structured_request(payload: Mapping[str, object], **metadata: str) -> dict[str, str] | None:
    uri = first_log_value(payload, "uri", "request_uri", "path", "url", "cs_uri_stem")
    method = first_log_value(payload, "method", "request_method", "http_method", "cs_method")
    status = first_log_value(payload, "status", "status_code", "response_status", "sc_status")
    request = first_log_value(payload, "request")
    # WHY: format: the server logs a request as it came, also one with blanks in its target or without a protocol.
    if (match := REQUEST_LINE_RE.fullmatch(request)) and (
        match[3] or match[1] in HTTP_METHODS or (match[1] in WEBDAV_METHODS and REQUEST_START_RE.match(match[2]))
    ):
        method = method or match[1]
        uri = uri or match[2]
    if not (uri or method.upper() in HTTP_METHODS or method in WEBDAV_METHODS or re.fullmatch(r"[1-5][0-9]{2}", status) or REQUEST_START_RE.match(request)):
        return None
    return {
        "uri": uri or request,
        "method": method,
        "status": status,
        "time": request_time(payload, json_log="json_log" in metadata),
        "remote": first_log_value(payload, "remote", "remote_addr", "client_ip", "source_ip", "src", "ip", "c_ip"),
        "user_agent": first_log_value(payload, "user_agent", "http_user_agent", "ua", "agent"),
        "referer": first_log_value(payload, "referer", "http_referer", "referrer"),
        **metadata,
    }


def request_time(payload: Mapping[str, object], *, json_log: bool) -> str:
    keys = (
        ("time", "timestamp", "@timestamp", "time_iso8601", "datetime", "ts")
        if json_log else ("time", "ts", "timestamp", "datetime", "time_iso8601", "@timestamp")
    )
    candidates = [str(payload[key]) for key in keys if payload.get(key) not in (None, "")]
    if len(candidates) > 1:
        for value in candidates:
            profile = normalize_web_log_time({"time": value})
            if profile["iso8601"] or profile.get("local_time"):
                return value
    return candidates[0] if candidates else ""


def first_log_value(payload: Mapping[str, object], *keys: str) -> str:
    for key in keys:
        value = payload.get(key)
        if value not in (None, ""):
            return str(value)
    return ""


def parse_key_value_web_log_line(line: str) -> dict[str, str] | None:
    if "=" not in line:
        return None
    try:
        parts = split_shell_words(line)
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
    return structured_request(
        pairs, key_value_log="true", raw_key_count=str(len(pairs)),
        **{"cs-uri-query": first_log_value(pairs, "query", "cs_uri_query")},
    )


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
            moment = dt.datetime.strptime(raw, "%Y-%m-%d %H:%M:%S.%f" if "." in time_value else "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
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
        except OverflowError:
            return {"raw": time_value, "iso8601": None, "parse_status": "json-iso8601-out-of-range"}
        except ValueError:
            pass
        try:
            moment = dt.datetime.strptime(time_value, "%d/%b/%Y:%H:%M:%S %z")
            return {"raw": time_value, "iso8601": moment.astimezone(dt.timezone.utc).isoformat(), "parse_status": "apache-nginx-offset"}
        except OverflowError:
            return {"raw": time_value, "iso8601": None, "parse_status": "apache-nginx-out-of-range"}
        except ValueError:
            return {"raw": time_value, "iso8601": None, "parse_status": "apache-nginx-unrecognized"}
    return {"raw": "", "iso8601": None, "parse_status": "missing"}


def web_log_timeline_sample(row: Mapping[str, str], uri: str, time_profile: Mapping[str, object]) -> dict[str, object]:
    method = row.get("cs-method") or row.get("method") or ""
    status = row.get("sc-status") or row.get("status") or ""
    source_ip = web_log_source_ip(row)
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


def web_request_risk_flags(row: Mapping[str, str], uri: str) -> list[str]:
    query = row.get("cs-uri-query") or ""
    haystack = " ".join(
        [uri, query, *(row.get(name) or "" for name in ("user_agent", "referer", "cs(User-Agent)", "cs(Referer)"))]
    )
    if "%" in haystack or "+" in haystack:
        haystack = " ".join((haystack, decode_url_for_triage(uri), decode_url_for_triage(query)))
    haystack = haystack.lower()
    return [token for token in WEB_REQUEST_SUSPICIOUS_TOKENS if token in haystack]


def web_request_suspicion_profile(row: Mapping[str, str], uri: str, *, time_profile: Mapping[str, object]) -> dict[str, object]:
    decoded_uri = decode_url_for_triage(uri)
    flags = web_request_risk_flags(row, uri)
    query_keys = extract_query_keys(uri)
    method = row.get("cs-method") or row.get("method") or ""
    status = row.get("sc-status") or row.get("status") or ""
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
        "source_ip": web_log_source_ip(row),
        "time": time_profile.get("raw"),
        "normalized_time": time_profile.get("iso8601"),
        "time_parse_status": time_profile.get("parse_status"),
        **(
            {"local_time": time_profile["local_time"], "timezone": time_profile.get("timezone")}
            if time_profile.get("local_time")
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


def correlate_web_requests_to_files(
    files_by_name: Mapping[str, Sequence[Path]], uris: Sequence[object], *, iis_uris: Collection[str] = ()
) -> dict[str, object]:
    """Evidence files whose name a request names; every match is counted, the first 50 are hashed and listed."""
    matches: list[dict[str, object]] = []
    matched_count = 0
    for name, basename_source in web_request_basename_sources(uris, iis_uris=iis_uris).items():
        for candidate in files_by_name.get(name, ()):
            matched_count += 1
            if len(matches) >= 50:
                continue
            matches.append(
                {
                    "request_basename": candidate.name,
                    "request_basename_source": basename_source["source"],
                    "request_uri_sample": basename_source["uri"],
                    "request_decoded_uri_sample": basename_source["decoded_uri"],
                    "source_path": str(candidate.resolve()),
                    "source_sha256": compute_sha256(candidate),
                    "extension": candidate.suffix.lower(),
                    "webshell_extension": candidate.suffix.lower() in WEB_SOURCE_SUFFIXES,
                }
            )
    return {
        "profile_version": "web-request-file-correlation-v1",
        "matched_source_count": matched_count,
        "matches": matches,
        "correlation_status": "matched" if matches else "no-source-match",
    }


def web_request_basename_sources(uri_samples: Sequence[object], *, iis_uris: Collection[str] = ()) -> dict[str, dict[str, str]]:
    sources: dict[str, dict[str, str]] = {}
    for value in uri_samples:
        uri = str(value)
        for path, decoded_uri in request_targets(uri, iis=uri in iis_uris):
            basename = path.rstrip("/").rsplit("/", 1)[-1].lower()
            if basename and basename not in sources:
                sources[basename] = {
                    "source": "raw" if decoded_uri == uri else "decoded",
                    "uri": uri[:500],
                    "decoded_uri": decoded_uri[:500],
                }
    return sources


WEB_LOG_FOLDERS = ("inetpub", "logfiles", "apache", "nginx", "/httpd/")
# WHY: artifact names: logrotate appends ".1" or, as Red Hat sets it, "-20240107", and may pack the result.
_LOG_ROTATION = re.compile(r"(?:[.-]\d+)*(?:\.gz)*$")


def is_web_server_log(place: str) -> bool:
    """Whether a path as :func:`place_in_evidence` gives it is that of a web server log."""
    place = place.lower().replace("\\", "/")
    name = _LOG_ROTATION.sub("", place.rsplit("/", 1)[-1])
    if not name.endswith((".log", ".txt", "access_log", "error_log", "request_log")):
        return False
    # WHY: evidence: pfirewall.log below LogFiles\Firewall has W3C fields too, but no web request, and edb*.log below the
    # DBStore\LogFiles of old Edge are transaction logs of a database.
    if any(folder in place for folder in ("logfiles/firewall/", "/dbstore/logfiles/")):
        return False
    return any(token in place for token in WEB_LOG_FOLDERS)


def web_log_source_ip(row: Mapping[str, str]) -> str:
    address = row.get("c-ip") or row.get("remote") or row.get("remote_addr") or row.get("client_ip") or row.get("source_ip") or ""
    return "" if address == "-" else address


def request_target(uri: str) -> tuple[str, str]:
    """The decoded path for file matching and the same path with its original query."""
    raw, separator, query = uri.partition("?")
    path = unquote(raw)
    return path, path + separator + query


def request_targets(uri: str, *, iis: bool) -> list[tuple[str, str]]:
    """The readings of a logged target, the likely one first."""
    raw, separator, query = uri.partition("?")
    # WHY: format: IIS writes a blank in cs-uri-stem as "+", and refuses a real "+" there unless double escaping is allowed.
    spaced = [request_target(raw.replace("+", " ") + separator + query)] if iis and "+" in raw else []
    return [*spaced, request_target(uri)]


def script_uri_name(uri: str) -> str:
    """Lower-case name of the server-side script a request asks for, or ``""``."""
    name = request_target(uri)[0].rsplit("/", 1)[-1].lower()
    return name if name[name.rfind(".") :] in WEB_SOURCE_SUFFIXES else ""


def build_web_server_log_record(
    path: Path,
    source_hash: str,
    files_by_name: Mapping[str, Sequence[Path]],
    on_request: Callable[[Mapping[str, str], str, str], None],
) -> ArtifactRecord:
    line_count = suspicious_line_count = 0
    suspicious_lines: list[str] = []
    script_uris: dict[str, str] = {}
    iis_uris: set[str] = set()
    coverage: dict[str, object] = {}

    def counted_lines() -> Iterator[str]:
        nonlocal line_count, suspicious_line_count
        for line in iter_web_log_lines(path, coverage):
            line_count += 1
            lowered = line.lower()
            if any(token in lowered for token in SUSPICIOUS_LINE_TOKENS):
                suspicious_line_count += 1
                if len(suspicious_lines) < 25:
                    suspicious_lines.append(line)
            yield line

    def observe(row: Mapping[str, str], uri: str, log_format: str) -> None:
        name = script_uri_name(uri)
        if log_format == "iis-w3c" and "+" in uri and (len(iis_uris) < 1000 or (name and name not in script_uris)):
            iis_uris.add(uri)
        if name:
            script_uris.setdefault(name, uri)
            on_request(row, uri, log_format)

    parsed_log = parse_web_server_log_lines(counted_lines(), on_request=observe)
    request_file_correlation = correlate_web_requests_to_files(
        files_by_name, [*script_uris.values(), *parsed_log["uri_samples"]], iis_uris=iis_uris
    )
    stat_result = path.stat()
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="web-server-log",
        path=str(path.resolve()),
        supported=True,
        details={
            **source_details(path, "web-server-log"),
            **coverage,
            "source_hashes": {"sha256": source_hash},
            "line_count_sampled": line_count,
            "parsed_log": parsed_log,
            "parsed_row_count": parsed_log.get("parsed_row_count", 0),
            "request_file_correlation": request_file_correlation,
            "correlated_source_count": request_file_correlation.get("matched_source_count", 0),
            "suspicious_line_count": suspicious_line_count,
            "suspicious_line_samples": suspicious_lines,
            **file_modified(path, stat_result).fields("modified_at", "timestamp"),
            "coverage_status": "server-log-partial" if coverage else "server-log-triage",
            "reportability": "triage",
            "parser_confidence": "medium",
            "validation_required": True,
            "validation_guidance": (
                "Counts cover the lines read. Requests, lines and times are samples of the first ones. "
                "Timezone handling and request-to-file correlation are required before report-grade conclusions."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "iis-apache-nginx-field-parser-required",
                "webshell-source-log-correlation-required",
            ],
        },
    )

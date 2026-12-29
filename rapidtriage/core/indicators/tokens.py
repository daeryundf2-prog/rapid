"""Acceptance, normalization and classification of indicator tokens."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from .field_policy import has_ip_context_key

# WHY: chat evidence writes a link as "<https://host|label>", so "|" ends a URL directly after "<"; elsewhere it is part of the URL.
URL_RE = re.compile(
    r"https?://\[[a-f0-9:.]+\][^\s\]\[\)\(\}\{\"'<>|]*|"
    r"https?://(?:(?:(?<=<http://)|(?<=<https://))[^\s\]\[\)\(\}\{\"'<>|]+"
    r"|(?<!<http://)(?<!<https://)[^\s\]\[\)\(\}\{\"'<>]+)",
    re.IGNORECASE,
)
# WHY: URL_RE stops at "(" and ")" so that a URL in parentheses ends before them; a pair inside the path
# (invoice(1).exe, Foo_(bar)) is part of the URL in the evidence and continues it.
URL_PAREN_TAIL_RE = re.compile(r"\([^\s\]\[\)\(\}\{\"'<>]*\)[^\s\]\[\)\(\}\{\"'<>]*")
# WHY: a chat link "<https://host/Foo_(bar)|label>" ends at "|" after its parentheses too, like URL_RE after "<".
URL_LABELLED_PAREN_TAIL_RE = re.compile(r"\([^\s\]\[\)\(\}\{\"'<>|]*\)[^\s\]\[\)\(\}\{\"'<>|]*")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")


def may_hold_indicator(text: str) -> bool:
    """False when none of the three patterns above can match ``text``."""
    # WHY: Times contain two colons. An IPv6 literal needs a double colon or at least six in this format.
    return "://" in text or "::" in text or text.count(":") >= 6 or text.count(".") >= 3 or (len(text) >= 32 and HASH_RE.search(text) is not None)


def holds_indicator(text: str) -> bool:
    """Whether one of the three patterns above occurs in ``text``."""
    return may_hold_indicator(text) and any(pattern.search(text) is not None for pattern in (URL_RE, IP_RE, HASH_RE))


# Hex blobs that are not hashes: SOCKADDR (ClientAddress/RemoteAddress),
# transport/device descriptors, WER DynamicSig/bucket ids, raw Binary/Data.
HASH_BLOB_FIELD_RE = re.compile(
    r"(?i)(address|transport|dynamicsig|bucket|blob|binary|bytes|data$|^data|identity|device|cdb|sockaddr|buffer|payload)"
)
HASH_NAMED_FIELD_RE = re.compile(r"(?i)(sha1|sha256|sha-1|sha-256|md5|imphash|hash|digest|thumbprint|checksum)")
HASH_ZERO_RUN = "0" * 8
# "Version 1.0.0.0", "ModuleVersion = '3.0.0.0'": a dotted quad after a version word.
VERSION_CONTEXT_RE = re.compile(r"(?i)(version|build|release|revision)\W{0,24}$")
# Word-bounded: "SMSvcHost 3.0.0.0" is a service name + version, not "host 3.0.0.0".
IP_CONTEXT_TEXT_RE = re.compile(r"(?i)\b(?:ip|ipv4|address|addr|host|remote|server|client|gateway|dns|src|dst)\W{0,3}$")


VERSION_FIELD_RE = re.compile(r"(version|oid|build|revision|release|link_date)", re.IGNORECASE)
NAME_LIKE_FIELD_RE = re.compile(r"(name|path|file|dir|folder|guid|uuid|hex|offset|sid|key|cursor|id$|title|label|preview|raw|data|sha|md5|hash)", re.IGNORECASE)
HASH_LABEL_RE = re.compile(r"(?i)(sha256|sha-256|sha1|sha-1|md5|imphash|hash)\s*[=:]\s*$")
EMPTY_OR_PLACEHOLDER_HASHES = frozenset(
    {
        "d41d8cd98f00b204e9800998ecf8427e",
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }
)
# XML namespace / schema URLs and printf templates are not network indicators.
NON_INDICATOR_URL_HOSTS = frozenset(
    {
        "schemas.microsoft.com",
        "schemas.openxmlformats.org",
        "schemas.xmlsoap.org",
        "www.w3.org",
        "w3.org",
        "purl.org",
        "ns.adobe.com",
        "ns.microsoft.com",
        "www.hancom.co.kr",
        "schemas.android.com",
        "xml.org",
    }
)


LOOPBACK_URL_HOSTS = frozenset({"localhost", "localhost.localdomain", "ip6-localhost"})
# WHY: "%d0%bf" (percent-encoded UTF-8) and "%u0441" (IIS %u encoding) are encoded characters, not printf conversions.
PRINTF_URL_CONVERSION_RE = re.compile(r"%(?![0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4})[sdux]")


def url_indicator_status(url: str) -> str:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            return "no-host"
        parsed.port  # noqa: B018 - raises ValueError on a malformed host:port
    except ValueError:
        # WHY: fullwidth punctuation in evidence text can fail URL parsing before the port check.
        return "malformed-netloc"
    if host in LOOPBACK_URL_HOSTS:
        return "loopback-host"
    try:
        if ipaddress.ip_address(host.strip("[]")).is_loopback:
            return "loopback-host"
    except ValueError:
        pass
    if "%" in host or "{" in url[:16] or PRINTF_URL_CONVERSION_RE.search(url):
        return "format-template"
    if host in NON_INDICATOR_URL_HOSTS:
        return "xml-namespace"
    if host in ("*", "+") or url.split("://", 1)[-1][:1] in ("*", "+"):
        # HTTP.sys URL reservations (http://+:80/, https://*:5358/): wildcard bindings.
        return "wildcard-host"
    return "accept"


def _hostname_label(label: str) -> bool:
    if label.startswith("-") or label.endswith("-"):
        return False
    return all(char.isalnum() or char in "-_" for char in label)


def domain_indicator_status(host: str) -> str:
    """``accept`` for a DNS hostname; bare IPs (an ``ip`` indicator), wildcard
    bindings and labels that are not hostname-shaped are rejected."""
    text = host.strip(".").lower()
    if not text:
        return "empty"
    if text in ("*", "+") or "*" in text or "+" in text:
        return "wildcard"
    try:
        ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        pass
    else:
        return "ip-address"
    if len(text) > 253 or "." not in text:
        return "not-hostname"
    labels = text.split(".")
    if any(not label or len(label) > 63 or not _hostname_label(label) for label in labels):
        return "not-hostname"
    if labels[-1].isdigit():
        return "not-hostname"
    return "accept"


def is_version_like_ipv4(text: str, start: int, end: int) -> bool:
    """Dotted runs longer than four groups, ``v1.2.3.4`` and path segments."""
    before = text[max(0, start - 2) : start]
    after = text[end : end + 2]
    if (len(before) == 2 and before[1] == "." and before[0].isdigit()) or (after[:1] == "." and after[1:2].isdigit()):
        return True  # part of a longer dotted sequence (10.0.19041.1)
    previous = text[start - 1] if start > 0 else ""
    # WHY: in evidence text "@" before an address is the target host of ssh/scp and of URLs with credentials
    # (root@203.0.113.50); a version after "@" (pkg@1.2.3.4) is still caught by the octet shape checks of
    # ipv4_indicator_status.
    if previous and (previous.isalnum() or previous in "-_+~"):
        return True  # app-1.0.0.30, v1.2.3.4
    following = text[end] if end < len(text) else ""
    if following and (following.isalnum() or following in "-_"):
        return True
    if previous and previous in "\\/":
        # Path segment (``...\1.15.0.1\...``); a UNC host (``\\10.0.0.5\``) is not.
        unc = start >= 2 and text[start - 2] in "\\/" and (start == 2 or text[start - 3] not in "\\/:")
        if not unc and not text[: start - 1].endswith(("://", ":/")):
            return True
    return False


def ipv4_indicator_status(text: str, start: int, end: int, field_key: str) -> str:
    """``accept``, ``private`` or a rejection reason for an IPv4 candidate token.

    Version strings are the dominant false positive (``1.0.0.30`` in paths,
    ``Version`` values, OIDs). A dotted quad needs a non-version shape: no
    version-like field, no path-segment/affix position, at least one octet
    above 9, no trailing ``.0``, and — without an IP context word in the
    field name or just before the token — no zero octet in a low-first-octet
    address. Private/loopback addresses are kept but flagged (never
    rule-matched).
    """
    value = text[start:end]
    if not valid_ipv4(value):
        return "invalid"
    parts = value.split(".")
    octets = [int(part) for part in parts]
    if any(len(part) > 1 and part.startswith("0") for part in parts):
        return "leading-zero"
    if octets[0] in (0, 255) or value.endswith(".255.255") or value == "255.255.255.255":
        return "unspecified-or-broadcast"
    if VERSION_FIELD_RE.search(field_key):
        return "version-like"
    if is_version_like_ipv4(text, start, end):
        return "version-like"
    before = text[max(0, start - 48) : start]
    if VERSION_CONTEXT_RE.search(before):
        return "version-like"  # "Version 1.0.0.0", "ModuleVersion = '1.0.0.0'"
    has_context = has_ip_context_key(field_key) or bool(IP_CONTEXT_TEXT_RE.search(before))
    if not has_context:
        if max(octets) <= 9 or octets[3] == 0:
            return "version-like"
        if 0 in octets and octets[0] < 30:
            return "version-like"
        if octets[0] <= 2 and octets[1] <= 39:
            return "oid-like"  # X.509/ASN.1 object identifiers (2.5.4.10, 1.3.36.3)
        if start == 0 and end == len(text) and NAME_LIKE_FIELD_RE.search(field_key):
            return "name-like"  # a file/directory name that happens to be a dotted quad
    address = ipaddress.ip_address(value)
    if address.is_private or address.is_loopback or address.is_link_local:
        return "private"
    return "accept"


EVENT_DATA_POINTER_PARTS: tuple[str, ...] = ("/event_data/", "/EventData/", "/fields/", "/values/")


def standalone_hash_blob_reason(pointer: str, field_key: str, token: str) -> str:
    """Why a whole-value hex token is a binary blob, not a hash ('' = hash-like)."""
    if HASH_BLOB_FIELD_RE.search(field_key) and not HASH_NAMED_FIELD_RE.search(field_key):
        return "binary-blob-field"
    if HASH_ZERO_RUN in token:
        return "binary-blob-zero-run"  # SOCKADDR / structure padding; a digest has no 8-zero run
    if any(part in pointer for part in EVENT_DATA_POINTER_PARTS) and not HASH_NAMED_FIELD_RE.search(field_key):
        return "event-data-not-hash-field"
    return ""


def classify_indicator(indicator_type: str, value: str) -> str:
    if indicator_type == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return "invalid"
        if address.is_private:
            return "private"
        if address.is_loopback:
            return "loopback"
        if address.is_reserved:
            return "reserved"
        if address.is_global:
            return "global"
        return "non-global"
    if indicator_type in {"md5", "sha1", "sha256"}:
        return "hash"
    if indicator_type == "url":
        return "network"
    if indicator_type == "domain":
        return "network"
    return "unknown"


def indicator_risk_flags(indicator_type: str, value: str) -> list[str]:
    flags: list[str] = []
    if indicator_type in {"url", "domain", "ip"}:
        flags.append("network-indicator")
    if indicator_type == "ip" and classify_indicator(indicator_type, value) == "global":
        flags.append("global-ip")
    if indicator_type == "url":
        parsed = urlparse(value)
        try:
            ipaddress.ip_address(parsed.hostname or "")
        except ValueError:
            pass
        else:
            flags.append("url-ip-host")
        if parsed.scheme == "http":
            flags.append("cleartext-url")
    if indicator_type in {"md5", "sha1", "sha256"}:
        flags.append("hash-indicator")
    return flags


def url_end(text: str, start: int, end: int) -> int:
    """End of the URL that a URL_RE match ``start:end`` starts, past each balanced pair of parentheses."""
    tail = URL_LABELLED_PAREN_TAIL_RE if start > 0 and text[start - 1] == "<" else URL_PAREN_TAIL_RE
    while match := tail.match(text, end):
        end = match.end()
    return end


def normalize_url(value: str) -> str:
    """Trim trailing punctuation and an unpaired closing parenthesis; the original case is kept (paths and
    queries are case-sensitive). :func:`indicator_compare_key` folds."""
    text = value.strip()
    while text and (text[-1] in ".,;" or (text[-1] == "]" and text.count("]") > text.count("[")) or (text[-1] == ")" and text.count(")") > text.count("("))):
        text = text[:-1]
    return text


def indicator_compare_key(indicator_type: str, value: str) -> str:
    """Scheme and host are case insensitive. Keep the letter case of credentials, path, query and fragment."""
    if indicator_type != "url":
        return value
    scheme, separator, rest = value.partition("://")
    if not separator:
        return value
    authority = re.split(r"[/#?]", rest, maxsplit=1)[0]
    user, at, host_port = authority.rpartition("@")
    # WHY: URL format (RFC 3986 6.2.2.1): "%ea" and "%EA" are one byte.
    path = re.sub(r"%[0-9A-Fa-f]{2}", lambda octet: octet[0].upper(), rest[len(authority):])
    return scheme.lower() + separator + user + at + host_port.lower() + path


def valid_ipv4(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.version == 4


def hash_type(value: str) -> str:
    length = len(value)
    if length == 32:
        return "md5"
    if length == 40:
        return "sha1"
    return "sha256"

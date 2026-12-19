"""Shared redaction of credential-like query values (and URL userinfo) in URLs emitted by parsers.

HTTP caches, upload candidates and cloud sync logs routinely contain signed or
token-bearing URLs (Discord CDN ``ex/is/hm``, SharePoint ``tempauth``, S3 / GCS
signatures, OAuth ``code`` / ``access_token``).  Rows keep the key name so an
examiner can see that a token was present, replace the value with ``[가림]`` and
carry the sha256 of the raw URL in a sibling field so the same URL can still be
matched across sources without storing the secret.
"""

from __future__ import annotations

import functools
import hashlib
import re
import urllib.parse
from typing import Any

REDACTED_VALUE = "[가림]"

# WHY: short markers only match a whole key segment (``X-Api-Key`` / ``xApiKey`` -> x, api, key) so
# evidence keys such as ``keyword``, ``monkey``, ``author`` or ``zipcode`` stay readable; long markers
# match anywhere in the joined name (``private_token``, ``sessionid``, ``client_assertion``).
SENSITIVE_QUERY_KEY_SEGMENTS = frozenset({"auth", "cred", "key", "pass", "session", "sig"})
SENSITIVE_QUERY_KEY_SUBSTRINGS = (
    "accesskey",
    "apikey",
    "assertion",
    "authkey",
    "authorization",
    "credential",
    "jwt",
    "passcode",
    "passkey",
    "passw",
    "privatekey",
    "pwd",
    "secret",
    "sessid",
    "sessionid",
    "signature",
    "tempauth",
    "token",
)
SENSITIVE_QUERY_KEY_EXACT = frozenset({"code", "ex", "hm", "is", "otp", "resourcekey", "sid", "upload_id"})

_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_KEY_SEPARATOR_RE = re.compile(r"[^a-z0-9]+")

# key=value pairs inside a query string or fragment.  Separators: ? & ; #
_PAIR_RE = re.compile(r"(?P<lead>[?&;#])(?P<key>[^=&;#?\s]+)=(?P<value>[^&;#\s]*)")


# WHY: ``scheme://user:password@host`` userinfo ends at the LAST ``@`` before the path, the way
# browsers parse it (``user:p@ss@host`` must not leak ``ss``); it may not contain ``/ ? #`` or
# whitespace, so evidence like ``https://www.google.com/maps/@37.5,127`` stays untouched.
_USERINFO_RE = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]{0,15}://)(?P<userinfo>[^/?#\s]+)@")

# Values that are credentials whatever their key is called (Slack ``url_private``
# links carry ``?t=xoxe-...``; ``t`` itself is too generic to list as a key).
_SENSITIVE_VALUE_RE = re.compile(r"xox[a-z]-", re.IGNORECASE)


@functools.lru_cache(maxsize=4096)
def is_sensitive_query_key(name: str) -> bool:
    """Return True when a query/fragment key name looks like it carries a credential."""
    decoded = _CAMEL_BOUNDARY_RE.sub("_", urllib.parse.unquote_plus(name))
    segments = [segment for segment in _KEY_SEPARATOR_RE.split(decoded.lower()) if segment]
    if not segments:
        return False
    if "_".join(segments) in SENSITIVE_QUERY_KEY_EXACT:
        return True
    if any(segment in SENSITIVE_QUERY_KEY_SEGMENTS for segment in segments):
        return True
    compact = "".join(segments)
    return any(marker in compact for marker in SENSITIVE_QUERY_KEY_SUBSTRINGS)


def redact_url(value: Any, *, placeholder: str = REDACTED_VALUE) -> Any:
    """Return ``value`` with sensitive query/fragment values and URL userinfo replaced.

    Non-strings are returned unchanged.  Strings without ``=`` or ``@`` are returned
    as-is, which keeps the helper cheap for plain paths and host names.  Works on bare
    URLs, cache keys such as ``1/0/_dk_https://a https://a https://b/x?sig=...``
    and log lines that embed URLs.  ``https://user:pass@host`` becomes
    ``https://[가림]@host`` (the user name may itself be an identifier worth keeping out
    of shared rows; the raw URL's sha256 still matches across sources).  ``placeholder``
    lets a caller keep its own output marker (cloud-collect writes ``<REDACTED>``).
    """
    if not isinstance(value, str):
        return value
    if "@" in value and "://" in value:
        value = _USERINFO_RE.sub(lambda match: f"{match.group('scheme')}{placeholder}@", value)
    if "=" not in value:
        return value

    def replace_pair(match: re.Match[str]) -> str:
        pair_value = match.group("value")
        if not pair_value or not (
            is_sensitive_query_key(match.group("key")) or _SENSITIVE_VALUE_RE.match(pair_value)
        ):
            return match.group(0)
        return f"{match.group('lead')}{match.group('key')}={placeholder}"

    return _PAIR_RE.sub(replace_pair, value)


def url_sha256(value: Any) -> str:
    if not isinstance(value, str) or not value:
        return ""
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def redact_url_fields(row: dict[str, Any], fields: tuple[str, ...] | list[str]) -> dict[str, Any]:
    """Redact ``fields`` of ``row`` in place.

    For every field whose value changed, ``<field>_sha256`` holds the sha256 of
    the raw value (UTF-8) so matching across sources still works.  Returns the row.
    """
    for field in fields:
        raw = row.get(field)
        if not isinstance(raw, str) or not raw:
            continue
        redacted = redact_url(raw)
        if redacted != raw:
            row[field] = redacted
            row[f"{field}_sha256"] = url_sha256(raw)
            row["url_tokens_redacted"] = True
    return row


def redact_text_urls(values: list[Any]) -> tuple[list[Any], bool]:
    """Redact a list of log strings; returns ``(new_list, any_changed)``."""
    changed = False
    out: list[Any] = []
    for item in values:
        new = redact_url(item)
        changed = changed or new != item
        out.append(new)
    return out, changed

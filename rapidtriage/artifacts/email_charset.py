"""Mail text and header decoding for the Korean charset labels Python's ``email`` package does not cover.

Mail clients read every EUC-KR label as Windows code page 949 (WHATWG Encoding, "euc-kr"). Python decodes
``ks_c_5601-1987`` as strict EUC-KR, which has no 뷁/똠/펲, and refuses ``windows-949``. Raw 8-bit text
without a usable label is read as UTF-8, else as CP949.
"""

from __future__ import annotations

import codecs
import re
from email import policy
from email.message import EmailMessage

from ..core.doc_text import decode_text_bytes

_CP949_LABELS = frozenset(
    {
        "euc-kr", "euckr", "x-euc-kr", "cseuckr", "korean", "iso-ir-149", "csksc56011987",
        "ks_c_5601", "ks_c_5601-1987", "ks_c_5601_1987", "ks_c_5601-1989", "ksc5601", "ksc_5601", "ks_x_1001", "ksx1001",
        "cp949", "cp-949", "x-cp949", "ms949", "uhc", "windows-949", "x-windows-949",
    }
)
_ENCODED_WORD_CHARSET_RE = re.compile(r"=\?([^?*\s]+)((?:\*[^?\s]*)?\?[bq]\?)", re.IGNORECASE)
_EXTENDED_PARAMETER_CHARSET_RE = re.compile(r"(\*\s*=\s*\"?)([A-Za-z0-9_.-]+)(?=')")
_EAST_ASIA_ZONE_RE = re.compile(r"\s+\(?(?:KST|JST)\)?\s*$", re.IGNORECASE)


def mail_codec(label: str) -> str | None:
    """Python codec name for a MIME charset label, ``None`` when no codec reads it."""
    name = label.strip().strip("\"'").lower()
    if name in _CP949_LABELS:
        return "cp949"
    try:
        return codecs.lookup(name).name
    except (LookupError, ValueError):
        return None


def decode_mail_bytes(data: bytes, label: str = "") -> str:
    codec = mail_codec(label) if label else None
    if codec not in (None, "ascii"):
        try:
            return data.decode(codec, errors="replace")
        except (LookupError, UnicodeError):
            pass  # a bytes-to-bytes codec such as "base64" named as a charset
    return decode_text_bytes(data)


def mail_part_text(part: EmailMessage) -> str:
    """Text of a ``text/*`` part, like ``get_content()`` but never lost to an unknown charset label."""
    payload = part.get_payload(decode=True)
    if not isinstance(payload, bytes):
        return ""
    return decode_mail_bytes(payload, part.get_content_charset() or "")


def repair_mail_header(name: str, value: str) -> str:
    """Raw header text with Korean charset labels renamed to ``cp949`` and raw 8-bit bytes decoded."""
    if not value.isascii():
        try:
            value = value.encode("ascii", "surrogateescape").decode("utf-8")
        except UnicodeEncodeError:
            pass  # already Unicode text
        except UnicodeDecodeError:
            try:
                value = value.encode("ascii", "surrogateescape").decode("cp949")
            except UnicodeDecodeError:
                pass
    if "=?" in value:
        value = _ENCODED_WORD_CHARSET_RE.sub(
            lambda match: f"=?cp949{match[2]}" if match[1].lower() in _CP949_LABELS else match[0], value
        )
    if "*" in value:
        value = _EXTENDED_PARAMETER_CHARSET_RE.sub(
            lambda match: f"{match[1]}cp949" if match[2].lower() in _CP949_LABELS else match[0], value
        )
    if name.lower() == "date":
        # WHY: RFC 5322 names no KST/JST zone, so Python reads such a local time as "-0000" (UTC), nine hours off.
        value = _EAST_ASIA_ZONE_RE.sub(" +0900", value)
    return value


class MailPolicy(policy.EmailPolicy):
    """``policy.default`` whose headers are read through :func:`repair_mail_header`."""

    def header_fetch_parse(self, name, value):  # type: ignore[no-untyped-def]
        return super().header_fetch_parse(name, value if hasattr(value, "name") else repair_mail_header(name, value))


MAIL_POLICY = MailPolicy(header_factory=policy.default.header_factory)

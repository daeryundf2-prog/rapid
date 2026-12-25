"""Which values of a database row are withheld: the one rule for deleted rows, in the results and in the SQLite view.

WHY: evidence: the collectors never write a stored password, token, cookie, card number or form value. A deleted row holds the
same values, and often without a column name to tell them by, so an unnamed value is judged by its form.
"""

from __future__ import annotations

import mimetypes
import re
from collections.abc import Iterable, Mapping, Sequence

from .url_redaction import REDACTED_VALUE, is_sensitive_query_key, redact_url

_SECRET_TABLE = re.compile(
    r"cookie|login|passw|credential|token|secret|credit|card|iban|cvc|session|encrypt|autofill|form_?hist|webappsstore|itemtable|"
    r"local_?storage|setting|preference|prefs|config",
    re.IGNORECASE,
)
_KEY_COLUMNS = frozenset({"key", "name", "fieldname", "setting", "data_key", "entry_key"})
_VALUE_COLUMNS = frozenset({"value", "data", "data_value", "val"})
_DIGITS = re.compile(r"(?:\d[ -]?){12,18}\d\Z")
_ADDRESS = re.compile(r"[a-z][a-z0-9+.-]*:|[A-Za-z]:\\|\\\\|/", re.IGNORECASE)
_MAIL = re.compile(r"[^@\s]+@[^@\s]+\.[A-Za-z]+\Z")
_RESIDENT_NUMBER = re.compile(r"\d{6}-?[1-8]\d{6}\Z")
_TOKEN_LENGTH = 20
_PASSWORD_LENGTH = 5
"""Shorter words of a login are names such as ``file`` or ``root`` more often than passwords."""
_DIGEST = re.compile(r"[0-9a-f]{32}(?:[0-9a-f]{8}|[0-9a-f]{32})?\Z")
_DIGEST_COLUMN = re.compile(r"checksum|md5|sha\d", re.IGNORECASE)


def _is_card_number(text: str) -> bool:
    """13 to 19 digits with a valid check digit (ISO/IEC 7812), other than a time counted from 1601 or 1970."""
    if not _DIGITS.match(text):
        return False
    digits = [int(character) for character in text if character.isdigit()]
    if digits[0] not in (2, 3, 4, 5, 6, 9):
        return False
    doubled = (sum(divmod(digit * 2, 10)) for digit in digits[-2::-2])
    return (sum(digits[-1::-2]) + sum(doubled)) % 10 == 0


def _is_word(text: str) -> bool:
    """One ASCII word that is no address, path, file name or mail address: a name, an identifier or a password."""
    if not text or not text.isascii() or any(character.isspace() for character in text) or "/" in text:
        return False
    return not (_ADDRESS.match(text) or _MAIL.match(text) or mimetypes.guess_type(text)[0] is not None)


def looks_secret(text: str) -> bool:
    """Whether ``text`` has the form of a card number, a resident number or a long token."""
    text = text.strip()
    if _is_card_number(text) or _RESIDENT_NUMBER.match(text):
        return True
    kinds = sum((any(map(str.islower, text)), any(map(str.isupper, text)), any(map(str.isdigit, text)), any(not c.isalnum() for c in text)))
    return len(text) >= _TOKEN_LENGTH and kinds >= 2 and _is_word(text)


def _is_login(values: Iterable[object]) -> bool:
    """Whether a row has the form of a stored login: a user name and a password, alone or with the address they are for."""
    texts = [value.strip() for value in values if isinstance(value, str) and value.strip()]
    words = {text.casefold() for text in texts if _is_word(text) or _MAIL.match(text)}
    addressed = any(_ADDRESS.match(text) or _MAIL.match(text) for text in texts)
    prose = any(not text.isascii() or any(map(str.isspace, text)) for text in texts)
    return len(words) >= 2 and (addressed or not prose)


def shown_row_values(values: Mapping[str, object], *, named: bool, tables: Sequence[str], columns: Sequence[str]) -> dict[str, object]:
    """``values`` of a deleted row as they may be shown. ``columns``: those of ``tables[0]``, in the order of the values. ``named``: the
    row is of that table; else the columns are a guess, which can only withhold more."""
    login = not named and _is_login(values.values())
    return {name: _shown(value, column, tables, columns, named=named, login=login) for (name, value), column in zip(values.items(), columns)}


def _shown(value: object, column: str, tables: Sequence[str], columns: Sequence[str], *, named: bool, login: bool) -> object:
    if value is None:
        return None
    in_pairs = column.casefold() in _VALUE_COLUMNS and not _KEY_COLUMNS.isdisjoint(name.casefold() for name in columns)
    if in_pairs or is_sensitive_query_key(column) or any(map(_SECRET_TABLE.search, tables)):
        return REDACTED_VALUE
    if named or isinstance(value, float) or (_DIGEST.match(str(value)) and _DIGEST_COLUMN.search(column)):
        return redact_url(value)
    if isinstance(value, int):
        return REDACTED_VALUE if _is_card_number(str(value)) else value
    if isinstance(value, bytes) or looks_secret(str(value)):
        return REDACTED_VALUE
    text = str(value).strip()
    return REDACTED_VALUE if login and len(text) >= _PASSWORD_LENGTH and _is_word(text) else redact_url(value)

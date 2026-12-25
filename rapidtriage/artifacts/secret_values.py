"""Which values of a database row are withheld: the one rule for deleted rows, in the results and in the SQLite view.

WHY: evidence: the collectors never write a stored password, token, cookie, card number or form value. A deleted row holds the
same values, and often without a column name to tell them by, so an unnamed value is judged by its form.
"""

from __future__ import annotations

import mimetypes
import re
from collections.abc import Mapping, Sequence

from .url_redaction import REDACTED_VALUE, is_sensitive_query_key, redact_url
from .windows.browser.form_values import personal_value_reason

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


def looks_secret(text: str) -> bool:
    """Whether ``text`` has the form of a card number, a token or a password."""
    text = text.strip()
    if _is_card_number(text) or personal_value_reason(text):
        return True
    if any(character.isspace() for character in text) or not text.isascii():
        return False
    if _ADDRESS.match(text) or mimetypes.guess_type(text)[0] is not None or _MAIL.match(text):
        return False
    kinds = sum((any(map(str.islower, text)), any(map(str.isupper, text)), any(map(str.isdigit, text)), any(not c.isalnum() for c in text)))
    letters_and_digits = any(map(str.isalpha, text)) and any(map(str.isdigit, text))
    return len(text) >= 6 and (letters_and_digits or kinds >= 3 or (len(text) >= 20 and kinds >= 2))


def shown_row_values(values: Mapping[str, object], *, named: bool, tables: Sequence[str], columns: Sequence[str]) -> dict[str, object]:
    """``values`` of a deleted row as they may be shown. ``columns``: those of ``tables[0]``, in the order of the values. ``named``: the
    row is of that table; else the columns are a guess, which can only withhold more."""
    return {name: _shown(value, column, tables, columns, named=named) for (name, value), column in zip(values.items(), columns)}


def _shown(value: object, column: str, tables: Sequence[str], columns: Sequence[str], *, named: bool) -> object:
    if value is None:
        return None
    in_pairs = column.casefold() in _VALUE_COLUMNS and not _KEY_COLUMNS.isdisjoint(name.casefold() for name in columns)
    if in_pairs or is_sensitive_query_key(column) or any(map(_SECRET_TABLE.search, tables)):
        return REDACTED_VALUE
    if named or isinstance(value, float) or (_DIGEST.match(str(value)) and _DIGEST_COLUMN.search(column)):
        return redact_url(value)
    secret = _is_card_number(str(value)) if isinstance(value, int) else isinstance(value, bytes) or looks_secret(str(value))
    return REDACTED_VALUE if secret else redact_url(value)

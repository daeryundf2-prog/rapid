"""Formula guard for CSV cells a spreadsheet may open.

Kept free of optional dependencies so collectors and CLI exports that write CSV can import it
without the ``openpyxl`` extra that the XLSX export needs.
"""

from __future__ import annotations

import re
import unicodedata

# WHY: re.ASCII matches the console's JS \d (csv.ts) so evidence text such as "-٣" (non-ASCII digits) gets the same formula-guard prefix in both CSV exports.
_PURE_NEGATIVE_NUMBER = re.compile(r"-\d+(?:\.\d+)?", re.ASCII)


def spreadsheet_csv_cell(value: object) -> object:
    """``value`` for a CSV field that Excel may open: text Excel would run as a formula gets a leading ``'``.

    Same rule as the console's selection CSV (``frontend/src/features/review/csv.ts`` ``csvCell``):
    text starting with a tab or CR, or with ``= + - @`` after any leading whitespace or
    invisible control/format characters, is prefixed unless it is a plain negative number.
    Non-text values (numbers, ``None``) pass through unchanged.
    """
    if not isinstance(value, str):
        return value
    if value.startswith(("\t", "\r")):
        return f"'{value}"
    start = 0
    while start < len(value) and (value[start].isspace() or unicodedata.category(value[start]) in {"Cc", "Cf"}):
        start += 1
    if value[start : start + 1] in {"=", "+", "-", "@"} and not _PURE_NEGATIVE_NUMBER.fullmatch(value):
        return f"'{value}"
    return value

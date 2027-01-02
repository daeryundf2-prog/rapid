"""The case ID a person gave, next to the normalized one the case database stores.

"CASE#1" and "CASE 1" are both stored as "CASE-1". Every new case keeps the ID it was given in ``schema_info``,
so an import under another ID is not filed into it.
"""

from __future__ import annotations

import sqlite3

from .base import CaseDatabaseError, normalize_identifier

_GIVEN_KEY = "given_case_id:"


def lookup_case_id(connection: sqlite3.Connection, given: str) -> str:
    """Resolve a case already in the database, including a spaced spelling of a canonical ID."""
    return stored_case_id(connection, given, allow_spaces=True)


def stored_case_id(connection: sqlite3.Connection, given: str, name: str | None = None, *, allow_spaces: bool = False) -> str:
    """The ID of the case ``given`` means, made or not; refused when another ID was given for the case stored under it.

    ``name``: the case name that came with ``given``, if any."""
    given = given.strip()
    normalized = normalize_identifier(given, fallback="case")
    if given == normalized and not name:
        return normalized
    case = connection.execute("SELECT name FROM case_record WHERE case_id = ?", (normalized,)).fetchone()
    if case is None:
        return normalized
    recorded = connection.execute("SELECT value FROM schema_info WHERE key = ?", (f"{_GIVEN_KEY}{normalized}",)).fetchone()
    same_name = bool(name) and name.strip() == case[0]
    # WHY: provenance: joining the runs of "2026/1" and "2026-1" would mix the evidence of two cases. The stored ID is what
    # the case list shows, so it means this case unless another name comes with it (as in the case catalog). A case of an
    # earlier version has no record of the ID it was given; its name tells whether another spelling of the ID means it.
    if recorded is None:
        known_as, accepted = normalized, given == normalized or same_name
    else:
        known_as = str(recorded[0])
        accepted = given == known_as or (given == normalized and (not name or same_name))
    if allow_spaces and known_as == normalized and "-".join(given.split()) == normalized:
        return normalized
    if not accepted:
        raise CaseDatabaseError(
            f"사건 번호 '{given}'는 이미 있는 사건 '{known_as}'({case[0]})와 같은 번호 '{normalized}'로 저장됩니다. "
            f"같은 사건이면 '{known_as}'로 쓰고, 다른 사건이면 구분되는 번호를 쓰세요."
        )
    return normalized


def record_given_case_id(connection: sqlite3.Connection, case_id: str, given: str) -> None:
    """Note that the new case ``case_id`` was given as ``given``."""
    connection.execute("INSERT OR REPLACE INTO schema_info (key, value) VALUES (?, ?)", (f"{_GIVEN_KEY}{case_id}", given.strip()))

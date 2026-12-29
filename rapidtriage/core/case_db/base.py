"""Case DB error types and record model."""

from __future__ import annotations

import datetime as dt
import sqlite3
from dataclasses import dataclass


class CaseDatabaseError(ValueError):
    """Raised when a case database operation is invalid."""


class CaseDatabaseBusy(sqlite3.OperationalError):
    """Another writer, such as the import of a run, held the case database longer than a write waits."""


@dataclass(frozen=True)
class CaseRecord:
    case_id: str
    name: str
    description: str
    examiner: str
    organization: str
    case_root: str
    citation_prefix: str
    status: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, object]:
        return {
            "case_id": self.case_id,
            "name": self.name,
            "description": self.description,
            "examiner": self.examiner,
            "organization": self.organization,
            "case_root": self.case_root,
            "citation_prefix": self.citation_prefix,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


def case_record_from_row(row: sqlite3.Row) -> CaseRecord:
    return CaseRecord(
        case_id=str(row["case_id"]),
        name=str(row["name"]),
        description=str(row["description"]),
        examiner=str(row["examiner"]),
        organization=str(row["organization"]),
        case_root=str(row["case_root"]),
        citation_prefix=str(row["citation_prefix"]),
        status=str(row["status"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
    )


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def normalize_identifier(value: str, *, fallback: str) -> str:
    normalized = "".join(ch if ch.isalnum() or ch in ("-", "_") else "-" for ch in value.strip())
    normalized = "-".join(part for part in normalized.split("-") if part)
    return normalized or fallback


def default_citation_prefix(case_id: str) -> str:
    normalized = normalize_identifier(case_id.upper(), fallback="CASE")
    return normalized[:40]


def available_citation_prefix(connection: sqlite3.Connection, base: str) -> str:
    """Allocate a distinct prefix inside the case creation transaction."""
    candidate = base
    index = 2
    while connection.execute("SELECT 1 FROM case_record WHERE citation_prefix = ?", (candidate,)).fetchone():
        candidate = f"{base}-{index}"
        index += 1
    return candidate

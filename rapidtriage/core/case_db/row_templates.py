"""The values that all rows of an artifact type share, kept with the import that read them.

An output stores such a value once per type, and an artifact row of the case DB holds the rest. What is shared depends on the
other rows: one corrected row moves values of every other row in or out of it. So two rows can be compared only when both are
put together again, and a resumed run writes the outputs anew before its rows are imported.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import zlib
from collections.abc import Collection, Mapping
from pathlib import Path

from ..artifact_profiles import (
    ENVELOPE_KEY,
    PROFILE_REF_KEY,
    PROFILES_PAYLOAD_KEY,
    expand_profile,
    read_artifact_output_head,
)
from ..evidence_text import json_text
from .base import CaseDatabaseError
from .helpers import SHARED_DETAILS_KEY, stable_payload_sha256
from .schema import (
    ARTIFACT_DATA_LOCATOR_KEY,
    artifact_data_select_sql,
    artifact_row_data_json,
    has_table,
)

logger = logging.getLogger(__name__)

ROW_TEMPLATE_TABLE = "artifact_row_template"
ROW_TEMPLATE_TABLE_SQL = (
    f"CREATE TABLE IF NOT EXISTS {ROW_TEMPLATE_TABLE} (evidence_source_id INTEGER NOT NULL, output_name TEXT NOT NULL, "
    "artifact_type TEXT NOT NULL, template BLOB NOT NULL, PRIMARY KEY (evidence_source_id, output_name, artifact_type))"
)
TemplateKey = tuple[int, str, str]
"""Import, output name and artifact type."""


def keep_row_templates(connection: sqlite3.Connection, source_id: int, outputs: Mapping[str, object]) -> None:
    """Keep the shared values of every artifact type of an import, as far as ``outputs`` still hold them.

    WHY: evidence: the import recorded the digest of each whole row, so one row per type proves that the values are those it was made with."""
    connection.execute(ROW_TEMPLATE_TABLE_SQL)
    output = f"json_extract(data_json, '$.{ARTIFACT_DATA_LOCATOR_KEY}.output_name')"
    kept = {(str(row[0]), str(row[1])) for row in connection.execute(f"SELECT output_name, artifact_type FROM {ROW_TEMPLATE_TABLE} WHERE evidence_source_id = ?", (source_id,))}
    types = connection.execute(
        f"SELECT DISTINCT {output}, artifact_type FROM artifact WHERE evidence_source_id = ? AND {output} IS NOT NULL", (source_id,)
    ).fetchall()
    profiles: dict[str, Mapping[str, object]] = {}
    for name, artifact_type in types:
        if name not in profiles:
            profiles[name] = _profiles(outputs.get(name))
        profile = profiles[name].get(artifact_type)
        if (name, artifact_type) in kept or not isinstance(profile, Mapping):
            continue
        rows = connection.execute(
            f"SELECT {artifact_data_select_sql(connection)} FROM artifact WHERE evidence_source_id = ? AND {output} = ? AND artifact_type = ? ORDER BY id",
            (source_id, name, artifact_type),
        )
        stored = next((data for row in rows if PROFILE_REF_KEY in (data := json.loads(artifact_row_data_json(row)))), None)
        if stored is not None and _is_proven(stored, profile):
            shared = json_text(profile.get("details") or {})
            connection.execute(f"INSERT INTO {ROW_TEMPLATE_TABLE} VALUES (?, ?, ?, ?)", (source_id, name, artifact_type, zlib.compress(shared.encode("utf-8"))))


def _profiles(output: object) -> Mapping[str, object]:
    try:
        found = read_artifact_output_head(Path(str(output))).get(PROFILES_PAYLOAD_KEY) if output else None
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, Mapping) else {}


def _is_proven(stored: dict[str, object], profile: Mapping[str, object]) -> bool:
    """Whether the row with the shared values of ``profile`` is the one the import recorded the digest of."""
    digest = stored.pop("indexed_row_sha256", None)
    for name in (ARTIFACT_DATA_LOCATOR_KEY, SHARED_DETAILS_KEY):
        stored.pop(name, None)
    shared = {key: profile[key] for key in ("details", ENVELOPE_KEY) if key in profile}
    return digest == stable_payload_sha256(expand_profile(stored, {str(stored[PROFILE_REF_KEY]): shared}, copy_templates=False))


def keep_templates_before_resume(database: Path, artifacts_dir: Path) -> None:
    """Keep the shared values of the imports in a run's case DB before the resumed run writes its outputs anew.

    WHY: provenance: earlier versions did not keep them, and afterwards nothing holds them any more."""
    from .database import CaseDatabase

    if not database.is_file():
        return
    prefix = "rapidtriage-artifacts-"
    outputs = {f"artifacts_{path.stem.removeprefix(prefix)}": path for path in artifacts_dir.glob(f"{prefix}*.json")}
    try:
        with CaseDatabase(database).connect() as connection:
            for (source_id,) in connection.execute("SELECT id FROM evidence_source WHERE adapter_name = 'run-output-import' ORDER BY id").fetchall():
                keep_row_templates(connection, int(source_id), outputs)
    except (sqlite3.Error, CaseDatabaseError, OSError, ValueError, zlib.error) as exc:
        # WHY: evidence: without them fewer marks go along, and the ones left are listed for the examiner.
        logger.warning("could not keep the shared row values of the earlier results: %s", exc)


def row_templates(connection: sqlite3.Connection, source_ids: Collection[int]) -> dict[TemplateKey, Mapping[str, object]]:
    """The ``details`` that all rows of a type share, of each output and artifact type of these imports as far as they are known."""
    if not has_table(connection, ROW_TEMPLATE_TABLE):
        return {}
    rows = connection.execute(
        f"SELECT evidence_source_id, output_name, artifact_type, template FROM {ROW_TEMPLATE_TABLE} "
        "WHERE evidence_source_id IN (SELECT value FROM json_each(?))", (json.dumps([*source_ids]),)
    )
    return {(int(row[0]), str(row[1]), str(row[2])): json.loads(zlib.decompress(row[3])) for row in rows}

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
from collections.abc import Mapping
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
TemplateKey = tuple[int, str, str]
"""Import, output name and artifact type."""


def keep_row_templates(connection: sqlite3.Connection, source_id: int, outputs: Mapping[str, object]) -> None:
    """Keep the shared values of every artifact type of an import, as far as ``outputs`` still hold them.

    WHY: evidence: the import recorded the digest of each whole row, so one row per type proves that the values are those it was made with."""
    connection.execute(
        f"CREATE TABLE IF NOT EXISTS {ROW_TEMPLATE_TABLE} (evidence_source_id INTEGER NOT NULL, output_name TEXT NOT NULL, "
        "artifact_type TEXT NOT NULL, template BLOB NOT NULL, PRIMARY KEY (evidence_source_id, output_name, artifact_type))"
    )
    output = f"json_extract(data_json, '$.{ARTIFACT_DATA_LOCATOR_KEY}.output_name')"
    kept = {(str(row[0]), str(row[1])) for row in connection.execute(f"SELECT output_name, artifact_type FROM {ROW_TEMPLATE_TABLE} WHERE evidence_source_id = ?", (source_id,))}
    first = connection.execute(
        f"SELECT {output}, artifact_type, MIN(id) FROM artifact WHERE evidence_source_id = ? AND {output} IS NOT NULL GROUP BY 1, 2", (source_id,)
    ).fetchall()
    profiles: dict[str, Mapping[str, object]] = {}
    for name, artifact_type, row_id in first:
        if (name, artifact_type) in kept:
            continue
        if name not in profiles:
            profiles[name] = _profiles(outputs.get(name))
        row = connection.execute(f"SELECT {artifact_data_select_sql(connection)} FROM artifact WHERE id = ?", (row_id,)).fetchone()
        template = _proven_template(json.loads(artifact_row_data_json(row)), profiles[name])
        if template is not None:
            connection.execute(
                f"INSERT INTO {ROW_TEMPLATE_TABLE} VALUES (?, ?, ?, ?)", (source_id, name, artifact_type, zlib.compress(json_text(template).encode("utf-8")))
            )


def _profiles(output: object) -> Mapping[str, object]:
    try:
        found = read_artifact_output_head(Path(str(output))).get(PROFILES_PAYLOAD_KEY) if output else None
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, Mapping) else {}


def _proven_template(stored: dict[str, object], profiles: Mapping[str, object]) -> dict[str, object] | None:
    stored.pop(ARTIFACT_DATA_LOCATOR_KEY, None)
    stored.pop(SHARED_DETAILS_KEY, None)
    digest = stored.pop("indexed_row_sha256", None)
    if PROFILE_REF_KEY not in stored:
        return {}
    profile = profiles.get(str(stored[PROFILE_REF_KEY]))
    if digest is None or not isinstance(profile, Mapping):
        return None
    template = {key: profile[key] for key in ("details", ENVELOPE_KEY) if key in profile}
    whole = expand_profile(stored, {str(stored[PROFILE_REF_KEY]): template}, copy_templates=False)
    return template if stable_payload_sha256(whole) == digest else None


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


def row_templates(connection: sqlite3.Connection, previous: int, current: int) -> dict[TemplateKey, Mapping[str, object]]:
    """The shared ``details`` of each output and artifact type that both imports have them for."""
    if not has_table(connection, ROW_TEMPLATE_TABLE):
        return {}
    rows = connection.execute(
        f"SELECT evidence_source_id, output_name, artifact_type, template FROM {ROW_TEMPLATE_TABLE} WHERE evidence_source_id IN (?, ?)", (previous, current)
    ).fetchall()
    held = {(int(row[0]), str(row[1]), str(row[2])) for row in rows}
    return {
        (int(source), str(output), str(artifact_type)): json.loads(zlib.decompress(template)).get("details") or {}
        for source, output, artifact_type, template in rows
        if (previous, output, artifact_type) in held and (current, output, artifact_type) in held
    }

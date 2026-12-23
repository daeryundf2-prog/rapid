"""Which imported acquisition (``evidence_source``) a run summary's rows came from.

One case DB can hold several imports (two acquisitions of one case, or a run
imported again into its own index). Index readers must answer for the run the
caller asked about, so every ``run.imported`` audit event records the
``evidence_source`` id it created and the run output files it read. A summary
is attributed to a source only when the output files they share are the same
paths, compared as the run recorded them (its folder may have been moved
since); DBs written before this record can only be attributed when they hold a
single source of the same evidence root.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping

from ..run_summary_file import recorded_outputs

RUN_IMPORTED_ACTION = "run.imported"

# Not row sources: the index itself and the summary that names it.
_IDENTITY_EXCLUDED_OUTPUTS = frozenset({"case_db", "summary"})


def run_output_identity(outputs: Mapping[str, object]) -> dict[str, str]:
    return {
        str(key): str(value)
        for key, value in outputs.items()
        if str(key) not in _IDENTITY_EXCLUDED_OUTPUTS and value not in (None, "")
    }


def run_import_attribution(evidence_source_id: int, outputs: Mapping[str, object]) -> dict[str, object]:
    """Audit params that bind an import to the run outputs it read."""
    return {"evidence_source_id": evidence_source_id, "run_outputs": run_output_identity(outputs)}


def _source_roots(summary: Mapping[str, object]) -> tuple[str, str]:
    source = summary.get("source")
    payload = source if isinstance(source, Mapping) else {}
    root = str(summary.get("root") or "")
    return str(payload.get("source_path") or root), str(payload.get("analysis_root") or root)


def attributed_evidence_source_id(connection: sqlite3.Connection, summary: Mapping[str, object]) -> int | None:
    """The ``evidence_source`` id holding ``summary``'s rows, or ``None`` when unprovable."""
    wanted = run_output_identity(recorded_outputs(summary))
    recorded: dict[int, dict[str, str]] = {}
    for (params_json,) in connection.execute(
        "SELECT params_json FROM audit_event WHERE action = ?", (RUN_IMPORTED_ACTION,)
    ):
        try:
            params = json.loads(params_json or "{}")
        except json.JSONDecodeError:
            continue
        if not isinstance(params, Mapping):
            continue
        source_id = params.get("evidence_source_id")
        run_outputs = params.get("run_outputs")
        if isinstance(source_id, int) and isinstance(run_outputs, Mapping):
            recorded[source_id] = {str(key): str(value) for key, value in run_outputs.items()}
    matching = [
        source_id
        for source_id, run_outputs in recorded.items()
        if (shared := run_outputs.keys() & wanted.keys())
        and all(run_outputs[key] == wanted[key] for key in shared)
    ]
    if matching:
        # The same output files imported twice: the latest import reflects them.
        return max(matching)
    sources = connection.execute("SELECT id, original_path, staged_path FROM evidence_source").fetchall()
    if len(sources) != 1:
        return None
    source_id, original_path, staged_path = (sources[0][0], sources[0][1], sources[0][2])
    if int(source_id) in recorded:
        return None
    if (str(original_path), str(staged_path)) != _source_roots(summary):
        return None
    return int(source_id)

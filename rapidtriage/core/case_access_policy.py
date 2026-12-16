"""Load a bounded, administrator-owned workspace case permission matrix."""

from __future__ import annotations

import json
from pathlib import Path

CASE_ACCESS_ENV = "RAPIDTRIAGE_CASE_ACCESS_FILE"
_MAX_POLICY_BYTES = 1024 * 1024


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key in case access file")
        result[key] = value
    return result


def load_case_access_policy(path: Path) -> dict[str, dict[str, frozenset[str]]]:
    if not path.is_file():
        raise ValueError("case access file is not a regular file")
    with path.open("rb") as handle:
        raw = handle.read(_MAX_POLICY_BYTES + 1)
    if len(raw) > _MAX_POLICY_BYTES:
        raise ValueError("case access file exceeds its size limit")
    data = json.loads(raw, object_pairs_hook=_unique_object)
    if not isinstance(data, dict) or set(data) != {"cases"} or not isinstance(data["cases"], dict):
        raise ValueError("expected a cases object")
    result: dict[str, dict[str, frozenset[str]]] = {}
    for case_id, actors in data["cases"].items():
        if not case_id or not isinstance(actors, dict):
            raise ValueError("invalid case grant")
        grants: dict[str, frozenset[str]] = {}
        for name, permissions in actors.items():
            if not name or not isinstance(permissions, list) or any(
                not isinstance(item, str) or item not in ("read", "export") for item in permissions
            ):
                raise ValueError("invalid actor grant")
            values = frozenset(permissions)
            if "export" in values and "read" not in values:
                raise ValueError("export requires read")
            grants[name] = values
        result[case_id] = grants
    return result

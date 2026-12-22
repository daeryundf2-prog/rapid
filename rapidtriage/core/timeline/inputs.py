"""Timeline input payloads."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path


class TimelineError(ValueError):
    """Raised when timeline inputs are missing or invalid."""


def normalize_input_paths(paths: Sequence[Path] | None) -> list[Path]:
    normalized: list[Path] = []
    seen: set[str] = set()
    for raw_path in paths or ():
        resolved = Path(raw_path).expanduser().resolve()
        key = str(resolved)
        if key in seen:
            continue
        seen.add(key)
        normalized.append(resolved)
    return normalized


def load_input_payload(
    path: Path,
    *,
    expected_command: str,
    input_payloads: Mapping[str, Mapping[str, object]] | None = None,
) -> Mapping[str, object]:
    if input_payloads:
        override = input_payloads.get(str(path.expanduser().resolve()))
        if override is not None:
            return validate_input_payload(override, path, expected_command=expected_command)
    if not path.is_file():
        raise TimelineError(f"timeline input does not exist: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise TimelineError(f"timeline input is not valid JSON: {path}") from exc
    return validate_input_payload(payload, path, expected_command=expected_command)


def validate_input_payload(
    payload: object,
    path: Path,
    *,
    expected_command: str,
) -> Mapping[str, object]:
    if not isinstance(payload, Mapping):
        raise TimelineError(f"timeline input must be a JSON object: {path}")
    if payload.get("command") != expected_command:
        actual = payload.get("command")
        raise TimelineError(f"timeline input {path} must have command={expected_command!r} (got {actual!r})")
    return payload

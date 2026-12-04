from __future__ import annotations

import csv
import json
from collections.abc import Iterable, Mapping
from contextlib import nullcontext
from pathlib import Path
from typing import TextIO

from .detect import (
    detect_artifact_type,
)
from .helpers import (
    normalize_keys,
)


def load_rows(path: Path, *, stream: TextIO | None = None) -> list[Mapping[str, object]]:
    return _load_rows(path, path.suffix.lower(), stream)


def load_csv_rows(path: Path) -> list[Mapping[str, object]]:
    return _load_rows(path, ".csv")


def load_jsonl_rows(path: Path) -> list[Mapping[str, object]]:
    return _load_rows(path, ".jsonl")


def load_json_rows(path: Path) -> list[Mapping[str, object]]:
    return _load_rows(path, ".json")


def _load_rows(path: Path, suffix: str, stream: TextIO | None = None) -> list[Mapping[str, object]]:
    try:
        source = nullcontext(stream) if stream is not None else path.open(
            "r", encoding="utf-8-sig", errors="replace", newline="" if suffix == ".csv" else None,
        )
        with source as handle:
            if suffix == ".csv":
                return [dict(row) for row in csv.DictReader(handle) if any((value or "").strip() for value in row.values())]
            if suffix not in {".jsonl", ".ndjson"}:
                return list(extract_mapping_rows(json.load(handle)))
            rows: list[Mapping[str, object]] = []
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(value, Mapping):
                    rows.append(flatten_mapping(value))
            return rows
    except OSError:
        if stream is not None:
            # WHY: The collector needs the snapshot read error to report unreadable evidence.
            raise
        return []
    except (csv.Error, json.JSONDecodeError):
        return []


def extract_mapping_rows(value: object) -> Iterable[Mapping[str, object]]:
    if isinstance(value, Mapping):
        if looks_like_row(value):
            yield flatten_mapping(value)
        for child in value.values():
            if isinstance(child, (list, tuple)):
                for item in child:
                    if isinstance(item, Mapping):
                        yield flatten_mapping(item)
            elif isinstance(child, Mapping):
                yield from extract_mapping_rows(child)
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, Mapping):
                yield flatten_mapping(item)


def flatten_mapping(value: Mapping[str, object], *, prefix: str = "") -> dict[str, object]:
    flattened: dict[str, object] = {}
    for key, item in value.items():
        joined = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(item, Mapping):
            flattened.update(flatten_mapping(item, prefix=joined))
        elif isinstance(item, (list, tuple)):
            flattened[joined] = json.dumps(item, ensure_ascii=False, default=str)
        else:
            flattened[joined] = item
    return flattened


def looks_like_row(value: Mapping[str, object]) -> bool:
    normalized = normalize_keys(value)
    return bool(detect_artifact_type(normalized, Path("")))

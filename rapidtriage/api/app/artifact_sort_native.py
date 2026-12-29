"""Read bounded batches of projected sort keys from rapidcore_native."""

from __future__ import annotations

import json
from array import array
from collections.abc import Mapping

from . import artifact_sort as reference
from .jsonl_records import expand_row, parse_record_line


class _UnsupportedProfile(Exception):
    """The native projection cannot represent this profile. Use the reference."""


def _describe(value: object) -> object:
    if value is None:
        return "null"
    if type(value) is bool:
        return {"bool": value}
    if type(value) is int:
        return {"int": str(value)}
    if type(value) is float:
        return {"float": repr(value)}
    if type(value) is str:
        # Avoid copying unbounded template text into each result in a batch.
        if len(value) > 4096:
            raise _UnsupportedProfile
        return {"str": value}
    if isinstance(value, (dict, list)):
        return "container"
    raise _UnsupportedProfile


def _templates(node, slots):
    details = node.get("details")
    if not isinstance(details, Mapping):
        return None
    return {slot: _describe(details[name]) for name, slot in slots.items() if name in details}


def _projection(profiles, key):
    times = reference.value_names(key) if reference.is_time_key(key) else ()
    names = [*times, *(f"{name}_100ns" for name in times)] if times else [key[len(reference.DETAILS_PREFIX):]]
    slots = {name: index for index, name in enumerate(names)}
    projected = slots.copy()
    table = {}
    for ref, profile in (profiles or {}).items():
        if not isinstance(ref, str) or not isinstance(profile, Mapping):
            continue
        codes = {}
        code_lists = profile.get("codes")
        if isinstance(code_lists, Mapping):
            for name, values in code_lists.items():
                if not isinstance(name, str) or not isinstance(values, list):
                    continue
                if name not in slots:
                    slots[name] = len(names)
                    names.append(name)
                codes[slots[name]] = {
                    "length": len(values),
                    "values": [_describe(v) for v in values] if name in projected else None,
                }
        contexts = profile.get("contexts")
        table[ref] = {
            "details": _templates(profile, projected),
            "codes": codes,
            "contexts": {
                path: {"details": _templates(context, projected)}
                for path, context in contexts.items()
                if isinstance(path, str) and isinstance(context, Mapping)
            } if isinstance(contexts, Mapping) else {},
        }
    return names, len(times), json.dumps(table)


def scan(native, records_path, key, profiles, mode, progress, record_limit):
    """Build the same collector as the reference, with one fstat and a single file handle."""
    max_records = reference.sort_max_records()
    # Include one extra row when the reference would raise too_many_records.
    count = min(max_records + 1, (1 << 64) - 1)
    if record_limit is not None:
        count = min(count, max(record_limit, 0))
    try:
        names, time_keys, table = _projection(profiles, key)
        scanner = native.SortKeyScan(records_path, names, time_keys, table, count)
    except (_UnsupportedProfile, UnicodeError, ValueError):
        # E.g. an unpaired surrogate in a template or a key. Python owns its semantics.
        return None

    collector = reference.SortKeyCollector(mode)
    offsets = array("q")
    invalid = array("q")
    if progress is not None:
        progress.bytes_read = 0
    while True:
        done, position, rows = scanner.next_batch()
        if progress is not None:
            progress.bytes_read = position
        for offset, line_number, value in rows:
            index = len(offsets)
            if index >= max_records:
                raise reference.too_many_records(index + 1, max_records)
            offsets.append(offset)
            if isinstance(value, bytes):
                row = parse_record_line(value, path=records_path, line_number=line_number)
                if row is None:
                    invalid.append(index)
                    collector.add_missing(index)
                    continue
                value = reference.sort_value(expand_row(row, profiles), key)
            elif mode == "chronological" and type(value) is int:
                collector.indices.append(index)
                collector.ints.append(value)
                continue
            elif isinstance(value, list):
                raise reference.SortUnsupported(f"정렬 키 값이 스칼라가 아닙니다: {key}")
            if value is None:
                collector.add_missing(index)
            else:
                collector.add(value, index)
        if done:
            if collector.missing and not time_keys and len(reference.value_names(key)) > 1:
                # WHY: format: records without the column's own field can hold its value under another name, which only Python looks for.
                return None
            return collector, offsets, invalid, scanner.size, scanner.mtime_ns, "rust"

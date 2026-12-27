"""Logical file names with content stored separately by long-path extraction."""

import mmap
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path

from ...core.extraction_failures import LONG_PATH_SOURCE_ID
from ...core.jobs.output_cache import Revision, read_output_json
from .json_rows import LazyRows, large_output_index


@lru_cache(maxsize=4)
def recovered_paths(report: Path, revision: Revision) -> dict[str, str | None]:
    # WHY: a files output can list a million evidence files and hardly ever a long path; finding none must not cost a parse.
    with report.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if data.find(LONG_PATH_SOURCE_ID.encode()) < 0:
            return {}
    index = large_output_index(report)
    payload = {} if index else read_output_json(report)
    copies: dict[str, str | None] = {}
    for scope in ('candidates', 'inventory'):
        rows = LazyRows(index, scope) if index else payload.get(scope)
        if not isinstance(rows, (list, LazyRows)):
            continue
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            recovery = row.get('recovery')
            if not isinstance(recovery, Mapping) or recovery.get('source_id') != LONG_PATH_SOURCE_ID:
                continue
            logical, copy = row.get('path'), recovery.get('content_path')
            if isinstance(logical, str) and isinstance(copy, str) and copy:
                if copies.setdefault(logical, copy) != copy:
                    copies[logical] = None
    return copies

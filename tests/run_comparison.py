"""Line-by-line comparison of two result folders of one evidence folder, written to the same output path one after the other."""

from __future__ import annotations

import json
import re
import sqlite3
import zlib
from collections import Counter
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path

# WHY: evidence: every value that may differ is named here; anything else that differs is a lost or a wrong record.
_WHEN = r"(generated|started|completed|finished|created|updated|imported|recorded|collected|built|ended|queued|scan_started|linked|observed|at)(_at|_time)?"
_HOW_LONG = r"(.*_)?(duration|elapsed)(_.*)?|.*_ms|.*_seconds"
_THIS_PC = r"(.*_)?(rss|memory|pid|peak|worker)(_.*)?|hash_cache.*|cache_.*|size_bytes_on_disk"
_HOW_IT_RAN = r"valid_range|resume.*|restarted|reused.*|stage_reuse|incremental_.*|reindex_recommendation|reuse_.*|safety|processing|core_accuracy_gates|report_grade_.*|same_rows_of_earlier_imports|run_id|message|document_text_source|search_index_upgraded"
_MAY_DIFFER = re.compile(rf"(?:{_WHEN}|{_HOW_LONG}|{_THIS_PC}|{_HOW_IT_RAN})$")
# WHY: provenance: a run in a used folder keeps the extracted copies of the run before beside its own,
# and says what an earlier carving could not continue.
_ABOUT_EARLIER_RUN = re.compile(r"(docs|files)-extract-previous-\d+/|carving/rapidtriage-carve\.(resume-audit|checkpoint)\.")
_RUN_STAMP = re.compile(r"(?<=-)\d{8}T\d{9,}")
# WHY: provenance: when and how the copy of an image was made; not the times recorded in the image.
_IMAGE_COPY = re.compile(r"source_file_[ac]time|free_bytes_at_start|earlier_start_sector|run_outputs|manifest_sha256")
_DB_IDS = re.compile(r"(?:id|.*_id|citation.*|.*_at|next_value|.*fingerprint|params_json|metadata_json)$")
_DB_BOOKKEEPING = re.compile(r"sqlite_|.*_fts|audit_event|case_record|citation_sequence|evidence_source|.*_chunk")
# WHY: provenance: files about how the run went: its times, memory and checkpoints, and digests over them.
_UNCOMPARED = tuple(
    f"rapidtriage-{name}"
    for name in (
        "run-audit", "run-progress", "run-checkpoints", "memory-cap", "parser-scheduler", "parser-crash-isolation",
        "sqlite-fts-optimization", "case-report-history",
    )
)


def _plain(value: object) -> object:
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items() if not _MAY_DIFFER.match(key)}
    if isinstance(value, list):
        return [_plain(item) for item in value]
    return _RUN_STAMP.sub("<time>", value) if isinstance(value, str) else value


def _text(value: object) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def _differences(resumed: object, full: object, place: str, image: bool) -> Iterator[str]:
    if isinstance(resumed, dict) and isinstance(full, dict):
        for key in sorted(resumed.keys() | full.keys()):
            if image and _IMAGE_COPY.fullmatch(key):
                continue
            if key in resumed and key in full:
                yield from _differences(resumed[key], full[key], f"{place}/{key}", image)
            else:
                yield f"{place}/{key}: only in the {'resumed' if key in resumed else 'full'} result"
    elif isinstance(resumed, list) and isinstance(full, list):
        left, right = Counter(map(_text, resumed)), Counter(map(_text, full))
        extra, missing = sorted((left - right).elements()), sorted((right - left).elements())
        if len(extra) == len(missing) and all(row.startswith("{") for row in extra + missing):
            for one, other in zip(extra, missing):
                yield from _differences(json.loads(one), json.loads(other), f"{place}[]", image)
        elif extra or missing:
            yield f"{place}: {len(resumed)} rows, {len(full)} in the full result; missing {missing[:2]}, extra {extra[:2]}"[:900]
    elif resumed != full:
        yield f"{place}: {_text(resumed)[:200]} instead of {_text(full)[:200]}"


def result_rows(output: Path) -> dict[str, object]:
    """Every output file and case DB table of a run, without the values that may differ between two runs."""
    found: dict[str, object] = {}
    for path in sorted(output.rglob("*")):
        name = _RUN_STAMP.sub("<time>", path.relative_to(output).as_posix())
        if not path.is_file() or name.startswith(_UNCOMPARED) or _ABOUT_EARLIER_RUN.match(name) or path.suffix in (".db", ".md"):
            continue
        if path.suffix == ".json":
            found[name] = _plain(json.loads(path.read_text(encoding="utf-8")))
        elif path.suffix == ".jsonl":
            found[name] = [_plain(json.loads(line)) for line in path.read_text(encoding="utf-8").splitlines()]
        else:
            found[name] = path.stat().st_size
    found["rapidtriage-run-summary.json"]["case_db"].pop("size_bytes")  # type: ignore[index]
    # WHY: provenance: the mark of the output files covers the time at which each was written.
    found["rapidtriage-run-summary.json"]["evidence_state"].pop("outputs_id")  # type: ignore[index]
    with closing(sqlite3.connect(output / "rapidtriage-case.db")) as connection:
        latest = connection.execute("SELECT MAX(id) FROM evidence_source").fetchone()[0]
        for (table,) in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall():
            columns = [row[1] for row in connection.execute(f'PRAGMA table_info("{table}")')]
            if "evidence_source_id" in columns and not _DB_BOOKKEEPING.match(table):
                rows = connection.execute(f'SELECT * FROM "{table}" WHERE evidence_source_id = ?', (latest,))
                found[f"case DB {table}"] = [
                    {name: _stored(value) for name, value in zip(columns, row) if not _DB_IDS.match(name)} for row in rows
                ]
    return found


def _stored(value: object) -> object:
    if isinstance(value, bytes):
        try:
            value = zlib.decompress(value)
        except zlib.error:
            pass
        value = value.decode("utf-8", "backslashreplace")
    if isinstance(value, str) and value[:1] in ("{", "["):
        try:
            return _plain(json.loads(value))
        except ValueError:
            pass
    return value


def result_differences(resumed: dict[str, object], full: dict[str, object], *, image: bool = False) -> list[str]:
    """What the results differ in; ``image``: the evidence is the copy each run made of an image."""
    return list(_differences(resumed, full, "", image))

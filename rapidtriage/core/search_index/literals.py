"""Bounded literal search over the same documents a full index would store."""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import closing
from pathlib import Path

from ..case_db.run_attribution import attributed_evidence_source_id
from ..docs import build_preview
from ..json_stream import JsonStreamError
from ..search import (
    SEARCH_BACKEND_FTS,
    SEARCH_BACKEND_SCAN,
    SearchError,
    build_keyword_match_plan,
    build_search_match_metadata,
    match_keywords,
)
from ..search_budget import SearchBudget, SourceScan
from . import build
from .textutil import fold, path_key

SOURCES = ("documents", "files", "artifacts", "indicators", "analysis")


class _Deadline(Exception):
    pass


def _documents(
    source: str,
    ctx: build.BuildContext,
    outputs: Mapping[str, Path],
    case_db: Path | None,
    hooks: build.BuildHooks,
    load_state: Callable[[Path, str], Mapping[str, object] | None] | None,
) -> Iterator[tuple[build.Doc, Mapping[str, object]]]:
    signatures: dict[str, object] = {}
    if source == "documents":
        yield from build.iter_document_docs(ctx, outputs, case_db, hooks, signatures)
    elif source == "files":
        yield from build.iter_file_docs(ctx, outputs, hooks, signatures)
    elif source == "artifacts":
        for name, path in sorted(outputs.items()):
            if name.startswith("artifacts_"):
                yield from build.iter_kind_docs(ctx, name.removeprefix("artifacts_"), path, hooks, signatures)
    elif source == "indicators":
        yield from build.iter_indicator_docs(ctx, outputs, hooks, signatures)
    elif source == "analysis":
        for analysis in build.indexable_analyses(ctx.output_dir, load_state):
            yield from build.iter_analysis_docs(ctx, analysis, hooks)


def _source_fields(doc: build.Doc, record: Mapping[str, object]) -> tuple[str, str]:
    if doc.collection == "files":
        categories = record.get("categories")
        return (",".join(map(str, categories)) if isinstance(categories, list) else ""), doc.path
    if doc.collection == "docs":
        return str(record.get("kind") or ""), doc.path
    if doc.collection == "indicators":
        sources = record.get("sources")
        first = sources[0] if isinstance(sources, list) and sources and isinstance(sources[0], Mapping) else {}
        return str(record.get("type") or "indicator"), str(first.get("path") or first.get("source_path") or "")
    return doc.kind, doc.path


def _check_budget(scan: SourceScan) -> None:
    if scan.deadline is not None and time.monotonic() >= scan.deadline:
        scan.stopped = "budget"
        raise _Deadline


def literal_matches(
    summary: Mapping[str, object],
    keywords: Sequence[str],
    *,
    sources: set[str],
    extensions: set[str],
    case_db: Path | None,
    budget: SearchBudget,
    limit: int,
    load_state: Callable[[Path, str], Mapping[str, object] | None] | None,
) -> tuple[list[dict[str, object]], str]:
    outputs = build.run_outputs(summary)
    directory = summary.get("output_dir")
    if directory:
        output_dir = Path(str(directory))
    elif "summary" in outputs:
        output_dir = outputs["summary"].parent
    else:
        raise SearchError("런 출력 위치를 확인할 수 없습니다. 검색 색인을 사용하세요.")
    ctx = build.BuildContext(output_dir, build.evidence_roots(summary), build.default_domain_of, {})
    backend = SEARCH_BACKEND_SCAN
    wanted = [s for s in SOURCES if not sources or s in sources]
    document_db = output_dir / "rapidtriage-case.db"
    wants_bodies = "documents" in wanted and "docs" in outputs and document_db.is_file()
    if wants_bodies and (case_db is None or case_db.resolve() != document_db.resolve()):
        raise SearchError("색인에 사용할 문서 본문을 확인할 수 없습니다. 검색 색인을 사용하세요.")
    if case_db and case_db.is_file():
        try:
            with closing(sqlite3.connect(f"{case_db.resolve().as_uri()}?mode=ro", uri=True)) as connection:
                source_id = attributed_evidence_source_id(connection, summary)
                if source_id is not None:
                    backend = SEARCH_BACKEND_FTS
                if wants_bodies and (
                    source_id is None
                    or connection.execute(
                        "SELECT 1 FROM evidence_source WHERE id != ? LIMIT 1",
                        (source_id,),
                    ).fetchone()
                ):
                    # WHY: Different evidence imports can share a document path, the key used for indexed bodies.
                    raise SearchError("문서 본문의 런을 확인할 수 없습니다. 검색 색인을 사용하세요.")
        except sqlite3.Error as exc:
            if wants_bodies:
                raise SearchError("문서 본문을 읽을 수 없습니다. 검색 색인을 사용하세요.") from exc
    allowed_extensions = {fold(extension).lstrip(".") for extension in extensions}
    options = {"index_literals": True}
    plan = build_keyword_match_plan(keywords, search_options=options)
    matches: list[dict[str, object]] = []
    for position, source in enumerate(wanted):
        if limit and len(matches) >= limit:
            budget.skip_source(source, "limit")
            continue
        scan = budget.start_source(source, sources_left=len(wanted) - position)
        before = len(matches)
        hooks = build.BuildHooks(check_cancel=lambda scan=scan: _check_budget(scan))
        try:
            for doc, record in _documents(
                source, ctx, outputs, document_db if wants_bodies else None, hooks, load_state
            ):
                if not scan.tick():
                    break
                display_path = ctx.evidence_path(doc.path)
                if allowed_extensions and build.index_extension(path_key(display_path)) not in allowed_extensions:
                    continue
                text = build.index_document_text(doc, display_path)
                matched = match_keywords(text, keywords, plan=plan)
                if matched:
                    kind, path = _source_fields(doc, record)
                    matches.append(
                        {
                            "source": source,
                            "kind": kind,
                            "path": path,
                            "title": doc.title,
                            "pointer": doc.locator,
                            "matched_keywords": matched,
                            "preview": build_preview(text, matched[0]),
                            "metadata": dict(record),
                            "search_match": build_search_match_metadata(text, keywords, search_options=options),
                        }
                    )
                    if limit and len(matches) >= limit:
                        break
        except _Deadline:
            pass
        except (JsonStreamError, OSError) as exc:
            raise SearchError("런 출력을 읽을 수 없습니다. 검색 색인을 사용하세요.") from exc
        scan.finish(
            matches=len(matches) - before,
            limit_reached=bool(limit and len(matches) >= limit),
        )
    return matches, backend

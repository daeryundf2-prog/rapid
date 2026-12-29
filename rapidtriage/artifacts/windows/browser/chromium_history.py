"""Chromium history, download, shortcut, top site and favicon rows."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import NamedTuple

from ....core.models import ArtifactRecord
from ....core.sqlite_snapshot import DatabaseCopy
from ..._shared import read_numbers
from ..common import (
    isoformat_from_timestamp,
    isoformat_from_webkit_micros,
    open_sqlite_snapshot,
)
from .row_records import (
    BrowserRowContext,
    DownloadChainError,
    browser_parse_error_record,
    browser_row_record,
    readable_downloads,
    unreadable_part_records,
)
from .urls import extract_query_hint, normalize_host, safe_parse_url
from .values import (
    browser_flag,
    browser_int,
    chromium_time_to_iso,
    chromium_transition_profile,
    column_or_null,
    row_number,
    select_columns,
    sqlite_table_columns,
    sqlite_table_exists,
    webkit_micros_to_iso,
)

CHROMIUM_DOWNLOAD_STATES = {0: "IN_PROGRESS", 1: "COMPLETE", 2: "CANCELLED", 3: "INTERRUPTED_LEGACY", 4: "INTERRUPTED"}
CHROMIUM_DOWNLOAD_DANGER = {
    0: "NOT_DANGEROUS",
    1: "DANGEROUS_FILE",
    2: "DANGEROUS_URL",
    3: "DANGEROUS_CONTENT",
    4: "MAYBE_DANGEROUS_CONTENT",
    5: "UNCOMMON_CONTENT",
    6: "USER_VALIDATED",
    7: "DANGEROUS_HOST",
    8: "POTENTIALLY_UNWANTED",
    9: "ALLOWLISTED_BY_POLICY",
    10: "ASYNC_SCANNING",
    11: "BLOCKED_PASSWORD_PROTECTED",
    12: "BLOCKED_TOO_LARGE",
    13: "SENSITIVE_CONTENT_WARNING",
    14: "SENSITIVE_CONTENT_BLOCK",
    15: "DEEP_SCANNED_SAFE",
    16: "DEEP_SCANNED_OPENED_DANGEROUS",
    17: "PROMPT_FOR_SCANNING",
    18: "BLOCKED_UNSUPPORTED_FILETYPE",
    19: "DANGEROUS_ACCOUNT_COMPROMISE",
    20: "DEEP_SCANNED_FAILED",
    21: "PROMPT_FOR_LOCAL_PASSWORD_SCANNING",
    22: "ASYNC_LOCAL_PASSWORD_SCANNING",
    23: "BLOCKED_SCAN_FAILED",
    24: "FORCE_SAVE_TO_GDRIVE",
    25: "FORCE_SAVE_TO_ONEDRIVE",
}


def collect_sqlite_deleted_record_rows(*, provider: str, source_path: Path, notes: list[str]) -> Iterable[ArtifactRecord]:
    """``sqlite-deleted-record`` rows carved from this database's own freelist pages.

    WHY: a History-like SQLite file this provider already opened is read a second time (its own
    bytes, not another provider's data) as evidence of rows a DELETE left behind without VACUUM.
    What the reading limits left out is in every row (``recovery_limits``) and in ``notes``; so is what a damaged
    freelist kept from being read (``freelist_damage``), which is no reading limit.
    """
    # WHY: a module-level import of the SQLite freelist reader would cycle back through core.docs into this package.
    from ....core.sqlite_wal import (
        SQLITE_FREELIST_DELETED_RECORD_PROFILE_VERSION,
        sqlite_freelist_deleted_table_rows,
    )

    limits: dict[str, int] = {}
    damage: dict[str, object] = {}
    try:
        candidates = sqlite_freelist_deleted_table_rows(source_path, limits=limits, damage=damage)
    except (OSError, ValueError):
        return
    if limits:
        notes.append(
            f"{source_path}: 지운 SQLite 행 복구가 읽기 상한에서 멈췄습니다 — {len(candidates)}행을 꺼냈고, "
            f"살펴보지 않은 빈 페이지 {limits.get('freelist_pages_not_examined', 0)}쪽과 읽지 않은 칸 "
            f"{limits.get('cells_not_read', 0)}개가 남았습니다. 신뢰 도구로 전체를 복구해 확인하세요."
        )
    if damage:
        notes.append(
            f"{source_path}: 지운 SQLite 행 복구에서 빈 페이지 목록이 손상되어 빈 페이지 "
            f"{damage['freelist_pages_unreachable']}쪽에 닿지 못했습니다({', '.join(map(str, damage['freelist_anomalies']))}). "
            f"{len(candidates)}행을 꺼냈습니다. 도구의 상한이 아니라 파일 손상 때문이므로 신뢰 도구로 파일 무결성과 전체 복구를 확인하세요."
        )
    for candidate in candidates:
        yield ArtifactRecord(
            provider=provider,
            artifact_type="sqlite-deleted-record",
            path=str(source_path.resolve()),
            supported=True,
            details={
                "parser": "sqlite-freelist-deleted-record-recovery",
                "parser_version": SQLITE_FREELIST_DELETED_RECORD_PROFILE_VERSION,
                "source_path": str(source_path.resolve()),
                "source_format": "sqlite",
                "source_db": str(source_path.resolve()),
                "table_guess": candidate.get("table_guess", "unknown"),
                "table_guess_reason": candidate.get("table_guess_reason", ""),
                "page_number": candidate.get("page_number", 0),
                "byte_offset": candidate.get("byte_offset", 0),
                "rowid": candidate.get("rowid"),
                "recovered_values_preview": candidate.get("values_preview", []),
                "schema_mapping": candidate.get("schema_mapping", {}),
                "payload_sha256": candidate.get("payload_sha256", ""),
                **({"recovery_limits": dict(limits)} if limits else {}),
                **({"freelist_damage": dict(damage)} if damage else {}),
                "evidence_strength": "carve-candidate",
                "validation_required": True,
                "validation_guidance": (
                    "These rows are carved from freelist pages that still carry pre-DELETE bytes; "
                    "confirm with a trusted SQLite recovery tool before reporting as recovered rows."
                ),
            },
        )


def extract_chromium_history_and_downloads(
    history_db: Path, *, errors: list[Exception] | None = None, database_copy: DatabaseCopy | None = None
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    provenance: dict[str, object] = {}
    try:
        with open_sqlite_snapshot(history_db, provenance=provenance, database_copy=database_copy) as connection:
            if not sqlite_table_exists(connection, "urls"):
                return [], []

            url_columns = sqlite_table_columns(connection, "urls")
            visit_columns = sqlite_table_columns(connection, "visits")
            match_visits = {"url", "visit_time"} <= visit_columns and "last_visit_time" in url_columns
            visit_join = "LEFT JOIN visits ON visits.url = urls.id AND visits.visit_time = urls.last_visit_time" if match_visits else ""

            def visit_column(name: str) -> str:
                return f"visits.{name}" if match_visits and name in visit_columns else "NULL"

            typed_count_column = "urls.typed_count" if "typed_count" in url_columns else "NULL"
            last_visit_column = "urls.last_visit_time" if "last_visit_time" in url_columns else "NULL"
            history_rows = []
            for row in connection.execute(
                f"""
                SELECT
                    urls.id AS source_row_id,
                    urls.url AS url,
                    urls.title AS title,
                    urls.visit_count AS visit_count,
                    {typed_count_column} AS typed_count,
                    {last_visit_column} AS last_visit_time,
                    {"COUNT(visits.url)" if match_visits else "0"} AS matched_visits,
                    {visit_column("id")} AS visit_id,
                    {visit_column("transition")} AS transition,
                    {visit_column("visit_duration")} AS visit_duration
                FROM urls
                {visit_join}
                WHERE urls.url IS NOT NULL AND urls.url != ''
                {"GROUP BY urls.id" if match_visits else ""}
                ORDER BY last_visit_time DESC, urls.url ASC
                """
            ):
                # WHY: SQLite joins equal corrupt clocks too. A visit needs one unambiguous timestamp.
                visited_at = webkit_micros_to_iso(row["last_visit_time"])
                matched = visited_at is not None and row["matched_visits"] == 1
                transition = row["transition"] if matched else None
                numbers, unread = read_numbers(
                    visit_count=row["visit_count"], typed_count=row["typed_count"],
                    visit_duration_micros=row["visit_duration"] if matched else None,
                )
                history_rows.append({
                    "source_table": "urls",
                    "source_row_id": row_number(row["source_row_id"]),
                    "url": row["url"],
                    "title": row["title"] or "",
                    "visit_count": numbers["visit_count"],
                    "typed_count": numbers["typed_count"],
                    "last_visited_at": visited_at,
                    "last_visit_time_source": "urls.last_visit_time" if "last_visit_time" in url_columns else "",
                    # 0 is Chromium's LINK core; only NULL is unknown.
                    "transition": "" if transition is None else str(transition),
                    "transition_core": chromium_transition_profile(transition)["transition_core"],
                    "visit_duration_micros": numbers["visit_duration_micros"] if matched else None,
                    "visit_id": row_number(row["visit_id"]) if matched else None,
                    "query_hint": extract_query_hint(row["url"] or ""),
                    **unread,
                })

            unreadable: list[Exception] = []
            download_rows = readable_downloads(lambda: extract_chromium_downloads(connection, unreadable), unreadable)
            if errors is not None:
                errors.extend(unreadable)
            for row in [*history_rows, *download_rows]:
                row["sqlite_snapshot"] = provenance
            return history_rows, download_rows
    except (sqlite3.DatabaseError, OSError) as exc:
        if errors is not None:
            errors.append(exc)
        return [], []


def extract_chromium_downloads(connection: sqlite3.Connection, errors: list[Exception] | None = None) -> list[dict[str, object]]:
    columns = sqlite_table_columns(connection, "downloads")
    if "id" not in columns:
        return []

    # WHY: format: Chrome 8 to 25 has the file and the address in full_path and url, and Unix seconds (ToTimeT in
    # download_database.cc) in start_time and, from Chrome 16, end_time.
    legacy = "full_path" in columns
    download_iso = isoformat_from_timestamp if legacy else isoformat_from_webkit_micros
    url_chains: dict[int, list[tuple[int | None, str]]] = {}
    try:
        if sqlite_table_exists(connection, "downloads_url_chains"):
            if not {"id", "chain_index", "url"} <= sqlite_table_columns(connection, "downloads_url_chains"):
                raise DownloadChainError("missing id, chain_index or url")
            for row in connection.execute("SELECT id, chain_index, url FROM downloads_url_chains ORDER BY id, chain_index"):
                if (chain_id := row_number(row["id"])) is not None:
                    url_chains.setdefault(chain_id, []).append((row_number(row["chain_index"]), str(row["url"] or "")))
    except sqlite3.DatabaseError as exc:
        if errors is not None:
            errors.append(DownloadChainError(str(exc)))
    selected = [
        "id",
        *(
            column_or_null(columns, name)
            for name in (
                "target_path", "current_path", "tab_url", "total_bytes", "state", "start_time", "end_time",
                "received_bytes", "referrer", "tab_referrer_url", "site_url", "danger_type", "interrupt_reason",
                "mime_type", "original_mime_type", "opened", "last_access_time", "guid", "by_ext_id", "by_ext_name",
                "http_method", "last_modified", "full_path", "url",
            )
        ),
    ]
    order_column = "start_time" if "start_time" in columns else "id"
    query = f"SELECT {', '.join(selected)} FROM downloads ORDER BY {order_column} DESC, id ASC"

    rows: list[dict[str, object]] = []
    for row in connection.execute(query):
        download_id = row_number(row["id"])
        numbers, unread = read_numbers(total_bytes=row["total_bytes"], state=row["state"], received_bytes=row["received_bytes"])
        target_path = row["target_path"] or row["current_path"] or row["full_path"] or ""
        chain = url_chains.get(download_id, []) if download_id is not None else []
        origins = {url for index, url in chain if index == 0}
        origin = next(iter(origins)) if len(origins) == 1 else ""
        danger_type = browser_int(row["danger_type"])
        rows.append(
            {
                "source_table": "downloads",
                "source_row_id": download_id,
                "source_url": origin or row["url"] or "",
                "target_path": str(target_path),
                "tab_url": row["tab_url"] or "",
                "total_bytes": numbers["total_bytes"],
                "state": numbers["state"],
                "started_at": download_iso(row["start_time"] or None),
                "ended_at": download_iso(row["end_time"] or None),
                "current_path": str(row["current_path"] or ""),
                "received_bytes": numbers["received_bytes"],
                "state_name": CHROMIUM_DOWNLOAD_STATES.get(numbers["state"], ""),
                "danger_type": danger_type,
                "danger_type_name": (
                    CHROMIUM_DOWNLOAD_DANGER.get(danger_type, "") if danger_type is not None else ""
                ),
                "interrupt_reason": browser_int(row["interrupt_reason"]),
                "referrer": str(row["referrer"] or ""),
                "tab_referrer_url": str(row["tab_referrer_url"] or ""),
                "site_url": str(row["site_url"] or ""),
                "url_chain": [url for _, url in chain if url],
                "url_chain_indices": [index for index, url in chain if url],
                "mime_type": str(row["mime_type"] or ""),
                "original_mime_type": str(row["original_mime_type"] or ""),
                "opened": browser_flag(row["opened"]),
                "last_accessed_at": isoformat_from_webkit_micros(row["last_access_time"]),
                "guid": str(row["guid"] or ""),
                "by_extension_id": str(row["by_ext_id"] or ""),
                "by_extension_name": str(row["by_ext_name"] or ""),
                "http_method": str(row["http_method"] or ""),
                "server_last_modified": str(row["last_modified"] or ""),
                **unread,
            }
        )
    return rows


class _HistoryURL(NamedTuple):
    url: str = ""
    title: str = ""
    domain: str = ""
    last_visit: str | None = None


_UNRESOLVED = _HistoryURL()


def chromium_history_row_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        urls: dict[int, _HistoryURL] = {}
        records: list[ArtifactRecord] = []
        if sqlite_table_exists(connection, "urls"):
            records = chromium_url_rows(context, connection, source, urls)
        elif sqlite_table_exists(connection, "visits") or sqlite_table_exists(connection, "keyword_search_terms"):
            records.append(browser_parse_error_record(context, source, reason="urls 표가 없어 방문 URL을 확인할 수 없습니다."))
        records.extend(chromium_visit_rows(context, connection, source, urls))
        unreadable: list[Exception] = []
        try:
            records.extend(chromium_search_rows(context, connection, source, urls))
        except sqlite3.DatabaseError as exc:
            unreadable.append(exc)
        for download in readable_downloads(lambda: extract_chromium_downloads(connection, unreadable), unreadable):
            records.append(
                browser_row_record(
                    context,
                    "browser-download",
                    source,
                    timestamp=download.get("started_at"),
                    timestamp_kind="download-started",
                    source_table="downloads",
                    source_row_id=download.get("source_row_id"),
                    fields={key: value for key, value in download.items() if key not in {"source_table", "source_row_id"}},
                )
            )
        records.extend(unreadable_part_records(context, source, unreadable))
        return records

    return reader


def chromium_url_rows(
    context: BrowserRowContext, connection: sqlite3.Connection, source: Path, urls: dict[int, _HistoryURL]
) -> list[ArtifactRecord]:
    """Read the URL dictionary once for both visits and search terms."""
    records: list[ArtifactRecord] = []
    url_select = select_columns(connection, "urls", ("id", "url", "title", "visit_count", "typed_count", "last_visit_time", "hidden"))
    for row in connection.execute(f"SELECT {url_select} FROM urls ORDER BY id"):
        url_id = row_number(row["id"])
        numbers, unread = read_numbers(visit_count=row["visit_count"], typed_count=row["typed_count"])
        url = str(row["url"] or "")
        title = str(row["title"] or "")
        domain = normalize_host(safe_parse_url(url).netloc)
        last_visit = webkit_micros_to_iso(row["last_visit_time"])
        if url_id is not None:
            urls[url_id] = _HistoryURL(url, title, domain, last_visit)
        records.append(
            browser_row_record(
                context,
                "browser-history",
                source,
                timestamp=last_visit,
                timestamp_kind="last-visited",
                source_table="urls",
                source_row_id=url_id,
                fields={
                    "row_kind": "url",
                    "url": url,
                    "title": title,
                    "domain": domain,
                    **numbers,
                    "hidden": browser_flag(row["hidden"]),
                    "last_visit_time_raw": browser_int(row["last_visit_time"]),
                    **unread,
                },
            )
        )
    return records


def chromium_visit_rows(
    context: BrowserRowContext, connection: sqlite3.Connection, source: Path, urls: Mapping[int, _HistoryURL]
) -> list[ArtifactRecord]:
    if not sqlite_table_exists(connection, "visits"):
        return []
    visit_select = select_columns(
        connection,
        "visits",
        ("id", "url", "visit_time", "from_visit", "transition", "segment_id", "visit_duration", "opener_visit", "external_referrer_url", "app_id"),
    )
    visit_rows = list(connection.execute(f"SELECT {visit_select} FROM visits ORDER BY visit_time, id"))
    visit_url = {row_number(row["id"]): browser_int(row["url"]) for row in visit_rows}
    records: list[ArtifactRecord] = []
    for row in visit_rows:
        url_id = browser_int(row["url"])
        page = urls.get(url_id, _UNRESOLVED) if url_id is not None else _UNRESOLVED
        numbers, unread = read_numbers(
            from_visit=row["from_visit"], opener_visit=row["opener_visit"], visit_duration_micros=row["visit_duration"]
        )
        from_visit = numbers["from_visit"]
        from_url_id = visit_url.get(from_visit) if from_visit else None
        duration = numbers["visit_duration_micros"]
        records.append(
            browser_row_record(
                context,
                "browser-visit",
                source,
                timestamp=webkit_micros_to_iso(row["visit_time"]),
                timestamp_kind="visited",
                source_table="visits",
                source_row_id=row_number(row["id"]),
                fields={
                    "url": page.url,
                    "title": page.title,
                    "url_id": url_id,
                    "domain": page.domain,
                    "visit_time_raw": browser_int(row["visit_time"]),
                    "from_visit": from_visit,
                    "from_url": urls.get(from_url_id, _UNRESOLVED).url if from_url_id is not None else "",
                    "opener_visit": numbers["opener_visit"],
                    **chromium_transition_profile(row["transition"]),
                    "visit_duration_micros": duration,
                    "visit_duration_seconds": None if duration is None else duration // 1_000_000,
                    "segment_id": browser_int(row["segment_id"]),
                    "external_referrer_url": str(row["external_referrer_url"] or ""),
                    "app_id": str(row["app_id"] or ""),
                    "url_resolved": url_id in urls,
                    **unread,
                },
            )
        )
    return records


def chromium_search_rows(
    context: BrowserRowContext, connection: sqlite3.Connection, source: Path, urls: Mapping[int, _HistoryURL]
) -> list[ArtifactRecord]:
    if not sqlite_table_exists(connection, "keyword_search_terms"):
        return []
    term_select = select_columns(connection, "keyword_search_terms", ("keyword_id", "url_id", "term", "normalized_term"))
    records: list[ArtifactRecord] = []
    for index, row in enumerate(connection.execute(f"SELECT rowid AS source_rowid, {term_select} FROM keyword_search_terms ORDER BY rowid")):
        url_id = browser_int(row["url_id"])
        page = urls.get(url_id, _UNRESOLVED) if url_id is not None else _UNRESOLVED
        records.append(
            browser_row_record(
                context,
                "browser-search",
                source,
                timestamp=page.last_visit,
                timestamp_kind="search-url-last-visited",
                source_table="keyword_search_terms",
                source_row_id=browser_int(row["source_rowid"]) if row["source_rowid"] is not None else index,
                fields={
                    "term": str(row["term"] or ""),
                    "normalized_term": str(row["normalized_term"] or ""),
                    "keyword_id": browser_int(row["keyword_id"]),
                    "url_id": url_id,
                    "url": page.url,
                    "title": page.title,
                    "search_engine_host": page.domain,
                },
            )
        )
    return records


def chromium_shortcut_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        if not sqlite_table_exists(connection, "omni_box_shortcuts"):
            return []
        select = select_columns(
            connection,
            "omni_box_shortcuts",
            ("id", "text", "fill_into_edit", "url", "contents", "description", "transition", "type", "keyword", "last_access_time", "number_of_hits"),
        )
        records = []
        for row in connection.execute(f"SELECT {select} FROM omni_box_shortcuts ORDER BY last_access_time, id"):
            numbers, unread = read_numbers(number_of_hits=row["number_of_hits"])
            records.append(
                browser_row_record(
                    context,
                    "browser-omnibox-shortcut",
                    source,
                    timestamp=webkit_micros_to_iso(row["last_access_time"]),
                    timestamp_kind="last-accessed",
                    source_table="omni_box_shortcuts",
                    source_row_id=str(row["id"] or ""),
                    fields={
                        "typed_text": str(row["text"] or ""),
                        "fill_into_edit": str(row["fill_into_edit"] or ""),
                        "url": str(row["url"] or ""),
                        "contents": str(row["contents"] or ""),
                        "description": str(row["description"] or ""),
                        "keyword": str(row["keyword"] or ""),
                        **numbers,
                        **chromium_transition_profile(row["transition"]),
                        **unread,
                    },
                )
            )
        return records

    return reader


def chromium_top_sites_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        if not sqlite_table_exists(connection, "top_sites"):
            return chromium_thumbnail_rows(context, connection, source)
        select = select_columns(connection, "top_sites", ("url", "url_rank", "title"))
        return [
            browser_row_record(
                context,
                "browser-top-site",
                source,
                timestamp=None,
                timestamp_kind="",
                source_table="top_sites",
                source_row_id=browser_int(row["source_rowid"]),
                fields={
                    "url": str(row["url"] or ""),
                    "title": str(row["title"] or ""),
                    "url_rank": browser_int(row["url_rank"]),
                    "timestamp_note": "Top Sites에는 시각 정보가 없음",
                },
            )
            for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM top_sites ORDER BY url_rank, rowid")
        ]

    return reader


def chromium_thumbnail_rows(context: BrowserRowContext, connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
    """``thumbnails``: the top sites of a ``Top Sites`` file before schema version 4, with the times ``top_sites`` lacks.

    ``url_rank`` -1 marks a page whose thumbnail was forced; it is no ranked site.
    """
    if not sqlite_table_exists(connection, "thumbnails"):
        return []
    select = select_columns(connection, "thumbnails", ("url", "url_rank", "title", "last_updated", "last_forced"))
    records: list[ArtifactRecord] = []
    for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM thumbnails ORDER BY url_rank, rowid"):
        updated, forced = webkit_micros_to_iso(row["last_updated"]), webkit_micros_to_iso(row["last_forced"])
        records.append(
            browser_row_record(
                context,
                "browser-top-site",
                source,
                timestamp=updated or forced,
                timestamp_kind="thumbnail-updated" if updated else "thumbnail-forced" if forced else "",
                source_table="thumbnails",
                source_row_id=browser_int(row["source_rowid"]),
                fields={
                    "url": str(row["url"] or ""),
                    "title": str(row["title"] or ""),
                    "url_rank": browser_int(row["url_rank"]),
                    "last_updated_at": updated,
                    "last_forced_at": forced,
                },
            )
        )
    return records


def chromium_favicon_reader(context: BrowserRowContext):
    """Favicons DB 의 ``icon_mapping`` — 방문 기록을 지워도 남는 "어느 사이트에 갔나".

    기록 삭제는 ``History`` 를 비우지만 Favicons 는 따로 관리되는 DB 라 같이 지워지지
    않는 경우가 많다. ``icon_mapping.page_url`` 이 그 사이트의 주소를 그대로 들고 있고,
    ``favicon_bitmaps.last_updated`` 와 ``last_requested`` 가 언제 쓰였는지를 말한다.

    아이콘 이미지 자체(``image_data``)는 꺼내지 않는다 — 여기서 묻는 것은 그림이 아니라
    주소다. 크기만 적는다.
    """

    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        if not sqlite_table_exists(connection, "icon_mapping"):
            return []
        icons = favicon_icons(connection)
        bitmap_latest, bitmap_count = favicon_bitmaps(connection)
        records: list[ArtifactRecord] = []
        mapping_select = select_columns(connection, "icon_mapping", ("page_url", "icon_id"))
        for row in connection.execute(
            f"SELECT rowid AS source_rowid, {mapping_select} FROM icon_mapping ORDER BY rowid"
        ):
            icon_id = browser_int(row["icon_id"])
            icon_key = icon_id if icon_id is not None else -1
            icon_url, icon_type = icons.get(icon_key, ("", None))
            bitmap = bitmap_latest.get(icon_key, {})
            last_updated = bitmap.get("last_updated")
            records.append(
                browser_row_record(
                    context,
                    "browser-favicon-mapping",
                    source,
                    timestamp=last_updated,
                    timestamp_kind="favicon-updated" if last_updated else "",
                    source_table="icon_mapping",
                    source_row_id=browser_int(row["source_rowid"]),
                    fields={
                        "page_url": str(row["page_url"] or ""),
                        "icon_url": icon_url,
                        "icon_id": icon_id,
                        "icon_type": icon_type,
                        "favicon_last_updated": last_updated,
                        "favicon_last_requested": bitmap.get("last_requested"),
                        "icon_width": bitmap.get("width"),
                        "icon_height": bitmap.get("height"),
                        "icon_bitmap_count": bitmap_count.get(icon_key, 0),
                        "parse_note": (
                            "방문 기록을 지워도 Favicons 는 남는 경우가 많다. 시각은 아이콘을 "
                            "받아온 때이지 페이지를 본 때가 아니다."
                        ),
                    },
                )
            )
        return records

    return reader


def favicon_icons(connection: sqlite3.Connection) -> dict[int, tuple[str, int | None]]:
    """Icon URL and type by ``favicons`` id."""
    icons: dict[int, tuple[str, int | None]] = {}
    if sqlite_table_exists(connection, "favicons"):
        favicon_select = select_columns(connection, "favicons", ("url", "icon_type"))
        for row in connection.execute(f"SELECT id, {favicon_select} FROM favicons"):
            icon_id = browser_int(row["id"])
            if icon_id is not None:
                icons[icon_id] = (str(row["url"] or ""), browser_int(row["icon_type"]))
    return icons


def favicon_bitmaps(connection: sqlite3.Connection) -> tuple[dict[int, dict[str, object]], dict[int, int]]:
    """Most recently updated bitmap and bitmap count by icon id."""
    # 한 아이콘에 크기별 비트맵이 여럿 달린다: 가장 최근 것과 개수만 남긴다.
    bitmap_latest: dict[int, dict[str, object]] = {}
    bitmap_count: dict[int, int] = {}
    if sqlite_table_exists(connection, "favicon_bitmaps"):
        bitmap_select = select_columns(
            connection,
            "favicon_bitmaps",
            ("icon_id", "last_updated", "last_requested", "width", "height"),
        )
        for row in connection.execute(f"SELECT {bitmap_select} FROM favicon_bitmaps"):
            icon_id = browser_int(row["icon_id"])
            if icon_id is None:
                continue
            bitmap_count[icon_id] = bitmap_count.get(icon_id, 0) + 1
            updated = chromium_time_to_iso(row["last_updated"])
            current = bitmap_latest.get(icon_id)
            if current is None or (updated or "") > str(current.get("last_updated") or ""):
                bitmap_latest[icon_id] = {
                    "last_updated": updated,
                    "last_requested": webkit_micros_to_iso(row["last_requested"]),
                    "width": browser_int(row["width"]),
                    "height": browser_int(row["height"]),
                }
    return bitmap_latest, bitmap_count

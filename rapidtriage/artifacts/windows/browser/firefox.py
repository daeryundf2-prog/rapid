"""Firefox history, download, bookmark and form rows."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterable, Mapping
from pathlib import Path
from urllib.parse import unquote

from ....core.evidence_json import evidence_json
from ....core.models import ArtifactRecord
from ....core.sqlite_snapshot import DatabaseCopy
from ..._shared import JSON_READ_ERRORS, read_numbers
from ..common import open_sqlite_snapshot
from .cookies import firefox_cookie_reader
from .form_values import browser_pii_value
from .row_records import (
    BrowserRowContext,
    browser_parse_error_record,
    browser_row_record,
    browser_sqlite_rows,
    readable_downloads,
    unreadable_part_records,
)
from .urls import extract_query_hint, normalize_host, safe_parse_url, search_term
from .values import (
    browser_flag,
    browser_int,
    row_number,
    select_columns,
    sqlite_table_columns,
    sqlite_table_exists,
    unix_micros_to_iso,
    unix_millis_to_iso,
)

FIREFOX_VISIT_TYPE_DOWNLOAD = 7
FIREFOX_VISIT_TYPES = {
    1: "LINK",
    2: "TYPED",
    3: "BOOKMARK",
    4: "EMBED",
    5: "REDIRECT_PERMANENT",
    6: "REDIRECT_TEMPORARY",
    7: "DOWNLOAD",
    8: "FRAMED_LINK",
    9: "RELOAD",
}
# nsIDownloadManager / DownloadHistory.sys.mjs download states; the
# ``downloads/metaData`` annotation reuses the same numbering
# (METADATA_STATE_FINISHED = 1 ... METADATA_STATE_BLOCKED_CONTENT_ANALYSIS = 9).
FIREFOX_DOWNLOAD_STATES = {
    0: "DOWNLOADING",
    1: "FINISHED",
    2: "FAILED",
    3: "CANCELED",
    4: "PAUSED",
    5: "QUEUED",
    6: "BLOCKED_PARENTAL",
    7: "SCANNING",
    8: "DIRTY",
    9: "BLOCKED_CONTENT_ANALYSIS",
}
FIREFOX_DOWNLOAD_DESTINATION_ANNO = "downloads/destinationFileURI"
FIREFOX_DOWNLOAD_METADATA_ANNO = "downloads/metaData"
# Bookmarks.sys.mjs: the roots carry a fixed GUID and an empty title in the
# database; the UI localises the label, so name them from the GUID.
FIREFOX_BOOKMARK_ROOT_NAMES = {
    "root________": "",
    "menu________": "bookmarks-menu",
    "toolbar_____": "bookmarks-toolbar",
    "unfiled_____": "other-bookmarks",
    "mobile______": "mobile-bookmarks",
    "tags________": "tags",
}
FIREFOX_BOOKMARK_TYPES = {1: "bookmark", 2: "folder", 3: "separator"}
FIREFOX_BOOKMARK_MAX_DEPTH = 64


def _visited_place(has_visit: object, count: int | None, last_visit: str | None) -> bool:
    # WHY: Places contains bookmarks too. A visit row, count or timestamp establishes activity.
    return bool(has_visit or (count or 0) > 0 or last_visit)


def extract_firefox_history_and_downloads(
    places_db: Path, *, errors: list[Exception] | None = None, database_copy: DatabaseCopy | None = None
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    # The summary cites the same file set (places.sqlite + WAL) the visit rows
    # name, so a WAL-only visit resolves to the WAL bytes it came from.
    provenance: dict[str, object] = {}
    try:
        with open_sqlite_snapshot(places_db, provenance=provenance, database_copy=database_copy) as connection:
            if not sqlite_table_exists(connection, "moz_places"):
                return [], []
            history_rows: list[dict[str, object]] = []
            places: dict[int, tuple[str, str, str]] = {}
            columns = sqlite_table_columns(connection, "moz_places")
            visits = sqlite_table_columns(connection, "moz_historyvisits")
            join_visits = "place_id" in visits
            visit_join = "LEFT JOIN moz_historyvisits ON moz_historyvisits.place_id = moz_places.id" if join_visits else ""
            visit_date = "MAX(moz_historyvisits.visit_date)" if join_visits and "visit_date" in visits else "NULL"
            for row in connection.execute(
                f"""
                SELECT
                    moz_places.id AS source_row_id,
                    moz_places.url AS url,
                    {"moz_places.title" if "title" in columns else "NULL"} AS title,
                    {"moz_places.visit_count" if "visit_count" in columns else "NULL"} AS visit_count,
                    {"COUNT(moz_historyvisits.place_id)" if join_visits else "0"} AS visit_rows,
                    {"moz_places.last_visit_date" if "last_visit_date" in columns else "NULL"} AS place_date,
                    {visit_date} AS last_visit_date
                FROM moz_places
                {visit_join}
                WHERE moz_places.url IS NOT NULL AND moz_places.url != ''
                {"GROUP BY moz_places.id, moz_places.url, title, visit_count" if join_visits else ""}
                ORDER BY last_visit_date DESC, moz_places.url ASC
                """
            ):
                numbers, unread = read_numbers(visit_count=row["visit_count"])
                place_id = row_number(row["source_row_id"])
                if place_id is not None:
                    places[place_id] = (str(row["url"] or ""), str(row["title"] or ""), "")
                visited_at = unix_micros_to_iso(row["last_visit_date"])
                place_visited_at = unix_micros_to_iso(row["place_date"])
                if not _visited_place(row["visit_rows"], numbers["visit_count"], place_visited_at):
                    continue
                history_rows.append(
                    {
                        "source_table": "moz_places",
                        "source_row_id": place_id,
                        "url": row["url"],
                        "title": row["title"] or "",
                        **numbers,
                        "last_visited_at": visited_at or place_visited_at,
                        "last_visit_time_source": "moz_places.last_visit_date" if place_visited_at and not visited_at else "moz_historyvisits.visit_date",
                        # WHY: Places schema: it has no visit duration and only a typed flag, no typed count.
                        "typed_count": None,
                        "transition": "",
                        "visit_duration_micros": None,
                        "query_hint": extract_query_hint(row["url"] or ""),
                        "sqlite_snapshot": provenance,
                        **unread,
                    }
                )
            unreadable: list[Exception] = []
            download_rows = readable_downloads(lambda: extract_firefox_downloads(connection, places, errors=unreadable), unreadable)
            if errors is not None:
                errors.extend(unreadable)
            for download in download_rows:
                download["sqlite_snapshot"] = provenance
            return history_rows, download_rows
    except (sqlite3.DatabaseError, OSError) as exc:
        if errors is not None:
            errors.append(exc)
        return [], []


def _place(places: Mapping[int, tuple[str, str, str]], place_id: int | None) -> tuple[str, str, str]:
    return places[place_id] if place_id is not None and place_id in places else ("", "", "")


def firefox_places_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        records: list[ArtifactRecord] = []
        places: dict[int, tuple[str, str, str]] = {}
        if sqlite_table_exists(connection, "moz_places"):
            select = select_columns(connection, "moz_places", ("id", "url", "title", "visit_count", "typed", "hidden", "last_visit_date"))
            visit_membership = (
                "id IN (SELECT place_id FROM moz_historyvisits)"
                if "place_id" in sqlite_table_columns(connection, "moz_historyvisits") and "id" in sqlite_table_columns(connection, "moz_places")
                else "0"
            )
            place_rows = connection.execute(f"SELECT {select}, {visit_membership} AS has_visit FROM moz_places ORDER BY id")
        else:
            place_rows = ()
            if sqlite_table_exists(connection, "moz_historyvisits") or sqlite_table_exists(connection, "moz_bookmarks"):
                records.append(browser_parse_error_record(context, source, reason="moz_places 표가 없어 방문 URL을 확인할 수 없습니다."))
        for row in place_rows:
            place_id = row_number(row["id"])
            numbers, unread = read_numbers(visit_count=row["visit_count"])
            last_visit = unix_micros_to_iso(row["last_visit_date"])
            typed = browser_int(row["typed"])
            url = str(row["url"] or "")
            title = str(row["title"] or "")
            domain = normalize_host(safe_parse_url(url).netloc)
            if place_id is not None:
                places[place_id] = (url, title, domain)
            records.append(
                browser_row_record(
                    context,
                    "browser-history",
                    source,
                    timestamp=last_visit,
                    timestamp_kind="last-visited",
                    source_table="moz_places",
                    source_row_id=place_id,
                    fields={
                        "row_kind": "url",
                        "url": url,
                        "title": title,
                        "domain": domain,
                        **numbers,
                        # WHY: Places schema: ``typed`` is 1 once the address was typed, however often.
                        "typed_count": None,
                        "url_typed": None if (count := browser_int(typed)) is None else count > 0,
                        "hidden": browser_flag(row["hidden"]),
                        **unread,
                    },
                )
            )
            if _visited_place(row["has_visit"], numbers["visit_count"], last_visit) and (term := search_term(url)):
                records.append(
                    browser_row_record(
                        context,
                        "browser-search",
                        source,
                        timestamp=last_visit,
                        timestamp_kind="search-url-last-visited",
                        source_table="moz_places",
                        source_row_id=place_id,
                        fields={
                            "term": term, "normalized_term": term.lower(), "url_id": place_id, "url": url, "title": title,
                            "search_engine_host": domain,
                        },
                    )
                )
        if sqlite_table_exists(connection, "moz_historyvisits"):
            select = select_columns(connection, "moz_historyvisits", ("id", "place_id", "visit_date", "visit_type", "from_visit"))
            visits = list(connection.execute(f"SELECT {select} FROM moz_historyvisits ORDER BY visit_date, id"))
            visit_place = {row_number(row["id"]): browser_int(row["place_id"]) for row in visits}
            for row in visits:
                place_id = browser_int(row["place_id"])
                url, title, domain = _place(places, place_id)
                numbers, unread = read_numbers(from_visit=row["from_visit"])
                from_visit = numbers["from_visit"]
                visit_type = browser_int(row["visit_type"])
                records.append(
                    browser_row_record(
                        context,
                        "browser-visit",
                        source,
                        timestamp=unix_micros_to_iso(row["visit_date"]),
                        timestamp_kind="visited",
                        source_table="moz_historyvisits",
                        source_row_id=row_number(row["id"]),
                        fields={
                            "url": url,
                            "title": title,
                            "url_id": place_id,
                            "domain": domain,
                            "from_visit": from_visit,
                            "from_url": _place(places, visit_place.get(from_visit))[0] if from_visit else "",
                            "transition": visit_type,
                            "transition_core": FIREFOX_VISIT_TYPES.get(visit_type or -1, ""),
                            "transition_qualifiers": [],
                            "visit_duration_micros": None,
                            "url_resolved": place_id in places,
                            **unread,
                        },
                    )
                )
        unreadable: list[Exception] = []
        downloads = readable_downloads(lambda: extract_firefox_downloads(connection, places, errors=unreadable), unreadable)
        legacy_downloads = readable_downloads(lambda: extract_firefox_legacy_downloads(connection), unreadable)
        records.extend(unreadable_part_records(context, source, unreadable))
        records.extend(firefox_download_records(context, source, [*downloads, *legacy_downloads]))
        records.extend(firefox_bookmark_rows(context, connection, source, places))
        return records

    return reader


def firefox_file_uri_to_path(uri: str) -> str:
    """``downloads/destinationFileURI`` (``file:///C:/Users/...``) to a plain path."""
    text = str(uri or "")
    if not text.lower().startswith("file:"):
        return text
    parsed = safe_parse_url(text)
    path = unquote(parsed.path or "")
    host = parsed.netloc or ""
    if host and host.lower() != "localhost":
        return "\\\\" + host + path.replace("/", "\\")
    if re.match(r"^/[A-Za-z]:", path):
        path = path[1:]
    return path.replace("/", "\\") if re.match(r"^[A-Za-z]:", path) else path


def firefox_download(
    *, source_table: str, source_row_id: object, started_at: str | None, fields: Mapping[str, object]
) -> dict[str, object]:
    """A download with the Chromium download keys, so the existing columns/sheets render Firefox downloads unchanged."""
    return {
        "source_table": source_table,
        "source_row_id": source_row_id,
        "source_url": "",
        "target_path": "",
        "tab_url": "",
        "total_bytes": 0,
        "state": 0,
        "started_at": started_at,
        "ended_at": None,
        "current_path": "",
        "received_bytes": 0,
        "state_name": "",
        "danger_type": None,
        "danger_type_name": "",
        "interrupt_reason": None,
        "referrer": "",
        "tab_referrer_url": "",
        "site_url": "",
        "url_chain": [],
        "url_chain_indices": [],
        "mime_type": "",
        "original_mime_type": "",
        "opened": None,
        "last_accessed_at": None,
        "guid": "",
        "by_extension_id": "",
        "by_extension_name": "",
        "http_method": "",
        "server_last_modified": "",
        **fields,
    }


def firefox_download_records(
    context: BrowserRowContext, source: Path, downloads: Iterable[Mapping[str, object]]
) -> list[ArtifactRecord]:
    return [
        browser_row_record(
            context,
            "browser-download",
            source,
            timestamp=download["started_at"],
            timestamp_kind="download-started",
            source_table=download["source_table"],
            source_row_id=download["source_row_id"],
            fields={key: value for key, value in download.items() if key not in {"source_table", "source_row_id"}},
        )
        for download in downloads
    ]


def extract_firefox_downloads(
    connection: sqlite3.Connection, places: Mapping[int, tuple[str, str, str]], *, errors: list[Exception]
) -> list[dict[str, object]]:
    """Modern Firefox downloads: ``moz_annos`` carries ``downloads/destinationFileURI``
    (the target file URI) and ``downloads/metaData`` (JSON ``state``/``endTime``/
    ``fileSize``) against the ``moz_places`` row of the source URL.

    Units differ per field: ``moz_annos.dateAdded`` is PRTime (microseconds),
    while the ``endTime`` inside the metaData JSON is ``Date.now()``
    milliseconds. Metadata that is not JSON is added to ``errors``; its
    download stays."""
    if not sqlite_table_exists(connection, "moz_annos") or not sqlite_table_exists(connection, "moz_anno_attributes"):
        return []
    attributes = {str(row["name"] or ""): row_number(row["id"]) for row in connection.execute("SELECT id, name FROM moz_anno_attributes")}
    destination_id = attributes.get(FIREFOX_DOWNLOAD_DESTINATION_ANNO)
    metadata_id = attributes.get(FIREFOX_DOWNLOAD_METADATA_ANNO)
    wanted = tuple(value for value in (destination_id, metadata_id) if value is not None)
    if not wanted:
        return []
    select = select_columns(connection, "moz_annos", ("id", "place_id", "anno_attribute_id", "content", "dateAdded", "lastModified"))
    marks = ", ".join("?" for _ in wanted)
    destinations: dict[int, sqlite3.Row] = {}
    metadata: dict[int, sqlite3.Row] = {}
    for row in connection.execute(f"SELECT {select} FROM moz_annos WHERE anno_attribute_id IN ({marks}) ORDER BY id", wanted):
        place_id = browser_int(row["place_id"])
        if place_id is None:
            continue
        bucket = destinations if destination_id is not None and browser_int(row["anno_attribute_id"]) == destination_id else metadata
        bucket.setdefault(place_id, row)
    started: dict[int, list[int]] = {}
    if {"place_id", "visit_date", "visit_type"} <= sqlite_table_columns(connection, "moz_historyvisits"):
        for place, visit in connection.execute(
            "SELECT place_id, visit_date FROM moz_historyvisits WHERE visit_type = ?", (FIREFOX_VISIT_TYPE_DOWNLOAD,)
        ):
            date = browser_int(visit)
            if place in destinations or place in metadata:
                if date is not None:
                    started.setdefault(place, []).append(date)
    downloads: list[dict[str, object]] = []
    for place_id in sorted(set(destinations) | set(metadata)):
        destination = destinations.get(place_id)
        meta_row = metadata.get(place_id)
        payload: Mapping[str, object] = {}
        if meta_row is not None and meta_row["content"]:
            try:
                parsed = evidence_json(str(meta_row["content"]))
            except JSON_READ_ERRORS as exc:
                errors.append(exc)
                parsed = None
            if isinstance(parsed, Mapping):
                payload = parsed
        anchor = destination if destination is not None else meta_row
        if anchor is None:
            continue
        url, title, _domain = places.get(place_id, ("", "", ""))
        target_path = firefox_file_uri_to_path(str(destination["content"] or "")) if destination is not None else ""
        numbers, unread = read_numbers(total_bytes=payload.get("fileSize"), state=payload.get("state"))
        state, file_size = numbers["state"], numbers["total_bytes"]
        annotated_at = unix_micros_to_iso(anchor["dateAdded"])
        # WHY: the TRANSITION_DOWNLOAD visit carries the download start timestamp (the annotation date is the fallback);
        # a place's last_visit_date also moves with every later ordinary visit.
        ended_at = unix_millis_to_iso(payload.get("endTime"))
        end_ms = browser_int(payload.get("endTime")) if ended_at else None
        candidates = [date for date in started.get(place_id, []) if end_ms is None or date // 1000 <= end_ms]
        # WHY: Firefox replaces download annotations for each URL. The last preceding start owns the timestamp.
        started_at = unix_micros_to_iso(max(candidates)) if candidates else None
        if not started.get(place_id) and (end_ms is None or (browser_int(anchor["dateAdded"]) or 0) // 1000 <= end_ms):
            started_at = annotated_at
        downloads.append(
            firefox_download(
                source_table="moz_annos",
                source_row_id=browser_int(anchor["id"]),
                started_at=started_at,
                fields={
                    "source_url": url,
                    "target_path": target_path,
                    "current_path": target_path,
                    "total_bytes": file_size,
                    "received_bytes": file_size,
                    "state": state,
                    "state_name": FIREFOX_DOWNLOAD_STATES.get(state, "") if payload.get("state") is not None else "",
                    "ended_at": ended_at,
                    "url_chain": [url] if url else [],
                    "file_name": target_path.replace("/", "\\").rsplit("\\", 1)[-1],
                    "page_title": title,
                    "destination_file_uri": str(destination["content"] or "") if destination is not None else "",
                    "deleted": browser_flag(payload.get("deleted")),
                    "place_id": place_id,
                    "url_resolved": place_id in places,
                    "metadata_present": meta_row is not None,
                    "annotation_added_at": annotated_at,
                    "start_visit_candidate_count": len(candidates),
                    **unread,
                },
            )
        )
    return downloads


def extract_firefox_legacy_downloads(connection: sqlite3.Connection) -> list[dict[str, object]]:
    """Pre-Firefox-20 ``moz_downloads`` (downloads.sqlite); ``startTime``/``endTime``
    are PRTime microseconds."""
    if not sqlite_table_exists(connection, "moz_downloads"):
        return []
    select = select_columns(
        connection,
        "moz_downloads",
        ("id", "name", "source", "target", "tempPath", "startTime", "endTime", "state", "referrer", "currBytes", "maxBytes", "mimeType", "guid"),
    )
    downloads: list[dict[str, object]] = []
    for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM moz_downloads ORDER BY startTime, source_rowid"):
        target_path = firefox_file_uri_to_path(str(row["target"] or ""))
        numbers, unread = read_numbers(total_bytes=row["maxBytes"], received_bytes=row["currBytes"], state=row["state"])
        state, total_bytes = numbers["state"], numbers["total_bytes"]
        downloads.append(
            firefox_download(
                source_table="moz_downloads",
                source_row_id=browser_int(row["id"]) if row["id"] is not None else browser_int(row["source_rowid"]),
                started_at=unix_micros_to_iso(row["startTime"]),
                fields={
                    "source_url": str(row["source"] or ""),
                    "target_path": target_path,
                    "current_path": firefox_file_uri_to_path(str(row["tempPath"] or "")) or target_path,
                    "total_bytes": None if total_bytes is None else max(total_bytes, 0),
                    "received_bytes": numbers["received_bytes"],
                    "state": state,
                    "state_name": FIREFOX_DOWNLOAD_STATES.get(state, "") if row["state"] is not None else "",
                    "ended_at": unix_micros_to_iso(row["endTime"]),
                    "referrer": str(row["referrer"] or ""),
                    "mime_type": str(row["mimeType"] or ""),
                    "guid": str(row["guid"] or ""),
                    "url_chain": [str(row["source"])] if row["source"] else [],
                    "file_name": str(row["name"] or ""),
                    **unread,
                },
            )
        )
    return downloads


def firefox_bookmark_rows(
    context: BrowserRowContext,
    connection: sqlite3.Connection,
    source: Path,
    places: Mapping[int, tuple[str, str, str]],
) -> list[ArtifactRecord]:
    """``moz_bookmarks`` rows of type 1 joined to ``moz_places``; the folder path is
    rebuilt by walking ``parent`` upwards, bounded by a visited set and
    ``FIREFOX_BOOKMARK_MAX_DEPTH`` so a corrupt cycle cannot loop."""
    if not sqlite_table_exists(connection, "moz_bookmarks"):
        return []
    select = select_columns(
        connection,
        "moz_bookmarks",
        ("id", "type", "fk", "parent", "position", "title", "dateAdded", "lastModified", "guid"),
    )
    rows = list(connection.execute(f"SELECT rowid AS source_rowid, {select} FROM moz_bookmarks ORDER BY rowid"))
    nodes: dict[int, sqlite3.Row] = {}
    for row in rows:
        node_id = browser_int(row["id"]) if row["id"] is not None else browser_int(row["source_rowid"])
        if node_id is not None:
            nodes[node_id] = row

    def folder_path(parent_id: int | None) -> tuple[str, bool]:
        names: list[str] = []
        seen: set[int] = set()
        current = parent_id or 0
        truncated = False
        while current:
            if current in seen or len(seen) >= FIREFOX_BOOKMARK_MAX_DEPTH:
                truncated = True
                break
            seen.add(current)
            node = nodes.get(current)
            if node is None:
                truncated = True
                break
            name = str(node["title"] or "") or FIREFOX_BOOKMARK_ROOT_NAMES.get(str(node["guid"] or ""), "")
            if name:
                names.append(name)
            current = browser_int(node["parent"]) or 0
        names.reverse()
        return "/".join(names), truncated

    records: list[ArtifactRecord] = []
    for row in rows:
        kind = browser_int(row["type"])
        if kind != 1 and not (kind is None and row["fk"] is not None):
            continue
        place_id = browser_int(row["fk"])
        url, title, domain = _place(places, place_id)
        added = unix_micros_to_iso(row["dateAdded"])
        parent_id = browser_int(row["parent"])
        path, truncated = folder_path(parent_id)
        records.append(
            browser_row_record(
                context,
                "browser-bookmark",
                source,
                timestamp=added,
                timestamp_kind="added",
                source_table="moz_bookmarks",
                source_row_id=browser_int(row["id"]) if row["id"] is not None else browser_int(row["source_rowid"]),
                fields={
                    "name": str(row["title"] or "") or title,
                    "url": url,
                    "folder": path,
                    "date_added": added,
                    "date_last_used": None,
                    "guid": str(row["guid"] or ""),
                    "date_modified": unix_micros_to_iso(row["lastModified"]),
                    "domain": domain,
                    "position": browser_int(row["position"]),
                    "parent_id": parent_id,
                    "bookmark_type": FIREFOX_BOOKMARK_TYPES.get(kind or 1, ""),
                    "folder_path_truncated": truncated,
                    "url_resolved": place_id in places if place_id is not None else False,
                },
            )
        )
    return records


def firefox_formhistory_reader(context: BrowserRowContext):
    """``moz_formhistory`` as ``browser-autofill`` with the Chromium autofill detail
    keys; ``firstUsed``/``lastUsed`` are PRTime microseconds and the value only ever
    leaves as the bounded ``browser_pii_value`` preview."""

    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        if not sqlite_table_exists(connection, "moz_formhistory"):
            return []
        select = select_columns(
            connection, "moz_formhistory", ("id", "fieldname", "value", "timesUsed", "firstUsed", "lastUsed", "guid")
        )
        records: list[ArtifactRecord] = []
        for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM moz_formhistory ORDER BY firstUsed, source_rowid"):
            field_name = str(row["fieldname"] or "")
            created_at = unix_micros_to_iso(row["firstUsed"])
            numbers, unread = read_numbers(use_count=row["timesUsed"])
            records.append(
                browser_row_record(
                    context,
                    "browser-autofill",
                    source,
                    timestamp=created_at,
                    timestamp_kind="created",
                    source_table="moz_formhistory",
                    source_row_id=browser_int(row["id"]) if row["id"] is not None else browser_int(row["source_rowid"]),
                    fields={
                        "field_name": field_name,
                        **browser_pii_value(field_name, row["value"], default_mask=True),
                        **numbers,
                        "date_created": created_at,
                        "date_last_used": unix_micros_to_iso(row["lastUsed"]),
                        "guid": str(row["guid"] or ""),
                        **unread,
                    },
                )
            )
        return records

    return reader


def firefox_legacy_download_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        return firefox_download_records(context, source, extract_firefox_legacy_downloads(connection))

    return reader


def collect_firefox_profile_rows(*, provider: str, user: str, profile: str, places_path: Path) -> list[ArtifactRecord]:
    context = BrowserRowContext(provider=provider, user=user, browser="firefox", profile=profile)
    errors: list[ArtifactRecord] = []
    records: list[ArtifactRecord] = []
    if places_path.is_file():
        records.extend(browser_sqlite_rows(context, places_path, errors, firefox_places_reader(context)))
    for name, reader in (
        ("cookies.sqlite", firefox_cookie_reader),
        ("formhistory.sqlite", firefox_formhistory_reader),
        ("downloads.sqlite", firefox_legacy_download_reader),
    ):
        path = places_path.with_name(name)
        if path.is_file():
            records.extend(browser_sqlite_rows(context, path, errors, reader(context)))
    return [*records, *errors]

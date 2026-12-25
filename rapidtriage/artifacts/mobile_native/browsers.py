"""Browser history of phones: Chromium browsers through the desktop readers, and Safari's visits."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ...core.models import ArtifactRecord
from ..windows.browser.chromium_profile import collect_chromium_profile_rows
from ..windows.browser.row_records import BrowserRowContext, browser_row_record
from ..windows.browser.urls import normalize_host, safe_parse_url, search_term
from .constants import PARSER, PARSER_VERSION
from .reader import Database, integer, text_of
from .times import apple_time

BROWSERS = {
    "com.android.chrome": "chrome", "com.chrome.beta": "chrome-beta", "com.sec.android.app.sbrowser": "samsung-internet",
    "com.microsoft.emmx": "edge", "com.brave.browser": "brave", "com.opera.browser": "opera", "com.naver.whale": "whale",
}  # fmt: skip


def chromium_history(db: Database) -> Iterator[ArtifactRecord]:
    """Rows of the profile that holds this ``History``: visits, searches, downloads and the profile's other stores."""
    db.require("urls")
    profile = db.source.path.parent
    package = next((part for part in reversed(db.source.logical_path.lower().split("/")) if part in BROWSERS), "")
    match = re.search(r"([a-z0-9_]+(?:\.[a-z0-9_]+)+)/app_", db.source.logical_path.lower())
    browser = BROWSERS.get(package) or (match[1] if match else "chrome")
    for record in collect_chromium_profile_rows(
        provider=PARSER, user=str(db.base.get("android_user") or ""), browser=browser, profile=profile.name, profile_dir=profile
    ):
        # WHY: provenance: the hashes of ``base`` are those of History; rows of the profile's other files name their own file.
        own = record.details.get("source_path") == str(db.source.path.resolve())
        extra = db.base if own else {key: db.base[key] for key in ("platform", "mobile_acquisition_root", "mobile_acquisition_root_kind")}
        record.details = {**extra, **record.details}
        yield record


def safari_history(db: Database) -> Iterator[ArtifactRecord]:
    db.require("history_items", "history_visits")
    items = {row["rowid"]: row for row in db.select("history_items", ("url", "visit_count", "title"), needed=("url",))}
    context = BrowserRowContext(provider=PARSER, user="", browser="safari", profile="Default")
    columns = ("history_item", "visit_time", "title", "load_successful", "redirect_source", "redirect_destination", "origin")
    for row in db.select("history_visits", columns, needed=("history_item", "visit_time")):
        item = items.get(row["history_item"], {})
        url = text_of(item.get("url"))
        when = apple_time(row["visit_time"])
        shared = {
            "url": url,
            "title": text_of(row["title"] or item.get("title")),
            "domain": normalize_host(safe_parse_url(url).netloc),
        }
        cited = {**db.base, "timestamp_raw": when.raw, "timestamp_encoding": when.encoding, "timestamp_source": "column:visit_time"}
        for artifact_type, kind, fields in (
            ("browser-visit", "visited", {
                "visit_count": integer(item.get("visit_count")),
                "load_successful": None if row["load_successful"] is None else bool(row["load_successful"]),
                "redirect_source": row["redirect_source"],
                "redirect_destination": row["redirect_destination"],
                # WHY: provenance: Apple publishes no meaning of this code; it may tell visits of another device apart.
                "visit_origin_code": row["origin"],
            }),
            ("browser-search", "visited", {"term": search_term(url), "term_basis_ko": "방문한 주소의 검색어 칸에서 꺼냈습니다."}),
        ):  # fmt: skip
            if artifact_type == "browser-search" and not fields["term"]:
                continue
            record = browser_row_record(
                context, artifact_type, db.source.path, timestamp=when.iso or None, timestamp_kind=kind,
                source_table="history_visits", source_row_id=row["rowid"], fields={**shared, **fields},
            )  # fmt: skip
            record.details = {**record.details, **cited, "parser_version": PARSER_VERSION}
            yield record

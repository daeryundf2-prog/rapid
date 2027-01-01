"""Local threat-intelligence feeds and lookups."""

from __future__ import annotations

import csv
import json
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from urllib.parse import urlparse

from ..audit import compute_sha256
from ..evidence_text import json_sha256
from .ti_policy import (
    IOC_TI_GAP_ID,
    IOC_TI_TRUSTED_DIFF_BLOCKER_63,
    IndicatorSummaryError,
)
from .tokens import (
    HASH_RE,
    URL_RE,
    domain_indicator_status,
    hash_type,
    indicator_compare_key,
    normalize_url,
    valid_ipv4,
)


def load_ti_feeds(paths: Sequence[Path]) -> tuple[dict[tuple[str, str], dict[str, object]], list[dict[str, object]]]:
    feeds: dict[tuple[str, str], dict[str, object]] = {}
    sources: list[dict[str, object]] = []
    for path in paths:
        resolved = path.expanduser().resolve()
        if not resolved.is_file():
            raise IndicatorSummaryError(f"TI feed not found: {resolved}")
        if resolved.suffix.lower() == ".json":
            rows, metadata = read_ti_json_with_metadata(resolved)
        elif resolved.suffix.lower() == ".csv":
            rows = read_ti_csv(resolved)
            metadata = {}
        else:
            rows = read_ti_text(resolved)
            metadata = {}
        feed_source = {
            "path": str(resolved),
            "format": resolved.suffix.lower().lstrip(".") or "text",
            "name": str(metadata.get("name") or metadata.get("source") or resolved.name),
            "version": str(metadata.get("version") or ""),
            "sha256": compute_sha256(resolved),
            "size_bytes": resolved.stat().st_size,
            "indicator_count": 0,
            "local_only": True,
            "commercial_gap_ids": [IOC_TI_GAP_ID],
            "validation_status": "analyst-feed-provenance-review-required",
        }
        feed_rows = []
        for row, indicator_type, raw_value in feed_indicators(rows):
            value = normalize_feed_value(indicator_type, raw_value)
            if not value:
                continue
            feed_source["indicator_count"] = int(feed_source["indicator_count"]) + 1
            feed_row = build_ti_feed_row(
                row,
                indicator_type=indicator_type,
                value=value,
                feed_name=str(feed_source["name"]),
            )
            feed_rows.append(feed_row)
            entry = {
                "type": indicator_type,
                "value": value,
                "severity": str(row.get("severity") or row.get("risk") or "").strip(),
                "classification": str(row.get("classification") or row.get("label") or "").strip(),
                "source": str(row.get("source") or feed_source["name"]).strip(),
                "feed_name": str(feed_source["name"]),
                "feed_version": str(feed_source["version"]),
                "feed_path": str(resolved),
                "note": str(row.get("note") or row.get("description") or "").strip(),
                "commercial_gap_ids": [IOC_TI_GAP_ID],
                "validation_status": "analyst-feed-provenance-review-required",
                "feed_row_hash": feed_row["feed_row_hash"],
            }
            add_feed_entry(feeds, (indicator_type, value), entry)
        feed_manifest = build_ti_feed_manifest(feed_source=feed_source, feed_rows=feed_rows)
        feed_source["ti_feed_manifest"] = feed_manifest
        feed_source["ti_feed_manifest_hash"] = feed_manifest["manifest_hash"]
        sources.append(feed_source)
    return feeds, sources


def add_feed_entry(feeds: dict[tuple[str, str], dict[str, object]], key: tuple[str, str], entry: dict[str, object]) -> None:
    """Add ``entry`` under ``key``; a value listed again (in a later feed or row) is kept in ``other_feed_rows``.

    WHY: evidence provenance: two feeds may judge one value differently (malicious-c2 and benign-cdn); a match keeps
    the first listing and names every other one, and ``feed_conflict`` says when their judgements differ."""
    first = feeds.get(key)
    if first is None:
        feeds[key] = entry
        return
    others = first.setdefault("other_feed_rows", [])
    others.append({name: entry[name] for name in ("severity", "classification", "source", "feed_name", "feed_version", "feed_path", "note", "feed_row_hash")})
    first["feed_conflict"] = any(
        (row["severity"], row["classification"]) != (first["severity"], first["classification"]) for row in others
    )


def read_ti_json_with_metadata(path: Path) -> tuple[list[dict[str, object]], dict[str, object]]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise IndicatorSummaryError(f"invalid TI feed JSON: {path}") from exc
    if isinstance(payload, list):
        return ti_json_rows(payload), {}
    if isinstance(payload, Mapping):
        metadata = {}
        raw_metadata = payload.get("feed") or payload.get("plugin") or payload.get("metadata")
        if isinstance(raw_metadata, Mapping):
            metadata = dict(raw_metadata)
        if isinstance(payload.get("indicators"), list):
            return ti_json_rows(payload["indicators"]), metadata
        return [
            {"value": key, **dict(value)}
            for key, value in payload.items()
            if isinstance(value, Mapping) and key not in {"feed", "plugin", "metadata"}
        ], metadata
    raise IndicatorSummaryError(f"TI feed JSON must be a list or object: {path}")


def ti_json_rows(items: Sequence[object]) -> list[dict[str, object]]:
    """Rows of a JSON indicator list: objects, and bare strings that are an address, host name, URL or hash."""
    rows: list[dict[str, object]] = []
    for item in items:
        if isinstance(item, Mapping):
            rows.append(dict(item))
        elif isinstance(item, str) and (
            normalize_feed_type("", item) != "domain" or domain_indicator_status(item.strip()) == "accept"
        ):
            rows.append({"value": item})
    return rows


def read_ti_csv(path: Path) -> list[dict[str, object]]:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def read_ti_text(path: Path) -> list[dict[str, object]]:
    rows = []
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        rows.append({"value": value, "source": path.name})
    return rows


def lookup_ti_enrichment(
    indicator: Mapping[str, object],
    enrichment: Mapping[tuple[str, str], Mapping[str, object]],
) -> Mapping[str, object] | None:
    indicator_type = str(indicator.get("type") or "")
    value = str(indicator.get("value") or "")
    keys = [(indicator_type, normalize_feed_value(indicator_type, value), "exact")]
    if indicator_type == "url":
        host = urlparse(value).hostname
        if host:
            keys.append(("domain", host.lower(), "url-host-domain"))
    for feed_type, feed_value, matched_on in keys:
        key = (feed_type, feed_value)
        if key in enrichment:
            return {**dict(enrichment[key]), "matched_on": matched_on}
    return None


def build_ti_feed_row(
    row: Mapping[str, object],
    *,
    indicator_type: str,
    value: str,
    feed_name: str,
) -> dict[str, object]:
    row_core = {
        "type": indicator_type,
        "value": value,
        "severity": str(row.get("severity") or row.get("risk") or "").strip(),
        "classification": str(row.get("classification") or row.get("label") or "").strip(),
        "source": str(row.get("source") or feed_name).strip(),
        "note_hash": json_sha256({"note": str(row.get("note") or row.get("description") or "").strip()}),
    }
    return {**row_core, "feed_row_hash": json_sha256(row_core)}


def build_ti_feed_manifest(*, feed_source: Mapping[str, object], feed_rows: Sequence[Mapping[str, object]]) -> dict[str, object]:
    feed_row_hashes = [str(row.get("feed_row_hash") or "") for row in feed_rows if row.get("feed_row_hash")]
    manifest_core: dict[str, object] = {
        "manifest_version": "ioc-ti-feed-manifest-v1",
        "item_number": 63,
        "commercial_gap_ids": [IOC_TI_GAP_ID],
        "feed_name": str(feed_source.get("name") or ""),
        "feed_version": str(feed_source.get("version") or ""),
        "feed_path": str(feed_source.get("path") or ""),
        "feed_sha256": str(feed_source.get("sha256") or ""),
        "feed_size_bytes": int(feed_source.get("size_bytes") or 0),
        "indicator_count": int(feed_source.get("indicator_count") or 0),
        "feed_row_hash_count": len(feed_row_hashes),
        "feed_row_hashes": feed_row_hashes,
        "feed_rows_head_hash": json_sha256(feed_row_hashes),
        "local_only": True,
        "no_external_calls": True,
        "validation_status": "analyst-feed-provenance-review-required",
        "blockers": [
            "signed-feed-package-validation",
            "stix-taxii-import",
            "confidence-decay-workflow",
            IOC_TI_TRUSTED_DIFF_BLOCKER_63,
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": json_sha256(manifest_core)}


# WHY: feed formats name one type differently: STIX 2.1 observables and hash algorithms, MISP attributes, plain spellings.
FEED_TYPE_NAMES = {
    **dict.fromkeys(("ip", "ipv4", "ipv6", "ip-address", "address", "ipv4-addr", "ipv6-addr", "ip-src", "ip-dst"), "ip"),
    **dict.fromkeys(("domain", "hostname", "host", "fqdn", "domain-name"), "domain"),
    **dict.fromkeys(("url", "uri"), "url"),
    "md5": "md5",
    **dict.fromkeys(("sha1", "sha-1"), "sha1"),
    **dict.fromkeys(("sha256", "sha-256"), "sha256"),
}


def feed_indicators(rows: Sequence[Mapping[str, object]]) -> Iterator[tuple[Mapping[str, object], str, str]]:
    """``(row, indicator type, raw value)`` per indicator; a MISP composite (``ip-dst|port``) gives each known part."""
    for row in rows:
        stated, value = str(row.get("type") or "").strip().lower(), str(row.get("value") or "")
        names, values = stated.split("|"), value.split("|")
        parts = [(FEED_TYPE_NAMES[name], part) for name, part in zip(names, values) if name in FEED_TYPE_NAMES]
        if len(names) == 1 or len(names) != len(values) or not parts:
            parts = [(normalize_feed_type(stated, value), value)]
        for indicator_type, part in parts:
            yield row, indicator_type, part


def normalize_feed_type(stated: str, value: str) -> str:
    """The extractor's type for a feed row: the stated one when it is known, else the one the value has the form of."""
    known = FEED_TYPE_NAMES.get(stated.strip().lower())
    if known:
        return known
    text = value.strip()
    if URL_RE.search(text):
        return "url"
    if valid_ipv4(text):
        return "ip"
    if HASH_RE.fullmatch(text):
        return hash_type(text)
    return "domain"


def normalize_feed_value(indicator_type: str, value: str) -> str:
    text = value.strip()
    if indicator_type == "url":
        return indicator_compare_key("url", normalize_url(text))
    if indicator_type == "domain":
        return text.lower().strip(".")
    if indicator_type in {"md5", "sha1", "sha256"}:
        return text.lower()
    return text

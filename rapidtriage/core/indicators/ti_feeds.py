"""Local threat-intelligence feeds and lookups."""

from __future__ import annotations

import csv
import ipaddress
import json
import re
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
    classify_indicator,
    domain_indicator_status,
    hash_type,
    indicator_compare_key,
    normalize_url,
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
            ignored_texts = []
        elif resolved.suffix.lower() == ".csv":
            rows = read_ti_csv(resolved)
            metadata = {}
            ignored_texts = []
        else:
            rows, ignored_texts = read_ti_text(resolved)
            metadata = {}
        feed_source = {
            "path": str(resolved),
            "format": resolved.suffix.lower().lstrip(".") or "text",
            "name": str(metadata.get("name") or metadata.get("source") or resolved.name),
            "version": str(metadata.get("version") or ""),
            "sha256": compute_sha256(resolved),
            "size_bytes": resolved.stat().st_size,
            "indicator_count": 0,
            "skipped_value_count": 0,
            "skipped_value_samples": [],
            "skipped_range_count": 0,
            "skipped_range_samples": [],
            "ignored_text_count": len(ignored_texts),
            "ignored_text_samples": [text[:200] for text in ignored_texts[:5]],
            "local_only": True,
            "commercial_gap_ids": [IOC_TI_GAP_ID],
            "validation_status": "analyst-feed-provenance-review-required",
        }
        feed_rows = []
        for row, stated_type, raw_value in feed_indicators(rows):
            if not raw_value.strip():
                continue
            usable = usable_feed_value(stated_type, raw_value)
            if usable is None:
                # WHY: evidence coverage: a value no indicator can ever equal is not loaded but counted, so a feed
                # that seems to have been checked against the run does not hide its unusable lines.
                feed_source["skipped_value_count"] = int(feed_source["skipped_value_count"]) + 1
                samples = feed_source["skipped_value_samples"]
                if isinstance(samples, list) and len(samples) < 5:
                    samples.append(raw_value.strip()[:200])
                continue
            indicator_type, value = usable
            if indicator_type == "cidr" and not is_global_range(value):
                # WHY: block lists such as FireHOL level1 list the bogon ranges (10.0.0.0/8, 192.168.0.0/16, …) next to
                # attacker networks; loaded, every private address of the evidence would be a high-severity TI hit.
                feed_source["skipped_range_count"] = int(feed_source["skipped_range_count"]) + 1
                samples = feed_source["skipped_range_samples"]
                if isinstance(samples, list) and len(samples) < 5:
                    samples.append(value)
                feed_source["skipped_range_note"] = SKIPPED_RANGE_NOTE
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


FEED_ROW_FIELDS = ("severity", "classification", "source", "feed_name", "feed_version", "feed_path", "note", "feed_row_hash")


def add_feed_entry(feeds: dict[tuple[str, str], dict[str, object]], key: tuple[str, str], entry: dict[str, object]) -> None:
    """Add ``entry`` under ``key``; a value listed again (in a later feed or row) is kept in ``other_feed_rows``.

    WHY: evidence provenance: two feeds may judge one value differently (malicious-c2 and benign-cdn); a match keeps
    the first listing and names every other one, and ``feed_conflict`` says when their judgements differ."""
    first = feeds.get(key)
    if first is None:
        feeds[key] = entry
        return
    others = first.setdefault("other_feed_rows", [])
    others.append({name: entry[name] for name in FEED_ROW_FIELDS})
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


# WHY: format: a comment starts at "#" (most lists), ";" (Spamhaus DROP/EDROP) or "//" at the start of a line or after
# a space ("c2.example # cobalt strike", "1.10.16.0/20 ; SBL256894"); inside a value "#" is a URL fragment.
TEXT_FEED_COMMENT_RE = re.compile(r"(?:^|\s)(?:#|;|//).*$")
# WHY: format: a hosts-file blocklist line is "0.0.0.0 name [name ...]"; the sink address is not the indicator.
HOSTS_FILE_SINK_ADDRESSES = frozenset({"0.0.0.0", "127.0.0.1", "::", "::1"})


def read_ti_text(path: Path) -> tuple[list[dict[str, object]], list[str]]:
    """Rows of a text feed (the first word of a line without its comment, the names of a hosts-file line) and the
    text after that first word of each line, which is read as a comment."""
    rows = []
    ignored: list[str] = []
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        text = TEXT_FEED_COMMENT_RE.sub("", line).strip()
        words = text.split()
        if not words:
            continue
        if len(words) > 1 and words[0] in HOSTS_FILE_SINK_ADDRESSES:
            rows.extend({"value": word, "source": path.name} for word in words[1:])
            continue
        rows.append({"value": words[0], "source": path.name})
        if len(words) > 1:
            # WHY: a description after the value ("phish.example impersonates paypal.com") names hosts that are not evidence of
            # the listed indicator; loaded, paypal.com would be a malicious feed value. It is counted, not loaded.
            ignored.append(text[len(words[0]) :].strip())
    return rows, ignored


def fold_feed_urls(enrichment: Mapping[tuple[str, str], Mapping[str, object]]) -> dict[str, tuple[str, str]]:
    """The key of the first listed URL per lower-case spelling."""
    folded: dict[str, tuple[str, str]] = {}
    for key in enrichment:
        if key[0] == "url":
            folded.setdefault(key[1].lower(), key)
    return folded


def lookup_ti_enrichment(
    indicator: Mapping[str, object],
    enrichment: Mapping[tuple[str, str], Mapping[str, object]],
    folded_urls: Mapping[str, tuple[str, str]] | None = None,
) -> Mapping[str, object] | None:
    """The listing that matches ``indicator``. ``folded_urls`` is :func:`fold_feed_urls` of ``enrichment``."""
    indicator_type = str(indicator.get("type") or "")
    value = str(indicator.get("value") or "")
    if not enrichment:
        return None
    keys = [(indicator_type, normalize_feed_value(indicator_type, value), "exact")]
    if indicator_type == "url":
        # WHY: evidence coverage: many published lists write every URL in lower case. A listing that differs from the
        # evidence only in letter case is reported as that, never as an exact match.
        folded = (fold_feed_urls(enrichment) if folded_urls is None else folded_urls).get(keys[0][1].lower())
        if folded and keys[0][:2] not in enrichment:
            keys.append((*folded, "url-letter-case"))
        host = urlparse(value).hostname
        if host:
            keys.append(("domain", normalize_feed_value("domain", host), "url-host-domain"))
    if indicator_type == "ip" and classify_indicator("ip", value) == "global":
        # WHY: like rules, a range never matches a private, reserved or other non-global address of the evidence.
        keys.extend(("cidr", network, "cidr-range") for network in enclosing_networks(value))
    hits = [(enrichment[(feed_type, feed_value)], matched_on) for feed_type, feed_value, matched_on in keys if (feed_type, feed_value) in enrichment]
    if not hits:
        return None
    first, matched_on = hits[0]
    result = {**dict(first), "matched_on": matched_on}
    if len(hits) > 1:
        # WHY: evidence provenance: feed A may list 45.33.32.0/24 as malicious-c2 and feed B 45.33.32.156 as benign-cdn;
        # the closest listing (exact, then the narrowest range) leads and every other one is named with what it
        # matched on, so a disagreement between them is not hidden by the order of the keys.
        others = list(result.get("other_feed_rows") or [])
        for entry, other_matched_on in hits[1:]:
            for row in (entry, *(entry.get("other_feed_rows") or ())):
                others.append({**{name: row[name] for name in FEED_ROW_FIELDS}, "value": entry["value"], "matched_on": other_matched_on})
        result["other_feed_rows"] = others
        result["feed_conflict"] = any((row["severity"], row["classification"]) != (first["severity"], first["classification"]) for row in others)
    return result


# WHY: IANA special-purpose address registries (RFC 6890) and multicast/reserved space: no global host lives here.
NON_GLOBAL_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
        "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
        "224.0.0.0/3", "::/127", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32",
        "fc00::/7", "fe80::/10", "ff00::/8",
    )
)
SKIPPED_RANGE_NOTE = (
    "An address range that holds private, reserved or other non-global addresses is not loaded: it would make every "
    "such address of the evidence a TI hit. Addresses listed one by one are loaded."
)


def is_global_range(value: str) -> bool:
    """Whether the network ``value`` holds no private, reserved or other non-global address."""
    network = ipaddress.ip_network(value)
    return not any(network.overlaps(special) for special in NON_GLOBAL_NETWORKS if special.version == network.version)


def enclosing_networks(value: str) -> Iterator[str]:
    """Every network that holds the address ``value``, from the address itself to the widest, as ``ip_network`` text."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return
    bits = address.max_prefixlen
    number = int(address)
    for prefix in range(bits, -1, -1):
        shift = bits - prefix
        yield f"{type(address)(number >> shift << shift)}/{prefix}"


def usable_feed_value(stated_type: str, raw_value: str) -> tuple[str, str] | None:
    """``(type, normalized value)`` of a feed value that an indicator can equal; ``None`` for any other value.

    An address range (``203.0.113.0/24``) is a ``cidr`` that holds the ``ip`` indicators inside it."""
    text = raw_value.strip()
    if stated_type in {"ip", "domain"} and "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
            # WHY: in the CIDR format a /32 or /128 is one address, so it is listed one by one and not a range that others fall into.
            return ("ip", str(network.network_address)) if network.num_addresses == 1 else ("cidr", str(network))
        except ValueError:
            pass
    if stated_type == "ip":
        try:
            return "ip", str(ipaddress.ip_address(text))
        except ValueError:
            return None
    value = normalize_feed_value(stated_type, text)
    if not value or (stated_type == "domain" and domain_indicator_status(value) != "accept"):
        return None
    return stated_type, value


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
    try:
        ipaddress.ip_address(text)
    except ValueError:
        pass
    else:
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

"""Indicator extraction from payloads, JSONL records and streamed outputs."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from collections.abc import Iterable, Mapping, MutableMapping
from pathlib import Path
from urllib.parse import urlparse

from ..artifact_profiles import (
    iter_payload_records,
    payload_record_count,
    resolve_records_path,
)
from ..indicator_kernel import FieldPolicy, IndicatorBatch, Span
from ..json_stream import LazyArray, LazyObject, Scalar, file_mentions, open_json
from ..provider_progress import stage_tick
from .field_policy import (
    EVIDENCE_HASH_KEYS,
    EVIDENCE_NAMED_MAPS,
    EVIDENCE_PAYLOAD_MEMBERS,
    INDICATOR_EXCLUDED_ARTIFACT_TYPES,
    PROVENANCE_LEAF_KEYS,
    PROVENANCE_LEAF_SUFFIXES,
    PROVENANCE_SUBTREE_KEYS,
    PROVENANCE_SUBTREE_PREFIX,
    PROVENANCE_SUBTREE_SUFFIXES,
    has_ip_context_key,
    is_evidence_hash_field,
    is_evidence_named_map,
    is_payload_head,
    is_provenance_leaf,
    is_provenance_subtree,
    pointer_field_key,
)
from .row_walk import (
    CONTEXT_KEYS,
    MAX_SCALAR_LENGTH,
    RowRules,
    context_from_mapping,
    escape_pointer,
    iter_scalar_contexts,
    note_long_field,
)
from .scanner_hits import add_ioc_scanner_hit_from_dict, iter_ioc_hit_contexts
from .tokens import (
    EMPTY_OR_PLACEHOLDER_HASHES,
    HASH_LABEL_RE,
    HASH_RE,
    IP_RE,
    NAME_LIKE_FIELD_RE,
    URL_RE,
    domain_indicator_status,
    hash_type,
    indicator_compare_key,
    ipv4_indicator_status,
    may_hold_indicator,
    normalize_url,
    standalone_hash_blob_reason,
    url_end,
    url_indicator_status,
)

PROGRESS_ROWS = 1_000
"""Rows between two progress reports."""


def collect_indicators_from_artifact_records(
    payload: Mapping[str, object],
    payload_path: Path,
    accumulator: MutableMapping[tuple[str, str], dict[str, object]],
    scanner_accumulator: MutableMapping[tuple[str, str, str], dict[str, object]],
    *,
    source: Mapping[str, str],
    max_sources_per_indicator: int,
    rejections: Counter[str] | None = None,
    batch: IndicatorBatch | None = None,
    row_rules: RowRules | None = None,
) -> None:
    """Scan a JSONL-backed per-kind payload one row at a time.

    Pointers keep the inline shape (``/artifacts/<index>/...``). Rows are
    scanned as stored: constant blocks hoisted to ``artifact_type_profiles``
    are scanned once there instead of once per row.
    """
    head = {key: value for key, value in payload.items() if key != "artifacts"}
    wanted = may_hold_indicator if batch is None else None
    nested_hits = list(iter_ioc_hit_contexts(head, pointer="", include_root=False))
    for pointer, value, context in iter_scalar_contexts(head, wanted=wanted, rejections=rejections, row_rules=row_rules):
        collect_indicators_from_text(
            value,
            accumulator,
            source={**source, "pointer": pointer, **context},
            max_sources_per_indicator=max_sources_per_indicator,
            rejections=rejections,
            batch=batch,
        )

    records_path = resolve_records_path(payload, payload_path)
    rows_hold_hits = records_path is None or not records_path.is_file() or file_mentions(records_path, "ioc_hits")

    def scan_row(index: int, row: Mapping[str, object], row_batch: IndicatorBatch | None) -> int:
        if str(row.get("artifact_type") or "") in INDICATOR_EXCLUDED_ARTIFACT_TYPES:
            return 0
        row_pointer = f"/artifacts/{index}"
        if rows_hold_hits:
            nested_hits.extend(iter_ioc_hit_contexts(row, pointer=row_pointer, include_root=False))
        scalars = 0
        for pointer, value, context in iter_scalar_contexts(row, row_pointer, wanted=wanted, rejections=rejections, row_rules=row_rules):
            scalars += 1
            collect_indicators_from_text(
                value,
                accumulator,
                source={**source, "pointer": pointer, **context},
                max_sources_per_indicator=max_sources_per_indicator,
                rejections=rejections,
                batch=row_batch,
            )
        return scalars

    def apply_hit(text: str, pointer: str, context: dict[str, str], spans: list[Span] | None) -> None:
        collect_indicators_from_text(
            text,
            accumulator,
            source={**source, "pointer": pointer, **context},
            max_sources_per_indicator=max_sources_per_indicator,
            rejections=rejections,
            spans=spans,
        )

    if row_rules is None and batch is not None and records_path is not None and records_path.is_file():
        # Rows the worker returns are scanned here with Python, unbatched,
        # so they stay in file order between natively matched rows.
        batch.scan_jsonl(records_path, NATIVE_FIELD_POLICY, apply_hit, lambda index, row: scan_row(index, row, None))
    else:
        row_count = payload_record_count(payload)
        for index, row in enumerate(iter_payload_records(payload, payload_path=payload_path, expand=False)):
            if index % PROGRESS_ROWS == 0:
                stage_tick(f"지표 찾는 중 · {source['output'].removeprefix('artifacts_')} 행", index, row_count)
            scan_row(index, row, batch)
    hit_contexts = nested_hits or list(iter_ioc_hit_contexts(head, pointer="", include_root=True))
    for pointer, hit, context in hit_contexts:
        add_ioc_scanner_hit_from_dict(
            scanner_accumulator,
            hit,
            pointer=pointer,
            context=context,
            source=source,
            max_sources_per_hit=max_sources_per_indicator,
        )


# The traversal policy above, as applied by the opt-in JSONL worker.
NATIVE_FIELD_POLICY = FieldPolicy(
    max_scalar=MAX_SCALAR_LENGTH,
    excluded_types=INDICATOR_EXCLUDED_ARTIFACT_TYPES,
    subtree_keys=PROVENANCE_SUBTREE_KEYS,
    subtree_suffixes=PROVENANCE_SUBTREE_SUFFIXES,
    subtree_prefixes=(PROVENANCE_SUBTREE_PREFIX,),
    leaf_keys=PROVENANCE_LEAF_KEYS,
    evidence_hash_keys=EVIDENCE_HASH_KEYS,
    leaf_suffixes=PROVENANCE_LEAF_SUFFIXES,
    context_keys=CONTEXT_KEYS,
    evidence_named_maps=EVIDENCE_NAMED_MAPS,
)


def collect_indicators_from_text(
    text: str,
    accumulator: MutableMapping[tuple[str, str], dict[str, object]],
    *,
    source: Mapping[str, str],
    max_sources_per_indicator: int,
    rejections: Counter[str] | None = None,
    batch: IndicatorBatch | None = None,
    spans: list[Span] | None = None,
) -> None:
    if batch is not None:
        batch.add(text, source)
        return
    if spans is None:
        urls = [(match.start(), text[match.start() : url_end(text, match.start(), match.end())]) for match in URL_RE.finditer(text)]
        ip_spans = map(re.Match.span, IP_RE.finditer(text))
        hash_spans = map(re.Match.span, HASH_RE.finditer(text))
    else:
        urls = [(start, text[start : url_end(text, start, end)]) for family, start, end in spans if family == 0]
        ip_spans = ((start, end) for family, start, end in spans if family == 1)
        hash_spans = ((start, end) for family, start, end in spans if family == 2)
    hosts: list[tuple[int, int]] = []
    for url_start, raw_url in urls:
        url = normalize_url(raw_url)
        if not url:
            continue
        url_status = url_indicator_status(url)
        if url_status != "accept":
            if rejections is not None:
                rejections[f"url:{url_status}"] += 1
            continue
        add_indicator(accumulator, "url", url, source, max_sources_per_indicator=max_sources_per_indicator)
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            begin = url_start + url.index("://") + 3 + parsed.netloc.lower().rindex(host)
            hosts.append((begin, begin + len(host)))
            add_indicator(accumulator, "ip", str(address), source, max_sources_per_indicator=max_sources_per_indicator)
            continue
        domain_status = domain_indicator_status(host)
        if domain_status == "accept":
            add_indicator(accumulator, "domain", host, source, max_sources_per_indicator=max_sources_per_indicator)
        elif rejections is not None:
            rejections[f"domain:{domain_status}"] += 1
    pointer = str(source.get("pointer") or "")
    field_key = pointer_field_key(pointer)
    if ":" in text and has_ip_context_key(field_key):
        try:
            literal = text.strip()
            if literal.startswith("["):
                bracketed = re.fullmatch(r"\[([^\]]+)\](?::([0-9]{1,5}))?", literal)
                if not bracketed or (bracketed[2] and int(bracketed[2]) > 65535):
                    raise ValueError
                literal = bracketed[1]
            address = ipaddress.IPv6Address(literal)
        except ValueError:
            pass
        else:
            add_indicator(accumulator, "ip", str(address), source, max_sources_per_indicator=max_sources_per_indicator)
            hosts.append((0, len(text)))
    for start, end in ip_spans:
        if any(left <= start and end <= right for left, right in hosts):
            continue
        status = ipv4_indicator_status(text, start, end, field_key)
        if status not in {"accept", "private"}:
            if rejections is not None:
                rejections[f"ip:{status}"] += 1
            continue
        add_indicator(accumulator, "ip", text[start:end], source, max_sources_per_indicator=max_sources_per_indicator)
    hash_field = is_evidence_hash_field(pointer, field_key)
    name_like_field = bool(NAME_LIKE_FIELD_RE.search(field_key))
    stripped = text.strip().lower()
    for start, end in hash_spans:
        raw_hash = text[start:end]
        lowered = raw_hash.lower()
        if lowered in EMPTY_OR_PLACEHOLDER_HASHES or len(set(lowered)) <= 2:
            if rejections is not None:
                rejections["hash:empty-or-placeholder"] += 1
            continue
        labeled = (
            "/" not in field_key
            and "\\" not in field_key
            and bool(HASH_LABEL_RE.search(text[max(0, start - 16) : start]))
        )
        standalone = stripped == lowered and not name_like_field
        if standalone and not hash_field:
            # A bare hex value counts only in a field that may hold a hash:
            # never in a binary-blob field (SOCKADDR ClientAddress, Transport,
            # WER DynamicSig/bucket, Binary/Data), and an EventData value only
            # under a hash-named field.
            blob_reason = standalone_hash_blob_reason(pointer, field_key, lowered)
            if blob_reason:
                if rejections is not None:
                    rejections[f"hash:{blob_reason}"] += 1
                continue
        if not (hash_field or labeled or standalone):
            if rejections is not None:
                rejections["hash:not-hash-field"] += 1
            continue
        add_indicator(
            accumulator,
            hash_type(raw_hash),
            raw_hash.lower(),
            source,
            max_sources_per_indicator=max_sources_per_indicator,
        )


def add_indicator(
    accumulator: MutableMapping[tuple[str, str], dict[str, object]],
    indicator_type: str,
    value: str,
    source: Mapping[str, str],
    *,
    max_sources_per_indicator: int,
) -> None:
    key = (indicator_type, indicator_compare_key(indicator_type, value))
    if key not in accumulator:
        accumulator[key] = {"type": indicator_type, "value": value, "count": 0, "sources": []}
        if indicator_type == "url":
            accumulator[key]["value_fold"] = key[1]
    record = accumulator[key]
    record["count"] = int(record["count"]) + 1
    sources = record["sources"]
    if not isinstance(sources, list):
        return
    compact_source = {key: val for key, val in source.items() if val}
    # WHY: A display cap can hide the source record of a confirmed rule match.
    if (row := compact_source.pop("_rule_ids", None)) and (ids := row.ids(indicator_type, value)):
        record.setdefault("_rule_ids", set()).update(ids)
    if compact_source in sources:
        return
    if len(sources) < max_sources_per_indicator:
        sources.append(compact_source)
    else:
        # WHY: Output schema contract: only a source the cap left out makes the indicator's source list incomplete;
        # a repeat of a listed source does not.
        record["sources_truncated"] = True


def collect_indicators_from_stream(
    path: Path,
    accumulator: MutableMapping[tuple[str, str], dict[str, object]],
    scanner_accumulator: MutableMapping[tuple[str, str, str], dict[str, object]],
    *,
    source: Mapping[str, str],
    max_sources_per_indicator: int,
    rejections: Counter[str] | None = None,
    batch: IndicatorBatch | None = None,
    row_rules: RowRules | None = None,
) -> None:
    """Collect indicators and scanner IOC hits from an output too large to load.

    Performs a single ``json_stream`` walk so each array item or object
    member is materialized one at a time. Scalar coverage matches
    ``iter_scalar_contexts`` — one evidence row at a time — but the
    per-object emit order differs (siblings are buffered so their context
    is complete), which can change which capped sources are recorded. The
    nested-before-root ``ioc_hits`` fallback matches
    collect_ioc_scanner_hits_from_payload.
    """
    pending_root_hits: list[tuple[str, Mapping[str, object], dict[str, str]]] = []
    nested_hit_seen = False
    with open_json(path) as root:
        for event in _iter_stream_events(root, pointer="", rejections=rejections, row_rules=row_rules):
            kind = event[0]
            if kind == "scalar":
                _, pointer, text, context = event
                collect_indicators_from_text(
                    text,
                    accumulator,
                    source={**source, "pointer": pointer, **context},
                    max_sources_per_indicator=max_sources_per_indicator,
                    rejections=rejections,
                    batch=batch,
                )
            elif kind == "ioc_root":
                _, pointer, hit, context = event
                pending_root_hits.append((pointer, hit, context))
            else:
                _, pointer, hit, context = event
                nested_hit_seen = True
                add_ioc_scanner_hit_from_dict(
                    scanner_accumulator,
                    hit,
                    pointer=pointer,
                    context=context,
                    source=source,
                    max_sources_per_hit=max_sources_per_indicator,
                )
    if not nested_hit_seen:
        for pointer, hit, context in pending_root_hits:
            add_ioc_scanner_hit_from_dict(
                scanner_accumulator,
                hit,
                pointer=pointer,
                context=context,
                source=source,
                max_sources_per_hit=max_sources_per_indicator,
            )


def _iter_stream_events(
    node: object,
    pointer: str,
    rejections: Counter[str] | None,
    row_rules: RowRules | None,
) -> Iterable[tuple]:
    """Yield ``("scalar"|"ioc"|"ioc_root", pointer, payload, context)``.

    Mirrors iter_scalar_contexts + iter_ioc_hit_contexts over json_stream
    lazy nodes in one pass. ``ioc_root`` marks root-level ``ioc_hits``
    entries so callers can apply the nested-first fallback.
    """
    if isinstance(node, Scalar):
        return
    if isinstance(node, LazyArray):
        for index, item in enumerate(node.items(lazy=True)):
            row_pointer = f"{pointer}/{index}"
            if pointer == "/providers":
                yield from _iter_stream_events(item, row_pointer, rejections, row_rules)
                continue
            # WHY: Fields preceding artifact_type or source_url affect the decision. One complete record suffices.
            row = item.materialize()
            if isinstance(row, Mapping) and str(row.get("artifact_type") or "") in INDICATOR_EXCLUDED_ARTIFACT_TYPES:
                continue
            for entry in iter_scalar_contexts(row, row_pointer, rejections=rejections, row_rules=row_rules):
                yield "scalar", *entry
            for hit in iter_ioc_hit_contexts(row, pointer=row_pointer, include_root=False):
                yield "ioc", *hit
        return
    if not isinstance(node, LazyObject):
        return
    scalars: dict[str, object] = {}
    scalar_order: list[str] = []
    hits: list[tuple[str, Mapping[str, object]]] = []
    head = is_payload_head(pointer)
    for key, child in node.members():
        if head and key not in EVIDENCE_PAYLOAD_MEMBERS and not (key == "ioc_hits" and isinstance(child, LazyArray)):
            continue
        if isinstance(child, Scalar):
            scalars[key] = child.value
            if not is_provenance_leaf(str(key)) or is_evidence_named_map(pointer):
                scalar_order.append(key)
        elif key != "ioc_hits" and is_provenance_subtree(str(key)) and not is_evidence_named_map(pointer):
            continue  # lazy child is skipped by the members() cursor
        elif key == "ioc_hits" and isinstance(child, LazyArray):
            for index, hit in enumerate(child.items()):
                hit_pointer = f"{pointer}/ioc_hits/{index}"
                if isinstance(hit, Mapping):
                    hits.append((hit_pointer, hit))
        else:
            # Lazy containers must be consumed while the parent members()
            # cursor is positioned on them — deferring past the loop leaves
            # the reader beyond the child's bytes.
            yield from _iter_stream_events(child, f"{pointer}/{escape_pointer(str(key))}", rejections, row_rules)
    context = context_from_mapping(scalars)
    for key in scalar_order:
        item = scalars[key]
        if item is None:
            continue
        text = str(item)
        if len(text) > MAX_SCALAR_LENGTH:
            note_long_field(text, rejections)
        elif text:
            yield "scalar", f"{pointer}/{escape_pointer(str(key))}", text, context
    tag = "ioc_root" if not pointer else "ioc"
    for hit_pointer, hit in hits:
        yield tag, hit_pointer, hit, context

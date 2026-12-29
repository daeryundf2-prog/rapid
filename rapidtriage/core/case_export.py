"""CASE/UCO JSON-LD export for case database contents.

R-7a: Rapid does not bundle a CASE/UCO library, so this module emits
spec-shaped JSON-LD by hand. The document follows the CASE/UCO namespace
conventions (``uco-core``, ``uco-observable``, ``case-investigation``) so a
downstream CASE-aware consumer can map it onto real ontology classes.
"""
from __future__ import annotations

import datetime as dt
import itertools
import platform
import sqlite3
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path, PureWindowsPath

from .. import __version__
from .audit import compute_sha256
from .case_db.base import CaseDatabaseError, normalize_identifier
from .case_db.given_case_id import stored_case_id
from .case_db.helpers import (
    count_rows,
    event_time_for_review,
    legacy_date_event,
    parse_json_object,
)
from .case_db.schema import artifact_row_data_json, get_schema_version
from .case_db.superseded import left_out_rows
from .docs import write_result
from .evidence_text import flagged, stored_path
from .filetime import LOCAL_TIMEZONE_LABELS, is_date_only
from .sqlite_files import SIDECAR_SUFFIXES, sidecar

__all__ = [
    "CASE_UCO_CONTEXT",
    "CASE_UCO_EXPORT_VERSION",
    "CaseExportError",
    "build_case_uco_document",
    "build_case_uco_export_receipt",
    "case_uco_default_output",
    "check_case_export_path",
    "export_case_uco_jsonld",
    "resolve_case_uco_output",
]

CASE_UCO_EXPORT_VERSION = "case-uco-jsonld-export-v1"
CASE_UCO_DEFAULT_MAX_ROWS = 25000
CASE_UCO_CONTEXT: dict[str, str] = {
    "kb": "https://rapidtriage.local/kb/",
    "xsd": "http://www.w3.org/2001/XMLSchema#",
    "uco-action": "https://ontology.unifiedcyberontology.org/uco/action/",
    "uco-core": "https://ontology.unifiedcyberontology.org/uco/core/",
    "uco-observable": "https://ontology.unifiedcyberontology.org/uco/observable/",
    "uco-types": "https://ontology.unifiedcyberontology.org/uco/types/",
    "uco-vocabulary": "https://ontology.unifiedcyberontology.org/uco/vocabulary/",
    "case-investigation": "https://ontology.caseontology.org/case/investigation/",
    "rapidtriage": "https://rapidtriage.local/schema/",
}
_HASH_COLUMNS: tuple[tuple[str, str], ...] = (
    ("MD5", "hash_md5"),
    ("SHA1", "hash_sha1"),
    ("SHA256", "hash_sha256"),
)
_EXPORT_TABLES: tuple[str, ...] = (
    "evidence_source",
    "file_record",
    "artifact",
    "event",
    "hash_record",
    "acquisition_metadata",
)


class CaseExportError(ValueError):
    """Raised when a case export request is invalid."""


def _iso_literal(value: object) -> dict[str, str] | None:
    text = str(value or "").strip()
    if not text:
        return None
    return {"@type": "xsd:dateTime", "@value": text}


def _node_id(kind: str, citation_id: str, row_id: object) -> str:
    slug = normalize_identifier(str(citation_id or ""), fallback=f"{kind}-{row_id}")
    return f"kb:{kind}-{slug}"


def _hash_facets(row: Mapping[str, object]) -> list[dict[str, object]]:
    hashes: list[dict[str, object]] = []
    for method, column in _HASH_COLUMNS:
        value = str(row.get(column) or "").strip()
        if not value:
            continue
        hashes.append(
            {
                "@type": "uco-types:Hash",
                "uco-types:hashMethod": {"@type": "uco-vocabulary:HashNameVocab", "@value": method},
                "uco-types:hashValue": {"@type": "xsd:hexBinary", "@value": value.lower()},
            }
        )
    return hashes


def _file_record_node(row: Mapping[str, object]) -> dict[str, object]:
    path = str(row["path"] or "")
    parsed = PureWindowsPath(path) if PureWindowsPath(path).drive or ("\\" in path and "/" not in path) else Path(path)
    name = parsed.name or path or str(row["citation_id"])
    file_facet: dict[str, object] = {
        "@type": "uco-observable:FileFacet",
        "uco-observable:fileName": name,
        "uco-observable:filePath": path,
        "uco-observable:extension": str(row["extension"] or ""),
        "uco-observable:isAllocated": not bool(row["is_deleted"]),
    }
    if row["size_bytes"] is not None:
        file_facet["uco-observable:sizeInBytes"] = int(row["size_bytes"])
    recorded_days: dict[str, object] = {}
    for key, column in (
        ("modifiedTime", "modified_at"),
        ("accessedTime", "accessed_at"),
        ("createdTime", "created_at"),
        ("metadataChangeTime", "changed_at"),
    ):
        value = str(row[column] or "").strip()
        if is_date_only(value):
            # WHY: xsd:dateTime needs a time of day (XML Schema 1.1 Part 2, 3.3.7); a FAT access timestamp is a date.
            recorded_days[f"rapidtriage:{key}Date"] = {"@type": "xsd:date", "@value": value}
        elif value:
            file_facet[f"uco-observable:{key}"] = {"@type": "xsd:dateTime", "@value": value}
    content_facet: dict[str, object] = {"@type": "uco-observable:ContentDataFacet"}
    if row["size_bytes"] is not None:
        content_facet["uco-observable:sizeInBytes"] = int(row["size_bytes"])
    hashes = _hash_facets(row)
    if hashes:
        content_facet["uco-observable:hash"] = hashes
    node: dict[str, object] = {
        "@id": _node_id("file", str(row["citation_id"]), row["id"]),
        "@type": ["uco-core:UcoObject", "uco-observable:ObservableObject", "uco-observable:File"],
        "uco-core:name": name,
        "uco-core:hasFacet": [file_facet, content_facet],
        "rapidtriage:citationId": str(row["citation_id"]),
        "rapidtriage:fileRecordId": int(row["id"]),
        "rapidtriage:isDeleted": bool(row["is_deleted"]),
        **recorded_days,
        "rapidtriage:isRecovered": bool(row["is_recovered"]),
    }
    if row["mime_type"]:
        node["rapidtriage:mimeType"] = str(row["mime_type"])
    return node


def _artifact_node(row: Mapping[str, object]) -> dict[str, object]:
    data = parse_json_object(artifact_row_data_json(row) or "{}")
    facet: dict[str, object] = {
        "@type": "rapidtriage:ArtifactFacet",
        "rapidtriage:artifactType": str(row["artifact_type"]),
        "rapidtriage:parserName": str(row["parser_name"] or ""),
        "rapidtriage:parserVersion": str(row["parser_version"] or ""),
        "rapidtriage:data": data,
    }
    if row["confidence"] is not None:
        facet["rapidtriage:confidence"] = float(row["confidence"])
    node: dict[str, object] = {
        "@id": _node_id("artifact", str(row["citation_id"]), row["id"]),
        "@type": ["uco-core:UcoObject", "uco-observable:ObservableObject"],
        "uco-core:name": str(row["title"] or row["artifact_type"]),
        "uco-core:hasFacet": [facet],
        "rapidtriage:citationId": str(row["citation_id"]),
        "rapidtriage:artifactId": int(row["id"]),
        "rapidtriage:artifactType": str(row["artifact_type"]),
    }
    if row["summary"]:
        node["uco-core:description"] = str(row["summary"])
    created = _iso_literal(row["created_at"])
    if created:
        node["uco-core:objectCreatedTime"] = created
    return node


def _event_node(row: Mapping[str, object], file: Mapping[str, object] | None = None) -> dict[str, object]:
    node: dict[str, object] = {
        "@id": _node_id("event", str(row["citation_id"]), row["id"]),
        "@type": ["uco-core:UcoObject", "uco-action:Action"],
        "uco-core:name": str(row["event_type"]),
        "uco-action:name": str(row["action"] or row["event_type"]),
        "uco-action:description": str(row["description"] or ""),
        "rapidtriage:citationId": str(row["citation_id"]),
        "rapidtriage:eventId": int(row["id"]),
        "rapidtriage:eventType": str(row["event_type"]),
        "rapidtriage:eventSource": str(row["source"] or ""),
    }
    recorded = event_time_for_review(row, file)
    timestamp = _iso_literal(recorded)
    if is_date_only(recorded):
        node["rapidtriage:startDate"] = {"@type": "xsd:date", "@value": recorded[:10]}
        node["rapidtriage:timePrecision"] = "date"
    elif timestamp:
        node["uco-action:startTime"] = timestamp
        if legacy_date_event(row):
            node["rapidtriage:timePrecision"] = "date"
    zone = str(row.get("timezone") or "")
    if zone:
        node["rapidtriage:timezone"] = zone
        node["rapidtriage:timeZoneStatus"] = (
            "wall-clock-zone-undetermined" if zone in LOCAL_TIMEZONE_LABELS else
            "date-only" if node.get("rapidtriage:timePrecision") == "date" else "utc-instant"
        )
    if row.get("timestamp_kind"):
        node["rapidtriage:timestampKind"] = str(row["timestamp_kind"])
    if row["actor"]:
        node["uco-action:actor"] = {"uco-core:name": str(row["actor"])}
    if row["confidence"] is not None:
        node["rapidtriage:confidence"] = float(row["confidence"])
    return node


def _hash_target_citation(row: Mapping[str, object], citations: Mapping[tuple[str, str], str]) -> str:
    """Citation id of a hash record's target: imports store the target's row id, other writers its citation id."""
    target_id = str(row["target_id"] or "")
    return citations.get((str(row["target_type"] or ""), target_id), target_id)


def _hash_record_node(row: Mapping[str, object], citations: Mapping[tuple[str, str], str]) -> dict[str, object]:
    facet = {
        "@type": "rapidtriage:HashRecordFacet",
        "rapidtriage:hashScope": str(row["hash_scope"] or ""),
        "rapidtriage:targetType": str(row["target_type"] or ""),
        "rapidtriage:targetCitationId": _hash_target_citation(row, citations),
        "rapidtriage:calculatedAt": str(row["calculated_at"] or ""),
    }
    return {
        "@id": _node_id("hash", str(row["citation_id"]), row["id"]),
        "@type": ["uco-core:UcoObject", "uco-observable:ObservableObject"],
        "uco-core:name": f"{row['algorithm']} {row['hash_scope']} hash",
        "uco-core:hasFacet": [
            facet,
            {
                "@type": "uco-observable:ContentDataFacet",
                "uco-observable:hash": [
                    {
                        "@type": "uco-types:Hash",
                        "uco-types:hashMethod": {
                            "@type": "uco-vocabulary:HashNameVocab",
                            "@value": str(row["algorithm"]).upper(),
                        },
                        "uco-types:hashValue": {
                            "@type": "xsd:hexBinary",
                            "@value": str(row["value"]).lower(),
                        },
                    }
                ],
            },
        ],
        "rapidtriage:citationId": str(row["citation_id"]),
        "rapidtriage:hashRecordId": int(row["id"]),
    }


def _relationship_node(
    rel_id: str,
    *,
    source: str,
    target: str,
    kind: str,
) -> dict[str, object]:
    return {
        "@id": rel_id,
        "@type": ["uco-core:UcoObject", "uco-observable:ObservableRelationship"],
        "uco-core:source": {"@id": source},
        "uco-core:target": {"@id": target},
        "uco-core:kindOfRelationship": kind,
        "uco-core:isDirectional": True,
    }


def _evidence_provenance_node(
    row: Mapping[str, object],
    *,
    child_ids: Sequence[str],
    acquisition: Mapping[str, object] | None,
) -> dict[str, object]:
    citation_id = str(row["citation_id"])
    node: dict[str, object] = {
        "@id": _node_id("provenance", citation_id, row["id"]),
        "@type": ["uco-core:UcoObject", "case-investigation:ProvenanceRecord"],
        "uco-core:name": str(row["display_name"] or citation_id),
        "uco-core:description": (
            f"{row['source_type']} evidence source imported from {row['original_path']}"
        ),
        "case-investigation:exhibitNumber": citation_id,
        "rapidtriage:citationId": citation_id,
        "rapidtriage:evidenceSourceId": int(row["id"]),
        "rapidtriage:sourceType": str(row["source_type"] or ""),
        "rapidtriage:originalPath": str(row["original_path"] or ""),
        "rapidtriage:stagedPath": str(row["staged_path"] or ""),
        "rapidtriage:sourceStatus": str(row["status"] or ""),
        "rapidtriage:detectedFormat": str(row["detected_format"] or ""),
        "rapidtriage:adapterName": str(row["adapter_name"] or ""),
        "rapidtriage:adapterVersion": str(row["adapter_version"] or ""),
    }
    added = _iso_literal(row["added_at"])
    if added:
        node["uco-core:objectCreatedTime"] = added
    hashes = _hash_facets(row)
    if hashes or row["size_bytes"] is not None:
        content_facet: dict[str, object] = {"@type": "uco-observable:ContentDataFacet"}
        if row["size_bytes"] is not None:
            content_facet["uco-observable:sizeInBytes"] = int(row["size_bytes"])
        if hashes:
            content_facet["uco-observable:hash"] = hashes
        node["uco-core:hasFacet"] = [content_facet]
    if child_ids:
        node["uco-core:object"] = [{"@id": child_id} for child_id in child_ids]
    if acquisition:
        node["rapidtriage:acquisition"] = {
            key: str(acquisition.get(key) or "")
            for key in (
                "citation_id",
                "operator",
                "acquisition_started_at",
                "acquisition_completed_at",
                "source_identifier",
                "write_blocker",
                "acquisition_tool",
                "acquisition_tool_version",
                "whole_source_sha256",
                "notes",
            )
            if str(acquisition.get(key) or "")
        }
    return node


def _acquisition_provenance_node(row: Mapping[str, object], *, linked_id: str | None) -> dict[str, object]:
    citation_id = str(row["citation_id"])
    node: dict[str, object] = {
        "@id": _node_id("acquisition", citation_id, row["id"]),
        "@type": ["uco-core:UcoObject", "case-investigation:ProvenanceRecord"],
        "uco-core:name": f"acquisition metadata {citation_id}",
        "uco-core:description": str(row["notes"] or "acquisition record"),
        "case-investigation:exhibitNumber": citation_id,
        "rapidtriage:citationId": citation_id,
        "rapidtriage:operator": str(row["operator"] or ""),
        "rapidtriage:acquisitionTool": str(row["acquisition_tool"] or ""),
        "rapidtriage:acquisitionToolVersion": str(row["acquisition_tool_version"] or ""),
        "rapidtriage:sourceIdentifier": str(row["source_identifier"] or ""),
        "rapidtriage:writeBlocker": str(row["write_blocker"] or ""),
    }
    if row["whole_source_sha256"]:
        node["rapidtriage:wholeSourceSha256"] = str(row["whole_source_sha256"])
    started = _iso_literal(row["acquisition_started_at"])
    if started:
        node["uco-action:startTime"] = started
    completed = _iso_literal(row["acquisition_completed_at"])
    if completed:
        node["uco-action:endTime"] = completed
    if linked_id:
        node["uco-core:object"] = [{"@id": linked_id}]
    return node


def _select_rows(
    connection: sqlite3.Connection,
    table: str,
    case_id: str,
    order_by: str,
    max_rows: int,
    left_out: Collection[int] = (),
) -> list[dict[str, object]]:
    rows = connection.execute(f"SELECT * FROM {table} WHERE case_id = ? ORDER BY {order_by}", (case_id,))
    return [dict(row) for row in itertools.islice((row for row in rows if row["id"] not in left_out), max_rows)]


def _provenance_nodes(
    evidence_rows: Sequence[Mapping[str, object]],
    acquisition_rows: Sequence[Mapping[str, object]],
    evidence_children: Mapping[int, Sequence[str]],
) -> list[dict[str, object]]:
    """Provenance records of the evidence sources, then of the acquisitions they do not summarize."""
    # Evidence-source provenance records reference their child observables. The first
    # acquisition of a source is summarized on its provenance node; every other acquisition
    # (re-acquisition of the same source, unlinked control) gets its own node with its own
    # citation and source hash, so none of the exported rows drops out of the graph.
    nodes: list[dict[str, object]] = []
    embedded_acquisition_ids: set[int] = set()
    evidence_ids_by_citation: dict[str, str] = {}
    for evidence_row in evidence_rows:
        citation_id = str(evidence_row["citation_id"])
        acquisition = next(
            (
                row
                for row in acquisition_rows
                if str(row["evidence_source_citation_id"] or "") == citation_id
            ),
            None,
        )
        node = _evidence_provenance_node(
            evidence_row,
            child_ids=evidence_children.get(int(evidence_row["id"]), []),
            acquisition=acquisition,
        )
        nodes.append(node)
        evidence_ids_by_citation[citation_id] = str(node["@id"])
        if acquisition is not None:
            embedded_acquisition_ids.add(int(acquisition["id"]))
    for acquisition_row in acquisition_rows:
        if int(acquisition_row["id"]) in embedded_acquisition_ids:
            continue
        source_citation = str(acquisition_row["evidence_source_citation_id"] or "")
        linked_id = evidence_ids_by_citation.get(source_citation)
        nodes.append(_acquisition_provenance_node(acquisition_row, linked_id=linked_id))
    return nodes


def _relationship_nodes(
    rows: Mapping[str, Sequence[Mapping[str, object]]],
    nodes: Sequence[Mapping[str, object]],
    citations: Mapping[tuple[str, str], str],
) -> list[dict[str, object]]:
    """Observable relationships: artifact -> file, event -> file/artifact, hash_record -> cited target."""
    file_ids = {int(row["id"]): _node_id("file", str(row["citation_id"]), row["id"]) for row in rows["file_record"]}
    artifact_ids = {int(row["id"]): _node_id("artifact", str(row["citation_id"]), row["id"]) for row in rows["artifact"]}
    node_id_by_citation: dict[str, str] = {}
    for node in nodes:
        citation = str(node.get("rapidtriage:citationId") or "")
        if citation:
            node_id_by_citation.setdefault(citation, str(node["@id"]))

    relationships: list[dict[str, object]] = []

    def relate(row: Mapping[str, object], row_kind: str, target: str | None, kind: str, suffix: str = "") -> None:
        if not target:
            return
        slug = normalize_identifier(str(row["citation_id"]), fallback=str(row["id"]))
        relationships.append(
            _relationship_node(
                f"kb:relationship-{row_kind}-{slug}{suffix}",
                source=_node_id(row_kind, str(row["citation_id"]), row["id"]),
                target=target,
                kind=kind,
            )
        )

    for artifact_row in rows["artifact"]:
        if artifact_row["file_record_id"] is not None:
            relate(artifact_row, "artifact", file_ids.get(int(artifact_row["file_record_id"])), "derived-from")
    for event_row in rows["event"]:
        for column, lookup, kind in (
            ("file_record_id", file_ids, "occurred-on"),
            ("artifact_id", artifact_ids, "referenced-artifact"),
        ):
            if event_row[column] is not None:
                relate(event_row, "event", lookup.get(int(event_row[column])), kind, suffix=f"-{kind}")
    for hash_row in rows["hash_record"]:
        relate(hash_row, "hash", node_id_by_citation.get(_hash_target_citation(hash_row, citations)), "hash-of")
    return relationships


def _case_bundle_node(
    case_row: sqlite3.Row, case_id: str, nodes: Sequence[Mapping[str, object]]
) -> dict[str, object]:
    bundle: dict[str, object] = {
        "@id": f"kb:case-{normalize_identifier(case_id, fallback='case')}",
        "@type": [
            "uco-core:UcoObject",
            "uco-core:Bundle",
            "case-investigation:Investigation",
        ],
        "uco-core:name": str(case_row["name"] or case_id),
        "uco-core:description": str(case_row["description"] or ""),
        "uco-core:specVersion": "UCO-1.3.0",
        "case-investigation:focus": "rapidtriage case database export",
        "rapidtriage:caseId": case_id,
        "rapidtriage:examiner": str(case_row["examiner"] or ""),
        "rapidtriage:organization": str(case_row["organization"] or ""),
        "rapidtriage:caseStatus": str(case_row["status"] or ""),
        "rapidtriage:caseRoot": str(case_row["case_root"] or ""),
        "rapidtriage:citationPrefix": str(case_row["citation_prefix"] or ""),
        "rapidtriage:exportProfile": CASE_UCO_EXPORT_VERSION,
        "uco-core:object": [{"@id": str(node["@id"])} for node in nodes],
    }
    created = _iso_literal(case_row["created_at"])
    if created:
        bundle["uco-core:objectCreatedTime"] = created
    modified = _iso_literal(case_row["updated_at"])
    if modified:
        bundle["uco-core:objectModifiedTime"] = modified
    return bundle


def build_case_uco_document(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    max_rows: int = CASE_UCO_DEFAULT_MAX_ROWS,
) -> dict[str, object]:
    """Build a CASE/UCO-shaped JSON-LD document for one case."""
    normalized_case_id = stored_case_id(connection, case_id)
    limit = max(1, int(max_rows))
    case_row = connection.execute(
        "SELECT * FROM case_record WHERE case_id = ?",
        (normalized_case_id,),
    ).fetchone()
    if case_row is None:
        raise CaseExportError(f"case not found: {normalized_case_id}")

    # WHY: provenance: a run resumed with a newer version holds the same evidence rows twice in the database.
    left_out = left_out_rows(connection, normalized_case_id)
    left_out["hash_record"] = {
        int(row[0])
        for row in connection.execute("SELECT id, target_type, target_id FROM hash_record WHERE case_id = ?", (normalized_case_id,))
        if str(row[2]).isdigit() and int(row[2]) in left_out.get(str(row[1]), ())
    }
    rows: dict[str, list[dict[str, object]]] = {
        "evidence_source": _select_rows(
            connection, "evidence_source", normalized_case_id, "id ASC", limit
        ),
        "file_record": [
            flagged({**row, "path": path}, path)
            for row in _select_rows(connection, "file_record", normalized_case_id, "id ASC", limit, left_out.get("file_record", ()))
            for path in (stored_path(str(row["path"] or ""), str(row["normalized_path"])),)
        ],
        "artifact": _select_rows(
            connection, "artifact", normalized_case_id, "id ASC", limit, left_out.get("artifact", ())
        ),
        "event": _select_rows(connection, "event", normalized_case_id, "id ASC", limit, left_out.get("event", ())),
        "hash_record": _select_rows(
            connection, "hash_record", normalized_case_id, "id ASC", limit, left_out["hash_record"]
        ),
        "acquisition_metadata": _select_rows(
            connection, "acquisition_metadata", normalized_case_id, "id ASC", limit
        ),
    }
    row_counts = {
        table: count_rows(connection, table, normalized_case_id)
        for table in _EXPORT_TABLES
    }
    truncated_tables = [
        table for table in _EXPORT_TABLES if row_counts[table] - len(left_out.get(table, ())) > len(rows[table])
    ]

    file_nodes = [_file_record_node(row) for row in rows["file_record"]]
    artifact_nodes = [_artifact_node(row) for row in rows["artifact"]]
    files = {row["id"]: row for row in rows["file_record"]}
    event_nodes = [_event_node(row, files.get(row["file_record_id"])) for row in rows["event"]]
    citations = {
        (table, str(row["id"])): str(row["citation_id"])
        for table in ("evidence_source", "file_record", "artifact", "event")
        for row in rows[table]
    }
    hash_nodes = [_hash_record_node(row, citations) for row in rows["hash_record"]]
    evidence_children: dict[int, list[str]] = {}
    for table, table_nodes in (("file_record", file_nodes), ("artifact", artifact_nodes), ("event", event_nodes)):
        for row, node in zip(rows[table], table_nodes, strict=True):
            if row["evidence_source_id"] is not None:
                evidence_children.setdefault(int(row["evidence_source_id"]), []).append(str(node["@id"]))
    provenance_nodes = _provenance_nodes(rows["evidence_source"], rows["acquisition_metadata"], evidence_children)
    nodes = [*file_nodes, *artifact_nodes, *event_nodes, *hash_nodes, *provenance_nodes]
    relationships = _relationship_nodes(rows, nodes, citations)
    nodes.extend(relationships)
    bundle = _case_bundle_node(case_row, normalized_case_id, nodes)

    document = {
        "@context": dict(CASE_UCO_CONTEXT),
        "@graph": [bundle, *nodes],
        "rapidtriage:exportSummary": {
            "case_id": normalized_case_id,
            "row_counts": row_counts,
            "same_rows_of_earlier_imports": {table: len(left_out[table]) for table in _EXPORT_TABLES if left_out.get(table)},
            "node_counts": {
                "provenance": len(provenance_nodes),
                "file": len(rows["file_record"]),
                "artifact": len(rows["artifact"]),
                "event": len(rows["event"]),
                "hash": len(rows["hash_record"]),
                "relationship": len(relationships),
            },
            "truncated": bool(truncated_tables),
            "truncated_tables": truncated_tables,
            "applied_limits": {
                "max_rows_requested": int(max_rows),
                "max_rows_per_table": limit,
            },
        },
    }
    return document


def case_uco_default_output(database_path: Path, case_id: str) -> Path:
    case_slug = normalize_identifier(case_id, fallback="case")
    return database_path.parent / "report" / f"{case_slug}-case-uco.jsonld"


def check_case_export_path(database_path: Path, output: Path) -> None:
    """Refuse the live database, SQLite sidecars and aliases before opening an export."""
    database = database_path.expanduser().resolve()
    target = output.expanduser().resolve()
    for suffix in ("", *SIDECAR_SUFFIXES):
        protected = sidecar(database, suffix)
        if target == protected or (target.exists() and protected.exists() and target.samefile(protected)):
            raise CaseExportError(f"사건 DB 또는 SQLite 부속 파일에 내보낼 수 없습니다: {output}")


def resolve_case_uco_output(
    database_path: Path,
    case_id: str,
    output: Path | None,
) -> Path:
    resolved = (
        output.expanduser().resolve()
        if output is not None
        else case_uco_default_output(database_path, case_id).resolve()
    )
    case_dir = database_path.expanduser().resolve().parent
    if resolved != case_dir and case_dir not in resolved.parents:
        raise CaseExportError(
            "output path must stay under the case database directory"
        )
    check_case_export_path(database_path, resolved)
    check_case_export_path(database_path, sidecar(resolved, ".receipt.json"))
    return resolved


def export_case_uco_jsonld(
    database,
    *,
    case_id: str,
    output: Path | None = None,
    max_rows: int = CASE_UCO_DEFAULT_MAX_ROWS,
) -> dict[str, object]:
    """Export one case to CASE/UCO-shaped JSON-LD under the case directory."""
    normalized_case_id = normalize_identifier(case_id, fallback="case")
    output_path = resolve_case_uco_output(database.path, normalized_case_id, output)
    try:
        with database.connect() as connection:
            # WHY: one read transaction, so the exported evidence rows and their counts are of one moment while another process writes.
            connection.execute("BEGIN")
            schema_version = get_schema_version(connection)
            document = build_case_uco_document(
                connection,
                case_id,
                max_rows=max_rows,
            )
    except sqlite3.DatabaseError as exc:
        raise CaseDatabaseError(f"unsupported case DB file: {exc}") from exc
    write_result(document, output_path)
    summary = document.get("rapidtriage:exportSummary")
    summary = summary if isinstance(summary, dict) else {}
    generated_at = dt.datetime.now(dt.timezone.utc).isoformat()
    receipt = build_case_uco_export_receipt(
        output_path,
        case_id=normalized_case_id,
        database_path=Path(database.path),
        schema_version=schema_version,
        max_rows=max_rows,
        summary=summary,
        generated_at=generated_at,
    )
    receipt_path = sidecar(output_path, ".receipt.json")
    write_result(receipt, receipt_path)
    return {
        "command": "case-export-uco",
        "case_id": normalized_case_id,
        "database": str(database.path),
        "output": str(output_path),
        "output_bytes": receipt["output"]["size_bytes"],
        "output_sha256": receipt["output"]["sha256"],
        "receipt": str(receipt_path),
        "receipt_sha256": compute_sha256(receipt_path),
        "schema_version": schema_version,
        "export_version": CASE_UCO_EXPORT_VERSION,
        "generated_at": generated_at,
        "summary": summary,
        "document": document,
    }


def build_case_uco_export_receipt(
    output_path: Path,
    *,
    case_id: str,
    database_path: Path,
    schema_version: object,
    max_rows: int,
    summary: Mapping[str, object],
    generated_at: str,
) -> dict[str, object]:
    """Receipt written beside the JSON-LD so a recipient can check the
    exported bytes and the settings that produced them separately: the
    generator version and module build digest, the effective row limit and
    truncation, and the output byte count and SHA-256."""
    module_path = Path(__file__)
    return {
        "command": "case-export-uco-receipt",
        "generated_at": generated_at,
        "generator": {
            "name": "rapidtriage",
            "version": __version__,
            "export_version": CASE_UCO_EXPORT_VERSION,
            "build_module": module_path.name,
            "build_module_sha256": compute_sha256(module_path),
            "python_version": platform.python_version(),
        },
        "case_id": case_id,
        "database": {"path": str(database_path), "schema_version": schema_version},
        "options": {
            "max_rows_requested": int(max_rows),
            "max_rows_per_table": max(1, int(max_rows)),
        },
        "truncated": bool(summary.get("truncated")),
        "truncated_tables": list(summary.get("truncated_tables") or []),
        "row_counts": dict(summary.get("row_counts") or {}),
        "node_counts": dict(summary.get("node_counts") or {}),
        "output": {
            "path": str(output_path),
            "size_bytes": output_path.stat().st_size,
            "sha256": compute_sha256(output_path),
        },
    }

"""Which row fields hold evidence values and which hold tool provenance."""

from __future__ import annotations

import functools
import re

# --- evidence field policy (parser-quality r1, finding C5) ------------------
# WHY: the head of an output (cache keys, producer builds, options, counts) is the tool's own; only these members of the
# payload format hold evidence rows, or the values that all rows of a type or source file share.
EVIDENCE_PAYLOAD_MEMBERS: frozenset[str] = frozenset(
    {"artifacts", "artifact_type_profiles", "candidates", "results", "inventory", "extraction_errors", "providers"}
)
# WHY: an artifact manifest nests one payload per provider in ``providers``; each has a head of its own schema.
_PAYLOAD_HEAD_RE = re.compile(r"(?:/providers/\d+)?")
_SOURCE_PATH_MAP_RE = re.compile(_PAYLOAD_HEAD_RE.pattern + r"/artifact_type_profiles/[^/]+/contexts")
# WHY: the member names of these mappings come from the evidence (registry value names, EventData names, columns of an
# exported row), so ``output`` or ``file_hash`` there names no tool field. Only the direct members: the tool may describe
# a value below its name, with its own digest. ``data`` is not listed: native event rows add tool fields to it.
EVIDENCE_NAMED_MAPS: frozenset[str] = frozenset(
    {
        "account_fields",
        "binxml_event_data_fields",
        "binxml_event_data_values_by_name",
        "decoded_values",
        "environment_variables",
        "event_data",
        "event_data_fields",
        "fields",
        "params",
        "properties",
        "raw",
        "raw_fields",
        "row_fields",
        "structured_metadata",
        "trailer_metadata",
        "values",
        "zone_identifier_fields",
    }
)
# Indicators are extracted only from evidence-derived values. Subtrees that
# hold tool provenance (manifests, validation plans, accuracy gates, hash
# blocks the tool computed, review profiles that copy primary fields) are
# skipped; so are leaf keys naming tool identities (row/manifest hashes,
# artifact ids, output paths).
PROVENANCE_SUBTREE_KEYS: frozenset[str] = frozenset(
    {
        "core_accuracy_gates",
        "commercial_uplift_evidence",
        "forensic_review",
        "source_hashes",
        "hashes",
        "artifact_record",
        "profile_ref",
        "validation_checks",
        "options",
        "filters",
        "inputs",
        "manifest",
        "index",
        "ioc_hits",
        "matched_rules",
        "hash_cache_manifest",
        "hash_cache_assessment",
        "duplicate_content_groups",
        "fuzzy_text_duplicate_groups",
        "known_good_suppressed_candidates",
        "known_good_match",
        "file_signature",
        "signature_mismatch_candidates",
        "time_provenance",
        "file_exclusions",
        "recovery",
        "source_viewer_locator",
        "commercial_grade_blockers",
        "parser_errors",
        "time_policy",
        "redacted_row_samples",
        "redaction",
        "field_hashes",
    }
)
PROVENANCE_SUBTREE_SUFFIXES: tuple[str, ...] = (
    "_manifest",
    "_validation_plan",
    "_assessment",
    "_profile",
    "_gates",
    "_matrix",
    "_capabilities",
    "_citation",
    "_locator",
    "_trusted_diffs",
    "_trusted_diff",
    "_uplift_evidence",
)
PROVENANCE_LEAF_KEYS: frozenset[str] = frozenset(
    {
        "input_file",
        "records_path",
        "records_file",
        "output",
        "output_path",
        "format_reference",
        "artifacts_output",
        "run_summary",
        "root",
        "case_id",
        "citation_id",
        "artifact_id",
        "record_key",
        "group_id",
        "profile_version",
        "manifest_version",
        "parser_version",
        "generated_at",
    }
)
PROVENANCE_LEAF_SUFFIXES: tuple[str, ...] = (
    "_sha256", "_sha1", "_md5", "_hash", "_hashes", "_fingerprint", "_digest", "_row_hash", "_id_hash",
)
PROVENANCE_LEAF_RE = re.compile(f"({'|'.join(map(re.escape, PROVENANCE_LEAF_SUFFIXES))})$")
# ``source_hashes*`` (incl. ``source_hashes_by_file``) are hashes the tool
# computed over evidence files, keyed by host path.
PROVENANCE_SUBTREE_PREFIX = "source_hash"
# Leaf keys whose values are hashes recorded *inside* the evidence (Amcache
# SHA-1, Sysmon Hashes=, file-id). Hash tokens elsewhere count only when the
# whole value is the hash ("standalone").
EVIDENCE_HASH_KEYS: frozenset[str] = frozenset(
    {"sha1", "sha256", "md5", "file_id", "fileid", "file_hash", "hash_value", "hashes_value", "imphash", "hashes"}
)
# Leaf-key words that make a dotted quad an IP even when every octet <= 9.
# Matched per word of the key (``script_block_text``/``description`` contain
# "ip" as letters, not as a word).
IP_CONTEXT_KEY_WORDS: frozenset[str] = frozenset(
    {"ip", "ipv4", "ipv6", "ipaddress", "addr", "address", "host", "hostname", "remote", "source", "destination", "dest",
     "peer", "client", "server", "gateway", "dns", "src", "dst", "nameserver", "servers"}
)
_KEY_WORD_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")


def field_key_words(field_key: str) -> set[str]:
    """Lower-case words of a field key (``ClientAddress`` -> client, address)."""
    return {word.lower() for word in _KEY_WORD_RE.findall(field_key)}


def has_ip_context_key(field_key: str) -> bool:
    return field_key.lower() in IP_CONTEXT_KEY_WORDS or bool(field_key_words(field_key) & IP_CONTEXT_KEY_WORDS) or "ipaddress" in field_key.lower()


# Bulk inventory rows with no evidence indicator content of their own
# (registry key tree: names/offsets; their values surface in semantic rows).
INDICATOR_EXCLUDED_ARTIFACT_TYPES: frozenset[str] = frozenset(
    {"registry-key-tree-node", "registry-hive-cell"}
)
# Outputs not scanned: the timeline re-copies artifact fields (double counting).
INDICATOR_SCANNED_OUTPUTS = ("docs", "files")


@functools.lru_cache(maxsize=4096)
def is_provenance_subtree(key: str) -> bool:
    return (
        key in PROVENANCE_SUBTREE_KEYS
        or key.endswith(PROVENANCE_SUBTREE_SUFFIXES)
        or key.startswith(PROVENANCE_SUBTREE_PREFIX)
    )


def is_payload_head(pointer: str) -> bool:
    """True for the object whose members outside :data:`EVIDENCE_PAYLOAD_MEMBERS` describe the tool, not the evidence."""
    return _PAYLOAD_HEAD_RE.fullmatch(pointer) is not None


def is_evidence_named_map(pointer: str) -> bool:
    """True for a mapping keyed by names or file paths of the evidence, not by field names of the output format."""
    name = pointer[pointer.rfind("/") + 1 :]
    return name in EVIDENCE_NAMED_MAPS or (name == "contexts" and _SOURCE_PATH_MAP_RE.fullmatch(pointer) is not None)


@functools.lru_cache(maxsize=4096)
def is_provenance_leaf(key: str) -> bool:
    if key in PROVENANCE_LEAF_KEYS:
        return True
    if key in EVIDENCE_HASH_KEYS:
        return False
    return bool(PROVENANCE_LEAF_RE.search(key))


def pointer_field_key(pointer: str) -> str:
    """Leaf field name of a JSON pointer (``/a/b/0`` -> ``b``)."""
    for part in reversed(pointer.split("/")):
        if part and not part.isdigit():
            return part.replace("~1", "/").replace("~0", "~")
    return ""


# Evidence-recorded hash fields sit directly under a row's details (Amcache
# SHA-1/FileId, Sysmon Hashes); the same key nested deeper (ole_streams[].sha256,
# redacted samples) is a hash the tool computed.
EVIDENCE_HASH_POINTER_RE = re.compile(rf"/details/(?:({'|'.join(sorted(EVIDENCE_NAMED_MAPS))})/)?[^/]+$")


def is_evidence_hash_field(pointer: str, field_key: str) -> bool:
    key = field_key.lower()
    named = key in EVIDENCE_HASH_KEYS
    if not named and not key.endswith(("_sha1", "_md5", "_sha256", "_hash")):
        return False
    place = EVIDENCE_HASH_POINTER_RE.search(pointer)
    return place is not None and (named or place.group(1) is not None)

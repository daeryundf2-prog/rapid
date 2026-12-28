"""OOXML, ODF and HWPX document metadata."""

from __future__ import annotations

import contextlib
import html
import re
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from xml.etree import ElementTree as ET

from ...core.doc_text.inflate import ZIP_MEMBER_ERRORS, read_zip_member
from ...core.safe_xml import UnsafeXmlError, safe_xml_fromstring
from .constants import ODF_META_PATHS, OOXML_PROPS_PATHS, OOXML_VBA_PATHS
from .values import W3CDTF_ZONE_RE, seconds_to_iso_duration, unique_values


def zip_document_profile(path: Path, suffix: str) -> dict[str, object]:
    encryption: dict[str, object] = {}
    unreadable_parts: list[str] = []
    content: dict[str, object] = {}
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
            if suffix in {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"} or "[Content_Types].xml" in names:
                props = extract_ooxml_properties(archive, names, unreadable_parts)
                field_map = OOXML_TOP_LEVEL_KEYS
                macro_paths = sorted(
                    name for name in names if name in OOXML_VBA_PATHS or name.lower().split("/")[-1] == "vbaproject.bin"
                )
                relationships = ooxml_relationships(archive, names, unreadable_parts)
                external_refs = extract_ooxml_external_references(relationships)
                content = ooxml_content_facts(archive, names, relationships, unreadable_parts)
                family = suffix.lstrip(".")
                container = "ooxml-zip"
            elif suffix in {".odt", ".ods", ".odp"} or "meta.xml" in names:
                props = extract_odf_properties(archive, names, unreadable_parts)
                field_map = ODF_TOP_LEVEL_KEYS
                macro_paths = sorted(
                    name for name in names if not name.endswith("/") and {"scripts", "basic"}.intersection(name.lower().split("/")[:-1])
                )
                external_refs = []
                family = suffix.lstrip(".")
                container = "odf-zip"
                encryption = zip_manifest_encryption(archive, names, unreadable_parts)
                if not encryption.get("encrypted"):
                    content = odf_content_facts(archive, names, unreadable_parts)
            elif suffix == ".hwpx" or any(name.lower().startswith("contents/") for name in names):
                props = extract_hwpx_properties(archive, names, unreadable_parts)
                field_map = OOXML_TOP_LEVEL_KEYS
                macro_paths = sorted(name for name in names if name.lower().startswith("scripts/"))
                external_refs = []
                family = "hwpx"
                container = "hwpx-zip"
                encryption = zip_manifest_encryption(archive, names, unreadable_parts)
            else:
                props = {}
                field_map = OOXML_TOP_LEVEL_KEYS
                macro_paths = []
                external_refs = []
                family = suffix.lstrip(".")
                container = "zip"
    except (OSError, RuntimeError, zipfile.BadZipFile, ValueError):
        return {"analysis_status": "not-a-zip-document", "document_family": suffix.lstrip(".")}
    metadata = ooxml_normalized_metadata(props, field_map)
    author_candidates = unique_values(
        [str(metadata.get(key) or "") for key in ("author", "last_modified_by", "company", "manager")]
    )
    timestamp_candidates = {
        key: value
        for key, value in props.items()
        if value and field_map.get(key) in TIMESTAMP_FIELDS
    }
    risk_flags = document_metadata_risk_flags(author_candidates, macro_paths, external_refs, metadata)
    if encryption.get("encrypted"):
        risk_flags.append("document-encrypted")
    if unreadable_parts:
        risk_flags.append("document-parse-failed")
    return {
        "profile_version": "document-metadata-risk-profile-v2",
        "analysis_status": "parsed",
        "document_family": family,
        "container_format": container,
        "properties": props,
        **content,
        "normalized_metadata": metadata,
        "encryption": encryption or {"encrypted": False},
        **({"unreadable_parts": unreadable_parts} if unreadable_parts else {}),
        "author_candidates": author_candidates,
        "timestamp_candidates": timestamp_candidates,
        "macro_profile": {
            "macro_present": bool(macro_paths),
            "macro_paths": macro_paths[:20],
            "macro_path_count": len(macro_paths),
            "macro_scan_status": ("vba-project-present" if container == "ooxml-zip" else "script-present") if macro_paths else "not-detected",
        },
        "external_reference_candidates": external_refs[:50],
        "external_reference_count": len(external_refs),
        "external_references_truncated": len(external_refs) > 50,
        "risk_flags": risk_flags,
        "values_are_candidates": True,
        "validation_guidance": (
            "Document metadata and VBA presence are triage pivots. Confirm author/timestamp semantics and macro behavior "
            "with a dedicated Office/ODF parser or sandbox before reporting intent or malware conclusions."
        ),
    }


def read_part(archive: zipfile.ZipFile, name: str, unreadable_parts: list[str]) -> bytes | None:
    """The bytes of one member; a damaged, encrypted or oversized one is named in ``unreadable_parts`` and skipped."""
    try:
        return read_zip_member(archive, name)
    except ZIP_MEMBER_ERRORS:
        unreadable_parts.append(name)
        return None


def zip_manifest_encryption(archive: zipfile.ZipFile, names: set[str], unreadable_parts: list[str]) -> dict[str, object]:
    manifest_name = next((name for name in names if name.lower() == "meta-inf/manifest.xml"), "")
    if not manifest_name:
        return {}
    manifest = read_part(archive, manifest_name, unreadable_parts)
    if manifest is not None and b"encryption-data" in manifest:
        return {"encrypted": True, "encryption_reason": "zip-manifest-encryption-data"}
    return {}


def extract_hwpx_properties(archive: zipfile.ZipFile, names: set[str], unreadable_parts: list[str]) -> dict[str, str]:
    props: dict[str, str] = {}
    for name in sorted(names):
        if name.lower() not in {"contents/content.hpf", "docprops/core.xml", "meta-inf/container.rdf"}:
            continue
        xml_data = read_part(archive, name, unreadable_parts)
        if xml_data is None:
            continue
        try:
            root = safe_xml_fromstring(xml_data)
        except (ET.ParseError, UnsafeXmlError):
            continue
        for node in root.iter():
            tag = node.tag.rsplit("}", 1)[-1]
            if tag == "meta":
                key = str(node.attrib.get("name") or "")
                if key and node.text and node.text.strip():
                    props.setdefault(key, node.text.strip()[:500])
            elif tag == "title" and node.text and node.text.strip():
                props.setdefault("title", node.text.strip()[:500])
    return props


OOXML_TOP_LEVEL_KEYS = {
    "title": "title",
    "subject": "subject",
    "creator": "author",
    "lastModifiedBy": "last_modified_by",
    "lastsaveby": "last_modified_by",
    "keywords": "keywords",
    "description": "comments",
    "category": "category",
    "Company": "company",
    "Manager": "manager",
    "Template": "template",
    "revision": "revision",
    "created": "created_at",
    "modified": "modified_at",
    "lastPrinted": "last_printed_at",
    "Application": "application",
    "AppVersion": "application_version",
    "Pages": "page_count",
    "Words": "word_count",
    # HWPX content.hpf <opf:meta name="..."> keys
    "CreatedDate": "created_at",
    "ModifiedDate": "modified_at",
    "date": "date_string",
}


ODF_TOP_LEVEL_KEYS = {
    "title": "title",
    "subject": "subject",
    "initial-creator": "author",
    "creator": "last_modified_by",
    "keyword": "keywords",
    "description": "comments",
    "creation-date": "created_at",
    "date": "modified_at",
    "print-date": "last_printed_at",
    "generator": "application",
    "editing-cycles": "revision",
}
TIMESTAMP_FIELDS = ("created_at", "modified_at", "last_printed_at", "date_string")
ISO_DURATION_RE = re.compile(r"^P(?:(\d+)D)?T?(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)(?:\.\d+)?S)?$")


def ooxml_normalized_metadata(props: Mapping[str, str], field_map: Mapping[str, str]) -> dict[str, object]:
    metadata: dict[str, object] = {}
    duration = ISO_DURATION_RE.match(str(props.get("editing-duration") or ""))
    if duration and any(duration.groups()):
        days, hours, minutes, secs = (int(part or 0) for part in duration.groups())
        seconds = days * 86400 + hours * 3600 + minutes * 60 + secs
        metadata["total_edit_time_seconds"] = seconds
        metadata["total_edit_time"] = seconds_to_iso_duration(seconds)
    for source_key, target_key in field_map.items():
        value = props.get(source_key)
        if value in (None, ""):
            continue
        if target_key in {"page_count", "word_count"}:
            with contextlib.suppress(ValueError):
                metadata[target_key] = int(str(value))
            continue
        metadata.setdefault(target_key, value)
    total_time = props.get("TotalTime")
    if total_time not in (None, ""):
        with contextlib.suppress(ValueError):
            # app.xml TotalTime is the cumulative editing time in minutes.
            seconds = int(str(total_time)) * 60
            metadata["total_edit_time_seconds"] = seconds
            metadata["total_edit_time"] = seconds_to_iso_duration(seconds)
    naive = [
        key
        for key in ("created_at", "modified_at", "last_printed_at")
        if isinstance(metadata.get(key), str) and not W3CDTF_ZONE_RE.search(str(metadata[key]))
    ]
    if naive:
        metadata["timestamps_without_zone"] = naive
    return metadata


def extract_ooxml_properties(archive: zipfile.ZipFile, names: set[str], unreadable_parts: list[str]) -> dict[str, str]:
    props: dict[str, str] = {}
    for name in sorted(OOXML_PROPS_PATHS.intersection(names)):
        xml_data = read_part(archive, name, unreadable_parts)
        if xml_data is None:
            continue
        props.update(extract_xml_leaf_text(xml_data))
    return props


def extract_odf_properties(archive: zipfile.ZipFile, names: set[str], unreadable_parts: list[str]) -> dict[str, str]:
    props: dict[str, str] = {}
    for name in sorted(ODF_META_PATHS.intersection(names)):
        xml_data = read_part(archive, name, unreadable_parts)
        if xml_data is None:
            continue
        props.update(extract_xml_leaf_text(xml_data))
    return props


def extract_xml_leaf_text(xml_data: bytes) -> dict[str, str]:
    try:
        root = safe_xml_fromstring(xml_data)
    except (ET.ParseError, UnsafeXmlError):
        return {}
    props: dict[str, str] = {}
    keywords = []
    for node in root.iter():
        if not node.text or not node.text.strip():
            continue
        tag = node.tag.rsplit("}", 1)[-1]
        if tag == "keyword":
            keywords.append(node.text.strip())
        else:
            props.setdefault(tag, node.text.strip()[:500])
    if keywords:
        props["keyword"] = "; ".join(keywords)
    return props


def ooxml_relationships(
    archive: zipfile.ZipFile, names: set[str], unreadable_parts: list[str]
) -> list[tuple[str, Mapping[str, str]]]:
    """``(relationship part, attributes)`` of every relationship of the package."""
    relationships: list[tuple[str, Mapping[str, str]]] = []
    for name in sorted(item for item in names if item.endswith(".rels")):
        xml_data = read_part(archive, name, unreadable_parts)
        if xml_data is None:
            continue
        try:
            root = safe_xml_fromstring(xml_data)
        except (ET.ParseError, UnsafeXmlError):
            continue
        relationships.extend((name, node.attrib) for node in root.iter())
    return relationships


def extract_ooxml_external_references(relationships: Sequence[tuple[str, Mapping[str, str]]]) -> list[dict[str, str]]:
    refs: list[dict[str, str]] = []
    for name, attributes in relationships:
        target = str(attributes.get("Target") or "")
        mode = str(attributes.get("TargetMode") or "")
        if mode.lower() == "external" or target.lower().startswith(("http://", "https://", "file://", "\\\\")):
            refs.append(
                {
                    "relationship_file": name,
                    "target": target[:500],
                    "target_mode": mode,
                    "type": str(attributes.get("Type") or "")[:200],
                }
            )
    return refs


# WHY: a part is scanned as bytes, not parsed: only attribute values of the format's own elements are read, whatever the size of the text.
CONTENT_PART_MAX_BYTES = 64 * 1024 * 1024
AUTHOR_NAME_LIMIT = 200
WORD_CONTENT_RE = re.compile(r"word/(?:document|footnotes|endnotes|header\d*|footer\d*)\.xml", re.IGNORECASE)
COMMENT_AUTHOR_PARTS = (
    (re.compile(r"word/comments\.xml", re.IGNORECASE), re.compile(rb"<(?:[\w.-]+:)?comment\s[^<>]*?(?<=\s)(?:[\w.-]+:)?author\s*=\s*(?:\"([^\"<]*)\"|'([^'<]*)')")),
    (re.compile(r"xl/comments\d*\.xml", re.IGNORECASE), re.compile(rb"<(?:[\w.-]+:)?author>([^<]*)<()")),
    (re.compile(r"xl/persons/person\d*\.xml", re.IGNORECASE), re.compile(rb"<(?:[\w.-]+:)?person\s[^<>]*?(?<=\s)displayName\s*=\s*(?:\"([^\"<]*)\"|'([^'<]*)')")),
    (re.compile(r"ppt/(?:commentauthors|authors)\.xml", re.IGNORECASE), re.compile(rb"<(?:[\w.-]+:)?(?:cmAuthor|author)\s[^<>]*?(?<=\s)name\s*=\s*(?:\"([^\"<]*)\"|'([^'<]*)')")),
)
TRACKED_CHANGE_RE = re.compile(
    rb"<(?:[\w.-]+:)?(?:ins|del|moveFrom|moveTo|cellIns|cellDel|cellMerge|\w+PrChange|tblGridChange|numberingChange)\s"
    rb"[^<>]*?(?<=\s)(?:[\w.-]+:)?author\s*=\s*(?:\"([^\"<]*)\"|'([^'<]*)')"
)
FIELD_CODE_RE = re.compile(rb"<(?:[\w.-]+:)?instrText\b[^<>]*>([^<]*)<|<(?:[\w.-]+:)?fldSimple\s[^<>]*?instr\s*=\s*\"([^\"<]*)\"")
DDE_FIELD_RE = re.compile(rb"(?:^|\s)DDE(?:AUTO)?\s", re.IGNORECASE)
DDE_LINK_RE = re.compile(rb"<(?:[\w.-]+:)?ddeLink\s")


def ooxml_content_facts(
    archive: zipfile.ZipFile,
    names: set[str],
    relationships: Sequence[tuple[str, Mapping[str, str]]],
    unreadable_parts: list[str],
) -> dict[str, object]:
    """Authors of tracked changes and comments, embedded OLE objects and DDE links of a package (ECMA-376 17.13, 17.16.5, 18.14)."""
    tracked: list[str] = []
    commented: list[str] = []
    dde = False
    not_read: list[str] = []
    for name in sorted(names):
        comment_pattern = next((pattern for part, pattern in COMMENT_AUTHOR_PARTS if part.fullmatch(name)), None)
        is_text = WORD_CONTENT_RE.fullmatch(name) is not None
        is_link = re.fullmatch(r"xl/externalLinks/externalLink\d+\.xml", name, re.IGNORECASE) is not None
        if comment_pattern is None and not is_text and not is_link:
            continue
        if archive.getinfo(name).file_size > CONTENT_PART_MAX_BYTES:
            not_read.append(name)
            continue
        data = read_part(archive, name, unreadable_parts)
        if data is None:
            continue
        if comment_pattern is not None:
            commented.extend(_attribute_values(comment_pattern, data))
        elif is_link:
            dde = dde or DDE_LINK_RE.search(data) is not None
        else:
            tracked.extend(_attribute_values(TRACKED_CHANGE_RE, data))
            codes = b"".join(match.group(1) or match.group(2) or b"" for match in FIELD_CODE_RE.finditer(data))
            dde = dde or DDE_FIELD_RE.search(codes) is not None
    objects = {
        (name, attributes.get("Id"))
        for name, attributes in relationships
        if str(attributes.get("Type") or "").endswith("/oleObject") and str(attributes.get("TargetMode") or "").lower() != "external"
    }
    return _content_facts(len(objects), dde, tracked, commented, not_read)


ODF_CONTENT_PARTS = ("content.xml", "styles.xml")
ODF_CHANGE_AUTHOR_RE = re.compile(rb"<(?:[\w.-]+:)?change-info(?:\s[^<>]*)?>\s*<(?:[\w.-]+:)?creator(?:\s[^<>]*)?>([^<]*)<()")
ODF_ANNOTATION_AUTHOR_RE = re.compile(rb"<(?:[\w.-]+:)?annotation(?:\s[^<>]*)?>\s*<(?:[\w.-]+:)?creator(?:\s[^<>]*)?>([^<]*)<()")
ODF_OLE_OBJECT_RE = re.compile(rb"<(?:[\w.-]+:)?object-ole[\s/>]")
ODF_DDE_RE = re.compile(rb"<(?:[\w.-]+:)?(?:dde-connection-decl|dde-source)[\s/>]")


def odf_content_facts(archive: zipfile.ZipFile, names: set[str], unreadable_parts: list[str]) -> dict[str, object]:
    """Authors of tracked changes and comments, OLE objects and DDE sources (ODF 1.3 part 3: 5.5, 9.9, 10.4.6, 14.1, 14.3, 14.6)."""
    tracked: list[str] = []
    commented: list[str] = []
    objects = 0
    dde = False
    not_read: list[str] = []
    for name in ODF_CONTENT_PARTS:
        if name not in names:
            continue
        if archive.getinfo(name).file_size > CONTENT_PART_MAX_BYTES:
            not_read.append(name)
            continue
        data = read_part(archive, name, unreadable_parts)
        if data is None:
            continue
        tracked.extend(_attribute_values(ODF_CHANGE_AUTHOR_RE, data))
        commented.extend(_attribute_values(ODF_ANNOTATION_AUTHOR_RE, data))
        objects += sum(1 for _ in ODF_OLE_OBJECT_RE.finditer(data))
        dde = dde or ODF_DDE_RE.search(data) is not None
    return _content_facts(objects, dde, tracked, commented, not_read)


def _content_facts(
    objects: int, dde: bool, tracked: Sequence[str], commented: Sequence[str], not_read: list[str]
) -> dict[str, object]:
    facts: dict[str, object] = {"ole_object_count": objects, "dde_present": dde}
    for key, values in (("tracked_change_authors", tracked), ("comment_authors", commented)):
        unique = unique_values(list(values))
        if unique:
            facts[key] = unique[:AUTHOR_NAME_LIMIT]
    if not_read:
        facts["content_parts_not_read"] = not_read
    return facts


def _attribute_values(pattern: re.Pattern[bytes], data: bytes) -> list[str]:
    values = (match.group(1) or match.group(2) or b"" for match in pattern.finditer(data))
    names = (html.unescape(value.decode("utf-8", errors="replace")).strip() for value in dict.fromkeys(values))
    # WHY: the XLSX format stores a threaded comment also as a legacy comment whose author is "tc={GUID}", not a name.
    return [name for name in names if name and not name.startswith("tc={")]


def document_metadata_risk_flags(
    author_candidates: Sequence[str],
    macro_paths: Sequence[str],
    external_refs: Sequence[Mapping[str, str]],
    metadata: Mapping[str, object],
) -> list[str]:
    flags = ["document-metadata-profile"]
    if author_candidates:
        flags.append("document-author-metadata")
    if macro_paths:
        flags.append("document-macro-present")
    if external_refs:
        flags.append("document-external-reference-candidate")
    if metadata.get("created_at") or metadata.get("modified_at"):
        flags.append("document-timestamp-metadata")
    return flags

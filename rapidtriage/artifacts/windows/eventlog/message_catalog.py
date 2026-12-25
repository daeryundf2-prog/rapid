"""Provider message catalogs and event manifests found next to the evidence."""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.evidence_json import evidence_json
from ....core.safe_xml import UnsafeXmlError, safe_xml_fromstring
from ..._shared import JSON_READ_ERRORS, local_name
from ..._walk import sorted_evidence_files
from .provider_identity import PROVIDER_MESSAGE_FAMILIES, resolved_event_provider
from .values import normalize_event_id, normalize_key

MESSAGE_CATALOG_AUTO_SUFFIXES = {".man"}
MESSAGE_CATALOG_AUTO_NAME_HINTS = (
    "message-catalog",
    "message_catalog",
    "provider-manifest",
    "provider_manifest",
    "event-manifest",
    "event_manifest",
    "eventmessage",
)
MAX_AUTO_MESSAGE_CATALOGS = 20
MAX_AUTO_MESSAGE_CATALOG_BYTES = 5 * 1024 * 1024
MAX_EVENT_MANIFEST_MAP_ENTRIES = 512


def load_event_message_catalog(path: Path, *, expected_sha256: str | None = None) -> dict[str, dict[str, dict[str, object]]]:
    """Load a curated provider/event message catalog.

    Supported JSON shapes:
    - {"templates": [{"provider": "...", "event_id": "4624", "message": "..."}]}
    - {"providers": {"Provider Name": {"4624": "..."}}}
    - {"Provider Name": {"4624": "..."}}

    Supported Windows manifest shape:
    - provider/event entries with message="$(string.Id)" and localization string tables.
    """

    catalog: dict[str, dict[str, dict[str, object]]] = {}

    def add_entry(provider: object, event_id: object, entry: object) -> None:
        provider_key = normalize_provider_catalog_key(str(provider or ""))
        event_key = normalize_event_id(str(event_id or ""))
        # WHY: a key without letters or digits named no provider before exact matching either, so "*"
        # in a catalog file is not a wildcard for every provider's EVTX message.
        if not re.search(r"[0-9a-z]", provider_key) or not event_key:
            return
        if isinstance(entry, Mapping):
            message = str(entry.get("message") or entry.get("template") or "")
            metadata = dict(entry)
        else:
            message = str(entry or "")
            metadata = {"message": message}
        if not message:
            return
        metadata["message"] = message
        metadata["catalog_provider"] = provider_key
        metadata.setdefault("source_type", "curated-message-catalog")
        metadata.setdefault("template_sha256", hashlib.sha256(message.encode("utf-8", "surrogatepass")).hexdigest())
        metadata.setdefault("catalog_path", str(path.resolve()))
        catalog.setdefault(provider_key, {})[event_key] = metadata

    try:
        data = path.read_bytes()
        if expected_sha256 and hashlib.sha256(data).hexdigest() != expected_sha256:
            raise ValueError(f"message catalog SHA-256 changed: {path}")
        text = data.decode("utf-8-sig")
    except OSError:
        if expected_sha256:
            raise
        return {}
    except UnicodeError:
        return {}

    if path.suffix.lower() in {".man", ".xml"} or text.lstrip().startswith("<"):
        for provider, event_id, entry in event_message_manifest_entries(path, text):
            add_entry(provider, event_id, entry)
        if catalog:
            return catalog

    try:
        payload = evidence_json(text)
    except JSON_READ_ERRORS:
        return catalog

    if isinstance(payload, Mapping):
        templates = payload.get("templates")
        if isinstance(templates, list):
            for item in templates:
                if not isinstance(item, Mapping):
                    continue
                add_entry(
                    item.get("provider") or item.get("provider_name") or item.get("source"),
                    item.get("event_id") or item.get("eventid") or item.get("id"),
                    item,
                )
        providers = payload.get("providers") if isinstance(payload.get("providers"), Mapping) else payload
        if isinstance(providers, Mapping):
            for provider, events in providers.items():
                if str(provider) == "templates" or not isinstance(events, Mapping):
                    continue
                for event_id, entry in events.items():
                    add_entry(provider, event_id, entry)
    return catalog


def discover_event_message_catalogs(root: Path) -> dict[str, dict[str, dict[str, object]]]:
    """Find bounded provider message catalogs that travel with a case folder."""

    catalogs: list[dict[str, dict[str, dict[str, object]]]] = []
    for path in sorted_evidence_files(root):
        if len(catalogs) >= MAX_AUTO_MESSAGE_CATALOGS:
            break
        if not looks_like_event_message_catalog(path):
            continue
        try:
            if path.stat().st_size > MAX_AUTO_MESSAGE_CATALOG_BYTES:
                continue
        except OSError:
            continue
        catalog = load_event_message_catalog(path)
        if catalog:
            catalogs.append(catalog)
    return merge_event_message_catalogs(*catalogs)


def looks_like_event_message_catalog(path: Path) -> bool:
    suffix = path.suffix.lower()
    lowered_name = path.name.lower()
    if suffix in MESSAGE_CATALOG_AUTO_SUFFIXES:
        return True
    if suffix not in {".json", ".xml"}:
        return False
    return any(hint in lowered_name for hint in MESSAGE_CATALOG_AUTO_NAME_HINTS)


def merge_event_message_catalogs(
    *catalogs: Mapping[str, Mapping[str, Mapping[str, object]]],
) -> dict[str, dict[str, dict[str, object]]]:
    merged: dict[str, dict[str, dict[str, object]]] = {}
    for catalog in catalogs:
        for provider, events in catalog.items():
            if not isinstance(events, Mapping):
                continue
            provider_catalog = merged.setdefault(str(provider), {})
            for event_id, entry in events.items():
                if isinstance(entry, Mapping):
                    provider_catalog[str(event_id)] = dict(entry)
    return merged


def event_message_manifest_entries(path: Path, text: str) -> list[tuple[str, str, dict[str, object]]]:
    """Extract provider/event message templates from a Windows Event Manifest XML file."""

    try:
        root = safe_xml_fromstring(text)
    except (ET.ParseError, UnsafeXmlError):
        return []

    string_table: dict[str, str] = {}
    string_culture: dict[str, str] = {}
    for resource in root.iter():
        if local_name(resource.tag).lower() != "resources":
            continue
        culture = str(resource.attrib.get("culture") or resource.attrib.get("Culture") or "")
        for child in resource.iter():
            if local_name(child.tag).lower() != "string":
                continue
            string_id = str(child.attrib.get("id") or child.attrib.get("Id") or "")
            value = str(child.attrib.get("value") or child.attrib.get("Value") or "")
            if string_id and value:
                string_table[string_id] = value
                if culture:
                    string_culture[string_id] = culture

    entries: list[tuple[str, str, dict[str, object]]] = []
    for provider in root.iter():
        if local_name(provider.tag).lower() != "provider":
            continue
        provider_name = str(
            provider.attrib.get("name")
            or provider.attrib.get("Name")
            or provider.attrib.get("symbol")
            or provider.attrib.get("guid")
            or ""
        )
        if not provider_name:
            continue
        manifest_template_specs = event_manifest_template_field_specs(provider)
        manifest_templates = {
            template_id: [str(spec.get("name") or "") for spec in specs if str(spec.get("name") or "")]
            for template_id, specs in manifest_template_specs.items()
        }
        manifest_value_maps = event_manifest_value_maps(provider, string_table)
        for event in provider.iter():
            if local_name(event.tag).lower() != "event":
                continue
            event_id = str(
                event.attrib.get("value")
                or event.attrib.get("Value")
                or event.attrib.get("eventID")
                or event.attrib.get("eventId")
                or event.attrib.get("id")
                or ""
            )
            message_ref = str(event.attrib.get("message") or event.attrib.get("Message") or "")
            if not event_id or not message_ref:
                continue
            string_id = manifest_message_string_id(message_ref)
            message = string_table.get(string_id) if string_id else ""
            if not message:
                message = message_ref
            template_id = str(event.attrib.get("template") or event.attrib.get("Template") or "")
            template_fields = manifest_templates.get(template_id, []) if template_id else []
            template_field_specs = manifest_template_specs.get(template_id, []) if template_id else []
            template_field_value_maps = event_manifest_field_value_maps(template_field_specs, manifest_value_maps)
            if template_fields:
                message = apply_manifest_insertions(message, template_fields)
            entries.append(
                (
                    provider_name,
                    event_id,
                    {
                        "message": message,
                        "source": "windows-event-manifest",
                        "source_type": "windows-event-manifest",
                        "locale": string_culture.get(string_id, "") if string_id else "",
                        "message_id": message_ref,
                        "resource_id": string_id,
                        "manifest_template_id": template_id,
                        "manifest_template_fields": template_fields,
                        "manifest_template_field_specs": template_field_specs,
                        "manifest_field_value_maps": template_field_value_maps,
                        "extraction_tool": "rapidtriage-manifest-loader",
                        "catalog_path": str(path.resolve()),
                        "template_sha256": hashlib.sha256(message.encode("utf-8", "surrogatepass")).hexdigest(),
                    },
                )
            )
    return entries


def manifest_message_string_id(message_ref: str) -> str:
    match = re.fullmatch(r"\$\(string\.([^)]+)\)", message_ref.strip())
    if match:
        return match.group(1)
    return ""


def event_manifest_template_field_specs(provider: ET.Element) -> dict[str, list[dict[str, str]]]:
    templates: dict[str, list[dict[str, str]]] = {}
    for template in provider.iter():
        if local_name(template.tag).lower() != "template":
            continue
        template_id = str(template.attrib.get("tid") or template.attrib.get("Tid") or template.attrib.get("id") or "")
        if not template_id:
            continue
        fields: list[dict[str, str]] = []
        for child in template:
            if local_name(child.tag).lower() not in {"data", "userdata"}:
                continue
            name = str(child.attrib.get("name") or child.attrib.get("Name") or "")
            if name:
                field_spec = {"name": name}
                for source_key, output_key in (
                    ("inType", "in_type"),
                    ("outType", "out_type"),
                    ("map", "map"),
                    ("Map", "map"),
                ):
                    value = str(child.attrib.get(source_key) or "")
                    if value:
                        field_spec[output_key] = value
                fields.append(field_spec)
        if fields:
            templates[template_id] = fields
    return templates


def event_manifest_value_maps(
    provider: ET.Element,
    string_table: Mapping[str, str],
) -> dict[str, dict[str, object]]:
    value_maps: dict[str, dict[str, object]] = {}
    for value_map in provider.iter():
        map_kind = local_name(value_map.tag).lower()
        if map_kind not in {"valuemap", "bitmap"}:
            continue
        map_name = str(value_map.attrib.get("name") or value_map.attrib.get("Name") or "")
        if not map_name:
            continue
        entries: dict[str, dict[str, str]] = {}
        for item in value_map:
            if local_name(item.tag).lower() != "map":
                continue
            raw_value = str(item.attrib.get("value") or item.attrib.get("Value") or "")
            if not raw_value:
                continue
            message_ref = str(item.attrib.get("message") or item.attrib.get("Message") or "")
            label = resolve_manifest_message_ref(message_ref, string_table)
            if not label:
                label = str(item.attrib.get("symbol") or item.attrib.get("Symbol") or raw_value)
            entries[normalize_manifest_map_value(raw_value)] = {
                "value": raw_value,
                "label": label,
                "message_id": message_ref,
            }
            if len(entries) >= MAX_EVENT_MANIFEST_MAP_ENTRIES:
                break
        if entries:
            value_maps[map_name] = {
                "kind": map_kind,
                "entries": entries,
                "entry_count": len(entries),
                "truncated": len(entries) >= MAX_EVENT_MANIFEST_MAP_ENTRIES,
            }
    return value_maps


def event_manifest_field_value_maps(
    field_specs: Sequence[Mapping[str, str]],
    value_maps: Mapping[str, Mapping[str, object]],
) -> dict[str, dict[str, object]]:
    field_maps: dict[str, dict[str, object]] = {}
    for spec in field_specs:
        field_name = str(spec.get("name") or "")
        map_name = str(spec.get("map") or "")
        map_info = value_maps.get(map_name)
        if not field_name or not isinstance(map_info, Mapping):
            continue
        field_map = {
            "field": field_name,
            "map": map_name,
            "kind": str(map_info.get("kind") or ""),
            "entries": dict(map_info.get("entries") or {}),
            "entry_count": int(map_info.get("entry_count") or 0),
            "truncated": bool(map_info.get("truncated")),
        }
        field_maps[field_name] = field_map
        field_maps[normalize_key(field_name)] = field_map
    return field_maps


def resolve_manifest_message_ref(message_ref: str, string_table: Mapping[str, str]) -> str:
    string_id = manifest_message_string_id(message_ref)
    if string_id:
        return str(string_table.get(string_id) or "")
    return str(message_ref or "")


def normalize_manifest_map_value(value: object) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    try:
        if text.startswith("0x"):
            return str(int(text, 16))
        return str(int(text, 10))
    except ValueError:
        return text


def apply_manifest_insertions(message: str, fields: Sequence[str]) -> str:
    def replace(match: re.Match[str]) -> str:
        index = int(match.group(1)) - 1
        if 0 <= index < len(fields):
            return "{" + fields[index] + "}"
        return match.group(0)

    # WHY: a manifest insertion may carry a FormatMessage printf format ("%1!s!"); it goes with its insertion.
    return re.sub(r"%(\d+)(?:![^!\s]{1,16}!)?", replace, message)


def normalize_provider_catalog_key(value: str) -> str:
    return resolved_event_provider(value)


def event_message_catalog_entry(
    catalog: Mapping[str, Mapping[str, Mapping[str, object]]],
    provider_name: str,
    event_id: str,
    *,
    provider_guid: str = "",
) -> Mapping[str, object] | None:
    if not catalog:
        return None
    normalized_event_id = normalize_event_id(event_id)
    keys = provider_catalog_keys(resolved_event_provider(provider_name, provider_guid))
    # WHY: older in-memory callers index explicit names by their compact spelling. A catalog loaded
    # from a file records its declared provider, so a legacy index lookup cannot substitute another
    # provider's EVTX message.
    candidates = [*keys, normalize_key(provider_name)] if provider_name.strip() else keys
    for key in candidates:
        provider_catalog = catalog.get(key)
        if not isinstance(provider_catalog, Mapping):
            continue
        entry = provider_catalog.get(normalized_event_id)
        if not isinstance(entry, Mapping) or not entry.get("message"):
            continue
        if "catalog_provider" not in entry or entry["catalog_provider"] in keys:
            return entry
    wildcard = catalog.get("*") or catalog.get("any")
    if isinstance(wildcard, Mapping):
        entry = wildcard.get(normalized_event_id)
        if isinstance(entry, Mapping) and entry.get("message"):
            return entry
    return None


def provider_catalog_keys(provider_name: str) -> list[str]:
    keys = [provider_name] if provider_name else []
    family = PROVIDER_MESSAGE_FAMILIES.get(provider_name)
    if family:
        keys.append(family)
    return keys

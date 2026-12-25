"""Values read from the elements of an exported event."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Mapping, Sequence

from ..._shared import local_name


def child_by_name(node: ET.Element | None, name: str) -> ET.Element | None:
    if node is None:
        return None
    for child in list(node):
        if local_name(child.tag) == name:
            return child
    return None


def text_from_child(node: ET.Element | None, name: str) -> str:
    child = child_by_name(node, name)
    return (child.text or "").strip() if child is not None else ""


def attr_from_child(node: ET.Element | None, name: str, attribute: str) -> str:
    child = child_by_name(node, name)
    return str(child.attrib.get(attribute, "")) if child is not None else ""


def event_data_values(node: ET.Element | None) -> dict[str, str]:
    values: dict[str, str] = {}
    if node is None:
        return values
    for index, child in enumerate(list(node)):
        if local_name(child.tag) != "Data":
            continue
        key = str(child.attrib.get("Name") or f"Data{index}")
        # WHY: a Data value is evidence as recorded ("svchost.exe " with a trailing space is an evasion form); the
        # native EVTX decoder and the JSON/CSV importers keep its whitespace, so the XML export of the event does too.
        values[key] = child.text or ""
    return values


def event_data_items(node: ET.Element | None) -> list[dict[str, str]]:
    """Every ``EventData/Data`` element in document order: ``Name`` (``""`` when unnamed) and value."""
    if node is None:
        return []
    return [
        {"name": str(child.attrib.get("Name") or ""), "value": child.text or ""}
        for child in list(node)
        if local_name(child.tag) == "Data"
    ]


def duplicate_event_data_names(items: Sequence[Mapping[str, str]]) -> list[str]:
    """Non-empty Data names that occur more than once (single-value fields keep only the last)."""
    counts = Counter(str(item.get("name") or "") for item in items)
    return sorted(name for name, count in counts.items() if name and count > 1)


def user_data_leaf_values(node: ET.Element) -> list[tuple[str, str]]:
    """(local name, text) of the text-bearing leaf elements under ``node``."""
    return [
        (local_name(child.tag), (child.text or "").strip())
        for child in node.iter()
        if child is not node and len(child) == 0 and (child.text or "").strip()
    ]


def prefixed_xml_values(node: ET.Element, prefix: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for index, child in enumerate(node.iter()):
        if child is node:
            continue
        text = (child.text or "").strip()
        if not text:
            continue
        key = f"{prefix}.{local_name(child.tag)}.{index}"
        values[key] = text
    return values

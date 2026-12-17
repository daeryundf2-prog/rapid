from __future__ import annotations

from pathlib import Path
from xml.etree import ElementTree as ET

XML_FILE_MAX_BYTES = 64 * 1024 * 1024


class UnsafeXmlError(ValueError):
    """Raised when XML contains constructs RapidTriage does not parse."""


def reject_unsafe_xml_constructs(xml_data: bytes | str) -> None:
    # Scan the whole document: stdlib ElementTree expands internal entities, so
    # a DTD beyond a fixed prefix window would still expose entity-expansion
    # (billion-laughs) denial of service on hostile evidence XML.
    if isinstance(xml_data, str):
        probe = xml_data.lower()
    else:
        # WHY: without NUL bytes, UTF-16/UTF-32 encoded markup matches this ASCII probe.
        probe = xml_data.replace(b"\0", b"").lower().decode("utf-8", errors="ignore")
    if "<!doctype" in probe or "<!entity" in probe:
        raise UnsafeXmlError("XML DTD/entity declarations are disabled")


class _NoDoctypeTreeBuilder(ET.TreeBuilder):
    # WHY: expat reports every DOCTYPE after decoding the document, so the rejection
    # holds for any encoding the byte-level probe above cannot read.
    def doctype(self, _name: str, _pubid: str | None, _system: str | None) -> None:
        raise UnsafeXmlError("XML DTD/entity declarations are disabled")


def safe_xml_fromstring(xml_data: bytes | str) -> ET.Element:
    reject_unsafe_xml_constructs(xml_data)
    parser = ET.XMLParser(target=_NoDoctypeTreeBuilder())
    parser.feed(xml_data)
    return parser.close()


def safe_xml_parse(source: str | Path) -> ET.ElementTree:
    """Parse a bounded XML file without returning a partial event tree."""
    with Path(source).open("rb") as stream:
        data = stream.read(XML_FILE_MAX_BYTES + 1)
    if len(data) > XML_FILE_MAX_BYTES:
        raise UnsafeXmlError(f"XML file exceeds the {XML_FILE_MAX_BYTES:,}-byte limit")
    return ET.ElementTree(safe_xml_fromstring(data))

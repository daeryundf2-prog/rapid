"""Path-based XML reads honor a byte budget without silently accepting partial XML."""

import pytest

from rapidtriage.core import safe_xml


def test_xml_byte_budget_has_an_exact_boundary_and_readable_failures(tmp_path, monkeypatch):
    xml = b"<Events><Event /></Events>"
    source = tmp_path / "events.xml"
    monkeypatch.setattr(safe_xml, "XML_FILE_MAX_BYTES", len(xml))
    source.write_bytes(xml)
    assert safe_xml.safe_xml_parse(source).getroot().tag == "Events"

    source.write_bytes(xml + b" ")
    with pytest.raises(safe_xml.UnsafeXmlError, match="byte limit"):
        safe_xml.safe_xml_parse(source)

    source.write_bytes(xml)
    assert len(safe_xml.safe_xml_parse(source).getroot()) == 1

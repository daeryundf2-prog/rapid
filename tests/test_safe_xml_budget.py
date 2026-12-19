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


@pytest.mark.parametrize("codec", ["utf-8", "utf-16", "utf-16-be"])
def test_doctype_is_rejected_by_the_parser_whatever_the_document_encoding(
    tmp_path, monkeypatch, codec
):
    declared = "UTF-8" if codec == "utf-8" else "UTF-16"
    doc = (
        f'<?xml version="1.0" encoding="{declared}"?>'
        '<!DOCTYPE r [<!ENTITY e "INTERNAL-ENTITY-EXPANDED">]><r>&e;</r>'
    ).encode(codec)
    with pytest.raises(safe_xml.UnsafeXmlError, match="DTD"):
        safe_xml.safe_xml_fromstring(doc)
    source = tmp_path / "doctype.xml"
    source.write_bytes(doc)
    with pytest.raises(safe_xml.UnsafeXmlError, match="DTD"):
        safe_xml.safe_xml_parse(source)
    with pytest.raises(safe_xml.UnsafeXmlError, match="DTD"):
        safe_xml.reject_unsafe_xml_constructs(doc)

    monkeypatch.setattr(safe_xml, "reject_unsafe_xml_constructs", lambda _data: None)
    with pytest.raises(safe_xml.UnsafeXmlError, match="DTD"):
        safe_xml.safe_xml_fromstring(doc)
    with pytest.raises(safe_xml.UnsafeXmlError, match="DTD"):
        safe_xml.safe_xml_fromstring('<!DOCTYPE r SYSTEM "r.dtd"><r/>')

    plain = '<?xml version="1.0" encoding="UTF-16"?><r a="1">text</r>'.encode("utf-16")
    assert safe_xml.safe_xml_fromstring(plain).text == "text"

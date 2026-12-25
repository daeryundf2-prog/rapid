"""Android system XML, as text or in the binary form (ABX) that Android 12 and later write.

ABX: https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/com/android/internal/util/BinaryXmlSerializer.java
"""

from __future__ import annotations

import base64
import struct
from xml.etree import ElementTree as ET

from ...core.safe_xml import UnsafeXmlError, safe_xml_fromstring

MAGIC = b"ABX\x00"
START_DOCUMENT, END_DOCUMENT, START_TAG, END_TAG, TEXT, CDATA, _ENTITY, WHITESPACE = range(8)
DOCTYPE = 10
ATTRIBUTE = 15
NULL, STRING, INTERNED, HEX, BASE64, INT, INT_HEX, LONG, LONG_HEX, FLOAT, DOUBLE, TRUE, FALSE = range(1, 14)
_NUMBERS = {INT: ">i", INT_HEX: ">I", LONG: ">q", LONG_HEX: ">Q", FLOAT: ">f", DOUBLE: ">d"}
NEW_STRING = 0xFFFF


class XmlFormatError(ValueError):
    """The bytes are neither well-formed XML nor a whole ABX document."""


def android_xml(data: bytes) -> ET.Element:
    """The root element. Numbers written as hexadecimal come back as hexadecimal text, as in the text form."""
    try:
        return _Reader(data).root() if data.startswith(MAGIC) else safe_xml_fromstring(data)
    except (struct.error, IndexError, UnicodeError, ET.ParseError, UnsafeXmlError) as exc:
        raise XmlFormatError(f"{type(exc).__name__}: {exc}") from exc


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.at = len(MAGIC)
        self.strings: list[str] = []

    def number(self, form: str) -> int | float:
        value = struct.unpack_from(form, self.data, self.at)[0]
        self.at += struct.calcsize(form)
        return value

    def blob(self) -> bytes:
        size = int(self.number(">H"))
        value = self.data[self.at : self.at + size]
        if len(value) != size:
            raise XmlFormatError("ABX: cut value")
        self.at += size
        return value

    def interned(self) -> str:
        index = int(self.number(">H"))
        if index == NEW_STRING:
            self.strings.append(_java_utf8(self.blob()))
            index = -1
        return self.strings[index]

    def value(self, kind: int) -> str:
        if kind in _NUMBERS:
            number = self.number(_NUMBERS[kind])
            return f"{number:x}" if kind in (INT_HEX, LONG_HEX) else str(number)
        if kind == STRING:
            return _java_utf8(self.blob())
        if kind == INTERNED:
            return self.interned()
        if kind == HEX:
            return self.blob().hex()
        if kind == BASE64:
            return base64.b64encode(self.blob()).decode("ascii")
        if kind in (TRUE, FALSE):
            return "true" if kind == TRUE else "false"
        if kind in (0, NULL):
            return ""
        raise XmlFormatError(f"ABX: value type {kind}")

    def root(self) -> ET.Element:
        builder = ET.TreeBuilder()
        open_tags: list[str] = []
        seen_root = False
        while self.at < len(self.data):
            token = self.data[self.at]
            self.at += 1
            event, kind = token & 0x0F, token >> 4
            if event == START_TAG:
                if seen_root and not open_tags:
                    raise XmlFormatError("ABX: second root element")
                tag = self.value(kind)
                attributes: dict[str, str] = {}
                while self.at < len(self.data) and self.data[self.at] & 0x0F == ATTRIBUTE:
                    kind = self.data[self.at] >> 4
                    self.at += 1
                    name = self.interned()
                    attributes[name] = self.value(kind)
                builder.start(tag, attributes)
                open_tags.append(tag)
                seen_root = True
            elif event == END_TAG:
                tag = self.value(kind)
                if not open_tags or open_tags.pop() != tag:
                    raise XmlFormatError("ABX: end tag without its start")
                builder.end(tag)
            elif event == END_DOCUMENT:
                break
            elif event == DOCTYPE:
                raise XmlFormatError("ABX: document type")
            else:
                text = self.value(kind)
                if event in (TEXT, CDATA, WHITESPACE) and open_tags:
                    builder.data(text)
        if open_tags or not seen_root:
            raise XmlFormatError("ABX: cut document")
        return builder.close()


def _java_utf8(data: bytes) -> str:
    """Text of ``DataOutput.writeUTF``: characters above U+FFFF are two encoded surrogates, and NUL is ``C0 80``."""
    text = data.replace(b"\xc0\x80", b"\x00").decode("utf-8", "surrogatepass")
    return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")

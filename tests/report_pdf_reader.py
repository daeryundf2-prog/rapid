"""Reads a report PDF back from its own bytes: the text with its place, the boxes and the pictures."""

from __future__ import annotations

import re
import zlib
from dataclasses import dataclass


@dataclass(frozen=True)
class Shown:
    page: int
    text: str
    x: float
    y: float
    right: float


@dataclass(frozen=True)
class _Font:
    widths: dict[int, float]
    default: float
    characters: dict[int, str] | None

    def read(self, codes: bytes) -> tuple[str, float]:
        """Text and width (1/1000 em) of a shown string; without a ToUnicode map the codes are UTF-16."""
        values = [int.from_bytes(codes[index : index + 2], "big") for index in range(0, len(codes), 2)]
        text = codes.decode("utf-16-be") if self.characters is None else "".join(self.characters[value] for value in values)
        return text, sum(self.widths.get(value, self.default) for value in values)


class ReadPdf:
    def __init__(self, data: bytes) -> None:
        start = int(re.search(rb"startxref\n(\d+)", data)[1])
        offsets = [int(offset) for offset in re.findall(rb"(\d{10}) 00000 n", data[start:])]
        self._objects = {}
        for number, offset in enumerate(offsets, start=1):
            header = b"%d 0 obj\n" % number
            assert data.startswith(header, offset), number
            end = min((other for other in [*offsets, start] if other > offset), default=start)
            self._objects[number] = data[offset + len(header) : end]
        self.shown: list[Shown] = []
        self.boxes: list[tuple[int, float, float, float, float]] = []
        self.pictures: list[tuple[int, float, float, float, float]] = []
        self.media: list[tuple[float, float]] = []
        tree = next(body for body in self._objects.values() if b"/Type /Pages" in body)
        for number in re.findall(rb"(\d+) 0 R", re.search(rb"/Kids \[(.*?)\]", tree)[1]):
            self._read_page(self._objects[int(number)])

    @property
    def text(self) -> str:
        return "".join(line.text for line in self.shown)

    @property
    def bookmarks(self) -> list[str]:
        return [
            bytes.fromhex(title.decode()).decode("utf-16")
            for body in self._objects.values() if b"/Dest [" in body
            for title in re.findall(rb"/Title <([0-9A-F]+)>", body)
        ]

    def _read_page(self, body: bytes) -> None:
        page = len(self.media)
        media = re.search(rb"/MediaBox \[0 0 ([\d.]+) ([\d.]+)\]", body)
        self.media.append((float(media[1]), float(media[2])))
        fonts = {name.decode(): self._font(int(number)) for name, number in re.findall(rb"/(F\d) (\d+) 0 R", body)}
        content = self._stream(int(re.search(rb"/Contents (\d+) 0 R", body)[1])).decode("ascii")
        for x, y, runs in re.findall(r"BT [\d. ]+ rg ([\d.-]+) ([\d.-]+) Td (.*?) ET", content):
            text, width = "", 0.0
            for name, size, codes in re.findall(r"/(F\d) ([\d.]+) Tf <([0-9A-F]*)> Tj", runs):
                part, advance = fonts[name].read(bytes.fromhex(codes))
                text, width = text + part, width + advance * float(size) / 1000
            self.shown.append(Shown(page, text, float(x), float(y), float(x) + width))
        for box in re.findall(r"([\d.]+) ([\d.]+) ([\d.]+) ([\d.]+) re f", content):
            self.boxes.append((page, *map(float, box)))
        for width, height, x, y in re.findall(r"q ([\d.]+) 0 0 ([\d.]+) ([\d.]+) ([\d.]+) cm /I\d+ Do Q", content):
            self.pictures.append((page, float(x), float(y), float(width), float(height)))

    def _stream(self, number: int) -> bytes:
        head, _separator, rest = self._objects[number].partition(b"stream\n")
        return zlib.decompress(rest[: int(re.search(rb"/Length (\d+)", head)[1])])

    def _font(self, number: int) -> _Font:
        font = self._objects[number]
        descendant = self._objects[int(re.search(rb"/DescendantFonts \[(\d+) 0 R\]", font)[1])]
        widths = {int(code): float(width) for code, width in re.findall(rb"(\d+) \[([\d.]+)\]", descendant)}
        default = float(re.search(rb"/DW (\d+)", descendant)[1])
        unicode_map = re.search(rb"/ToUnicode (\d+) 0 R", font)
        characters = None
        if unicode_map:
            pairs = re.findall(r"<([0-9A-F]{4})> <([0-9A-F]+)>\n", self._stream(int(unicode_map[1])).decode("ascii"))
            characters = {int(code, 16): bytes.fromhex(text).decode("utf-16-be") for code, text in pairs}
        return _Font(widths, default, characters)

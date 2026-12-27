"""Which files of a split disk image can be read at a place that is certain.

A split image is one medium cut into files, and only the files before it say where a file belongs. Behind a missing
file, or one that is not whole, the place of every byte is unknown. Every reader and external tool gets the files
from here, so none of them joins what is left as if the files were adjacent.
"""

from __future__ import annotations

import itertools
import logging
import re
import struct
import zlib
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

LOGGER = logging.getLogger(__name__)
_LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_NAMES_SHOWN = 5
WHOLE_SET_NEEDED = "온전한 조각을 모두 같은 폴더에 두고 다시 처리하세요."
_COMPARE = "조각을 취득 기록의 크기나 해시와 비교하세요."
_MOVED = (
    "이미지에 기록된 것이 제자리보다 앞에서 나와, 마지막이 아닌 조각이 잘렸을 수 있습니다. 모든 조각을 이어 읽었습니다. "
    f"이 이미지의 파일은 내용이 틀릴 수 있으니 보고서에 쓰기 전에 원본과 비교하세요. {_COMPARE}"
)
_SHORT = (
    "이미지 조각을 모두 이어도 이미지에 기록된 크기보다 짧습니다. 잘린 조각이 있는지, 기록된 크기가 실제보다 큰지 확정할 수 없어 모든 조각을 이어 읽었습니다. "
    f"마지막이 아닌 조각이 잘렸다면 그 뒤에 있던 파일은 내용이 틀릴 수 있습니다. {_COMPARE}"
)
_CUT_COULD_BE = f"모든 조각을 이어 읽었습니다. 잘린 조각이 있다면 그 뒤에 있던 파일은 내용이 틀릴 수 있습니다. {_COMPARE}"
_UNPROVEN = f"이미지 조각의 크기만으로는 잘린 조각이 있는지 확정할 수 없어 {_CUT_COULD_BE}"
_UNCHECKED = f"이미지 조각이 온전한지 확인하지 못했습니다. {_CUT_COULD_BE}"
_EWF1_SIGNATURE, _EWF2_SIGNATURE = b"EVF\x09\x0d\x0a\xff\x00", b"EVF2\r\n\x81\x00"
_EWF1_FILE_HEADER, _EWF1_DESCRIPTOR, _EWF2_DESCRIPTOR = 13, 76, 64
_EWF2_KINDS = {0x0D: "next", 0x0F: "done"}
# WHY: evidence of about 1 TB has this many sections in one segment file; a first look does not read more of them.
QUICK_LOOK_SECTIONS = 6000


@dataclass(frozen=True)
class ImageParts:
    """``found``: every file of the image, in order. ``readable``: those before the first gap.

    ``fault`` names (Korean) the files that are missing or not whole; empty for a set without a gap.
    ``short`` says that all of them are read although the image states more bytes than they have or records something at
    another place, ``doubt`` that nothing in the image proves the place of the later ones."""

    found: tuple[Path, ...]
    readable: tuple[Path, ...]
    fault: str = ""
    short: str = ""
    doubt: str = ""

    @property
    def problem(self) -> str:
        """Why the image is not whole, what it means for the results, and what to do; empty for a set that can be whole."""
        if not self.fault:
            return self.short
        if not self.readable:
            effect = "첫 조각부터 원래 위치를 알 수 없어 이미지를 읽지 않았습니다."
        else:
            unplaced = "뒤 조각은 원래 위치를 알 수 없어 읽지 않았습니다. " if len(self.readable) < len(self.found) else ""
            effect = f"읽을 수 있는 조각은 {self.readable[-1].name}까지입니다. {unplaced}그 뒤에 있던 파일과 기록은 결과에 없거나 일부만 있습니다."
        return f"{self.fault} {effect} {WHOLE_SET_NEEDED}"


def _number(path: Path) -> int:
    return int(path.suffix[1:])


def is_numbered(path: Path) -> bool:
    return re.fullmatch(r"\.\d+", path.suffix, flags=re.ASCII) is not None


def _listed(names: Iterable[str], count: int) -> str:
    shown = list(itertools.islice(names, _NAMES_SHOWN))
    return ", ".join(shown) + (f" 외 {count - len(shown):,}개" if count > len(shown) else "")


def _missing(numbers: Sequence[int], first: int) -> tuple[Iterator[int], int]:
    """The numbers absent from ``first`` on, and how many they are."""
    present = set(numbers)
    absent = (number for number in range(first, numbers[-1]) if number not in present)
    return absent, numbers[-1] - first + 1 - len(present)


def _cut_evenly(sizes: Sequence[int]) -> bool:
    """Whether a program can have cut a whole image into parts of these sizes.

    Either all parts but the last have one size, and are two or more, so that none of them lost its end since then; or the
    image was cut into a number of parts, and the last one has the remainder or each of the first ones one byte of it."""
    *before, last = sizes
    if len(before) > 1 and len(set(before)) == 1:
        return True
    size, rest = divmod(sum(sizes), len(sizes))
    return sizes in ([*[size] * len(before), size + rest], [*[size + 1] * rest, *[size] * (len(sizes) - rest)])


def raw_image_parts(found: Sequence[Path]) -> ImageParts:
    """The files of a RAW image. Its parts have no header: only the numbers in their names tell that one is missing.

    WHY: evidence: only behind a missing number are parts not read. A whole image can be cut into any sizes, so nothing else that is
    found out about them takes a file out of the results; it is said beside them."""
    found = tuple(found)
    if not found or not all(map(is_numbered, found)):
        return ImageParts(found, found)
    numbers = [_number(path) for path in found]
    # WHY: acquisition tools number the first part 0 or 1; behind any other number the start of the evidence is missing.
    first = min(numbers[0], 1)
    absent, count = _missing(numbers, first)
    if not count:
        return ImageParts(found, found, **_note_on_whole_numbers(found)) if len(found) > 1 else ImageParts(found, found)
    width = len(found[0].suffix) - 1
    fault = f"이미지 조각이 없습니다: {_listed((f'{found[0].stem}.{number:0{width}d}' for number in absent), count)}."
    before = [path for index, path in enumerate(found) if numbers[index] == first + index]
    if len({path.stat().st_size for path in before}) > 1:
        fault += " 그 앞 조각들의 크기도 서로 달라, 잘린 조각이 있다면 그 뒤에 있던 파일은 내용이 틀릴 수 있습니다."
    return ImageParts(found, tuple(before), fault)


def _note_on_whole_numbers(found: Sequence[Path]) -> dict[str, str]:
    """What is to be said about parts of which none is missing: ``short``, ``doubt`` or nothing."""
    from .e01_native.part_places import IN_PLACE, MOVED, SHORT, last_part_place

    try:
        sizes = [path.stat().st_size for path in found]
        if empty := [path.name for path, size in zip(found, sizes, strict=True) if not size]:
            return {"short": f"내용이 없는 이미지 조각이 있습니다: {_listed(iter(empty), len(empty))}. {_CUT_COULD_BE}"}
        place = last_part_place(found)
    except Exception:
        # WHY: evidence: the check only adds a note, so no failure of it may keep the image from being read.
        LOGGER.warning("the parts of %s could not be checked", found[0], exc_info=True)
        return {"doubt": _UNCHECKED}
    if place == IN_PLACE:
        return {}
    if place == MOVED:
        return {"short": _MOVED}
    # WHY: evidence: parts of one size, or of the sizes a program gives them, can lack nothing but the end.
    if _cut_evenly(sizes) and (len(sizes) > 2 or sizes[0] == sizes[1]):
        return {}
    return {"short": _SHORT} if place == SHORT else {"doubt": _UNPROVEN}


def swm_problem(selected: Path) -> str:
    """The absent files of a split WIM image (``install.swm``, ``install2.swm``, ...), in Korean; ``""`` when all are there.

    Each file states its own number and how many there are, and names the part a resource is in, so 7-Zip never
    takes a file for another one."""
    number, total = _swm_numbers(selected)
    base = selected.stem.removesuffix(str(number)) if number > 1 else selected.stem
    names = [f"{base}.swm", *(f"{base}{index}.swm" for index in range(2, total + 1))]
    absent = [name for name in names if not selected.with_name(name).is_file()] if total > 1 else []
    if not absent:
        return ""
    return (
        f"이미지 조각이 없습니다: {_listed(iter(absent), len(absent))}. 그 조각에 있던 파일은 결과에 없습니다. {WHOLE_SET_NEEDED}"
    )


def _swm_numbers(path: Path) -> tuple[int, int]:
    """``(part number, number of parts)`` of a WIM header; ``(1, 1)`` for another file."""
    with path.open("rb") as handle:
        header = handle.read(44)
    return struct.unpack_from("<HH", header, 40) if len(header) == 44 and header[:8] == b"MSWIM\0\0\0" else (1, 1)


def ewf_segment_number(path: Path) -> int | None:
    """1-based number in the EWF naming scheme, by extension alone: .E01 to .E99, then .EAA to .EZZ, .FAA to
    .ZZZ; .Ex01 to .Ex99, then .ExAA to .EzZZ. A number over 99 also fits other extensions (.EXE, .TXT)."""
    suffix = path.suffix
    if match := re.fullmatch(r"\.Ex?(\d{2})", suffix, flags=re.IGNORECASE | re.ASCII):
        return int(match.group(1))
    for pattern, first in ((r"\.([E-Z])([A-Z])([A-Z])", "E"), (r"\.E([X-Z])([A-Z])([A-Z])", "X")):
        if match := re.fullmatch(pattern, suffix.upper(), flags=re.ASCII):
            lead, high, low = (ord(letter) for letter in match.groups())
            return 100 + (lead - ord(first)) * 676 + (high - ord("A")) * 26 + low - ord("A")
    return None


def ewf_segment_suffixes(selected_suffix: str) -> Iterator[str]:
    """The extensions :func:`ewf_segment_number` numbers, in order: of the ``.Ex01`` or the ``.E01`` scheme."""
    second = selected_suffix.lower() == ".ex01"
    for number in range(1, 100):
        yield f".E{'x' if second else ''}{number:02d}"
    for lead in ("Ex", "Ey", "Ez") if second else _LETTERS[_LETTERS.index("E"):]:
        for high, low in itertools.product(_LETTERS, repeat=2):
            yield f".{lead}{high}{low}"


def _ewf_descriptor(data: bytes) -> bytes:
    """``data`` when it is a section descriptor whose closing Adler-32 holds, else nothing."""
    return data if len(data) > 4 and zlib.adler32(data[:-4]) == int.from_bytes(data[-4:], "little") else b""


def ewf_segment_end(path: Path, *, max_sections: int | None = None) -> str:
    """How the section list of an EWF segment file ends: ``next`` (another file follows), ``done`` or ``cut``.

    Empty for a file that is not EWF. Past ``max_sections`` only the last bytes of the file are looked at, and
    ``unknown`` is the answer when they are no last section."""
    with path.open("rb") as handle:
        signature = handle.read(8)
        size = handle.seek(0, 2)
        if signature == _EWF2_SIGNATURE:
            handle.seek(max(size - _EWF2_DESCRIPTOR, 0))
            descriptor = _ewf_descriptor(handle.read(_EWF2_DESCRIPTOR))
            return _EWF2_KINDS.get(int.from_bytes(descriptor[:4], "little"), "cut")
        if signature != _EWF1_SIGNATURE:
            return ""
        offset = _EWF1_FILE_HEADER
        for number in itertools.count(1):
            handle.seek(offset)
            descriptor = _ewf_descriptor(handle.read(_EWF1_DESCRIPTOR))
            kind, following = struct.unpack_from("<16sQ", descriptor.ljust(_EWF1_DESCRIPTOR, b"\0"))
            if kind.rstrip(b"\0") in (b"next", b"done"):
                return kind.rstrip(b"\0").decode()
            if number > (max_sections or number):
                return "unknown"
            if following <= offset:
                return "cut"
            offset = size - _EWF1_DESCRIPTOR if number == max_sections else following
    raise AssertionError("unreachable")


def ewf_image_parts(found: Sequence[Path], *, max_sections: int | None = None) -> ImageParts:
    """The segment files of an E01 or Ex01 image.

    The chunk tables of version 1 have no chunk number, so libewf puts those behind an incomplete file too early.
    Within that file the place is certain: it is still read, as the last one. ``max_sections`` is for the whole set."""
    found = tuple(found)
    if max_sections is not None:
        max_sections = max(1, max_sections // max(1, len(found)))
    numbers = [number for path in found if (number := ewf_segment_number(path)) is not None]
    # WHY: File format: a set starts at .E01, so .raw or .img on one EWF file is a name of its own and not number 8,904 of a set.
    if not found or len(numbers) != len(found) or numbers[0] > 99:
        return ImageParts(found, found)
    reasons = []
    absent, count = _missing(numbers, 1)
    if count:
        reasons.append(f"이미지 조각이 없습니다: {_listed((_ewf_name(found[0], number) for number in absent), count)}.")
    in_place = sum(1 for _ in itertools.takewhile(lambda pair: pair[0] == pair[1], enumerate(numbers, start=1)))
    for index, path in enumerate(found[:in_place]):
        last = index == len(found) - 1
        try:
            end = ewf_segment_end(path, max_sections=max_sections)
        except OSError as exc:
            reasons.append(f"이미지 조각을 읽지 못했습니다: {path.name}({exc.strerror}).")
            in_place = index
            break
        if end == "next" and last:
            reasons.append(f"이미지 조각이 없습니다: {_ewf_name(path, numbers[index] + 1)}부터.")
        elif end == "cut" or not last and end in ("done", ""):
            reasons.append(f"이미지 조각이 온전하지 않습니다: {path.name}.")
            in_place = index + 1
            break
    return ImageParts(found, found[:in_place], " ".join(reasons))


def _ewf_name(sibling: Path, number: int) -> str:
    version_2 = len(sibling.suffix) == len(".Ex01")
    suffix = next(itertools.islice(ewf_segment_suffixes(".Ex01" if version_2 else ".E01"), number - 1, None))
    return sibling.stem + (suffix.lower() if sibling.suffix[1] == "e" else suffix)

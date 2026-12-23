"""Rebuild the fonts embedded in the PDF report.

    python scripts/build-report-fonts.py PRETENDARD_DIR      # needs fonttools

``PRETENDARD_DIR`` is the unpacked npm package ``pretendard`` (``frontend/node_modules/pretendard``, SIL
OFL 1.1), the source of the console's own font. Two weights of Pretendard Variable are written as plain
TrueType files with every modern Hangul syllable, so a Korean file name never needs a font the reader's
computer may lack. Pretendard is a Reserved Font Name: the reduced files are named "RapidForensic Report",
as OFL 1.1 section 3 asks.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

REPO = Path(__file__).resolve().parents[1]
TARGET = REPO / "rapidtriage" / "core" / "report_fonts"
LICENSE = REPO / "frontend" / "src" / "assets" / "fonts" / "LICENSE-Pretendard.txt"
FAMILY = "RapidForensic Report"
WEIGHTS = {"regular": 400, "semibold": 600}
SPANS = (
    (0x0020, 0x007E),
    (0x00A0, 0x017F),
    (0x0370, 0x03FF),
    (0x0400, 0x045F),
    (0x2010, 0x205E),
    (0x2070, 0x209C),
    (0x20A9, 0x20AC),
    (0x2100, 0x214F),
    (0x2190, 0x22FF),
    (0x2400, 0x2426),
    (0x2460, 0x24FF),
    (0x25A0, 0x25FF),
    (0x3000, 0x303F),
    (0x3041, 0x30FF),
    (0x3131, 0x318E),
    (0xAC00, 0xD7A3),
    (0xFF01, 0xFF5E),
)

# WHY: fontTools raises KeyError on this font's glyphs without variation deltas (same workaround as
# frontend/src/assets/fonts/build_fonts.py).
subset._dict_subset = lambda table, glyphs: {glyph: table[glyph] for glyph in glyphs if glyph in table}


def build(source: Path, weight: int, target: Path) -> None:
    font = instancer.instantiateVariableFont(TTFont(source, lazy=False), {"wght": weight})
    options = subset.Options()
    options.hinting = False
    options.layout_features = []
    options.notdef_outline = True
    options.name_IDs = ["*"]
    options.drop_tables += ["GSUB", "GPOS", "GDEF", "STAT", "DSIG", "vhea", "vmtx"]
    subsetter = subset.Subsetter(options)
    subsetter.populate(unicodes=[code for first, last in SPANS for code in range(first, last + 1)])
    subsetter.subset(font)
    names = font["name"]
    names.names = [record for record in names.names if record.nameID in (0, 13, 14)]
    for name_id, text in ((1, FAMILY), (2, "Regular"), (3, f"{FAMILY} {weight}"), (4, f"{FAMILY} {weight}"), (6, f"RapidForensicReport-{weight}")):
        names.setName(text, name_id, 3, 1, 0x409)
    font["head"].modified = font["head"].created
    font.recalcTimestamp = False
    font.save(target)
    print(f"{target.name}: {len(font.getGlyphOrder())} glyphs, {target.stat().st_size:,} bytes")


def main() -> int:
    package = Path(sys.argv[1])
    source = package / "dist" / "public" / "variable" / "PretendardVariable.ttf"
    TARGET.mkdir(exist_ok=True)
    for name, weight in WEIGHTS.items():
        build(source, weight, TARGET / f"{name}.ttf")
    shutil.copyfile(LICENSE, TARGET / LICENSE.name)
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""The files inside a shadow copy, read back from the blocks its store kept.

The volumes here are built twice or three times, once per point in time, and the stores are filled with the blocks that
differ (libvshadow "Volume Shadow Snapshot (VSS) format", "Store block list" and "Reading snapshot data"), so the old
volume is known byte for byte. The worst error is today's content shown as the old one.
"""

from __future__ import annotations

import hashlib
import os
import struct
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

import pytest

from rapidtriage.artifacts.windows.vss import (
    SHADOW_COPY_TYPE,
    SHADOW_FILE_TYPE,
    collect_vss_shadow_copies,
)
from rapidtriage.core.e01_native import pyewf, shadow_files
from rapidtriage.core.evidence_display import EvidenceDisplay
from rapidtriage.core.timeline import iter_artifact_detail_events
from rapidtriage.core.vss_snapshot import (
    NOT_KEPT,
    UNCLEAR,
    ShadowVolume,
    ShadowVolumeError,
    open_shadow_volume,
)
from rapidtriage.core.vss_store import CatalogEntry, parse_vss_catalog
from tests import test_vss_volume_copy as image_tests
from tests import vss_fixtures as fx
from tests.ewf_writer import ewf_segments
from tests.ntfs_volume_gen import CLUSTER, VolumeBuilder, encode_runs

BLOCK = fx.BLOCK_BYTES
TIMES = (fx.CREATED_A, fx.CREATED_B)
STORES = (fx.STORE_A, fx.STORE_B)
AREA_BLOCKS = 200
REPORT, SAME_SIZE, GONE = "보고서.docx", "장부.xlsx", "지운 파일.txt"


def content(tag: str, size: int) -> bytes:
    return (hashlib.sha256(tag.encode()).hexdigest().encode() * (size // 64 + 1))[:size]


def volume_at(state: int, extra: Callable[[VolumeBuilder, int, int], None] | None = None) -> tuple[bytearray, int]:
    """The volume at point ``state`` (0, 1, 2 = now) and the offset of the area its VSS files use.

    The pictures make the index of the folder too large for its record, so a deletion moves nothing else."""
    builder = VolumeBuilder()
    builder.mft_bitmap = True
    vss = builder.add_dir(builder.root, "System Volume Information")
    builder.add_file(vss, fx.store_file_name(fx.STORE_A), b"AREA".ljust((AREA_BLOCKS + 1) * BLOCK, b"\0"), layout="contiguous")
    home = builder.makedirs("Users", "kim")
    builder.add_file(home, "그대로.txt", content("same", 30_000))
    builder.add_file(home, SAME_SIZE, content(f"ledger-{state}", 50_000), layout="fragmented")
    builder.add_file(home, REPORT, content(f"report-{min(state, 1)}", 20_000))
    builder.add_file(home, GONE, content("gone", 40_000), layout="contiguous", deleted=state == 2)
    builder.add_file(home, "메모.txt", content(f"note-{state}", 120))
    builder.add_file(home, "새 파일.txt", content("new", 9_000), deleted=state == 0)
    for number in range(12):
        builder.add_file(home, f"사진 {number:02}.jpg", b"")
    if extra is not None:
        extra(builder, home, state)
    volume = bytearray(builder.build_volume())
    volume += bytes(-len(volume) % BLOCK)
    return volume, -(-volume.index(b"AREA") // BLOCK) * BLOCK


class Image:
    """The volume now, with the stores of its shadow copies."""

    def __init__(self, copies: int = 1, *, flags: int = 0x40, extra: Callable[[VolumeBuilder, int, int], None] | None = None) -> None:
        states = [volume_at(state, extra) for state in range(2 - copies, 3)]
        self.old = [bytes(volume) for volume, _area in states[:-1]]
        now, self.area = states[-1]
        assert {len(old) for old in self.old} == {len(now)}
        gone = self.place(self.old[-1], "gone", 40_000)
        now[gone : gone + 40_000] = content("written later", 40_000)
        self.bytes = now
        self.next = self.area + BLOCK
        after = [*self.old[1:], bytes(now)]
        entries = []
        self.lists = []
        for index, (before, later) in enumerate(zip(self.old, after)):
            kept = [at for at in range(0, len(now), BLOCK) if before[at : at + BLOCK] != later[at : at + BLOCK] and not self.in_area(at)]
            entries += self.store(index, [(at, before[at : at + BLOCK]) for at in kept], flags)
        catalog = bytearray(fx.catalog_block(entries))
        struct.pack_into("<Q", catalog, 32, self.area)
        now[self.area : self.area + BLOCK] = catalog
        now[0x1E00 : 0x1E00 + fx.RECORD_BYTES] = fx.vss_volume_header(catalog_offset=self.area)

    @staticmethod
    def place(volume: bytes, tag: str, size: int) -> int:
        return volume.index(content(tag, size)[:CLUSTER])

    def in_area(self, at: int) -> bool:
        return self.area <= at < self.area + AREA_BLOCKS * BLOCK

    def block(self, data: bytes) -> int:
        at = self.next
        self.bytes[at : at + BLOCK] = data.ljust(BLOCK, b"\0")
        self.next += BLOCK
        assert self.in_area(at)
        return at

    def metadata(self, record_type: int, body: bytes) -> int:
        header = fx.VSS_GUID_BYTES + struct.pack("<IIQQQQ", 1, record_type, 0, self.next, 0, 0)
        return self.block(header.ljust(fx.RECORD_BYTES, b"\0") + body)

    def store(self, index: int, kept: list[tuple[int, bytes]], flags: int) -> list[bytes]:
        identifier = STORES[index]
        header = self.metadata(4, fx.store_information(copy_identifier=identifier, copy_set_identifier=identifier))
        descriptors = b"".join(struct.pack("<QQQII", at, BLOCK, self.block(data), 0, 0) for at, data in kept)
        self.lists.append(self.metadata(3, descriptors))
        bitmap = self.metadata(6, b"")
        return [
            fx.catalog_entry_type_2(identifier, volume_size=len(self.bytes), created=TIMES[index], flags=flags, sequence=index + 1),
            fx.catalog_entry_type_3(identifier, header_offset=header, block_list_offset=self.lists[-1], bitmap_offset=bitmap),
        ]

    def old_record(self, name: str) -> int:
        """Where the store of the only copy keeps the old MFT record of the file ``name``."""
        return self.bytes.rindex(b"FILE", 0, self.bytes.rindex(name.encode("utf-16-le"), self.area, self.area + AREA_BLOCKS * BLOCK))

    def mark_unused(self, at: int) -> None:
        """Take the block at ``at`` out of the newest store and mark it as one that was not in use."""
        body = self.lists[-1] + fx.RECORD_BYTES
        for position in range(body, self.lists[-1] + BLOCK - 32, 32):
            if struct.unpack_from("<Q", self.bytes, position)[0] == at and any(self.bytes[position : position + 32]):
                struct.pack_into("<I", self.bytes, position + 24, 4)
        bitmap = self.lists[-1] + BLOCK + fx.RECORD_BYTES
        self.bytes[bitmap + at // BLOCK // 8] |= 1 << at // BLOCK % 8


def extract(
    tmp_path: Path, image: Image, engine: str | None = None, *, read_errors: list[tuple[int, int]] | None = None
) -> tuple[list[dict], list[dict], list[str], Path]:
    """The rows of the old files and of the shadow copies, and the notes, of an extraction of ``image``.

    ``read_errors``: make it an E01 that records these (volume offset, sector count) as not read."""
    from rapidtriage.core.disk_image import extract_raw_image_to_directory
    from rapidtriage.core.e01 import extract_e01_to_directory

    size = len(image.bytes)
    media = image_tests.partition_sector(size // 512).ljust(2048 * 512, b"\0") + image.bytes
    disk = tmp_path / ("disk.dd" if read_errors is None else "disk.E01")
    errors = [(2048 + at // 512, count) for at, count in read_errors or ()]
    disk.write_bytes(media if read_errors is None else ewf_segments(bytes(media), read_errors=errors)[0])
    with patch.dict(os.environ, {"RAPIDTRIAGE_NATIVE_MIN_FREE_GB": "0", **({"RAPIDTRIAGE_E01_EXTRACT_ENGINE": engine} if engine else {})}):
        if read_errors is None:
            root = extract_raw_image_to_directory(disk, tmp_path / f"stage-{engine}", tool_resolver=lambda _name: None).extract_dir
        else:
            root = extract_e01_to_directory(disk, tmp_path / f"stage-{engine}", engine="native").extract_dir
    notes: list[str] = []
    rows = list(collect_vss_shadow_copies(root, "windows-filesystem", notes))
    files, copies = ([r.details for r in rows if r.artifact_type == kind] for kind in (SHADOW_FILE_TYPE, SHADOW_COPY_TYPE))
    return files, copies, notes, root


def by_name(rows: list[dict]) -> dict[str, dict]:
    return {row["file_name"]: row for row in rows}


@pytest.mark.parametrize("engine", image_tests.VssOfAnImageTests("engines").engines())
def test_only_gone_and_changed_files_are_listed_with_their_old_content(tmp_path: Path, engine: str) -> None:
    files, copies, notes, root = extract(tmp_path, Image(), engine)
    rows = by_name(files)
    assert {name: row["shadow_file_status"] for name, row in rows.items()} == {
        SAME_SIZE: "changed", GONE: "deleted", "메모.txt": "changed",
    }  # fmt: skip
    old = {SAME_SIZE: content("ledger-1", 50_000), GONE: content("gone", 40_000), "메모.txt": content("note-1", 120)}
    for name, data in old.items():
        copy = Path(rows[name]["extracted_path"])
        assert copy.read_bytes() == data
        assert rows[name]["source_hashes"] == {"sha256": hashlib.sha256(data).hexdigest()}
        assert rows[name]["original_path"] == f"\\Users\\kim\\{name}"
        assert root not in copy.parents
        assert rows[name]["shadow_copy_created_at"] == "2024-03-01T09:30:15.0000000Z"
        assert list(iter_artifact_detail_events(SHADOW_FILE_TYPE, rows[name])) == []
    assert rows[GONE]["current_path"] == ""
    assert rows[SAME_SIZE]["current_path"] == f"\\Users\\kim\\{SAME_SIZE}"
    assert [(c["shadow_copy_contents_status"], c["shadow_deleted_file_count"], c["shadow_changed_file_count"]) for c in copies] == [
        ("compared", 1, 2)
    ]
    assert notes == []


def test_an_older_copy_is_read_through_the_newer_one(tmp_path: Path) -> None:
    image = Image(2)
    copies = parse_vss_catalog(bytes(image.bytes[image.area : image.area + BLOCK])).shadow_copies
    volume = bytes(image.bytes)
    for entry, old in zip(copies, image.old):
        shadow = open_shadow_volume(lambda at, size: volume[at : at + size], copies, entry, len(volume))
        blocks = [at for at in range(BLOCK, len(volume), BLOCK) if not image.in_area(at)]
        assert [at for at in blocks if shadow.read_at(at, BLOCK) != old[at : at + BLOCK]] == []
    files, _copies, notes, _root = extract(tmp_path, image)
    found = {(row["file_name"], row["shadow_copy_created_at"][:10]): Path(row["extracted_path"]).read_bytes() for row in files}
    assert found == {
        (SAME_SIZE, "2024-05-20"): content("ledger-1", 50_000),
        (SAME_SIZE, "2024-03-01"): content("ledger-0", 50_000),
        (REPORT, "2024-03-01"): content("report-0", 20_000),
        (GONE, "2024-05-20"): content("gone", 40_000),
        ("메모.txt", "2024-05-20"): content("note-1", 120),
        ("메모.txt", "2024-03-01"): content("note-0", 120),
    }
    assert [row["also_in_shadow_copies"] for row in files if row["file_name"] == GONE] == [["2024-03-01T09:30:15.0000000Z"]]
    assert notes == []


def test_a_damaged_newer_store_leaves_every_older_copy_unread(tmp_path: Path) -> None:
    image = Image(2)
    image.bytes[image.lists[1] + 20] = 9
    files, copies, notes, _root = extract(tmp_path, image)
    assert files == []
    assert [copy["shadow_copy_contents_status"] for copy in copies] == ["not-read", "not-read"]
    assert len(notes) == 2 and all("머리글이 맞지 않습니다" in note for note in notes)


def test_a_block_windows_did_not_keep_gives_no_content(tmp_path: Path) -> None:
    image = Image()
    image.mark_unused(image.place(image.old[0], "gone", 40_000) // BLOCK * BLOCK)
    files, _copies, notes, _root = extract(tmp_path, image)
    row = by_name(files)[GONE]
    assert (row["shadow_content_status"], row["extracted_path"], row["source_hashes"]) == ("not-kept", "", {})
    assert any("보관하지 않았습니다" in note for note in notes)


def test_clusters_another_file_took_without_a_copy_give_no_content(tmp_path: Path) -> None:
    """A store that does not list a block whose cluster a new file has now: the volume holds that file's content."""
    image = Image()
    gone = image.place(image.old[0], "gone", 40_000)
    kept = image.bytes.index(content("new", 9_000)[:CLUSTER], image.area + AREA_BLOCKS * BLOCK)
    record = image.bytes.rindex("새 파일.txt".encode("utf-16-le"))
    before, taken = (encode_runs([(at // CLUSTER, 3)]).ljust(8, b"\0") for at in (kept, gone))
    run = image.bytes.index(before, record)
    image.bytes[run : run + 8] = taken
    for position in range(image.lists[0] + fx.RECORD_BYTES, image.lists[0] + BLOCK - 32, 32):
        if struct.unpack_from("<Q", image.bytes, position)[0] == gone // BLOCK * BLOCK:
            struct.pack_into("<I", image.bytes, position + 24, 4)
    files, _copies, _notes, _root = extract(tmp_path, image)
    assert by_name(files)[GONE]["shadow_content_status"] == "clusters-reused"


def test_a_copy_that_may_not_cover_the_volume_gives_only_kept_blocks(tmp_path: Path) -> None:
    files, _copies, notes, _root = extract(tmp_path, Image(flags=0x440))
    rows = by_name(files)
    # WHY: format: resident content is in the $MFT, whose old blocks the store has.
    assert rows["메모.txt"]["shadow_content_status"] == "copied"
    for row in rows.values():
        if row["extracted_path"]:
            tag, size = {SAME_SIZE: ("ledger-1", 50_000), GONE: ("gone", 40_000), "메모.txt": ("note-1", 120)}[row["file_name"]]
            assert Path(row["extracted_path"]).read_bytes() == content(tag, size)
        else:
            assert row["shadow_content_status"] == "not-proven"
    assert any("볼륨 전체를 담지 않았을 수 있는" in note for note in notes)


def assert_nothing_read(files: list[dict], copies: list[dict], notes: list[str], reason: str) -> None:
    assert files == []
    assert copies and {copy["block_remap_status"] for copy in copies} == {"not-read"}
    assert any(reason in note for note in notes), notes


def test_a_gap_in_the_block_list_leaves_the_copy_unread(tmp_path: Path) -> None:
    """A sector the imaging tool filled with zeros: the blocks named there would be read from the volume of today."""
    image = Image()
    image.bytes[image.lists[0] + fx.RECORD_BYTES + 64 : image.lists[0] + fx.RECORD_BYTES + 96] = bytes(32)
    assert_nothing_read(*extract(tmp_path, image)[:3], "빈 곳")


@pytest.mark.skipif(pyewf is None, reason="pyewf is not installed")
@pytest.mark.parametrize("place", ["end of the list", "bitmap", "store header", "catalog"])
def test_metadata_on_sectors_the_e01_could_not_read_leaves_the_copy_unread(tmp_path: Path, place: str) -> None:
    image = Image()
    first = image.lists[0]
    at = {"end of the list": first + BLOCK - 512, "bitmap": first + BLOCK + 512, "store header": image.area + BLOCK, "catalog": image.area + 1024}[place]
    if place == "end of the list":
        used = max(position for position in range(first + fx.RECORD_BYTES, first + BLOCK, 32) if any(image.bytes[position : position + 32]))
        at = used // 512 * 512
        image.bytes[max(at, first + fx.RECORD_BYTES) : at + 512] = bytes(min(512, at + 512 - first - fx.RECORD_BYTES))
    assert_nothing_read(*extract(tmp_path, image, read_errors=[(at, 1)])[:3], "읽지 못한 자리")


@pytest.mark.skipif(pyewf is None, reason="pyewf is not installed")
def test_an_e01_with_errors_elsewhere_is_read(tmp_path: Path) -> None:
    image = Image()
    files, _copies, notes, _root = extract(tmp_path, image, read_errors=[(image.next + BLOCK, 1)])
    assert (len(files), notes) == (3, [])


@pytest.mark.parametrize("entries", [(0, 2), (2, 1)])
def test_a_gap_in_the_catalog_leaves_every_copy_unread(tmp_path: Path, entries: tuple[int, int]) -> None:
    """The entries of the older copy, and the first of the two entries of the newer one, filled with zeros."""
    image = Image(2)
    at = image.area + (1 + entries[0]) * fx.RECORD_BYTES
    image.bytes[at : at + entries[1] * fx.RECORD_BYTES] = bytes(entries[1] * fx.RECORD_BYTES)
    assert_nothing_read(*extract(tmp_path, image)[:3], "카탈로그")


@pytest.mark.parametrize("damage", ["half", "whole"])
def test_damaged_old_records_are_counted(tmp_path: Path, damage: str) -> None:
    image = Image()
    record = image.old_record(GONE)
    image.bytes[record + (512 if damage == "half" else 0) : record + 1024] = bytes(512 if damage == "half" else 1024)
    files, _copies, notes, _root = extract(tmp_path, image)
    assert set(by_name(files)) == {SAME_SIZE, "메모.txt"}
    assert [note for note in notes if "MFT 기록 1개" in note]


def test_a_damaged_present_record_does_not_make_a_file_deleted(tmp_path: Path) -> None:
    image = Image()
    record = image.bytes.rindex(b"FILE", 0, image.bytes.rindex(SAME_SIZE.encode("utf-16-le")))
    assert not image.in_area(record)
    image.bytes[record + 512 : record + 1024] = bytes(512)
    row = by_name(extract(tmp_path, image)[0])[SAME_SIZE]
    assert (row["shadow_file_status"], row["shadow_content_status"]) == ("unknown", "copied")
    assert "지금 볼륨에는 없습니다" not in row["evidence_note"]


def test_a_path_that_cannot_be_written_costs_only_its_file(tmp_path: Path) -> None:
    def extra(builder: VolumeBuilder, home: int, state: int) -> None:
        folder = home
        for number in range(50):  # WHY: format: longer than PATH_MAX on macOS (1024) and Linux (4096)
            folder = builder.add_dir(folder, f"{number % 10}" * 90)
        builder.add_file(folder, "깊은 파일.txt", content("deep", 5_000), deleted=state == 2)
        builder.add_file(home, "자료", content("file", 5_000), deleted=state == 2)
        builder.add_file(builder.add_dir(home, "자료."), "안.txt", content("inside", 5_000), deleted=state == 2)

    files, copies, notes, _root = extract(tmp_path, Image(extra=extra))
    rows = by_name(files)
    assert [copy["shadow_copy_contents_status"] for copy in copies] == ["compared"]
    assert {name: rows[name]["shadow_content_status"] for name in (GONE, SAME_SIZE, "자료", "안.txt")} == {
        GONE: "copied", SAME_SIZE: "copied", "자료": "copied", "안.txt": "not-written",
    }
    if os.name != "nt":
        assert rows["깊은 파일.txt"]["shadow_content_status"] == "not-written"
    assert any("쓰지 못했습니다" in note for note in notes)


def ledger_blocks(image: Image) -> list[int]:
    changed = [struct.unpack_from("<Q", image.bytes, at)[0] for at in range(image.lists[0] + fx.RECORD_BYTES, image.lists[0] + BLOCK, 32)]
    mark = content("ledger-1", 64)
    return [at for at in changed if at and mark in image.old[0][at : at + BLOCK]]


def test_a_changed_file_with_blocks_that_were_not_kept_is_not_called_the_same(tmp_path: Path) -> None:
    """The file times are equal here, so only the blocks tell."""
    image = Image()
    blocks = ledger_blocks(image)
    assert len(blocks) > 1
    image.mark_unused(blocks[-1])
    row = by_name(extract(tmp_path, image)[0])[SAME_SIZE]
    assert (row["shadow_file_status"], row["shadow_content_status"]) == ("changed", "not-kept")


def test_a_file_that_cannot_be_compared_is_counted(tmp_path: Path) -> None:
    """Its first block was kept with the content of today and Windows did not keep the others."""
    image = Image()
    first, *others = ledger_blocks(image)
    for block in others:
        image.mark_unused(block)
    for at in range(image.lists[0] + fx.RECORD_BYTES, image.lists[0] + BLOCK, 32):
        block, _relative, kept = struct.unpack_from("<QQQ", image.bytes, at)
        if block == first:
            image.bytes[kept : kept + BLOCK] = image.bytes[block : block + BLOCK]
    files, copies, notes, _root = extract(tmp_path, image)
    assert SAME_SIZE not in by_name(files)
    assert copies[0]["shadow_uncompared_file_count"] == 1
    assert any("달라졌는지 알 수 없는 파일 1개" in note for note in notes)


def test_an_encrypted_file_says_that_its_copy_is_cipher_text(tmp_path: Path) -> None:
    image = Image()
    record = image.old_record(GONE)
    first = record + struct.unpack_from("<H", image.bytes, record + 0x14)[0]
    struct.pack_into("<I", image.bytes, first + 0x18 + 32, 0x4020)
    rows = by_name(extract(tmp_path, image)[0])
    assert rows[GONE]["shadow_encrypted"] is True and "암호문" in rows[GONE]["shadow_content_note"]
    assert rows[SAME_SIZE]["shadow_encrypted"] is False


def test_files_are_compared_in_pieces(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sizes = []
    read_at = ShadowVolume.read_at
    monkeypatch.setattr(ShadowVolume, "read_at", lambda self, at, size: sizes.append(size) or read_at(self, at, size))
    monkeypatch.setattr(shadow_files, "_COPY_BYTES", 1024)
    files, _copies, _notes, _root = extract(tmp_path, Image())
    assert len(files) == 3
    assert sizes and max(sizes) <= 1024


def test_an_old_file_is_shown_with_its_shadow_copy(tmp_path: Path) -> None:
    files, _copies, _notes, root = extract(tmp_path, Image())
    display = EvidenceDisplay.for_run(
        {"root": str(root), "output_dir": str(tmp_path), "source": {"source_path": "D:\\kim.dd", "analysis_root": str(root), "stage_dir": str(root.parent)}}
    )
    assert display.show(by_name(files)[GONE]["extracted_path"]) == f"kim.dd › 쉐도 복사본 2024-03-01 09:30:15 UTC › \\Users\\kim\\{GONE}"


def small_volume(*lists: list[tuple[int, int, int, int, int]]) -> tuple[bytes, list[CatalogEntry]]:
    """64 blocks filled with their own number, and one store per descriptor list, oldest first."""
    volume = bytearray(b"".join(bytes([number]) * BLOCK for number in range(64)))
    copies = []
    for index, descriptors in enumerate(lists):
        first = 40 + 4 * index
        for number, record_type, body in (
            (first, 4, b""),
            (first + 1, 3, b"".join(struct.pack("<QQQII", *item) for item in descriptors)),
            (first + 2, 6, b""),
        ):
            header = fx.VSS_GUID_BYTES + struct.pack("<IIQQQQ", 1, record_type, 0, number * BLOCK, 0, 0)
            volume[number * BLOCK : (number + 1) * BLOCK] = (header.ljust(fx.RECORD_BYTES, b"\0") + body).ljust(BLOCK, b"\0")
        copies.append(
            CatalogEntry(
                store_identifier=str(index), volume_size_bytes=len(volume), creation_filetime=index + 1, catalog_flags=0x40,
                catalog_sequence_number=index, catalog_entry_offset=0, store_header_offset=first * BLOCK,
                store_block_list_offset=(first + 1) * BLOCK, store_bitmap_offset=(first + 2) * BLOCK,
            )
        )
    return bytes(volume), copies


def blocks_of(volume: bytes, copies: list[CatalogEntry], wanted: int, *numbers: int) -> list[set[int]]:
    shadow = open_shadow_volume(lambda at, size: volume[at : at + size], copies, copies[wanted], len(volume))
    return [set(shadow.read_at(number * BLOCK, BLOCK)) for number in numbers]


def test_moved_blocks_and_sectors_written_over_the_copy() -> None:
    """The cases of "Successive block descriptors"; the same lists give the same bytes in libvshadow 20260714."""
    moved = [(1 * BLOCK, 2 * BLOCK, 0, 1, 0), (2 * BLOCK, BLOCK, 30 * BLOCK, 0, 0)]
    overlay = [(3 * BLOCK, BLOCK, 31 * BLOCK, 2, 0x0000FFFF), (3 * BLOCK, BLOCK, 32 * BLOCK, 0, 0)]
    volume, copies = small_volume([], [*moved, *overlay])
    # WHY: format: block 1 moved to block 2 and was kept there; the overlay belongs to its own shadow copy, not to the older one.
    assert blocks_of(volume, copies, 1, 1, 3) == [{30}, {31, 32}]
    assert blocks_of(volume, copies, 0, 1, 3) == [{30}, {32}]


def test_a_block_that_came_back_is_not_shown_from_either_place() -> None:
    volume, copies = small_volume([(BLOCK, 2 * BLOCK, 0, 1, 0), (2 * BLOCK, BLOCK, 0, 1, 0)])
    shadow = open_shadow_volume(lambda at, size: volume[at : at + size], copies, copies[0], len(volume))
    assert [kind for kind, _at, _size in shadow.origins(BLOCK, BLOCK)] == [UNCLEAR]
    assert not any(shadow.read_at(BLOCK, BLOCK))


@pytest.mark.parametrize(
    "descriptors",
    [
        [(BLOCK, BLOCK, 30 * BLOCK, 0, 0), (BLOCK, BLOCK, 31 * BLOCK, 0, 0)],
        [(BLOCK + 512, BLOCK, 30 * BLOCK, 0, 0)],
        [(BLOCK, BLOCK, 99 * BLOCK, 0, 0)],
        [(BLOCK, BLOCK, 30 * BLOCK, 0x100, 0)],
        [(BLOCK, BLOCK, 30 * BLOCK, 0, 0), (0, 0, 0, 0, 0), (2 * BLOCK, BLOCK, 31 * BLOCK, 0, 0)],
    ],
)
def test_a_list_that_makes_no_sense_is_refused(descriptors: list[tuple[int, int, int, int, int]]) -> None:
    volume, copies = small_volume(descriptors)
    with pytest.raises(ShadowVolumeError):
        open_shadow_volume(lambda at, size: volume[at : at + size], copies, copies[0], len(volume))


def test_blocks_not_in_use_read_as_zeros() -> None:
    volume, copies = small_volume([])
    patched = bytearray(volume)
    patched[42 * BLOCK + fx.RECORD_BYTES] = 0b10
    shadow = open_shadow_volume(lambda at, size: bytes(patched[at : at + size]), copies, copies[0], len(volume))
    assert list(shadow.origins(BLOCK, BLOCK)) == [(NOT_KEPT, BLOCK, BLOCK)]
    assert not any(shadow.read_at(BLOCK, BLOCK))


@pytest.mark.parametrize("second", [1, 0])
def test_copies_whose_order_is_not_certain_are_not_read(second: int) -> None:
    """Two copies of one moment, and a clock that was set back between them."""
    volume, copies = small_volume([], [])
    copies[1].creation_filetime = second
    with pytest.raises(ShadowVolumeError):
        open_shadow_volume(lambda at, size: volume[at : at + size], copies, copies[0], len(volume))

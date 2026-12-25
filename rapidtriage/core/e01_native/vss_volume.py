"""VSS catalog and store headers read from the volume an image extraction recovers.

Windows writes the shadow copy catalog and stores straight to their clusters, below NTFS. The MFT
records of both files keep an initialized size of 0, so every file view of them (Windows, icat, the
recovered tree) holds zeros. The volume header at 0x1E00 states where the catalog is and each catalog
entry where its store header is, both as volume offsets (libvshadow, "Volume Shadow Snapshot (VSS)
format", "Volume header", "Catalog", "Catalog entry type 0x03"). An extraction keeps those blocks next to
the recovered tree in ``_system/vss``; the collector reads them from there. ``shadow_files`` adds the files of
the shadow copies that are gone or different now.
"""

from __future__ import annotations

import contextlib
import json
import re
import shutil
import tempfile
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..ntfs_unalloc import NtfsUnallocError
from ..vss_store import (
    BLOCK_BYTES,
    CATALOG_COPY_NAME,
    MAX_CATALOG_BLOCKS,
    MAX_CATALOG_BYTES,
    STORE_HEADER_SCAN_BLOCKS,
    SYSTEM_VOLUME_INFORMATION,
    VOLUME_HEADER_BYTES,
    VOLUME_HEADER_OFFSET,
    VSS_COPY_INDEX_NAME,
    VSS_IDENTIFIER,
    catalog_block_offsets,
    classify_vss_file,
    is_store_header,
    parse_vss_catalog,
    parse_vss_volume_header,
    vss_copy_folder,
)
from .media import EwfSectorReader, NativeImageError, open_image_media
from .ntfs_streams import NtfsMetadataStreams, _file_names
from .shadow_files import write_shadow_files

METHOD_VOLUME_OFFSET = "volume-offset"
METHOD_FILE_CLUSTERS = "file-clusters"

_NAME_PATTERN = re.compile(re.escape(str(VSS_IDENTIFIER).encode("utf-16-le")), re.IGNORECASE)

ReadAt = Callable[[int, int], bytes]


@dataclass
class _VolumeMetadata:
    catalog: bytes = b""
    catalog_offset: int = 0
    stores: dict[str, bytes] = field(default_factory=dict)
    method: str = METHOD_VOLUME_OFFSET
    version: int = 0
    """Of the VSS volume header; 0 when that is damaged."""
    reason: str = ""


def _read_at(reader: Any) -> ReadAt:
    def read(offset: int, size: int) -> bytes:
        reader.seek(offset)
        out = bytearray()
        while len(out) < size:
            piece = reader.read(size - len(out))
            if not piece:
                break
            out += piece
        return bytes(out)

    return read


def _by_volume_offsets(read: ReadAt) -> _VolumeMetadata:
    header = parse_vss_volume_header(read(VOLUME_HEADER_OFFSET, VOLUME_HEADER_BYTES), offset=0)
    if header.get("vss_volume_header_status") != "parsed":
        return _VolumeMetadata(reason="볼륨 오프셋 0x1E00에 VSS 볼륨 헤더가 없습니다")
    start = int(str(header.get("vss_catalog_offset") or 0))
    if not start:
        return _VolumeMetadata(reason="VSS 볼륨 헤더에 카탈로그 위치가 없습니다(저장된 쉐도 복사본 없음)")
    found = _VolumeMetadata(catalog_offset=start, version=int(str(header["vss_version"])))
    blocks: list[bytes] = []
    seen: set[int] = set()
    offset = start
    while offset and offset not in seen and len(blocks) < MAX_CATALOG_BLOCKS:
        seen.add(offset)
        block = read(offset, BLOCK_BYTES)
        links = catalog_block_offsets(block)
        if links is None or links[0] != offset:
            break
        blocks.append(block)
        offset = links[1]
    found.catalog = b"".join(blocks)
    if not blocks:
        found.reason = f"VSS 볼륨 헤더가 가리키는 볼륨 오프셋 {start}에서 카탈로그 블록을 읽지 못했습니다"
    for entry in parse_vss_catalog(found.catalog).shadow_copies:
        if entry.store_header_offset:
            block = read(entry.store_header_offset, BLOCK_BYTES)
            if is_store_header(block):
                found.stores[entry.store_identifier] = block
    return found


def _by_file_clusters(volume: NtfsMetadataStreams) -> _VolumeMetadata:
    """The clusters the MFT records of the VSS files name, for a volume whose VSS header is damaged."""
    found = _VolumeMetadata(method=METHOD_FILE_CLUSTERS)
    for number, record in volume.iter_records():
        if any(record[0x20:0x28]) or not _NAME_PATTERN.search(record):
            continue
        for _parent, name in _file_names(volume.record(number)):
            kind, identifier = classify_vss_file(Path(name))
            if kind == "catalog" and not found.catalog:
                content = _cluster_bytes(volume, number, MAX_CATALOG_BYTES)
                links = catalog_block_offsets(content)
                if links is not None:
                    found.catalog, found.catalog_offset = content, links[0]
            elif kind == "store" and identifier not in found.stores:
                content = _cluster_bytes(volume, number, STORE_HEADER_SCAN_BLOCKS * BLOCK_BYTES)
                for position in range(0, len(content), BLOCK_BYTES):
                    if is_store_header(content[position : position + BLOCK_BYTES]):
                        found.stores[identifier] = content[position : position + BLOCK_BYTES]
                        break
    if not found.catalog:
        found.reason = "카탈로그 파일에 할당된 클러스터에서 VSS 카탈로그 블록을 찾지 못했습니다"
    return found


def _cluster_bytes(volume: NtfsMetadataStreams, number: int, limit: int) -> bytes:
    try:
        stream = volume.open_stream(number)
        return b"" if stream is None else volume.cluster_bytes(stream, limit)
    except (NativeImageError, NtfsUnallocError):
        return b""


def _tree_has_catalog(tree: Path) -> bool:
    try:
        for folder in tree.iterdir():
            if folder.name.lower() == SYSTEM_VOLUME_INFORMATION:
                return any(classify_vss_file(item)[0] == "catalog" for item in folder.iterdir())
    except OSError:
        return False
    return False


@contextlib.contextmanager
def image_volume(image: Path, byte_offset: int) -> Iterator[EwfSectorReader]:
    """The volume that starts at ``byte_offset`` of an E01 (pyewf) or raw image."""
    with open_image_media(image) as (handle, _kind):
        yield EwfSectorReader(handle, base=byte_offset)


class _BlkcatReader:
    """Seekable reads of a volume through Sleuth Kit ``blkcat``, for an E01 without pyewf."""

    def __init__(self, command: list[str], stream_runner: Callable[..., Any], scratch: Path) -> None:
        self._command, self._run, self._output = command, stream_runner, scratch / "blocks.bin"
        self._position = 0
        self._unit = len(self._blocks(0, 1))
        if not self._unit:
            raise NativeImageError("blkcat이 볼륨의 첫 블록을 읽지 못했습니다")

    def _blocks(self, first: int, count: int) -> bytes:
        self._run([*self._command, str(first), str(count)], self._output)
        return self._output.read_bytes()

    def seek(self, offset: int) -> None:
        self._position = offset

    def read(self, size: int) -> bytes:
        first, skip = divmod(self._position, self._unit)
        data = self._blocks(first, -(-(skip + size) // self._unit))[skip : skip + size]
        self._position += len(data)
        return data


@contextlib.contextmanager
def blkcat_volume(command: list[str], stream_runner: Callable[..., Any]) -> Iterator[_BlkcatReader]:
    """``command`` is ``blkcat`` with its image and offset arguments, without the block address."""
    with tempfile.TemporaryDirectory() as scratch:
        yield _BlkcatReader(command, stream_runner, Path(scratch))


def _shadow_files(folder: Path, reader: Any, found: _VolumeMetadata) -> dict[str, object]:
    catalog = parse_vss_catalog(found.catalog)
    if not catalog.shadow_copies:
        return {}
    if isinstance(reader, _BlkcatReader):
        return {"error": "Sleuth Kit만으로는 쉐도 복사본 안의 파일을 읽지 않습니다. pyewf(libewf-python)를 설치하고 새 출력 폴더로 다시 실행하세요"}
    whole = catalog.status == "parsed" and not catalog.truncated
    blocks = range(0, len(found.catalog), BLOCK_BYTES)
    links = [catalog_block_offsets(found.catalog[start : start + BLOCK_BYTES]) for start in blocks]
    return write_shadow_files(
        folder, reader, _read_at(reader), catalog.shadow_copies, version=found.version, catalog_whole=whole,
        catalog_blocks=[link[0] for link in links if link is not None],
    )


def write_vss_volume_copy(extract_dir: Path, open_volume: Callable[[], AbstractContextManager[Any]]) -> None:
    """Keep the VSS blocks of the recovered volume next to ``extract_dir``.

    ``open_volume`` gives a reader whose byte 0 is the first byte of the volume. Nothing is written for a
    volume without VSS. A read failure becomes the stated reason and never ends the extraction."""
    folder = vss_copy_folder(extract_dir)
    # WHY: a rerun into the same stage must not give the evidence of an earlier image to this one.
    shutil.rmtree(folder, ignore_errors=True)
    listed = _tree_has_catalog(extract_dir)
    shadow_files: dict[str, object] = {}
    try:
        with open_volume() as reader:
            found = _by_volume_offsets(_read_at(reader))
            if not found.catalog and listed:
                by_clusters = _by_file_clusters(NtfsMetadataStreams(reader))
                if by_clusters.catalog:
                    found = by_clusters
                else:
                    found.reason = f"{found.reason}. {by_clusters.reason}"
            shadow_files = _shadow_files(folder, reader, found)
    except (NativeImageError, OSError, ValueError) as exc:
        found = _VolumeMetadata(reason=f"이미지에서 VSS 영역을 읽지 못했습니다: {exc}")
    if not found.catalog and not found.catalog_offset and not listed:
        return
    folder.mkdir(parents=True, exist_ok=True)
    stores = {}
    for identifier, block in found.stores.items():
        name = f"store-{identifier}.bin"
        (folder / name).write_bytes(block)
        stores[identifier] = name
    if found.catalog:
        (folder / CATALOG_COPY_NAME).write_bytes(found.catalog)
    index = {
        "catalog_read": bool(found.catalog),
        "catalog_volume_offset": found.catalog_offset,
        "stores": stores,
        "method": found.method,
        "reason": found.reason,
        "shadow_files": shadow_files,
    }
    (folder / VSS_COPY_INDEX_NAME).write_text(json.dumps(index, ensure_ascii=False, indent=1), encoding="utf-8")


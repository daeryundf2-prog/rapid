"""NTFS files whose unnamed stream holds no content because Windows keeps it elsewhere.

A file compressed by CompactOS (WOF), a deduplicated file and an online-only cloud file carry a
reparse point and an unnamed stream made of holes: every engine copies zeros of the right length.
"""

from __future__ import annotations

from ..ntfs_unalloc import NtfsUnallocError
from .media import NativeImageError
from .ntfs_streams import FIRST_USER_RECORD, NtfsMetadataStreams
from .ntfs_volume_facts import record_attributes
from .output_names import OUTPUT_NAME_COLLISION_REPORT_LIMIT

_ATTR_REPARSE_POINT = 0xC0
_REPARSE_POINT_MARKER = _ATTR_REPARSE_POINT.to_bytes(4, "little")
# WHY: [MS-FSCC] specification 2.1.2.1: a tag with the name surrogate bit is a link (symbolic link, junction), not a file's content.
_NAME_SURROGATE = 0x2000_0000


class ContentElsewhere:
    """Collects such files from the records of one pass over the ``$MFT`` (``check``)."""

    def __init__(self, volume: NtfsMetadataStreams) -> None:
        self._volume = volume
        self._checked: set[int] = set()
        self.count = 0
        self.files: list[dict[str, object]] = []

    def check(self, number: int, record: bytes) -> None:
        if _REPARSE_POINT_MARKER not in record:
            return
        point = next((a for a in record_attributes(record) if a.type_code == _ATTR_REPARSE_POINT and a.resident), None)
        base = int.from_bytes(record[0x20:0x26], "little") or number
        if point is None or base < FIRST_USER_RECORD or base in self._checked:
            return
        self._checked.add(base)
        tag = int.from_bytes(point.value()[:4], "little")
        if tag & _NAME_SURROGATE:
            return
        try:
            stream = self._volume.open_stream(base)
            if stream is None or not any(lcn is None for lcn, _count in stream.runs):
                return
            path = self._volume.path_of(self._volume.record(base))
        except (NativeImageError, NtfsUnallocError, OSError):
            return
        self.count += 1
        if len(self.files) < OUTPUT_NAME_COLLISION_REPORT_LIMIT:
            self.files.append({"source_path": path, "mft_segment": base, "reparse_tag": f"0x{tag:08X}", "size": stream.size})

    def notes(self) -> list[str]:
        if not self.count:
            return []
        return [
            f"파일 {self.count:,}개는 내용 대신 0으로 채워진 사본입니다. Windows가 내용을 기본 스트림 밖(CompactOS 압축, 중복 제거)이나 "
            "클라우드(온라인 전용 파일)에 두었기 때문입니다. 이 사본의 해시는 원본 파일의 해시가 아닙니다. "
            f"목록은 native_content_unavailable에 있습니다(앞 {OUTPUT_NAME_COLLISION_REPORT_LIMIT:,}개)."
        ]

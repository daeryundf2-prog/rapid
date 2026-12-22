"""Transcoded and cached desktop wallpaper files."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import read_prefix
from ..common import iter_windows_user_homes
from .values import (
    APPDATA_ROAMING,
    MAX_DIR_FILES,
    base_details,
    file_mtime,
    file_size,
    make_record,
)

THEMES = (*APPDATA_ROAMING, "Microsoft", "Windows", "Themes")
IMAGE_MAGIC = (("jpeg", b"\xff\xd8\xff"), ("png", b"\x89PNG\r\n\x1a\n"), ("bmp", b"BM"), ("webp", b"RIFF"))


# ---------------------------------------------------------------------------
# Wallpaper files
# ---------------------------------------------------------------------------


def image_info(data: bytes) -> dict[str, object]:
    image_format = next((name for name, magic in IMAGE_MAGIC if data.startswith(magic)), "")
    if image_format == "webp" and data[8:12] != b"WEBP":
        image_format = ""
    width = height = None
    if image_format == "png" and len(data) >= 24:
        width, height = int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
    elif image_format == "bmp" and len(data) >= 26:
        width, height = int.from_bytes(data[18:22], "little", signed=True), abs(int.from_bytes(data[22:26], "little", signed=True))
    elif image_format == "jpeg":
        width, height = _jpeg_size(data)
    return {"image_format": image_format, "image_width": width, "image_height": height}


def _jpeg_size(data: bytes) -> tuple[int | None, int | None]:
    offset = 2
    while offset + 9 < len(data):
        if data[offset] != 0xFF:
            return None, None
        marker = data[offset + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            offset += 2
            continue
        length = int.from_bytes(data[offset + 2 : offset + 4], "big")
        if length < 2:
            return None, None
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            return int.from_bytes(data[offset + 7 : offset + 9], "big"), int.from_bytes(data[offset + 5 : offset + 7], "big")
        offset += 2 + length
    return None, None


def collect_wallpaper_files(root: Path, provider: str) -> Iterable[ArtifactRecord]:
    for home in iter_windows_user_homes(root):
        themes = home.joinpath(*THEMES)
        if not themes.is_dir():
            continue
        candidates = [themes / "TranscodedWallpaper", themes / "TranscodedWallpaper.jpg"]
        cached = themes / "CachedFiles"
        if cached.is_dir():
            candidates.extend(sorted(cached.iterdir(), key=lambda item: item.name.lower())[:MAX_DIR_FILES])
        for path in candidates:
            if not path.is_file():
                continue
            info = image_info(read_prefix(path, 256 * 1024))
            source = "transcoded" if path.name.lower().startswith("transcodedwallpaper") else "cached-file"
            details = base_details(path, source_format="wallpaper-image", recovery_method="inventory")
            details.update(
                {
                    "user": home.name,
                    "wallpaper_source": source,
                    "wallpaper_source_label": "TranscodedWallpaper(현재 배경 사본)" if source == "transcoded" else "Themes\\CachedFiles(배경 캐시)",
                    "wallpaper_path": str(path.resolve()),
                    "original_path": "",
                    "file_size": file_size(path),
                    "source_file_mtime": file_mtime(path),
                    **info,
                    "label": "바탕 화면 배경 이미지",
                    "evidence_note": "현재 바탕 화면 배경의 변환 사본입니다. 원본 경로는 레지스트리 TranscodedImageCache 행에서 확인하십시오.",
                    "raw_preview": f"{home.name} {path.name} {info.get('image_format') or '형식 미상'} {info.get('image_width') or '-'}x{info.get('image_height') or '-'}",
                }
            )
            yield make_record(provider, "desktop-wallpaper", path, details)

"""Default browser and desktop wallpaper."""

from __future__ import annotations

import re
from collections.abc import Iterable

from .constants import EXPLORER
from .rows import DepthRow
from .sources import KeySource
from .values import as_bytes, text, value_ci

BROWSER_PROG_IDS: tuple[tuple[str, str], ...] = (
    ("chromehtml", "Google Chrome"),
    ("msedgehtm", "Microsoft Edge"),
    ("msedgebhtml", "Microsoft Edge Beta"),
    ("firefoxurl", "Mozilla Firefox"),
    ("ie.http", "Internet Explorer"),
    ("whalehtml", "네이버 웨일"),
    ("bravehtml", "Brave"),
    ("operastable", "Opera"),
    ("operagxstable", "Opera GX"),
    ("vivaldihtm", "Vivaldi"),
    ("appxq0fevzme2pys62n3e0fbqa7peapykr8v", "Microsoft Edge(레거시)"),
)


def default_browser_rows(source: KeySource) -> Iterable[DepthRow]:
    base = r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations"
    for protocol in ("http", "https"):
        key = source.key(f"{base}\\{protocol}\\UserChoice")
        if key is None:
            continue
        prog_id = text(key.values.get("ProgId"))
        lowered = prog_id.casefold()
        browser = next((label for prefix, label in BROWSER_PROG_IDS if lowered.startswith(prefix)), "")
        yield DepthRow(
            "registry-default-browser",
            "기본 브라우저",
            key,
            {
                "protocol": protocol,
                "prog_id": prog_id,
                "browser": browser or prog_id,
                "browser_known": bool(browser),
                "user_choice_hash": text(key.values.get("Hash")),
                "timestamp_semantics": "UserChoice 키 마지막 기록 = 기본 브라우저를 마지막으로 설정한 시각(근사).",
            },
            timestamp=key.last_written,
            timestamp_label="last_written" if key.last_written else "",
            preview=f"{protocol}: {browser or prog_id}",
        )


def transcoded_image_cache_path(raw: object) -> str:
    """Original wallpaper path of ``TranscodedImageCache`` (UTF-16LE from offset 0x18)."""
    data = as_bytes(raw)
    return text(data[0x18:]).strip() if len(data) > 0x18 else ""


def wallpaper_rows(source: KeySource) -> Iterable[DepthRow]:
    desktop = source.key(r"Control Panel\Desktop")
    if desktop is not None:
        current = text(value_ci(desktop.values, "WallPaper")).strip()
        original = transcoded_image_cache_path(value_ci(desktop.values, "TranscodedImageCache"))
        if current or original:
            yield DepthRow(
                artifact_type="desktop-wallpaper",
                label="바탕 화면 배경(레지스트리)",
                view=desktop,
                fields={
                    "wallpaper_source": "control-panel-desktop",
                    "wallpaper_source_label": "Control Panel\\Desktop",
                    "wallpaper_path": current,
                    "original_path": original,
                    "history_position": None,
                    "wallpaper_style": text(value_ci(desktop.values, "WallpaperStyle")),
                    "tile_wallpaper": text(value_ci(desktop.values, "TileWallpaper")),
                    "evidence_note": "WallPaper = 현재 배경 파일(보통 TranscodedWallpaper), TranscodedImageCache = 원본 이미지 경로.",
                },
                timestamp=desktop.last_written,
                timestamp_label="last_written" if desktop.last_written else "",
                preview=original or current,
            )
    history = source.key(f"{EXPLORER}\\Wallpapers")
    if history is not None:
        for name, value in sorted(history.values.items()):
            match = re.fullmatch(r"(?i)BackgroundHistoryPath(\d+)", name or "")
            if not match or not text(value).strip():
                continue
            position = int(match.group(1))
            yield DepthRow(
                artifact_type="desktop-wallpaper",
                label="바탕 화면 배경 기록",
                view=history,
                fields={
                    "wallpaper_source": "background-history",
                    "wallpaper_source_label": "Explorer\\Wallpapers 기록",
                    "wallpaper_path": "",
                    "original_path": text(value).strip(),
                    "history_position": position,
                    "value_name": name,
                },
                timestamp=history.last_written if position == 0 else "",
                timestamp_label="last_written_mru_head" if position == 0 and history.last_written else "",
                preview=text(value).strip(),
            )

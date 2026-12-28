"""Image / video indicators: EXIF, GPS, pHash (catalogue: apps §5)."""

from __future__ import annotations

import datetime as dt
import re
from collections import defaultdict
from collections.abc import Iterator, Mapping

from ..filetime import iso_offset_seconds
from ..image_color import colors_agree, parse_color_signature
from .base import (
    FlagContext,
    RowRef,
    RowView,
    Rule,
    RuleResult,
    base_name,
    count_without_file_time,
    evidence,
    evidence_file_time,
    extension,
    hamming64,
    hex_hash,
    is_wall_clock,
    parse_local_time,
    parse_time,
    register,
    select,
    shortcut_key,
    split_windows_path,
)

IMAGES = select(types={"media-image", "mobile-media", "cloud-photo"}, kinds={"media-image", "mobile-export", "cloud-export"})
EXIF_FORMATS = frozenset({"jpeg", "jpg", "heic", "heif", "tiff", "tif", "dng", "cr2", "nef", "arw"})
_OFFSET = re.compile(r"^([+-])(\d{2}):?(\d{2})$")
_SCREENSHOT_NAME = re.compile(r"screenshot|screen shot|스크린샷|캡처|화면 캡처|capture|screen_", re.IGNORECASE)


def capture_local(row: RowView) -> dt.datetime | None:
    return parse_local_time(row.get("exif_datetime_original", "datetime_original", "DateTimeOriginal"))


def capture_offset(row: RowView) -> dt.timedelta | None:
    text = row.text("exif_offset_time_original", "offset_time_original", "OffsetTimeOriginal")
    if not text:  # the media parser keeps it in its EXIF profile (details.exif_gps_profile)
        profile = row.details.get("exif_gps_profile")
        value = profile.get("offset_time_original") if isinstance(profile, Mapping) else None
        text = str(value).strip() if isinstance(value, str) else ""
    match = _OFFSET.match(text)
    if not match:
        return None
    sign = -1 if match.group(1) == "-" else 1
    return sign * dt.timedelta(hours=int(match.group(2)), minutes=int(match.group(3)))


def capture_utc(row: RowView, default_offset_hours: float) -> tuple[dt.datetime | None, bool]:
    """(DateTimeOriginal as UTC, offset known?) -- the default offset is assumed when OffsetTimeOriginal is absent."""
    local = capture_local(row)
    if local is None:
        return None, False
    offset = capture_offset(row)
    known = offset is not None
    utc = (local - (offset if known else dt.timedelta(hours=default_offset_hours))).replace(tzinfo=dt.timezone.utc)
    return utc, known


def file_time(row: RowView, ctx: FlagContext) -> dt.datetime | None:
    """When the file of the picture was last modified: by the export that holds it, or by the file listing of the evidence."""
    if row.type != "media-image":
        return row.time("fs_modified_at", "modified_at")
    return evidence_file_time(row, ctx)


def seconds_after_capture(row: RowView, captured: dt.datetime, modified: dt.datetime) -> float:
    """Seconds from the capture to ``modified``; a file time without a zone is read off the same clock as the capture."""
    local = capture_local(row)
    if is_wall_clock(modified) and local is not None:
        captured = local.replace(tzinfo=modified.tzinfo)
    return (modified - captured).total_seconds()


def image_format(row: RowView) -> str:
    return (row.text("content_format", "source_format", "format") or extension(row.path())).lower()


def gps(row: RowView) -> tuple[float, float] | None:
    lat, lon = row.number("gps_latitude", "latitude"), row.number("gps_longitude", "longitude")
    if lat is None or lon is None or (lat == 0 and lon == 0):
        return None
    return lat, lon


@register("media.exif_vs_fs_time")
class ExifVsFsTime(Rule):
    """DateTimeOriginal more than ``max_gap_hours`` away from the file-system modification time."""

    selector = IMAGES

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        captured, known = capture_utc(row, float(self.param("tz_offset_hours", 9)))
        if captured is None:
            return None
        modified = file_time(row, ctx)
        if modified is None:
            count_without_file_time(ctx, self.rule_id, row.path())
            return None
        gap = abs(seconds_after_capture(row, captured, modified)) / 3600
        if gap <= float(self.param("max_gap_hours", 24)):
            return None
        return RuleResult(evidence(datetime_original=row.text("exif_datetime_original"), offset_known=known, fs_modified=modified, gap_hours=round(gap, 1)))


@register("media.exif_future_or_pre_device")
class ExifFutureOrPreDevice(Rule):
    """Capture time after the file's own modification time (beyond a day) or before ``min_year``."""

    selector = IMAGES

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        captured, _known = capture_utc(row, float(self.param("tz_offset_hours", 9)))
        if captured is None:
            return None
        if captured.year < int(self.param("min_year", 1995)):
            return RuleResult(evidence(datetime_original=row.text("exif_datetime_original"), camera=row.text("exif_model")), note="기기 시대보다 이른 촬영 시각")
        modified = file_time(row, ctx)
        if modified is None:
            count_without_file_time(ctx, self.rule_id, row.path())
        elif seconds_after_capture(row, captured, modified) < -3600 * float(self.param("future_slack_hours", 24)):
            return RuleResult(evidence(datetime_original=row.text("exif_datetime_original"), fs_modified=modified), note="촬영 시각이 파일 수정 시각보다 늦음")
        return None


@register("media.gps_present")
class GpsPresent(Rule):
    """GPS coordinates embedded in the image."""

    selector = IMAGES

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        point = gps(row)
        return RuleResult(evidence(latitude=point[0], longitude=point[1], gps_timestamp=row.text("gps_timestamp"))) if point else None


@register("media.gps_time_tz_inconsistent")
class GpsTimeInconsistent(Rule):
    """GPS UTC time disagrees with DateTimeOriginal − OffsetTimeOriginal (or is off a whole-quarter-hour zone without an offset)."""

    selector = IMAGES

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        gps_time = parse_time(row.get("gps_timestamp", "gps_datetime"))
        local = capture_local(row)
        if gps_time is None or local is None:
            return None
        tolerance = float(self.param("tolerance_minutes", 2)) * 60
        offset = capture_offset(row)
        naive_gps = gps_time.replace(tzinfo=None)
        if offset is not None:
            delta = abs((local - offset - naive_gps).total_seconds())
            if delta <= tolerance:
                return None
            return RuleResult(evidence(gps_utc=gps_time, datetime_original=local, offset=str(offset), delta_seconds=int(delta)))
        difference = (local - naive_gps).total_seconds()
        remainder = abs(difference) % 900
        off_zone = min(remainder, 900 - remainder)
        if abs(difference) <= 14 * 3600 and off_zone <= tolerance:
            return None  # a plausible time-zone difference
        return RuleResult(evidence(gps_utc=gps_time, datetime_original=local, delta_hours=round(difference / 3600, 2)))


@register("media.editing_software")
class EditingSoftware(Rule):
    """EXIF Software / XMP CreatorTool names an image editor (``editors``)."""

    selector = IMAGES

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        software = row.text("exif_software", "software", "xmp_creator_tool", "creator_tool")
        lowered = software.lower()
        matched = next((str(name) for name in self.param("editors", []) if str(name).lower() in lowered), "")
        return RuleResult(evidence(software=software, editor=matched)) if matched else None


@register("media.exif_stripped")
class ExifStripped(Rule):
    """JPEG/HEIC without Make, Model and DateTimeOriginal (messenger/SNS re-encode or scrubbing)."""

    selector = IMAGES

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if image_format(row) not in EXIF_FORMATS:
            return None
        if row.text("exif_make", "exif_model", "exif_datetime_original", "make", "model"):
            return None
        return RuleResult(evidence(file=base_name(row.path()), format=image_format(row)))


# ``color_check`` evidence of media.phash_dup_cross_folder: what the 2×2 colour comparison says,
# never a verdict (documents and templates agree even when different; derived copies differ).
COLOR_CHECK_READINGS: dict[bool | None, str] = {
    True: "색 분포 일치(2×2 평균: 문서·템플릿은 다른 이미지도 일치, 검증 필요)",
    False: "색 분포 다름(흑백·세피아·색 보정 사본이거나 다른 이미지: 검증 필요)",
    None: "색 미비교(pHash만, 검증 필요)",
}


@register("media.phash_dup_cross_folder")
class PhashDuplicate(Rule):
    """Images in different folders whose perceptual hashes are within ``max_distance`` bits.

    pHash is brightness-only. Every such pair stays flagged (a greyscale, sepia or colour-graded
    copy keeps the pHash but not the colours); ``color_check`` records what the coarse colour
    comparison (``core.image_color``) found, and none of its readings settles the pair.
    """

    selector = IMAGES

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.images: list[tuple[int, str, RowRef, str, str]] = []

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        value = hex_hash(row.get("perceptual_hash", "phash"))
        width, height = row.number("width"), row.number("height")
        if value is None or value == 0 or (width and height and width * height < float(self.param("min_pixels", 10000))):
            return None
        _drive, rest = split_windows_path(row.path())
        color = parse_color_signature(row.get("color_signature"))
        self.images.append((value, rest.rsplit("\\", 1)[0], row.ref, base_name(row.path()), color))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        max_distance = int(self.param("max_distance", 8))
        bands = max_distance + 1
        width = max(1, 64 // bands)
        buckets: dict[tuple[int, int], list[int]] = defaultdict(list)
        # WHY: identical images of one folder have the same partners, so many copies of one picture are one artifact to compare.
        groups: dict[tuple[int, str, str], list[int]] = defaultdict(list)
        for position, (value, folder, _ref, _name, color) in enumerate(self.images):
            groups[(value, folder, color)].append(position)
        for (value, _folder, _color), positions in groups.items():
            for band in range(bands):
                buckets[(band, (value >> (band * width)) & ((1 << width) - 1))].append(positions[0])
        partners: dict[int, tuple[int, str, bool | None]] = {}
        max_bucket = int(self.param("max_bucket", 500))
        not_compared: set[int] = set()
        for members in buckets.values():
            if len(members) < 2:
                continue
            if len(members) > max_bucket:
                not_compared.update(members)
                continue
            for index, left in enumerate(members):
                for right in members[index + 1 :]:
                    a, b = self.images[left], self.images[right]
                    if a[1] == b[1]:
                        continue
                    distance = hamming64(a[0], b[0])
                    if distance > max_distance:
                        continue
                    color_match = colors_agree(a[4], b[4])
                    for mine, other in ((left, b), (right, a)):
                        if mine not in partners or distance < partners[mine][0]:
                            partners[mine] = (distance, other[3], color_match)
        if not_compared:
            count = sum(len(positions) for positions in groups.values() if positions[0] in not_compared)
            ctx.shared.setdefault("rule_limits", {})[self.rule_id] = {"rows_not_fully_compared": count, "max_bucket": max_bucket}
        for positions in groups.values():
            if positions[0] not in partners:
                continue
            distance, other, color_match = partners[positions[0]]
            color_check = COLOR_CHECK_READINGS[color_match]
            for position in positions:
                _value, folder, ref, name, _color = self.images[position]
                yield ref, RuleResult(
                    evidence(file=name, folder=folder, similar_file=other, distance=distance, color_check=color_check)
                )


@register("media.thumb_mismatch")
class ThumbnailMismatch(Rule):
    """Embedded thumbnail pHash far from the main image pHash (edited without refreshing the thumbnail)."""

    selector = IMAGES

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        main = hex_hash(row.get("perceptual_hash", "phash"))
        thumb = hex_hash(row.get("thumbnail_perceptual_hash", "embedded_thumbnail_phash", "thumbnail_phash"))
        if main is None or thumb is None:
            return None
        distance = hamming64(main, thumb)
        if distance <= int(self.param("min_distance", 16)):
            return None
        return RuleResult(evidence(file=base_name(row.path()), distance=distance))


@register("media.screenshot_flag")
class ScreenshotFlag(Rule):
    """No camera Make/Model and a screenshot-like file name or a common screen resolution."""

    selector = IMAGES

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.text("exif_make", "exif_model", "make", "model"):
            return None
        name = base_name(row.path())
        size = f"{int(row.number('width') or 0)}x{int(row.number('height') or 0)}"
        screens = {str(item) for item in self.param("screen_sizes", [])}
        if _SCREENSHOT_NAME.search(name):
            return RuleResult(evidence(file=name, reason="파일 이름"))
        if size in screens:
            return RuleResult(evidence(file=name, size=size, reason="화면 해상도"))
        return None


@register("media.live_photo_orphan")
class LivePhotoOrphan(Rule):
    """HEIC whose same-name MOV (Live Photo pair) is missing from the same folder of the file listing."""

    selector = IMAGES
    needs = "file-listing"

    def missing_input(self, ctx: FlagContext) -> str:
        """The listing counts as given when it is complete and holds HEIC/MOV files, landmark folders or not."""
        return "" if ctx.shared.get("live_photo_paths") else super().missing_input(ctx)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        listed = ctx.shared.get("live_photo_paths")
        if not listed or extension(row.path()) not in {"heic", "heif"}:
            return None
        # WHY: evidence paths of a phone extraction have no volume landmark folder, so the listing's
        # volume-relative keys never hold them; the row and the listing share the host path instead.
        key = shortcut_key(row.path())
        if key not in listed:
            return None
        if f"{key.rsplit('.', 1)[0]}.mov" in listed:
            return None
        return RuleResult(evidence(file=base_name(row.path())), note="짝 MOV 없음(메신저 전송 시 분리될 수 있음)")


def _metadata_instant(row: RowView, key: str, local: dt.datetime) -> dt.datetime | None:
    raw = row.text(key, "xmp_createdate") if key == "xmp_create_date" else row.text(key)
    try:
        explicit = dt.datetime.fromisoformat(raw[:10].replace(":", "-") + raw[10:])
    except ValueError:
        explicit = local
    if explicit.tzinfo is not None:
        return explicit
    offset = capture_offset(row) if key == "exif_datetime_original" else None
    zone = row.text("exif_offset_time_digitized", "offset_time_digitized") if key == "exif_datetime_digitized" else ""
    zone = zone or row.time_zone(key)
    if offset is None and (seconds := iso_offset_seconds(zone)) is not None:
        offset = dt.timedelta(seconds=seconds)
    if offset is not None and abs(offset) < dt.timedelta(days=1):
        return local.replace(tzinfo=dt.timezone(offset))
    return None


@register("media.metadata_conflict")
class MetadataConflict(Rule):
    """EXIF DateTimeOriginal / DateTimeDigitized / XMP CreateDate / IPTC dates disagree by more than ``tolerance_minutes``.

    An IPTC date without a time is compared as a day.
    """

    selector = IMAGES

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        values = {
            "exif_datetime_original": parse_local_time(row.get("exif_datetime_original")),
            "exif_datetime_digitized": parse_local_time(row.get("exif_datetime_digitized")),
            "xmp_create_date": parse_local_time(row.get("xmp_create_date", "xmp_createdate")),
            "iptc_date_created": parse_local_time(row.get("iptc_date_created")),
            "iptc_digital_creation_date": parse_local_time(row.get("iptc_digital_creation_date")),
        }
        present = {key: value for key, value in values.items() if value is not None}
        days = {value.date() for value in present.values()}
        for key in ("iptc_date_created", "iptc_digital_creation_date"):
            day = parse_local_time(f"{row.text(key)}T00:00:00") if key not in present else None
            if day is not None and days and day.date() not in days:
                present[key] = day
        if len(present) < 2:
            return None
        # Compare known instants with each other, keeping the original wall
        # readings for pairs whose offsets are unknown or date-only.
        instants = {key: _metadata_instant(row, key, value) for key, value in present.items() if values[key] is not None}
        spread = max(
            abs((instants[a] - instants[b] if instants.get(a) and instants.get(b) else present[a] - present[b]).total_seconds())
            for a in present for b in present if a != b
        )
        if spread <= float(self.param("tolerance_minutes", 1)) * 60:
            return None
        return RuleResult(evidence(**{key: (instants.get(key) or value).isoformat() for key, value in present.items()}, spread_seconds=int(spread)))

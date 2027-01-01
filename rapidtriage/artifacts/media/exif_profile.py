"""EXIF capture time, camera and GPS review profiles."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Mapping, Sequence
from pathlib import Path

from .._shared import mapping_field
from .pixels import open_evidence_image, pillow_image, pixels_over_ceiling
from .structure import scan_image_structure
from .tiff import EXIF_GPS_TAGS, exif_scalar

EXIF_DATETIME_RE = re.compile(r"^\s*(\d{4})[:\-](\d{2})[:\-](\d{2})[ T](\d{2}):(\d{2}):(\d{2})")
EXIF_OFFSET_RE = re.compile(r"^[+-]\d{2}:\d{2}$")
# WHY: by the Exif 2.32 specification, 4.6.6, GPSLatitudeRef is "N" or "S", GPSLongitudeRef "E" or "W"; the coordinate itself has no sign.
HEMISPHERE_SIGNS = {"latitude": {"N": 1, "S": -1}, "longitude": {"E": 1, "W": -1}}


def exif_datetime_iso(value: object, *, subsec: object = "", offset: object = "") -> str:
    """EXIF ``YYYY:MM:DD HH:MM:SS`` -> ISO-8601 (naive unless an offset is given)."""
    match = EXIF_DATETIME_RE.match(exif_text(value))
    if not match:
        return ""
    try:
        parsed = dt.datetime(*(int(part) for part in match.groups()))
    except ValueError:
        return ""
    if parsed.year < 1900:
        return ""
    text = parsed.isoformat()
    subsec_text = exif_text(subsec)
    if subsec_text.isdigit():
        text += "." + subsec_text[:6]
    offset_text = exif_text(offset)
    if EXIF_OFFSET_RE.match(offset_text):
        text += offset_text
    return text


def gps_time_of_day(timestamp: object) -> tuple[float, float, float] | None:
    """Hour, minute and second of GPSTimeStamp, or None when they are not a time of day.

    WHY: Exif 2.32 4.6.6: GPSTimeStamp is three RATIONALs of a UTC time (hour, minute, second); a damaged value such as
    4294967295/1 hours is no time, and a leap second is 60.
    """
    if not isinstance(timestamp, Sequence) or isinstance(timestamp, (str, bytes, bytearray)) or len(timestamp) < 3:
        return None
    hour, minute, second = (rational_to_float(part) for part in timestamp[:3])
    if hour is None or minute is None or second is None:
        return None
    if not (0 <= hour < 24 and 0 <= minute < 60 and 0 <= second < 61):
        return None
    return hour, minute, second


def gps_iso_timestamp(datestamp: object, timestamp: object) -> str:
    date_match = re.match(r"^\s*(\d{4})[:\-](\d{2})[:\-](\d{2})", exif_text(datestamp))
    time_of_day = gps_time_of_day(timestamp)
    if not date_match or time_of_day is None:
        return ""
    hour, minute, second = time_of_day
    whole = int(second)
    micro = int(round((second - whole) * 1_000_000))
    try:
        parsed = dt.datetime(
            *(int(part) for part in date_match.groups()),
            int(hour),
            int(minute),
            whole,
            min(micro, 999_999),
            tzinfo=dt.timezone.utc,
        )
    except ValueError:
        return ""
    return parsed.isoformat().replace("+00:00", "Z")


def build_native_exif_profile(structure: Mapping[str, object], *, label: str) -> dict[str, object] | None:
    """Profile from the native EXIF block, or None when the file has no EXIF."""
    exif = structure.get("exif")
    if not isinstance(exif, Mapping):
        return None
    profile = base_exif_profile()
    profile["parser"] = "native-tiff-exif"
    profile["exif_locator"] = structure.get("exif_locator")
    if exif.get("status") != "parsed":
        profile.update({"status": "parse-failed", "error": "invalid TIFF header in EXIF block", "parse_notes": exif.get("notes") or []})
        return profile
    fields = mapping_field(exif, "fields")
    gps = mapping_field(exif, "gps")
    datetime_original = exif_text(fields.get("datetime_original"))
    datetime_digitized = exif_text(fields.get("datetime_digitized"))
    datetime_file = exif_text(fields.get("datetime"))
    offset_original = exif_text(fields.get("offset_time_original"))
    has_entries = bool(exif.get("ifd0_entry_count")) or bool(exif.get("exif_ifd_present")) or bool(exif.get("gps_ifd_present"))
    if not has_entries:
        # An APP1/eXIf block with an empty IFD0 carries no metadata.
        profile.update({"status": "no-exif", "exif_block_present": True, "exif_block_empty": True, "field_presence": {}})
        return profile
    profile.update(
        {
            "has_exif": True,
            "exif_block_present": True,
            "byte_order": exif.get("byte_order"),
            "parse_notes": list(exif.get("notes") or []),
            "make": exif_text(fields.get("make")),
            "model": exif_text(fields.get("model")),
            "software": exif_text(fields.get("software")),
            "lens_make": exif_text(fields.get("lens_make")),
            "lens_model": exif_text(fields.get("lens_model")),
            "orientation": fields.get("orientation") if isinstance(fields.get("orientation"), int) else None,
            "offset_time_original": offset_original if EXIF_OFFSET_RE.match(offset_original) else "",
            "image_datetime_original": datetime_original,
            "image_datetime_digitized": datetime_digitized,
            "image_datetime": datetime_file,
            "datetime_original_iso": exif_datetime_iso(
                datetime_original, subsec=fields.get("subsec_time_original"), offset=offset_original
            ),
            "datetime_digitized_iso": exif_datetime_iso(
                datetime_digitized, subsec=fields.get("subsec_time_digitized"), offset=fields.get("offset_time_digitized")
            ),
            "datetime_iso": exif_datetime_iso(datetime_file, offset=fields.get("offset_time")),
        }
    )
    if not exif.get("gps_ifd_present"):
        profile.update(
            {
                "status": "no-gps-ifd",
                "field_presence": {"datetime": bool(datetime_original or datetime_digitized or datetime_file), "gps": False},
            }
        )
        return profile
    apply_gps_fields(profile, gps, label=label)
    return profile


def base_exif_profile() -> dict[str, object]:
    return {
        "profile_version": "exif-gps-profile-v2",
        "status": "not-run",
        "has_exif": False,
        "has_gps": False,
        "candidate_only": True,
        "validation_status": "exif-metadata-unvalidated",
        "not_proof_of": [
            "user physical location",
            "image authenticity",
            "device clock accuracy",
        ],
        "report_blockers": [
            "exiftool-or-native-tool-diff-required",
            "device-clock-and-timezone-correlation-required",
            "image-editing-and-metadata-tampering-review-required",
            "offline-map-viewer-validation-required",
        ],
    }


def apply_gps_fields(profile: dict[str, object], gps: Mapping[str, object], *, label: str) -> None:
    lat_ref = exif_scalar(gps.get("latitude_ref"))
    lon_ref = exif_scalar(gps.get("longitude_ref"))
    latitude = gps_coordinate_to_decimal(gps.get("latitude"), lat_ref, axis="latitude")
    longitude = gps_coordinate_to_decimal(gps.get("longitude"), lon_ref, axis="longitude")
    # WHY: a coordinate without its N/S or E/W reference is the stored degrees with an unknown sign, never evidence of a place.
    without_hemisphere = {
        axis: degrees
        for axis, signed in (("latitude", latitude), ("longitude", longitude))
        if signed is None and (degrees := gps_coordinate_degrees(gps.get(axis), axis=axis)) is not None
    }
    altitude = gps_altitude_to_meters(exif_scalar(gps.get("altitude")), exif_scalar(gps.get("altitude_ref")))
    direction = rational_to_float(exif_scalar(gps.get("img_direction")))
    gps_time_text = gps_timestamp_to_text(gps.get("timestamp"))
    if gps.get("timestamp") is not None and not gps_time_text:
        profile["parse_notes"] = [*(profile.get("parse_notes") or []), "gps-timestamp-unreadable"]
        profile["gps_timestamp_raw"] = str(gps["timestamp"])[:200]
    gps_date_text = exif_text(gps.get("datestamp"))
    gps_datetime_utc = f"{gps_date_text} {gps_time_text}Z" if gps_date_text and gps_time_text else ""
    has_gps = latitude is not None and longitude is not None
    datetime_present = bool(profile.get("image_datetime_original") or profile.get("image_datetime_digitized") or profile.get("image_datetime"))
    if has_gps:
        status = "parsed"
    elif len(without_hemisphere) + (latitude is not None) + (longitude is not None) == 2:
        status = "gps-hemisphere-unknown"
    else:
        status = "gps-ifd-without-complete-coordinate"
    profile.update(
        {
            "status": status,
            "has_gps": has_gps,
            "latitude": latitude,
            "longitude": longitude,
            **({"coordinate_degrees_without_hemisphere": without_hemisphere} if without_hemisphere else {}),
            "altitude_meters": altitude,
            "coordinate_ref": {"latitude_ref": exif_text(lat_ref), "longitude_ref": exif_text(lon_ref)},
            "gps_datestamp": gps_date_text,
            "gps_time_of_day": gps_time_text,
            "gps_timestamp": gps_iso_timestamp(gps_date_text, gps.get("timestamp")),
            "gps_datetime_utc_candidate": gps_datetime_utc,
            "gps_img_direction_degrees": round(float(direction), 3) if direction is not None else None,
            "gps_img_direction_ref": exif_text(exif_scalar(gps.get("img_direction_ref"))),
            "gps_map_datum": exif_text(gps.get("map_datum")),
            "field_presence": {
                "gps_ifd": True,
                "latitude": latitude is not None,
                "longitude": longitude is not None,
                "altitude": altitude is not None,
                "gps_datetime": bool(gps_datetime_utc),
                "image_datetime": datetime_present,
                "direction": direction is not None,
            },
            "map_marker": {
                "status": "ready" if has_gps else "not-ready",
                "latitude": latitude,
                "longitude": longitude,
                "label": label,
                "source": "exif-gps",
                "precision_status": "device-reported-unvalidated",
            },
        }
    )


def exif_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip("\x00 ")
    return str(value).strip("\x00 ")


def exif_mapping_get(mapping: Mapping[object, object], *keys: object) -> object | None:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def rational_to_float(value: object) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    numerator = getattr(value, "numerator", None)
    denominator = getattr(value, "denominator", None)
    if isinstance(numerator, (int, float)) and isinstance(denominator, (int, float)) and denominator:
        return float(numerator) / float(denominator)
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)) and len(value) >= 2:
        left = rational_to_float(value[0])
        right = rational_to_float(value[1])
        if left is not None and right not in {None, 0}:
            return left / float(right)
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def gps_coordinate_to_decimal(value: object, ref: object, *, axis: str) -> float | None:
    """Signed decimal degrees, or None when the value is no coordinate or its reference (N/S, E/W) is missing or unknown."""
    degrees = gps_coordinate_degrees(value, axis=axis)
    sign = HEMISPHERE_SIGNS[axis].get(exif_text(ref).upper())
    if degrees is None or sign is None:
        return None
    return round(sign * degrees, 7)


def gps_coordinate_degrees(value: object, *, axis: str) -> float | None:
    """Decimal degrees of a GPS degrees/minutes/seconds triple as stored (no hemisphere), or None."""
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)) or len(value) < 3:
        return None
    degrees = rational_to_float(value[0])
    minutes = rational_to_float(value[1])
    seconds = rational_to_float(value[2])
    if degrees is None or minutes is None or seconds is None:
        return None
    decimal = degrees + (minutes / 60.0) + (seconds / 3600.0)
    limit = 90 if axis == "latitude" else 180
    if abs(decimal) > limit:
        return None
    return round(decimal, 7)


def gps_altitude_to_meters(value: object, ref: object) -> float | None:
    altitude = rational_to_float(value)
    if altitude is None:
        return None
    # WHY: GPSAltitudeRef is one BYTE, which Pillow returns as bytes. In the Exif 3.0 specification 1 and 3 are below the reference surface.
    ref_value = ref[0] if isinstance(ref, (bytes, bytearray)) and ref else rational_to_float(ref)
    if ref_value in {1, 3}:
        altitude *= -1
    return round(altitude, 3)


def gps_timestamp_to_text(value: object) -> str:
    time_of_day = gps_time_of_day(value)
    if time_of_day is None:
        return ""
    hour, minute, second = time_of_day
    return f"{int(hour):02d}:{int(minute):02d}:{second:06.3f}".rstrip("0").rstrip(".")


def extract_exif_gps_profile(
    path: Path, structure: Mapping[str, object] | None = None, *, pillow_fallback: bool = True
) -> dict[str, object]:
    """EXIF/GPS profile parsed natively (JPEG APP1, PNG eXIf, WebP EXIF, TIFF, HEIF).

    Pillow is only a fallback for containers the native locator did not find an
    EXIF block in; it never overrides a natively parsed block.
    """
    if structure is None:
        structure = scan_image_structure(path)
    native = build_native_exif_profile(structure, label=path.name)
    if native is not None:
        return native
    if not pillow_fallback:
        profile = base_exif_profile()
        profile.update({"parser": "native-tiff-exif", "status": "no-native-exif-pillow-skipped-size-limit"})
        return profile
    fallback = pillow_exif_gps_profile(path)
    if fallback is not None and fallback.get("has_exif"):
        return fallback
    profile = base_exif_profile()
    profile.update({"parser": "native-tiff-exif", "status": "no-exif", "field_presence": {}})
    return profile


def pillow_exif_gps_profile(path: Path) -> dict[str, object] | None:
    image_module = pillow_image()
    if image_module is None:
        return None
    # Header size first: PNG keeps eXIf after the pixels (getexif() would decode the canvas) and
    # Pillow's WebP opener allocates it — over the ceiling, Pillow does not touch the file.
    if pixels_over_ceiling(path, image_module):
        return None
    try:
        with open_evidence_image(image_module, path) as image:
            exif = image.getexif() if hasattr(image, "getexif") else {}
            if not exif:
                return None
            sub_ifd: Mapping[object, object] = {}
            gps_ifd: Mapping[object, object] = {}
            if hasattr(exif, "get_ifd"):
                for pointer in (0x8769, 0x8825):
                    try:
                        candidate = exif.get_ifd(pointer)
                    except (KeyError, TypeError, ValueError, OSError):
                        candidate = {}
                    if isinstance(candidate, Mapping):
                        if pointer == 0x8769:
                            sub_ifd = candidate
                        else:
                            gps_ifd = candidate
            if not gps_ifd and isinstance(exif_mapping_get(exif, 34853), Mapping):
                gps_ifd = exif_mapping_get(exif, 34853)  # type: ignore[assignment]

            def lookup(tag: int) -> object | None:
                value = exif_mapping_get(sub_ifd, tag)
                return value if value is not None else exif_mapping_get(exif, tag)

            profile = base_exif_profile()
            datetime_original = exif_text(lookup(36867))
            offset_original = exif_text(lookup(0x9011))
            profile.update(
                {
                    "parser": "pillow-fallback",
                    "has_exif": True,
                    "make": exif_text(exif_mapping_get(exif, 0x010F)),
                    "model": exif_text(exif_mapping_get(exif, 0x0110)),
                    "software": exif_text(exif_mapping_get(exif, 0x0131)),
                    "lens_model": exif_text(lookup(0xA434)),
                    "offset_time_original": offset_original if EXIF_OFFSET_RE.match(offset_original) else "",
                    "image_datetime_original": datetime_original,
                    "image_datetime_digitized": exif_text(lookup(36868)),
                    "image_datetime": exif_text(exif_mapping_get(exif, 306)),
                    "datetime_original_iso": exif_datetime_iso(datetime_original, offset=offset_original),
                }
            )
            if not gps_ifd:
                profile.update(
                    {
                        "status": "no-gps-ifd",
                        "field_presence": {
                            "datetime": bool(profile["image_datetime_original"] or profile["image_datetime_digitized"] or profile["image_datetime"]),
                            "gps": False,
                        },
                    }
                )
                return profile
            gps = {name: gps_ifd[tag] for tag, name in EXIF_GPS_TAGS.items() if tag in gps_ifd}
            apply_gps_fields(profile, gps, label=path.name)
            return profile
    except Exception:  # incl. DecompressionBombError: a fallback never stops the media collector
        return None


def exif_gps_map_review_profile(profile: Mapping[str, object], *, source_path: Path) -> dict[str, object]:
    has_gps = bool(profile.get("has_gps"))
    return {
        "profile_version": "exif-gps-map-review-profile-v1",
        "status": "map-marker-ready" if has_gps else "no-gps-marker",
        "viewer": "source-map",
        "source_path": str(source_path),
        "primary_pivots": {
            "latitude": profile.get("latitude"),
            "longitude": profile.get("longitude"),
            "gps_datetime_utc_candidate": profile.get("gps_datetime_utc_candidate"),
            "image_datetime_original": profile.get("image_datetime_original"),
            "altitude_meters": profile.get("altitude_meters"),
        },
        "source_viewer_locator": {
            "viewer": "source-map",
            "path": str(source_path),
            "open_action": "open-map-at-exif-marker" if has_gps else "open-image-details",
            "latitude": profile.get("latitude"),
            "longitude": profile.get("longitude"),
        },
        "timeline_join_hints": [
            "camera-roll-created-modified-times",
            "mobile-location-rows",
            "browser-cloud-photo-upload-rows",
            "filesystem-mft-usn-path-times",
        ],
        "report_citation_requirements": [
            "source-file-sha256",
            "exif-gps-field-presence",
            "timezone-and-clock-correlation",
            "metadata-tampering-review",
        ],
        "not_proof_of": list(profile.get("not_proof_of") or []),
        "blockers": list(profile.get("report_blockers") or []),
    }


def image_exif_top_level_fields(profile: Mapping[str, object]) -> dict[str, object]:
    """Top-level review fields; ``timestamp`` is DateTimeOriginal only (never host mtime)."""
    fields: dict[str, object] = {}
    for source_key, target_key in (
        ("make", "exif_make"),
        ("model", "exif_model"),
        ("software", "exif_software"),
        ("lens_model", "exif_lens_model"),
        ("image_datetime_original", "exif_datetime_original"),
        ("image_datetime_digitized", "exif_datetime_digitized"),
        ("gps_timestamp", "gps_timestamp"),
    ):
        value = profile.get(source_key)
        if value:
            fields[target_key] = value
    if profile.get("has_gps"):
        fields["gps_latitude"] = profile.get("latitude")
        fields["gps_longitude"] = profile.get("longitude")
    original_iso = str(profile.get("datetime_original_iso") or "")
    if original_iso:
        offset = str(profile.get("offset_time_original") or "")
        fields.update(
            {
                "timestamp": original_iso,
                "timestamp_kind": "exif-datetime-original",
                "timestamp_label": "created",
                "timestamp_timezone": offset or "exif-local",
                "timestamp_note": (
                    "EXIF DateTimeOriginal(촬영 시각). "
                    + (f"OffsetTimeOriginal {offset} 적용." if offset else "장치 현지 시각이며 시간대 정보가 없습니다.")
                ),
            }
        )
    return fields

"""The photo library of iOS (``Photos.sqlite``): when and where each item was taken, and what lies in the trash."""

from __future__ import annotations

from collections.abc import Iterator

from ...core.models import ArtifactRecord
from .reader import Database, UnknownSchemaError, filled, integer, text_of
from .times import apple_time

# WHY: format: https://developer.apple.com/documentation/photokit/phassetmediatype minus one
KINDS = {0: "image", 1: "video", 2: "audio"}
NO_LOCATION = -180.0


def ios_photos(db: Database) -> Iterator[ArtifactRecord]:
    # WHY: format: iOS 14 renamed the table.
    table = "ZASSET" if db.has("ZASSET") else "ZGENERICASSET"
    if not db.has(table):
        raise UnknownSchemaError("ZASSET, ZGENERICASSET")
    extra = {
        row["ZASSET"]: row
        for row in db.select(
            "ZADDITIONALASSETATTRIBUTES",
            ("ZASSET", "ZORIGINALFILENAME", "ZTIMEZONENAME", "ZTIMEZONEOFFSET", "ZEXIFTIMESTAMPSTRING", "ZCREATORBUNDLEID", "ZIMPORTEDBYBUNDLEIDENTIFIER", "ZORIGINALFILESIZE"),
        )
    }
    columns = (
        "Z_PK", "ZDIRECTORY", "ZFILENAME", "ZDATECREATED", "ZADDEDDATE", "ZMODIFICATIONDATE", "ZTRASHEDSTATE", "ZTRASHEDDATE", "ZLATITUDE",
        "ZLONGITUDE", "ZKIND", "ZHIDDEN", "ZFAVORITE", "ZWIDTH", "ZHEIGHT", "ZDURATION", "ZUUID",
    )  # fmt: skip
    for row in db.select(table, columns, needed=("ZFILENAME", "ZDATECREATED", "ZTRASHEDSTATE", "ZTRASHEDDATE", "ZLATITUDE", "ZLONGITUDE")):
        more = extra.get(row["Z_PK"], {})
        added, modified, trashed = (apple_time(row[key]) for key in ("ZADDEDDATE", "ZMODIFICATIONDATE", "ZTRASHEDDATE"))
        in_trash = bool(integer(row["ZTRASHEDSTATE"]))
        latitude, longitude = row["ZLATITUDE"], row["ZLONGITUDE"]
        located = isinstance(latitude, (int, float)) and isinstance(longitude, (int, float)) and latitude != NO_LOCATION and abs(latitude) <= 90
        name = text_of(row["ZFILENAME"])
        yield db.row(
            "mobile-media",
            table=table,
            row_id=row["Z_PK"] if row["Z_PK"] is not None else row["rowid"],
            time=apple_time(row["ZDATECREATED"]),
            time_column="ZDATECREATED",
            time_kind="captured",
            event_type="media",
            media_path="/".join(part for part in (text_of(row["ZDIRECTORY"]), name) if part),
            file_name=name,
            original_file_name=text_of(more.get("ZORIGINALFILENAME")) or None,
            media_kind=KINDS.get(integer(row["ZKIND"]) if row["ZKIND"] is not None else -1, "unknown"),
            latitude=float(latitude) if located else None,
            longitude=float(longitude) if located else None,
            width=integer(row["ZWIDTH"]),
            height=integer(row["ZHEIGHT"]),
            duration_seconds=row["ZDURATION"] or None,
            size=integer(more.get("ZORIGINALFILESIZE")),
            added_at=added.iso or None,
            modified_at=modified.iso or None,
            trashed_at=trashed.iso or None,
            deleted_state="trashed" if in_trash else "live",
            hidden=bool(integer(row["ZHIDDEN"])),
            favorite=bool(integer(row["ZFAVORITE"])),
            capture_time_zone=text_of(more.get("ZTIMEZONENAME")) or None,
            exif_time_text=text_of(more.get("ZEXIFTIMESTAMPSTRING")) or None,
            source_app=text_of(more.get("ZIMPORTEDBYBUNDLEIDENTIFIER") or more.get("ZCREATORBUNDLEID")) or None,
            raw_fields=filled({"ZUUID": row["ZUUID"], "ZTIMEZONEOFFSET": more.get("ZTIMEZONEOFFSET")}),
        )

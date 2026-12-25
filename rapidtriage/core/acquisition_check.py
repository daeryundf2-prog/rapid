"""Compare the digests an imaging tool stored for an image with digests computed from it again.

The stored digests are those inside an E01 and those in the text file FTK Imager writes beside an image
(``disk.E01.txt``, ``disk.001.txt``). Both cover the bytes of the disk: the decoded media of an E01, and the parts of a
raw image one after the other.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from .e01 import DIRECT_IMAGE_HASH_LIMIT_BYTES
from .e01_hash import compute_ewf_media_hash, ewf_media_size
from .ewf_chunks import ewf_end_missing

MATCHED, MISMATCHED = "matched", "mismatched"
NOT_CHECKED, NO_STORED_HASH, UNREADABLE = "not-checked", "no-stored-hash", "unreadable"
COMPARED = frozenset({MATCHED, MISMATCHED})
_READ_BYTES = 8 * 1024 * 1024
_LOG_LIMIT_BYTES = 4 * 1024 * 1024
_LOG_DIGEST = re.compile(r"^[ \t]*(MD5|SHA1) checksum:[ \t]*([0-9a-fA-F]{32}(?:[0-9a-fA-F]{8})?)\b", re.MULTILINE)
_DIGEST_LENGTHS = {"md5": 32, "sha1": 40}


class CheckCancelled(Exception):
    """Raised by ``on_progress`` to stop a check."""


def ftk_imager_log(image: Path) -> tuple[Path, dict[str, str]] | None:
    """The text file of FTK Imager beside ``image`` and the digests it computed while imaging."""
    try:
        log = image.with_name(f"{image.name}.txt")
        if not log.exists():
            log = next((path for path in sorted(image.parent.iterdir()) if path.name.lower() == log.name.lower()), log)
        if log.is_symlink() or not log.is_file() or log.stat().st_size > _LOG_LIMIT_BYTES:
            return None
        raw = log.read_bytes()
    except OSError:
        return None
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
    if "FTK" not in text or "Imager" not in text:
        return None
    digests: dict[str, str] = {}
    # WHY: Record format: the case notes come before [Computed Hashes] and can hold any text; the verification behind it repeats the digests.
    for name, value in _LOG_DIGEST.findall(text.rpartition("[Computed Hashes]")[2]):
        if len(value) == _DIGEST_LENGTHS[name.lower()]:
            digests.setdefault(name.lower(), value.lower())
    return (log, digests) if digests else None


def check_acquisition_hash(
    parts: Sequence[Path],
    *,
    embedded: Mapping[str, str] | None,
    is_ewf: bool,
    requested: bool,
    on_progress: Callable[[float], None] | None = None,
    earlier: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """What the comparison of ``parts`` (every file of the image, in order) with its stored digests gave.

    ``embedded``: the digests inside an E01, ``None`` when they could not be read. An image over
    ``DIRECT_IMAGE_HASH_LIMIT_BYTES`` is read only when ``requested``. ``earlier``: the record of a previous run, given
    back when it compared the same unchanged files.
    """
    files = [{"path": str(path), "size": (state := path.stat()).st_size, "mtime_ns": state.st_mtime_ns} for path in parts]
    references: list[dict[str, object]] = []
    if embedded:
        references.append({"source": "ewf", "hashes": dict(embedded)})
    if log := ftk_imager_log(parts[0]):
        references.append({"source": "ftk-imager-log", "file": str(log[0]), "hashes": log[1]})
    record: dict[str, object] = {"files": files, "references": references, "requested": requested}
    if earlier and earlier.get("status") in COMPARED and all(earlier.get(key) == record[key] for key in ("files", "references")):
        return dict(earlier)
    size = ewf_media_size(parts) if is_ewf else sum(file["size"] for file in files)
    record["media_size_bytes"] = size
    if size is None or (is_ewf and embedded is None and not references):
        return {**record, "status": UNREADABLE, **({"cut_short": True} if is_ewf and embedded is None and ewf_end_missing(parts[-1]) else {})}
    if not requested and (not references or size > DIRECT_IMAGE_HASH_LIMIT_BYTES):
        return {**record, "status": NOT_CHECKED if references else NO_STORED_HASH}
    algorithms = sorted({name for item in references for name in item["hashes"] if name in hashlib.algorithms_guaranteed})
    try:
        media = _media_digests(parts, algorithms or ["md5", "sha1"], size, is_ewf=is_ewf, on_progress=on_progress)
    except CheckCancelled:
        return {**record, "status": NOT_CHECKED, "cancelled": True}
    except OSError as exc:
        return {**record, "status": UNREADABLE, "error": str(exc)}
    if [(path.stat().st_size, path.stat().st_mtime_ns) for path in parts] != [(file["size"], file["mtime_ns"]) for file in files]:
        return {**record, "status": UNREADABLE, "error": "해시를 계산하는 동안 이미지 파일이 바뀌었습니다"}
    computed = media["digests"]
    compared = [
        {"source": item["source"], "algorithm": name, "stored": value, "computed": computed[name], "matched": value == computed[name]}
        for item in references
        for name, value in item["hashes"].items()
        if name in computed
    ]
    status = NO_STORED_HASH if not compared else MATCHED if all(row["matched"] for row in compared) else MISMATCHED
    return {
        **record,
        "status": status,
        "computed": computed,
        "compared": compared,
        "damaged_sector_count": media.get("damaged_sector_count", 0),
        "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def _media_digests(
    parts: Sequence[Path], algorithms: Sequence[str], size: int, *, is_ewf: bool, on_progress: Callable[[float], None] | None
) -> dict[str, object]:
    if is_ewf:
        media = compute_ewf_media_hash(parts, algorithms=algorithms, on_progress=on_progress)
        if not media["available"]:
            raise OSError(str(media["reason"]))
        return media
    hashers = {name: hashlib.new(name) for name in algorithms}
    done, block = 0, bytearray(_READ_BYTES)
    view = memoryview(block)
    for path in parts:
        with path.open("rb", buffering=0) as handle:
            while count := handle.readinto(block):
                for hasher in hashers.values():
                    hasher.update(view[:count])
                done += count
                if on_progress and size:
                    on_progress(min(1.0, done / size))
    return {"digests": {name: hasher.hexdigest() for name, hasher in hashers.items()}}

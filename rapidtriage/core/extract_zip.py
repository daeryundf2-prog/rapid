"""Publish extract downloads that agree with the recorded export manifest."""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

from .approved_inputs import open_approved
from .archive_entry import is_unsafe_entry_name
from .evidence_text import json_text, plain_text
from .extract import DEFAULT_EXTRACT_MANIFEST_NAME

EXTRACT_ZIP_MAX_BYTES = 2 * 1024 * 1024 * 1024
_MANIFEST_LIMIT = 64 * 1024 * 1024
_BUFFER = 1024 * 1024
_DIGEST = re.compile(r"[0-9a-f]{64}")


class ExtractZipError(ValueError):
    def __init__(self, message: str, status: int = 409) -> None:
        super().__init__(message)
        self.status = status


def _read_manifest(folder: Path, max_bytes: int) -> tuple[bytes, dict[str, tuple[int, str]]]:
    try:
        with open_approved(folder / DEFAULT_EXTRACT_MANIFEST_NAME) as stream:
            raw = stream.read(_MANIFEST_LIMIT + 1)
        if len(raw) > min(max_bytes, _MANIFEST_LIMIT):
            raise ExtractZipError("extract manifest exceeds the download limit", 413)
        manifest = json.loads(raw)
    except (FileNotFoundError, UnicodeError, json.JSONDecodeError) as exc:
        raise ExtractZipError("extract manifest is missing or unreadable") from exc
    records = manifest.get("entries") if isinstance(manifest, dict) else None
    if not isinstance(records, list):
        raise ExtractZipError("extract manifest has no entry list")
    members: dict[str, tuple[int, str]] = {}
    total = len(raw)
    for record in records:
        if not isinstance(record, dict):
            raise ExtractZipError("invalid extract manifest entry")
        name, size, digest = (record.get(key) for key in ("relative_path", "size", "sha256"))
        if (
            not isinstance(name, str) or not name or name in {".", DEFAULT_EXTRACT_MANIFEST_NAME}
            or "\\" in name or PurePosixPath(name).as_posix() != name or is_unsafe_entry_name(name)
            or name in members or not isinstance(size, int) or isinstance(size, bool) or size < 0
            or not isinstance(digest, str) or not _DIGEST.fullmatch(digest)
        ):
            raise ExtractZipError("invalid or duplicate extract manifest entry")
        members[name] = size, digest
        total += size
        if total > max_bytes:
            raise ExtractZipError("extract is larger than the 2 GB zip limit", 413)
    return raw, members


def _write_verified_member(
    bundle: zipfile.ZipFile, folder: Path, name: str, size: int, expected: str, member_name: str
) -> None:
    digest = hashlib.sha256()
    count = 0
    path = folder / name
    try:
        with open_approved(path) as source:
            # WHY: preserve the exported file's ZIP metadata as ZipFile.write did.
            info = zipfile.ZipInfo.from_file(path, member_name, strict_timestamps=False)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.file_size = size
            if member_name != name:
                info.comment = json_text(name).encode("utf-8")
            with bundle.open(info, "w") as member:
                while chunk := source.read(min(_BUFFER, size - count + 1)):
                    count += len(chunk)
                    if count > size:
                        raise ExtractZipError("extract member size differs from the manifest")
                    digest.update(chunk)
                    member.write(chunk)
    except FileNotFoundError as exc:
        raise ExtractZipError("extract member recorded in the manifest is missing") from exc
    if count != size or digest.hexdigest() != expected:
        raise ExtractZipError("extract member bytes differ from the manifest")


def _archive_digest(path: Path, maximum: int, *, expected_size: int | None = None) -> str:
    with open_approved(path) as stream:
        digest = hashlib.sha256()
        count = 0
        while chunk := stream.read(_BUFFER):
            count += len(chunk)
            if count > maximum:
                raise ExtractZipError("archive bytes exceed the serialized size limit", 413)
            digest.update(chunk)
    if expected_size is not None and count != expected_size:
        raise ExtractZipError("extract member size differs from the manifest")
    return digest.hexdigest()


def check_extract_size(folder: Path, *, max_bytes: int) -> None:
    """Raise :class:`ExtractZipError` for an export that could not be downloaded later."""
    _read_manifest(folder, max_bytes)


def single_extract_file(folder: Path, *, max_bytes: int) -> Path | None:
    """The one file of an export without copies of originals, checked against its manifest; ``None`` when a ZIP is due."""
    raw, members = _read_manifest(folder, max_bytes)
    if json.loads(raw).get("list_only") is not True or len(members) != 1:
        return None
    ((name, (size, digest)),) = members.items()
    if _archive_digest(folder / name, max_bytes, expected_size=size) != digest:
        raise ExtractZipError("extract member bytes differ from the manifest")
    return folder / name


def verified_extract_zip(folder: Path, *, max_bytes: int) -> Path:
    """Reuse only a matching verified generation; leave legacy ZIPs untouched."""
    raw, members = _read_manifest(folder, max_bytes)
    generation = hashlib.sha256(folder.name.encode("utf-8", "surrogatepass") + bytes(1) + raw).hexdigest()
    prefix = f".extract-verified-v1-{generation}-"
    # WHY: permit ZIP headers and compression overhead beyond the original byte limit.
    maximum = max_bytes + _MANIFEST_LIMIT
    for candidate in sorted(folder.parent.glob(f"{prefix}*.zip")):
        expected = candidate.stem.removeprefix(prefix)
        if not _DIGEST.fullmatch(expected):
            continue
        try:
            if _archive_digest(candidate, maximum) == expected:
                return candidate
        except (OSError, ExtractZipError):
            continue

    with tempfile.NamedTemporaryFile(dir=folder.parent, prefix=".extract-", suffix=".tmp", delete=False) as handle:
        temporary = Path(handle.name)
    try:
        with zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED) as bundle:
            for name, (size, digest) in sorted(members.items()):
                member_name = plain_text(name)
                while member_name != name and member_name in members:
                    member_name += "_"
                _write_verified_member(bundle, folder, name, size, digest, member_name)
            bundle.writestr(DEFAULT_EXTRACT_MANIFEST_NAME, raw)
        archive = folder.parent / f"{prefix}{_archive_digest(temporary, maximum)}.zip"
        temporary.replace(archive)
        return archive
    finally:
        temporary.unlink(missing_ok=True)

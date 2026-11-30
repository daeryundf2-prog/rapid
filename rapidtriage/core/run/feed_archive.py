"""Capture and verify the files used to classify known-good evidence."""

from __future__ import annotations

import hashlib
import os
import stat
import sys
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..approved_inputs import (
    FileIdentity,
    approve_path,
    approved_directory,
    input_record,
    open_approved,
    same_directory,
)
from ..audit import describe_file
from ..files import KNOWN_GOOD_FEED_FILE_SUFFIXES


def _feed_path(raw: str | Path) -> Path:
    path = Path(raw).expanduser().absolute()
    # System-provided temp paths can start with /var or /tmp on macOS.
    if sys.platform == "darwin" and len(path.parts) > 1 and path.parts[1] in {"tmp", "var", "etc"}:
        alias = Path("/", path.parts[1])
        if alias.is_symlink() and alias.readlink() in {Path("private", alias.name), Path("/private", alias.name)}:
            return Path("/private", *path.parts[1:])
    return path


def _feed_members(path: Path, identity: FileIdentity, observed: dict[Path, FileIdentity]) -> list[Path]:
    observed[path] = identity
    if stat.S_ISREG(identity[4]):
        return [path]
    members = []
    pending = [path]
    while pending:
        directory = pending.pop()
        with approved_directory(directory, observed[directory]) as fd:
            for name in os.listdir(directory if fd is None else fd):
                child = directory / name
                expected = approve_path(child, dir_fd=fd)
                if stat.S_ISDIR(expected[4]):
                    observed[child] = expected
                    pending.append(child)
                elif child.suffix.lower() in KNOWN_GOOD_FEED_FILE_SUFFIXES:
                    observed[child] = expected
                    members.append(child)
    return sorted(members)


def _archive_directory(path: Path) -> FileIdentity:
    try:
        return approve_path(path)
    except FileNotFoundError:
        parent = _archive_directory(path.parent)
        with approved_directory(path.parent, parent) as fd:
            try:
                os.mkdir(path if fd is None else path.name, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            return approve_path(path, dir_fd=fd)


def _archive_member(source: Path, expected: FileIdentity, archive_dir: Path) -> dict[str, object]:
    digest = hashlib.sha256()
    with approved_directory(archive_dir, _archive_directory(archive_dir)) as directory:
        temp_name = f".feed-{uuid.uuid4().hex}.tmp"
        temp_path = archive_dir / temp_name if directory is None else temp_name
        fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                     0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as staged, open_approved(source, expected) as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
                    staged.write(chunk)
            target = archive_dir / f"{digest.hexdigest()}{source.suffix}"
            try:
                existing = approve_path(target, dir_fd=directory)
            except FileNotFoundError:
                existing = None
            if existing is None:
                os.replace(temp_path, target if directory is None else target.name,
                           src_dir_fd=directory, dst_dir_fd=directory)
            elif describe_file(target, expected=existing)["sha256"] != digest.hexdigest():
                raise OSError(f"Archived known-good feed digest changed: {target}")
        finally:
            try:
                os.unlink(temp_path, dir_fd=directory)
            except FileNotFoundError:
                pass
    return {**input_record(source, "known-good-feed", expected, digest.hexdigest()), "archived_copy": str(target)}


def archive_known_good_feeds(
    feeds: Sequence[str | Path], archive_dir: Path, *, approved_inputs: Mapping[str, FileIdentity] | None = None,
    observed: dict[Path, FileIdentity] | None = None,
) -> list[dict[str, object]]:
    """Snapshot all member identities first, then archive each approved stream."""
    archive_dir = _feed_path(archive_dir)
    observed = {} if observed is None else observed
    members = []
    for raw in feeds:
        path = Path(raw) if approved_inputs else _feed_path(raw)
        identity = approved_inputs[str(path)] if approved_inputs else approve_path(path)
        members.extend(_feed_members(path, identity, observed))
    records = []
    for path in members:
        record = _archive_member(path, observed[path], archive_dir)
        archive = Path(str(record["archived_copy"]))
        observed[archive] = approve_path(archive)
        records.append(record)
    return records


def same_identity(expected: FileIdentity, current: FileIdentity) -> bool:
    """A file must be unchanged; a directory only the same directory (dev, inode, type).

    A folder's size and mtime change whenever anything is added or removed in it
    (a ``.DS_Store`` from opening it in Finder): the feed members are checked themselves.
    """
    if stat.S_ISDIR(expected[4]):
        return same_directory(expected, current)
    return current == expected


def feed_identity_changes(observed: Mapping[Path, FileIdentity]) -> list[str]:
    """The observed feed paths (members, their folders, archived copies) that changed."""
    changes = []
    for path, expected in observed.items():
        try:
            current = approve_path(path)
        except OSError:
            current = None
        if current is None or not same_identity(expected, current):
            changes.append(str(path))
    return changes


def verified_feed_outputs(
    records: Sequence[Mapping[str, object]], observed: Mapping[Path, FileIdentity]
) -> tuple[list[dict], list[str]]:
    """Archive outputs described from verified file descriptors, and what changed since archiving.

    Classification used the archived bytes, so a changed original does not change the
    run's results; it is returned (as audit notes) for the caller to fail the run after
    the receipt is written.
    """
    changed = set(feed_identity_changes(observed))
    outputs = {}
    for record in records:
        source = Path(str(record["path"]))
        archive = Path(str(record["archived_copy"]))
        label = f"known-good-feed-copy:{source.name}"
        if str(source) not in changed and describe_file(source, expected=observed[source])["sha256"] != record["sha256"]:
            changed.add(str(source))
        if (archive, label) not in outputs and str(archive) not in changed:
            description = describe_file(archive, label=label, expected=observed[archive])
            if description["sha256"] != record["sha256"]:
                changed.add(str(archive))
            else:
                outputs[archive, label] = description
    notes = [f"{FEED_CHANGED_NOTE}: {path}" for path in sorted(changed)]
    return list(outputs.values()), notes


FEED_CHANGED_NOTE = "Known-good feed changed during the run"

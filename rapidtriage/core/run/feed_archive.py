"""Capture and verify the files used to classify known-good evidence.

Each feed member is read once: its bytes are hashed while they are copied to
the run's archive (named by SHA-256), and classification parses that archived
copy. Every directory is pinned once (``dir_fd``) and its members are opened
relative to it, so a 10k-file folder feed costs one open per member, not a walk
of every path component per member. Before the receipt is published the
originals and the archived copies are checked by identity (``lstat``: device,
inode, size, mtime, type) — a member whose identity is unchanged is not read
again; the archived bytes the run classified with carry the digest.
"""

from __future__ import annotations

import hashlib
import os
import stat
import uuid
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..approved_inputs import (
    FileIdentity,
    approve_path,
    approved_directory,
    approved_parent_fd,
    input_record,
    open_in_directory,
    same_directory,
)
from ..audit import describe_file
from ..files import KNOWN_GOOD_FEED_FILE_SUFFIXES
from ..link_safe_walk import info_is_link

FEED_CHANGED_NOTE = "Known-good feed changed during the run"


def _feed_path(raw: str | Path) -> Path:
    """A path no API approval resolved (CLI): its folder resolved, its own name kept.

    Links above the feed (``/home`` on a server, a NAS mount, ``/var`` on macOS) are
    where the examiner keeps it; the feed itself and everything below it must be
    link-free, as for an API-approved feed.
    """
    path = Path(raw).expanduser().absolute()
    return path.parent.resolve() / path.name if path.name else path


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


class _Archiver:
    """Copies feed members into one pinned archive directory, hashing each byte once."""

    def __init__(self, archive_dir: Path, archive_fd: int | None, observed: dict[Path, FileIdentity]) -> None:
        self.archive_dir = archive_dir
        self.archive_fd = archive_fd
        self.observed = observed
        self.records: list[dict[str, object]] = []
        self.skipped_links: list[str] = []
        self._written: set[str] = set()

    def add(self, source: Path, source_fd: int | None, expected: FileIdentity) -> None:
        self.observed[source] = expected
        directory = self.archive_fd
        digest = hashlib.sha256()
        temp_name = f".feed-{uuid.uuid4().hex}.tmp"
        temp_path = self.archive_dir / temp_name if directory is None else temp_name
        fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as staged, open_in_directory(source, source_fd, expected) as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
                    staged.write(chunk)
            target = self.archive_dir / f"{digest.hexdigest()}{source.suffix}"
            try:
                existing = approve_path(target, dir_fd=directory)
            except FileNotFoundError:
                existing = None
            if existing is None:
                os.replace(temp_path, target if directory is None else target.name,
                           src_dir_fd=directory, dst_dir_fd=directory)
            elif str(target) not in self._written and describe_file(target, expected=existing)["sha256"] != digest.hexdigest():
                # A copy left by an earlier run in this folder: read it once to trust it.
                raise OSError(f"Archived known-good feed digest changed: {target}")
        finally:
            try:
                os.unlink(temp_path, dir_fd=directory)
            except FileNotFoundError:
                pass
        self._written.add(str(target))
        self.observed[target] = approve_path(target, dir_fd=directory)
        self.records.append(
            {**input_record(source, "known-good-feed", expected, digest.hexdigest()), "archived_copy": str(target)}
        )

    def add_file(self, path: Path, expected: FileIdentity) -> None:
        with approved_parent_fd(path) as parent:
            self.add(path, parent, expected)

    def add_folder(self, path: Path, expected: FileIdentity) -> None:
        """Archive every feed-suffixed member below ``path`` (sorted), each from its pinned directory."""
        self.observed[path] = expected
        pending = [path]
        members: list[tuple[Path, FileIdentity]] = []
        while pending:
            directory = pending.pop()
            with approved_directory(directory, self.observed[directory]) as fd:
                found = []
                for name in os.listdir(directory if fd is None else fd):
                    child = directory / name
                    is_feed = child.suffix.lower() in KNOWN_GOOD_FEED_FILE_SUFFIXES
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False) if fd is not None else child.lstat()
                    if not is_feed and (info_is_link(info) or not stat.S_ISDIR(info.st_mode)):
                        # Not a feed (a mirror's ``latest`` link, notes): never followed nor read.
                        if info_is_link(info):
                            self.skipped_links.append(str(child))
                        continue
                    identity = approve_path(child, dir_fd=fd)  # a linked or special feed member is refused
                    if stat.S_ISDIR(identity[4]):
                        self.observed[child] = identity
                        pending.append(child)
                    else:
                        found.append((child, identity))
                for child, identity in found:
                    self.add(child, fd, identity)
                members.extend(found)
        # Receipts in path order, whatever order the directories were walked in.
        order = {str(child): index for index, (child, _identity) in enumerate(sorted(members))}
        start = len(self.records) - len(members)
        self.records[start:] = sorted(self.records[start:], key=lambda record: order[str(record["path"])])


def archive_known_good_feeds(
    feeds: Sequence[str | Path], archive_dir: Path, *, approved_inputs: Mapping[str, FileIdentity] | None = None,
    observed: dict[Path, FileIdentity] | None = None, skipped_links: list[str] | None = None,
) -> list[dict[str, object]]:
    """Archive every feed file and folder member, recording each identity in ``observed``.

    Links inside a feed folder whose names are not feeds are neither followed nor read;
    they are listed in ``skipped_links`` for the audit. A linked feed member is refused.
    """
    archive_dir = _feed_path(archive_dir)
    observed = {} if observed is None else observed
    archive_identity = _archive_directory(archive_dir)
    with approved_directory(archive_dir, archive_identity) as archive_fd:
        archiver = _Archiver(archive_dir, archive_fd, observed)
        for raw in feeds:
            path = Path(raw) if approved_inputs else _feed_path(raw)
            identity = approved_inputs[str(path)] if approved_inputs else _cli_feed_identity(path)
            if stat.S_ISREG(identity[4]):
                archiver.add_file(path, identity)
            else:
                archiver.add_folder(path, identity)
    if skipped_links is not None:
        skipped_links.extend(archiver.skipped_links)
    return archiver.records


def _cli_feed_identity(path: Path) -> FileIdentity:
    """``approve_path`` for a CLI feed, telling the examiner what to give when the feed is a link."""
    try:
        return approve_path(path)
    except OSError as exc:
        if path.is_symlink():
            raise OSError(
                f"Known-good feed is a link, which is not followed: {path} — give the real file "
                f"or folder path instead ({path.resolve()})"
            ) from exc
        raise


def same_identity(expected: FileIdentity, current: FileIdentity) -> bool:
    """A file must be unchanged; a directory only the same directory (dev, inode, type).

    A folder's size and mtime change whenever anything is added or removed in it
    (a ``.DS_Store`` from opening it in Finder): the feed members are checked themselves.
    """
    if stat.S_ISDIR(expected[4]):
        return same_directory(expected, current)
    return current == expected


def feed_identity_changes(observed: Mapping[Path, FileIdentity]) -> list[str]:
    """The observed feed paths (members, their folders, archived copies) that changed.

    Paths are checked per directory (pinned once), by ``lstat`` only.
    """
    by_parent: dict[Path, list[Path]] = defaultdict(list)
    for path in observed:
        by_parent[path.parent].append(path)
    changes = []
    for paths in by_parent.values():
        try:
            with approved_parent_fd(paths[0]) as parent:
                for path in paths:
                    try:
                        current = approve_path(path, dir_fd=parent)
                    except OSError:
                        current = None
                    if current is None or not same_identity(observed[path], current):
                        changes.append(str(path))
        except OSError:
            changes.extend(str(path) for path in paths)
    return sorted(changes)


def verified_feed_outputs(
    records: Sequence[Mapping[str, object]], observed: Mapping[Path, FileIdentity]
) -> tuple[list[dict], list[str]]:
    """Archive outputs described from their recorded digests, and what changed since archiving.

    Classification used the archived bytes (hashed while copied, re-hashed when parsed), so a
    copy whose identity is unchanged keeps that digest. A changed original does not change
    the run's results; it is returned (as audit notes) for the caller to fail the run after
    the receipt is written.
    """
    changed = set(feed_identity_changes(observed))
    outputs = {}
    for record in records:
        source = Path(str(record["path"]))
        archive = Path(str(record["archived_copy"]))
        label = f"known-good-feed-copy:{source.name}"
        if (archive, label) not in outputs and str(archive) not in changed:
            outputs[archive, label] = input_record(archive, label, observed[archive], str(record["sha256"]))
    notes = [f"{FEED_CHANGED_NOTE}: {path}" for path in sorted(changed)]
    return list(outputs.values()), notes

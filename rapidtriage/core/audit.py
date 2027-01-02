from __future__ import annotations

import datetime as dt
import errno
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import time
import uuid
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from functools import partial
from pathlib import Path

from .approved_inputs import FileIdentity, input_record, open_approved
from .input_root import InputRoot, resolve_input_root
from .json_safe import json_default
from .link_safe_walk import RootLinkGuard, info_is_link
from .private_files import OWNER_ONLY
from .stream_digest import update_digests

LOGGER = logging.getLogger(__name__)

DEFAULT_AUDIT_ROOT_FILE_LIMIT = 5_000
DEFAULT_AUDIT_ROOT_DIR_LIMIT = 2_000
# WHY: an image run keeps the whole extracted evidence tree in its output folder, and the receipt
# hashes every file of it. Most of that time is spent waiting for each file to open, so a few
# threads shorten it without changing which bytes are hashed.
AUDIT_HASH_WORKERS = 8


def compute_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        update_digests(handle, digest)
    return digest.hexdigest()


def audit_path_for(output_path: Path) -> Path:
    if output_path.suffix:
        return output_path.with_name(f"{output_path.stem}.audit{output_path.suffix}")
    return output_path.with_name(f"{output_path.name}.audit.json")


def build_input_root_record(
    root: InputRoot | Path,
    *,
    max_files: int | None = DEFAULT_AUDIT_ROOT_FILE_LIMIT,
    max_dirs: int | None = DEFAULT_AUDIT_ROOT_DIR_LIMIT,
) -> dict[str, object]:
    input_root = resolve_input_root(root)
    digest = hashlib.sha256()
    file_count = 0
    total_size = 0
    inside_links = 0
    truncated = False
    gaps: Counter[str] = Counter()

    for path in iter_regular_files(input_root.root_path, max_dirs=max_dirs, gaps=gaps):
        if max_files is not None and file_count >= max_files:
            truncated = True
            break
        try:
            stat_result = path.lstat()
            link_target = _link_target(path, stat_result)
        except OSError:
            gaps["unreadable"] += 1
            continue
        relative = path.relative_to(input_root.root_path).as_posix()
        digest.update(relative.encode("utf-8", errors="surrogatepass"))
        digest.update(b"\0")
        if link_target is not None:
            digest.update(b"link\0" + os.fsencode(link_target) + b"\n")
            inside_links += 1
            continue
        digest.update(str(stat_result.st_size).encode("ascii"))
        digest.update(b"\0")
        digest.update(str(stat_result.st_mtime_ns).encode("ascii"))
        digest.update(b"\n")
        file_count += 1
        total_size += stat_result.st_size

    truncated = truncated or bool(gaps["directory_limit"])
    return {
        "source_path": input_root.source_path,
        "root_path": str(input_root.root_path),
        "kind": input_root.kind,
        "inventory_sha256": digest.hexdigest(),
        "file_count": file_count,
        "total_size": total_size,
        "inventory_scope": "bounded" if truncated or max_files is not None or max_dirs is not None else "complete",
        "inventory_truncated": truncated,
        # WHY: folders and files the walk could not list or stat are missing from this evidence inventory and its digest.
        "inventory_unreadable_count": gaps["unreadable"],
        **({"inventory_outside_link_count": gaps["outside_link"]} if gaps["outside_link"] else {}),
        # WHY: a link and the evidence file it leads to are one file; the digest names the link, the counts leave it out.
        **({"inventory_inside_link_count": inside_links} if inside_links else {}),
        "inventory_limits": {
            "max_files": max_files,
            "max_dirs": max_dirs,
        },
    }


def _link_target(path: Path, info: os.stat_result) -> str | None:
    """Where the link ``path`` with the ``lstat`` result ``info`` leads; ``None`` when it is no link.

    WHY: a cloud folder or file (OneDrive) also carries a reparse point but holds its own evidence, and ``lstat``
    gives no tag that would tell the two apart. Only a link has a stored target.
    """
    if not info_is_link(info):
        return None
    try:
        return os.readlink(path)
    except ValueError:
        return None


def iter_regular_files(root: Path, *, max_dirs: int | None = None, gaps: Counter[str]) -> Iterable[Path]:
    """Files and links under ``root``; ``gaps`` counts what was left out (``directory_limit``, ``unreadable``, ``outside_link``).

    A link whose target lies outside ``root`` is not evidence and is not followed, as in every other evidence walk.
    A link inside ``root`` is yielded itself, also when it leads to a folder: its files are listed where they are.
    """
    guard = RootLinkGuard(root)
    pending = [root]
    visited_dirs = 0
    while pending:
        current = pending.pop()
        visited_dirs += 1
        if max_dirs is not None and visited_dirs > max_dirs:
            gaps["directory_limit"] += 1
            return
        try:
            entries = sorted(current.iterdir(), key=lambda item: item.name)
        except NotADirectoryError:
            continue
        except OSError:
            gaps["unreadable"] += 1
            continue
        for entry in entries:
            if not guard.allows(entry):
                gaps["outside_link"] += 1
                continue
            try:
                if entry.is_dir():
                    if _link_target(entry, os.lstat(entry)) is not None:
                        yield entry
                    else:
                        pending.append(entry)
                    continue
                if entry.is_file():
                    yield entry
            except OSError:
                gaps["unreadable"] += 1


def describe_file(path: Path, *, label: str | None = None, expected: FileIdentity | None = None) -> dict[str, object]:
    if expected is not None:
        digest = hashlib.sha256()
        with open_approved(path, expected) as stream:
            update_digests(stream, digest)
        return input_record(path, label or path.name, expected, digest.hexdigest())
    resolved = path.expanduser().resolve()
    return _describe_resolved(resolved, label or resolved.name)


def _describe_resolved(resolved: Path, label: str) -> dict[str, object]:
    digest = hashlib.sha256()
    with resolved.open("rb") as handle:
        stat_result = os.fstat(handle.fileno())
        update_digests(handle, digest)
    return {
        "label": label,
        "path": str(resolved),
        "sha256": digest.hexdigest(),
        "size": stat_result.st_size,
        "modified_at": dt.datetime.fromtimestamp(stat_result.st_mtime, tz=dt.timezone.utc).isoformat(),
    }


def _describe_present(record: tuple[str, Path], evidence: bool) -> dict[str, object] | None:
    label, resolved = record
    try:
        return _describe_resolved(resolved, label)
    except OSError as exc:
        if not resolved.is_file():
            return None
        if not evidence:
            raise
        # WHY: evidence: a file with a bad spot has no hash, and the record of the run says so instead of ending without one.
        stat_result = resolved.stat()
        modified = dt.datetime.fromtimestamp(stat_result.st_mtime, tz=dt.timezone.utc).isoformat()
        return {"label": label, "path": str(resolved), "sha256": None, "hash_status": "unreadable-source", "error": str(exc),
                "size": stat_result.st_size, "modified_at": modified}


def describe_files(records: Sequence[tuple[str, Path]], *, evidence: bool = False) -> list[dict[str, object]]:
    """The input records of the files among ``records``, in order; paths that name no file are left out.

    ``evidence``: a file that cannot be read to its end is recorded without a hash instead of raising."""
    if not records:
        return []
    with ThreadPoolExecutor(
        max_workers=min(AUDIT_HASH_WORKERS, len(records)), thread_name_prefix="rapidtriage-audit-hash"
    ) as pool:
        resolved = pool.map(lambda record: (record[0], record[1].expanduser().resolve()), records)
        return [row for row in pool.map(partial(_describe_present, evidence=evidence), dict.fromkeys(resolved)) if row is not None]


REPLACE_ATTEMPTS = 20
REPLACE_RETRY_SECONDS = 0.05
STALE_TEMP_SECONDS = 3600
_ATOMIC_TEMP_SUFFIX = re.compile(r"\.[0-9a-f]{32}\.tmp")


def _remove_stale_temps(path: Path) -> None:
    """Best-effort removal of ``.<name>.<uuid>.tmp`` files a killed writer of ``path`` left behind."""
    prefix = f".{path.name}"
    cutoff = time.time() - STALE_TEMP_SECONDS
    try:
        with os.scandir(path.parent) as entries:
            for entry in entries:
                if not entry.name.startswith(prefix) or not _ATOMIC_TEMP_SUFFIX.fullmatch(entry.name[len(prefix):]):
                    continue
                try:
                    if entry.is_file(follow_symlinks=False) and entry.stat(follow_symlinks=False).st_mtime < cutoff:
                        os.unlink(entry.path)
                except OSError:
                    continue
    except OSError:
        return


def _open_owner_only(name: str, flags: int) -> int:
    return os.open(name, flags, OWNER_ONLY)


def write_text_atomic(path: Path, text: str, *, owner_only: bool = False) -> None:
    """Replace ``path`` with ``text`` so a reader sees the old file or the new one, never a partial one.

    The text goes to a uniquely named temp file in the same folder (concurrent writers never
    share it), is flushed to disk, then ``os.replace``-d over ``path``; on POSIX the folder
    entry is flushed too. The replace is retried briefly because Windows refuses it while a
    reader holds ``path`` open. The temp file is removed when anything fails, and temp files
    of this ``path`` older than :data:`STALE_TEMP_SECONDS` (a killed writer's) are removed first.
    A lone surrogate, which UTF-8 cannot hold, is written as ``\\udXXX``: in JSON text that is
    the escape that reads back as the same character. ``owner_only``: no other account can read the
    file (POSIX mode 0600; Windows keeps the folder's access list).
    """
    _remove_stale_temps(path)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        opener = _open_owner_only if owner_only else None
        with open(temporary, "x", encoding="utf-8", errors="backslashreplace", opener=opener) as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        replace_path(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    _flush_folder_entry(path)


def replace_path(temporary: Path, path: Path) -> None:
    """``os.replace`` for a file or a finished folder, tried again while another program holds it open."""
    for attempt in range(REPLACE_ATTEMPTS):
        try:
            os.replace(temporary, path)
            return
        except PermissionError:
            if attempt == REPLACE_ATTEMPTS - 1:
                raise
            time.sleep(REPLACE_RETRY_SECONDS)


def _flush_folder_entry(path: Path) -> None:
    # WHY: Windows cannot open a folder for fsync; on POSIX the rename of the evidence record is durable only after its folder entry is flushed.
    if os.name != "nt":
        try:
            folder = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)
        except OSError as exc:
            # WHY: some mounts (FUSE, vboxsf, WSL) refuse a folder fsync with EINVAL after the evidence record was already replaced; the write itself succeeded.
            LOGGER.warning("folder fsync failed after writing %s: %s", path, exc)


_STAGE_NAME = re.compile(r"\.[0-9a-f]{12}\.part")
_STAGE_LOCK_NAME = ".lock"


@contextmanager
def staged_files(targets: Sequence[Path], *, metadata_from: Mapping[Path, Path] | None = None) -> Iterator[list[Path]]:
    """Paths to write the files of one deliverable to; they replace ``targets`` (on one volume) when the block ends.

    The previous files stay, or are put back, when the block raises or one of them cannot be replaced (Windows
    refuses that while a program holds the file open), so the files always belong together. ``targets`` are replaced
    in their order: the hash list of the others comes last. Folders a killed process left behind are removed first.
    """
    parent = targets[0].parent
    _remove_stale_stages(parent)
    folder = parent / f".{uuid.uuid4().hex[:12]}.part"
    folder.mkdir(parents=True)
    lock = _lock_stage(folder)
    readonly: dict[Path, Path] = {}
    try:
        parents = {path.parent: path for path in targets}
        staged = [folder / (target.name if len(parents) == 1 else f"output-{number}") for number, target in enumerate(targets)]
        yield staged
        for path, target in zip(staged, targets, strict=True):
            with path.open("rb+") as handle:
                os.fsync(handle.fileno())
            if metadata_from and target in metadata_from:
                # The original may be read-only. Finish the writable flush before copying its permissions.
                shutil.copystat(metadata_from[target], path)
                if not path.stat().st_mode & stat.S_IWRITE:
                    readonly[target] = path
        _replace_together(staged, targets, folder, readonly)
        for target in parents.values():
            _flush_folder_entry(target)
    finally:
        # An unpublished read-only copy also prevents Windows from removing the stage.
        for path in readonly.values():
            with suppress(OSError):
                path.chmod(stat.S_IREAD | stat.S_IWRITE)
        if lock is not None:
            os.close(lock)  # WHY: Windows does not delete an open file, and the unfinished evidence report must go.
        shutil.rmtree(folder, ignore_errors=True)


def _replace_together(staged: Sequence[Path], targets: Sequence[Path], folder: Path, readonly: Mapping[Path, Path]) -> None:
    previous = [_keep_aside(target, folder / f"previous-{number}") for number, target in enumerate(targets)]
    replaced: list[tuple[Path, Path | None]] = []
    try:
        for path, target, kept in zip(staged, targets, previous, strict=True):
            replace_path(path, target)
            replaced.append((target, kept))
    except BaseException:
        for target, kept in reversed(replaced):
            try:
                if target in readonly:
                    # Windows refuses to delete or replace the new read-only copy. Never chmod the backup.
                    target.chmod(stat.S_IREAD | stat.S_IWRITE)
                if kept is None:
                    target.unlink()
                else:
                    replace_path(kept, target)
            except OSError as exc:
                LOGGER.error("the previous %s could not be put back: %s", target, exc)
        raise


def _keep_aside(path: Path, kept: Path) -> Path | None:
    """``kept`` as a second name of the file at ``path``, a copy where there are no hard links; ``None`` without a file."""
    if not os.path.lexists(path):
        return None
    if os.name == "nt" and not path.is_symlink() and not path.stat().st_mode & stat.S_IWRITE:
        # Windows cannot replace this target or remove a hard-linked backup of it.
        raise PermissionError(errno.EACCES, "read-only output", str(path))
    try:
        if path.is_symlink():
            raise OSError(errno.ENOTSUP, "a link is copied as a link")
        os.link(path, kept)
    except OSError:
        shutil.copy2(path, kept, follow_symlinks=False)
    return kept


def _lock_stage(folder: Path) -> int | None:
    try:
        return try_lock_file(folder / _STAGE_LOCK_NAME)
    except OSError:
        return None  # WHY: some network mounts have no locks; the evidence report is written there without one.


def _remove_stale_stages(parent: Path) -> None:
    """Best-effort removal of the folders of killed :func:`staged_files` calls: old ones nobody holds the lock of."""
    cutoff = time.time() - STALE_TEMP_SECONDS
    try:
        with os.scandir(parent) as entries:
            stages = [
                Path(entry.path)
                for entry in entries
                if _STAGE_NAME.fullmatch(entry.name)
                and entry.is_dir(follow_symlinks=False)
                and entry.stat(follow_symlinks=False).st_mtime < cutoff
            ]
    except OSError:
        return
    for stage in stages:
        lock = _lock_stage(stage)
        if lock is not None:
            os.close(lock)
            shutil.rmtree(stage, ignore_errors=True)


def try_lock_file(path: Path, *, mode: int = 0o600, create: bool = True) -> int | None:
    """A descriptor holding the lock on ``path`` until closed (or this process ends); ``None`` when it is held."""
    if create:
        path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_RDWR | (os.O_CREAT if create else 0), mode)
    try:
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(descriptor)
        if exc.errno in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
            return None
        raise
    return descriptor


def write_audit_record(
    audit_path: Path,
    *,
    command: str,
    options: Mapping[str, object] | None = None,
    input_root: InputRoot | Path | None = None,
    input_files: Sequence[tuple[str, Path]] | None = None,
    input_records: Sequence[Mapping[str, object]] = (),
    output_files: Sequence[tuple[str, Path]] | None = None,
    verify_outputs: Callable[[], tuple[Sequence[Mapping[str, object]], Sequence[str]]] | None = None,
    notes: Sequence[str] | None = None,
    media_hash_files: Sequence[Mapping[str, object]] | None = None,
    input_root_inventory_max_files: int | None = DEFAULT_AUDIT_ROOT_FILE_LIMIT,
    input_root_inventory_max_dirs: int | None = DEFAULT_AUDIT_ROOT_DIR_LIMIT,
) -> dict[str, object]:
    payload = {
        "command": command,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "provenance": {
            "options": dict(options or {}),
            **({"media_hash_files": media_hash_files} if media_hash_files is not None else {}),
            "input_root": (
                build_input_root_record(
                    input_root,
                    max_files=input_root_inventory_max_files,
                    max_dirs=input_root_inventory_max_dirs,
                )
                if input_root is not None
                else None
            ),
            "input_files": list(input_records) + describe_files(input_files or [], evidence=True),
            "notes": list(notes or []),
        },
        "integrity": {
            "generated_outputs": describe_files(output_files or []),
        },
    }
    if verify_outputs is not None:
        # A large output inventory can take time. Check volatile inputs and
        # their archived copies immediately before publishing the receipt;
        # what changed is recorded in the notes (the caller decides whether
        # the run fails), so a failed run still leaves its receipt.
        verified, changes = verify_outputs()
        payload["integrity"]["generated_outputs"].extend(verified)
        payload["provenance"]["notes"].extend(changes)
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(audit_path, json.dumps(payload, ensure_ascii=False, indent=2, default=json_default) + "\n")
    return payload


def keep_previous_version(paths: Sequence[Path], history_dir: Path, *, move: bool = False) -> Path | None:
    """Keep the current ``paths`` (files or folders) in a new ``history_dir/<UTC time>/`` folder.

    Called before a deliverable is regenerated so the earlier version (and its audit record,
    which names who generated it) is not silently overwritten. ``move`` renames instead of
    copying (same folder tree, so cheap). Returns the version folder, ``None`` when none of
    ``paths`` exists yet. Symlinks are kept as links, never followed.
    """
    existing = [path for path in paths if path.is_symlink() or path.exists()]
    if not existing:
        return None
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    target = history_dir / stamp
    suffix = 1
    while True:
        try:
            target.mkdir(parents=True)
            break
        except FileExistsError:
            target = history_dir / f"{stamp}-{suffix}"
            suffix += 1
    for path in existing:
        destination = target / path.name
        if move:
            os.replace(path, destination)
        elif path.is_dir() and not path.is_symlink():
            shutil.copytree(path, destination, symlinks=True)
        else:
            shutil.copy2(path, destination, follow_symlinks=False)
    return target

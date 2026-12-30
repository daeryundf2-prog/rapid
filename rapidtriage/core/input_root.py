from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Union

from .connected_volume import is_connected_volume

SUPPORTED_INPUT_ROOT_KINDS = ("folder", "mounted-image", "e01-derived", "disk-image-derived", "archive-image-derived", "live")
EWF_IMAGE_SUFFIXES = (".e01", ".ex01")
EWF_SEGMENT_SUFFIXES = tuple(f".e{index:02d}" for index in range(1, 100))
DISK_IMAGE_SUFFIXES = (
    ".dd",
    ".raw",
    ".img",
    ".001",
    ".000",
    ".0000",
    ".0001",
    ".00001",
    ".ima",
    ".vhd",
    ".vhdx",
    ".vmdk",
    ".vdi",
    ".xva",
    ".qcow",
    ".qcow2",
)
ARCHIVE_IMAGE_SUFFIXES = (".iso", ".dmg", ".wim", ".swm")
PathLike = Union[Path, str]


@dataclass(frozen=True)
class InputRoot:
    source_path: str
    root_path: Path
    kind: str

    def to_dict(self) -> dict[str, object]:
        return {
            "source_path": self.source_path,
            "root_path": str(self.root_path),
            "kind": self.kind,
        }


class InputRootError(ValueError):
    """Raised when an input root cannot be resolved."""


def resolve_input_root(root: InputRoot | PathLike, *, kind: str | None = None) -> InputRoot:
    if isinstance(root, InputRoot):
        if kind is not None and kind != root.kind:
            return InputRoot(source_path=root.source_path, root_path=root.root_path, kind=normalize_input_root_kind(kind))
        return root

    root_path = Path(root).expanduser().resolve()
    normalized_kind = normalize_input_root_kind(kind) if kind else detect_input_root_kind(root_path)
    return InputRoot(source_path=str(root), root_path=root_path, kind=normalized_kind)


def derive_child_input_root(parent: InputRoot | PathLike, root_path: PathLike) -> InputRoot:
    parent_root = resolve_input_root(parent)
    path = Path(root_path).expanduser().resolve()
    return InputRoot(source_path=parent_root.source_path, root_path=path, kind=parent_root.kind)


def normalize_input_root_kind(kind: str) -> str:
    normalized = kind.strip().lower()
    if normalized not in SUPPORTED_INPUT_ROOT_KINDS:
        supported = ", ".join(SUPPORTED_INPUT_ROOT_KINDS)
        raise InputRootError(f"unsupported input root kind: {kind} (supported: {supported})")
    return normalized


def detect_input_root_kind(root_path: Path) -> str:
    name = root_path.name.lower()
    suffix = root_path.suffix.lower()
    if root_path == Path("/") or (
        os.name == "nt" and root_path.drive and Path(root_path.anchor) == root_path
    ):
        return "live"
    # WHY: evidence: a folder of a case can be named media or mnt too, and the times of a copy in it are not those of the evidence.
    if not _MOUNT_DIR_NAMES.isdisjoint(part.lower() for part in root_path.parts[1:]) and is_connected_volume(root_path):
        return "mounted-image"
    if suffix in EWF_IMAGE_SUFFIXES or name.endswith(EWF_SEGMENT_SUFFIXES):
        return "e01-derived"
    if suffix in DISK_IMAGE_SUFFIXES:
        return "disk-image-derived"
    if suffix in ARCHIVE_IMAGE_SUFFIXES:
        return "archive-image-derived"
    return "folder"


_MOUNT_DIR_NAMES = frozenset({"volumes", "mnt", "media", "mounts"})

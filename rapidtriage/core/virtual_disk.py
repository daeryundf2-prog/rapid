from __future__ import annotations

import json
import shutil
import struct
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .disk_image import (
    DiskImageExtractionError,
    DiskImageExtractionResult,
    claim_raw_extraction_folder,
    extract_raw_image_to_directory,
    missing_raw_image_tools,
)
from .e01 import (
    collect_tool_preflight,
    command_record,
    default_runner,
    describe_source_integrity,
    run_sized_command,
)
from .e01.contract import CommandRunner, ToolResolver
from .extraction_failures import default_stream_runner
from .failures import missing_tools_error
from .virtual_disk_references import disk_references

VIRTUAL_DISK_SUFFIXES = (".vhd", ".vhdx", ".vmdk", ".vdi", ".xva", ".qcow", ".qcow2")
QEMU_CONVERTIBLE_SUFFIXES = (".vhd", ".vhdx", ".vmdk", ".vdi", ".qcow", ".qcow2")
VIRTUAL_DISK_REQUIRED_TOOLS = ("qemu-img", "mmls", "tsk_recover")


class VirtualDiskExtractionError(RuntimeError):
    """Raised when a virtual disk cannot be converted and recovered."""


@dataclass(frozen=True)
class VirtualDiskExtractionResult:
    source_path: Path
    stage_dir: Path
    converted_raw_path: Path
    raw_result: DiskImageExtractionResult
    conversion_tool: str
    source_integrity: dict[str, object] = field(default_factory=dict)
    converted_raw_integrity: dict[str, object] = field(default_factory=dict)
    tool_preflight: tuple[dict[str, object], ...] = ()
    command_history: tuple[dict[str, object], ...] = ()
    warnings: tuple[str, ...] = ()
    virtual_disk_chain_profile: dict[str, object] = field(default_factory=dict)
    qemu_img_info_profile: dict[str, object] = field(default_factory=dict)

    @property
    def extract_dir(self) -> Path:
        return self.raw_result.extract_dir

    def to_dict(self) -> dict[str, object]:
        return {
            "command": "virtual-disk-extract",
            "source_path": str(self.source_path),
            "stage_dir": str(self.stage_dir),
            "converted_raw_path": str(self.converted_raw_path),
            "extract_dir": str(self.extract_dir),
            "conversion_tool": self.conversion_tool,
            "raw_extraction": self.raw_result.to_dict(),
            "tools": list(VIRTUAL_DISK_REQUIRED_TOOLS),
            "source_integrity": self.source_integrity,
            "converted_raw_integrity": self.converted_raw_integrity,
            "tool_preflight": list(self.tool_preflight),
            "command_history": list(self.command_history),
            "warnings": list(self.warnings),
            "virtual_disk_chain_profile": self.virtual_disk_chain_profile,
            "qemu_img_info_profile": self.qemu_img_info_profile,
            "safety": {
                "read_only_source": True,
                "writes_to_stage_dir_only": True,
                "conversion_output": str(self.converted_raw_path),
            },
        }


def is_virtual_disk_path(path: Path) -> bool:
    return path.suffix.lower() in VIRTUAL_DISK_SUFFIXES


def can_convert_virtual_disk_suffix(suffix: str) -> bool:
    return suffix.lower() in QEMU_CONVERTIBLE_SUFFIXES


VHD_DISK_TYPES = {2: "fixed", 3: "dynamic", 4: "differencing"}


def vhd_type_and_parent(source_path: Path) -> tuple[str, str]:
    """Disk type and parent file name of a VHD, from its footer or the footer copy at its start."""
    try:
        with source_path.open("rb") as handle:
            size = handle.seek(0, 2)
            for offset in (size - 512, 0):
                handle.seek(max(offset, 0))
                footer = handle.read(512)
                if len(footer) == 512 and footer[:8] == b"conectix":
                    break
            else:
                return "unknown", ""
            kind = VHD_DISK_TYPES.get(int.from_bytes(footer[60:64], "big"), "unknown")
            if kind != "differencing":
                return kind, ""
            handle.seek(int.from_bytes(footer[16:24], "big"))
            header = handle.read(1024)
    except (OSError, OverflowError):
        return "unknown", ""
    name = header[64:576].decode("utf-16-be", errors="replace") if header[:8] == b"cxsparse" else ""
    return kind, name.split("\0", 1)[0]


_VHDX_METADATA_REGION = uuid.UUID("8b7ca206-4790-4b9a-b8fe-575f050f886e").bytes_le
_VHDX_FILE_PARAMETERS = uuid.UUID("caa16737-fa36-4d43-b3b6-33f0aa44e76b").bytes_le
_VHDX_PARENT_LOCATOR = uuid.UUID("a8d35f2d-b30b-454d-abf7-d3d84834ab0c").bytes_le
_VHDX_REGION_TABLES = (0x30000, 0x40000)
_VHDX_TABLE_BYTES = 0x10000
_VHDX_MAX_ITEM_BYTES = 1 << 20
_VHDX_PARENT_PATHS = ("absolute_win32_path", "relative_path", "volume_path")


def _vhdx_rows(table: bytes, first: int, count: int) -> dict[bytes, tuple[int, ...]]:
    """GUID -> the numbers behind it, of the 32-byte rows of a region or metadata table."""
    layout = "<QI" if first == 16 else "<II"
    last = min(first + 32 * count, len(table) - 31)
    return {table[at : at + 16]: struct.unpack_from(layout, table, at + 16) for at in range(first, last, 32)}


def vhdx_type_and_parent(source_path: Path) -> tuple[str, str]:
    """Disk type and parent path of a VHDX, from its file parameters and parent locator ([MS-VHDX] 2.6.2)."""

    def read(offset: int, size: int) -> bytes:
        handle.seek(offset)
        return handle.read(size)

    try:
        with source_path.open("rb") as handle:
            if read(0, 8) != b"vhdxfile":
                return "unknown", ""
            regions = (read(offset, _VHDX_TABLE_BYTES) for offset in _VHDX_REGION_TABLES)
            table = next((data for data in regions if data[:4] == b"regi" and len(data) == _VHDX_TABLE_BYTES), None)
            region = _vhdx_rows(table, 16, int.from_bytes(table[8:12], "little")).get(_VHDX_METADATA_REGION) if table else None
            if region is None:
                return "unknown", ""
            metadata = read(region[0], _VHDX_TABLE_BYTES)
            items = _vhdx_rows(metadata, 32, int.from_bytes(metadata[10:12], "little")) if metadata[:8] == b"metadata" else {}
            if _VHDX_FILE_PARAMETERS not in items:
                return "unknown", ""
            flags = int.from_bytes(read(region[0] + items[_VHDX_FILE_PARAMETERS][0] + 4, 4), "little")
            if not flags & 2:
                return ("fixed" if flags & 1 else "dynamic"), ""
            offset, length = items.get(_VHDX_PARENT_LOCATOR, (0, 0))
            locator = read(region[0] + offset, min(length, _VHDX_MAX_ITEM_BYTES)) if offset else b""
    except (OSError, OverflowError):
        return "unknown", ""
    paths: dict[str, str] = {}
    for at in range(20, min(20 + 12 * int.from_bytes(locator[18:20], "little"), len(locator) - 11), 12):
        key, value, key_length, value_length = struct.unpack_from("<IIHH", locator, at)
        name = locator[key : key + key_length].decode("utf-16-le", "replace")
        paths[name] = locator[value : value + value_length].decode("utf-16-le", "replace")
    return "differencing", next((paths[name] for name in _VHDX_PARENT_PATHS if paths.get(name)), "")


def build_virtual_disk_chain_profile(source_path: Path) -> dict[str, object]:
    suffix = source_path.suffix.lower()
    name = source_path.name.lower()
    snapshot_tokens = ("snapshot", "delta", "differencing", "-00000", "-s0", ".avhd", ".avhdx")
    suspected_snapshot = any(token in name for token in snapshot_tokens)
    warnings: list[str] = []
    vhd_fields: dict[str, object] = {}
    if suffix in {".vhd", ".vhdx"}:
        kind, parent = vhd_type_and_parent(source_path) if suffix == ".vhd" else vhdx_type_and_parent(source_path)
        vhd_fields = {"vhd_disk_type": kind, "vhd_parent_name": parent}
        if kind == "differencing":
            # WHY: VHD specification: a sector whose bitmap bit is 0 is only in the parent; one file alone lacks it.
            suspected_snapshot = True
            warnings.append(
                f"This {suffix[1:].upper()} is a differencing disk; its parent {parent or '(name unreadable)'} holds the unchanged "
                "sectors, which a conversion of this file alone cannot give. Merge the chain first."
            )
    if any(token in name for token in snapshot_tokens):
        warnings.append("Virtual disk name suggests a snapshot/differencing member; parent chain validation is required.")
    if suffix == ".xva":
        warnings.append("XVA direct extraction is not implemented; export metadata and produced disks must be preserved.")
    elif suffix in {".vmdk", ".vhdx", ".qcow", ".qcow2"}:
        warnings.append("Parent/snapshot chain metadata is not natively resolved; validate qemu-img info and acquisition notes.")
    return {
        "profile_version": "virtual-disk-chain-v1",
        "source_path": str(source_path.resolve()),
        "detected_format": suffix.lstrip(".") or "virtual-disk",
        "qemu_convertible": can_convert_virtual_disk_suffix(suffix),
        "suspected_snapshot_or_differencing_member": suspected_snapshot,
        **vhd_fields,
        "chain_validation_status": "review-required" if warnings else "not-detected",
        "parent_chain_resolution": "not-implemented",
        "hypervisor_metadata_decode": "not-implemented",
        "warnings": warnings,
        "recommended_validation": [
            "Capture qemu-img info output and compare virtual size, backing file, and format-specific metadata.",
            "Preserve hypervisor/export logs when snapshots, differencing disks, or converted raw output are used.",
        ],
    }


def build_qemu_img_info_profile(result: subprocess.CompletedProcess[str]) -> dict[str, object]:
    stdout = result.stdout.strip()
    stderr = result.stderr.strip()
    parsed: dict[str, object] = {}
    parse_status = "empty-output"
    if stdout:
        try:
            candidate = json.loads(stdout)
            if isinstance(candidate, dict):
                parsed = candidate
                parse_status = "json-parsed"
            else:
                parse_status = "json-non-object"
        except json.JSONDecodeError:
            parse_status = "text-output"
            for line in stdout.splitlines():
                if ":" not in line:
                    continue
                key, value = line.split(":", 1)
                parsed[key.strip().lower().replace(" ", "_")] = value.strip()
    return {
        "profile_version": "qemu-img-info-profile-v1",
        "command_status": "ok" if result.returncode == 0 else "failed",
        "parse_status": parse_status,
        "returncode": result.returncode,
        "format": parsed.get("format") or parsed.get("file_format") or "",
        "virtual_size": parsed.get("virtual-size") or parsed.get("virtual_size") or "",
        "actual_size": parsed.get("actual-size") or parsed.get("disk_size") or "",
        "backing_filename": parsed.get("backing-filename") or parsed.get("backing_file") or "",
        "backing_filename_present": bool(parsed.get("backing-filename") or parsed.get("backing_file")),
        "parsed": parsed,
        "stderr_preview": stderr[:500],
    }


def missing_virtual_disk_tools(
    suffix: str,
    *,
    tool_resolver: ToolResolver = shutil.which,
) -> list[str]:
    if not can_convert_virtual_disk_suffix(suffix):
        return ["XVA export/mount tooling"]
    missing = []
    if tool_resolver("qemu-img") is None:
        missing.append("qemu-img")
    missing.extend(missing_raw_image_tools(tool_resolver))
    return missing


def extract_virtual_disk_to_directory(
    image_path: Path,
    stage_dir: Path,
    *,
    runner: CommandRunner = default_runner,
    tool_resolver: ToolResolver = shutil.which,
) -> VirtualDiskExtractionResult:
    source_path = image_path.expanduser().resolve()
    if not source_path.is_file():
        raise VirtualDiskExtractionError(f"virtual disk not found: {source_path}")
    if not is_virtual_disk_path(source_path):
        raise VirtualDiskExtractionError(f"unsupported virtual disk extension: {source_path.name}")
    if not can_convert_virtual_disk_suffix(source_path.suffix):
        raise VirtualDiskExtractionError(
            "XVA direct extraction is not implemented yet; export or convert the virtual disk first and preserve the export log."
        )
    chain_profile = build_virtual_disk_chain_profile(source_path)

    missing = missing_virtual_disk_tools(source_path.suffix, tool_resolver=tool_resolver)
    tool_preflight = collect_tool_preflight(VIRTUAL_DISK_REQUIRED_TOOLS, runner=runner, tool_resolver=tool_resolver)
    if missing:
        joined = ", ".join(missing)
        error = VirtualDiskExtractionError(
            f"{source_path.suffix.upper().lstrip('.')} direct input requires external tools: {joined}. "
            "Install qemu-img and Sleuth Kit, run `rapidtriage evidence IMAGE --json` for preflight, "
            "or mount/export the virtual disk read-only first."
        )
        raise missing_tools_error(error, missing)

    stage = stage_dir.expanduser().resolve()
    # WHY: qemu-img opens every file an evidence disk names, on this PC or on a network, and puts its bytes into the result.
    references = disk_references(source_path)
    if refusal := references.refusal():
        raise VirtualDiskExtractionError(refusal)
    signed_paths = [source_path, *references.inside]
    convert_dir = stage / "converted"
    converted_raw = convert_dir / f"{source_path.stem}.raw"
    try:
        set_aside = claim_raw_extraction_folder(stage / "raw-extract", signed_paths, former_path=converted_raw)
    except DiskImageExtractionError as exc:
        raise VirtualDiskExtractionError(str(exc)) from exc
    convert_dir.mkdir(parents=True, exist_ok=True)

    info_command = ["qemu-img", "info", "--output=json", str(source_path)]
    info_result = runner(info_command)
    qemu_img_info_profile = build_qemu_img_info_profile(info_result)

    convert_command = ["qemu-img", "convert", "-O", "raw", str(source_path), str(converted_raw)]
    convert_result = run_sized_command(convert_command, source_path.stat().st_size, runner=runner)
    command_history = [
        command_record("qemu-img-info", info_command, info_result),
        command_record("qemu-img-raw-conversion", convert_command, convert_result),
    ]
    if convert_result.returncode != 0:
        detail = convert_result.stderr.strip() or convert_result.stdout.strip()
        parent_warning = f" {chain_profile['warnings'][0]}" if chain_profile.get("vhd_disk_type") == "differencing" else ""
        raise VirtualDiskExtractionError(f"qemu-img conversion failed: {detail}{parent_warning}")
    if not converted_raw.exists():
        raise VirtualDiskExtractionError(f"qemu-img did not create expected raw image: {converted_raw}")

    try:
        raw_result = extract_raw_image_to_directory(
            converted_raw,
            stage / "raw-extract",
            runner=runner,
            tool_resolver=tool_resolver,
            stream_runner=default_stream_runner if runner is default_runner else None,
            signed_paths=signed_paths,
        )
    except DiskImageExtractionError as exc:
        raise VirtualDiskExtractionError(str(exc)) from exc
    return VirtualDiskExtractionResult(
        source_path=source_path,
        stage_dir=stage,
        converted_raw_path=converted_raw,
        raw_result=raw_result,
        conversion_tool="qemu-img",
        source_integrity=describe_source_integrity(source_path),
        converted_raw_integrity=describe_source_integrity(converted_raw),
        tool_preflight=tuple(tool_preflight),
        command_history=tuple(command_history),
        virtual_disk_chain_profile=chain_profile,
        qemu_img_info_profile=qemu_img_info_profile,
        warnings=(
            *set_aside,
            *(chain_profile["warnings"] if chain_profile.get("vhd_disk_type") == "differencing" else ()),
            *([f"이 가상 디스크는 같은 증거 폴더의 다른 파일과 함께 읽었습니다: {', '.join(path.name for path in references.inside)}"] if references.inside else []),
            *(raw_result.recovered_root_manifest.get("extraction_notes_ko") or ()),
            "Virtual disk direct handling converts to raw before Sleuth Kit recovery; validate conversion logs and source chain metadata.",
        ),
    )

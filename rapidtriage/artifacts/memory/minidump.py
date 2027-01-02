"""Windows minidump header, streams, modules and exception."""

from __future__ import annotations

import datetime as dt
import mmap
import struct
from collections.abc import Mapping
from pathlib import Path

from .._shared import source_view

# MINIDUMP_STREAM_TYPE (minidumpapiset.h).
MINIDUMP_STREAM_NAMES = {
    0: "Unused",
    3: "ThreadList",
    4: "ModuleList",
    5: "MemoryList",
    6: "Exception",
    7: "SystemInfo",
    8: "ThreadExList",
    9: "Memory64List",
    10: "CommentA",
    11: "CommentW",
    12: "HandleData",
    13: "FunctionTable",
    14: "UnloadedModuleList",
    15: "MiscInfo",
    16: "MemoryInfoList",
    17: "ThreadInfoList",
    18: "HandleOperationList",
    19: "Token",
    20: "JavaScriptData",
    21: "SystemMemoryInfo",
    22: "ProcessVmCounters",
    23: "IptTrace",
    24: "ThreadNames",
}
MINIDUMP_ARCHITECTURES = {0: "x86", 5: "ARM", 6: "IA64", 9: "AMD64", 12: "ARM64", 0xFFFF: "unknown"}
MINIDUMP_PRODUCT_TYPES = {1: "workstation", 2: "domain-controller", 3: "server"}
MINIDUMP_MODULE_SIZE = 108
MINIDUMP_EXCEPTION_NAMES = {
    0x80000003: "EXCEPTION_BREAKPOINT",
    0xC0000005: "EXCEPTION_ACCESS_VIOLATION",
    0xC0000008: "STATUS_INVALID_HANDLE",
    0xC000001D: "EXCEPTION_ILLEGAL_INSTRUCTION",
    0xC0000094: "EXCEPTION_INT_DIVIDE_BY_ZERO",
    0xC00000FD: "EXCEPTION_STACK_OVERFLOW",
    0xC0000374: "STATUS_HEAP_CORRUPTION",
    0xC0000409: "STATUS_STACK_BUFFER_OVERRUN",
    0xE06D7363: "CPP_EH_EXCEPTION",
    0x4000001F: "STATUS_WX86_BREAKPOINT",
}


def unix_seconds_to_iso(value: int) -> str:
    if not value:
        return ""
    try:
        return dt.datetime.fromtimestamp(int(value), tz=dt.timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return ""


def read_minidump_string(data: bytes | mmap.mmap, rva: int) -> str:
    if not rva or rva + 4 > len(data):
        return ""
    length = struct.unpack_from("<I", data, rva)[0]
    if length > 0x10000 or rva + 4 + length > len(data):
        return ""
    return bytes(data[rva + 4 : rva + 4 + length]).decode("utf-16le", errors="replace")


def fixed_file_version(ms: int, ls: int) -> str:
    return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"


def parse_minidump(path: Path) -> dict[str, object] | None:
    """Parse an MDMP header and its stream directory (no memory ranges are read)."""
    try:
        with path.open("rb") as handle:
            head = handle.read(32)
            if len(head) < 32 or head[:4] != b"MDMP":
                return None
            handle.seek(0)
            with source_view(path, handle) as data:
                return parse_minidump_bytes(data)
    except (OSError, ValueError):
        return None


def parse_minidump_bytes(data: bytes | mmap.mmap) -> dict[str, object]:
    """The header, stream directory and known streams of an MDMP of at least 32 bytes.

    A stream that lies past the end of ``data`` is named in ``unreadable_streams``; the rest is kept. A stream read in
    part is named there too, with ``available_bytes`` (or ``read_count``/``stated_count`` of a module list)."""
    _signature, version, stream_count, directory_rva, _checksum, time_date_stamp, flags = struct.unpack_from(
        "<4sIIIIIQ", data, 0
    )
    streams: dict[int, tuple[int, int]] = {}
    directory: list[dict[str, object]] = []
    for index in range(min(stream_count, 4096)):
        position = directory_rva + index * 12
        if position + 12 > len(data):
            break
        stream_type, size, rva = struct.unpack_from("<III", data, position)
        if stream_type == 0:
            continue
        streams.setdefault(stream_type, (size, rva))
        directory.append({"type": stream_type, "name": MINIDUMP_STREAM_NAMES.get(stream_type, str(stream_type)), "size": size})
    result: dict[str, object] = {
        "status": "parsed",
        "signature": "MDMP",
        "version": version & 0xFFFF,
        "implementation_version": version >> 16,
        "flags": f"0x{flags:x}",
        "time_date_stamp": time_date_stamp,
        "dump_time": unix_seconds_to_iso(time_date_stamp),
        "dump_time_label": "minidump-written (UTC)",
        "stream_count": stream_count,
        "streams": directory,
    }
    unreadable: list[dict[str, object]] = []
    # WHY: evidence coverage: in a truncated copy a stream can point past the end of the file; the header and the
    # streams that are present stay readable, so only that stream is lost and it is named.
    for stream_type, key, parse in (
        (7, "system_info", lambda size, rva: parse_minidump_system_info(data, rva)),
        (15, "misc_info", lambda size, rva: parse_minidump_misc_info(data, size, rva)),
        (6, "exception", lambda size, rva: parse_minidump_exception(data, rva)),
        (4, "modules", lambda size, rva: parse_minidump_modules(data, rva)),
    ):
        if stream_type not in streams:
            continue
        size, rva = streams[stream_type]
        entry: dict[str, object] = {"type": stream_type, "name": MINIDUMP_STREAM_NAMES[stream_type], "rva": rva, "size": size}
        try:
            result[key] = parse(size, rva)
        except struct.error:
            unreadable.append(entry)
            continue
        stated_count = struct.unpack_from("<I", data, rva)[0] if key == "modules" else 0
        if key == "modules" and stated_count > len(result[key]):
            # WHY: evidence coverage: a module list cut by the end of the file keeps the modules read; the others
            # are not absent from the process, so how many were read of how many is stated.
            unreadable.append({**entry, "read_count": len(result[key]), "stated_count": stated_count})
        elif rva + size > len(data):
            unreadable.append({**entry, "available_bytes": max(0, len(data) - rva)})
    if "modules" in result:
        result["module_count"] = len(result["modules"])
        result["module_timestamp_note"] = (
            "모듈 TimeDateStamp는 PE 링크 시각이며, Windows 10 이후 재현 가능 빌드에서는 해시 값이라 실제 시각이 아닐 수 있습니다."
        )
    if unreadable:
        result["unreadable_streams"] = unreadable
    return result


def parse_minidump_system_info(data: bytes | mmap.mmap, rva: int) -> dict[str, object]:
    architecture, level, revision, processors, product_type = struct.unpack_from("<HHHBB", data, rva)
    major, minor, build, platform_id, csd_rva = struct.unpack_from("<IIIII", data, rva + 8)
    return {
        "processor_architecture": MINIDUMP_ARCHITECTURES.get(architecture, str(architecture)),
        "processor_level": level,
        "processor_revision": revision,
        "processor_count": processors,
        "product_type": MINIDUMP_PRODUCT_TYPES.get(product_type, str(product_type)),
        "os_version": f"{major}.{minor}.{build}",
        "os_build": build,
        "platform_id": platform_id,
        "service_pack": read_minidump_string(data, csd_rva),
    }


def parse_minidump_misc_info(data: bytes | mmap.mmap, size: int, rva: int) -> dict[str, object]:
    if size < 24 or rva + 24 > len(data):
        # WHY: the process ID and creation timestamp are lost; raised so that the stream is named as unreadable.
        raise struct.error(f"MiscInfo stream of {size} bytes at {rva} is not in the {len(data)}-byte dump")
    _size, flags, pid, create_time, user_time, kernel_time = struct.unpack_from("<IIIIII", data, rva)
    info: dict[str, object] = {"flags": f"0x{flags:x}"}
    if flags & 0x1:
        info["process_id"] = pid
    if flags & 0x2:
        info["process_create_time"] = unix_seconds_to_iso(create_time)
        info["process_user_time_seconds"] = user_time
        info["process_kernel_time_seconds"] = kernel_time
    # MINIDUMP_MISC_INFO_3: TimeZoneId (u32) at 0x38 then TIME_ZONE_INFORMATION (Bias i32 first).
    if flags & 0x40 and size >= 232 and rva + 0x40 <= len(data):
        info["time_zone_id"] = struct.unpack_from("<I", data, rva + 0x38)[0]
        info["time_zone_bias_minutes"] = struct.unpack_from("<i", data, rva + 0x3C)[0]
        info["time_zone_standard_name"] = (
            bytes(data[rva + 0x40 : rva + 0x80]).decode("utf-16le", errors="replace").split("\0", 1)[0]
        )
    # MINIDUMP_MISC_INFO_4: BuildString WCHAR[260] at 0xE8.
    if flags & 0x100 and size >= 0xE8 + 520 and rva + 0xE8 + 520 <= len(data):
        info["build_string"] = bytes(data[rva + 0xE8 : rva + 0xE8 + 520]).decode("utf-16le", errors="replace").split("\0", 1)[0]
    return info


def parse_minidump_exception(data: bytes | mmap.mmap, rva: int) -> dict[str, object]:
    thread_id = struct.unpack_from("<I", data, rva)[0]
    code, exception_flags, _record, address, parameter_count = struct.unpack_from("<IIQQI", data, rva + 8)
    return {
        "thread_id": thread_id,
        "exception_code": f"0x{code:08x}",
        "exception_name": MINIDUMP_EXCEPTION_NAMES.get(code, ""),
        "exception_flags": f"0x{exception_flags:x}",
        "exception_address": f"0x{address:x}",
        "parameter_count": parameter_count,
    }


def parse_minidump_modules(data: bytes | mmap.mmap, rva: int) -> list[dict[str, object]]:
    count = struct.unpack_from("<I", data, rva)[0]
    modules: list[dict[str, object]] = []
    for index in range(min(count, 65536)):
        position = rva + 4 + index * MINIDUMP_MODULE_SIZE
        if position + MINIDUMP_MODULE_SIZE > len(data):
            break
        base, image_size, checksum, timestamp, name_rva = struct.unpack_from("<QIIII", data, position)
        fixed = struct.unpack_from("<13I", data, position + 24)
        module: dict[str, object] = {
            "name": read_minidump_string(data, name_rva),
            "base_address": f"0x{base:x}",
            "image_size": image_size,
            "checksum": f"0x{checksum:08x}",
            "timestamp": timestamp,
            "timestamp_iso": unix_seconds_to_iso(timestamp),
        }
        if fixed[0] == 0xFEEF04BD:
            module["file_version"] = fixed_file_version(fixed[2], fixed[3])
            module["product_version"] = fixed_file_version(fixed[4], fixed[5])
        modules.append(module)
    return modules


def minidump_top_level_fields(minidump: Mapping[str, object] | None) -> dict[str, object]:
    if not minidump or minidump.get("status") != "parsed":
        return {}
    fields: dict[str, object] = {
        "timestamp": minidump.get("dump_time", ""),
        "timestamp_label": "minidump-written",
        "dump_time": minidump.get("dump_time", ""),
    }
    misc = minidump.get("misc_info") if isinstance(minidump.get("misc_info"), Mapping) else {}
    system = minidump.get("system_info") if isinstance(minidump.get("system_info"), Mapping) else {}
    exception = minidump.get("exception") if isinstance(minidump.get("exception"), Mapping) else {}
    modules = minidump.get("modules") if isinstance(minidump.get("modules"), list) else []
    if misc.get("process_id") is not None:
        fields["pid"] = misc["process_id"]
    if misc.get("process_create_time"):
        fields["process_create_time"] = misc["process_create_time"]
    if system:
        fields["processor_architecture"] = system.get("processor_architecture", "")
        fields["os_version"] = system.get("os_version", "")
    if exception:
        fields["exception_code"] = exception.get("exception_code", "")
        fields["exception_name"] = exception.get("exception_name", "")
        fields["exception_address"] = exception.get("exception_address", "")
        fields["exception_thread_id"] = exception.get("thread_id", "")
    if modules:
        main_module = str(modules[0].get("name") or "")
        fields["process_image_path"] = main_module
        fields["process_name"] = main_module.replace("/", "\\").rsplit("\\", 1)[-1]
        fields["module_count"] = len(modules)
    return fields

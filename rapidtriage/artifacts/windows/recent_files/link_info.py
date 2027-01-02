"""MS-SHLLINK LinkInfo decoding: volume, network link and full target path."""

from __future__ import annotations

from .constants import LNK_HEADER_SIZE
from .values import read_c_string, read_u16, read_u32


def _path_string(
    block: bytes, offset: int, header_size: int, encoding: str, invalid: list[int], offsets: tuple[int, ...],
    *, unicode_alternative: str = "",
) -> str:
    if not offset:
        return unicode_alternative
    if header_size <= offset < len(block):
        try:
            # A missing terminator must not let the next field finish this string.
            limit = min((start for start in offsets if start > offset), default=len(block))
            value = read_c_string(block, offset, encoding, strict=True, limit=limit)
            return unicode_alternative or value
        except UnicodeDecodeError:
            # The writer's ANSI code page may be unavailable on the reading host.
            if unicode_alternative:
                return unicode_alternative
        except ValueError:
            pass
    invalid.append(offset)
    return ""


def parse_lnk_link_info(data: bytes, link_flags: int) -> dict[str, object]:
    """MS-SHLLINK 2.3 LinkInfo: VolumeID, LocalBasePath, network link, suffix."""
    if not (link_flags & 0x00000002):
        return {}
    offset = LNK_HEADER_SIZE
    if link_flags & 0x00000001:
        offset += 2 + read_u16(data, offset)
    size = read_u32(data, offset)
    if size < 0x1C or offset + size > len(data):
        return {"parse_status": "invalid-link-info", "offset": offset, "size": size}
    block = data[offset : offset + size]
    header_size = read_u32(block, 4)
    if header_size != 0x1C and not 0x24 <= header_size <= size:
        return {"parse_status": "invalid-link-info", "offset": offset, "size": size, "header_size": header_size}
    link_info_flags = read_u32(block, 8)
    volume_id_offset = read_u32(block, 12)
    local_base_path_offset = read_u32(block, 16)
    network_link_offset = read_u32(block, 20)
    common_path_suffix_offset = read_u32(block, 24)
    has_volume = bool(link_info_flags & 0x1)
    has_network = bool(link_info_flags & 0x2)
    unicode_base_offset = read_u32(block, 28) if header_size >= 0x24 else 0
    unicode_suffix_offset = read_u32(block, 32) if header_size >= 0x24 else 0
    offsets = (common_path_suffix_offset, unicode_suffix_offset)
    if has_volume:
        offsets += (volume_id_offset, local_base_path_offset, unicode_base_offset)
    if has_network:
        offsets += (network_link_offset,)
    invalid: list[int] = []
    unicode_base = _path_string(block, unicode_base_offset, header_size, "utf-16le", invalid, offsets) if has_volume else ""
    unicode_suffix = _path_string(block, unicode_suffix_offset, header_size, "utf-16le", invalid, offsets)
    result: dict[str, object] = {
        "parse_status": "parsed",
        "offset": offset,
        "size": size,
        "header_size": header_size,
        "link_info_flags": link_info_flags,
        "has_volume_id_and_local_base_path": has_volume,
        "has_common_network_relative_link": has_network,
        "local_base_path_offset": local_base_path_offset,
        "common_path_suffix_offset": common_path_suffix_offset,
        "local_base_path": _path_string(
            block, local_base_path_offset, header_size, "lnk-ansi", invalid, offsets, unicode_alternative=unicode_base
        ) if has_volume else "",
        "common_path_suffix": _path_string(
            block, common_path_suffix_offset, header_size, "lnk-ansi", invalid, offsets, unicode_alternative=unicode_suffix
        ),
    }
    if has_volume and volume_id_offset:
        result.update(parse_lnk_volume_id(block, volume_id_offset))
    if header_size >= 0x24:
        result["local_base_path_unicode_offset"] = unicode_base_offset
        result["common_path_suffix_unicode_offset"] = unicode_suffix_offset
        result["local_base_path_unicode"] = unicode_base
        result["common_path_suffix_unicode"] = unicode_suffix
    if has_network and network_link_offset >= header_size:
        result.update(parse_lnk_network_link(block, network_link_offset))
    if invalid or ((has_volume or has_network) and not (result["local_base_path"] or result.get("net_name"))):
        result["parse_status"] = "invalid-link-info-path"
        if invalid:
            result["invalid_path_offsets"] = invalid
        return result
    # MS-SHLLINK: the target's full path is LocalBasePath + CommonPathSuffix,
    # or NetName (\\server\share) + "\" + CommonPathSuffix for network links.
    # Writers that already embed the complete path are handled by the component check.
    local_base = str(result["local_base_path"])
    suffix = str(result["common_path_suffix"])
    if local_base:
        result["full_path"] = join_lnk_base_suffix(local_base, suffix)
        result["full_path_source"] = "local-base-path+common-path-suffix"
    elif result.get("net_name"):
        result["full_path"] = join_lnk_base_suffix(str(result["net_name"]), suffix)
        result["full_path_source"] = "net-name+common-path-suffix"
    else:
        result["full_path"] = suffix
        result["full_path_source"] = "common-path-suffix-only" if suffix else ""
    return result


def parse_lnk_volume_id(block: bytes, offset: int) -> dict[str, object]:
    size = read_u32(block, offset)
    if size < 0x10 or offset + size > len(block):
        return {"volume_id_parse_status": "invalid-volume-id"}
    volume = block[offset : offset + size]
    drive_type = read_u32(volume, 4)
    serial = read_u32(volume, 8)
    label_offset = read_u32(volume, 12)
    if label_offset == 0x14:
        label = read_c_string(volume, read_u32(volume, 16), "utf-16le")
        label_encoding = "utf-16le"
    else:
        label = read_c_string(volume, label_offset, "lnk-ansi") if label_offset else ""
        label_encoding = "ansi"
    return {
        "volume_id_parse_status": "parsed",
        "drive_type": drive_type,
        "drive_type_name": LNK_DRIVE_TYPES.get(drive_type, f"unknown-{drive_type}"),
        "volume_serial_number": f"{serial:08X}",
        "volume_label": label,
        "volume_label_encoding": label_encoding,
    }


def parse_lnk_network_link(block: bytes, offset: int) -> dict[str, object]:
    size = read_u32(block, offset)
    if size < 0x14 or offset + size > len(block):
        return {"network_link_parse_status": "invalid-common-network-relative-link"}
    link = block[offset : offset + size]
    flags = read_u32(link, 4)
    net_name_offset = read_u32(link, 8)
    device_name_offset = read_u32(link, 12)
    provider_type = read_u32(link, 16)
    invalid: list[int] = []
    header_size = 0x1C if net_name_offset > 0x14 else 0x14
    unicode_net = read_u32(link, 20) if header_size == 0x1C else 0
    unicode_device = read_u32(link, 24) if header_size == 0x1C else 0
    offsets = (net_name_offset, unicode_net)
    if flags & 0x1:
        offsets += (device_name_offset, unicode_device)
    unicode_name = _path_string(link, unicode_net, header_size, "utf-16le", invalid, offsets)
    net_name = _path_string(link, net_name_offset, header_size, "lnk-ansi", invalid, offsets, unicode_alternative=unicode_name)
    device_name = read_c_string(link, device_name_offset, "lnk-ansi") if flags & 0x1 else ""
    if flags & 0x1 and unicode_device:
        device_name = read_c_string(link, unicode_device, "utf-16le") or device_name
    if invalid or not net_name:
        return {"network_link_parse_status": "invalid-common-network-relative-link"}
    return {
        "network_link_parse_status": "parsed",
        "network_link_flags": flags,
        "net_name": net_name,
        "device_name": device_name,
        "network_provider_type": f"0x{provider_type:08X}" if flags & 0x2 else "",
    }


LNK_DRIVE_TYPES = {
    0: "unknown",
    1: "no-root-dir",
    2: "removable",
    3: "fixed",
    4: "remote",
    5: "cdrom",
    6: "ramdisk",
}


def lnk_path_components(path: str) -> list[str]:
    return [part for part in path.replace("/", "\\").split("\\") if part]


def join_lnk_base_suffix(base: str, suffix: str) -> str:
    """Join a LinkInfo base (LocalBasePath or NetName) and CommonPathSuffix by path components.

    The suffix is treated as already embedded only when the base ends with exactly the suffix's
    components and keeps components of its own before them; a bare UNC share root
    (``\\\\server\\share``) never embeds its suffix, so ``\\\\srv\\data`` + ``data`` is
    ``\\\\srv\\data\\data``.
    """
    if not base:
        return suffix
    suffix_parts = lnk_path_components(suffix)
    if not suffix_parts:
        return base
    base_parts = lnk_path_components(base)
    share_root = base.startswith("\\\\") and len(base_parts) <= 2
    if (
        not share_root
        and not base.endswith(("\\", "/"))
        and len(base_parts) > len(suffix_parts)
        and [part.lower() for part in base_parts[-len(suffix_parts) :]] == [part.lower() for part in suffix_parts]
    ):
        return base
    return base.rstrip("\\/") + "\\" + suffix.lstrip("\\/")

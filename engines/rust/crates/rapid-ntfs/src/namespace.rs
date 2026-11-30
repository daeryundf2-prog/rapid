//! Strict names from one allocated FILE slot of a boot-sector-sized MFT stream.

use crate::bytes::{u16_at, u32_at, u64_at, utf16_strict};
use crate::mft::apply_mft_update_sequence_fixup;

pub struct FileSlot {
    pub reference: u64,
    pub base: u64,
    pub directory: bool,
    pub reparse: bool,
    pub names: Vec<(u64, String)>,
    pub last_write_ticks: Option<u64>,
    pub unnamed_size: Option<u64>,
    pub has_attribute_list: bool,
}

/// Parent and base references retain their sequence numbers. Free and all-zero slots have no
/// namespace entries. An unreadable allocated record makes a listing indeterminate.
pub fn file_slot(raw: &[u8], number: u64) -> Result<Option<FileSlot>, &'static str> {
    if raw.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    if raw.get(..4) != Some(b"FILE") {
        return Err("invalid MFT slot signature");
    }
    let flags = u16_at(raw, 0x16);
    if flags & 1 == 0 {
        return Ok(None);
    }
    let (data, fixed, _) = apply_mft_update_sequence_fixup(raw);
    if !fixed || u32_at(&data, 0x1c) != data.len() as u64 {
        return Err("invalid allocated MFT record");
    }
    if u16_at(&data, 4) >= 0x30 && u32_at(&data, 0x2c) != (number & 0xffff_ffff) {
        return Err("MFT record number mismatch");
    }
    let data = data
        .get(..u32_at(&data, 0x18) as usize)
        .ok_or("invalid used record size")?;
    let mut slot = FileSlot {
        reference: number | ((u16_at(data, 0x10) as u64) << 48),
        base: u64_at(data, 0x20),
        directory: flags & 2 != 0,
        reparse: false,
        names: Vec::new(),
        last_write_ticks: None,
        unnamed_size: None,
        has_attribute_list: false,
    };
    let mut at = u16_at(data, 0x14);
    if at < 0x2a || !at.is_multiple_of(8) {
        return Err("invalid attribute offset");
    }
    while at + 4 <= data.len() {
        let kind = u32_at(data, at);
        if kind == u32::MAX.into() {
            return Ok(Some(slot));
        }
        let len = u32_at(data, at + 4) as usize;
        if len < 24 || !len.is_multiple_of(8) || len > data.len() - at {
            return Err("invalid attribute length");
        }
        let attr = &data[at..at + len];
        at += len;
        if kind == 0x20 {
            slot.has_attribute_list = true;
        }
        if kind == 0x80 && attr[9] == 0 {
            // Only the leading extent of the unnamed stream owns its logical EOF.
            let size = match attr[8] {
                0 => {
                    let size = u32_at(attr, 0x10);
                    let start = u16_at(attr, 0x14);
                    if start < 24 || start > len || size > (len - start) as u64 {
                        return Err("invalid resident data bounds");
                    }
                    Some(size)
                }
                1 if len >= 64 && u64_at(attr, 0x10) == 0 => Some(u64_at(attr, 0x30)),
                1 if len >= 64 => None,
                _ => return Err("invalid unnamed data header"),
            };
            if let Some(size) = size {
                if size > i64::MAX as u64 || slot.unnamed_size.replace(size).is_some() {
                    return Err("invalid or duplicate unnamed stream size");
                }
            }
        }
        if kind == 0xc0 {
            slot.reparse = true;
        }
        if kind == 0x10 || kind == 0x30 {
            if attr[8] != 0 {
                return Err("unsupported nonresident namespace attribute");
            }
            let start = u16_at(attr, 0x14);
            let size = u32_at(attr, 0x10) as usize;
            let value = attr
                .get(start..)
                .and_then(|v| v.get(..size))
                .ok_or("invalid resident value")?;
            if kind == 0x10 {
                if value.len() < 36 {
                    return Err("short STANDARD_INFORMATION");
                }
                slot.last_write_ticks = Some(u64_at(value, 8));
                slot.reparse |= u32_at(value, 32) & 0x400 != 0;
            } else {
                if value.len() < 66 || value[65] > 3 {
                    return Err("invalid FILE_NAME");
                }
                if value[65] != 2 {
                    let name = value
                        .get(66..66 + usize::from(value[64]) * 2)
                        .and_then(utf16_strict)
                        .ok_or("invalid UTF-16 file name")?;
                    slot.names.push((u64_at(value, 0), name));
                }
            }
        }
    }
    Err("MFT record without end marker")
}

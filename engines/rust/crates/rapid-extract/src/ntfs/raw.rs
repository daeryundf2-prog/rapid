//! Fixed-width reads, strict UTF-16, fixups and the run-length integers of on-disk records.

use super::Res;

pub(super) fn u16_at(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

pub(super) fn u32_at(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
}

pub(super) fn u64_at(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(data[off..off + 8].try_into().unwrap())
}

/// `ntfs_name`: an NTFS name with each unpaired surrogate as `%ud800`.
///
/// WHY: NTFS stores names as unchecked UTF-16 units; refusing one name cost every other entry of
/// its folder.
pub fn utf16_name(bytes: &[u8]) -> String {
    let units = bytes.as_chunks::<2>().0;
    let mut name = String::with_capacity(units.len());
    for unit in char::decode_utf16(units.iter().map(|pair| u16::from_le_bytes(*pair))) {
        match unit {
            Ok(char) => name.push(char),
            Err(lone) => name.push_str(&format!("%u{:x}", lone.unpaired_surrogate())),
        }
    }
    name
}

/// `util.apply_fixup`.
pub fn apply_fixup(raw: &[u8]) -> Res<Vec<u8>> {
    if raw.len() < 6 {
        return Err("fixup header truncated".into());
    }
    let mut data = raw.to_vec();
    let fixup_offset = u16_at(&data, 4) as usize;
    let count = data.len() >> 9;
    if fixup_offset & 1 != 0
        || fixup_offset + (count + 1) * 2 > 512
        || count == 0
        || count * 512 > data.len()
    {
        return Err(format!("Fixup offset out of range: {fixup_offset}"));
    }
    let sample = [data[fixup_offset], data[fixup_offset + 1]];
    for i in 0..count {
        let ptr = i * 512 + 510;
        if data[ptr..ptr + 2] != sample {
            return Err("Fixup mismatch".into());
        }
        let src = fixup_offset + 2 + i * 2;
        data[ptr] = data[src];
        data[ptr + 1] = data[src + 1];
    }
    Ok(data)
}

pub(super) fn varint(buf: &[u8]) -> Res<i128> {
    let last = *buf.last().ok_or("varint of zero bytes")?;
    if buf.len() > 8 {
        return Err("varint longer than 8 bytes".into());
    }
    let mut padded = [if last & 0x80 != 0 { 0xFF } else { 0 }; 8];
    padded[..buf.len()].copy_from_slice(buf);
    Ok(i64::from_le_bytes(padded) as i128)
}

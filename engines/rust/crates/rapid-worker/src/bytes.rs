//! Bounds-checked little-endian reads (0 past the end) and byte search.

pub(crate) fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub(crate) fn read_u16_le(blob: &[u8], offset: usize) -> u16 {
    if offset + 2 > blob.len() {
        return 0;
    }
    u16::from_le_bytes([blob[offset], blob[offset + 1]])
}

pub(crate) fn read_u32_le(blob: &[u8], offset: usize) -> u32 {
    if offset + 4 > blob.len() {
        return 0;
    }
    u32::from_le_bytes([
        blob[offset],
        blob[offset + 1],
        blob[offset + 2],
        blob[offset + 3],
    ])
}

pub(crate) fn read_u64_le(blob: &[u8], offset: usize) -> u64 {
    if offset + 8 > blob.len() {
        return 0;
    }
    u64::from_le_bytes([
        blob[offset],
        blob[offset + 1],
        blob[offset + 2],
        blob[offset + 3],
        blob[offset + 4],
        blob[offset + 5],
        blob[offset + 6],
        blob[offset + 7],
    ])
}

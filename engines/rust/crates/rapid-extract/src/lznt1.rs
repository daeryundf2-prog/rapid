//! LZNT1 decompression of NTFS compression units; a damaged chunk is told, never guessed.

const COMPRESSED_MASK: u16 = 1 << 15;
/// Three bits ([MS-XCA] 2.5.1.2); every chunk has the value 3 there.
const SIGNATURE_MASK: u16 = 7 << 12;
const SIGNATURE: u16 = 3 << 12;
const SIZE_MASK: u16 = (1 << 12) - 1;

fn displacement(offset: usize) -> u32 {
    let mut value = offset;
    let mut result = 0;
    while value >= 0x10 {
        value >>= 1;
        result += 1;
    }
    result
}

/// `Err` for a damaged chunk (short header or reference, back-reference before the output start,
/// more output than a chunk has).
pub fn decompress(src: &[u8]) -> Result<Vec<u8>, String> {
    let size = src.len();
    let mut pos = 0usize;
    let mut dst: Vec<u8> = Vec::new();
    while pos < size {
        let block_offset = pos;
        let chunk_start = dst.len();
        if pos + 2 > size {
            return Err("lznt1: truncated block header".into());
        }
        let header = u16::from_le_bytes([src[pos], src[pos + 1]]);
        pos += 2;
        if header & SIGNATURE_MASK != SIGNATURE {
            break;
        }
        let hsize = (header & SIZE_MASK) as usize;
        let block_end = block_offset + hsize + 3;
        if header & COMPRESSED_MASK != 0 {
            while pos < block_end {
                let Some(&tag) = src.get(pos) else {
                    return Err("lznt1: truncated tag".into());
                };
                pos += 1;
                for bit in 0..8 {
                    if pos >= block_end {
                        break;
                    }
                    if tag & (1 << bit) != 0 {
                        if pos + 2 > size {
                            return Err("lznt1: truncated back-reference".into());
                        }
                        let pointer = u16::from_le_bytes([src[pos], src[pos + 1]]);
                        pos += 2;
                        // Python indexes DISPLACEMENT_TABLE[-1] (its last entry) at chunk start.
                        let index = (dst.len() - chunk_start).checked_sub(1).unwrap_or(8191);
                        if index >= 8192 {
                            return Err("lznt1: displacement index out of range".into());
                        }
                        let disp = displacement(index);
                        let symbol_offset = ((pointer >> (12 - disp)) as usize) + 1;
                        let symbol_length = ((pointer & (0xFFF >> disp)) as usize) + 3;
                        if symbol_offset > dst.len() {
                            return Err("lznt1: back-reference before output start".into());
                        }
                        let start = dst.len() - symbol_offset;
                        for i in 0..symbol_length {
                            let byte = dst[start + (i % symbol_offset)];
                            dst.push(byte);
                        }
                    } else {
                        if let Some(&byte) = src.get(pos) {
                            dst.push(byte);
                        }
                        pos = (pos + 1).min(size);
                    }
                }
            }
        } else {
            let end = (pos + hsize + 1).min(size);
            dst.extend_from_slice(&src[pos..end]);
            pos = end;
        }
    }
    Ok(dst)
}

/// Bytes of one stored chunk after decoding.
const CHUNK: usize = 4096;

/// Decoded bytes and the ranges of them that could not be decoded (zeros).
pub type Decoded = (Vec<u8>, Vec<(usize, usize)>);

/// `_decode_unit` of `ntfs_compressed.py`: the first `need` bytes of a compression unit. Each chunk
/// is decoded by itself, so a damaged one costs its own 4096 bytes and not what follows it.
pub fn decode_unit(stored: &[u8], need: usize) -> Decoded {
    let mut out: Vec<u8> = Vec::with_capacity(need + CHUNK);
    let mut gaps = Vec::new();
    let mut pos = 0;
    while out.len() < need {
        let Some(head) = stored.get(pos..pos + 2) else {
            break;
        };
        let header = u16::from_le_bytes([head[0], head[1]]);
        let end = pos + (header & SIZE_MASK) as usize + 3;
        let Some(chunk) = stored.get(pos..end) else {
            break;
        };
        if header & SIGNATURE_MASK != SIGNATURE {
            break;
        }
        let start = out.len();
        let mut data = decompress(chunk).unwrap_or_default();
        if data.len() > CHUNK {
            data.clear();
        }
        if data.len() < CHUNK.min(need - start) {
            gaps.push((start + data.len(), start + CHUNK));
        }
        out.extend(data);
        out.resize(start + CHUNK, 0);
        pos = end;
    }
    if out.len() < need {
        gaps.push((out.len(), need));
    }
    out.resize(need, 0);
    (out, gaps)
}

#[cfg(test)]
mod tests {
    use super::{decode_unit, decompress};

    #[test]
    fn literal_and_back_reference_chunk() {
        // "abcabcabc": three literals, then a 6-byte copy at displacement 3.
        let body = [0b0000_1000u8, b'a', b'b', b'c', 0x03, 0x20];
        let mut src = vec![];
        src.extend_from_slice(&(0xB000u16 | (body.len() as u16 + 2 - 3)).to_le_bytes());
        src.extend_from_slice(&body);
        src.extend_from_slice(&[0u8; 64]);
        assert_eq!(decompress(&src).unwrap(), b"abcabcabc");
    }

    #[test]
    fn uncompressed_chunk_and_terminator() {
        let mut src = vec![];
        src.extend_from_slice(&(0x3000u16 | (4 - 1)).to_le_bytes());
        src.extend_from_slice(b"wxyz");
        src.extend_from_slice(&[0u8; 8]);
        assert_eq!(decompress(&src).unwrap(), b"wxyz");
    }

    #[test]
    fn back_reference_before_start_fails() {
        let body = [0b0000_0001u8, 0xFF, 0x0F];
        let mut src = vec![];
        src.extend_from_slice(&(0xB000u16 | (body.len() as u16 + 2 - 3)).to_le_bytes());
        src.extend_from_slice(&body);
        assert!(decompress(&src).is_err());
    }

    #[test]
    fn a_damaged_chunk_costs_only_its_own_bytes() {
        let raw = |byte: u8| [&0x3FFFu16.to_le_bytes()[..], &[byte; 4096]].concat();
        // A back-reference before the start of the chunk.
        let broken = [0x02, 0xB0, 0b0000_0001, 0xFF, 0x0F];
        let stored = [raw(1), broken.to_vec(), raw(3), vec![0; 100]].concat();
        let (data, gaps) = decode_unit(&stored, 4 * 4096);
        assert_eq!(gaps, [(4096, 8192), (12288, 16384)]);
        assert_eq!(data[..4096], [1; 4096]);
        assert_eq!(data[4096..8192], [0; 4096]);
        assert_eq!(data[8192..12288], [3; 4096]);
        assert_eq!(data[12288..], [0; 4096]);
        // Overwritten data: the two low bits of the signature alone do not make it a chunk.
        let (data, gaps) = decode_unit(&[&[0x67, 0x7E][..], &[5; 4096]].concat(), 4096);
        assert_eq!((data, gaps), (vec![0; 4096], vec![(0, 4096)]));
        // Bytes the file does not have are no gap.
        assert_eq!(decode_unit(&raw(1), 10), (vec![1; 10], vec![]));
    }
}

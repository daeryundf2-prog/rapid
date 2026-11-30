//! Plain LZ77 ("XPRESS", COMPRESSION_FORMAT_XPRESS) decompressor, [MS-XCA] §2.3-2.4: a
//! line-for-line port of `rapidtriage/artifacts/windows/xpress_lz77.py` with the same bounds,
//! error conditions and error messages.

use crate::xpress_huffman::copy_match;

pub const MAX_OUTPUT_BYTES: i64 = 16 * 1024 * 1024;
const ENDED_EARLY: &str = "plain LZ77 stream ended early";

struct Input<'a> {
    data: &'a [u8],
    position: usize,
}

impl Input<'_> {
    fn take(&mut self, count: usize) -> Result<u64, String> {
        if self.position + count > self.data.len() {
            return Err(ENDED_EARLY.to_string());
        }
        let mut value = 0u64;
        for (shift, byte) in self.data[self.position..self.position + count]
            .iter()
            .enumerate()
        {
            value |= u64::from(*byte) << (8 * shift);
        }
        self.position += count;
        Ok(value)
    }
}

/// Decompress `data` into exactly `output_size` bytes, or the Python decoder's error message.
pub fn decompress(data: &[u8], output_size: i64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    decompress_into(data, output_size, &mut out)?;
    Ok(out)
}

/// [`decompress`] appending to `out`.
pub fn decompress_into(data: &[u8], output_size: i64, out: &mut Vec<u8>) -> Result<(), String> {
    if !(0..=MAX_OUTPUT_BYTES).contains(&output_size) {
        return Err(format!(
            "declared output size {output_size} exceeds limit {MAX_OUTPUT_BYTES}"
        ));
    }
    let output_size = output_size as usize;
    let base = out.len();
    out.reserve(output_size);
    let mut input = Input { data, position: 0 };
    let mut flags = 0u64;
    let mut flag_count = 0u32;
    let mut last_half_byte = 0usize;
    while out.len() - base < output_size {
        if flag_count == 0 {
            flags = input.take(4)?;
            flag_count = 32;
        }
        flag_count -= 1;
        if flags & (1 << flag_count) == 0 {
            out.push(input.take(1)? as u8);
            continue;
        }
        let token = input.take(2)?;
        let mut length = token & 7;
        let offset = ((token >> 3) + 1) as usize;
        if length == 7 {
            if last_half_byte == 0 {
                if input.position >= data.len() {
                    return Err(ENDED_EARLY.to_string());
                }
                length = u64::from(data[input.position] & 0x0F);
                last_half_byte = input.position;
                input.position += 1;
            } else {
                length = u64::from(data[last_half_byte] >> 4);
                last_half_byte = 0;
            }
            if length == 15 {
                length = input.take(1)?;
                if length == 255 {
                    length = input.take(2)?;
                    if length == 0 {
                        length = input.take(4)?;
                    }
                    if length < 15 + 7 {
                        return Err("extended match length is too small".to_string());
                    }
                    length -= 15 + 7;
                }
                length += 15;
            }
            length += 7;
        }
        length += 3;
        let produced = out.len() - base;
        if offset > produced {
            return Err("match offset points before the start of the output".to_string());
        }
        let start = out.len() - offset;
        // Clamp in u64, then narrow (a u32 extended length must not truncate on 32-bit targets).
        let length = length.min((output_size - produced) as u64) as usize;
        copy_match(out, start, offset, length);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_and_an_overlapping_run() {
        // Flags: literal 'a', literal 'b', then a match of length 3+4=7 at offset 2.
        let mut data = 0x2000_0000u32.to_le_bytes().to_vec();
        data.extend_from_slice(b"ab");
        data.extend_from_slice(&(((2 - 1) << 3 | 4) as u16).to_le_bytes());
        assert_eq!(decompress(&data, 9).unwrap(), b"ababababa");
    }

    #[test]
    fn errors_match_the_python_messages() {
        assert_eq!(decompress(b"", 1).unwrap_err(), ENDED_EARLY);
        assert_eq!(
            decompress(&[0x00, 0x00, 0x00, 0x80, 0x00, 0x00], 1).unwrap_err(),
            "match offset points before the start of the output"
        );
        assert_eq!(
            decompress(b"", -1).unwrap_err(),
            format!("declared output size -1 exceeds limit {MAX_OUTPUT_BYTES}")
        );
    }
}

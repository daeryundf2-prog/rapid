//! LZ77+Huffman ("XPRESS Huffman") decompressor, [MS-XCA] §2.1-2.2: a line-for-line port of
//! `rapidtriage/artifacts/windows/xpress_huffman.py` with the same bounds, the same error
//! conditions in the same order and the same (Korean) error messages.

pub const MAX_OUTPUT_BYTES: i64 = 16 * 1024 * 1024;
const BLOCK_OUTPUT_BYTES: usize = 65536;
const TABLE_BYTES: usize = 256;
const SYMBOL_COUNT: usize = 512;
const MAX_CODE_BITS: u32 = 15;
// The decoder pre-reads up to 32 bits, so a well-formed stream may end a few bytes before the
// reader's last refill; more than this is truncation.
const MAX_OVERREAD_BYTES: usize = 4;

/// 512 code lengths -> 2**15 lookup of `symbol << 4 | length` (canonical Huffman), `-1` where an
/// incomplete table has no code.
fn build_decoding_table(table: &[u8], decoding: &mut [i32]) -> Result<(), String> {
    if table.len() < TABLE_BYTES {
        return Err("Huffman 표가 256바이트보다 짧습니다".to_string());
    }
    let mut lengths = [0u8; SYMBOL_COUNT];
    for (index, value) in table[..TABLE_BYTES].iter().enumerate() {
        lengths[2 * index] = value & 0x0F;
        lengths[2 * index + 1] = value >> 4;
    }
    decoding.fill(-1);
    let mut code = 0usize;
    let mut used = 0usize;
    for bits in 1..=MAX_CODE_BITS {
        let span = 1usize << (MAX_CODE_BITS - bits);
        for (symbol, &length) in lengths.iter().enumerate() {
            if u32::from(length) != bits {
                continue;
            }
            let start = code * span;
            if start + span > decoding.len() {
                return Err("Huffman 표의 부호 공간이 초과되었습니다(손상된 길이 표)".to_string());
            }
            decoding[start..start + span].fill(((symbol as i32) << 4) | bits as i32);
            code += 1;
            used += 1;
        }
        code <<= 1;
    }
    if used == 0 {
        return Err("Huffman 표에 부호가 하나도 없습니다".to_string());
    }
    Ok(())
}

struct BitInput<'a> {
    data: &'a [u8],
    position: usize,
    overread: usize,
}

impl BitInput<'_> {
    fn word(&mut self) -> Result<u32, String> {
        let size = self.data.len();
        let value = if self.position + 2 <= size {
            u32::from(self.data[self.position]) | u32::from(self.data[self.position + 1]) << 8
        } else {
            self.overread += 2;
            if self.overread > MAX_OVERREAD_BYTES {
                return Err("압축 스트림이 예상보다 일찍 끝났습니다".to_string());
            }
            if self.position < size {
                u32::from(self.data[self.position])
            } else {
                0
            }
        };
        self.position += 2;
        Ok(value)
    }

    fn byte(&mut self) -> Result<u32, String> {
        if self.position >= self.data.len() {
            return Err("일치 길이 바이트가 입력 끝을 넘습니다".to_string());
        }
        let value = u32::from(self.data[self.position]);
        self.position += 1;
        Ok(value)
    }
}

/// Decompress `data` into exactly `output_size` bytes, or the Python decoder's error message.
pub fn decompress(data: &[u8], output_size: i64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    decompress_into(data, output_size, &mut out, &mut Vec::new())?;
    Ok(out)
}

/// [`decompress`] appending to `out`, with a reusable decoding-table buffer.
pub fn decompress_into(
    data: &[u8],
    output_size: i64,
    out: &mut Vec<u8>,
    decoding: &mut Vec<i32>,
) -> Result<(), String> {
    if !(0..=MAX_OUTPUT_BYTES).contains(&output_size) {
        return Err(format!(
            "선언된 해제 크기 {output_size}가 상한 {MAX_OUTPUT_BYTES}를 벗어납니다"
        ));
    }
    let output_size = output_size as usize;
    let base = out.len();
    out.reserve(output_size);
    decoding.resize(1 << MAX_CODE_BITS, -1);
    let size = data.len();
    let mut input = BitInput {
        data,
        position: 0,
        overread: 0,
    };
    while out.len() - base < output_size {
        if input.position + TABLE_BYTES > size {
            return Err("블록의 Huffman 표가 입력 끝을 넘습니다".to_string());
        }
        build_decoding_table(
            &data[input.position..input.position + TABLE_BYTES],
            decoding,
        )?;
        input.position += TABLE_BYTES;
        input.overread = 0;
        let mut bits: u32 = (input.word()? << 16) | input.word()?;
        let mut extra: i32 = 16;
        let block_end = (out.len() - base + BLOCK_OUTPUT_BYTES).min(output_size);
        while out.len() - base < block_end {
            let entry = decoding[(bits >> (32 - MAX_CODE_BITS)) as usize];
            if entry < 0 {
                return Err("Huffman 표에 없는 부호입니다".to_string());
            }
            let length_bits = (entry & 0x0F) as u32;
            let mut symbol = (entry >> 4) as u32;
            bits <<= length_bits;
            extra -= length_bits as i32;
            if extra < 0 {
                bits |= input.word()? << (-extra) as u32;
                extra += 16;
            }
            if symbol < 256 {
                out.push(symbol as u8);
                continue;
            }
            symbol -= 256;
            // u64 like Python's int: a u32 extended length plus 18 must not wrap on 32-bit targets.
            let mut match_length = u64::from(symbol & 0x0F);
            let offset_bits = symbol >> 4;
            if match_length == 15 {
                match_length = u64::from(input.byte()?);
                if match_length == 255 {
                    let low = input.byte()?;
                    let high = input.byte()?;
                    match_length = u64::from(low | high << 8);
                    if match_length == 0 {
                        let mut value = 0u32;
                        for shift in [0, 8, 16, 24] {
                            value |= input.byte()? << shift;
                        }
                        match_length = u64::from(value);
                    }
                    if match_length < 15 {
                        return Err("확장 일치 길이가 15보다 작습니다".to_string());
                    }
                    match_length -= 15;
                }
                match_length += 15;
            }
            match_length += 3;
            let offset = if offset_bits != 0 {
                (bits >> (32 - offset_bits)) as usize
            } else {
                0
            } + (1usize << offset_bits);
            bits <<= offset_bits;
            extra -= offset_bits as i32;
            if extra < 0 {
                bits |= input.word()? << (-extra) as u32;
                extra += 16;
            }
            let produced = out.len() - base;
            if offset > produced {
                return Err("일치 오프셋이 출력 시작보다 앞을 가리킵니다".to_string());
            }
            let start = out.len() - offset;
            // Clamp in u64, then narrow: the clamped length fits the output.
            let match_length = match_length.min((output_size - produced) as u64) as usize;
            copy_match(out, start, offset, match_length);
        }
    }
    Ok(())
}

/// Append `length` bytes copied from `start` (`offset` bytes back); an overlapping copy repeats the
/// last `offset` bytes (LZ77 run), as the Python decoders do.
pub(crate) fn copy_match(out: &mut Vec<u8>, start: usize, offset: usize, length: usize) {
    if offset >= length {
        out.extend_from_within(start..start + length);
    } else {
        for index in 0..length {
            let value = out[start + index % offset];
            out.push(value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A table where all 256 literals have 8-bit codes (symbols 0-255) and nothing else.
    fn literal_table() -> Vec<u8> {
        let mut table = vec![0u8; TABLE_BYTES];
        for byte in table.iter_mut().take(128) {
            *byte = 0x88;
        }
        table
    }

    #[test]
    fn literal_block_round_trips() {
        let plain: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        let mut data = literal_table();
        for pair in plain.chunks(2) {
            // Codes are the literal values themselves (canonical order); the stream is
            // little-endian 16-bit words read most significant bit first.
            let word = u16::from(pair[0]) << 8 | u16::from(*pair.get(1).unwrap_or(&0));
            data.extend_from_slice(&word.to_le_bytes());
        }
        data.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(decompress(&data, plain.len() as i64).unwrap(), plain);
    }

    #[test]
    fn errors_match_the_python_messages() {
        assert_eq!(
            decompress(b"", 1).unwrap_err(),
            "블록의 Huffman 표가 입력 끝을 넘습니다"
        );
        assert_eq!(
            decompress(&[0u8; 260], 1).unwrap_err(),
            "Huffman 표에 부호가 하나도 없습니다"
        );
        assert_eq!(
            decompress(&[0x11u8; 260], 1).unwrap_err(),
            "Huffman 표의 부호 공간이 초과되었습니다(손상된 길이 표)"
        );
        assert_eq!(
            decompress(b"", MAX_OUTPUT_BYTES + 1).unwrap_err(),
            format!(
                "선언된 해제 크기 {}가 상한 {MAX_OUTPUT_BYTES}를 벗어납니다",
                MAX_OUTPUT_BYTES + 1
            )
        );
        assert!(decompress(b"", 0).unwrap().is_empty());
    }
}

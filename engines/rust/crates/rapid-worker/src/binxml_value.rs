//! Typed BinXML values: decoding, text rendering and type names.

use std::ops::Range;

use crate::bytes::{read_u16_le, read_u32_le, read_u64_le};

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct BinXmlDecodedValue {
    pub(crate) value_type: &'static str,
    pub(crate) text: String,
    pub(crate) json_value: serde_json::Value,
    pub(crate) raw_hex: String,
    pub(crate) end_offset: usize,
}

pub(crate) fn read_binxml_value(blob: &[u8], offset: usize) -> BinXmlDecodedValue {
    if offset + 2 > blob.len() {
        return truncated_value(blob.len());
    }
    let value_type = blob[offset + 1];
    let start = offset + 2;
    let fixed = |byte_len: usize, decode: fn(&[u8]) -> serde_json::Value| {
        decode_slice(blob, start, byte_len, value_type, decode)
    };
    match value_type {
        0x01 => {
            if offset + 4 > blob.len() {
                return truncated_value(blob.len());
            }
            let raw_len = read_u16_le(blob, start) as usize;
            let start = offset + 4;
            let preferred_end = start.saturating_add(raw_len.saturating_mul(2));
            let fallback_end = start.saturating_add(raw_len);
            let end =
                if preferred_end <= blob.len() && looks_like_binxml_boundary(blob, preferred_end) {
                    preferred_end
                } else {
                    fallback_end.min(blob.len())
                };
            text_value(
                value_type,
                utf16le_lossy(&blob[start..end]),
                blob,
                start..end,
            )
        }
        0x02 => {
            if offset + 4 > blob.len() {
                return truncated_value(blob.len());
            }
            let byte_len = read_u16_le(blob, start) as usize;
            decode_slice(blob, offset + 4, byte_len, value_type, |bytes| {
                let text: String = bytes.iter().map(|byte| char::from(*byte)).collect();
                text.trim_end_matches('\0').into()
            })
        }
        0x03 => fixed(1, |bytes| (bytes[0] as i8).into()),
        0x04 => fixed(1, |bytes| bytes[0].into()),
        0x05 => fixed(2, |bytes| (read_u16_le(bytes, 0) as i16).into()),
        0x06 => fixed(2, |bytes| read_u16_le(bytes, 0).into()),
        0x07 => fixed(4, |bytes| (read_u32_le(bytes, 0) as i32).into()),
        0x08 => fixed(4, |bytes| read_u32_le(bytes, 0).into()),
        0x09 => fixed(8, |bytes| (read_u64_le(bytes, 0) as i64).into()),
        0x0a => fixed(8, |bytes| read_u64_le(bytes, 0).into()),
        0x0b => fixed(4, |bytes| {
            f64::from(f32::from_bits(read_u32_le(bytes, 0))).into()
        }),
        0x0c => fixed(8, |bytes| f64::from_bits(read_u64_le(bytes, 0)).into()),
        0x0d => fixed(4, |bytes| (read_u32_le(bytes, 0) != 0).into()),
        0x0e | 0x21 => {
            if offset + 4 > blob.len() {
                return truncated_value(blob.len());
            }
            let byte_len = read_u16_le(blob, start) as usize;
            decode_slice(blob, offset + 4, byte_len, value_type, |bytes| {
                hex_bytes(bytes).into()
            })
        }
        0x0f => fixed(16, |bytes| format_guid(bytes).into()),
        0x14 => fixed(4, |bytes| format!("0x{:08x}", read_u32_le(bytes, 0)).into()),
        0x15 => fixed(8, |bytes| {
            format!("0x{:016x}", read_u64_le(bytes, 0)).into()
        }),
        0x11 => fixed(8, |bytes| filetime_to_iso8601(read_u64_le(bytes, 0)).into()),
        0x12 => fixed(16, |bytes| {
            serde_json::json!({
                "system_time_raw_hex": hex_bytes(bytes),
                "year": read_u16_le(bytes, 0),
                "month": read_u16_le(bytes, 2),
                "day_of_week": read_u16_le(bytes, 4),
                "day": read_u16_le(bytes, 6),
                "hour": read_u16_le(bytes, 8),
                "minute": read_u16_le(bytes, 10),
                "second": read_u16_le(bytes, 12),
                "milliseconds": read_u16_le(bytes, 14)
            })
        }),
        0x13 => {
            let Some(length) = sid_length(blob, start) else {
                return truncated_value(blob.len());
            };
            let end = start + length;
            text_value(value_type, format_sid(&blob[start..end]), blob, start..end)
        }
        _ => {
            let end = blob.len().min(start + 16);
            unsupported_value(blob, start..end)
        }
    }
}

pub(crate) fn binxml_value_type_name(value_type: u8) -> &'static str {
    match value_type {
        0x00 => "NullType",
        0x01 => "StringType",
        0x02 => "AnsiStringType",
        0x03 => "Int8Type",
        0x04 => "UInt8Type",
        0x05 => "Int16Type",
        0x06 => "UInt16Type",
        0x07 => "Int32Type",
        0x08 => "UInt32Type",
        0x09 => "Int64Type",
        0x0a => "UInt64Type",
        0x0b => "Real32Type",
        0x0c => "Real64Type",
        0x0d => "BoolType",
        0x0e => "BinaryType",
        0x0f => "GuidType",
        0x10 => "SizeTType",
        0x11 => "FileTimeType",
        0x12 => "SysTimeType",
        0x13 => "SidType",
        0x14 => "HexInt32Type",
        0x15 => "HexInt64Type",
        0x21 => "BinXmlType",
        _ => "UnsupportedType",
    }
}

fn unsupported_value(blob: &[u8], span: Range<usize>) -> BinXmlDecodedValue {
    let mut value = text_value(0x00, hex_bytes(&blob[span.clone()]), blob, span);
    value.value_type = "UnsupportedType";
    value
}

pub(crate) fn truncated_value(end_offset: usize) -> BinXmlDecodedValue {
    BinXmlDecodedValue {
        value_type: "truncated",
        text: String::new(),
        json_value: serde_json::Value::Null,
        raw_hex: String::new(),
        end_offset,
    }
}

/// Text stored without a value type byte: a CDATA section, a character or an entity reference.
pub(crate) fn plain_text_value(
    text: String,
    blob: &[u8],
    span: Range<usize>,
) -> BinXmlDecodedValue {
    text_value(0x01, text, blob, span)
}

/// A value whose JSON form is its text.
fn text_value(value_type: u8, text: String, blob: &[u8], span: Range<usize>) -> BinXmlDecodedValue {
    BinXmlDecodedValue {
        value_type: binxml_value_type_name(value_type),
        json_value: serde_json::Value::String(text.clone()),
        text,
        end_offset: span.end,
        raw_hex: hex_bytes(&blob[span]),
    }
}

fn decode_slice(
    blob: &[u8],
    start: usize,
    byte_len: usize,
    value_type: u8,
    decode: impl Fn(&[u8]) -> serde_json::Value,
) -> BinXmlDecodedValue {
    let end = start.saturating_add(byte_len);
    let Some(bytes) = blob.get(start..end) else {
        return truncated_value(blob.len());
    };
    let json_value = decode(bytes);
    BinXmlDecodedValue {
        value_type: binxml_value_type_name(value_type),
        text: json_scalar_to_text(&json_value),
        json_value,
        raw_hex: hex_bytes(bytes),
        end_offset: end,
    }
}

pub(crate) fn json_scalar_to_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Null => String::new(),
        _ => value.to_string(),
    }
}

fn utf16le_lossy(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_string()
}

fn looks_like_binxml_boundary(blob: &[u8], offset: usize) -> bool {
    if offset >= blob.len() {
        return true;
    }
    matches!(
        blob[offset] & 0xbf,
        0x00..=0x09 | 0x0c..=0x0f
    )
}

pub(crate) fn hex_bytes(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

fn format_guid(bytes: &[u8]) -> String {
    if bytes.len() < 16 {
        return hex_bytes(bytes);
    }
    format!(
        "{:08x}-{:04x}-{:04x}-{}-{}",
        read_u32_le(bytes, 0),
        read_u16_le(bytes, 4),
        read_u16_le(bytes, 6),
        hex_bytes(&bytes[8..10]),
        hex_bytes(&bytes[10..16])
    )
}

fn sid_length(blob: &[u8], offset: usize) -> Option<usize> {
    if offset + 8 > blob.len() {
        return None;
    }
    let sub_authority_count = blob[offset + 1] as usize;
    let length = 8usize.saturating_add(sub_authority_count.saturating_mul(4));
    if offset + length <= blob.len() {
        Some(length)
    } else {
        None
    }
}

fn format_sid(bytes: &[u8]) -> String {
    if bytes.len() < 8 {
        return hex_bytes(bytes);
    }
    let revision = bytes[0];
    let sub_authority_count = bytes[1] as usize;
    let identifier_authority = bytes[2..8]
        .iter()
        .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
    let mut sid = format!("S-{revision}-{identifier_authority}");
    for sub_authority in bytes[8..]
        .as_chunks::<4>()
        .0
        .iter()
        .take(sub_authority_count)
    {
        sid.push_str(&format!("-{}", u32::from_le_bytes(*sub_authority)));
    }
    sid
}

fn filetime_to_iso8601(filetime: u64) -> String {
    const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
    if filetime < FILETIME_UNIX_EPOCH {
        return format!("filetime:{filetime}");
    }
    let unix_seconds = (filetime - FILETIME_UNIX_EPOCH) / 10_000_000;
    format!("unix_seconds:{unix_seconds}")
}

pub(crate) fn decode_template_value(bytes: &[u8], value_type: u8) -> BinXmlDecodedValue {
    if value_type == 0x00 {
        return text_value(value_type, String::new(), bytes, 0..0);
    }
    if value_type == 0x10 && matches!(bytes.len(), 4 | 8) {
        let number = bytes
            .iter()
            .rev()
            .fold(0u64, |number, byte| number << 8 | u64::from(*byte));
        return text_value(value_type, format!("0x{number:x}"), bytes, 0..bytes.len());
    }
    if value_type == 0x10 || binxml_value_type_name(value_type) == "UnsupportedType" {
        return unsupported_value(bytes, 0..bytes.len());
    }
    let mut wrapped = vec![0x05, value_type];
    match value_type {
        0x01 | 0x02 | 0x0e | 0x21 => {
            wrapped.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
            wrapped.extend_from_slice(bytes);
        }
        _ => wrapped.extend_from_slice(bytes),
    }
    read_binxml_value(&wrapped, 0)
}

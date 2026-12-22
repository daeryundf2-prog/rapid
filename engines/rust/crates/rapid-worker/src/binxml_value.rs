//! Typed BinXML values: decoding, text rendering and type names.

use crate::bytes::read_u16_le;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct BinXmlDecodedValue {
    pub(crate) value_type: String,
    pub(crate) text: String,
    pub(crate) json_value: serde_json::Value,
    pub(crate) raw_hex: String,
    pub(crate) end_offset: usize,
}

pub(crate) fn read_binxml_value(blob: &[u8], offset: usize) -> BinXmlDecodedValue {
    if offset + 2 > blob.len() {
        return decoded_value("truncated", "", serde_json::Value::Null, &[], blob.len());
    }
    let value_type = blob[offset + 1];
    let value_type_name = binxml_value_type_name(value_type);
    match value_type {
        0x01 => {
            if offset + 4 > blob.len() {
                return decoded_value("truncated", "", serde_json::Value::Null, &[], blob.len());
            }
            let raw_len = read_u16_le(blob, offset + 2) as usize;
            let start = offset + 4;
            let preferred_end = start.saturating_add(raw_len.saturating_mul(2));
            let fallback_end = start.saturating_add(raw_len);
            let end =
                if preferred_end <= blob.len() && looks_like_binxml_boundary(blob, preferred_end) {
                    preferred_end
                } else if fallback_end <= blob.len() {
                    fallback_end
                } else {
                    blob.len()
                };
            let text = utf16le_lossy(&blob[start..end]);
            decoded_value(
                value_type_name,
                &text,
                serde_json::Value::String(text.clone()),
                &blob[start..end],
                end,
            )
        }
        0x02 => decode_fixed_string(blob, offset, 1, value_type_name, |bytes| {
            serde_json::Value::from(i8::from_le_bytes([bytes[0]]) as i64)
        }),
        0x03 => decode_fixed_string(blob, offset, 1, value_type_name, |bytes| {
            serde_json::Value::from(bytes[0] as u64)
        }),
        0x04 => decode_fixed_string(blob, offset, 2, value_type_name, |bytes| {
            serde_json::Value::from(i16::from_le_bytes([bytes[0], bytes[1]]) as i64)
        }),
        0x05 => decode_fixed_string(blob, offset, 2, value_type_name, |bytes| {
            serde_json::Value::from(u16::from_le_bytes([bytes[0], bytes[1]]) as u64)
        }),
        0x06 => decode_fixed_string(blob, offset, 4, value_type_name, |bytes| {
            serde_json::Value::from(
                i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as i64
            )
        }),
        0x07 | 0x08 => decode_fixed_string(blob, offset, 4, value_type_name, |bytes| {
            serde_json::Value::from(
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64
            )
        }),
        0x09 => decode_fixed_string(blob, offset, 8, value_type_name, |bytes| {
            serde_json::Value::from(i64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]))
        }),
        0x0a => decode_fixed_string(blob, offset, 8, value_type_name, |bytes| {
            serde_json::Value::from(u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]))
        }),
        0x0b => decode_fixed_string(blob, offset, 4, value_type_name, |bytes| {
            serde_json::Value::from(
                f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as f64
            )
        }),
        0x0c => decode_fixed_string(blob, offset, 8, value_type_name, |bytes| {
            serde_json::Value::from(f64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]))
        }),
        0x0d => decode_fixed_string(blob, offset, 4, value_type_name, |bytes| {
            serde_json::Value::from(
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) != 0,
            )
        }),
        0x0e => decode_length_prefixed_bytes(blob, offset, value_type_name, |bytes| {
            serde_json::Value::String(hex_bytes(bytes))
        }),
        0x0f => decode_fixed_string(blob, offset, 16, value_type_name, |bytes| {
            serde_json::Value::String(format_guid(bytes))
        }),
        0x11 => decode_fixed_string(blob, offset, 8, value_type_name, |bytes| {
            let filetime = u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            serde_json::Value::String(filetime_to_iso8601(filetime))
        }),
        0x12 => decode_fixed_string(blob, offset, 16, value_type_name, |bytes| {
            serde_json::json!({
                "system_time_raw_hex": hex_bytes(bytes),
                "year": u16::from_le_bytes([bytes[0], bytes[1]]),
                "month": u16::from_le_bytes([bytes[2], bytes[3]]),
                "day_of_week": u16::from_le_bytes([bytes[4], bytes[5]]),
                "day": u16::from_le_bytes([bytes[6], bytes[7]]),
                "hour": u16::from_le_bytes([bytes[8], bytes[9]]),
                "minute": u16::from_le_bytes([bytes[10], bytes[11]]),
                "second": u16::from_le_bytes([bytes[12], bytes[13]]),
                "milliseconds": u16::from_le_bytes([bytes[14], bytes[15]])
            })
        }),
        0x13 => {
            let start = offset + 2;
            let Some(length) = sid_length(blob, start) else {
                return decoded_value("truncated", "", serde_json::Value::Null, &[], blob.len());
            };
            let end = start + length;
            let sid = format_sid(&blob[start..end]);
            decoded_value(
                value_type_name,
                &sid,
                serde_json::Value::String(sid.clone()),
                &blob[start..end],
                end,
            )
        }
        _ => {
            let start = offset + 2;
            let end = blob.len().min(start + 16);
            decoded_value(
                value_type_name,
                &hex_bytes(&blob[start..end]),
                serde_json::Value::String(hex_bytes(&blob[start..end])),
                &blob[start..end],
                end,
            )
        }
    }
}

pub(crate) fn binxml_value_type_name(value_type: u8) -> &'static str {
    match value_type {
        0x01 => "StringType",
        0x02 => "Int8Type",
        0x03 => "UInt8Type",
        0x04 => "Int16Type",
        0x05 => "UInt16Type",
        0x06 => "Int32Type",
        0x07 => "UInt32Type",
        0x08 => "HexInt32Type",
        0x09 => "Int64Type",
        0x0a => "UInt64Type",
        0x0b => "Real32Type",
        0x0c => "Real64Type",
        0x0d => "BoolType",
        0x0e => "BinaryType",
        0x0f => "GuidType",
        0x11 => "FileTimeType",
        0x12 => "SysTimeType",
        0x13 => "SidType",
        _ => "UnsupportedType",
    }
}

pub(crate) fn decoded_value(
    value_type: &str,
    text: &str,
    json_value: serde_json::Value,
    raw: &[u8],
    end_offset: usize,
) -> BinXmlDecodedValue {
    BinXmlDecodedValue {
        value_type: value_type.to_string(),
        text: text.to_string(),
        json_value,
        raw_hex: hex_bytes(raw),
        end_offset,
    }
}

pub(crate) fn decode_fixed_string<F>(
    blob: &[u8],
    offset: usize,
    byte_len: usize,
    value_type: &str,
    decode: F,
) -> BinXmlDecodedValue
where
    F: Fn(&[u8]) -> serde_json::Value,
{
    let start = offset + 2;
    let end = start.saturating_add(byte_len);
    if end > blob.len() {
        return decoded_value("truncated", "", serde_json::Value::Null, &[], blob.len());
    }
    let value = decode(&blob[start..end]);
    let text = json_scalar_to_text(&value);
    decoded_value(value_type, &text, value, &blob[start..end], end)
}

pub(crate) fn decode_length_prefixed_bytes<F>(
    blob: &[u8],
    offset: usize,
    value_type: &str,
    decode: F,
) -> BinXmlDecodedValue
where
    F: Fn(&[u8]) -> serde_json::Value,
{
    if offset + 4 > blob.len() {
        return decoded_value("truncated", "", serde_json::Value::Null, &[], blob.len());
    }
    let byte_len = read_u16_le(blob, offset + 2) as usize;
    let start = offset + 4;
    let end = start.saturating_add(byte_len);
    if end > blob.len() {
        return decoded_value("truncated", "", serde_json::Value::Null, &[], blob.len());
    }
    let value = decode(&blob[start..end]);
    let text = json_scalar_to_text(&value);
    decoded_value(value_type, &text, value, &blob[start..end], end)
}

pub(crate) fn json_scalar_to_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::Bool(value) => value.to_string(),
        serde_json::Value::Null => String::new(),
        _ => value.to_string(),
    }
}

pub(crate) fn utf16le_lossy(bytes: &[u8]) -> String {
    let mut units = Vec::new();
    let mut cursor = 0usize;
    while cursor + 1 < bytes.len() {
        units.push(u16::from_le_bytes([bytes[cursor], bytes[cursor + 1]]));
        cursor += 2;
    }
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_string()
}

pub(crate) fn looks_like_binxml_boundary(blob: &[u8], offset: usize) -> bool {
    if offset >= blob.len() {
        return true;
    }
    matches!(
        blob[offset] & 0xbf,
        0x00 | 0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x0c | 0x0d | 0x0f
    )
}

pub(crate) fn hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

pub(crate) fn format_guid(bytes: &[u8]) -> String {
    if bytes.len() < 16 {
        return hex_bytes(bytes);
    }
    format!(
        "{:08x}-{:04x}-{:04x}-{}-{}",
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u16::from_le_bytes([bytes[4], bytes[5]]),
        u16::from_le_bytes([bytes[6], bytes[7]]),
        hex_bytes(&bytes[8..10]),
        hex_bytes(&bytes[10..16])
    )
}

pub(crate) fn sid_length(blob: &[u8], offset: usize) -> Option<usize> {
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

pub(crate) fn format_sid(bytes: &[u8]) -> String {
    if bytes.len() < 8 {
        return hex_bytes(bytes);
    }
    let revision = bytes[0];
    let sub_authority_count = bytes[1] as usize;
    let identifier_authority = bytes[2..8]
        .iter()
        .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
    let mut parts = vec![format!("S-{revision}-{identifier_authority}")];
    let mut cursor = 8usize;
    for _ in 0..sub_authority_count {
        if cursor + 4 > bytes.len() {
            break;
        }
        parts.push(
            u32::from_le_bytes([
                bytes[cursor],
                bytes[cursor + 1],
                bytes[cursor + 2],
                bytes[cursor + 3],
            ])
            .to_string(),
        );
        cursor += 4;
    }
    parts.join("-")
}

pub(crate) fn filetime_to_iso8601(filetime: u64) -> String {
    const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
    if filetime < FILETIME_UNIX_EPOCH {
        return format!("filetime:{filetime}");
    }
    let unix_seconds = (filetime - FILETIME_UNIX_EPOCH) / 10_000_000;
    format!("unix_seconds:{unix_seconds}")
}

pub(crate) fn decode_template_value(bytes: &[u8], value_type: u8) -> BinXmlDecodedValue {
    let mut wrapped = vec![0x05, value_type];
    match value_type {
        0x01 | 0x0e => {
            wrapped.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
            wrapped.extend_from_slice(bytes);
        }
        _ => wrapped.extend_from_slice(bytes),
    }
    read_binxml_value(&wrapped, 0)
}

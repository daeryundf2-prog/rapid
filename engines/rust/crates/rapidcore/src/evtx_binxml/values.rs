//! Typed BinXML values decoded from their bytes.

use std::borrow::Cow;

use super::float_repr::real_text;
use super::text::{
    ansi_text, filetime_to_iso_100ns, guid_text, hex_lower, hex_upper, sid_to_string,
    systemtime_text, utf16_text,
};
use super::{decode_err, value, Raw, Res, ValueRef};

const FIXED_VALUE_SIZES: [(u8, i64); 16] = [
    (0x03, 1),
    (0x04, 1),
    (0x05, 2),
    (0x06, 2),
    (0x07, 4),
    (0x08, 4),
    (0x09, 8),
    (0x0A, 8),
    (0x0B, 4),
    (0x0C, 8),
    (0x0D, 4),
    (0x0F, 16),
    (0x11, 8),
    (0x12, 16),
    (0x14, 4),
    (0x15, 8),
];

pub(super) fn fixed_size(value_type: u8) -> Option<i64> {
    FIXED_VALUE_SIZES
        .iter()
        .find(|(kind, _)| *kind == value_type)
        .map(|(_, size)| *size)
}

fn is_int_type(value_type: u8) -> bool {
    (0x03..=0x0A).contains(&value_type)
}

fn le_uint(data: &[u8]) -> u64 {
    data.iter()
        .take(8)
        .rev()
        .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte))
}

fn int_value(data: &[u8], value_type: u8) -> Raw {
    match value_type {
        0x03 => Raw::Int(i64::from(data[0] as i8)),
        0x04 => Raw::Int(i64::from(data[0])),
        0x05 => Raw::Int(i64::from(i16::from_le_bytes([data[0], data[1]]))),
        0x06 => Raw::Int(i64::from(u16::from_le_bytes([data[0], data[1]]))),
        0x07 => Raw::Int(i64::from(i32::from_le_bytes([
            data[0], data[1], data[2], data[3],
        ]))),
        0x08 => Raw::Int(i64::from(u32::from_le_bytes([
            data[0], data[1], data[2], data[3],
        ]))),
        0x09 => Raw::Int(i64::from_le_bytes(data[..8].try_into().unwrap_or([0; 8]))),
        _ => Raw::UInt(le_uint(&data[..8])),
    }
}

fn raw_int_text(raw: &Raw) -> String {
    match raw {
        Raw::Int(number) => number.to_string(),
        Raw::UInt(number) => number.to_string(),
        _ => String::new(),
    }
}

fn scalar_from_bytes(data: &[u8], item_type: u8) -> String {
    match item_type {
        kind if is_int_type(kind) => raw_int_text(&int_value(data, kind)),
        0x0B => real_text(f64::from(f32::from_le_bytes([
            data[0], data[1], data[2], data[3],
        ]))),
        0x0C => real_text(f64::from_le_bytes(data[..8].try_into().unwrap_or([0; 8]))),
        0x0D => if data.iter().any(|byte| *byte != 0) {
            "true"
        } else {
            "false"
        }
        .to_string(),
        0x0F => guid_text(data),
        0x11 => filetime_to_iso_100ns(le_uint(data)),
        0x12 => systemtime_text(data),
        0x10 | 0x14 | 0x15 => format!("0x{:x}", le_uint(data)),
        _ => hex_upper(data),
    }
}

fn array_value(data: &[u8], item_type: u8) -> Res<ValueRef> {
    let array_type = 0x80 | item_type;
    let items: Vec<String> = match item_type {
        0x01 => {
            if data.is_empty() {
                Vec::new()
            } else {
                let mut parts: Vec<String> =
                    utf16_text(data).split('\0').map(str::to_string).collect();
                if parts.last().is_some_and(String::is_empty) {
                    parts.pop();
                }
                parts
            }
        }
        0x02 => {
            if data.is_empty() {
                Vec::new()
            } else {
                let end = data
                    .iter()
                    .rposition(|byte| *byte != 0)
                    .map_or(0, |i| i + 1);
                data[..end]
                    .split(|byte| *byte == 0)
                    .map(ansi_text)
                    .collect::<Res<Vec<_>>>()?
            }
        }
        0x13 => {
            let mut items = Vec::new();
            let mut cursor = 0usize;
            while cursor + 8 <= data.len() {
                let length = 8 + usize::from(data[cursor + 1]) * 4;
                items.push(sid_to_string(
                    &data[cursor..(cursor + length).min(data.len())],
                ));
                cursor += length;
            }
            let text = items.join(", ");
            return Ok(value(text, Raw::List(items), array_type));
        }
        _ => {
            let width = if item_type == 0x10 {
                if data.len().is_multiple_of(8) {
                    8
                } else {
                    4
                }
            } else {
                fixed_size(item_type).unwrap_or(0) as usize
            };
            if width == 0 {
                return Ok(value(
                    hex_upper(data),
                    Raw::Str(hex_lower(data)),
                    array_type,
                ));
            }
            data.chunks_exact(width)
                .map(|item| scalar_from_bytes(item, item_type))
                .collect()
        }
    };
    let text = items.join(", ");
    Ok(value(text, Raw::List(items), array_type))
}

/// `EvtxChunkDecoder.value` for every type except nested BinXml (0x21).
pub(super) fn value_from_bytes(data: &[u8], value_type: u8, offset: i64) -> Res<ValueRef> {
    let len = data.len();
    Ok(match value_type {
        0x00 => value(String::new(), Raw::None, 0x00),
        0x01 => value(utf16_text(data), Raw::Text, 0x01),
        0x02 => value(ansi_text(data)?, Raw::Text, 0x02),
        kind if is_int_type(kind) => {
            let width = fixed_size(kind).unwrap_or(0) as usize;
            if len < width {
                return decode_err(format!("short integer value @{offset}"));
            }
            let raw = int_value(data, kind);
            value(raw_int_text(&raw), raw, kind)
        }
        0x0B if len >= 4 => {
            let number = f64::from(f32::from_le_bytes([data[0], data[1], data[2], data[3]]));
            value(real_text(number), Raw::Float(number), value_type)
        }
        0x0C if len >= 8 => {
            let number = f64::from_le_bytes(data[..8].try_into().unwrap_or([0; 8]));
            value(real_text(number), Raw::Float(number), value_type)
        }
        0x0D if len > 0 => {
            let flag = data.iter().take(4).any(|byte| *byte != 0);
            value(
                if flag { "true" } else { "false" }.to_string(),
                Raw::Bool(flag),
                value_type,
            )
        }
        0x0F if len >= 16 => value(guid_text(&data[..16]), Raw::Text, value_type),
        0x10 => {
            let number = le_uint(data);
            value(format!("0x{number:x}"), Raw::UInt(number), value_type)
        }
        0x11 if len >= 8 => {
            let filetime = le_uint(data);
            value(
                filetime_to_iso_100ns(filetime),
                Raw::UInt(filetime),
                value_type,
            )
        }
        0x12 if len >= 16 => value(systemtime_text(&data[..16]), Raw::Text, value_type),
        0x13 => value(sid_to_string(data), Raw::Text, value_type),
        0x14 if len >= 4 => {
            let number = le_uint(&data[..4]);
            value(format!("0x{number:x}"), Raw::UInt(number), value_type)
        }
        0x15 if len >= 8 => {
            let number = le_uint(data);
            value(format!("0x{number:x}"), Raw::UInt(number), value_type)
        }
        kind if kind & 0x80 != 0 => return array_value(data, kind & 0x7F),
        _ => value(hex_upper(data), Raw::Str(hex_lower(data)), value_type),
    })
}

/// Python `binxml_value_type_name`.
pub fn value_type_name(value_type: u8) -> Cow<'static, str> {
    fn base(kind: u8) -> Option<&'static str> {
        Some(match kind {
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
            0x0A => "UInt64Type",
            0x0B => "Real32Type",
            0x0C => "Real64Type",
            0x0D => "BoolType",
            0x0E => "BinaryType",
            0x0F => "GuidType",
            0x10 => "SizeTType",
            0x11 => "FileTimeType",
            0x12 => "SysTimeType",
            0x13 => "SidType",
            0x14 => "HexInt32Type",
            0x15 => "HexInt64Type",
            0x21 => "BinXmlType",
            _ => return None,
        })
    }
    if let Some(name) = base(value_type) {
        return Cow::Borrowed(name);
    }
    if value_type & 0x80 != 0 {
        if let Some(name) = base(value_type & 0x7F) {
            return Cow::Owned(format!("{name}Array"));
        }
    }
    Cow::Owned(format!("UnknownType0x{value_type:02x}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_and_type_names() {
        let raw = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        assert_eq!(sid_to_string(&raw), "S-1-5-18");
        assert_eq!(value_type_name(0x81), "StringTypeArray");
        assert_eq!(value_type_name(0x7F), "UnknownType0x7f");
    }
}

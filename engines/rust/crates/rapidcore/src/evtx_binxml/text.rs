//! Text of hex, string, GUID, SID and time values, spelled as Python spells them.

use std::fmt::Write as _;

use super::{DecodeError, Res};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn push_hex(out: &mut String, data: &[u8], digits: &[u8; 16]) {
    for byte in data {
        out.push(char::from(digits[usize::from(byte >> 4)]));
        out.push(char::from(digits[usize::from(byte & 0x0F)]));
    }
}

pub(super) fn hex_lower(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    push_hex(&mut out, data, HEX_LOWER);
    out
}

pub(super) fn hex_upper(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    push_hex(&mut out, data, HEX_UPPER);
    out
}

/// Python `bytes.decode("utf-16le", errors="replace")` (even-length input).
pub(super) fn utf16_lossy(data: &[u8]) -> String {
    let (pairs, _) = data.as_chunks::<2>();
    if pairs.iter().all(|pair| pair[1] == 0 && pair[0] < 0x80) {
        return data
            .iter()
            .step_by(2)
            .map(|byte| char::from(*byte))
            .collect();
    }
    let mut out = String::with_capacity(data.len() / 2 * 3);
    let units = pairs.iter().map(|pair| u16::from_le_bytes(*pair));
    for item in char::decode_utf16(units) {
        out.push(item.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    out
}

/// `_evtx_utf16_text`: drop an odd trailing byte, decode, strip trailing NULs.
pub(super) fn utf16_text(data: &[u8]) -> String {
    let even = &data[..data.len() - data.len() % 2];
    let mut text = utf16_lossy(even);
    let trimmed = text.trim_end_matches('\0').len();
    text.truncate(trimmed);
    text
}

/// `_evtx_ansi_text` for ASCII input; Python decodes other bytes as cp949.
pub(super) fn ansi_text(data: &[u8]) -> Res<String> {
    let end = data
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |i| i + 1);
    let stripped = &data[..end];
    if !stripped.is_ascii() {
        return Err(DecodeError::Unsupported("non-ascii-ansi-string"));
    }
    Ok(stripped.iter().map(|byte| char::from(*byte)).collect())
}

pub(super) fn guid_text(data: &[u8]) -> String {
    let mut out = String::with_capacity(38);
    out.push('{');
    push_hex(&mut out, &[data[3], data[2], data[1], data[0]], HEX_UPPER);
    out.push('-');
    push_hex(&mut out, &[data[5], data[4]], HEX_UPPER);
    out.push('-');
    push_hex(&mut out, &[data[7], data[6]], HEX_UPPER);
    out.push('-');
    push_hex(&mut out, &data[8..10], HEX_UPPER);
    out.push('-');
    push_hex(&mut out, &data[10..16], HEX_UPPER);
    out.push('}');
    out
}

/// Python `sid_to_string`.
pub fn sid_to_string(data: &[u8]) -> String {
    if data.len() < 8 {
        return hex_lower(data);
    }
    let count = usize::from(data[1]);
    if data.len() < 8 + count * 4 {
        return hex_lower(data);
    }
    let authority = data[2..8]
        .iter()
        .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
    let mut out = format!("S-{}-{authority}", data[0]);
    for index in 0..count {
        let start = 8 + index * 4;
        let sub = u32::from_le_bytes([
            data[start],
            data[start + 1],
            data[start + 2],
            data[start + 3],
        ]);
        let _ = write!(out, "-{sub}");
    }
    out
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Python `filetime_to_iso_100ns`: 7-digit fraction, "" past year 9999.
pub fn filetime_to_iso_100ns(value: u64) -> String {
    if value == 0 {
        return String::new();
    }
    let seconds = (value / 10_000_000) as i64;
    let remainder = value % 10_000_000;
    let days = seconds / 86_400;
    let in_day = seconds % 86_400;
    let (year, month, day) = civil_from_days(days_from_civil(1601, 1, 1) + days);
    if year > 9999 {
        return String::new();
    }
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{remainder:07}Z",
        in_day / 3600,
        in_day % 3600 / 60,
        in_day % 60
    )
}

fn is_leap(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// Python `_evtx_systemtime_text` (16 bytes): invalid dates render as hex.
pub(super) fn systemtime_text(data: &[u8]) -> String {
    let field = |index: usize| u16::from_le_bytes([data[index * 2], data[index * 2 + 1]]);
    let (year, month, day) = (field(0), field(1), field(3));
    let (hour, minute, second, millisecond) = (field(4), field(5), field(6), field(7));
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    };
    let valid = (1..=9999).contains(&year)
        && (1..=month_days).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60;
    if !valid {
        return hex_lower(&data[..16]);
    }
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millisecond:03}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_keeps_seven_digits() {
        assert_eq!(
            filetime_to_iso_100ns(133_928_514_891_234_567),
            "2025-05-27T20:31:29.1234567Z"
        );
        assert_eq!(
            filetime_to_iso_100ns(2_650_467_743_999_999_999),
            "9999-12-31T23:59:59.9999999Z"
        );
        assert_eq!(filetime_to_iso_100ns(2_650_467_744_000_000_000), "");
        assert_eq!(filetime_to_iso_100ns(u64::MAX), "");
        assert_eq!(filetime_to_iso_100ns(1), "1601-01-01T00:00:00.0000001Z");
    }
}

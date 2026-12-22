//! UTC 100 ns ticks of an ASCII event timestamp.

use super::Defer;

/// ASCII characters `str.strip()`, `str.isspace()` and `\s` treat as whitespace.
pub(super) fn is_py_ascii_space(byte: u8) -> bool {
    matches!(byte, 0x09..=0x0d | 0x1c..=0x20)
}

fn strip_py_ascii(text: &str) -> &str {
    text.trim_matches(|character: char| character.is_ascii() && is_py_ascii_space(character as u8))
}

fn two_digits(bytes: &[u8]) -> Option<i64> {
    match bytes {
        [high @ b'0'..=b'9', low @ b'0'..=b'9'] => {
            Some(i64::from(high - b'0') * 10 + i64::from(low - b'0'))
        }
        _ => None,
    }
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        _ => 28,
    }
}

/// Days from 1601-01-01 to the proleptic Gregorian date.
fn days_since_1601(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    // 584_694 = days from 0000-03-01 to 1601-01-01.
    era * 146_097 + day_of_era - 584_694
}

/// The 100 ns ticks of the digits after a decimal mark, and where they end; digits past the seventh
/// are dropped.
fn fraction_ticks(bytes: &[u8], start: usize) -> Option<(i64, usize)> {
    let digits = bytes[start..]
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digits == 0 {
        return None;
    }
    let mut fraction: i64 = 0;
    for index in 0..7 {
        let digit = if index < digits {
            i64::from(bytes[start + index] - b'0')
        } else {
            0
        };
        fraction = fraction * 10 + digit;
    }
    Some((fraction, start + digits))
}

/// The UTC offset in seconds written at `position` (`Z` or `+09:00`, the colon optional), and where
/// it ends.
fn zone_seconds(bytes: &[u8], mut position: usize) -> Option<(i64, usize)> {
    let sign = match bytes[position] {
        b'Z' | b'z' => return Some((0, position + 1)),
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let hours = bytes.get(position + 1..position + 3).and_then(two_digits)?;
    position += 3;
    if bytes.get(position) == Some(&b':') {
        position += 1;
    }
    let minutes = bytes.get(position..position + 2).and_then(two_digits)?;
    // `filetime._iso_offset_seconds`: an offset past 23:59 is "unparsed".
    if hours > 23 || minutes > 59 {
        return None;
    }
    Some(((hours * 3600 + minutes * 60) * sign, position + 2))
}

/// `filetime.event_timestamp_utc_ticks` on ASCII text: `(UTC 100 ns ticks, has offset)`, `None`
/// for "unparsed". Non-ASCII text and `24:00:00` (read differently across CPython versions) go to
/// Python.
pub(super) fn event_ticks(text: &str) -> Result<Option<(i64, bool)>, Defer> {
    if !text.is_ascii() {
        return Err(Defer);
    }
    let bytes = strip_py_ascii(text).as_bytes();
    if bytes.len() < 19 {
        return Ok(None);
    }
    let shape = bytes[4] == b'-'
        && bytes[7] == b'-'
        && matches!(bytes[10], b'T' | b' ')
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[..4].iter().all(u8::is_ascii_digit);
    if !shape {
        return Ok(None);
    }
    let year = i64::from(bytes[0] - b'0') * 1000
        + i64::from(bytes[1] - b'0') * 100
        + i64::from(bytes[2] - b'0') * 10
        + i64::from(bytes[3] - b'0');
    let (Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        two_digits(&bytes[5..7]),
        two_digits(&bytes[8..10]),
        two_digits(&bytes[11..13]),
        two_digits(&bytes[14..16]),
        two_digits(&bytes[17..19]),
    ) else {
        return Ok(None);
    };
    let mut position = 19;
    let mut fraction: i64 = 0;
    if position < bytes.len() && matches!(bytes[position], b'.' | b',') {
        let Some(parsed) = fraction_ticks(bytes, position + 1) else {
            return Ok(None);
        };
        (fraction, position) = parsed;
    }
    while position < bytes.len() && is_py_ascii_space(bytes[position]) {
        position += 1;
    }
    let mut offset_seconds: i64 = 0;
    let has_zone = position < bytes.len();
    if has_zone {
        let Some(parsed) = zone_seconds(bytes, position) else {
            return Ok(None);
        };
        (offset_seconds, position) = parsed;
    }
    if position != bytes.len() {
        return Ok(None);
    }
    // `datetime.fromisoformat(base)`.
    if hour == 24 {
        return Err(Defer);
    }
    if year < 1 || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return Ok(None);
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Ok(None);
    }
    let seconds = days_since_1601(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second
        - offset_seconds;
    let ticks = seconds * 10_000_000 + fraction;
    Ok(if ticks <= 0 {
        None
    } else {
        Some((ticks, has_zone))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_ticks_match_the_python_reader() {
        // Values printed by rapidtriage.core.filetime.event_timestamp_utc_ticks (CPython 3.12).
        let cases: [(&str, Option<(i64, bool)>); 19] = [
            (
                "2024-01-01T00:00:00.050489+00:00",
                Some((133_485_408_000_504_890, true)),
            ),
            (
                "2024-01-01T00:00:00.0504899Z",
                Some((133_485_408_000_504_899, true)),
            ),
            (
                "2024-01-01 09:00:00,5 +0900",
                Some((133_485_408_005_000_000, true)),
            ),
            (
                "2024-01-01T00:00:00",
                Some((133_485_408_000_000_000, false)),
            ),
            (
                "  2024-02-29T23:59:59.99999999z ",
                Some((133_537_247_999_999_999, true)),
            ),
            ("1601-01-01T00:00:00.0000001", Some((1, false))),
            ("1601-01-01T00:00:00", None),
            ("2023-02-29T00:00:00", None),
            ("2024-01-01T00:00:60", None),
            ("2024-01-01", None),
            ("2024-01-01T00:00:00.+00:00", None),
            ("2024-01-01T00:00:00 +09:0", None),
            ("0001-01-01T00:00:00Z", None),
            ("1600-12-31T23:59:59+00:00", None),
            (
                "9999-12-31T23:59:59.9999999-23:59",
                Some((2_650_468_607_399_999_999, true)),
            ),
            ("2024-01-01T00:00:00+24:00", None),
            ("2024-01-01T00:00:00+09:60", None),
            ("2024-01-01T24:00:00+24:00", None),
            (
                "2024-01-01T00:00:00\u{1f}+0900",
                Some((133_485_084_000_000_000, true)),
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(event_ticks(text).ok().flatten(), expected, "{text}");
        }
        assert!(event_ticks("2024-01-01T24:00:00").is_err());
        assert!(event_ticks("２０２４-01-01T00:00:00").is_err());
    }
}

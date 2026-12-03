use crate::Column;
#[derive(Debug, Clone, PartialEq)]
pub enum Value<'a> {
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(&'a [u8]),
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}
pub fn parse_column_value<'a>(column: &Column, raw: &'a [u8]) -> Option<Value<'a>> {
    match column.coltyp {
        1 => raw.first().map(|b| Value::Bool(*b == 0xFF)),
        2 => raw.first().map(|b| Value::Int(i64::from(*b))),
        3 => (raw.len() >= 2).then(|| Value::Int(i64::from(i16::from_le_bytes([raw[0], raw[1]])))),
        4 => (raw.len() >= 4)
            .then(|| Value::Int(i64::from(i32::from_le_bytes(raw[..4].try_into().unwrap())))),
        5 | 15 => {
            (raw.len() >= 8).then(|| Value::Int(i64::from_le_bytes(raw[..8].try_into().unwrap())))
        }
        6 => (raw.len() >= 4)
            .then(|| Value::Float(f64::from(f32::from_le_bytes(raw[..4].try_into().unwrap())))),
        7 => {
            (raw.len() >= 8).then(|| Value::Float(f64::from_le_bytes(raw[..8].try_into().unwrap())))
        }
        8 => {
            if raw.len() < 8 {
                return None;
            }
            ole_date_iso(f64::from_le_bytes(raw[..8].try_into().unwrap())).map(Value::Str)
        }
        9 | 11 | 13 => Some(Value::Bytes(raw)),
        10 | 12 => Some(Value::Str(decode_text(raw, column.codepage))),
        14 => (raw.len() >= 4)
            .then(|| Value::Int(i64::from(u32::from_le_bytes(raw[..4].try_into().unwrap())))),
        16 => (raw.len() >= 16).then(|| Value::Str(uuid_bytes_le(&raw[..16]))),
        17 => (raw.len() >= 2).then(|| Value::Int(i64::from(u16::from_le_bytes([raw[0], raw[1]])))),
        _ => Some(Value::Bytes(raw)),
    }
}

fn uuid_bytes_le(b: &[u8]) -> String {
    let swapped = [b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6]];
    let h1 = hex(&swapped);
    let h2 = hex(&b[8..16]);
    format!(
        "{}-{}-{}-{}-{}",
        &h1[0..8],
        &h1[8..12],
        &h1[12..16],
        &h2[0..4],
        &h2[4..16]
    )
}

const CP1252_HIGH: [u16; 32] = [
    0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
    0x0152, 0, 0x017D, 0, 0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC,
    0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
];

fn push_escape(out: &mut String, byte: u8) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    out.push('\\');
    out.push('x');
    out.push(DIGITS[(byte >> 4) as usize] as char);
    out.push(DIGITS[(byte & 15) as usize] as char);
}

/// `bytes.decode(CODEPAGE_MAP.get(codepage, "cp1252"), errors="backslashreplace").rstrip("\x00")`
pub fn decode_text(raw: &[u8], codepage: i64) -> String {
    let mut out = String::with_capacity(raw.len());
    match codepage {
        1200 => {
            let mut padded;
            let buf: &[u8] = if raw.len() % 2 == 1 {
                padded = raw.to_vec();
                padded.push(0);
                &padded
            } else {
                raw
            };
            let n = buf.len() / 2;
            let unit = |i: usize| u32::from(u16::from_le_bytes([buf[2 * i], buf[2 * i + 1]]));
            let mut i = 0;
            while i < n {
                let u = unit(i);
                if !(0xD800..=0xDFFF).contains(&u) {
                    out.push(char::from_u32(u).unwrap());
                    i += 1;
                    continue;
                }
                if u <= 0xDBFF && i + 1 < n {
                    let u2 = unit(i + 1);
                    if (0xDC00..=0xDFFF).contains(&u2) {
                        out.push(
                            char::from_u32(0x10000 + ((u - 0xD800) << 10) + (u2 - 0xDC00)).unwrap(),
                        );
                        i += 2;
                        continue;
                    }
                }
                push_escape(&mut out, buf[2 * i]);
                push_escape(&mut out, buf[2 * i + 1]);
                i += 1;
            }
        }
        20127 => {
            for &b in raw {
                if b < 0x80 {
                    out.push(b as char);
                } else {
                    push_escape(&mut out, b);
                }
            }
        }
        _ => {
            for &b in raw {
                if (0x80..0xA0).contains(&b) {
                    match CP1252_HIGH[(b - 0x80) as usize] {
                        0 => push_escape(&mut out, b),
                        c => out.push(char::from_u32(u32::from(c)).unwrap()),
                    }
                } else {
                    out.push(b as char);
                }
            }
        }
    }
    let trimmed = out.trim_end_matches('\0').len();
    out.truncate(trimmed);
    out
}

/// `(datetime(1899, 12, 30) + timedelta(days=days)).isoformat()`, None where Python raises
/// OverflowError/ValueError. Mirrors CPython's float `timedelta` accumulation and
/// round-half-even of the leftover microseconds.
pub fn ole_date_iso(days: f64) -> Option<String> {
    if !days.is_finite() {
        return None;
    }
    let int_part = days.trunc();
    let frac_part = days - int_part;
    if int_part.abs() > 1.0e12 {
        return None;
    }
    let mut us: i128 = (int_part as i128) * 86_400_000_000;
    let mut leftover = 0.0f64;
    if frac_part != 0.0 {
        let scaled = 86_400_000_000.0f64 * frac_part;
        let whole = scaled.trunc();
        us += whole as i128;
        leftover += scaled - whole;
    }
    if leftover != 0.0 {
        let mut whole_us = leftover.round();
        if (whole_us - leftover).abs() == 0.5 {
            let odd = (us & 1) as f64;
            whole_us = 2.0 * ((leftover + odd) * 0.5).round() - odd;
        }
        us += whole_us as i128;
    }
    let day_us: i128 = 86_400_000_000;
    let delta_days = us.div_euclid(day_us);
    if delta_days.abs() > 999_999_999 {
        return None;
    }
    let in_day = us.rem_euclid(day_us) as i64;
    // Proleptic Gregorian ordinal of 1899-12-30 (date.toordinal()).
    let ordinal = 693_594i128 + delta_days;
    if !(1..=3_652_059).contains(&ordinal) {
        return None;
    }
    let (y, m, d) = ordinal_to_ymd(ordinal as i64);
    let secs = in_day / 1_000_000;
    let micro = in_day % 1_000_000;
    let (hh, mm, ss) = (secs / 3600, (secs / 60) % 60, secs % 60);
    Some(if micro != 0 {
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{micro:06}")
    } else {
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}")
    })
}

/// CPython `ord_to_ymd`.
fn ordinal_to_ymd(ordinal: i64) -> (i64, i64, i64) {
    const DI400Y: i64 = 146_097;
    const DI100Y: i64 = 36_524;
    const DI4Y: i64 = 1_461;
    let mut n = ordinal - 1;
    let n400 = n / DI400Y;
    n %= DI400Y;
    let mut year = n400 * 400 + 1;
    let n100 = n / DI100Y;
    n %= DI100Y;
    let n4 = n / DI4Y;
    n %= DI4Y;
    let n1 = n / 365;
    n %= 365;
    year += n100 * 100 + n4 * 4 + n1;
    if n1 == 4 || n100 == 4 {
        return (year - 1, 12, 31);
    }
    let leap = n1 == 3 && (n4 != 24 || n100 == 3);
    const BEFORE: [i64; 13] = [0, 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let before = |m: usize| BEFORE[m] + i64::from(m > 2 && leap);
    let mut month = ((n + 50) >> 5) as usize;
    if before(month) > n {
        month -= 1;
    }
    (year, month as i64, n - before(month) + 1)
}

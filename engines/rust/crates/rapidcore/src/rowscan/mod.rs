//! Read-only, profile-aware key projection for the JSONL artifact viewer.
//! Python owns ordering, Unicode and numeric conversions, and exceptional rows.

use serde::de::Deserializer;
use serde_json::value::RawValue;

use event_time::{event_ticks, is_py_ascii_space};
use profile::{Resolver, Scalar, Table};
use row::{Row, RowVisitor, Wanted};

mod event_time;
mod filter;
mod profile;
mod py;
mod reader;
mod row;

type ProjectedRow = (u64, u64, pyo3::PyObject);

pub(crate) fn register(module: &pyo3::Bound<'_, pyo3::types::PyModule>) -> pyo3::PyResult<()> {
    py::register(module)?;
    filter::register(module)
}

enum Outcome {
    Missing,
    Integer(i64),
    Unparsed,
    DeferRow,
    Container,
    Bool(bool),
    Float(f64),
    Text(String),
}

struct Projection {
    wanted: Wanted,
    table: Table,
    time_keys: usize,
}

impl Projection {
    fn evaluate(&self, stripped: &[u8]) -> Outcome {
        // CPython detects UTF-16/32 automatically and enforces interpreter-specific
        // nesting and integer literal limits. Preserve its value or exception.
        if stripped.get(1) == Some(&0) || needs_python_json(stripped) {
            return Outcome::DeferRow;
        }
        let Ok(text) = std::str::from_utf8(stripped) else {
            return Outcome::DeferRow;
        };
        let mut slots = vec![None; self.wanted.len()];
        let mut deserializer = serde_json::Deserializer::from_str(text);
        let visitor = RowVisitor {
            wanted: &self.wanted,
            slots: &mut slots,
        };
        let Ok(row) = deserializer.deserialize_map(visitor) else {
            return Outcome::DeferRow;
        };
        if deserializer.end().is_err() {
            return Outcome::DeferRow;
        }
        self.classify(&row, &slots).unwrap_or(Outcome::DeferRow)
    }

    fn classify<'a>(
        &'a self,
        row: &Row<'a>,
        slots: &[Option<&'a RawValue>],
    ) -> Result<Outcome, Defer> {
        let resolver = Resolver::new(&self.table, row, slots)?;
        if !resolver.details_is_mapping {
            return Ok(Outcome::Missing);
        }
        if self.time_keys > 0 {
            return chronological(&resolver, self.time_keys);
        }
        Ok(match resolver.get(0)? {
            Scalar::Missing | Scalar::Null => Outcome::Missing,
            Scalar::Container => Outcome::Container,
            Scalar::Bool(value) => Outcome::Bool(value),
            Scalar::Int(Some(value)) => Outcome::Integer(value),
            Scalar::Int(None) => return Err(Defer),
            Scalar::Float(value) => Outcome::Float(value),
            Scalar::Str(text) if is_blank(&text)? => Outcome::Missing,
            Scalar::Str(text) => Outcome::Text(text.into_owned()),
        })
    }
}

/// The record cannot be decided here.
struct Defer;

/// `sort_value(row, "timestamp")` then `SortKeyCollector.add` in chronological mode.
fn chronological(resolver: &Resolver<'_>, time_keys: usize) -> Result<Outcome, Defer> {
    for slot in 0..time_keys {
        let value = match resolver.get(slot)? {
            Scalar::Missing | Scalar::Null | Scalar::Container => continue,
            Scalar::Str(text) => {
                if is_blank(&text)? {
                    continue;
                }
                text
            }
            // A number or boolean is a value, but never a time.
            Scalar::Float(number) if !number.is_finite() => return Ok(Outcome::Missing),
            Scalar::Bool(_) | Scalar::Int(_) | Scalar::Float(_) => return Ok(Outcome::Unparsed),
        };
        let Some((value_ticks, has_offset)) = event_ticks(&value)? else {
            // WHY: the Python fallback may still read ISO date-only evidence.
            return Ok(Outcome::Text(value.into_owned()));
        };
        // WHY: supplemental precision can refine, but never supply, a recorded UTC offset.
        if has_offset {
            if let Scalar::Str(precise) = resolver.get(time_keys + slot)? {
                if let Some((precise_ticks, true)) = event_ticks(&precise)? {
                    if precise_ticks.div_euclid(10) == value_ticks.div_euclid(10) {
                        return Ok(Outcome::Integer(precise_ticks));
                    }
                }
            }
        }
        return Ok(Outcome::Integer(value_ticks));
    }
    Ok(Outcome::Missing)
}

/// `not value.strip()`. Text made only of non-ASCII whitespace is left to Python's Unicode tables.
fn is_blank(text: &str) -> Result<bool, Defer> {
    if text.is_ascii() {
        return Ok(text.bytes().all(is_py_ascii_space));
    }
    let blank = text
        .chars()
        .all(|character| character.is_whitespace() || matches!(character, '\u{1c}'..='\u{1f}'));
    if blank {
        Err(Defer)
    } else {
        Ok(false)
    }
}

// 640 is CPython's smallest configurable integer string limit. 128 opening
// delimiters (including any in strings) are a conservative bound on depth.
fn needs_python_json(line: &[u8]) -> bool {
    const LONG_DIGIT_RUN: usize = 640;
    if line.len() >= 128 && memchr::memchr2_iter(b'{', b'[', line).nth(127).is_some() {
        return true;
    }
    if line.len() < LONG_DIGIT_RUN {
        return false;
    }
    // A run of LONG_DIGIT_RUN digits covers one of these positions.
    let mut position = LONG_DIGIT_RUN / 2;
    while position < line.len() {
        if line[position].is_ascii_digit() {
            let before = line[..position]
                .iter()
                .rev()
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            let after = line[position..]
                .iter()
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            if before + after >= LONG_DIGIT_RUN {
                return true;
            }
        }
        position += LONG_DIGIT_RUN / 2;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supplemental_precision_without_offset_cannot_change_native_sort_order() {
        let projection = Projection {
            wanted: [("timestamp".into(), 0), ("timestamp_100ns".into(), 1)].into(),
            table: Table::new(),
            time_keys: 1,
        };
        for (record, expected) in [
            (
                br#"{"details":{"timestamp":"2024-01-01T00:00:00Z","timestamp_100ns":"2024-01-01T00:00:00.0000007"}}"#.as_slice(),
                133_485_408_000_000_000,
            ),
            (
                br#"{"details":{"timestamp":"2024-01-01T00:00:00Z","timestamp_100ns":"2024-01-01T09:00:00.0000007+09:00"}}"#.as_slice(),
                133_485_408_000_000_007,
            ),
        ] {
            assert!(matches!(projection.evaluate(record), Outcome::Integer(ticks) if ticks == expected));
        }
    }
}

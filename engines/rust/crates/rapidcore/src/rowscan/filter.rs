//! Project path containment and artifact time from the same numbered lines as sort.
//! Ambiguous rows are returned verbatim to the Python matcher, in record order.
#![allow(clippy::useless_conversion)]

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde_json::{Map, Value};

use super::event_time::event_ticks;
use super::reader::{RecordReader, BATCH_RECORDS};
use super::{needs_python_json, ProjectedRow};

/// Coded columns and their lengths, and whether a profile can supply any time field.
type ProfileSpecs = HashMap<String, (HashMap<String, usize>, bool)>;

enum Decision {
    Match(bool),
    Micros(i64),
    Defer(Vec<u8>),
}

#[pyclass]
struct FilterScan {
    reader: RecordReader,
    needle: String,
    time_keys: Vec<String>,
    profiles: ProfileSpecs,
}

/// A profile can change the time or raise when expanding even an unrelated coded
/// column. Let Python handle those rows before applying any predicate to them.
fn profile_safe(row: &Map<String, Value>, profiles: &ProfileSpecs, uses_time: bool) -> bool {
    if profiles.is_empty() {
        return true;
    }
    let reference = match row.get("profile_ref") {
        None | Some(Value::Null) => return true,
        Some(Value::String(name)) => name,
        _ => return false,
    };
    let Some((codes, supplies_time)) = profiles.get(reference) else {
        return true;
    };
    let Some(details) = row.get("details").and_then(Value::as_object) else {
        return false;
    };
    if uses_time && *supplies_time {
        return false;
    }
    if row
        .get("path")
        .is_some_and(|p| !p.is_string() && !p.is_null())
    {
        return false;
    }
    codes.iter().all(|(key, length)| match details.get(key) {
        Some(Value::Number(n)) => n
            .as_i64()
            .is_some_and(|i| i >= -(*length as i64) && i < *length as i64),
        _ => true,
    })
}

/// Only the common ISO UTC form. Python handles all other forms, numeric epochs,
/// and falling through an unparseable timestamp to the next field.
fn utc_micros(text: &str) -> Option<i64> {
    let text = text.trim_matches(' ');
    let base = text
        .strip_suffix("+00:00")
        .or_else(|| text.strip_suffix('Z'))
        .or_else(|| text.strip_suffix('z'))
        .unwrap_or(text);
    let bytes = base.as_bytes();
    if bytes.len() < 19
        || (bytes.len() > 19 && (bytes[19] != b'.' || !bytes[20..].iter().all(u8::is_ascii_digit)))
    {
        return None;
    }
    event_ticks(base)
        .ok()
        .flatten()
        .map(|(ticks, _)| ticks / 10)
}

fn decide(
    line: &[u8],
    needle: &str,
    time_keys: &[String],
    profiles: &ProfileSpecs,
) -> Option<Decision> {
    // A full strict parse checks invalid JSON in unrelated fields and bounds recursion.
    if needs_python_json(line) {
        return None;
    }
    let Value::Object(row) = serde_json::from_slice(line).ok()? else {
        return None;
    };
    if !profile_safe(&row, profiles, !time_keys.is_empty()) {
        return None;
    }
    if !needle.is_empty() {
        let path = match row.get("path") {
            Some(Value::String(s)) if !s.is_empty() => s,
            None | Some(Value::Null | Value::String(_)) => match row.get("source_path") {
                Some(Value::String(s)) => s,
                None | Some(Value::Null) => "",
                _ => return None,
            },
            _ => return None,
        };
        if !path.is_ascii() {
            return None; // Python's NFC + casefold tables depend on its Unicode version.
        }
        if !path.to_ascii_lowercase().contains(needle) {
            return Some(Decision::Match(false));
        }
    }
    if time_keys.is_empty() {
        return Some(Decision::Match(true));
    }
    if let Some(details) = row.get("details").and_then(Value::as_object) {
        for field in time_keys {
            match details.get(field) {
                None | Some(Value::Null | Value::Array(_) | Value::Object(_)) => continue,
                Some(Value::String(s)) if s.is_empty() => continue,
                Some(Value::String(s)) => return utc_micros(s).map(Decision::Micros),
                _ => return None,
            }
        }
    }
    Some(Decision::Match(false))
}

#[pymethods]
impl FilterScan {
    #[new]
    fn new(
        py: Python<'_>,
        path: PathBuf,
        needle: String,
        time_keys: Vec<String>,
        profiles: ProfileSpecs,
    ) -> PyResult<Self> {
        Ok(Self {
            reader: py.allow_threads(|| RecordReader::open(&path))?,
            needle,
            time_keys,
            profiles,
        })
    }

    /// Each value is a decided boolean, UTC microseconds from 1601, or the original
    /// bytes for Python. One bounded batch keeps early exits and memory local.
    #[pyo3(signature = (max_records=BATCH_RECORDS))]
    fn next_batch(
        &mut self,
        py: Python<'_>,
        max_records: usize,
    ) -> PyResult<(bool, Vec<ProjectedRow>)> {
        if max_records == 0 {
            return Err(PyValueError::new_err("max_records must be positive"));
        }
        let (done, batch) = py.allow_threads(|| -> io::Result<_> {
            let mut batch = Vec::new();
            let done = self.reader.batch(|line, offset, line_number| {
                let value = decide(line, &self.needle, &self.time_keys, &self.profiles)
                    .unwrap_or_else(|| Decision::Defer(line.to_owned()));
                batch.push((offset, line_number, value));
                batch.len() < max_records
            })?;
            // A visitor stop only fills this batch. Python may need more input
            // if a deferred record turns out to be malformed.
            Ok((done && batch.len() < max_records, batch))
        })?;
        let values = batch
            .into_iter()
            .map(|(offset, number, value)| {
                let value = match value {
                    Decision::Match(v) => v.into_py(py),
                    Decision::Micros(t) => t.into_py(py),
                    Decision::Defer(line) => PyBytes::new_bound(py, &line).into_py(py),
                };
                (offset, number, value)
            })
            .collect();
        Ok((done, values))
    }
}

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<FilterScan>()
}

// PyO3 0.22 expands PyResult methods with a redundant conversion.
#![allow(clippy::useless_conversion)]

use std::path::PathBuf;
use std::time::UNIX_EPOCH;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyList};

use super::profile::Table;
use super::reader::RecordReader;
use super::row::Wanted;
use super::{Outcome, ProjectedRow, Projection};

#[pyclass]
struct SortKeyScan {
    reader: RecordReader,
    projection: Projection,
    remaining: u64,
    #[pyo3(get)]
    size: u64,
    #[pyo3(get)]
    mtime_ns: i128,
}

#[pymethods]
impl SortKeyScan {
    #[new]
    fn new(
        py: Python<'_>,
        path: PathBuf,
        names: Vec<String>,
        time_keys: usize,
        table_json: String,
        remaining: u64,
    ) -> PyResult<Self> {
        py.allow_threads(move || {
            let wanted: Wanted = names
                .into_iter()
                .enumerate()
                .map(|(i, key)| (key, i))
                .collect();
            let invalid = || PyValueError::new_err("invalid sort projection");
            if wanted.is_empty()
                || wanted.values().any(|i| *i >= wanted.len())
                || time_keys > wanted.len() / 2
            {
                return Err(invalid());
            }
            let table: Table = serde_json::from_str(&table_json)
                .map_err(|err| PyValueError::new_err(err.to_string()))?;
            if table
                .values()
                .any(|entry| entry.codes.keys().any(|i| *i >= wanted.len()))
            {
                return Err(invalid());
            }
            let reader = RecordReader::open(&path)?;
            let metadata = reader.handle.get_ref().metadata()?;
            let mtime_ns = match metadata.modified()?.duration_since(UNIX_EPOCH) {
                Ok(after) => after.as_nanos() as i128,
                Err(before) => -(before.duration().as_nanos() as i128),
            };
            Ok(Self {
                reader,
                projection: Projection {
                    wanted,
                    table,
                    time_keys,
                },
                remaining,
                size: metadata.len(),
                mtime_ns,
            })
        })
    }

    /// Return (done, byte progress, records). A deferred value is the original line
    /// as bytes, including its physical line number for the Python decoder's warning.
    fn next_batch(&mut self, py: Python<'_>) -> PyResult<(bool, u64, Vec<ProjectedRow>)> {
        let mut rows = Vec::new();
        let complete = py.allow_threads(|| {
            self.reader.batch(|line, offset, number| {
                if self.remaining == 0 {
                    return false;
                }
                self.remaining -= 1;
                let value = self.projection.evaluate(line);
                let raw = matches!(value, Outcome::DeferRow).then(|| line.to_vec());
                rows.push((offset, number, value, raw));
                true
            })
        })?;
        let result = rows
            .into_iter()
            .map(|(offset, number, value, raw)| {
                let value = match value {
                    Outcome::Missing => py.None(),
                    Outcome::Integer(i) => i.into_py(py),
                    Outcome::Unparsed => true.into_py(py),
                    Outcome::Bool(b) => b.into_py(py),
                    Outcome::Float(f) => f.into_py(py),
                    Outcome::Text(s) => s.into_py(py),
                    Outcome::Container => PyList::empty_bound(py).into_py(py),
                    Outcome::DeferRow => {
                        PyBytes::new_bound(py, raw.as_ref().expect("deferred line")).into_py(py)
                    }
                };
                (offset, number, value)
            })
            .collect();
        Ok((complete, self.reader.position, result))
    }
}

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<SortKeyScan>()
}

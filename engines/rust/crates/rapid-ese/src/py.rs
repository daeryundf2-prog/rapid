//! CPython adapter. A table walk holds the extracted schema, not a copy of the
//! database or a buffer of decoded rows. Each call consumes one leaf payload.
#![allow(clippy::useless_conversion)]
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyString};

use crate::values::{parse_column_value, Value};
use crate::{Column, Field, Record};

#[pyclass(module = "rapid_ese_native", frozen)]
struct RecordDecoder {
    columns: Vec<(Py<PyString>, Column)>,
}

#[pymethods]
impl RecordDecoder {
    #[new]
    fn new(columns: Vec<(Py<PyString>, Column)>) -> Self {
        Self { columns }
    }

    /// Write ordinary values in schema order. None delegates the entire record;
    /// otherwise Python resumes at the returned index, with the preceding
    /// entries already in the row (including duplicate-name overwrites).
    fn decode_into(
        &self,
        row: &Bound<'_, PyDict>,
        data: &[u8],
        new_format: bool,
        small: bool,
    ) -> PyResult<Option<usize>> {
        let Some(record) = Record::new(data, new_format, small) else {
            return Ok(None);
        };
        for (index, (name, col)) in self.columns.iter().enumerate() {
            let raw = match record.field(col) {
                Field::Reference => return Ok(Some(index)),
                Field::Null => continue,
                Field::Inline(raw) => raw,
            };
            // Materialize binary columns directly from the borrowed input.
            let key = name.bind(row.py());
            match parse_column_value(col, raw) {
                Some(Value::Bytes(value)) => {
                    row.set_item(key, PyBytes::new_bound(row.py(), value))?
                }
                Some(Value::Bool(value)) => row.set_item(key, value)?,
                Some(Value::Int(value)) => row.set_item(key, value)?,
                Some(Value::Float(value)) => row.set_item(key, value)?,
                Some(Value::Str(value)) => row.set_item(key, value)?,
                None => (),
            }
        }
        Ok(Some(self.columns.len()))
    }
}

#[pyfunction]
fn engine_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[pymodule]
fn rapid_ese_native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("ABI_VERSION", 1u32)?;
    module.add("SOURCE_DIGEST", env!("RAPID_NATIVE_SOURCE_DIGEST"))?;
    module.add(
        "BUILD_COMMIT",
        option_env!("RAPID_NATIVE_BUILD_COMMIT").unwrap_or(""),
    )?;
    module.add_class::<RecordDecoder>()?;
    module.add_function(wrap_pyfunction!(engine_version, module)?)?;
    Ok(())
}

//! Key and value objects handed to Python.

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyList, PyString};

use crate::hive::{Key, Value, ValueData};
use crate::text;

#[pyclass(name = "NativeRegistryKey", module = "rapid_registry_native", frozen)]
pub struct PyKey {
    #[pyo3(get)]
    pub(super) offset: u32,
    name: Py<PyString>,
    name_encoding: &'static str,
    #[pyo3(get)]
    flags: u16,
    #[pyo3(get)]
    last_written_filetime: u64,
    #[pyo3(get)]
    parent_offset: u32,
    #[pyo3(get)]
    pub(super) subkey_count: u32,
    #[pyo3(get)]
    pub(super) subkey_list_offset: u32,
    #[pyo3(get)]
    pub(super) value_count: u32,
    #[pyo3(get)]
    pub(super) value_list_offset: u32,
    #[pyo3(get)]
    allocated: bool,
}

#[pymethods]
impl PyKey {
    #[getter]
    fn name(&self, py: Python<'_>) -> Py<PyString> {
        self.name.clone_ref(py)
    }

    #[getter]
    fn name_encoding<'py>(&self, py: Python<'py>) -> Bound<'py, PyString> {
        PyString::intern_bound(py, self.name_encoding)
    }

    #[getter]
    fn last_written_at(&self) -> String {
        text::filetime_to_iso_ticks(self.last_written_filetime)
    }

    fn __repr__(&self, py: Python<'_>) -> String {
        format!(
            "NativeRegistryKey(offset={}, name={:?})",
            self.offset,
            self.name.bind(py).to_string()
        )
    }
}

#[pyclass(name = "NativeRegistryValue", module = "rapid_registry_native", frozen)]
pub struct PyValue {
    #[pyo3(get)]
    offset: u32,
    name: Py<PyString>,
    name_encoding: &'static str,
    #[pyo3(get)]
    value_type: u32,
    #[pyo3(get)]
    data_size: u32,
    #[pyo3(get)]
    data_offset: u32,
    #[pyo3(get)]
    inline: bool,
    #[pyo3(get)]
    flags: u16,
    #[pyo3(get)]
    allocated: bool,
}

#[pymethods]
impl PyValue {
    #[getter]
    fn name(&self, py: Python<'_>) -> Py<PyString> {
        self.name.clone_ref(py)
    }

    #[getter]
    fn name_encoding<'py>(&self, py: Python<'py>) -> Bound<'py, PyString> {
        PyString::intern_bound(py, self.name_encoding)
    }

    fn __repr__(&self, py: Python<'_>) -> String {
        format!(
            "NativeRegistryValue(offset={}, name={:?})",
            self.offset,
            self.name.bind(py).to_string()
        )
    }
}

impl PyValue {
    /// Core value for data reads (which never look at the name).
    pub(super) fn core(&self) -> Value {
        Value {
            offset: self.offset,
            name: String::new(),
            name_encoding: self.name_encoding,
            value_type: self.value_type,
            data_size: self.data_size,
            data_offset: self.data_offset,
            inline: self.inline,
            flags: self.flags,
            allocated: self.allocated,
        }
    }
}

pub(super) fn py_key(py: Python<'_>, key: Key) -> PyResult<Py<PyKey>> {
    Py::new(
        py,
        PyKey {
            offset: key.offset,
            name: PyString::new_bound(py, &key.name).unbind(),
            name_encoding: key.name_encoding,
            flags: key.flags,
            last_written_filetime: key.last_written_filetime,
            parent_offset: key.parent_offset,
            subkey_count: key.subkey_count,
            subkey_list_offset: key.subkey_list_offset,
            value_count: key.value_count,
            value_list_offset: key.value_list_offset,
            allocated: key.allocated,
        },
    )
}

pub(super) fn py_value(py: Python<'_>, value: Value) -> PyResult<Py<PyValue>> {
    Py::new(
        py,
        PyValue {
            offset: value.offset,
            name: PyString::new_bound(py, &value.name).unbind(),
            name_encoding: value.name_encoding,
            value_type: value.value_type,
            data_size: value.data_size,
            data_offset: value.data_offset,
            inline: value.inline,
            flags: value.flags,
            allocated: value.allocated,
        },
    )
}

pub(super) fn value_data_object(py: Python<'_>, data: ValueData) -> PyObject {
    match data {
        ValueData::Text(text) => text.into_py(py),
        ValueData::MultiText(items) => PyList::new_bound(py, items).into_any().unbind(),
        ValueData::Integer(number) => number.into_py(py),
        ValueData::Bytes(raw) => PyBytes::new_bound(py, &raw).into_any().unbind(),
    }
}

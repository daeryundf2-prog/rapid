//! The `iter_keys` iterator.

use pyo3::prelude::*;
use pyo3::types::{PyString, PyTuple};

use super::objects::{py_key, PyKey};
use super::PyReader;
use crate::hive::{ErrorJournal, KeyWalk, WalkEntry};

pub(super) struct PyEntry {
    pub(super) parts: Py<PyTuple>,
    pub(super) key: Py<PyKey>,
    pub(super) offset: u32,
    pub(super) subkey_count: u32,
    pub(super) subkey_list_offset: u32,
}

impl WalkEntry for PyEntry {
    fn offset(&self) -> u32 {
        self.offset
    }
    fn subkey_count(&self) -> u32 {
        self.subkey_count
    }
    fn subkey_list_offset(&self) -> u32 {
        self.subkey_list_offset
    }
}

/// Iterator returned by `RegistryReader.iter_keys`: yields (components tuple, key).
#[pyclass(module = "rapid_registry_native")]
pub struct PyKeyWalk {
    pub(super) reader: Py<PyReader>,
    pub(super) walk: KeyWalk<PyEntry>,
}

#[pymethods]
impl PyKeyWalk {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__(&mut self, py: Python<'_>) -> PyResult<Option<(Py<PyTuple>, Py<PyKey>)>> {
        let reader = self.reader.bind(py).try_borrow()?;
        let mut journal = ErrorJournal::new();
        let mut failure: Option<PyErr> = None;
        let walk = &mut self.walk;
        let next = reader.read(|hive| {
            walk.next_entry(hive, &mut journal, |parent, key| {
                let parent_parts = parent.parts.bind(py);
                let name = PyString::new_bound(py, &key.name);
                let mut items: Vec<Bound<'_, PyAny>> = parent_parts.iter().collect();
                items.push(name.into_any());
                let parts = PyTuple::new_bound(py, items);
                let (offset, subkey_count, subkey_list_offset) =
                    (key.offset, key.subkey_count, key.subkey_list_offset);
                let key = match py_key(py, key) {
                    Ok(key) => key,
                    Err(error) => {
                        failure.get_or_insert(error);
                        Py::clone_ref(&parent.key, py)
                    }
                };
                PyEntry {
                    parts: parts.unbind(),
                    key,
                    offset,
                    subkey_count,
                    subkey_list_offset,
                }
            })
        })?;
        let next = next.map(|entry| (entry.parts.clone_ref(py), entry.key.clone_ref(py)));
        reader.flush(py, journal)?;
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(next)
    }
}

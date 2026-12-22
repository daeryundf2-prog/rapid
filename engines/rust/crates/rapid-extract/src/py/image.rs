//! Offline volume-image bindings: namespace, metadata and audited reads.

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::pypath::PyPath;
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

fn image_result<T>(
    py: Python<'_>,
    result: crate::image::Audited<T>,
) -> PyResult<(T, crate::image::Ranges)> {
    match result {
        Ok(output) => Ok(output),
        Err((message, ranges)) => {
            let category = message
                .split_once(':')
                .map(|(prefix, _)| prefix)
                .filter(|prefix| {
                    matches!(
                        *prefix,
                        "sharing-violation"
                            | "access-denied"
                            | "bitlocker-locked"
                            | "bitlocker-encrypted"
                    )
                });
            let error = PyRuntimeError::new_err(message.clone());
            error.value_bound(py).setattr("image_byte_ranges", ranges)?;
            if let Some(category) = category {
                error.value_bound(py).setattr("error_category", category)?;
            }
            Err(error)
        }
    }
}

/// An open, indexed offline image. Its metadata cache and per-query audit log are
/// shared by successive calls. Serialize operations when used from multiple threads.
#[pyclass]
pub(super) struct NtfsImageIndex {
    index: Mutex<crate::image::ImageIndex>,
}

#[pymethods]
impl NtfsImageIndex {
    fn list_files(&self, py: Python<'_>) -> PyResult<Vec<String>> {
        py.allow_threads(|| {
            self.index
                .lock()
                .map(|index| index.list_files())
                .map_err(|_| PyRuntimeError::new_err("image index lock poisoned"))
        })
    }

    fn list_metadata(&self, py: Python<'_>) -> PyResult<Vec<(String, u64, i128)>> {
        py.allow_threads(|| {
            self.index
                .lock()
                .map_err(|_| PyRuntimeError::new_err("image index lock poisoned"))?
                .list_metadata()
                .map_err(PyRuntimeError::new_err)
        })
    }

    fn list_reparse_tags(&self, py: Python<'_>) -> PyResult<BTreeMap<String, u32>> {
        py.allow_threads(|| {
            self.index
                .lock()
                .map(|index| index.list_reparse_tags())
                .map_err(|_| PyRuntimeError::new_err("image index lock poisoned"))
        })
    }

    fn read_file(
        &self,
        py: Python<'_>,
        relative_path: &str,
        offset: u64,
        length: usize,
    ) -> PyResult<(Py<PyBytes>, crate::image::Ranges)> {
        let result = py.allow_threads(|| {
            self.index
                .lock()
                .map_err(|_| PyRuntimeError::new_err("image index lock poisoned"))
                .map(|mut index| index.read(relative_path, offset, length))
        })?;
        let (bytes, ranges) = image_result(py, result)?;
        Ok((PyBytes::new_bound(py, &bytes).unbind(), ranges))
    }
}

/// Build the namespace once and return the handle plus all index-build physical reads.
#[pyfunction]
pub(super) fn open_ntfs_image(
    py: Python<'_>,
    path: PyPath,
) -> PyResult<(NtfsImageIndex, crate::image::Ranges)> {
    let (index, ranges) = image_result(
        py,
        py.allow_threads(|| crate::image::ImageIndex::open(&path.0)),
    )?;
    Ok((
        NtfsImageIndex {
            index: Mutex::new(index),
        },
        ranges,
    ))
}

/// Exact relative names in a regular, offline volume image and the physical ranges read.
#[pyfunction]
pub(super) fn list_ntfs_image(
    py: Python<'_>,
    path: PyPath,
) -> PyResult<(Vec<String>, crate::image::Ranges)> {
    image_result(py, py.allow_threads(|| crate::image::list(&path.0)))
}

/// A bounded slice of the unnamed stream and the physical ranges read, including metadata.
#[pyfunction]
pub(super) fn read_ntfs_image(
    py: Python<'_>,
    path: PyPath,
    relative_path: String,
    offset: u64,
    length: usize,
) -> PyResult<(Py<PyBytes>, crate::image::Ranges)> {
    let (data, ranges) = image_result(
        py,
        py.allow_threads(|| crate::image::read(&path.0, &relative_path, offset, length)),
    )?;
    Ok((PyBytes::new_bound(py, &data).unbind(), ranges))
}

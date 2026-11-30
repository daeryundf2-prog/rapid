// PyO3 0.22's pyfunction expansion trips clippy::useless_conversion on PyResult.
#![allow(clippy::useless_conversion)]

use std::fs::File;
use std::io;

use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::{map_batch, scan_file, Hashes};

type ScanRow = (Py<PyBytes>, Option<Hashes>, Option<i32>, Option<i32>);

// The Python caller owns the checked descriptor across the entire read. Clone it
// before releasing the GIL, so Rust cannot close or outlive the caller's handle.
#[cfg(unix)]
fn duplicate(descriptor: isize) -> io::Result<File> {
    use std::os::fd::BorrowedFd;
    // SAFETY: _scan_file retains the open Python stream until scan_handle returns.
    let borrowed = unsafe { BorrowedFd::borrow_raw(descriptor as i32) };
    borrowed.try_clone_to_owned().map(File::from)
}

#[cfg(windows)]
fn duplicate(descriptor: isize) -> io::Result<File> {
    use std::os::windows::io::BorrowedHandle;
    // SAFETY: _scan_file retains the owner of the underlying Win32 handle.
    let borrowed = unsafe { BorrowedHandle::borrow_raw(descriptor as _) };
    borrowed.try_clone_to_owned().map(File::from)
}

#[pyfunction]
fn scan_handle(py: Python<'_>, descriptor: isize, hash: bool) -> ScanRow {
    let file = duplicate(descriptor);
    let scan = py.allow_threads(|| scan_file(file, hash));
    (
        PyBytes::new_bound(py, &scan.head).unbind(),
        scan.hashes,
        scan.head_error,
        scan.hash_error,
    )
}

#[pyfunction]
fn scan_files(py: Python<'_>, jobs: Vec<PyObject>, threads: usize) -> PyResult<Vec<PyObject>> {
    // Both backends acquire and verify the descriptor through the same Python
    // gate, including CPython's platform-specific device and inode semantics.
    let checked = py
        .import_bound("rapidtriage.core.collection_index")?
        .getattr("_scan_file")?
        .unbind();
    let reader = pyo3::wrap_pyfunction_bound!(scan_handle, py)?.unbind();
    let rows = py.allow_threads(|| {
        map_batch(&jobs, threads, |job| {
            Python::with_gil(|py| checked.call1(py, (job, &reader)))
        })
    })?;
    rows.into_iter().collect()
}

#[pyfunction]
fn engine_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[pymodule]
fn rapid_collect_native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("ABI_VERSION", 1)?;
    module.add("SOURCE_DIGEST", env!("RAPID_NATIVE_SOURCE_DIGEST"))?;
    module.add(
        "BUILD_COMMIT",
        option_env!("RAPID_NATIVE_BUILD_COMMIT").unwrap_or(""),
    )?;
    module.add_function(wrap_pyfunction!(engine_version, module)?)?;
    module.add_function(wrap_pyfunction!(crate::stat::list_entries, module)?)?;
    module.add_function(wrap_pyfunction!(scan_files, module)?)?;
    Ok(())
}

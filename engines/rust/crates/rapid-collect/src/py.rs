// PyO3 0.22's pyfunction expansion trips clippy::useless_conversion on PyResult.
#![allow(clippy::useless_conversion)]

use std::path::PathBuf;

use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::{map_batch, scan_file, Hashes};

type ScanRow = (Py<PyBytes>, Option<Hashes>, Option<i32>, Option<i32>);

#[pyfunction]
fn scan_files(
    py: Python<'_>,
    jobs: Vec<(PathBuf, bool)>,
    threads: usize,
) -> PyResult<Vec<ScanRow>> {
    let scans =
        py.allow_threads(|| map_batch(&jobs, threads, |(path, hash)| scan_file(path, *hash)))?;
    Ok(scans
        .into_iter()
        .map(|scan| {
            (
                PyBytes::new_bound(py, &scan.head).unbind(),
                scan.hashes,
                scan.head_error,
                scan.hash_error,
            )
        })
        .collect())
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

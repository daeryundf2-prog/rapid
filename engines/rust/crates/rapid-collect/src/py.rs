// PyO3 0.22's pyfunction expansion trips clippy::useless_conversion on PyResult.
#![allow(clippy::useless_conversion)]

use std::fs::File;
use std::io;

use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::media::{MediaScan, Scanner};
use crate::{map_batch, scan_file, Hashes};

type ScanRow = (Py<PyBytes>, Option<Hashes>, Option<i32>, Option<i32>);

// The Python caller owns the checked descriptor across the entire read. Clone it
// before releasing the GIL, so Rust cannot close or outlive the caller's handle.
#[cfg(unix)]
fn duplicate(descriptor: isize) -> io::Result<File> {
    use std::os::fd::{FromRawFd, RawFd};
    let fd = RawFd::try_from(descriptor).map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?;
    // Let the OS validate the caller's integer before representing it as a Rust file.
    // SAFETY: F_DUPFD_CLOEXEC takes an integer minimum descriptor and returns a new fd.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful duplication transferred ownership of copy to this caller.
    Ok(unsafe { File::from_raw_fd(copy) })
}

#[cfg(windows)]
fn duplicate(descriptor: isize) -> io::Result<File> {
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::ptr;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> RawHandle;
        fn DuplicateHandle(
            source_process: RawHandle,
            source: RawHandle,
            target_process: RawHandle,
            target: *mut RawHandle,
            access: u32,
            inherit: i32,
            options: u32,
        ) -> i32;
    }
    if descriptor <= 0 {
        // Reject NULL and pseudo-handles, including the current-process pseudo-handle.
        return Err(io::Error::from_raw_os_error(6)); // ERROR_INVALID_HANDLE
    }
    const DUPLICATE_SAME_ACCESS: u32 = 2;
    let mut copy = ptr::null_mut();
    // SAFETY: both process handles designate this process, and copy is a writable out
    // parameter. DuplicateHandle validates the caller's handle and owns no input.
    let success = unsafe {
        let process = GetCurrentProcess();
        DuplicateHandle(
            process,
            descriptor as RawHandle,
            process,
            &mut copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: DuplicateHandle succeeded, transferring ownership of copy to us.
    Ok(unsafe { File::from_raw_handle(copy) })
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

#[pyclass(frozen)]
struct MediaScanner(Scanner);

#[pymethods]
impl MediaScanner {
    #[new]
    fn new(signatures: Vec<Vec<u8>>, pe_index: usize, hints: Vec<Vec<u8>>) -> PyResult<Self> {
        Scanner::new(&signatures, pe_index, &hints)
            .map(Self)
            .map_err(pyo3::exceptions::PyValueError::new_err)
    }

    fn scan(
        &self,
        py: Python<'_>,
        descriptor: isize,
        size: u64,
        min_offset: u64,
        prefix_limit: usize,
        tail_limit: usize,
    ) -> PyResult<MediaScan> {
        // The checked stream starts at offset zero. Its Python context manager verifies
        // identity on close, and its stat supplies the same size as the reference scan.
        let mut file = duplicate(descriptor)?;
        py.allow_threads(|| {
            self.0
                .scan(&mut file, size, min_offset, prefix_limit, tail_limit)
        })
        .map_err(Into::into)
    }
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
    module.add_class::<MediaScanner>()?;
    Ok(())
}

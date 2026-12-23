// PyO3 0.22's `#[pyfunction]` expansion converts `PyErr` into itself (clippy::useless_conversion).
#![allow(clippy::useless_conversion)]

use std::any::Any;
use std::fs::File;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::pypath::PyPath;
use pyo3::exceptions::{PyOSError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::residue::{HiberReader, RawReader, ReadError, Segment};
use crate::scan::{Collect, PatternScanner};
use crate::{xpress_huffman, xpress_lz77};

/// Runs `work` without the GIL and turns a panic into `RuntimeError`: pyo3 would raise
/// `PanicException`, a `BaseException`; rapidtriage.core.memscan treats any non-format error of
/// the engine as a failure, reruns the pass on the Python engine and records why.
fn without_gil<T: Send>(py: Python<'_>, work: impl FnOnce() -> T + Send) -> PyResult<T> {
    py.allow_threads(|| catch_unwind(AssertUnwindSafe(work)))
        .map_err(|payload| {
            PyRuntimeError::new_err(format!("rapid-memscan panicked: {}", panic_text(&*payload)))
        })
}

fn panic_text(payload: &(dyn Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|text| (*text).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_default()
}

/// `OSError(errno, strerror)`: the text Python gives the same failed read (`[Errno 5] ...`).
fn os_error(error: io::Error) -> PyErr {
    match error.raw_os_error() {
        Some(code) => {
            let text = error.to_string();
            let strerror = text
                .strip_suffix(&format!(" (os error {code})"))
                .unwrap_or(&text)
                .to_string();
            PyOSError::new_err((code, strerror))
        }
        None => PyOSError::new_err(error.to_string()),
    }
}

enum Reader {
    Raw(RawReader),
    Hiber(Box<HiberReader>),
}

/// Iterator over the segments of one residue source: `(bytes, pages, owned_start, owned_end)`.
/// A format error is a `ValueError` carrying the Python reader's message, an I/O error an `OSError`
/// (`failed_read` then names the read that failed, `(offset, length)`).
#[pyclass(module = "rapid_memscan_native")]
struct ResidueReader {
    reader: Reader,
    failed_read: Option<(u64, u64)>,
    #[pyo3(get)]
    short_read: Option<(u64, u64, u64)>,
}

#[pymethods]
impl ResidueReader {
    /// pagefile.sys / swapfile.sys / a large process dump.
    #[staticmethod]
    fn raw(py: Python<'_>, path: PyPath, size: u64, segment_bytes: u64) -> PyResult<Self> {
        let file = py.allow_threads(|| File::open(path.0)).map_err(os_error)?;
        Ok(ResidueReader {
            reader: Reader::Raw(RawReader::new(file, size, segment_bytes)),
            failed_read: None,
            short_read: None,
        })
    }

    /// hiberfil.sys with the restoration sets `(first page, page count)` of its parsed header.
    #[staticmethod]
    #[pyo3(signature = (path, size, segment_bytes, is_32bit, restore_sets, threads = 1))]
    fn hiberfil(
        py: Python<'_>,
        path: PyPath,
        size: u64,
        segment_bytes: u64,
        is_32bit: bool,
        restore_sets: Vec<(u64, u64)>,
        threads: usize,
    ) -> PyResult<Self> {
        let file = py.allow_threads(|| File::open(path.0)).map_err(os_error)?;
        Ok(ResidueReader {
            reader: Reader::Hiber(Box::new(HiberReader::new(
                file,
                size,
                segment_bytes,
                is_32bit,
                restore_sets,
                threads,
            ))),
            failed_read: None,
            short_read: None,
        })
    }

    #[getter]
    fn pages_read(&self) -> u64 {
        match &self.reader {
            Reader::Raw(reader) => reader.pages_read,
            Reader::Hiber(reader) => reader.pages_read,
        }
    }

    #[getter]
    fn failed_read(&self) -> Option<(u64, u64)> {
        self.failed_read
    }

    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    #[allow(clippy::type_complexity)]
    fn __next__(
        &mut self,
        py: Python<'_>,
    ) -> PyResult<Option<(Py<PyBytes>, Vec<(u64, u64, u64)>, u64, u64)>> {
        let reader = &mut self.reader;
        let next = without_gil(py, move || match reader {
            Reader::Raw(reader) => reader.next_segment(),
            Reader::Hiber(reader) => reader.next_segment(),
        })?;
        let next = next.map_err(|error| match error {
            ReadError::Format(message) => PyValueError::new_err(message),
            ReadError::Short {
                offset,
                expected,
                actual,
            } => {
                self.failed_read = Some((offset, expected));
                self.short_read = Some((offset, expected, actual));
                PyOSError::new_err(format!(
                    "short read at offset {offset}: expected {expected} bytes, read {actual}"
                ))
            }
            ReadError::Io {
                error,
                offset,
                length,
            } => {
                self.failed_read = Some((offset, length));
                os_error(error)
            }
        })?;
        match next {
            None => Ok(None),
            Some(Segment {
                data,
                pages,
                owned_start,
                owned_end,
            }) => Ok(Some((
                PyBytes::new_bound(py, &data).unbind(),
                pages,
                owned_start,
                owned_end,
            ))),
        }
    }
}

/// `PatternScanner(patterns, caps, counted, key_literals, threads)`: one automaton for every pattern
/// of a residue pass (see `scan.rs`). A cap of `-1` collects no offsets, `0` every offset, `n` the
/// first `n`; `counted[i]` asks for the non-overlapping count of pattern `i`.
#[pyclass(module = "rapid_memscan_native", name = "PatternScanner", frozen)]
struct PyPatternScanner {
    scanner: PatternScanner,
    threads: usize,
}

#[pymethods]
impl PyPatternScanner {
    #[new]
    #[pyo3(signature = (patterns, caps, counted, key_literals, threads = 1))]
    fn new(
        py: Python<'_>,
        patterns: Vec<Vec<u8>>,
        caps: Vec<i64>,
        counted: Vec<bool>,
        key_literals: bool,
        threads: usize,
    ) -> PyResult<Self> {
        let scanner = without_gil(py, move || {
            let collect: Vec<Collect> = caps
                .iter()
                .map(|&cap| match cap {
                    cap if cap < 0 => Collect::Nothing,
                    0 => Collect::All,
                    cap => Collect::First(usize::try_from(cap).unwrap_or(usize::MAX)),
                })
                .collect();
            PatternScanner::new(&patterns, &collect, &counted, key_literals)
        })?
        .map_err(PyValueError::new_err)?;
        Ok(PyPatternScanner { scanner, threads })
    }

    /// `(offsets per pattern, count per pattern, [(start, end) of each key literal])` of `data`.
    #[allow(clippy::type_complexity)]
    fn scan(
        &self,
        py: Python<'_>,
        data: &[u8],
    ) -> PyResult<(Vec<Vec<u64>>, Vec<u64>, Vec<(u64, u64)>)> {
        let result = without_gil(py, || self.scanner.scan(data, self.threads))?;
        Ok((result.offsets, result.counts, result.key_literals))
    }
}

/// `xpress_huffman.decompress` (ValueError with the Python message on a corrupt stream).
#[pyfunction]
fn xpress_huffman_decompress(
    py: Python<'_>,
    data: &[u8],
    output_size: i64,
) -> PyResult<Py<PyBytes>> {
    let plain = without_gil(py, || xpress_huffman::decompress(data, output_size))?
        .map_err(PyValueError::new_err)?;
    Ok(PyBytes::new_bound(py, &plain).unbind())
}

/// `xpress_lz77.decompress` (ValueError with the Python message on a corrupt stream).
#[pyfunction]
fn xpress_lz77_decompress(py: Python<'_>, data: &[u8], output_size: i64) -> PyResult<Py<PyBytes>> {
    let plain = without_gil(py, || xpress_lz77::decompress(data, output_size))?
        .map_err(PyValueError::new_err)?;
    Ok(PyBytes::new_bound(py, &plain).unbind())
}

/// Printable ASCII runs; same output as `artifacts/windows/system.extract_ascii_strings`.
#[pyfunction]
#[pyo3(signature = (data, min_chars = 5))]
fn extract_ascii_strings(py: Python<'_>, data: &[u8], min_chars: usize) -> PyResult<Vec<String>> {
    without_gil(py, || {
        crate::strings::extract_ascii_strings(data, min_chars)
    })
}

/// Printable UTF-16LE runs at both alignments; same output as `extract_utf16_strings`.
#[pyfunction]
#[pyo3(signature = (data, min_chars = 4))]
fn extract_utf16_strings(py: Python<'_>, data: &[u8], min_chars: usize) -> PyResult<Vec<String>> {
    without_gil(py, || {
        crate::strings::extract_utf16_strings(data, min_chars)
    })
}

/// Crate version; rapidtriage.core.memscan refuses a build of another version.
#[pyfunction]
fn engine_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[pymodule]
fn rapid_memscan_native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("ABI_VERSION", crate::ABI_VERSION)?;
    // Source digest from scripts/build-native-accel.py (build.rs); the loader refuses a stale build.
    module.add("SOURCE_DIGEST", env!("RAPID_NATIVE_SOURCE_DIGEST"))?;
    module.add(
        "BUILD_COMMIT",
        option_env!("RAPID_NATIVE_BUILD_COMMIT").unwrap_or(""),
    )?;
    module.add_class::<ResidueReader>()?;
    module.add_class::<PyPatternScanner>()?;
    module.add_function(wrap_pyfunction!(xpress_huffman_decompress, module)?)?;
    module.add_function(wrap_pyfunction!(xpress_lz77_decompress, module)?)?;
    module.add_function(wrap_pyfunction!(extract_ascii_strings, module)?)?;
    module.add_function(wrap_pyfunction!(extract_utf16_strings, module)?)?;
    module.add_function(wrap_pyfunction!(engine_version, module)?)?;
    Ok(())
}

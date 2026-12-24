// PyO3 0.22's `#[pyfunction]` expansion converts `PyErr` into itself (clippy::useless_conversion).
#![allow(clippy::useless_conversion)]

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};

use crate::pypath::{paths, PyPath};

use crate::ewf::EwfImage;
use crate::extract::{catch_panic, extract, Options, Outcome, SpaceReserve, Stats};
use crate::names::{Collision, UndecodedFile, UninitializedTail};
use crate::ntfs::{Ntfs, Volume};
use catalog::CatalogImage;
use image::NtfsImageIndex;
use media::{pick_source, AnyMedia, PyMedia};

mod catalog;
mod image;
mod media;

fn stats_dict<'py>(py: Python<'py>, stats: &Stats) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new_bound(py);
    for (key, value) in stats.pairs() {
        dict.set_item(key, i64::try_from(value).unwrap_or(i64::MAX))?;
    }
    Ok(dict)
}

/// `output_name_collisions` entries, keys in the order `e01_native._OutputNames` writes them.
fn collisions_list<'py>(py: Python<'py>, collisions: &[Collision]) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::empty_bound(py);
    for entry in collisions {
        let dict = PyDict::new_bound(py);
        dict.set_item("status", entry.status)?;
        dict.set_item("kind", entry.kind)?;
        dict.set_item("output_path", &entry.output_path)?;
        dict.set_item("source_name", &entry.source_name)?;
        dict.set_item("source_path", &entry.source_path)?;
        dict.set_item("mft_segment", entry.mft_segment)?;
        dict.set_item("mft_sequence", entry.mft_sequence)?;
        list.append(dict)?;
    }
    Ok(list)
}

/// `uninitialized_tails` entries, keys in the order `e01_native._OutputNames` writes them.
fn tails_list<'py>(py: Python<'py>, tails: &[UninitializedTail]) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::empty_bound(py);
    for entry in tails {
        let dict = PyDict::new_bound(py);
        dict.set_item("source_name", &entry.source_name)?;
        dict.set_item("source_path", &entry.source_path)?;
        dict.set_item("mft_segment", entry.mft_segment)?;
        dict.set_item("mft_sequence", entry.mft_sequence)?;
        dict.set_item("size", i64::try_from(entry.size).unwrap_or(i64::MAX))?;
        let valid = i64::try_from(entry.valid_data_length).unwrap_or(i64::MAX);
        dict.set_item("valid_data_length", valid)?;
        list.append(dict)?;
    }
    Ok(list)
}

/// `undecoded_compressed` entries, keys in the order `e01_native._OutputNames` writes them.
fn undecoded_list<'py>(py: Python<'py>, files: &[UndecodedFile]) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::empty_bound(py);
    let number = |value: i128| i64::try_from(value).unwrap_or(i64::MAX);
    for entry in files {
        let dict = PyDict::new_bound(py);
        dict.set_item("source_name", &entry.source_name)?;
        dict.set_item("source_path", &entry.source_path)?;
        dict.set_item("mft_segment", entry.mft_segment)?;
        dict.set_item("mft_sequence", entry.mft_sequence)?;
        dict.set_item("size", number(entry.size))?;
        dict.set_item("undecoded_bytes", number(entry.undecoded.bytes))?;
        dict.set_item("first_undecoded_offset", number(entry.undecoded.first))?;
        list.append(dict)?;
    }
    Ok(list)
}

/// Run the priority pass, the tree walk and (optionally) the deleted sweep on the NTFS volume at
/// `base` (`size` bytes) of the media, writing under `extract_dir`. Media bytes come from the Rust
/// EWF reader (or the raw file) when `segments` are understood and `reader` is not "python", else
/// from `handle`; any read the Rust reader cannot serve goes to `handle`. Returns
/// `{"stats": <extract_e01_native stats>, "media_reader": str, "python_reads": int,
/// "walk_seconds": float, "copy_seconds": float, "sequential_rerun": bool}`.
/// `free_at_start` / `min_free_bytes` / `free_space` (a callable returning the output drive's free
/// bytes, negative when unreadable) are `ExtractSpaceGuard`'s start value, reserve and probe; a
/// negative `free_at_start` or no `free_space` leaves the run unguarded. Raises a `RuntimeError`
/// starting with `free-space-reserve` when the reserve would be reached.
#[pyfunction]
#[pyo3(signature = (handle, base, size, extract_dir, limit, include_deleted, priority_paths, progress=None, progress_every=256, segments=Vec::new(), media_size=0, threads=1, reader="auto", free_at_start=-1, min_free_bytes=0, free_space=None, skip_extensions=Vec::new(), count_refused_reads=false))]
#[allow(clippy::too_many_arguments)]
fn extract_tree(
    py: Python<'_>,
    handle: Py<PyAny>,
    base: u64,
    size: u64,
    extract_dir: PyPath,
    limit: i64,
    include_deleted: bool,
    priority_paths: Vec<String>,
    progress: Option<Py<PyAny>>,
    progress_every: u64,
    segments: Vec<PyPath>,
    media_size: u64,
    threads: usize,
    reader: &str,
    free_at_start: i64,
    min_free_bytes: i64,
    free_space: Option<Py<PyAny>>,
    skip_extensions: Vec<String>,
    count_refused_reads: bool,
) -> PyResult<Py<PyDict>> {
    let segments = paths(segments);
    let reader = reader.to_string();
    let space = free_space.map(|probe| SpaceReserve {
        free_at_start: free_at_start.into(),
        min_free: min_free_bytes.into(),
        probe: Arc::new(move || {
            Python::with_gil(|py| {
                probe
                    .call0(py)
                    .and_then(|free| free.extract::<i64>(py))
                    .map_or(-1, i128::from)
            })
        }),
    });
    let outcome = py.allow_threads(move || {
        catch_panic(move || {
            let media = AnyMedia {
                source: pick_source(&segments, media_size, &reader, threads),
                python: PyMedia {
                    handle,
                    lock: Mutex::new(()),
                },
                python_reads: AtomicU64::new(0),
            };
            let ntfs = Ntfs::open(Volume::new(media, base, size))?;
            let callback = move |stats: &Stats| -> Result<(), String> {
                let Some(progress) = progress.as_ref() else {
                    return Ok(());
                };
                Python::with_gil(|py| {
                    let dict = stats_dict(py, stats).map_err(|e| e.to_string())?;
                    progress
                        .call1(py, (dict,))
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                })
            };
            let outcome = extract(
                &ntfs,
                Options {
                    extract_dir: extract_dir.0,
                    limit: limit as i128,
                    include_deleted,
                    priority_paths,
                    progress: Box::new(callback),
                    progress_every,
                    threads,
                    space,
                    skip_extensions: skip_extensions
                        .into_iter()
                        .map(|ext| ext.trim_start_matches('.').to_lowercase())
                        .collect::<HashSet<_>>(),
                    count_refused_reads,
                },
            )?;
            let vol = ntfs.vol.borrow();
            let media = vol.media();
            Ok::<_, String>((
                outcome,
                media.label(),
                media.python_reads.load(Ordering::Relaxed),
            ))
        })
    });
    match outcome {
        Ok((
            Outcome {
                stats,
                collisions,
                uninitialized,
                undecoded,
                walk_seconds,
                copy_seconds,
                rerun_reason,
            },
            label,
            python_reads,
        )) => {
            let dict = PyDict::new_bound(py);
            dict.set_item("stats", stats_dict(py, &stats)?)?;
            dict.set_item("output_name_collisions", collisions_list(py, &collisions)?)?;
            dict.set_item("uninitialized_tails", tails_list(py, &uninitialized)?)?;
            dict.set_item("undecoded_compressed", undecoded_list(py, &undecoded)?)?;
            dict.set_item("walk_seconds", walk_seconds)?;
            dict.set_item("copy_seconds", copy_seconds)?;
            dict.set_item("rerun_reason", rerun_reason)?;
            dict.set_item("media_reader", label)?;
            dict.set_item("python_reads", python_reads)?;
            Ok(dict.unbind())
        }
        Err(message) => Err(PyRuntimeError::new_err(message)),
    }
}

/// Read `length` media bytes at `offset` with the Rust EWF reader (tests compare it with pyewf;
/// `threads` > 1 decodes the chunks of one read in parallel).
#[pyfunction]
#[pyo3(signature = (segments, offset, length, threads=1))]
fn ewf_read(
    py: Python<'_>,
    segments: Vec<PyPath>,
    offset: u64,
    length: usize,
    threads: usize,
) -> PyResult<Py<PyBytes>> {
    let segments = paths(segments);
    let data = py
        .allow_threads(|| {
            catch_panic(|| {
                EwfImage::open(&segments, threads).and_then(|image| image.read_at(offset, length))
            })
        })
        .map_err(PyRuntimeError::new_err)?;
    Ok(PyBytes::new_bound(py, &data).unbind())
}

#[cfg(windows)]
#[pyfunction]
fn list_windows_directory(
    py: Python<'_>,
    path: PyPath,
) -> PyResult<Vec<crate::windows_listing::Entry>> {
    Ok(py.allow_threads(|| crate::windows_listing::list_directory(&path.0))?)
}

/// Crate version; rapidtriage.core.e01_extract_engine refuses a build whose version differs from
/// E01_EXTRACT_NATIVE_VERSION (a stale extension left in rapidtriage/native).
#[pyfunction]
fn engine_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[pymodule]
fn rapid_extract_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("ABI_VERSION", crate::ABI_VERSION)?;
    // Source digest from scripts/build-native-accel.py (build.rs); the loader refuses a stale build.
    m.add("SOURCE_DIGEST", env!("RAPID_NATIVE_SOURCE_DIGEST"))?;
    m.add(
        "BUILD_COMMIT",
        option_env!("RAPID_NATIVE_BUILD_COMMIT").unwrap_or(""),
    )?;
    m.add_function(wrap_pyfunction!(engine_version, m)?)?;
    m.add_function(wrap_pyfunction!(extract_tree, m)?)?;
    m.add_function(wrap_pyfunction!(catalog::catalog, m)?)?;
    m.add_function(wrap_pyfunction!(catalog::read_cataloged, m)?)?;
    m.add_class::<CatalogImage>()?;
    m.add_function(wrap_pyfunction!(ewf_read, m)?)?;
    #[cfg(windows)]
    m.add_function(wrap_pyfunction!(list_windows_directory, m)?)?;
    m.add_class::<NtfsImageIndex>()?;
    m.add_function(wrap_pyfunction!(image::open_ntfs_image, m)?)?;
    m.add_function(wrap_pyfunction!(image::list_ntfs_image, m)?)?;
    m.add_function(wrap_pyfunction!(image::read_ntfs_image, m)?)?;
    Ok(())
}

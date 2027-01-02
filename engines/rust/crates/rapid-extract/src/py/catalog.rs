//! Catalog bindings: the hashing pass and the reads of single files.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Mutex;

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

use super::media::{open_catalog_source, CatalogMedia};
use super::{collisions_list, stats_dict, tails_list};
use crate::extract::{catch_panic, Options};
use crate::ntfs::{Ntfs, Stream};
use crate::pypath::{paths, PyPath};

fn open_catalog_ntfs(
    segments: &[PathBuf],
    partition_offset: u64,
    partition_size: u64,
    threads: usize,
) -> Result<Ntfs<CatalogMedia>, String> {
    Ntfs::open(open_catalog_source(
        segments,
        partition_offset,
        partition_size,
        threads,
    )?)
}

/// Threads that inflate the chunks of one large read of an on-demand tree's image.
const DECODERS: usize = 4;

/// The planning walk of every catalog call: relative paths, no caps and nothing written. The
/// priority paths of an extraction are walked first here too: of two files whose names end up the
/// same, the one that is reached first keeps the name.
fn catalog_options(include_deleted: bool, priority_paths: Vec<String>) -> Options<'static> {
    Options {
        extract_dir: PathBuf::new(),
        limit: i128::MAX,
        include_deleted,
        priority_paths,
        progress: Box::new(|_| Ok(())),
        progress_every: u64::MAX,
        threads: 1,
        space: None,
        count_refused_reads: false,
    }
}

/// The single physical-order catalog pass (step R1,
/// `engines/rust/crates/rapid-extract/src/catalog.rs`): opens the NTFS volume at
/// `partition_offset` (`partition_size` bytes) of the media described by `segments` (the Rust EWF
/// reader, or a raw file when the segments are not an EWF set), walks it exactly as
/// [`extract_tree`] would, and for every file it would write, reads it once -- in physical image
/// order, on `threads` worker threads -- to compute its MD5/SHA-1/SHA-256 and the first 4096
/// bytes, without writing any file content to disk. `include_deleted` adds the deleted-record
/// sweep (`_deleted_mft/...` rows), named exactly as `extract_tree`'s own
/// `include_deleted=True` names them (the same [`Options`]/`Walker` code both go through).
/// Writes one JSON Lines row per file to `out_path` and returns
/// `files`, `bytes`, `errors` and `seconds` of the pass, the `folders` the walk would create, and
/// under `report` what the walk counted and reported, with the keys of [`extract_tree`]'s result:
/// every file is counted as copied, so what the pass could not read is still to add. With
/// `mft_path` the `$MFT` stream is written there first (`mft_bytes`); `metadata_not_gathered` says
/// why the metadata was read where it lies ([`Ntfs::gather_metadata`]), and `failed_reads` counts the
/// reads of files and metadata that the image refused. `progress` is called with
/// the files and bytes read so far; what it raises ends the pass.
#[pyfunction]
#[pyo3(signature = (segments, partition_offset, partition_size, out_path, threads=8, include_deleted=false, hash_limit=None, progress=None, mft_path=None, priority_paths=Vec::new()))]
#[allow(clippy::too_many_arguments)]
pub(super) fn catalog(
    py: Python<'_>,
    segments: Vec<PyPath>,
    partition_offset: u64,
    partition_size: u64,
    out_path: PyPath,
    threads: usize,
    include_deleted: bool,
    hash_limit: Option<u64>,
    progress: Option<Py<PyAny>>,
    mft_path: Option<PyPath>,
    priority_paths: Vec<String>,
) -> PyResult<Py<PyDict>> {
    let segments = paths(segments);
    let (stats, plan, mft_bytes, unspooled, failed_reads) = py
        .allow_threads(move || {
            catch_panic(move || {
                let ntfs = open_catalog_ntfs(&segments, partition_offset, partition_size, threads)?;
                let mut options = catalog_options(include_deleted, priority_paths);
                if let Some(progress) = progress {
                    options.progress_every = 256;
                    options.progress = Box::new(move |stats| {
                        Python::with_gil(|py| {
                            progress
                                .call1(py, (stats.files as i64, stats.bytes as i64))
                                .map(|_| ())
                                .map_err(|error| error.to_string())
                        })
                    });
                }
                // Without its spool (no room, say) the pass reads the metadata where it lies.
                let spool = out_path.0.with_extension("metadata.tmp");
                let unspooled = ntfs.gather_metadata(&spool).err();
                let mft_bytes = mft_path.map(|path| write_mft(&ntfs, &path.0)).transpose()?;
                let (stats, plan) = crate::catalog::run(
                    &ntfs,
                    &mut options,
                    &out_path.0,
                    threads,
                    hash_limit.map(i128::from),
                )?;
                let failed_reads = ntfs
                    .vol
                    .borrow()
                    .media()
                    .failed_reads
                    .load(Ordering::Relaxed);
                Ok((stats, plan, mft_bytes, unspooled, failed_reads))
            })
        })
        .map_err(PyRuntimeError::new_err)?;
    let dict = PyDict::new_bound(py);
    dict.set_item("files", i64::try_from(stats.files).unwrap_or(i64::MAX))?;
    dict.set_item("bytes", i64::try_from(stats.bytes).unwrap_or(i64::MAX))?;
    dict.set_item("errors", i64::try_from(stats.errors).unwrap_or(i64::MAX))?;
    dict.set_item("seconds", stats.seconds)?;
    dict.set_item("mft_bytes", mft_bytes)?;
    dict.set_item("metadata_not_gathered", unspooled)?;
    dict.set_item("failed_reads", failed_reads)?;
    // The extraction root itself has an empty path and is not a listed folder.
    let folders: Vec<String> = (plan.dirs.iter())
        .map(|dir| dir.to_string_lossy().replace('\\', "/"))
        .filter(|dir| !dir.is_empty())
        .collect();
    dict.set_item("folders", folders)?;
    let report = PyDict::new_bound(py);
    report.set_item("stats", stats_dict(py, &plan.stats)?)?;
    report.set_item(
        "output_name_collisions",
        collisions_list(py, &plan.collisions)?,
    )?;
    report.set_item("uninitialized_tails", tails_list(py, &plan.uninitialized)?)?;
    dict.set_item("report", report)?;
    Ok(dict.unbind())
}

/// Writes the volume's `$MFT` data stream (record 0) to `path`, as `NtfsVolumeFacts.dump_mft`
/// does, stopping at the first short read; returns the bytes written.
fn write_mft(ntfs: &Ntfs<CatalogMedia>, path: &Path) -> Result<u64, String> {
    let mut out = BufWriter::new(File::create(path).map_err(|e| e.to_string())?);
    let mut position: i128 = 0;
    while position < ntfs.mft.size {
        let want = (ntfs.mft.size - position).min(8 << 20);
        let chunk = ntfs.mft.read(&mut *ntfs.vol.borrow_mut(), position, want)?;
        if chunk.is_empty() {
            break;
        }
        out.write_all(&chunk).map_err(|e| e.to_string())?;
        position += chunk.len() as i128;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(position as u64)
}

/// The files of one cataloged volume, read by the `record` of their catalog row. Safe to call from
/// any thread: `read` locks `state` for its own duration and releases the GIL while it waits.
#[pyclass]
pub(super) struct CatalogImage {
    state: Mutex<CatalogState>,
}

struct CatalogState {
    ntfs: Ntfs<CatalogMedia>,
    /// The file read last: a large one is asked for piece by piece.
    last: Option<(u64, (Stream, i128))>,
}

#[pymethods]
impl CatalogImage {
    /// `mft_copy` is the file the catalog pass wrote the `$MFT` stream to.
    #[new]
    #[pyo3(signature = (segments, partition_offset, partition_size, mft_copy=None))]
    fn new(
        py: Python<'_>,
        segments: Vec<PyPath>,
        partition_offset: u64,
        partition_size: u64,
        mft_copy: Option<PyPath>,
    ) -> PyResult<Self> {
        let segments = paths(segments);
        py.allow_threads(move || {
            catch_panic(move || {
                let ntfs =
                    open_catalog_ntfs(&segments, partition_offset, partition_size, DECODERS)?;
                if let Some(copy) = mft_copy {
                    ntfs.read_mft_from(&copy.0);
                }
                Ok(CatalogImage {
                    state: Mutex::new(CatalogState { ntfs, last: None }),
                })
            })
        })
        .map_err(PyRuntimeError::new_err)
    }

    /// `length` bytes at `offset` of the file in MFT record `record`: the bytes an extraction
    /// writes.
    fn read(
        &self,
        py: Python<'_>,
        record: u64,
        offset: u64,
        length: usize,
    ) -> PyResult<Py<PyBytes>> {
        let data = py
            .allow_threads(|| -> Result<Vec<u8>, String> {
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| "catalog image lock poisoned".to_string())?;
                let CatalogState { ntfs, last } = &mut *state;
                if last.as_ref().is_none_or(|(held, _)| *held != record) {
                    *last = Some((record, crate::catalog::record_data(ntfs, record)?));
                }
                let (_, data) = last.as_ref().expect("the record's data was just found");
                crate::catalog::read_data(ntfs, data, offset.into(), length)
            })
            .map_err(PyRuntimeError::new_err)?;
        Ok(PyBytes::new_bound(py, &data).unbind())
    }
}

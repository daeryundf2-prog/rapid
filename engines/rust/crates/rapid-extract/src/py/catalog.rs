//! Catalog bindings: the hashing pass, one-file reads and the planned-once image.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::path::PathBuf;
use std::sync::Mutex;

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

use super::media::{open_catalog_source, CatalogMedia};
use crate::extract::{catch_panic, Options};
use crate::ntfs::Ntfs;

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
/// `{"files": int, "bytes": int, "errors": int, "seconds": float}`.
#[pyfunction]
#[pyo3(signature = (segments, partition_offset, partition_size, out_path, threads=8, include_deleted=false, hash_limit=None))]
#[allow(clippy::too_many_arguments)]
pub(super) fn catalog(
    py: Python<'_>,
    segments: Vec<PathBuf>,
    partition_offset: u64,
    partition_size: u64,
    out_path: PathBuf,
    threads: usize,
    include_deleted: bool,
    hash_limit: Option<u64>,
) -> PyResult<Py<PyDict>> {
    let stats = py
        .allow_threads(move || {
            catch_panic(move || {
                let volume = open_catalog_source(&segments, partition_offset, partition_size)?;
                let ntfs = Ntfs::open(volume)?;
                let options = Options {
                    extract_dir: PathBuf::new(),
                    limit: i128::MAX,
                    include_deleted,
                    priority_paths: Vec::new(),
                    progress: Box::new(|_| Ok(())),
                    progress_every: u64::MAX,
                    threads: 1,
                    space: None,
                    // WHY: the catalog pass always covers every file, regardless of selective
                    // extraction's skip set, so collection_index can serve a catalog-only file's
                    // listing/content for a path the extraction walk never writes.
                    skip_extensions: HashSet::new(),
                };
                crate::catalog::run(
                    &ntfs,
                    &options,
                    &out_path,
                    threads,
                    hash_limit.map(i128::from),
                )
            })
        })
        .map_err(PyRuntimeError::new_err)?;
    let dict = PyDict::new_bound(py);
    dict.set_item("files", i64::try_from(stats.files).unwrap_or(i64::MAX))?;
    dict.set_item("bytes", i64::try_from(stats.bytes).unwrap_or(i64::MAX))?;
    dict.set_item("errors", i64::try_from(stats.errors).unwrap_or(i64::MAX))?;
    dict.set_item("seconds", stats.seconds)?;
    Ok(dict.unbind())
}

/// On-demand read of one catalog-only file (selective extraction never wrote it to `fs/`):
/// `length` bytes at `offset` of the file named `relative_path` (the exact path a catalog JSONL
/// row's `path` field carries), in the NTFS volume at `partition_offset`/`partition_size` of the
/// media `segments` describes. Opens the image fresh each call (`collection_index` calls this
/// rarely -- a catalog-only file is, by construction, one a collector asked to open in full); the
/// bytes match exactly what [`extract::extract`] would have written for the same file.
#[pyfunction]
#[pyo3(signature = (segments, partition_offset, partition_size, relative_path, offset, length))]
#[allow(clippy::too_many_arguments)]
pub(super) fn read_cataloged(
    py: Python<'_>,
    segments: Vec<PathBuf>,
    partition_offset: u64,
    partition_size: u64,
    relative_path: String,
    offset: u64,
    length: usize,
) -> PyResult<Py<PyBytes>> {
    let data = py
        .allow_threads(move || {
            catch_panic(move || {
                let volume = open_catalog_source(&segments, partition_offset, partition_size)?;
                let ntfs = Ntfs::open(volume)?;
                let options = Options {
                    extract_dir: PathBuf::new(),
                    limit: i128::MAX,
                    include_deleted: false,
                    priority_paths: Vec::new(),
                    progress: Box::new(|_| Ok(())),
                    progress_every: u64::MAX,
                    threads: 1,
                    space: None,
                    skip_extensions: HashSet::new(),
                };
                crate::catalog::read_one(&ntfs, &options, &relative_path, offset.into(), length)
            })
        })
        .map_err(PyRuntimeError::new_err)?;
    Ok(PyBytes::new_bound(py, &data).unbind())
}

/// One planned-once catalog image: opens the volume and runs [`extract::plan`] a single time
/// (same plan [`catalog`]/[`read_cataloged`] compute per call), then serves `entries`/`read`
/// straight from that plan -- no re-walk, no second open. Safe to call from any thread: every
/// method locks `state` for its own duration (same pattern as [`NtfsImageIndex`] above) and
/// releases the GIL while it holds the lock, so one slow read never blocks Python's other
/// threads on the GIL, only on this image's own lock.
#[pyclass]
pub(super) struct CatalogImage {
    state: Mutex<CatalogState>,
}

/// `entries`'s own row: (relative forward-slash path, is_dir, size, modified_ticks, accessed_ticks).
type CatalogEntry = (String, bool, u64, Option<i64>, Option<i64>);

struct CatalogState {
    ntfs: Ntfs<CatalogMedia>,
    /// Every job (file), by its exact relative forward-slash path -- `entries`'s own list, keyed
    /// for `read`'s O(1) lookup.
    jobs: HashMap<String, crate::extract::Job>,
    /// Every planned directory (the root's own entry left out: an empty relative path), then
    /// every file, in plan order -- a file's own directory is always planned (and so listed)
    /// before it ([`extract::plan`]'s doc comment).
    entries: Vec<CatalogEntry>,
}

#[pymethods]
impl CatalogImage {
    #[new]
    #[pyo3(signature = (segments, partition_offset, partition_size, include_deleted=false))]
    fn new(
        py: Python<'_>,
        segments: Vec<PathBuf>,
        partition_offset: u64,
        partition_size: u64,
        include_deleted: bool,
    ) -> PyResult<Self> {
        // WHY: planning walks the whole NTFS volume (minutes); other Python threads, such as the
        // catalog pass this open overlaps, keep running meanwhile.
        py.allow_threads(move || {
            catch_panic(move || -> Result<Self, String> {
                let volume = open_catalog_source(&segments, partition_offset, partition_size)?;
                let ntfs = Ntfs::open(volume)?;
                let options = Options {
                    extract_dir: PathBuf::new(),
                    limit: i128::MAX,
                    include_deleted,
                    priority_paths: Vec::new(),
                    progress: Box::new(|_| Ok(())),
                    progress_every: u64::MAX,
                    threads: 1,
                    space: None,
                    skip_extensions: HashSet::new(),
                };
                let (jobs, dirs, _stats, _collisions) = crate::extract::plan(&ntfs, &options)?;
                let mut entries = Vec::with_capacity(dirs.len() + jobs.len());
                for dir in &dirs {
                    let relative = dir.to_string_lossy().replace('\\', "/");
                    if relative.is_empty() {
                        continue; // WHY: the extraction root itself, never one of its own listed entries.
                    }
                    entries.push((relative, true, 0u64, None, None));
                }
                let mut by_path = HashMap::with_capacity(jobs.len());
                for job in jobs {
                    let relative = job.key.0.to_string_lossy().replace('\\', "/");
                    let times = job.times;
                    entries.push((
                        relative.clone(),
                        false,
                        job.size.max(0) as u64,
                        times.map(|t| t.modified as i64),
                        times.map(|t| t.accessed as i64),
                    ));
                    by_path.insert(relative, job);
                }
                Ok(CatalogImage {
                    state: Mutex::new(CatalogState {
                        ntfs,
                        jobs: by_path,
                        entries,
                    }),
                })
            })
        })
        .map_err(PyRuntimeError::new_err)
    }

    /// Every planned directory and file: (relative forward-slash path, is_dir, size,
    /// modified_ticks, accessed_ticks), directories before their own contents.
    fn entries(&self, py: Python<'_>) -> PyResult<Vec<CatalogEntry>> {
        py.allow_threads(|| {
            self.state
                .lock()
                .map(|state| state.entries.clone())
                .map_err(|_| "catalog image lock poisoned".to_string())
        })
        .map_err(PyRuntimeError::new_err)
    }

    /// `length` bytes at `offset` of the file `relative_path` (`entries`'s own path spelling):
    /// the same bytes [`read_cataloged`]/`extract::copy_into` would write, via this image's
    /// already-planned job -- no re-walk, no second volume open.
    fn read(
        &self,
        py: Python<'_>,
        relative_path: &str,
        offset: u64,
        length: usize,
    ) -> PyResult<Py<PyBytes>> {
        let data = py
            .allow_threads(|| -> Result<Vec<u8>, String> {
                let state = self
                    .state
                    .lock()
                    .map_err(|_| "catalog image lock poisoned".to_string())?;
                let job = state.jobs.get(relative_path).ok_or_else(|| {
                    format!("no cataloged file at relative path {relative_path:?}")
                })?;
                crate::catalog::read_job_bytes(&state.ntfs, job, offset.into(), length)
            })
            .map_err(PyRuntimeError::new_err)?;
        Ok(PyBytes::new_bound(py, &data).unbind())
    }

    /// Write the volume's `$MFT` data stream (record 0) to `path`, as `_dump_ntfs_system_record`
    /// does through dissect, stopping at the first short read; returns the bytes written.
    fn write_mft(&self, py: Python<'_>, path: PathBuf) -> PyResult<u64> {
        py.allow_threads(|| -> Result<u64, String> {
            let state = self
                .state
                .lock()
                .map_err(|_| "catalog image lock poisoned".to_string())?;
            let ntfs = &state.ntfs;
            let mut out = std::io::BufWriter::new(File::create(&path).map_err(|e| e.to_string())?);
            let mut position: i128 = 0;
            while position < ntfs.mft.size {
                let want = (ntfs.mft.size - position).min(8 << 20);
                let chunk = ntfs.mft.read(&mut *ntfs.vol.borrow_mut(), position, want)?;
                if chunk.is_empty() {
                    break;
                }
                std::io::Write::write_all(&mut out, &chunk).map_err(|e| e.to_string())?;
                position += chunk.len() as i128;
            }
            std::io::Write::flush(&mut out).map_err(|e| e.to_string())?;
            Ok(position as u64)
        })
        .map_err(PyRuntimeError::new_err)
    }
}

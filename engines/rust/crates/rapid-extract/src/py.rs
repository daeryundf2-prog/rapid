// PyO3 0.22's `#[pyfunction]` expansion converts `PyErr` into itself (clippy::useless_conversion).
#![allow(clippy::useless_conversion)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};

use crate::ewf::EwfImage;
use crate::extract::{catch_panic, extract, Options, Outcome, SpaceReserve, Stats};
use crate::names::Collision;
use crate::ntfs::{Media, Ntfs, Res, Volume};

/// A Python object with `seek(offset)` / `read(n)` (a pyewf handle or `RawMediaHandle`). Calls
/// are serialised: pyewf releases the GIL inside `read`, and one libewf handle must not see
/// interleaved seek/read pairs from copy workers.
struct PyMedia {
    handle: Py<PyAny>,
    lock: Mutex<()>,
}

impl Media for PyMedia {
    fn read_at(&self, offset: u64, len: usize) -> Res<Vec<u8>> {
        let _serial = self
            .lock
            .lock()
            .map_err(|_| "media lock poisoned".to_string())?;
        Python::with_gil(|py| {
            let handle = self.handle.bind(py);
            handle
                .call_method1("seek", (offset,))
                .map_err(|e| e.to_string())?;
            let data = handle
                .call_method1("read", (len,))
                .map_err(|e| e.to_string())?;
            let bytes = data.downcast::<PyBytes>().map_err(|e| e.to_string())?;
            Ok(bytes.as_bytes().to_vec())
        })
    }
}

fn pread(file: &File, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_read(buf, offset)
    }
}

/// Media reads served in Rust when the container is understood, else by the Python handle.
enum Source {
    Ewf(EwfImage),
    Raw(File, u64),
    Python,
}

struct AnyMedia {
    source: Source,
    python: PyMedia,
    python_reads: AtomicU64,
}

impl AnyMedia {
    fn label(&self) -> &'static str {
        match self.source {
            Source::Ewf(_) => "rust-ewf",
            Source::Raw(..) => "raw-file",
            Source::Python => "python-handle",
        }
    }
}

impl Media for AnyMedia {
    fn read_at(&self, offset: u64, len: usize) -> Res<Vec<u8>> {
        let served = match &self.source {
            Source::Ewf(image) => image.read_at(offset, len).ok(),
            Source::Raw(file, size) => {
                let want = (len as u64).min(size.saturating_sub(offset)) as usize;
                let mut buf = vec![0u8; want];
                let mut done = 0;
                let mut ok = true;
                while done < want {
                    match pread(file, offset + done as u64, &mut buf[done..]) {
                        Ok(0) => break,
                        Ok(n) => done += n,
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                buf.truncate(done);
                ok.then_some(buf)
            }
            Source::Python => None,
        };
        match served {
            Some(data) => Ok(data),
            None => {
                self.python_reads.fetch_add(1, Ordering::Relaxed);
                self.python.read_at(offset, len)
            }
        }
    }
}

fn pick_source(segments: &[PathBuf], media_size: u64, reader: &str, threads: usize) -> Source {
    if reader == "python" || segments.is_empty() {
        return Source::Python;
    }
    if let Ok(image) = EwfImage::open(segments, threads) {
        if image.media_size() == media_size {
            return Source::Ewf(image);
        }
        return Source::Python;
    }
    if let [path] = segments {
        if let Ok(file) = File::open(path) {
            let mut magic = [0u8; 3];
            let is_ewf = pread(&file, 0, &mut magic)
                .map(|n| n == 3 && &magic == b"EVF")
                .unwrap_or(true);
            if !is_ewf
                && file
                    .metadata()
                    .map(|m| m.len() == media_size)
                    .unwrap_or(false)
            {
                return Source::Raw(file, media_size);
            }
        }
    }
    Source::Python
}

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
#[pyo3(signature = (handle, base, size, extract_dir, limit, include_deleted, priority_paths, progress=None, progress_every=256, segments=Vec::new(), media_size=0, threads=1, reader="auto", free_at_start=-1, min_free_bytes=0, free_space=None, skip_extensions=Vec::new()))]
#[allow(clippy::too_many_arguments)]
fn extract_tree(
    py: Python<'_>,
    handle: Py<PyAny>,
    base: u64,
    size: u64,
    extract_dir: PathBuf,
    limit: i64,
    include_deleted: bool,
    priority_paths: Vec<String>,
    progress: Option<Py<PyAny>>,
    progress_every: u64,
    segments: Vec<PathBuf>,
    media_size: u64,
    threads: usize,
    reader: &str,
    free_at_start: i64,
    min_free_bytes: i64,
    free_space: Option<Py<PyAny>>,
    skip_extensions: Vec<String>,
) -> PyResult<Py<PyDict>> {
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
                    extract_dir,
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
                unavailable,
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
            let listed = PyList::empty_bound(py);
            for file in &unavailable {
                let row = PyDict::new_bound(py);
                row.set_item("output_path", &file.output_path)?;
                row.set_item("source_path", &file.source_path)?;
                row.set_item("mft_segment", file.mft_segment)?;
                row.set_item("reparse_tag", format!("0x{:08X}", file.reparse_tag))?;
                listed.append(row)?;
            }
            dict.set_item("content_unavailable", listed)?;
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

/// Opens `segments` the same way [`extract_tree`] does, with no Python-handle fallback: the
/// Rust EWF reader (or the raw file) must understand the container, else this raises.
fn open_catalog_source(
    segments: &[PathBuf],
    base: u64,
    size: u64,
) -> Result<crate::ntfs::Volume<CatalogMedia>, String> {
    let media = match EwfImage::open(segments, 1) {
        Ok(image) if image.media_size() == base + size || image.media_size() >= base + size => {
            CatalogMedia::Ewf(image)
        }
        _ => {
            let [path] = segments else {
                return Err(
                    "catalog: segments must resolve to a single raw file or an EWF set".into(),
                );
            };
            let file = File::open(path).map_err(|e| e.to_string())?;
            CatalogMedia::Raw(file)
        }
    };
    Ok(crate::ntfs::Volume::new(media, base, size))
}

enum CatalogMedia {
    Ewf(EwfImage),
    Raw(File),
}

impl Media for CatalogMedia {
    fn read_at(&self, offset: u64, len: usize) -> Res<Vec<u8>> {
        match self {
            CatalogMedia::Ewf(image) => image.read_at(offset, len),
            CatalogMedia::Raw(file) => {
                let mut buf = vec![0u8; len];
                let mut done = 0;
                while done < len {
                    match pread(file, offset + done as u64, &mut buf[done..]) {
                        Ok(0) => break,
                        Ok(n) => done += n,
                        Err(e) => return Err(e.to_string()),
                    }
                }
                buf.truncate(done);
                Ok(buf)
            }
        }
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
/// `{"files": int, "bytes": int, "errors": int, "seconds": float}`.
#[pyfunction]
#[pyo3(signature = (segments, partition_offset, partition_size, out_path, threads=8, include_deleted=false, hash_limit=None))]
#[allow(clippy::too_many_arguments)]
fn catalog(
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
    dict.set_item(
        "short_files",
        i64::try_from(stats.short_files).unwrap_or(i64::MAX),
    )?;
    dict.set_item(
        "content_unavailable_files",
        i64::try_from(stats.content_unavailable_files).unwrap_or(i64::MAX),
    )?;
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
fn read_cataloged(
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
struct CatalogImage {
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

/// Read `length` media bytes at `offset` with the Rust EWF reader (tests compare it with pyewf;
/// `threads` > 1 decodes the chunks of one read in parallel).
#[pyfunction]
#[pyo3(signature = (segments, offset, length, threads=1))]
fn ewf_read(
    py: Python<'_>,
    segments: Vec<PathBuf>,
    offset: u64,
    length: usize,
    threads: usize,
) -> PyResult<Py<PyBytes>> {
    let data = py
        .allow_threads(|| {
            catch_panic(|| {
                EwfImage::open(&segments, threads).and_then(|image| image.read_at(offset, length))
            })
        })
        .map_err(PyRuntimeError::new_err)?;
    Ok(PyBytes::new_bound(py, &data).unbind())
}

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
struct NtfsImageIndex {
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
fn open_ntfs_image(
    py: Python<'_>,
    path: PathBuf,
) -> PyResult<(NtfsImageIndex, crate::image::Ranges)> {
    let (index, ranges) = image_result(
        py,
        py.allow_threads(|| crate::image::ImageIndex::open(&path)),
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
fn list_ntfs_image(py: Python<'_>, path: PathBuf) -> PyResult<(Vec<String>, crate::image::Ranges)> {
    image_result(py, py.allow_threads(|| crate::image::list(&path)))
}

/// A bounded slice of the unnamed stream and the physical ranges read, including metadata.
#[pyfunction]
fn read_ntfs_image(
    py: Python<'_>,
    path: PathBuf,
    relative_path: String,
    offset: u64,
    length: usize,
) -> PyResult<(Py<PyBytes>, crate::image::Ranges)> {
    let (data, ranges) = image_result(
        py,
        py.allow_threads(|| crate::image::read(&path, &relative_path, offset, length)),
    )?;
    Ok((PyBytes::new_bound(py, &data).unbind(), ranges))
}

#[cfg(windows)]
#[pyfunction]
fn list_windows_directory(
    py: Python<'_>,
    path: PathBuf,
) -> PyResult<Vec<crate::windows_listing::Entry>> {
    Ok(py.allow_threads(|| crate::windows_listing::list_directory(&path))?)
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
    m.add_function(wrap_pyfunction!(catalog, m)?)?;
    m.add_function(wrap_pyfunction!(read_cataloged, m)?)?;
    m.add_class::<CatalogImage>()?;
    m.add_function(wrap_pyfunction!(ewf_read, m)?)?;
    #[cfg(windows)]
    m.add_function(wrap_pyfunction!(list_windows_directory, m)?)?;
    m.add_class::<NtfsImageIndex>()?;
    m.add_function(wrap_pyfunction!(open_ntfs_image, m)?)?;
    m.add_function(wrap_pyfunction!(list_ntfs_image, m)?)?;
    m.add_function(wrap_pyfunction!(read_ntfs_image, m)?)?;
    Ok(())
}

//! Media sources: a Python handle, the Rust EWF reader or a raw file.

use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::ewf::EwfImage;
use crate::ntfs::{Media, Res};

/// A Python object with `seek(offset)` / `read(n)` (a pyewf handle or `RawMediaHandle`). Calls
/// are serialised: pyewf releases the GIL inside `read`, and one libewf handle must not see
/// interleaved seek/read pairs from copy workers.
pub(super) struct PyMedia {
    pub(super) handle: Py<PyAny>,
    pub(super) lock: Mutex<()>,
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
pub(super) enum Source {
    Ewf(EwfImage),
    Raw(File, u64),
    Python,
}

pub(super) struct AnyMedia {
    pub(super) source: Source,
    pub(super) python: PyMedia,
    pub(super) python_reads: AtomicU64,
}

impl AnyMedia {
    pub(super) fn label(&self) -> &'static str {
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

pub(super) fn pick_source(
    segments: &[PathBuf],
    media_size: u64,
    reader: &str,
    threads: usize,
) -> Source {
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

/// Opens `segments` the same way [`extract_tree`] does, with no Python-handle fallback: the
/// Rust EWF reader (or the raw file) must understand the container, else this raises.
pub(super) fn open_catalog_source(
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

pub(super) enum CatalogMedia {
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

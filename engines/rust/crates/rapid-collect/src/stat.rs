//! Produce the os.stat_result that Python's evidence walkers consume. On Unix the indexed
//! fields and the named float and nanosecond time fields are distinct parts of that record.

// PyO3 0.22's #[pyfunction] expansion converts PyErr into itself.
#![allow(clippy::useless_conversion)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use pyo3::exceptions::PyOSError;
use pyo3::prelude::*;

use crate::pypath::{paths, PyPath};
use crate::{list_dir, map_batch};

type StatRow = (Option<PyObject>, Option<i32>);
type Entry = (OsString, Option<PyObject>, Option<i32>);
type Directory = (Vec<Entry>, Option<i32>);

fn python_stat(py: Python<'_>, lstat: &PyObject, path: &Path) -> PyResult<StatRow> {
    match lstat.call1(py, (path.as_os_str(),)) {
        Ok(info) => Ok((Some(info), None)),
        Err(err) if err.is_instance_of::<PyOSError>(py) => {
            let value = err.value_bound(py);
            let errno = value
                .getattr("errno")?
                .extract::<Option<i32>>()?
                .unwrap_or(5);
            // Windows CRT errors can lack a winerror. The Python collection
            // index keeps their errno in a separate (negative) number space.
            #[cfg(windows)]
            let code = value
                .getattr("winerror")?
                .extract::<Option<i32>>()?
                .unwrap_or(-errno);
            #[cfg(not(windows))]
            let code = errno;
            Ok((None, Some(code)))
        }
        Err(err) => Err(err),
    }
}

fn python_stats(
    py: Python<'_>,
    lstat: &PyObject,
    paths: &[PathBuf],
    threads: usize,
) -> PyResult<Vec<StatRow>> {
    // Keep CPython's platform-specific interpretation (including reparse points, file IDs,
    // creation times and inaccessible files) wherever we cannot reproduce its stat type.
    let rows = py.allow_threads(|| {
        map_batch(paths, threads, |path| {
            Python::with_gil(|py| python_stat(py, lstat, path))
        })
    })?;
    rows.into_iter().collect()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix {
    use std::fs::{self, Metadata};
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    use pyo3::prelude::*;
    use pyo3::types::PyDict;

    use super::StatRow;
    use crate::{error_code, map_batch};

    pub fn supported(stat_type: &Bound<'_, PyAny>) -> PyResult<bool> {
        // Future Python versions/builds may expose extra platform fields. Defer to lstat
        // instead of constructing a result with a silently missing named field.
        let fields = if cfg!(target_os = "macos") { 22 } else { 19 };
        Ok(stat_type.getattr("n_fields")?.extract::<usize>()? == fields)
    }

    fn timestamp(sec: i64, ns: i64) -> f64 {
        // CPython multiplies by 1e-9 rather than dividing by 1e9.
        sec as f64 + 1e-9 * ns as f64
    }

    fn compiler_dependent_time(m: &Metadata) -> bool {
        // CPython builds can either fuse or round the multiplication and addition separately.
        // If those differ, ask this interpreter for its result for the entry.
        let ambiguous =
            |sec: i64, ns: i64| timestamp(sec, ns) != (ns as f64).mul_add(1e-9, sec as f64);
        #[cfg(target_os = "macos")]
        {
            use std::os::macos::fs::MetadataExt as DarwinMetadata;
            if ambiguous(m.st_birthtime(), m.st_birthtime_nsec()) {
                return true;
            }
        }
        ambiguous(m.atime(), m.atime_nsec())
            || ambiguous(m.mtime(), m.mtime_nsec())
            || ambiguous(m.ctime(), m.ctime_nsec())
    }

    fn stat_result(
        py: Python<'_>,
        stat_type: &Bound<'_, PyAny>,
        m: Metadata,
    ) -> PyResult<PyObject> {
        let sequence = (
            m.mode(),
            m.ino(),
            m.dev(),
            m.nlink(),
            m.uid(),
            m.gid(),
            m.size(),
            m.atime(),
            m.mtime(),
            m.ctime(),
        );
        let fields = PyDict::new_bound(py);
        for (key, ns_key, sec, nsec) in [
            ("st_atime", "st_atime_ns", m.atime(), m.atime_nsec()),
            ("st_mtime", "st_mtime_ns", m.mtime(), m.mtime_nsec()),
            ("st_ctime", "st_ctime_ns", m.ctime(), m.ctime_nsec()),
        ] {
            fields.set_item(key, timestamp(sec, nsec))?;
            fields.set_item(ns_key, i128::from(sec) * 1_000_000_000 + i128::from(nsec))?;
        }
        fields.set_item("st_blksize", m.blksize())?;
        fields.set_item("st_blocks", m.blocks())?;
        fields.set_item("st_rdev", m.rdev())?;
        #[cfg(target_os = "macos")]
        {
            use std::os::macos::fs::MetadataExt as DarwinMetadata;
            fields.set_item("st_flags", m.st_flags())?;
            fields.set_item("st_gen", m.st_gen())?;
            fields.set_item(
                "st_birthtime",
                timestamp(m.st_birthtime(), m.st_birthtime_nsec()),
            )?;
        }
        Ok(stat_type.call1((sequence, fields))?.unbind())
    }

    pub fn stats(
        py: Python<'_>,
        stat_type: &Bound<'_, PyAny>,
        lstat: &PyObject,
        paths: &[PathBuf],
        threads: usize,
    ) -> PyResult<Vec<StatRow>> {
        let rows =
            py.allow_threads(|| map_batch(paths, threads, |path| fs::symlink_metadata(path)))?;
        rows.into_iter()
            .zip(paths)
            .map(|(result, path)| match result {
                Ok(info) if compiler_dependent_time(&info) => super::python_stat(py, lstat, path),
                Ok(info) => Ok((Some(stat_result(py, stat_type, info)?), None)),
                Err(err) => Ok((None, Some(error_code(&err)))),
            })
            .collect()
    }
}

#[pyfunction]
pub fn list_entries(
    py: Python<'_>,
    directories: Vec<PyPath>,
    threads: usize,
) -> PyResult<Vec<Directory>> {
    let directories = paths(directories);
    let groups = py.allow_threads(|| map_batch(&directories, threads, |dir| list_dir(dir)))?;
    let entries: Vec<_> = directories
        .iter()
        .zip(&groups)
        .flat_map(|(dir, (names, _))| names.iter().map(|name| dir.join(name)))
        .collect();
    let os = py.import_bound("os")?;
    let lstat = os.getattr("lstat")?.unbind();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let stats = {
        let stat_type = os.getattr("stat_result")?;
        if unix::supported(&stat_type)? {
            unix::stats(py, &stat_type, &lstat, &entries, threads)?
        } else {
            python_stats(py, &lstat, &entries, threads)?
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let stats = python_stats(py, &lstat, &entries, threads)?;
    let mut stats = stats.into_iter();
    Ok(groups
        .into_iter()
        .map(|(names, error)| {
            let entries = names
                .into_iter()
                .zip(&mut stats)
                .map(|(name, (info, errno))| (name, info, errno))
                .collect();
            (entries, error)
        })
        .collect())
}

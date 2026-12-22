//! A path argument from Python. rapid-extract and rapid-memscan compile this file too.

use std::path::PathBuf;

use pyo3::prelude::*;

/// `os.fspath(value)` as a [`PathBuf`], a name with an unpaired surrogate included.
pub struct PyPath(pub PathBuf);

impl<'py> FromPyObject<'py> for PyPath {
    fn extract_bound(value: &Bound<'py, PyAny>) -> PyResult<Self> {
        // WHY: NTFS names are unchecked UTF-16 units, and PyO3 0.22's own conversion counts the
        // terminating NUL of such a string on one side only and panics (conversions/std/osstr.rs).
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;

            use pyo3::types::PyString;

            let path = value
                .py()
                .import_bound("os")?
                .call_method1("fspath", (value,))?;
            if let Ok(text) = path.downcast::<PyString>() {
                if text.to_str().is_err() {
                    let bytes: Vec<u8> = text
                        .call_method1("encode", ("utf-16-le", "surrogatepass"))?
                        .extract()?;
                    let units: Vec<u16> = bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|unit| u16::from_le_bytes(*unit))
                        .collect();
                    return Ok(Self(std::ffi::OsString::from_wide(&units).into()));
                }
            }
        }
        value.extract().map(Self)
    }
}

#[allow(dead_code)] // rapid-memscan takes single paths only
pub fn paths(values: Vec<PyPath>) -> Vec<PathBuf> {
    values.into_iter().map(|value| value.0).collect()
}

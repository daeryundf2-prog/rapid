// PyO3 0.22's `#[pyfunction]` expansion converts `PyErr` into itself (clippy::useless_conversion).
#![allow(clippy::useless_conversion)]

use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;

use crate::Corpus;

/// Runs `work` without the GIL and turns a panic into `RuntimeError`: pyo3 would raise
/// `PanicException`, a `BaseException`; rapidtriage.core.files reruns the comparison on the Python
/// engine and records why.
fn without_gil<T: Send>(py: Python<'_>, work: impl FnOnce() -> T + Send) -> PyResult<T> {
    py.allow_threads(|| catch_unwind(AssertUnwindSafe(work)))
        .map_err(|payload| {
            PyRuntimeError::new_err(format!("rapid-textdup panicked: {}", panic_text(&*payload)))
        })
}

fn panic_text(payload: &(dyn Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|text| (*text).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_default()
}

/// `(pairs, ratio_pairs, ratio_chars, skipped_pairs)` of [`near_duplicate_pairs`].
type PairsOutcome = (Vec<(u32, u32)>, u64, u64, u64);

/// The `(left_index, right_index)` pairs `build_fuzzy_text_duplicate_groups` links, sorted, and
/// the character-budget accounting of the comparison.
///
/// `texts` are the stage's normalised texts in `text_items` order. The GIL is released for the
/// whole comparison; `threads=0` uses one worker per core.
#[pyfunction]
#[pyo3(signature = (texts, min_similarity, char_budget, threads=0))]
fn near_duplicate_pairs(
    py: Python<'_>,
    texts: Vec<String>,
    min_similarity: f64,
    char_budget: u64,
    threads: usize,
) -> PyResult<PairsOutcome> {
    let outcome = without_gil(py, || {
        let corpus = Corpus::new(&texts);
        crate::near_duplicate_pairs(&corpus, min_similarity, char_budget, threads)
    })?;
    Ok((
        outcome.pairs,
        outcome.ratio_pairs,
        outcome.ratio_chars,
        outcome.skipped_pairs,
    ))
}

/// `(real_quick_ratio(), quick_ratio(), ratio())` of `difflib.SequenceMatcher(None, a, b)`.
#[pyfunction]
fn sequence_ratios(py: Python<'_>, a: String, b: String) -> PyResult<(f64, f64, f64)> {
    without_gil(py, || crate::sequence_ratios(&a, &b))
}

#[pyfunction]
fn engine_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[pymodule]
fn rapid_textdup_native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("ABI_VERSION", crate::ABI_VERSION)?;
    module.add("SOURCE_DIGEST", env!("RAPID_NATIVE_SOURCE_DIGEST"))?;
    module.add(
        "BUILD_COMMIT",
        option_env!("RAPID_NATIVE_BUILD_COMMIT").unwrap_or(""),
    )?;
    module.add_function(wrap_pyfunction!(engine_version, module)?)?;
    module.add_function(wrap_pyfunction!(near_duplicate_pairs, module)?)?;
    module.add_function(wrap_pyfunction!(sequence_ratios, module)?)?;
    Ok(())
}

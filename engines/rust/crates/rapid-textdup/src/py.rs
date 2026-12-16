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

/// The four-argument API returns the original four fields. Supplying work limits
/// additionally returns work units and the two work-limit skip counts.
#[pyfunction]
#[pyo3(signature = (texts, min_similarity, char_budget, threads=0, pair_work_limit=None, work_budget=None))]
fn near_duplicate_pairs(
    py: Python<'_>,
    texts: Vec<String>,
    min_similarity: f64,
    char_budget: u64,
    threads: usize,
    pair_work_limit: Option<u64>,
    work_budget: Option<u64>,
) -> PyResult<PyObject> {
    let outcome = without_gil(py, || {
        let corpus = Corpus::new(&texts);
        crate::bounded_pairs(
            &corpus,
            min_similarity,
            char_budget,
            threads,
            pair_work_limit.unwrap_or(crate::DEFAULT_PAIR_WORK_LIMIT),
            work_budget.unwrap_or(crate::DEFAULT_WORK_BUDGET),
        )
    })?;
    if pair_work_limit.is_none() && work_budget.is_none() {
        Ok((
            outcome.pairs,
            outcome.ratio_pairs,
            outcome.ratio_chars,
            outcome.skipped_pairs,
        )
            .into_py(py))
    } else {
        Ok((
            outcome.pairs,
            outcome.ratio_pairs,
            outcome.ratio_chars,
            outcome.skipped_pairs,
            outcome.work,
            outcome.pair_work_skips,
            outcome.run_work_skips,
        )
            .into_py(py))
    }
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

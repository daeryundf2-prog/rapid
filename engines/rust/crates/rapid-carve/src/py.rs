use aho_corasick::{AhoCorasick, AhoCorasickKind};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

const HIT_BUDGET: usize = 32_768;
type Signature = (Vec<u8>, u64, bool);
type Hit = (u64, u8, usize);

struct PatternMember {
    index: usize,
    anchor: u64,
    tie: u8,
}

#[pyclass]
struct HeaderScanner {
    search: AhoCorasick,
    members: Vec<Vec<PatternMember>>,
}

#[pymethods]
impl HeaderScanner {
    #[new]
    fn new(signatures: Vec<Signature>) -> PyResult<Self> {
        let mut patterns = Vec::new();
        let mut members: Vec<Vec<PatternMember>> = Vec::new();
        for (index, (pattern, anchor, fallback)) in signatures.into_iter().enumerate() {
            if pattern.is_empty() {
                return Err(PyValueError::new_err("empty header pattern"));
            }
            let member = PatternMember {
                index,
                anchor,
                tie: u8::from(fallback),
            };
            if let Some(key) = patterns.iter().position(|existing| existing == &pattern) {
                members[key].push(member);
            } else {
                patterns.push(pattern);
                members.push(vec![member]);
            }
        }
        let search = AhoCorasick::builder()
            .kind(Some(AhoCorasickKind::DFA))
            .build(&patterns)
            .map_err(|error| PyValueError::new_err(error.to_string()))?;
        Ok(Self { search, members })
    }

    fn matches(&self, py: Python<'_>, buffer: &[u8], base: u64) -> Option<Vec<Hit>> {
        py.allow_threads(|| {
            let mut hits = Vec::new();
            for found in self.search.find_overlapping_iter(buffer) {
                let absolute = base.checked_add(u64::try_from(found.start()).ok()?)?;
                // The automaton finds unique patterns; expand back to the original signature order.
                for member in &self.members[found.pattern().as_usize()] {
                    if let Some(offset) = absolute.checked_sub(member.anchor) {
                        if hits.len() == HIT_BUDGET {
                            return None;
                        }
                        hits.push((offset, member.tie, member.index));
                    }
                }
            }
            hits.sort_unstable();
            Some(hits)
        })
    }
}

#[pyfunction]
fn engine_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[pymodule]
fn rapid_carve_native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("ABI_VERSION", 1)?;
    module.add("SOURCE_DIGEST", env!("RAPID_NATIVE_SOURCE_DIGEST"))?;
    module.add(
        "BUILD_COMMIT",
        option_env!("RAPID_NATIVE_BUILD_COMMIT").unwrap_or(""),
    )?;
    module.add_function(wrap_pyfunction!(engine_version, module)?)?;
    module.add_class::<HeaderScanner>()
}

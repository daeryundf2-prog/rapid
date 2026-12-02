//! Every byte pattern a residue pass looks for, found in one pass over a segment.
//!
//! The Python reference finds each pattern with its own `bytes.find` loop (every occurrence,
//! overlapping ones included, ascending), counts with `bytes.count` (non-overlapping, left to
//! right) and finds SQLCipher key literals with the regex `x'([0-9a-fA-F]{64}|[0-9a-fA-F]{96})'`
//! (`SQLCIPHER_KEY_LITERAL_PATTERN`). Here one Aho-Corasick automaton reports all occurrences of all
//! patterns (and of `x'`, each checked for a key literal) in one pass, on `threads` threads over
//! consecutive chunks of the segment; the results are merged in chunk order, so they do not depend
//! on the thread count.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use memchr::memmem;

const KEY_LITERAL_PREFIX: &[u8] = b"x'";
/// Below this many bytes a segment is scanned on one thread.
const MIN_BYTES_PER_THREAD: usize = 1 << 20;

/// What to collect for a pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Collect {
    /// No offsets (the pattern is only counted).
    Nothing,
    /// Every offset.
    All,
    /// The first `n` offsets.
    First(usize),
}

pub struct PatternScanner {
    automaton: Option<AhoCorasick>,
    // Automaton pattern index -> caller pattern index (`None`: the key-literal prefix `x'`).
    owners: Vec<Option<usize>>,
    collect: Vec<Collect>,
    counters: Vec<Option<memmem::Finder<'static>>>,
    longest: usize,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ScanResult {
    /// Per pattern: ascending start offsets (empty for [`Collect::Nothing`]).
    pub offsets: Vec<Vec<u64>>,
    /// Per pattern: non-overlapping occurrence count (0 unless counted).
    pub counts: Vec<u64>,
    /// `(start, end)` of every SQLCipher key literal, ascending.
    pub key_literals: Vec<(u64, u64)>,
}

/// The end of the key literal starting at `start` (`x'` + 64 or 96 hex digits + `'`), if any: the
/// regex alternation tries 64 digits first, and a match cannot start inside another.
pub fn key_literal_end(data: &[u8], start: usize) -> Option<usize> {
    let digits = &data[start + KEY_LITERAL_PREFIX.len()..];
    let run = digits
        .iter()
        .take(97)
        .take_while(|byte| byte.is_ascii_hexdigit())
        .count();
    for length in [64, 96] {
        if run == length && digits.get(length) == Some(&b'\'') {
            return Some(start + KEY_LITERAL_PREFIX.len() + length + 1);
        }
    }
    None
}

impl PatternScanner {
    /// `patterns` must be distinct and non-empty; `counted[i]` asks for a non-overlapping count.
    pub fn new(
        patterns: &[Vec<u8>],
        collect: &[Collect],
        counted: &[bool],
        key_literals: bool,
    ) -> Result<Self, String> {
        if patterns.len() != collect.len() || patterns.len() != counted.len() {
            return Err("patterns, collect and counted differ in length".to_string());
        }
        if patterns.iter().any(Vec::is_empty) {
            return Err("empty pattern".to_string());
        }
        let mut automaton_patterns: Vec<&[u8]> = Vec::new();
        let mut owners = Vec::new();
        for (index, pattern) in patterns.iter().enumerate() {
            if collect[index] != Collect::Nothing {
                automaton_patterns.push(pattern);
                owners.push(Some(index));
            }
        }
        if key_literals {
            automaton_patterns.push(KEY_LITERAL_PREFIX);
            owners.push(None);
        }
        let longest = automaton_patterns
            .iter()
            .map(|p| p.len())
            .max()
            .unwrap_or(0);
        let automaton = if automaton_patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::Standard)
                    .build(&automaton_patterns)
                    .map_err(|error| error.to_string())?,
            )
        };
        let counters = patterns
            .iter()
            .zip(counted)
            .map(|(pattern, &count)| count.then(|| memmem::Finder::new(pattern).into_owned()))
            .collect();
        Ok(PatternScanner {
            automaton,
            owners,
            collect: collect.to_vec(),
            counters,
            longest,
        })
    }

    /// Occurrences starting in `start..end` of `data` (matches may run past `end`).
    fn scan_range(&self, data: &[u8], start: usize, end: usize) -> ScanResult {
        let mut result = ScanResult {
            offsets: vec![Vec::new(); self.collect.len()],
            ..ScanResult::default()
        };
        let Some(automaton) = &self.automaton else {
            return result;
        };
        let window_end = (end + self.longest.saturating_sub(1)).min(data.len());
        for found in automaton.find_overlapping_iter(&data[start..window_end]) {
            let at = start + found.start();
            if at >= end {
                continue;
            }
            match self.owners[found.pattern().as_usize()] {
                Some(index) => {
                    let offsets = &mut result.offsets[index];
                    match self.collect[index] {
                        Collect::First(cap) if offsets.len() >= cap => {}
                        _ => offsets.push(at as u64),
                    }
                }
                None => {
                    if let Some(literal_end) = key_literal_end(data, at) {
                        result.key_literals.push((at as u64, literal_end as u64));
                    }
                }
            }
        }
        result
    }

    /// Scan `data` on up to `threads` threads.
    pub fn scan(&self, data: &[u8], threads: usize) -> ScanResult {
        let threads = threads.clamp(1, (data.len() / MIN_BYTES_PER_THREAD).max(1));
        let mut parts = if threads == 1 {
            vec![self.scan_range(data, 0, data.len())]
        } else {
            let chunk = data.len().div_ceil(threads);
            std::thread::scope(|scope| {
                let handles: Vec<_> = (0..threads)
                    .map(|part| {
                        let start = (part * chunk).min(data.len());
                        let end = ((part + 1) * chunk).min(data.len());
                        scope.spawn(move || self.scan_range(data, start, end))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| {
                        handle
                            .join()
                            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                    })
                    .collect()
            })
        };
        let mut merged = parts.remove(0);
        for part in parts {
            for (index, offsets) in part.offsets.into_iter().enumerate() {
                merged.offsets[index].extend(offsets);
            }
            merged.key_literals.extend(part.key_literals);
        }
        for (index, offsets) in merged.offsets.iter_mut().enumerate() {
            if let Collect::First(cap) = self.collect[index] {
                offsets.truncate(cap);
            }
        }
        merged.counts = self
            .counters
            .iter()
            .map(|finder| {
                finder
                    .as_ref()
                    .map_or(0, |finder| finder.find_iter(data).count() as u64)
            })
            .collect();
        merged
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find_all(data: &[u8], pattern: &[u8]) -> Vec<u64> {
        (0..data.len())
            .filter(|&at| data[at..].starts_with(pattern))
            .map(|at| at as u64)
            .collect()
    }

    #[test]
    fn overlapping_occurrences_caps_counts_and_literals() {
        let key = "ab".repeat(32);
        let mut data = b"aaaa ikm-wrap km-wrap ".to_vec();
        data.extend_from_slice(format!("x'{key}' x'{key}0' x'{key}{}'", "c".repeat(32)).as_bytes());
        let patterns = vec![
            b"aa".to_vec(),
            b"km-wrap".to_vec(),
            b"ikm-wrap".to_vec(),
            b"a".to_vec(),
        ];
        let collect = [Collect::All, Collect::All, Collect::All, Collect::First(2)];
        let scanner =
            PatternScanner::new(&patterns, &collect, &[true, false, false, false], true).unwrap();
        for threads in [1, 3, 8] {
            let result = scanner.scan(&data, threads);
            assert_eq!(result.offsets[0], vec![0, 1, 2]);
            assert_eq!(result.offsets[1], find_all(&data, b"km-wrap"));
            assert_eq!(result.offsets[2], vec![5]);
            assert_eq!(result.offsets[3], vec![0, 1]);
            assert_eq!(result.counts, vec![2, 0, 0, 0]);
            let literals: Vec<_> = result
                .key_literals
                .iter()
                .map(|&(start, end)| &data[start as usize..end as usize])
                .collect();
            assert_eq!(
                literals,
                vec![
                    format!("x'{key}'").as_bytes(),
                    format!("x'{key}{}'", "c".repeat(32)).as_bytes()
                ]
            );
        }
    }

    #[test]
    fn chunks_do_not_change_the_result() {
        let mut data = vec![0u8; 5 * MIN_BYTES_PER_THREAD + 7];
        for at in (0..data.len() - 8).step_by(MIN_BYTES_PER_THREAD / 3 + 1) {
            data[at..at + 8].copy_from_slice(b"STRADDLE");
        }
        let scanner =
            PatternScanner::new(&[b"STRADDLE".to_vec()], &[Collect::All], &[true], false).unwrap();
        let one = scanner.scan(&data, 1);
        assert_eq!(one.offsets[0], find_all(&data, b"STRADDLE"));
        assert_eq!(scanner.scan(&data, 8), one);
    }
}

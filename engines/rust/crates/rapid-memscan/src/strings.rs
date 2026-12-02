//! Printable ASCII and UTF-16LE string extraction from a byte blob.
//!
//! The Python versions (`artifacts/windows/system.py`) walk the blob one byte (ASCII) or one
//! `int.from_bytes` call per two bytes (UTF-16) in the interpreter. On 4 MiB that is ~0.7 s for
//! ASCII and ~4.7 s for UTF-16 — the UTF-16 pass alone is ~770x the cost of SHA-256 over the same
//! bytes. Collectors run it over WMI repositories (8 MiB), spooler files, hiberfil/pagefile
//! residue and every remote-control trace, so it dominates those providers.
//!
//! The results must match the Python functions exactly, including the two UTF-16 alignments and
//! the `.strip()` applied to each UTF-16 run: `tests/test_rust_string_extraction.py` compares both
//! implementations over the same inputs.

/// Runs of printable ASCII (0x20..=0x7E) at least `min_chars` long.
///
/// Mirrors `extract_ascii_strings`: the run is decoded as Latin-1 and **not** stripped.
pub fn extract_ascii_strings(blob: &[u8], min_chars: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut start = 0usize;
    let mut len = 0usize;
    for (index, &byte) in blob.iter().enumerate() {
        if (0x20..=0x7E).contains(&byte) {
            if len == 0 {
                start = index;
            }
            len += 1;
            continue;
        }
        if len >= min_chars {
            out.push(latin1(&blob[start..start + len]));
        }
        len = 0;
    }
    if len >= min_chars {
        out.push(latin1(&blob[blob.len() - len..]));
    }
    out
}

/// Runs of printable UTF-16LE code units at least `min_chars` long, at both byte alignments.
///
/// Mirrors `extract_utf16_strings`: alignment 0 first, then alignment 1, and each run is
/// `.strip()`ped (Python's strip, i.e. Unicode whitespace — here only ASCII whitespace can occur
/// because every unit is 0x20..=0x7E).
pub fn extract_utf16_strings(blob: &[u8], min_chars: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for align in [0usize, 1usize] {
        if blob.len() < align + 2 {
            continue;
        }
        let mut run = String::new();
        let mut index = align;
        while index + 1 < blob.len() {
            let unit = u16::from_le_bytes([blob[index], blob[index + 1]]);
            if (0x20..=0x7E).contains(&unit) {
                run.push(unit as u8 as char);
                index += 2;
                continue;
            }
            if run.len() >= min_chars {
                out.push(run.trim().to_string());
            }
            run.clear();
            index += 2;
        }
        if run.len() >= min_chars {
            out.push(run.trim().to_string());
        }
    }
    out
}

/// Each byte is one code point: the Python side decodes ASCII runs the same way.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_runs_need_the_minimum_length() {
        let blob = b"\x00abc\x00abcd\x00";
        assert_eq!(extract_ascii_strings(blob, 4), vec!["abcd".to_string()]);
    }

    #[test]
    fn ascii_run_at_the_end_is_kept() {
        assert_eq!(
            extract_ascii_strings(b"\x00hello", 4),
            vec!["hello".to_string()]
        );
    }

    #[test]
    fn utf16_reads_both_alignments() {
        // "name" at alignment 0 and "path" shifted one byte.
        let mut blob: Vec<u8> = Vec::new();
        for ch in "name".chars() {
            blob.extend_from_slice(&(ch as u16).to_le_bytes());
        }
        blob.push(0x00);
        let mut shifted: Vec<u8> = vec![0x00];
        for ch in "path".chars() {
            shifted.extend_from_slice(&(ch as u16).to_le_bytes());
        }
        blob.extend_from_slice(&shifted);
        let found = extract_utf16_strings(&blob, 4);
        assert!(found.contains(&"name".to_string()), "{found:?}");
        assert!(found.contains(&"path".to_string()), "{found:?}");
    }

    #[test]
    fn utf16_runs_are_trimmed() {
        let mut blob: Vec<u8> = Vec::new();
        for ch in "  spaced  ".chars() {
            blob.extend_from_slice(&(ch as u16).to_le_bytes());
        }
        assert_eq!(extract_utf16_strings(&blob, 4)[0], "spaced");
    }

    #[test]
    fn random_bytes_yield_nothing_long() {
        // A blob with no printable run longer than three units.
        let blob: Vec<u8> = (0u16..512)
            .flat_map(|v| (v | 0x8000).to_le_bytes())
            .collect();
        assert!(extract_utf16_strings(&blob, 4).is_empty());
    }
}

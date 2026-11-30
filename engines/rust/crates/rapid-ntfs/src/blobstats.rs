//! Byte statistics of a file prefix: the byte histogram and the "is this text?" decision.
//!
//! `collect_signature_mismatch_artifacts` reads the first 4 KiB of **every** evidence file and
//! hands it to `sniff_content_kind`, which walks the sample twice in the interpreter: once to fill
//! a 256-bucket histogram for the entropy, once to count printable bytes. That is ~0.3-0.43 ms and
//! ~0.38 ms per 4 KiB — on a 700,000-file volume, minutes of pure CPU, roughly 67x the cost of
//! SHA-256 over the same bytes. The magic-table match in front of them costs ~0.012 ms.
//!
//! Both functions must agree with the Python reference in
//! `rapidtriage/artifacts/windows/filesystem.py` bit for bit; `tests/test_rust_blob_stats.py`
//! compares the two implementations. Two details carry that:
//!
//! * [`byte_histogram`] stops at the histogram and leaves every float operation to Python. The
//!   entropy is `-sum(...)` over the non-empty buckets, and CPython's `sum()` compensates the
//!   float error (Neumaier) from 3.12 on but adds naively on 3.10/3.11 — a Rust-side sum would be
//!   bit-identical to one of them and off by ~1e-14 on the other. The histogram is integers, so it
//!   is exact on every interpreter, and it is the part that costs: the sum runs over at most 256
//!   buckets (5-82 us) against 4096 interpreter iterations for the walk.
//! * [`looks_like_text`] reproduces the float comparisons (`* 0.9`, `* 0.1`, `>= 0.97`) rather than
//!   rewriting them as integer ratios, which would move the boundary. They are single operations,
//!   so no summation order is involved.

/// How often each byte value occurs in the sample.
///
/// The counting half of `filesystem.byte_entropy`; the caller turns it into bits.
pub fn byte_histogram(sample: &[u8]) -> [u32; 256] {
    let mut counts = [0u32; 256];
    for &value in sample {
        counts[value as usize] += 1;
    }
    counts
}

/// Whether the sample reads as text (BOM, UTF-16LE shape, or printable ratio).
///
/// Mirrors `filesystem.looks_like_text`. The caller must not pass an empty sample: Python raises
/// `ZeroDivisionError` there, so the Python fallback keeps that case.
pub fn looks_like_text(sample: &[u8]) -> bool {
    const BOMS: [&[u8]; 3] = [b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff"];
    if BOMS.iter().any(|bom| sample.starts_with(bom)) {
        return true;
    }
    // `sample[1::2]` and `sample[0::2]`: the odd and even byte positions.
    let high_len = sample.len() / 2;
    if sample.len() >= 8 {
        let high_zeros = sample
            .iter()
            .skip(1)
            .step_by(2)
            .filter(|&&b| b == 0)
            .count();
        let low_zeros = sample.iter().step_by(2).filter(|&&b| b == 0).count();
        let high_len_f = high_len as f64;
        if high_zeros as f64 >= high_len_f * 0.9 && (low_zeros as f64) < high_len_f * 0.1 {
            // UTF-16LE text: the high bytes of ASCII code units are zero.
            return true;
        }
    }
    if sample.contains(&0) {
        return false;
    }
    let printable = sample
        .iter()
        .filter(|&&value| {
            matches!(value, 9 | 10 | 13) || (32..127).contains(&value) || value >= 0x80
        })
        .count();
    printable as f64 / sample.len() as f64 >= 0.97
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_histogram_counts_every_byte_value() {
        let sample: Vec<u8> = (0..=255u8).chain(0..=255u8).chain([7, 7, 7]).collect();
        let counts = byte_histogram(&sample);
        assert_eq!(counts[7], 5);
        assert_eq!(counts[8], 2);
        assert_eq!(
            counts.iter().map(|&c| c as usize).sum::<usize>(),
            sample.len()
        );
    }

    #[test]
    fn an_empty_sample_has_an_empty_histogram() {
        assert_eq!(byte_histogram(&[]), [0u32; 256]);
    }

    #[test]
    fn a_bom_is_text() {
        assert!(looks_like_text(b"\xef\xbb\xbfhello"));
        assert!(looks_like_text(b"\xff\xfeh\x00"));
    }

    #[test]
    fn utf16le_ascii_is_text() {
        let sample: Vec<u8> = "C:\\Users\\alice"
            .chars()
            .flat_map(|ch| (ch as u16).to_le_bytes())
            .collect();
        assert!(looks_like_text(&sample));
    }

    #[test]
    fn a_null_byte_outside_the_utf16_shape_is_not_text() {
        assert!(!looks_like_text(b"plain text\x00with a null inside it"));
    }

    #[test]
    fn the_printable_ratio_boundary_is_inclusive() {
        // 97/100 passes, 96/100 does not.
        let mut sample = vec![b'a'; 100];
        sample[..3].fill(0x01);
        assert!(looks_like_text(&sample));
        sample[3] = 0x01;
        assert!(!looks_like_text(&sample));
    }

    #[test]
    fn high_bytes_count_as_printable() {
        assert!(looks_like_text(&[0xE4; 64]));
    }
}

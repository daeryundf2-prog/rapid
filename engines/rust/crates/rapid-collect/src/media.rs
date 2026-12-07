//! Bounded byte scans shared by an image's steganography and authenticity profiles.
//! The caller supplies the pattern catalog and converts counts to entropy on its interpreter.

use std::io::{self, Read, Seek, SeekFrom};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use memchr::memmem::Finder;

const SIGNATURE_LIMIT: usize = 20;
type Hit = (usize, u64, &'static str);
// Size, prefix counts, optional distinct tail counts, signature and hint hits.
pub(crate) type MediaScan = (u64, Vec<u64>, Option<Vec<u64>>, Vec<Hit>, Vec<Hit>);

pub(crate) struct Scanner {
    signatures: Vec<Finder<'static>>,
    pe_index: usize,
    hints: AhoCorasick,
}

impl Scanner {
    pub(crate) fn new(
        signatures: &[Vec<u8>],
        pe_index: usize,
        hints: &[Vec<u8>],
    ) -> Result<Self, String> {
        if signatures.iter().chain(hints).any(Vec::is_empty) {
            return Err("media scan patterns must be nonempty".into());
        }
        let hints = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(hints)
            .map_err(|error| error.to_string())?;
        Ok(Self {
            signatures: signatures
                .iter()
                .map(|pattern| Finder::new(pattern).into_owned())
                .collect(),
            pe_index,
            hints,
        })
    }

    pub(crate) fn scan(
        &self,
        reader: &mut (impl Read + Seek),
        size: u64,
        min_offset: u64,
        prefix_limit: usize,
        tail_limit: usize,
    ) -> io::Result<MediaScan> {
        let mut signatures = Vec::new();
        let mut hints = Vec::new();
        let mut buffer = Vec::new();
        reader.seek(SeekFrom::Start(0))?;
        reader
            .take(size.min(prefix_limit as u64))
            .read_to_end(&mut buffer)?;
        self.window_hits(
            &buffer,
            0,
            "prefix",
            min_offset,
            &mut signatures,
            &mut hints,
        );
        let prefix = histogram(&buffer);
        let tail = if size > tail_limit as u64 {
            let offset = size - tail_limit as u64;
            reader.seek(SeekFrom::Start(offset))?;
            buffer.clear();
            reader.take(tail_limit as u64).read_to_end(&mut buffer)?;
            self.window_hits(
                &buffer,
                offset,
                "tail",
                min_offset,
                &mut signatures,
                &mut hints,
            );
            Some(histogram(&buffer))
        } else {
            None
        };
        Ok((size, prefix, tail, signatures, hints))
    }

    fn window_hits(
        &self,
        blob: &[u8],
        base: u64,
        window: &'static str,
        min_offset: u64,
        signatures: &mut Vec<Hit>,
        hints: &mut Vec<Hit>,
    ) {
        // Python iterates signatures in catalog order and restarts one byte after a match.
        let first = min_offset.saturating_sub(base).min(blob.len() as u64) as usize;
        for (id, finder) in self.signatures.iter().enumerate() {
            let mut start = first;
            while signatures.len() < SIGNATURE_LIMIT {
                let Some(found) = finder.find(&blob[start..]) else {
                    break;
                };
                let at = start + found;
                if id != self.pe_index || is_pe(&blob[at..]) {
                    signatures.push((id, base + at as u64, window));
                }
                start = at + 1;
            }
        }

        // Record only the first hit for each hint, then emit in catalog order.
        let mut matches = vec![None; self.hints.patterns_len()];
        let mut remaining = matches.len();
        for found in self.hints.find_overlapping_iter(blob) {
            let slot = &mut matches[found.pattern().as_usize()];
            if slot.is_none() {
                *slot = Some(found.start());
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
        for (id, at) in matches.into_iter().enumerate() {
            if let Some(at) = at {
                hints.push((id, base + at as u64, window));
            }
        }
    }
}

fn is_pe(header: &[u8]) -> bool {
    let Some(pointer) = header.get(0x3c..0x40) else {
        return false;
    };
    let offset = u32::from_le_bytes(pointer.try_into().unwrap()) as usize;
    (1..4096).contains(&offset) && header.get(offset..offset + 4) == Some(b"PE\0\0")
}

fn histogram(bytes: &[u8]) -> Vec<u64> {
    // Four independent counters per byte avoid a serial dependency on long uniform runs.
    let mut tables = [[0_u64; 256]; 4];
    let (chunks, remainder) = bytes.as_chunks::<4>();
    for chunk in chunks {
        for (table, &byte) in tables.iter_mut().zip(chunk) {
            table[byte as usize] += 1;
        }
    }
    for &byte in remainder {
        tables[0][byte as usize] += 1;
    }
    (0..256)
        .map(|i| tables.iter().map(|table| table[i]).sum())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn counts_cover_each_byte_and_partial_chunk() {
        let bytes: Vec<u8> = (0..1027).map(|i| (i * 7 % 256) as u8).collect();
        let mut expected = vec![0; 256];
        for &byte in &bytes {
            expected[byte as usize] += 1;
        }
        assert_eq!(histogram(&bytes), expected);
    }

    #[test]
    fn signatures_keep_overlaps_and_hint_order_in_both_windows() {
        let scanner = Scanner::new(
            &[b"aa".to_vec(), b"MZ".to_vec()],
            1,
            &[b"a".to_vec(), b"ax".to_vec()],
        )
        .unwrap();
        let mut reader = Cursor::new(b"xaaaxA");
        let (_, prefix, tail, signatures, hints) = scanner.scan(&mut reader, 6, 2, 5, 4).unwrap();
        assert_eq!(prefix.iter().sum::<u64>(), 5);
        assert_eq!(tail.unwrap().iter().sum::<u64>(), 4);
        assert_eq!(signatures, [(0, 2, "prefix"), (0, 2, "tail")]);
        assert_eq!(
            hints,
            [
                (0, 1, "prefix"),
                (1, 3, "prefix"),
                (0, 2, "tail"),
                (1, 3, "tail")
            ]
        );
        let (_, _, tail, signatures, _) =
            scanner.scan(&mut Cursor::new(b"aaaa"), 4, 0, 4, 4).unwrap();
        assert!(tail.is_none());
        assert_eq!(
            signatures,
            [(0, 0, "prefix"), (0, 1, "prefix"), (0, 2, "prefix")]
        );
    }

    #[test]
    fn requires_pe_pointer_in_window_and_caps_signature_hits_across_windows() {
        let mut bytes = vec![0; 256];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0xa0..0xa2].copy_from_slice(b"MZ");
        bytes[0xc0..].fill(b'x');
        let scanner = Scanner::new(&[b"MZ".to_vec(), b"x".to_vec()], 0, &[]).unwrap();
        let (_, _, _, hits, _) = scanner
            .scan(&mut Cursor::new(bytes), 256, 0, 200, 100)
            .unwrap();
        assert_eq!(hits.len(), SIGNATURE_LIMIT);
        assert_eq!(hits[0], (0, 0, "prefix"));
        assert_eq!(hits[1], (1, 0xc0, "prefix"));
        assert_eq!(hits[9], (1, 0xc0, "tail"));
    }
}

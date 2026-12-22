//! Bounded batches of JSONL lines with their byte offsets.

use std::fs::File;
use std::io;
use std::io::{BufRead, BufReader};
use std::path::Path;

const BATCH_BYTES: u64 = 1024 * 1024;
pub(super) const BATCH_RECORDS: usize = 4096;

/// A batch is bounded by input bytes and physical lines (plus one long line).
/// Deferred rows and metadata always come from the same opened stream.
pub(crate) struct RecordReader {
    pub(super) handle: BufReader<File>,
    line: Vec<u8>,
    pub(crate) position: u64,
    line_number: u64,
}

impl RecordReader {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            handle: BufReader::with_capacity(64 * 1024, File::open(path)?),
            line: Vec::new(),
            position: 0,
            line_number: 0,
        })
    }

    /// Return true on EOF or a stop requested by the visitor.
    pub(crate) fn batch(
        &mut self,
        mut visit: impl FnMut(&[u8], u64, u64) -> bool,
    ) -> io::Result<bool> {
        let start = self.position;
        for _ in 0..BATCH_RECORDS {
            let offset = self.position;
            self.line.clear();
            let read = self.handle.read_until(b'\n', &mut self.line)?;
            if read == 0 {
                return Ok(true);
            }
            self.position += read as u64;
            self.line_number += 1;
            let stripped = strip_ascii(&self.line);
            if stripped.first() == Some(&b'{') && !visit(stripped, offset, self.line_number) {
                return Ok(true);
            }
            if self.position - start >= BATCH_BYTES {
                break;
            }
        }
        Ok(false)
    }
}

/// `bytes.strip()`.
fn strip_ascii(mut line: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = line {
        if matches!(first, 0x09..=0x0d | 0x20) {
            line = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = line {
        if matches!(last, 0x09..=0x0d | 0x20) {
            line = rest;
        } else {
            break;
        }
    }
    line
}

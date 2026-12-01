//! Bounded, overlapping segments of a residue source: a port of the segment readers of
//! `rapidtriage/core/kakaotalk_residue_memory.py` (`iter_raw_page_segments`,
//! `iter_hiberfil_pages` and `iter_hiberfil_segments`).
//!
//! Same segments, page maps, owned ranges, `pages_read` and error messages as the Python readers,
//! in the same order. The hiberfil header page is parsed by Python (`parse_hiberfil_header`) and
//! its restoration sets handed in. Compression sets are read in order and decompressed in batches
//! on `threads` threads; their pages are appended strictly in file order, and the first failing
//! set ends the source exactly where the Python reader stops.
//!
//! Evidence is read with positional reads (`pread`), never memory-mapped: a source on removable or
//! network media that fails mid-read must end in an I/O error for that source (the Python
//! contract), not in a `SIGBUS` / in-page exception that kills the process.

use std::collections::VecDeque;
use std::fs::File;
use std::io;

use crate::{xpress_huffman, xpress_lz77};

pub const PAGE_SIZE: u64 = 4096;
pub const SEGMENT_OVERLAP_BYTES: u64 = 64 * 1024;
pub const HIBR_MAX_PAGES_PER_SET: u64 = 16;
pub const HIBR_MAX_COMPRESSED_BYTES: u64 = HIBR_MAX_PAGES_PER_SET * PAGE_SIZE;
/// Compression sets read and decompressed per batch (at most 64 KiB of input each).
const SETS_PER_BATCH: usize = 512;

/// Why a source ends: a format error (the Python `ResidueFormatError` text) or an I/O error in
/// the read of `length` bytes at `offset` (the caller repeats that read in Python, so that the
/// source status carries the text of Python's own error).
#[derive(Debug)]
pub enum ReadError {
    Format(String),
    Short {
        offset: u64,
        expected: u64,
        actual: u64,
    },
    Io {
        error: io::Error,
        offset: u64,
        length: u64,
    },
}

// Compare a required range with the size captured before reading. An already damaged
// input keeps its format error; a range that disappeared during the pass is a read failure.
fn check_measured_read(size: u64, offset: u64, needed: u64, actual: u64) -> Result<(), ReadError> {
    let expected = needed.min(size.saturating_sub(offset));
    if actual < expected {
        Err(ReadError::Short {
            offset,
            expected,
            actual,
        })
    } else {
        Ok(())
    }
}

/// One segment: bytes, `(segment offset, source offset, page number)` per 4 KiB page, owned range.
#[derive(Debug, PartialEq, Eq)]
pub struct Segment {
    pub data: Vec<u8>,
    pub pages: Vec<(u64, u64, u64)>,
    pub owned_start: u64,
    pub owned_end: u64,
}

/// Read at `offset` until `buffer` is full or the file ends (Python's buffered `read(n)`).
pub fn read_at(file: &File, offset: u64, buffer: &mut [u8]) -> Result<usize, ReadError> {
    let mut filled = 0;
    while filled < buffer.len() {
        #[cfg(unix)]
        let result = {
            use std::os::unix::fs::FileExt;
            file.read_at(&mut buffer[filled..], offset + filled as u64)
        };
        #[cfg(windows)]
        let result = {
            use std::os::windows::fs::FileExt;
            file.seek_read(&mut buffer[filled..], offset + filled as u64)
        };
        match result {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                return Err(ReadError::Io {
                    error,
                    offset,
                    length: buffer.len() as u64,
                })
            }
        }
    }
    Ok(filled)
}

/// `pagefile.sys` / `swapfile.sys` / a large process dump: raw 4 KiB pages.
pub struct RawReader {
    file: File,
    size: u64,
    segment_bytes: u64,
    step: u64,
    start: u64,
    deferred_error: Option<ReadError>,
    done: bool,
    pub pages_read: u64,
}

impl RawReader {
    pub fn new(file: File, size: u64, segment_bytes: u64) -> Self {
        let overlap = SEGMENT_OVERLAP_BYTES.min(segment_bytes / 2);
        RawReader {
            file,
            size,
            segment_bytes,
            step: segment_bytes - overlap,
            start: 0,
            deferred_error: None,
            done: false,
            pages_read: 0,
        }
    }

    pub fn next_segment(&mut self) -> Result<Option<Segment>, ReadError> {
        if let Some(error) = self.deferred_error.take() {
            return Err(error);
        }
        if self.done || self.start >= self.size || self.segment_bytes == 0 {
            self.done = true;
            return Ok(None);
        }
        let expected = self.segment_bytes.min(self.size - self.start);
        let mut data = vec![0u8; usize::try_from(expected).unwrap_or(usize::MAX)];
        let read = read_at(&self.file, self.start, &mut data)?;
        data.truncate(read);
        let length = read as u64;
        if length < expected {
            let error = ReadError::Short {
                offset: self.start,
                expected,
                actual: length,
            };
            self.done = true;
            if read == 0 {
                return Err(error);
            }
            // Yield the bytes we actually obtained before reporting the incomplete read.
            self.deferred_error = Some(error);
        }
        let last = self.done || self.start + length == self.size;
        let pages = (0..length)
            .step_by(PAGE_SIZE as usize)
            .map(|offset| {
                (
                    offset,
                    self.start + offset,
                    (self.start + offset) / PAGE_SIZE,
                )
            })
            .collect();
        self.pages_read = self
            .pages_read
            .max((self.start + length).div_ceil(PAGE_SIZE));
        let owned_end = if last { length } else { self.step };
        if last {
            self.done = true;
        } else {
            self.start += self.step;
        }
        Ok(Some(Segment {
            data,
            pages,
            owned_start: 0,
            owned_end,
        }))
    }
}

/// One compression set read from the file, then decompressed.
struct CompressionSet {
    offset: u128,
    page_numbers: Vec<u64>,
    compressed: Vec<u8>,
    huffman: bool,
    plain: Result<Vec<u8>, String>,
    next_page: usize,
}

impl CompressionSet {
    fn decompress(&mut self, decoding: &mut Vec<i32>) {
        let expected = self.page_numbers.len() as u64 * PAGE_SIZE;
        let result = if self.compressed.len() as u64 == expected {
            Ok(std::mem::take(&mut self.compressed))
        } else {
            let mut plain = Vec::with_capacity(expected as usize);
            let outcome = if self.huffman {
                xpress_huffman::decompress_into(
                    &self.compressed,
                    expected as i64,
                    &mut plain,
                    decoding,
                )
            } else {
                xpress_lz77::decompress_into(&self.compressed, expected as i64, &mut plain)
            };
            outcome.map(|()| plain)
        };
        self.compressed = Vec::new();
        self.plain = result.map_err(|message| {
            format!(
                "compression set at 0x{:x} failed to decompress: {message}",
                self.offset
            )
        });
    }
}

/// `hiberfil.sys` (Windows 8+): the pages of the boot and kernel restoration sets, decompressed.
pub struct HiberReader {
    file: File,
    size: u64,
    segment_bytes: u64,
    overlap: u64,
    descriptor_size: usize,
    restore_sets: Vec<(u64, u64)>,
    next_restore_set: usize,
    offset: u128,
    remaining: u128,
    in_restore_set: bool,
    queue: VecDeque<CompressionSet>,
    // The error that stops reading after the queued sets (the Python reader raises it there).
    read_error: Option<ReadError>,
    // An error to raise on the next call, once the partial segment before it has been returned.
    deferred_error: Option<ReadError>,
    buffer: Vec<u8>,
    pages: Vec<(u64, u64, u64)>,
    threads: usize,
    done: bool,
    pub pages_read: u64,
}

impl HiberReader {
    pub fn new(
        file: File,
        size: u64,
        segment_bytes: u64,
        is_32bit: bool,
        restore_sets: Vec<(u64, u64)>,
        threads: usize,
    ) -> Self {
        let overlap = SEGMENT_OVERLAP_BYTES.min(segment_bytes / 2) / PAGE_SIZE * PAGE_SIZE;
        HiberReader {
            file,
            size,
            segment_bytes,
            overlap,
            descriptor_size: if is_32bit { 4 } else { 8 },
            restore_sets,
            next_restore_set: 0,
            offset: 0,
            remaining: 0,
            in_restore_set: false,
            queue: VecDeque::new(),
            read_error: None,
            deferred_error: None,
            buffer: Vec::new(),
            pages: Vec::new(),
            threads: threads.max(1),
            done: false,
            pages_read: 0,
        }
    }

    /// The compression set at `self.offset` (validated like `iter_hiberfil_pages`), not decompressed.
    fn read_set(&mut self) -> Result<CompressionSet, ReadError> {
        let offset = self.offset;
        if offset + 4 > u128::from(self.size) {
            return Err(ReadError::Format(format!(
                "compression set at 0x{offset:x} is past the end of the file"
            )));
        }
        let offset_u64 = offset as u64;
        let mut header = vec![0u8; 4 + HIBR_MAX_PAGES_PER_SET as usize * self.descriptor_size];
        let read = read_at(&self.file, offset_u64, &mut header)?;
        header.truncate(read);
        check_measured_read(self.size, offset_u64, 4, read as u64)?;
        let status = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let descriptor_count = (status & 0xFF) as usize;
        // Compressed size: bits 8-28 (see the Python reader).
        let compressed_size = u64::from((status >> 8) & 0x1F_FFFF);
        let huffman = status & 0xC000_0000 != 0;
        if descriptor_count == 0
            || descriptor_count as u64 > HIBR_MAX_PAGES_PER_SET
            || compressed_size == 0
        {
            return Err(ReadError::Format(format!(
                "corrupt compression set header at 0x{offset:x}"
            )));
        }
        let descriptors_end = 4 + descriptor_count * self.descriptor_size;
        check_measured_read(self.size, offset_u64, descriptors_end as u64, read as u64)?;
        if header.len() < descriptors_end {
            return Err(ReadError::Format(format!(
                "truncated compression set descriptors at 0x{offset:x}"
            )));
        }
        let mut page_numbers = Vec::new();
        let mut page_total = 0u64;
        for descriptor in header[4..descriptors_end].chunks_exact(self.descriptor_size) {
            let mut raw = 0u64;
            for (shift, byte) in descriptor.iter().enumerate() {
                raw |= u64::from(*byte) << (8 * shift);
            }
            let count = (raw & 0xF) + 1;
            page_total += count;
            if page_total <= HIBR_MAX_PAGES_PER_SET {
                page_numbers.extend((raw >> 4)..(raw >> 4) + count);
            }
        }
        if page_total > HIBR_MAX_PAGES_PER_SET || compressed_size > HIBR_MAX_COMPRESSED_BYTES {
            return Err(ReadError::Format(format!(
                "compression set at 0x{offset:x} exceeds 16 pages"
            )));
        }
        let data_offset = offset_u64 + descriptors_end as u64;
        let mut compressed = vec![0u8; compressed_size as usize];
        let read = read_at(&self.file, data_offset, &mut compressed)?;
        check_measured_read(self.size, data_offset, compressed_size, read as u64)?;
        if read as u64 != compressed_size {
            return Err(ReadError::Format(format!(
                "compression set data at 0x{data_offset:x} is truncated"
            )));
        }
        self.offset = u128::from(data_offset + compressed_size);
        Ok(CompressionSet {
            offset,
            page_numbers,
            compressed,
            huffman,
            plain: Ok(Vec::new()),
            next_page: 0,
        })
    }

    /// Read the next batch of compression sets in file order and decompress it.
    fn fill_queue(&mut self) {
        let mut batch = Vec::new();
        // Read ahead only through the next segment boundary. The caller may observe
        // a changing source between segments, as it can with the reference reader.
        let mut pending_bytes = self.buffer.len() as u64;
        let boundary = self.segment_bytes.saturating_add(self.overlap).max(1);
        while batch.len() < SETS_PER_BATCH && pending_bytes < boundary && self.read_error.is_none()
        {
            if !self.in_restore_set {
                let Some(&(first_page, page_total)) = self.restore_sets.get(self.next_restore_set)
                else {
                    break;
                };
                self.next_restore_set += 1;
                self.offset = u128::from(first_page) * u128::from(PAGE_SIZE);
                self.remaining = u128::from(page_total);
                self.in_restore_set = true;
            }
            if self.remaining == 0 {
                self.in_restore_set = false;
                continue;
            }
            match self.read_set() {
                Ok(set) => {
                    self.remaining = self
                        .remaining
                        .saturating_sub(set.page_numbers.len() as u128);
                    pending_bytes += set.page_numbers.len() as u64 * PAGE_SIZE;
                    batch.push(set);
                }
                Err(error) => self.read_error = Some(error),
            }
        }
        decompress_all(&mut batch, self.threads);
        self.queue.extend(batch);
    }

    /// The buffer as a segment owning all but its last `overlap` bytes, which (with their pages)
    /// start the next segment.
    fn cut_segment(&mut self) -> Segment {
        let owned_end = self.buffer.len() as u64 - self.overlap;
        let data = std::mem::take(&mut self.buffer);
        self.buffer = Vec::with_capacity(data.capacity());
        self.buffer.extend_from_slice(&data[owned_end as usize..]);
        let pages = std::mem::take(&mut self.pages);
        self.pages = pages
            .iter()
            .filter(|page| page.0 >= owned_end)
            .map(|&(offset, file_offset, number)| (offset - owned_end, file_offset, number))
            .collect();
        Segment {
            data,
            pages,
            owned_start: 0,
            owned_end,
        }
    }

    fn whole_buffer(&mut self) -> Segment {
        let data = std::mem::take(&mut self.buffer);
        let owned_end = data.len() as u64;
        Segment {
            data,
            pages: std::mem::take(&mut self.pages),
            owned_start: 0,
            owned_end,
        }
    }

    pub fn next_segment(&mut self) -> Result<Option<Segment>, ReadError> {
        if let Some(error) = self.deferred_error.take() {
            self.done = true;
            return Err(error);
        }
        if self.done {
            return Ok(None);
        }
        loop {
            if self.queue.is_empty() {
                self.fill_queue();
            }
            let Some(set) = self.queue.front_mut() else {
                break;
            };
            let plain = match &set.plain {
                Ok(plain) => plain,
                Err(message) => {
                    let error = ReadError::Format(message.clone());
                    self.queue.clear();
                    self.read_error = Some(error);
                    break;
                }
            };
            while set.next_page < set.page_numbers.len() {
                let index = set.next_page;
                set.next_page += 1;
                self.pages.push((
                    self.buffer.len() as u64,
                    set.offset as u64,
                    set.page_numbers[index],
                ));
                let start = index * PAGE_SIZE as usize;
                self.buffer
                    .extend_from_slice(&plain[start..start + PAGE_SIZE as usize]);
                if self.buffer.len() as u64 >= self.segment_bytes.saturating_add(self.overlap) {
                    if set.next_page == set.page_numbers.len() {
                        self.pages_read += set.page_numbers.len() as u64;
                        self.queue.pop_front();
                    }
                    return Ok(Some(self.cut_segment()));
                }
            }
            self.pages_read += set.page_numbers.len() as u64;
            self.queue.pop_front();
        }
        self.done = true;
        match self.read_error.take() {
            // Preserve previously decoded pages if the next set is incomplete.
            Some(error @ (ReadError::Format(_) | ReadError::Short { .. }))
                if !self.buffer.is_empty() =>
            {
                self.deferred_error = Some(error);
                Ok(Some(self.whole_buffer()))
            }
            Some(error) => Err(error),
            None if !self.buffer.is_empty() => Ok(Some(self.whole_buffer())),
            None => Ok(None),
        }
    }
}

/// Decompress `sets` on up to `threads` threads (each set is independent).
fn decompress_all(sets: &mut [CompressionSet], threads: usize) {
    if sets.is_empty() {
        return;
    }
    let threads = threads.min(sets.len());
    if threads <= 1 {
        let mut decoding = Vec::new();
        sets.iter_mut()
            .for_each(|set| set.decompress(&mut decoding));
        return;
    }
    let per_thread = sets.len().div_ceil(threads);
    std::thread::scope(|scope| {
        for chunk in sets.chunks_mut(per_thread) {
            scope.spawn(move || {
                let mut decoding = Vec::new();
                chunk
                    .iter_mut()
                    .for_each(|set| set.decompress(&mut decoding));
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// xorshift64*: deterministic noise without a dependency.
    struct Noise(u64);

    impl Noise {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn bytes(&mut self, length: u64) -> Vec<u8> {
            (0..length).map(|_| self.next() as u8).collect()
        }
    }

    fn read_all(mut next: impl FnMut() -> Result<Option<Segment>, ReadError>) -> usize {
        let mut segments = 0;
        while let Ok(Some(_)) = next() {
            segments += 1;
            assert!(segments < 5_000_000, "a reader does not end");
        }
        segments
    }

    #[test]
    fn random_files_and_restore_sets_end_without_panicking() {
        let mut noise = Noise(0x9E37_79B9_7F4A_7C15);
        let path =
            std::env::temp_dir().join(format!("rapid-memscan-fuzz-{}.bin", std::process::id()));
        for case in 0..300u64 {
            let length = noise.next() % 200_000;
            let mut data = noise.bytes(length);
            // Plausible set headers at the page boundaries the restore sets point to.
            for page in (0..data.len()).step_by(PAGE_SIZE as usize) {
                if noise.next().is_multiple_of(2) && page + 4 <= data.len() {
                    let status = (noise.next() as u32 & 0xC000_0000)
                        | ((noise.next() % 70_000) as u32) << 8
                        | (noise.next() % 17) as u32;
                    data[page..page + 4].copy_from_slice(&status.to_le_bytes());
                }
            }
            std::fs::write(&path, &data).unwrap();
            let size = if case.is_multiple_of(7) {
                noise.next()
            } else {
                data.len() as u64
            };
            let sets = (0..noise.next() % 3)
                .map(|_| {
                    (
                        noise.next() % 64,
                        noise.next() % 400
                            + if case.is_multiple_of(11) {
                                u64::MAX - 400
                            } else {
                                0
                            },
                    )
                })
                .collect();
            let segment_bytes = [0, 1, 4096, 5000, 65536, 1 << 20][(noise.next() % 6) as usize];
            let mut hiberfil = HiberReader::new(
                File::open(&path).unwrap(),
                size,
                segment_bytes,
                case.is_multiple_of(2),
                sets,
                1 + (case % 4) as usize,
            );
            read_all(|| hiberfil.next_segment());
            let mut raw = RawReader::new(
                File::open(&path).unwrap(),
                data.len() as u64,
                segment_bytes.max(1),
            );
            read_all(|| raw.next_segment());
        }
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn random_streams_never_panic_the_decompressors() {
        let mut noise = Noise(0xD1B5_4A32_D192_ED03);
        for _ in 0..20_000 {
            let length = noise.next() % 1200;
            let data = noise.bytes(length);
            let size = (noise.next() % 70_000) as i64 - 2;
            let _ = crate::xpress_huffman::decompress(&data, size);
            let _ = crate::xpress_lz77::decompress(&data, size);
        }
    }
}

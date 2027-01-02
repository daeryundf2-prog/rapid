//! Resident, runlist and compressed attribute streams.

use std::sync::Arc;

use super::{Res, VolRead, MAX_READ, REFUSED_READ};
use crate::lznt1;

pub type Run = (Option<i128>, i128);

#[derive(Clone)]
pub(super) enum Kind {
    Resident(Arc<Vec<u8>>),
    Runlist {
        runs: Vec<Run>,
        offsets: Vec<i128>,
    },
    Compressed {
        cu_blocks: Vec<Vec<Run>>,
        cu_size: i128,
        classify_full_unit: bool,
    },
}

/// dissect.util `AlignedStream` subclasses: `RangeStream` (resident), `RunlistStream`,
/// `CompressedRunlistStream`. Reads are position-explicit; the result equals what the
/// Python stream returns for `seek(pos); read(n)`.
#[derive(Clone)]
pub struct Stream {
    pub(super) kind: Kind,
    pub size: i128,
    /// NTFS valid data length: the bytes behind it were never written and read as zeros.
    pub valid: i128,
    align: i128,
    block_size: i128,
    metadata: bool,
}

/// A [`Stream`] of file data as the planned files of a whole volume are kept: millions at a time.
pub(crate) struct PackedStream {
    kind: PackedKind,
    size: i64,
    valid: i64,
}

enum PackedKind {
    Resident(Arc<Vec<u8>>),
    Runs {
        runs: Box<[PackedRun]>,
        cluster: u32,
    },
    /// Anything a stream of clusters does not say.
    Other(Box<Stream>),
}

/// First cluster, or -1 for a run that is not on the volume, and the count.
pub(crate) type PackedRun = (i64, i64);

impl PackedStream {
    pub(crate) fn unpack(&self) -> Stream {
        let size = self.size as i128;
        let stream = match &self.kind {
            PackedKind::Resident(bytes) => Stream {
                kind: Kind::Resident(bytes.clone()),
                ..Stream::resident(Vec::new(), size)
            },
            PackedKind::Runs { runs, cluster } => Stream::runlist(
                runs.iter()
                    .map(|&(lcn, count)| ((lcn >= 0).then_some(lcn as i128), count as i128))
                    .collect(),
                size,
                *cluster as i128,
            ),
            PackedKind::Other(stream) => return (**stream).clone(),
        };
        stream.with_valid_length(self.valid as i128)
    }

    /// See [`Stream::valid`].
    pub(crate) fn valid(&self) -> i128 {
        match &self.kind {
            PackedKind::Other(stream) => stream.valid,
            _ => self.valid as i128,
        }
    }

    /// See [`Stream::first_lcn`].
    pub(crate) fn first_lcn(&self) -> i64 {
        match &self.kind {
            PackedKind::Resident(_) => -1,
            PackedKind::Runs { runs, .. } => runs
                .iter()
                .map(|(lcn, _)| *lcn)
                .find(|lcn| *lcn >= 0)
                .unwrap_or(-1),
            PackedKind::Other(stream) => stream.first_lcn() as i64,
        }
    }

    /// See [`Stream::runlist_runs`].
    pub(crate) fn runs(&self) -> Option<&[PackedRun]> {
        match &self.kind {
            PackedKind::Runs { runs, .. } => Some(runs),
            _ => None,
        }
    }
}

fn bisect_right(values: &[i128], x: i128) -> usize {
    let (mut lo, mut hi) = (0usize, values.len());
    while lo < hi {
        let mid = (lo + hi) / 2;
        if x < values[mid] {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

impl Stream {
    /// The runs of an uncompressed, non-resident stream that lie on the volume.
    pub(super) fn clusters(&self) -> Vec<PackedRun> {
        self.runlist_runs()
            .unwrap_or_default()
            .iter()
            .filter_map(|&(lcn, count)| Some((lcn?.try_into().ok()?, count.try_into().ok()?)))
            .collect()
    }

    pub(crate) fn pack(self) -> PackedStream {
        let (size, valid) = (self.size, self.valid);
        let fits = |value: i128| (0..=i64::MAX as i128).contains(&value);
        let kind = match self.kind {
            Kind::Resident(bytes) if fits(size) && fits(valid) => PackedKind::Resident(bytes),
            Kind::Runlist { ref runs, .. }
                if fits(size)
                    && fits(valid)
                    && !self.metadata
                    && self.align <= u32::MAX as i128
                    && runs
                        .iter()
                        .all(|&(lcn, count)| fits(count) && lcn.is_none_or(fits)) =>
            {
                PackedKind::Runs {
                    runs: runs
                        .iter()
                        .map(|&(lcn, count)| (lcn.map_or(-1, |lcn| lcn as i64), count as i64))
                        .collect(),
                    cluster: self.align as u32,
                }
            }
            _ => {
                return PackedStream {
                    size: size as i64,
                    valid: valid as i64,
                    kind: PackedKind::Other(Box::new(self)),
                }
            }
        };
        PackedStream {
            kind,
            size: size as i64,
            valid: valid as i64,
        }
    }

    pub(crate) fn resident(bytes: Vec<u8>, size: i128) -> Stream {
        Stream {
            kind: Kind::Resident(Arc::new(bytes)),
            size,
            valid: size,
            align: 8192,
            block_size: 1,
            metadata: false,
        }
    }

    pub(crate) fn runlist(runs: Vec<Run>, size: i128, cluster: i128) -> Stream {
        let mut offsets = Vec::new();
        let mut offset: i128 = 0;
        for (_, count) in &runs {
            if offset != 0 {
                offsets.push(offset);
            }
            offset += count;
        }
        Stream {
            kind: Kind::Runlist { runs, offsets },
            size,
            valid: size,
            align: cluster,
            block_size: cluster,
            metadata: false,
        }
    }

    pub(super) fn compressed(runs: Vec<Run>, size: i128, cluster: i128, unit: u8) -> Stream {
        let per_cu: i128 = 1i128 << unit;
        let mut cu_blocks = Vec::new();
        let mut current_runs = Vec::new();
        let mut current = per_cu;
        for (lcn, count) in runs {
            let mut lcn = lcn;
            let mut count = count;
            while count > 0 {
                let used = count.min(current);
                current_runs.push((lcn, used));
                current -= used;
                count -= used;
                if let Some(value) = lcn.as_mut() {
                    *value += used;
                }
                if current == 0 {
                    cu_blocks.push(std::mem::take(&mut current_runs));
                    current = per_cu;
                }
            }
        }
        let cu_size = cluster << unit;
        Stream {
            kind: Kind::Compressed {
                cu_blocks,
                cu_size,
                classify_full_unit: false,
            },
            size,
            valid: size,
            align: cu_size,
            block_size: cluster,
            metadata: false,
        }
    }

    pub(crate) fn with_valid_length(mut self, valid: i128) -> Stream {
        self.valid = valid;
        self
    }

    pub fn for_metadata(mut self) -> Stream {
        self.metadata = true;
        self
    }

    /// This stream's own data runs (volume-relative LCN, cluster counts), when it is an
    /// uncompressed, non-resident stream. [`crate::catalog`] merges a file's own adjacent runs
    /// into bigger reads instead of one `Volume::read` per run.
    pub(crate) fn runlist_runs(&self) -> Option<&[Run]> {
        match &self.kind {
            Kind::Runlist { runs, .. } => Some(runs),
            _ => None,
        }
    }

    fn volume_read<V: VolRead>(&self, vol: &mut V, offset: i128, len: i128) -> Res<Vec<u8>> {
        vol.vread(offset, len, self.metadata)
    }

    /// First cluster this stream reads from (orders copy jobs by image position).
    pub fn first_lcn(&self) -> i128 {
        let first = match &self.kind {
            Kind::Resident(_) => None,
            Kind::Runlist { runs, .. } => runs.iter().find_map(|(lcn, _)| *lcn),
            Kind::Compressed { cu_blocks, .. } => {
                cu_blocks.iter().flatten().find_map(|(lcn, _)| *lcn)
            }
        };
        first.unwrap_or(-1)
    }

    /// The subclass `_read(offset, length)`.
    fn raw_read<V: VolRead>(&self, vol: &mut V, offset: i128, length: i128) -> Res<Vec<u8>> {
        match &self.kind {
            Kind::Resident(bytes) => Ok(self.read_resident(bytes, offset, length)),
            Kind::Runlist { runs, offsets } => {
                self.read_runlist(vol, runs, offsets, offset, length)
            }
            Kind::Compressed {
                cu_blocks,
                cu_size,
                classify_full_unit,
            } => self.read_compressed(
                vol,
                cu_blocks,
                *cu_size,
                *classify_full_unit,
                offset,
                length,
            ),
        }
    }

    fn read_resident(&self, bytes: &[u8], offset: i128, length: i128) -> Vec<u8> {
        let read_len = if self.size != 0 {
            length.min(self.size - offset)
        } else {
            length
        };
        if offset < 0 || read_len <= 0 || offset as usize >= bytes.len() {
            return Vec::new();
        }
        let from = offset as usize;
        let to = (from as i128 + read_len).min(bytes.len() as i128) as usize;
        bytes[from..to].to_vec()
    }

    fn read_runlist<V: VolRead>(
        &self,
        vol: &mut V,
        runs: &[Run],
        offsets: &[i128],
        mut offset: i128,
        mut length: i128,
    ) -> Res<Vec<u8>> {
        let bs = self.block_size;
        let mut out = Vec::new();
        let mut run_idx = bisect_right(offsets, offset.div_euclid(bs));
        while length > 0 {
            if run_idx >= runs.len() {
                break;
            }
            let run_block_pos = if run_idx == 0 {
                0
            } else {
                offsets[run_idx - 1]
            };
            let (lcn, count) = runs[run_idx];
            let run_size = count * bs;
            let run_pos = offset - run_block_pos * bs;
            let run_remaining = run_size - run_pos;
            if run_remaining < 0 {
                break;
            }
            let read_count = (self.size - offset).min(run_remaining.min(length));
            match lcn {
                None => {
                    if read_count > 0 {
                        out.resize(out.len() + read_count as usize, 0);
                    }
                }
                Some(lcn) => {
                    let start = lcn * bs + run_pos;
                    if start < 0 {
                        return Err("negative seek position".into());
                    }
                    if read_count < 0 {
                        return Err("unbounded read past a run (negative read count)".into());
                    }
                    out.extend(self.volume_read(vol, start, read_count)?);
                }
            }
            offset += read_count;
            length -= read_count;
            run_idx += 1;
        }
        Ok(out)
    }

    fn read_compressed<V: VolRead>(
        &self,
        vol: &mut V,
        cu_blocks: &[Vec<Run>],
        cu_size: i128,
        classify_full_unit: bool,
        offset: i128,
        mut length: i128,
    ) -> Res<Vec<u8>> {
        let mut out = Vec::new();
        let mut cu_block = offset.div_euclid(cu_size);
        let cu_offset = cu_block * cu_size;
        let mut total_remaining = self.size - cu_offset;
        while length > 0 {
            let block = usize::try_from(cu_block)
                .ok()
                .and_then(|i| cu_blocks.get(i))
                .ok_or_else(|| "compression unit index out of range".to_string())?;
            let mut stored: Vec<u8> = Vec::new();
            let mut any_run = false;
            let mut buf_len: i128 = 0;
            let mut compressed = false;
            for (lcn, run_count) in block {
                let Some(lcn) = lcn else {
                    compressed = true;
                    continue;
                };
                let run_len = run_count * self.block_size;
                let start = lcn * self.block_size;
                if start < 0 {
                    return Err("negative seek position".into());
                }
                stored.extend(self.volume_read(vol, start, run_len)?);
                any_run = true;
                buf_len += run_len;
                // The recovery reader reproduces dissect's logical-EOF shortcut.
                // Selected image reads inspect the trailing sparse runs as well: they
                // identify a compressed unit even when a partial unit fills one cluster.
                if !classify_full_unit && buf_len == total_remaining {
                    break;
                }
            }
            if !any_run {
                out.resize(out.len() + cu_size as usize, 0);
            } else if compressed {
                stored.extend_from_slice(&[0u8; 64]);
                let mut data =
                    lznt1::decompress(&stored).map_err(|_| "Decompression failed".to_string())?;
                data.truncate(cu_size as usize);
                out.extend(data);
            } else {
                out.extend(stored);
            }
            length -= cu_size;
            total_remaining -= cu_size;
            cu_block += 1;
        }
        Ok(out)
    }

    /// The file's bytes: `AlignedStream.read(n)` after `seek(pos)`, zeros behind the valid data
    /// length (`_ValidDataStream` of `ntfs_walk.py`). Short stored data ends the result.
    pub fn read<V: VolRead>(&self, vol: &mut V, pos: i128, n: i128) -> Res<Vec<u8>> {
        let n = n.min(self.size - pos);
        let stored = n.min(self.valid - pos).max(0);
        if stored >= n {
            return self.read_stored(vol, pos, n);
        }
        if n > MAX_READ {
            return Err(vol.refuse(format!(
                "{REFUSED_READ}: a {n}-byte read exceeds the {MAX_READ}-byte limit"
            )));
        }
        let mut out = self.read_stored(vol, pos, stored)?;
        if out.len() as i128 == stored {
            out.resize(n as usize, 0);
        }
        Ok(out)
    }

    fn read_stored<V: VolRead>(&self, vol: &mut V, pos: i128, n: i128) -> Res<Vec<u8>> {
        let mut n = n.min(self.size - pos);
        if n <= 0 || self.size <= pos {
            return Ok(Vec::new());
        }
        if n > MAX_READ || self.align > MAX_READ {
            return Err(vol.refuse(format!(
                "{REFUSED_READ}: a {n}-byte read (alignment {}) exceeds the {MAX_READ}-byte limit",
                self.align
            )));
        }
        let align = self.align;
        let mut pos = pos;
        let mut out = Vec::new();
        if pos % align != 0 {
            let pos_align = pos - pos.rem_euclid(align);
            let buf = self.raw_read(vol, pos_align, align)?;
            let buffer_pos = (pos - pos_align) as usize;
            let take = n.min(align - buffer_pos as i128);
            let end = (buffer_pos + take as usize).min(buf.len());
            if buffer_pos < end {
                out.extend_from_slice(&buf[buffer_pos..end]);
            }
            n -= take;
            pos += take;
        }
        if n >= align {
            let len = (n / align) * align;
            out.extend(self.raw_read(vol, pos, len)?);
            pos += len;
            n -= len;
        }
        if n > 0 {
            let buf = self.raw_read(vol, pos, align)?;
            let end = (n as usize).min(buf.len());
            out.extend_from_slice(&buf[..end]);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Media, Volume};
    use super::*;

    struct Mem(Vec<u8>);

    impl Media for Mem {
        fn read_at(&self, offset: u64, len: usize) -> Res<Vec<u8>> {
            let from = (offset as usize).min(self.0.len());
            let to = (from + len).min(self.0.len());
            Ok(self.0[from..to].to_vec())
        }
    }

    fn volume(bytes: Vec<u8>) -> Volume<Mem> {
        let size = bytes.len() as u64;
        Volume::new(Mem(bytes), 0, size)
    }

    #[test]
    fn runlist_read_skips_short_runs_like_dissect() {
        let mut vol = volume((0..16u8).flat_map(|b| vec![b; 4]).collect());
        // run 1: cluster 1; run 2: far past the volume (reads come back empty); run 3: cluster 3
        let stream = Stream::runlist(vec![(Some(1), 1), (Some(1000), 1), (Some(3), 1)], 12, 4);
        assert_eq!(
            stream.read(&mut vol, 0, 12).unwrap(),
            vec![1, 1, 1, 1, 3, 3, 3, 3]
        );
        let sparse = Stream::runlist(vec![(Some(2), 1), (None, 1)], 6, 4);
        assert_eq!(
            sparse.read(&mut vol, 0, 100).unwrap(),
            vec![2, 2, 2, 2, 0, 0]
        );
        assert_eq!(sparse.read(&mut vol, 3, 2).unwrap(), vec![2, 0]);
    }

    #[test]
    fn bytes_behind_the_valid_data_length_read_as_zeros() {
        let mut vol = volume((1..=4u8).flat_map(|b| vec![b; 4]).collect());
        let stream = Stream::runlist(vec![(Some(0), 4)], 14, 4).with_valid_length(6);
        assert_eq!(
            stream.read(&mut vol, 0, 100).unwrap(),
            [1, 1, 1, 1, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(stream.read(&mut vol, 5, 3).unwrap(), [2, 0, 0]);
        assert_eq!(stream.read(&mut vol, 9, 2).unwrap(), [0, 0]);
        assert!(stream.read(&mut vol, 14, 2).unwrap().is_empty());
        // The volume ends inside the valid data: nothing is made up behind it.
        let cut = Stream::runlist(vec![(Some(3), 2)], 8, 4).with_valid_length(6);
        assert_eq!(cut.read(&mut vol, 0, 8).unwrap(), [4, 4, 4, 4]);
    }

    #[test]
    fn cached_reads_match_direct_reads() {
        let bytes: Vec<u8> = (0..(3 << 20)).map(|i| (i % 251) as u8).collect();
        let mut vol = volume(bytes);
        for (offset, len) in [
            (0i128, 10i128),
            ((1 << 20) - 3, 6),
            (5000, 1 << 20),
            ((3 << 20) - 2, 10),
        ] {
            assert_eq!(
                vol.read_cached(offset, len).unwrap(),
                vol.read(offset, len).unwrap()
            );
        }
    }

    #[test]
    fn oversized_reads_are_refused_and_recorded() {
        let mut vol = volume(vec![0u8; 64]);
        let sparse = Stream::runlist(vec![(None, 1 << 40)], 1 << 42, 4096);
        let error = sparse.read(&mut vol, 0, 1 << 42).unwrap_err();
        assert!(error.starts_with(REFUSED_READ));
        assert_eq!(vol.refused(), Some(error.as_str()));
        assert_eq!(sparse.read(&mut vol, 0, 4096).unwrap(), vec![0u8; 4096]);
    }
}

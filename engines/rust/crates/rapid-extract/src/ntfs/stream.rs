//! Resident, runlist and compressed attribute streams.

use std::sync::Arc;

use super::{Res, VolRead, MAX_READ, REFUSED_READ};
use crate::lznt1::{self, Decoded};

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
    },
}

/// dissect.util `AlignedStream` subclasses `RangeStream` (resident) and `RunlistStream`, and
/// `CompressedStream` of `ntfs_compressed.py`. Reads are position-explicit; the result equals
/// what the Python stream returns for `seek(pos); read(n)`.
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
        if !current_runs.is_empty() {
            cu_blocks.push(current_runs);
        }
        let cu_size = cluster << unit;
        Stream {
            kind: Kind::Compressed { cu_blocks, cu_size },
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
            Kind::Compressed { cu_blocks, cu_size } => {
                self.read_compressed(vol, cu_blocks, *cu_size, offset, length)
            }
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

    /// `CompressedStream.read`: `length` bytes at `offset` (inside the valid data), unit by unit.
    /// What cannot be decoded, or lies past the volume, reads as zeros and is added to
    /// [`VolRead::undecoded`], so the rest of the file stays at its place.
    fn read_compressed<V: VolRead>(
        &self,
        vol: &mut V,
        cu_blocks: &[Vec<Run>],
        cu_size: i128,
        offset: i128,
        length: i128,
    ) -> Res<Vec<u8>> {
        let end = offset + length;
        let mut out = Vec::with_capacity(length as usize);
        let mut at = offset;
        while at < end {
            let index = at.div_euclid(cu_size);
            let start = index * cu_size;
            let block = usize::try_from(index)
                .ok()
                .and_then(|i| cu_blocks.get(i))
                .ok_or("compression unit index out of range")?;
            let need = cu_size.min(self.valid.min(self.size) - start);
            let (data, gaps) = self.read_unit(vol, block, need as usize)?;
            let stop = end.min(start + need);
            for (from, to) in gaps {
                vol.undecoded().add(
                    (start + from as i128).max(at),
                    (start + to as i128).min(stop),
                );
            }
            out.extend_from_slice(&data[(at - start) as usize..(stop - start) as usize]);
            at = stop;
        }
        Ok(out)
    }

    /// The first `need` bytes of one compression unit, and the ranges of them that are not evidence.
    /// The whole unit decides how it is stored: only the hole at its end tells that a last unit
    /// whose stored bytes are as long as the rest of the file is compressed.
    fn read_unit<V: VolRead>(&self, vol: &mut V, block: &[Run], need: usize) -> Res<Decoded> {
        let mut stored: Vec<u8> = Vec::new();
        let mut gaps = Vec::new();
        for (lcn, count) in block {
            let Some(lcn) = lcn else { continue };
            let start = lcn * self.block_size;
            if start < 0 {
                return Err("negative seek position".into());
            }
            let piece = self.volume_read(vol, start, count * self.block_size)?;
            let whole = stored.len() + (count * self.block_size) as usize;
            stored.extend(piece);
            if stored.len() < whole {
                gaps.push((stored.len(), whole));
                stored.resize(whole, 0);
            }
        }
        if stored.is_empty() {
            return Ok((vec![0; need], gaps));
        }
        if block.iter().any(|(lcn, _)| lcn.is_none()) {
            // LZNT1 chunks have no fixed place: nothing behind bytes the image lacks can be decoded.
            if let Some((from, _)) = gaps.first() {
                stored.truncate(*from);
            }
            return Ok(lznt1::decode_unit(&stored, need));
        }
        if stored.len() < need {
            gaps.push((stored.len(), need));
        }
        stored.resize(need, 0);
        Ok((stored, gaps))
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
        if matches!(self.kind, Kind::Compressed { .. }) {
            return self.raw_read(vol, pos, n);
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
    use super::super::{Media, Undecoded, Volume};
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

    /// One LZNT1 chunk that decodes to 4096 times `byte`.
    fn chunk(byte: u8) -> Vec<u8> {
        // A literal, then a copy of the 4095 bytes behind it at displacement 1.
        vec![0x03, 0xB0, 0b0000_0010, byte, 0xFC, 0x0F]
    }

    #[test]
    fn the_hole_behind_a_full_last_cluster_marks_a_compressed_unit() {
        // Unit 0: one cluster of 512 bytes, 15 sparse. Unit 1 is the end of the file: its stored
        // cluster is exactly as long as the 512 bytes the file has left.
        let mut media = vec![0u8; 512];
        media.extend([chunk(7), chunk(8), vec![0; 500]].concat());
        media.extend([chunk(9), vec![0; 506]].concat());
        let mut vol = volume(media);
        let runs = vec![(Some(1), 1), (None, 15), (Some(2), 1), (None, 15)];
        let stream = Stream::compressed(runs, 8192 + 512, 512, 4);
        let data = stream.read(&mut vol, 0, 1 << 20).unwrap();
        assert_eq!(data, [vec![7; 4096], vec![8; 4096], vec![9; 512]].concat());
        assert_eq!(stream.read(&mut vol, 8190, 4).unwrap(), [8, 8, 9, 9]);
        assert_eq!(*vol.undecoded(), Undecoded::default());
    }

    #[test]
    fn undecodable_parts_read_as_zeros_at_their_place_and_are_counted() {
        let mut media = [chunk(7), vec![0xFF; 506]].concat();
        media.extend([chunk(9), vec![0; 506]].concat());
        let mut vol = volume(media);
        // Unit 1 is past the volume, unit 2 is whole.
        let runs = vec![
            (Some(0), 1),
            (None, 15),
            (Some(900), 1),
            (None, 15),
            (Some(1), 1),
            (None, 15),
        ];
        let stream = Stream::compressed(runs, 2 * 8192 + 4096, 512, 4);
        let data = stream.read(&mut vol, 0, 1 << 20).unwrap();
        assert_eq!(data[..4096], [7; 4096]);
        assert_eq!(data[4096..16384], [0; 12288]);
        assert_eq!(data[16384..], [9; 4096]);
        let missing = Undecoded {
            bytes: 12288,
            first: 4096,
        };
        assert_eq!(std::mem::take(vol.undecoded()), missing);
        // Only the bytes asked for count.
        stream.read(&mut vol, 4000, 100).unwrap();
        assert_eq!(vol.undecoded().bytes, 4);
        assert!(stream.read(&mut vol, 0, 0).unwrap().is_empty());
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

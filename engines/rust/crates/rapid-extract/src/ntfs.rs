//! NTFS reader that reproduces dissect.ntfs 3.x behaviour as used by
//! `rapidtriage.core.e01_native`: the same record, attribute, index, data-run and stream
//! semantics, including which malformed inputs fail and where reads come back short.

use std::cell::{OnceCell, RefCell};
use std::collections::HashSet;
use std::rc::Rc;

use raw::{u16_at, u64_at};
use stream::Kind;

mod attributes;
mod image_stream;
mod index;
mod paths;
mod raw;
mod spool;
mod stream;
mod volume;

pub use attributes::{
    collection_open, collection_size, collection_valid_length, parse_file_name, Attr, AttrMap,
    FileNameInfo, Parsed, RecordTimes, ReparseInfo, FILE_NAME_DOS,
};
pub use index::{DirEntry, Index, IndexEntry};
pub use raw::{apply_fixup, utf16_name};
pub(crate) use stream::{PackedRun, PackedStream};
pub use stream::{Run, Stream};
pub use volume::{DirectReader, Volume};

pub type Res<T> = Result<T, String>;

/// Byte source of the whole media (Rust EWF reader, raw file, pyewf handle, or a test buffer).
pub trait Media: Sync {
    /// Up to `len` bytes at `offset`; shorter only at the end of the media.
    fn read_at(&self, offset: u64, len: usize) -> Res<Vec<u8>>;
}

/// Partition-relative reads as `EwfSectorReader.read` does them; `metadata` reads may be cached.
pub trait VolRead {
    fn vread(&mut self, offset: i128, len: i128, metadata: bool) -> Res<Vec<u8>>;
    /// Record that a read was refused (see [`MAX_READ`]) and return `message` as its error.
    fn refuse(&mut self, message: String) -> String;
}

/// Largest single stream read this engine serves. dissect reads whatever size corrupt metadata
/// asks for (a sparse 4 TiB `$STANDARD_INFORMATION`, a 2^44-byte compression unit) and turns the
/// allocation failure into a `MemoryError` it counts; Rust would abort the process instead. A
/// larger read is refused. It fails the whole run over to the Python engine, so that one decides,
/// unless the caller has none ([`crate::extract::Options::count_refused_reads`]).
/// File data is copied in 8 MiB reads and never comes near this.
pub const MAX_READ: i128 = 256 << 20;
/// Prefix of the error of a refused read.
pub const REFUSED_READ: &str = "unsupported-input";

pub struct Record {
    pub segment: u64,
    data: Rc<Vec<u8>>,
    pub flags: u16,
    pub sequence: u16,
    first_attribute: usize,
    attributes: OnceCell<Rc<AttrMap>>,
}

impl Record {
    pub fn is_dir(&self) -> bool {
        self.flags & 0x0002 != 0
    }
}

/// `MftRecord.from_bytes`.
pub fn parse_record(raw: &[u8], segment: u64) -> Res<Record> {
    if raw.len() < 4 || &raw[..4] != b"FILE" {
        return Err("Invalid MFT record Signature".into());
    }
    let data = apply_fixup(raw)?;
    Ok(Record {
        segment,
        flags: u16_at(&data, 0x16),
        sequence: u16_at(&data, 0x10),
        first_attribute: u16_at(&data, 0x14) as usize,
        data: Rc::new(data),
        attributes: OnceCell::new(),
    })
}

pub struct Ntfs<M: Media> {
    pub vol: RefCell<Volume<M>>,
    pub cluster_size: i128,
    cluster_shift: u32,
    pub record_size: i128,
    pub mft: Stream,
    /// The size that record 0 states; larger than `mft.size` when it is damaged.
    pub(crate) mft_stated_size: i128,
}

fn bsf(value: i128) -> u32 {
    if value == 0 {
        0
    } else {
        value.trailing_zeros()
    }
}

impl<M: Media> Ntfs<M> {
    /// `NTFS(fh)`: boot sector, then the `$MFT` stream from record 0 (plus attribute-list runs).
    pub fn open(volume: Volume<M>) -> Res<Ntfs<M>> {
        Self::open_volume(volume, false)
    }

    pub(crate) fn open_image(volume: Volume<M>) -> Res<Ntfs<M>> {
        Self::open_volume(volume, true)
    }

    fn open_volume(volume: Volume<M>, bound_to_boot: bool) -> Res<Ntfs<M>> {
        let vol = RefCell::new(volume);
        let boot = vol.borrow_mut().read(0, 512)?;
        if boot.len() < 512 {
            return Err("EOF reading boot sector".into());
        }
        if &boot[3..11] != b"NTFS    " {
            return Err("Invalid NTFS magic".into());
        }
        let sector_size = u16_at(&boot, 0x0B) as i128;
        if bound_to_boot {
            // The boot count excludes the backup sector on standard NTFS volumes.
            // Padding in the host file must not extend the NTFS data area.
            let declared = u64_at(&boot, 0x28)
                .checked_mul(sector_size as u64)
                .filter(|size| *size >= 512)
                .ok_or("invalid declared NTFS volume size")?;
            let mut volume = vol.borrow_mut();
            volume.size = volume.size.min(declared);
        }
        let spc_raw = boot[0x0D] as i8;
        let spc: i128 = if (spc_raw as u8) > 0x80 {
            shifted(-(spc_raw as i32))?
        } else {
            (spc_raw as u8) as i128
        };
        let cluster_size = spc * sector_size;
        if cluster_size <= 0 {
            return Err("cluster size is zero".into());
        }
        let cpr = boot[0x40] as i8;
        let record_size = if cpr < 0 {
            shifted(-(cpr as i32))?
        } else {
            cpr as i128 * cluster_size
        };
        let mft_lcn = u64_at(&boot, 0x30) as i128;
        let mut ntfs = Ntfs {
            vol,
            cluster_size,
            cluster_shift: bsf(cluster_size),
            record_size,
            mft: Stream::resident(Vec::new(), 0),
            mft_stated_size: 0,
        };
        if record_size > MAX_READ {
            return Err(format!("{REFUSED_READ}: {record_size}-byte MFT records"));
        }
        let raw = ntfs
            .vol
            .borrow_mut()
            .read(mft_lcn * cluster_size, record_size)?;
        let record0 = parse_record(&raw, 0)?;
        let base_attrs = ntfs.parse_attributes(&record0, false)?;
        let data = base_attrs.find("", 0x80)?;
        if data.is_empty() {
            return Err("No such stream on $MFT".into());
        }
        let mft = collection_open(&ntfs, &data)?.for_metadata();
        let valid = mft_valid_length(collection_valid_length(&data, mft.size), mft.size);
        ntfs.mft = mft.with_valid_length(valid);
        let mut stored = data[0].dataruns_unsigned().unwrap_or_default();
        if let Some(list) = base_attrs.get(0x20).first() {
            if let Parsed::AttrList(segments) = &list.parsed {
                stored.extend(ntfs.extend_mft(segments)?);
            }
        }
        let declared = u64_at(&boot, 0x28) as i128 * sector_size;
        ntfs.mft_stated_size = ntfs.mft.size;
        ntfs.end_mft_with_its_clusters(&stored, data[0].allocated_size(), declared);
        Ok(ntfs)
    }

    /// `NtfsVolumeFacts._stored_mft_bytes`: a damaged record can state any size and any length of a
    /// run, the boot sector any size of the volume, and nothing is stored behind the clusters of the
    /// `$MFT` or the end of the image.
    fn end_mft_with_its_clusters(&mut self, stored: &[Run], allocated: i128, declared: i128) {
        let Kind::Runlist { runs, .. } = &self.mft.kind else {
            return;
        };
        let held = self.vol.borrow().size() as i128;
        let volume = declared.max(held) / self.cluster_size;
        let (mut start, mut end) = (0, 0);
        for (lcn, count) in stored {
            let first = lcn.unwrap_or(0);
            if (0..volume).contains(&first) {
                end = start + (*count).min(volume - first);
            }
            start += count;
        }
        // An image that ends early can lack a piece of the table and have the ones behind it, so its
        // size does not end a table whose allocated size, run lengths and size agree.
        let most = if allocated == start * self.cluster_size && allocated >= self.mft.size {
            volume
        } else {
            (held + self.cluster_size - 1) / self.cluster_size
        };
        let end = end.min(most) * self.cluster_size;
        if end < self.mft.size {
            let valid = self.mft.valid.min(end);
            self.mft = Stream::runlist(runs.clone(), end, self.cluster_size)
                .for_metadata()
                .with_valid_length(valid);
        }
    }

    /// Appends the `$DATA` runs of the attribute-list extension records to the `$MFT` stream and
    /// returns them with unsigned lengths.
    fn extend_mft(&mut self, segments: &[u64]) -> Res<Vec<Run>> {
        let mut stored = Vec::new();
        let mut seen = HashSet::from([0u64]);
        for &segment in segments {
            if !seen.insert(segment) {
                continue;
            }
            let record = self.mft_record(segment)?;
            let attrs = self.attributes(&record)?;
            let mut extra = Vec::new();
            for attr in attrs.get(0x80) {
                extra.extend(attr.dataruns()?);
                stored.extend(attr.dataruns_unsigned()?);
            }
            if let Kind::Runlist { runs, .. } = &self.mft.kind {
                let mut all = runs.clone();
                all.extend(extra);
                self.mft = Stream::runlist(all, self.mft.size, self.cluster_size)
                    .for_metadata()
                    .with_valid_length(self.mft.valid);
            }
        }
        Ok(stored)
    }

    pub fn mft_size(&self) -> i128 {
        self.mft.size
    }

    /// `Err` once a read was refused (see [`MAX_READ`]): the run must fail over to Python.
    pub fn check_refused(&self) -> Res<()> {
        match self
            .vol
            .try_borrow()
            .ok()
            .and_then(|vol| vol.refused().map(str::to_string))
        {
            Some(message) => Err(message),
            None => Ok(()),
        }
    }

    /// `Mft.get(segment)`.
    pub fn mft_record(&self, segment: u64) -> Res<Record> {
        let raw = self.mft.read(
            &mut *self.vol.borrow_mut(),
            segment as i128 * self.record_size,
            self.record_size,
        )?;
        parse_record(&raw, segment)
    }

    pub fn attributes(&self, record: &Record) -> Res<Rc<AttrMap>> {
        if let Some(map) = record.attributes.get() {
            return Ok(map.clone());
        }
        let map = Rc::new(self.parse_attributes(record, true)?);
        let _ = record.attributes.set(map.clone());
        Ok(map)
    }

    /// Reads refused so far on this volume.
    pub fn refused_count(&self) -> u64 {
        self.vol.try_borrow().map_or(0, |vol| vol.refused_count())
    }

    /// `MftRecord.filenames()[0]`: names sorted (stably) by namespace flags.
    pub fn filename(&self, record: &Record) -> Res<Option<String>> {
        let attrs = self.attributes(record)?;
        let mut names: Vec<(u8, String)> = Vec::new();
        for attr in attrs.get(0x30) {
            match &attr.parsed {
                Parsed::FileName(info) => names.push((info.flags, info.name.clone())),
                _ => return Err("FILE_NAME attribute without a parsed value".into()),
            }
        }
        names.sort_by_key(|(flags, _)| *flags);
        Ok(names.into_iter().next().map(|(_, name)| name))
    }

    /// `_record_times_ns`: the times of the first `$STANDARD_INFORMATION`, then `$FILE_NAME`
    /// attribute (in attribute order) that is [`RecordTimes::restorable`].
    pub fn record_times(&self, record: &Record) -> Option<RecordTimes> {
        let attrs = self.attributes(record).ok()?;
        [0x10, 0x30]
            .iter()
            .flat_map(|type_code| attrs.get(*type_code))
            .filter_map(|attr| match &attr.parsed {
                Parsed::StandardInformation(times) => Some(*times),
                Parsed::FileName(info) => Some(info.times),
                _ => None,
            })
            .find(RecordTimes::restorable)
    }

    pub fn data_size(&self, record: &Record) -> Res<i128> {
        let attrs = self.attributes(record)?.find("", 0x80)?;
        let size = collection_size(&attrs)?;
        Ok(if record.segment == 0 {
            size.min(self.mft.size)
        } else {
            size
        })
    }

    pub fn data_stream(&self, record: &Record) -> Res<Stream> {
        if record.segment == 0 && self.mft.size < self.mft_stated_size {
            return Ok(self.mft.clone());
        }
        let attrs = self.attributes(record)?.find("", 0x80)?;
        let stream = collection_open(self, &attrs)?;
        let mut valid = collection_valid_length(&attrs, stream.size);
        if record.segment == 0 {
            valid = mft_valid_length(valid, stream.size);
        }
        Ok(stream.with_valid_length(valid))
    }
}

/// A `$MFT` whose own record states no valid data at all is damaged, not empty: its size counts.
fn mft_valid_length(valid: i128, size: i128) -> i128 {
    if valid > 0 {
        valid
    } else {
        size
    }
}

fn shifted(shift: i32) -> Res<i128> {
    if !(0..63).contains(&shift) {
        return Err(format!("size shift out of range: {shift}"));
    }
    Ok(1i128 << shift)
}

//! The volume's metadata in one temporary file, gathered in the order it lies on the volume.
//!
//! The walk reads the MFT record of every file and the index buffers of every directory in the order
//! of the directory tree. From an image on a hard disk each of those reads is a seek: minutes for
//! a small Windows volume, hours for a large one. Reading them once in volume order takes the
//! time of the bytes, and the walk then reads the same bytes from the spool.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::path::Path;

use super::{Media, Ntfs, PackedRun, Res};
use crate::ntfs::attributes::collection_open;
use crate::pread::read_file;

const CHUNK: i128 = 8 << 20;
/// Index buffers this close to each other are read in one go: less than a hard disk's seek costs.
const GAP: i128 = 1 << 20;
const IN_USE_DIRECTORY: u16 = 0x0003;

pub(super) struct Spool {
    file: File,
    /// Volume offset of each gathered range: its length and its place in `file`.
    ranges: BTreeMap<u64, (u64, u64)>,
}

impl Spool {
    /// The bytes at volume offset `offset` when one gathered range holds them all.
    pub(super) fn read(&self, offset: u64, len: usize) -> Option<Vec<u8>> {
        let (&start, &(held, at)) = self.ranges.range(..=offset).next_back()?;
        if offset + len as u64 > start + held {
            return None;
        }
        let bytes = read_file(&self.file, at + (offset - start), len).ok()?;
        (bytes.len() == len).then_some(bytes)
    }

    fn holds(&self, offset: u64, len: u64) -> bool {
        self.ranges
            .range(..offset + len)
            .next_back()
            .is_some_and(|(&start, &(held, _))| start + held > offset)
    }
}

/// A file that is gone once it is closed, also when the process is killed.
fn temporary(path: &Path) -> std::io::Result<File> {
    let mut options = File::options();
    options.read(true).write(true).create(true).truncate(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
        options.custom_flags(FILE_FLAG_DELETE_ON_CLOSE);
    }
    let file = options.open(path)?;
    #[cfg(not(windows))]
    std::fs::remove_file(path)?;
    Ok(file)
}

struct Gathering<'a, M: Media> {
    ntfs: &'a Ntfs<M>,
    out: BufWriter<File>,
    written: u64,
    spool: Spool,
}

impl<M: Media> Gathering<'_, M> {
    fn keep(&mut self, offset: i128, bytes: &[u8]) -> Res<()> {
        let (offset, len) = (offset as u64, bytes.len() as u64);
        if len == 0 || self.spool.holds(offset, len) {
            return Ok(());
        }
        self.out.write_all(bytes).map_err(|e| e.to_string())?;
        self.spool.ranges.insert(offset, (len, self.written));
        self.written += len;
        Ok(())
    }

    /// Every byte of `runs`. What the media cannot read is left out: the walk then meets the
    /// damage where it lies and reports it.
    fn keep_runs(&mut self, runs: &[PackedRun]) -> Res<()> {
        let volume = self.ntfs.vol.borrow().size() as i128;
        for &(lcn, count) in runs.iter().filter(|(lcn, _)| *lcn >= 0) {
            let start = lcn as i128 * self.ntfs.cluster_size;
            let end = (start + count as i128 * self.ntfs.cluster_size).min(volume);
            let mut at = start;
            while at < end {
                let len = CHUNK.min(end - at);
                let read = self.ntfs.vol.borrow_mut().read(at, len);
                if let Ok(bytes) = read {
                    self.keep(at, &bytes)?;
                }
                at += len;
            }
        }
        Ok(())
    }

    /// Index buffers of all directories, neighbours together.
    fn keep_neighbours(&mut self, mut runs: Vec<PackedRun>) -> Res<()> {
        let cluster = self.ntfs.cluster_size;
        runs.sort_unstable();
        let mut at = 0;
        while at < runs.len() {
            let start = runs[at].0 as i128 * cluster;
            let mut end = start + runs[at].1 as i128 * cluster;
            let mut next = at + 1;
            while next < runs.len() {
                let from = runs[next].0 as i128 * cluster;
                let to = from + runs[next].1 as i128 * cluster;
                if from > end + GAP || to.max(end) - start > CHUNK {
                    break;
                }
                end = end.max(to);
                next += 1;
            }
            let read = match next - at {
                1 => Err(String::new()),
                _ => self.ntfs.vol.borrow_mut().read(start, end - start),
            };
            match read {
                Ok(bytes) if bytes.len() as i128 == end - start => {
                    for &(lcn, count) in &runs[at..next] {
                        let from = (lcn as i128 * cluster - start) as usize;
                        let len = (count as i128 * cluster) as usize;
                        self.keep(start + from as i128, &bytes[from..from + len])?;
                    }
                }
                _ => self.keep_runs(&runs[at..next])?,
            }
            at = next;
        }
        Ok(())
    }

    fn finish(mut self) -> Res<Spool> {
        self.out.flush().map_err(|e| e.to_string())?;
        Ok(self.spool)
    }
}

impl<M: Media> Ntfs<M> {
    /// Serves MFT records from `copy`, the `$MFT` stream written to a file, instead of a seek in
    /// the media for each. A file of another size is left alone.
    pub fn read_mft_from(&self, copy: &Path) {
        let Ok(file) = File::open(copy) else { return };
        if !file
            .metadata()
            .is_ok_and(|info| info.len() as i128 == self.mft.size)
        {
            return;
        }
        let (mut ranges, mut at) = (BTreeMap::new(), 0u64);
        for (lcn, count) in self.mft.clusters() {
            let len = (count as u64 * self.cluster_size as u64).min(self.mft.size as u64 - at);
            ranges.insert(lcn as u64 * self.cluster_size as u64, (len, at));
            at += len;
            if at == self.mft.size as u64 {
                break;
            }
        }
        self.vol.borrow_mut().spool = Some(Spool { file, ranges });
    }

    /// Gathers the MFT, then the index buffers of every directory, into a temporary file at `path`;
    /// metadata reads are served from it from then on. An `Err` (no room, say) changes nothing.
    pub fn gather_metadata(&self, path: &Path) -> Res<()> {
        let file = temporary(path).map_err(|e| e.to_string())?;
        let again = |file: &File| file.try_clone().map_err(|e| e.to_string());
        let mut gathering = Gathering {
            ntfs: self,
            out: BufWriter::new(again(&file)?),
            written: 0,
            spool: Spool {
                file: again(&file)?,
                ranges: BTreeMap::new(),
            },
        };
        gathering.keep_runs(&self.mft.clusters())?;
        let written = gathering.written;
        self.vol.borrow_mut().spool = Some(gathering.finish()?);
        let runs = self.index_runs();
        // On Windows a positioned read moves the place the next write goes to.
        (&file)
            .seek(SeekFrom::Start(written))
            .map_err(|e| e.to_string())?;
        let mut indexes = Gathering {
            ntfs: self,
            out: BufWriter::new(again(&file)?),
            written,
            spool: Spool {
                file,
                ranges: self
                    .vol
                    .borrow()
                    .spool
                    .as_ref()
                    .map(|spool| spool.ranges.clone())
                    .unwrap_or_default(),
            },
        };
        indexes.keep_neighbours(runs)?;
        self.vol.borrow_mut().spool = Some(indexes.finish()?);
        Ok(())
    }

    /// The clusters of the index buffers of every directory in use.
    fn index_runs(&self) -> Vec<PackedRun> {
        let volume = self.vol.borrow().size() as i128 / self.cluster_size;
        let mut found = Vec::new();
        for segment in 0..(self.mft.size / self.record_size).max(0) as u64 {
            let Ok(record) = self.mft_record(segment) else {
                continue;
            };
            if record.flags & IN_USE_DIRECTORY != IN_USE_DIRECTORY {
                continue;
            }
            let allocation = self
                .attributes(&record)
                .and_then(|attributes| attributes.find("$I30", 0xA0))
                .ok()
                .filter(|attributes| !attributes.is_empty());
            let Some(Ok(stream)) = allocation.map(|attributes| collection_open(self, &attributes))
            else {
                continue;
            };
            // A damaged run may claim more clusters than the volume has.
            found.extend(stream.clusters().into_iter().filter(|&(lcn, count)| {
                lcn >= 0 && count > 0 && (lcn as i128 + count as i128) <= volume
            }));
        }
        found
    }
}

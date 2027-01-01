//! Partition-relative reads of the media, with a block cache for metadata.

use std::collections::HashMap;
use std::sync::Arc;

use super::spool::Spool;
use super::{Media, Res, VolRead};

fn clamp_read<M: Media>(media: &M, base: u64, size: u64, offset: i128, len: i128) -> Res<Vec<u8>> {
    if offset < 0 {
        return Err("negative seek position".into());
    }
    if len <= 0 || offset as u64 >= size {
        return Ok(Vec::new());
    }
    let offset = offset as u64;
    let want = (len as u128).min((size - offset) as u128) as usize;
    media.read_at(base + offset, want)
}

/// Uncached partition view for worker threads.
pub struct DirectReader<'a, M: Media> {
    pub media: &'a M,
    pub base: u64,
    pub size: u64,
    /// The first refused read (the copy must fail over to the Python engine).
    pub refused: Option<String>,
}

impl<M: Media> VolRead for DirectReader<'_, M> {
    fn vread(&mut self, offset: i128, len: i128, _metadata: bool) -> Res<Vec<u8>> {
        clamp_read(self.media, self.base, self.size, offset, len)
    }
    fn refuse(&mut self, message: String) -> String {
        self.refused.get_or_insert_with(|| message.clone());
        message
    }
}

const META_BLOCK: u64 = 1 << 20;
const META_BLOCKS_KEPT: usize = 32;

/// `EwfSectorReader(handle, base, size)`: the partition as a zero-based stream.
pub struct Volume<M: Media> {
    media: M,
    base: u64,
    pub(super) size: u64,
    blocks: HashMap<u64, Arc<Vec<u8>>>,
    order: Vec<u64>,
    refused: Option<String>,
    refused_count: u64,
    /// Metadata gathered beforehand ([`super::Ntfs::gather_metadata`]).
    pub(super) spool: Option<Spool>,
}

impl<M: Media> Volume<M> {
    pub fn new(media: M, base: u64, size: u64) -> Self {
        Volume {
            media,
            base,
            size,
            blocks: HashMap::new(),
            order: Vec::new(),
            refused: None,
            refused_count: 0,
            spool: None,
        }
    }

    /// The first read refused on this volume (see [`MAX_READ`]).
    pub fn refused(&self) -> Option<&str> {
        self.refused.as_deref()
    }

    pub fn refused_count(&self) -> u64 {
        self.refused_count
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn read(&mut self, offset: i128, len: i128) -> Res<Vec<u8>> {
        clamp_read(&self.media, self.base, self.size, offset, len)
    }

    pub fn media(&self) -> &M {
        &self.media
    }

    pub fn direct(&self) -> DirectReader<'_, M> {
        DirectReader {
            media: &self.media,
            base: self.base,
            size: self.size,
            refused: None,
        }
    }

    /// Same bytes as `read`, served from 1 MiB blocks; used for MFT records and index buffers.
    pub fn read_cached(&mut self, offset: i128, len: i128) -> Res<Vec<u8>> {
        if offset < 0 || len <= 0 || len as u64 > META_BLOCK {
            return self.read(offset, len);
        }
        let start = offset as u64;
        if let Some(bytes) = self
            .spool
            .as_ref()
            .and_then(|s| s.read(start, len as usize))
        {
            return Ok(bytes);
        }
        let block = start - start % META_BLOCK;
        if start + len as u64 > block + META_BLOCK {
            return self.read(offset, len);
        }
        let data = match self.blocks.get(&block) {
            Some(data) => data.clone(),
            None => match self.read(block as i128, META_BLOCK as i128) {
                Ok(bytes) => {
                    let data = Arc::new(bytes);
                    if self.order.len() >= META_BLOCKS_KEPT {
                        let old = self.order.remove(0);
                        self.blocks.remove(&old);
                    }
                    self.order.push(block);
                    self.blocks.insert(block, data.clone());
                    data
                }
                // A failing block (e.g. one corrupt EWF chunk) must not fail unrelated reads.
                Err(_) => return self.read(offset, len),
            },
        };
        let from = (start - block) as usize;
        let to = (from + len as usize).min(data.len());
        Ok(if from < to {
            data[from..to].to_vec()
        } else {
            Vec::new()
        })
    }
}

impl<M: Media> VolRead for Volume<M> {
    fn vread(&mut self, offset: i128, len: i128, metadata: bool) -> Res<Vec<u8>> {
        if metadata {
            self.read_cached(offset, len)
        } else {
            self.read(offset, len)
        }
    }
    fn refuse(&mut self, message: String) -> String {
        self.refused_count += 1;
        self.refused.get_or_insert_with(|| message.clone());
        message
    }
}

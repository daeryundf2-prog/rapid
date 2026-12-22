//! Integrity checks specific to selected reads from an acquired volume image.

use std::rc::Rc;

use super::raw::{u16_at, u32_at, u64_at};
use super::stream::Kind;
use super::{collection_open, Attr, AttrMap, Media, Ntfs, Record, Res, Stream};

impl<M: Media> Ntfs<M> {
    fn image_data_extents(&self, record: &Record, base: &AttrMap) -> Res<Vec<Rc<Attr>>> {
        let base_ref = record.segment | ((record.sequence as u64) << 48);
        let mut data = Vec::new();
        for list in base.get(0x20) {
            let stream = list.open_single(self)?;
            let value = stream.read(&mut *self.vol.borrow_mut(), 0, stream.size)?;
            if value.len() as i128 != stream.size {
                return Err("short attribute list".into());
            }
            let mut at = 0;
            while at < value.len() {
                if value.len() - at < 26 {
                    return Err("truncated attribute list".into());
                }
                let len = u16_at(&value, at + 4) as usize;
                if len < 26 || len > value.len() - at {
                    return Err("invalid attribute-list entry".into());
                }
                if u32_at(&value, at) == 0x80 && value[at + 6] == 0 {
                    let reference = u64_at(&value, at + 16);
                    let segment = reference & 0xffff_ffff_ffff;
                    let instance = u16_at(&value, at + 24);
                    let lowest_vcn = u64_at(&value, at + 8);
                    let candidates = if reference == base_ref {
                        base.find("", 0x80)?
                    } else {
                        let ext = self.mft_record(segment)?;
                        if ext.flags & 1 == 0
                            || u64::from(ext.sequence) != reference >> 48
                            || u64_at(&ext.data, 0x20) != base_ref
                        {
                            return Err("stale attribute-list extent".into());
                        }
                        self.parse_attributes_depth(&ext, false, 0, true)?
                            .find("", 0x80)?
                    };
                    let mut matching = candidates.into_iter().filter(|a| {
                        (if a.resident { 0 } else { a.lowest_vcn }) == lowest_vcn
                            && u16_at(&a.data, a.offset + 14) == instance
                    });
                    data.push(matching.next().ok_or("attribute-list extent not found")?);
                    if matching.next().is_some() {
                        return Err("ambiguous attribute-list extent".into());
                    }
                }
                at += len;
            }
        }
        Ok(data)
    }

    /// An attribute list may put the first unnamed DATA extent outside the base record.
    /// Validate its segment, sequence and attribute instance before trusting the size.
    pub(crate) fn image_attribute_list_size(&self, record: &Record) -> Res<u64> {
        let base = self.parse_attributes_depth(record, false, 0, true)?;
        let data = self.image_data_extents(record, &base)?;
        if data.is_empty() {
            return Ok(0); // named streams only
        }
        let mut leading = data.iter().filter(|a| a.resident || a.lowest_vcn == 0);
        let first = leading.next().ok_or("no leading unnamed data extent")?;
        if leading.next().is_some() {
            return Err("duplicate leading unnamed data extent".into());
        }
        u64::try_from(first.size()).map_err(|_| "negative unnamed data size".into())
    }

    /// Checks one extent of the unnamed data stream that has to start at `next_vcn`; returns the VCN
    /// after it. `only` tells whether the stream has no other extent.
    fn check_image_extent(
        &self,
        attr: &Attr,
        only: bool,
        size: i128,
        mut next_vcn: i128,
    ) -> Res<i128> {
        if attr.flags & 0x4000 != 0 {
            return Err("encrypted file data is unsupported".into());
        }
        let length = u32_at(&attr.data, attr.offset + 4) as usize;
        let end = attr.offset + length;
        if end > attr.data.len() {
            return Err("invalid data attribute bounds".into());
        }
        if attr.resident {
            if !only || attr.value_offset < 24 || attr.value_offset as i128 + size > length as i128
            {
                return Err("invalid resident data bounds".into());
            }
        } else {
            if length < 64
                || attr.lowest_vcn as i128 != next_vcn
                || attr.mapping_offset < 64
                || attr.mapping_offset >= length
            {
                return Err("invalid data extent".into());
            }
            // Verify that the existing run decoder will stay inside this attribute.
            let mut pos = attr.offset + attr.mapping_offset;
            loop {
                let tag = *attr
                    .data
                    .get(pos..end)
                    .and_then(|s| s.first())
                    .ok_or("unterminated runs")?;
                if tag == 0 {
                    break;
                }
                let width = (tag & 15) as usize;
                let delta = (tag >> 4) as usize;
                if width == 0 || width > 8 || delta > 8 {
                    return Err("invalid run length".into());
                }
                pos += 1 + width + delta;
            }
            for (lcn, count) in attr.dataruns()? {
                if count <= 0
                    || lcn.is_some_and(|n| {
                        n < 0
                            || (n + count) * self.cluster_size
                                > i128::from(self.vol.borrow().size())
                    })
                {
                    return Err("data run outside image".into());
                }
                next_vcn += count;
            }
            if next_vcn > 0 && u64_at(&attr.data, attr.offset + 0x18) as i128 != next_vcn - 1 {
                return Err("highest VCN does not match data runs".into());
            }
        }
        Ok(next_vcn)
    }

    /// Read a selected image file using its real and initialized sizes. Unlike the recovery
    /// walk, a read here must never return slack or attribute extents owned by another file.
    pub(crate) fn image_data_stream(&self, record: &Record) -> Res<(Stream, i128)> {
        let base = self.parse_attributes_depth(record, false, 0, true)?;
        let mut data = if base.get(0x20).is_empty() {
            base.find("", 0x80)?
        } else {
            self.image_data_extents(record, &base)?
        };
        data.sort_by_key(|a| if a.resident { 0 } else { a.lowest_vcn });
        let first = data.first().ok_or("no unnamed data stream")?;
        let size = first.size();
        let initialized = if first.resident {
            if data.len() != 1 || first.resident_bytes().len() as i128 != size {
                return Err("invalid resident data".into());
            }
            size
        } else {
            u64_at(&first.data, first.offset + 0x38) as i128
        };
        if !(0..=size).contains(&initialized) {
            return Err("invalid initialized size".into());
        }
        let mut next_vcn = 0;
        for attr in &data {
            next_vcn = self.check_image_extent(attr, data.len() == 1, size, next_vcn)?;
        }
        if !first.resident && next_vcn * self.cluster_size < size {
            return Err("incomplete data stream".into());
        }
        let mut stream = collection_open(self, &data)?;
        if let Kind::Compressed {
            classify_full_unit, ..
        } = &mut stream.kind
        {
            *classify_full_unit = true;
        }
        Ok((stream, initialized))
    }
}

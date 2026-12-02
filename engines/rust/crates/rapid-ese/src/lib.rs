//! ESE table record decoding, adapted from the slice-a prototype. Python supplies
//! the validated catalog order, owns B-tree traversal and reports evidence loss.
#[cfg(feature = "python")]
mod py;

pub mod values;

#[cfg_attr(feature = "python", derive(pyo3::FromPyObject))]
pub struct Column {
    pub identifier: i64,
    pub coltyp: i64,
    pub codepage: i64,
    pub fixed_offset: i64,
    pub size: i64,
    pub default: Option<Vec<u8>>,
    pub offset_trusted: bool,
}

#[derive(Debug, PartialEq)]
pub enum Field<'a> {
    Null,
    Inline(&'a [u8]),
    /// Resume in the reference decoder at this column, preserving diagnostic order.
    Reference,
}

fn word(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(offset..)?.get(..2)?.try_into().ok()?,
    ))
}

pub struct Record<'a> {
    data: &'a [u8],
    last_fixed: usize,
    bitmap: &'a [u8],
    fixed_end: usize,
    variable_offsets: &'a [u8],
    variable_data: &'a [u8],
    tagged_data: &'a [u8],
    tags: &'a [u8],
    small: bool,
}

impl<'a> Record<'a> {
    /// Accept only layouts whose offsets can be read directly. The reference
    /// constructor handles every irregular header (including its exact exceptions).
    pub fn new(data: &'a [u8], new_format: bool, small: bool) -> Option<Self> {
        let last_fixed = usize::from(*data.first()?);
        let nvar = usize::from(*data.get(1)?).checked_sub(127)?;
        let variable_start = usize::from(word(data, 2)?);
        let fixed_end = variable_start.checked_sub(last_fixed.div_ceil(8))?;
        if fixed_end < 4 {
            return None;
        }
        let bitmap = data.get(fixed_end..variable_start)?;
        let variable_end = variable_start + nvar * 2;
        let variable_offsets = data.get(variable_start..variable_end)?;
        let variable_data = data.get(variable_end..)?;
        let tagged_start = if nvar > 0 {
            usize::from(word(variable_offsets, (nvar - 1) * 2)? & 0x7fff)
        } else {
            0
        };
        let tagged_data = variable_data.get(tagged_start..)?;
        let tag_size = if new_format && tagged_data.len() >= 4 {
            let mask = if small { 0x1fff } else { 0x7fff };
            usize::from(word(tagged_data, 2)? & mask) / 4
        } else {
            0
        };
        let tags = tagged_data.get(..tag_size.min(512) * 4)?;
        Some(Self {
            data,
            last_fixed,
            bitmap,
            fixed_end,
            variable_offsets,
            variable_data,
            tagged_data,
            tags,
            small,
        })
    }

    pub fn field(&self, col: &'a Column) -> Field<'a> {
        let absent = col.default.as_deref().map_or(Field::Null, Field::Inline);
        match col.identifier {
            1..=127 => {
                if !col.offset_trusted {
                    return Field::Reference;
                }
                let id = col.identifier as usize;
                if id > self.last_fixed {
                    return absent;
                }
                let range = usize::try_from(col.fixed_offset)
                    .ok()
                    .and_then(|offset| offset.checked_add(4))
                    .and_then(|start| {
                        let end = start.checked_add(usize::try_from(col.size).ok()?)?;
                        (end <= self.fixed_end).then_some(start..end)
                    });
                // PR #202 checks fixed bounds *before* the null bit.
                let Some(range) = range else {
                    return Field::Reference;
                };
                if self.bitmap[(id - 1) / 8] & (1 << ((id - 1) % 8)) != 0 {
                    return Field::Null;
                }
                Field::Inline(&self.data[range])
            }
            128..=255 => {
                let index = (col.identifier as usize - 128) * 2;
                let Some(end) = word(self.variable_offsets, index) else {
                    return absent;
                };
                if end & 0x8000 != 0 {
                    return Field::Null;
                }
                let start = if index == 0 {
                    0
                } else {
                    word(self.variable_offsets, index - 2).unwrap_or(0) & 0x7fff
                };
                self.variable_data
                    .get(usize::from(start)..usize::from(end))
                    .map_or(Field::Null, Field::Inline)
            }
            256.. => {
                // Use the first matching tag even when a corrupt array repeats an id.
                for (i, tag) in self.tags.chunks_exact(4).enumerate() {
                    if i64::from(u16::from_le_bytes([tag[0], tag[1]])) != col.identifier {
                        continue;
                    }
                    let raw = u16::from_le_bytes([tag[2], tag[3]]);
                    let mask = if self.small { 0x1fff } else { 0x7fff };
                    let offset = usize::from(raw & mask);
                    let extended = !self.small || raw & 0x4000 != 0;
                    let flags = if extended {
                        self.tagged_data.get(offset).copied().unwrap_or(0)
                    } else {
                        0
                    };
                    if (self.small && raw & 0x2000 != 0) || (!self.small && flags & 0x20 != 0) {
                        return Field::Null;
                    }
                    // Compression, LV resolution and multivalues share the reference
                    // decoder's optional codecs, page-failure logs and instance ordering.
                    if flags & 0x1e != 0 {
                        return Field::Reference;
                    }
                    let end = word(self.tags, (i + 1) * 4 + 2)
                        .map_or(self.tagged_data.len(), |n| {
                            usize::from(n & mask).min(self.tagged_data.len())
                        });
                    return self
                        .tagged_data
                        .get(offset + usize::from(extended)..end)
                        .map_or(Field::Reference, Field::Inline);
                }
                absent
            }
            _ => Field::Reference,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn column(identifier: i64) -> Column {
        Column {
            identifier,
            coltyp: 2,
            codepage: 0,
            fixed_offset: 0,
            size: 1,
            default: Some(vec![42]),
            offset_trusted: true,
        }
    }

    #[test]
    fn null_and_absent_are_distinct_and_bounds_precede_nulls() {
        let data = [1, 128, 6, 0, 99, 1, 0, 128];
        let record = Record::new(&data, true, true).unwrap();
        assert_eq!(record.field(&column(1)), Field::Null);
        assert_eq!(record.field(&column(2)), Field::Inline(&[42]));
        assert_eq!(record.field(&column(128)), Field::Null);
        assert_eq!(record.field(&column(129)), Field::Inline(&[42]));
        let mut bad = column(1);
        bad.size = 2;
        assert_eq!(record.field(&bad), Field::Reference);
        let mut untrusted = column(2);
        untrusted.offset_trusted = false;
        assert_eq!(record.field(&untrusted), Field::Reference);
    }

    #[test]
    fn inline_and_separated_tags_in_both_page_formats() {
        for small in [true, false] {
            let offsets = if small { [8, 0x4009u16] } else { [8, 10u16] };
            let mut data = vec![0, 127, 4, 0];
            for (index, offset) in offsets.into_iter().enumerate() {
                data.extend_from_slice(&(256 + index as u16).to_le_bytes());
                data.extend_from_slice(&offset.to_le_bytes());
            }
            if !small {
                data.push(0)
            }
            data.extend_from_slice(&[99, 4, 7]);
            let record = Record::new(&data, true, small).unwrap();
            assert_eq!(record.field(&column(256)), Field::Inline(&[99]));
            assert_eq!(record.field(&column(257)), Field::Reference);
        }
    }

    #[test]
    fn invalid_offsets_require_reference_constructor() {
        assert!(Record::new(&[1, 1, 4, 0], true, true).is_none());
        assert!(Record::new(&[0, 128, 4, 0, 42, 0], true, false).is_none());
    }
}

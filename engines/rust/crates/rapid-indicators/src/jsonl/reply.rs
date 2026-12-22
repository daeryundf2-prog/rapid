//! Record tags and framing of the reply stream.

use std::io;
use std::io::Write;

pub(super) const HIT: u8 = 0;
pub(super) const LINE: u8 = 1;
pub(super) const CHECKPOINT: u8 = 2;
pub(super) const END: u8 = 3;
pub(super) const PYTHON_SCALAR: u8 = 4;
pub(super) const END_COMPLETE: u32 = 0;
/// Python reads the whole file itself (it is not valid UTF-8).
pub(super) const END_DELEGATED: u32 = 1;

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(super) fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(super) fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ()> {
    put_u32(out, u32::try_from(bytes.len()).map_err(drop)?);
    out.extend_from_slice(bytes);
    Ok(())
}

pub(super) fn frame(out: &mut impl Write, records: &mut Vec<u8>) -> io::Result<()> {
    let length = u32::try_from(records.len()).map_err(|_| invalid("oversized frame"))?;
    out.write_all(&length.to_le_bytes())?;
    out.write_all(records)?;
    records.clear();
    Ok(())
}

pub(super) fn end(out: &mut impl Write, status: u32, total: u64) -> io::Result<()> {
    let mut records = vec![END];
    put_u32(&mut records, status);
    put_u64(&mut records, total);
    frame(out, &mut records)
}

pub(super) fn checkpoint(
    out: &mut impl Write,
    records: &mut Vec<u8>,
    offset: u64,
    line: u64,
    index: u64,
    scalars: u64,
) -> io::Result<()> {
    records.push(CHECKPOINT);
    for value in [offset, line, index, scalars] {
        put_u64(records, value);
    }
    frame(out, records)
}

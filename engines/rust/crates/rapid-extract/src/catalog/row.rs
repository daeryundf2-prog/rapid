//! One catalog row: digests, head bytes and its JSON line.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use flate2::{write::ZlibEncoder, Compression};
use md5::Md5;
use rapid_ntfs::bytes::hex;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::extract::Job;
use crate::ntfs::RecordTimes;

/// Bytes of each file kept as its head, before the PE extended-head rule may grow it.
const HEAD_BYTES: usize = 4096;
/// Largest head the PE extended-head rule will grow to (`collection_index.py`'s
/// `_scan_file` read path: `e_lfanew + 4` capped the same way).
pub(super) const MAX_PE_HEAD: usize = 65540;

/// One row of the output JSON Lines file.
pub struct Row {
    pub path: Arc<Path>,
    /// The MFT record that holds the file, by which `CatalogImage::read` finds it again.
    pub record: u64,
    pub size: i128,
    /// The recorded size, when the file's runs end before it.
    pub declared: Option<i128>,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    /// The head bytes: `head_len` is their number, `head_z` their zlib stream in Base64. A volume
    /// holds millions of heads, most of them of files that compress well.
    pub head: Vec<u8>,
    pub error: Option<String>,
    /// The times extraction would restore on the written file (`Job::times`): `None` where it
    /// would leave the copy's own times.
    pub times: Option<RecordTimes>,
    /// The file is larger than the pass's hash limit: only its head was read, the digests are empty.
    pub hash_skipped: bool,
}

impl Row {
    pub(super) fn to_json(&self) -> String {
        let mut out = String::with_capacity(128);
        out.push('{');
        out.push_str("\"path\":");
        out.push_str(&json_string(
            &self.path.to_string_lossy().replace('\\', "/"),
        ));
        out.push_str(&format!(
            ",\"record\":{},\"size\":{}",
            self.record, self.size
        ));
        if let Some(declared) = self.declared {
            out.push_str(&format!(",\"declared_size\":{declared}"));
        }
        out.push_str(",\"md5\":");
        out.push_str(&json_string(&self.md5));
        out.push_str(",\"sha1\":");
        out.push_str(&json_string(&self.sha1));
        out.push_str(",\"sha256\":");
        out.push_str(&json_string(&self.sha256));
        out.push_str(&format!(",\"head_len\":{}", self.head.len()));
        if !self.head.is_empty() {
            out.push_str(",\"head_z\":\"");
            push_base64(&mut out, &zlib(&self.head));
            out.push('"');
        }
        if self.hash_skipped {
            out.push_str(",\"hash_skipped\":true");
        }
        out.push_str(",\"error\":");
        match &self.error {
            Some(message) => out.push_str(&json_string(message)),
            None => out.push_str("null"),
        }
        match self.times {
            Some(times) => out.push_str(&format!(
                ",\"modified_ticks\":{},\"accessed_ticks\":{}",
                times.modified, times.accessed
            )),
            None => out.push_str(",\"modified_ticks\":null,\"accessed_ticks\":null"),
        }
        out.push('}');
        out
    }
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn push_base64(out: &mut String, bytes: &[u8]) {
    for part in bytes.chunks(3) {
        let word = part
            .iter()
            .chain([0, 0].iter())
            .take(3)
            .fold(0u32, |word, byte| word << 8 | u32::from(*byte));
        for place in 0..4 {
            out.push(if place <= part.len() {
                BASE64[(word >> (18 - 6 * place) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
}

fn zlib(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    // Writing to a Vec cannot fail.
    let _ = encoder.write_all(bytes);
    encoder.finish().unwrap_or_default()
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The three digests plus a leading slice of the file's bytes, fed incrementally so a large
/// file never needs to be held whole in memory: [`HEAD_BYTES`] by default, grown once (as soon
/// as that many bytes are in hand) to the PE extended-head rule's `e_lfanew + 4` when the file
/// starts with the MZ signature and that end lands in (HEAD_BYTES, [`MAX_PE_HEAD`]] -- exactly
/// `collection_index.py`'s `_scan_file` read-path rule, so a catalog row's head matches it
/// byte for byte.
pub(super) struct Hashers {
    md5: Md5,
    sha1: Sha1,
    sha256: Sha256,
    head: Vec<u8>,
    head_cap: usize,
    /// Whether the PE extended-head check has run (once `head` first reaches [`HEAD_BYTES`]).
    cap_decided: bool,
}

impl Hashers {
    pub(super) fn new() -> Self {
        Hashers {
            md5: Md5::new(),
            sha1: Sha1::new(),
            sha256: Sha256::new(),
            head: Vec::with_capacity(HEAD_BYTES),
            head_cap: HEAD_BYTES,
            cap_decided: false,
        }
    }

    pub(super) fn feed(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.md5.update(bytes);
        self.sha1.update(bytes);
        self.sha256.update(bytes);
        let mut taken = 0;
        if self.head.len() < self.head_cap {
            taken = (self.head_cap - self.head.len()).min(bytes.len());
            self.head.extend_from_slice(&bytes[..taken]);
        }
        if !self.cap_decided && self.head.len() >= HEAD_BYTES {
            self.cap_decided = true;
            if self.head.starts_with(b"MZ") {
                let e_lfanew = u32::from_le_bytes(self.head[60..64].try_into().unwrap());
                let end = e_lfanew as usize + 4;
                if end > HEAD_BYTES && end <= MAX_PE_HEAD {
                    self.head_cap = end;
                }
            }
            if self.head.len() < self.head_cap {
                let more = (self.head_cap - self.head.len()).min(bytes.len() - taken);
                self.head.extend_from_slice(&bytes[taken..taken + more]);
            }
        }
    }

    fn finish(self) -> (String, String, String, Vec<u8>) {
        (
            hex(&self.md5.finalize()),
            hex(&self.sha1.finalize()),
            hex(&self.sha256.finalize()),
            self.head,
        )
    }
}

pub(super) fn finish_row(
    job: &Job,
    hashers: Hashers,
    produced: i128,
    outcome: Result<(), String>,
    skipped: bool,
) -> Row {
    let row = Row {
        path: job.key.0.clone(),
        record: job.key.1,
        size: job.size,
        declared: None,
        md5: String::new(),
        sha1: String::new(),
        sha256: String::new(),
        head: Vec::new(),
        error: None,
        times: job.times,
        hash_skipped: false,
    };
    if let Err(message) = outcome {
        return Row {
            error: Some(message),
            ..row
        };
    }
    let (md5, sha1, sha256, head) = hashers.finish();
    // A head read that stopped short read the record's every byte (its runs end there, past the
    // volume): its digests are complete, so it is an ordinary row of the bytes produced.
    if skipped && produced >= job.size.min(MAX_PE_HEAD as i128) {
        return Row {
            head,
            hash_skipped: true,
            ..row
        };
    }
    Row {
        // The bytes actually produced, same as `extract::copy_into`'s return value: a run
        // past the volume's end truncates the file short of the attribute's declared size.
        size: produced,
        declared: (produced < job.size).then_some(job.size),
        md5,
        sha1,
        sha256,
        head,
        ..row
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashers_grow_the_head_for_an_mz_file_whose_e_lfanew_reaches_past_4096_bytes() {
        let mut head = vec![0u8; 5004];
        head[0..2].copy_from_slice(b"MZ");
        head[60..64].copy_from_slice(&5000u32.to_le_bytes());
        for (index, byte) in head.iter_mut().enumerate().skip(64) {
            *byte = (index % 251) as u8;
        }
        let mut hashers = Hashers::new();
        hashers.feed(&head);
        let (.., kept) = hashers.finish();
        assert_eq!(kept, head);
    }

    #[test]
    fn hashers_keep_the_plain_4096_byte_head_for_a_short_mz_file() {
        // MZ, but the file ends before the extended head's 4096-byte precondition is met.
        let data = {
            let mut data = vec![0u8; 100];
            data[0..2].copy_from_slice(b"MZ");
            data[60..64].copy_from_slice(&5000u32.to_le_bytes());
            data
        };
        let mut hashers = Hashers::new();
        hashers.feed(&data);
        let (.., kept) = hashers.finish();
        assert_eq!(kept, data);
    }

    #[test]
    fn base64_matches_rfc_4648() {
        for (bytes, text) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foobar", "Zm9vYmFy"),
        ] {
            let mut out = String::new();
            push_base64(&mut out, bytes.as_bytes());
            assert_eq!(out, text);
        }
    }
}

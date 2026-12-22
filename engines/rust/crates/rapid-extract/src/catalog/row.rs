//! One catalog row: digests, head bytes and its JSON line.

use std::path::PathBuf;

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::extract::Job;
use crate::ntfs::RecordTimes;

/// Bytes of each file kept for `head_hex`, before the PE extended-head rule may grow it.
const HEAD_BYTES: usize = 4096;
/// Largest `head_hex` the PE extended-head rule will grow to (`collection_index.py`'s
/// `_scan_file` read path: `e_lfanew + 4` capped the same way).
pub(super) const MAX_PE_HEAD: usize = 65540;

/// One row of the output JSON Lines file.
pub struct Row {
    pub path: PathBuf,
    pub size: i128,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub head_hex: String,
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
        out.push_str(&format!(",\"size\":{}", self.size));
        out.push_str(",\"md5\":");
        out.push_str(&json_string(&self.md5));
        out.push_str(",\"sha1\":");
        out.push_str(&json_string(&self.sha1));
        out.push_str(",\"sha256\":");
        out.push_str(&json_string(&self.sha256));
        out.push_str(",\"head_hex\":");
        out.push_str(&json_string(&self.head_hex));
        // A version marker: collection_index.py's `_catalog_content` trusts an MZ row's head only
        // once it sees this field, so a stale catalog JSONL (written before this PE extended-head
        // rule existed) keeps falling through to the read path for its MZ rows.
        out.push_str(",\"pe_head\":true");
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

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// The three digests plus a leading slice of the file's bytes, fed incrementally so a large
/// file never needs to be held whole in memory: [`HEAD_BYTES`] by default, grown once (as soon
/// as that many bytes are in hand) to the PE extended-head rule's `e_lfanew + 4` when the file
/// starts with the MZ signature and that end lands in (HEAD_BYTES, [`MAX_PE_HEAD`]] -- exactly
/// `collection_index.py`'s `_scan_file` read-path rule, so a catalog row's `head_hex` matches it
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

    fn finish(self) -> (String, String, String, String) {
        (
            hex(&self.md5.finalize()),
            hex(&self.sha1.finalize()),
            hex(&self.sha256.finalize()),
            hex(&self.head),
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
    match outcome {
        // A head read that stopped short read the record's every byte (its runs end there, past the
        // volume): its digests are complete, so it is an ordinary row of the bytes produced.
        Ok(()) if skipped && produced >= job.size.min(MAX_PE_HEAD as i128) => {
            let (_md5, _sha1, _sha256, head_hex) = hashers.finish();
            Row {
                path: job.key.0.clone(),
                size: job.size,
                md5: String::new(),
                sha1: String::new(),
                sha256: String::new(),
                head_hex,
                error: None,
                times: job.times,
                hash_skipped: true,
            }
        }
        Ok(()) => {
            let (md5, sha1, sha256, head_hex) = hashers.finish();
            Row {
                path: job.key.0.clone(),
                // The bytes actually produced, same as `extract::copy_into`'s return value: a run
                // past the volume's end truncates the file short of the attribute's declared size.
                size: produced,
                md5,
                sha1,
                sha256,
                head_hex,
                error: None,
                times: job.times,
                hash_skipped: false,
            }
        }
        Err(message) => Row {
            path: job.key.0.clone(),
            size: job.size,
            md5: String::new(),
            sha1: String::new(),
            sha256: String::new(),
            head_hex: String::new(),
            error: Some(message),
            times: job.times,
            hash_skipped: false,
        },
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
        let (.., head_hex) = hashers.finish();
        assert_eq!(head_hex, hex(&head));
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
        let (.., head_hex) = hashers.finish();
        assert_eq!(head_hex, hex(&data));
    }
}

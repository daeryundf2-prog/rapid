//! Batched I/O for the collection index. The caller supplies the paths after applying its
//! scope, link and hash policies. Preserve both the caller's order and the OS directory order.

use std::cell::RefCell;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use md5::Md5;
use rayon::prelude::*;
use rayon::{ThreadPool, ThreadPoolBuilder};
use sha1::Sha1;
use sha2::{Digest, Sha256};

#[cfg(any(feature = "python", test))]
mod media;
#[cfg(feature = "python")]
mod py;
#[cfg(feature = "python")]
mod pypath;
#[cfg(feature = "python")]
mod stat;

const HEAD_BYTES: usize = 4096;
pub const MAX_THREADS: usize = 64;

thread_local! {
    // Batches from a scan arrive on the same calling thread. Reuse its workers and
    // release them when that thread exits or its requested cap changes.
    static WORKERS: RefCell<Option<ThreadPool>> = const { RefCell::new(None) };
}

pub fn map_batch<T: Sync, R: Send>(
    input: &[T],
    threads: usize,
    map: impl Fn(&T) -> R + Sync + Send,
) -> io::Result<Vec<R>> {
    if !(1..=MAX_THREADS).contains(&threads) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "threads must be between 1 and 64",
        ));
    }
    if threads == 1 || input.len() < 2 {
        return Ok(input.iter().map(map).collect());
    }
    WORKERS.with_borrow_mut(|cached| {
        if cached.as_ref().map(ThreadPool::current_num_threads) != Some(threads) {
            *cached = Some(
                ThreadPoolBuilder::new()
                    .num_threads(threads)
                    .build()
                    .map_err(io::Error::other)?,
            );
        }
        Ok(cached
            .as_ref()
            .unwrap()
            .install(|| input.par_iter().map(map).collect()))
    })
}

fn error_code(err: &io::Error) -> i32 {
    // A synthetic Read error has no raw code. Give it the platform's generic I/O/read error.
    err.raw_os_error()
        .unwrap_or(if cfg!(windows) { 30 } else { 5 })
}

pub fn list_dir(dir: &Path) -> (Vec<OsString>, Option<i32>) {
    let mut names = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => return (names, Some(error_code(&error))),
    };
    for entry in entries {
        match entry {
            Ok(entry) => names.push(entry.file_name()),
            Err(error) => return (names, Some(error_code(&error))),
        }
    }
    (names, None)
}

pub type Hashes = (String, String, String);

#[derive(Default, Debug)]
pub struct FileScan {
    pub head: Vec<u8>,
    pub hashes: Option<Hashes>,
    pub head_error: Option<i32>,
    pub hash_error: Option<i32>,
}

impl FileScan {
    fn failed(error: io::Error, hash_full: bool) -> Self {
        let code = error_code(&error);
        Self {
            head_error: Some(code),
            hash_error: hash_full.then_some(code),
            ..Default::default()
        }
    }
}

pub fn scan_file(opened: io::Result<File>, hash_full: bool) -> FileScan {
    match opened {
        Ok(file) => scan_reader(file, hash_full),
        Err(error) => FileScan::failed(error, hash_full),
    }
}

fn scan_reader(mut reader: impl Read, hash_full: bool) -> FileScan {
    let mut head = Vec::with_capacity(HEAD_BYTES);
    if let Err(error) = reader
        .by_ref()
        .take(HEAD_BYTES as u64)
        .read_to_end(&mut head)
    {
        return FileScan::failed(error, hash_full);
    }
    let mut scan = FileScan {
        head,
        ..Default::default()
    };
    // probe_category_magic also verifies a PE signature at e_lfanew. Keep that
    // bounded prefix only for MZ files whose signature straddles or follows the head.
    if scan.head.len() == HEAD_BYTES && scan.head.starts_with(b"MZ") {
        let offset = u32::from_le_bytes(scan.head[0x3c..0x40].try_into().unwrap()) as usize;
        if (HEAD_BYTES - 3..=0x10000).contains(&offset) {
            let more = offset + 4 - HEAD_BYTES;
            if let Err(error) = reader
                .by_ref()
                .take(more as u64)
                .read_to_end(&mut scan.head)
            {
                scan.head.truncate(HEAD_BYTES);
                let code = error_code(&error);
                scan.head_error = Some(code);
                scan.hash_error = hash_full.then_some(code);
                return scan;
            }
        }
    }
    if !hash_full {
        return scan;
    }
    let (mut md5, mut sha1, mut sha256) = (Md5::new(), Sha1::new(), Sha256::new());
    let mut update = |chunk: &[u8]| {
        md5.update(chunk);
        sha1.update(chunk);
        sha256.update(chunk);
    };
    update(&scan.head);
    if scan.head.len() >= HEAD_BYTES {
        let mut buffer = [0u8; 64 * 1024];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => update(&buffer[..count]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    scan.hash_error = Some(error_code(&error));
                    return scan;
                }
            }
        }
    }
    scan.hashes = Some((
        format!("{:x}", md5.finalize()),
        format!("{:x}", sha1.finalize()),
        format!("{:x}", sha256.finalize()),
    ));
    scan
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn empty_and_short_heads_have_known_digests() {
        let abc = scan_reader(&b"abc"[..], true);
        assert_eq!(abc.head, b"abc");
        assert_eq!(
            abc.hashes.unwrap(),
            (
                "900150983cd24fb0d6963f7d28e17f72".into(),
                "a9993e364706816aba3e25717850c26c9cd0d89d".into(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
            )
        );
        let empty = scan_reader(io::empty(), true);
        assert!(empty.head.is_empty());
        assert_eq!(empty.hashes.unwrap().0, "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn head_only_leaves_the_reader_at_4096_and_full_hash_includes_the_tail() {
        let bytes = vec![0x61; 1_000_000];
        let mut reader = Cursor::new(bytes);
        let scan = scan_reader(&mut reader, false);
        assert_eq!(reader.position(), HEAD_BYTES as u64);
        assert!(scan.hashes.is_none());
        reader.set_position(0);
        let full = scan_reader(&mut reader, true);
        assert_eq!(full.head, scan.head);
        assert_eq!(reader.position(), 1_000_000);
        assert_eq!(
            full.hashes.unwrap().2,
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn mz_head_includes_distant_signature_and_hashes_the_remaining_bytes_once() {
        for offset in [4093u32, 65536, 65537] {
            let mut data = vec![0; 70_000];
            data[..2].copy_from_slice(b"MZ");
            data[0x3c..0x40].copy_from_slice(&offset.to_le_bytes());
            let pos = offset as usize;
            data[pos..pos + 4].copy_from_slice(b"PE\0\0");
            let head_len = if offset <= 65536 { pos + 4 } else { HEAD_BYTES };
            let mut reader = Cursor::new(&data);
            assert_eq!(scan_reader(&mut reader, false).head, data[..head_len]);
            assert_eq!(reader.position(), head_len as u64);
            let full = scan_reader(&data[..], true);
            assert_eq!(full.head, data[..head_len]);
            assert_eq!(
                full.hashes.unwrap().2,
                format!("{:x}", Sha256::digest(&data))
            );
        }
    }

    struct Fails;
    impl Read for Fails {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from_raw_os_error(5))
        }
    }

    #[test]
    fn reads_report_head_and_tail_failures_independently() {
        let head_fail = scan_reader(Fails, false);
        assert_eq!(
            (head_fail.head_error, head_fail.hash_error),
            (Some(5), None)
        );
        let head_fail = scan_reader(Fails, true);
        assert_eq!(
            (head_fail.head_error, head_fail.hash_error),
            (Some(5), Some(5))
        );
        let tail_fail = scan_reader(io::repeat(0).take(HEAD_BYTES as u64).chain(Fails), true);
        assert_eq!(tail_fail.head.len(), HEAD_BYTES);
        assert_eq!(
            (tail_fail.head_error, tail_fail.hash_error),
            (None, Some(5))
        );
        assert!(tail_fail.hashes.is_none());
        let mut mz = vec![0; HEAD_BYTES];
        mz[..2].copy_from_slice(b"MZ");
        mz[60..64].copy_from_slice(&8000_u32.to_le_bytes());
        let extended_fail = scan_reader(mz.as_slice().chain(Fails), false);
        assert_eq!(extended_fail.head_error, Some(5));
        assert_eq!(extended_fail.hash_error, None);
    }

    #[test]
    fn batched_order_and_per_entry_lookup_errors() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let missing = dir.join("absent");
        let (names, error) = list_dir(&dir);
        assert_eq!(error, None);
        assert!(names.contains(&OsString::from("lib.rs")));
        let inputs = [&missing, &dir, &missing];
        let rows = map_batch(&inputs, 2, |p| list_dir(p)).unwrap();
        assert_eq!(rows[0], rows[2]);
        assert!(rows[0].1.is_some());
        assert_eq!(rows[1], (names, None));
        let failed = scan_file(File::open(&missing), true);
        assert_eq!(failed.head_error, rows[0].1);
        assert_eq!(failed.hash_error, rows[0].1);
    }
}
